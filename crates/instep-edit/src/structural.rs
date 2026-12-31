//! Pure, comment-preserving structural transforms and secret-free inspection
//! for TOML, JSONC (CST), strict JSON key-slices, and Codex manual-invocation
//! sidecar YAML.
//!
//! Every mutating transform returns `Result<Option<String>, EditError>`:
//! - `Ok(None)` means the document is already converged (strict zero-write no-op).
//! - `Ok(Some(rendered))` returns the updated file text preserving unrelated keys and comments.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read};
use std::path::Path;

use instep_core::{JsoncMcpLayout, McpExposure, McpSpecTransport};
use instep_discover::normalize_home_path;
use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{CstInputValue, CstObject, CstRootNode};
use schemars::JsonSchema;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Table, Value as TomlValue};

use crate::EditError;
use crate::cas::{ensure_absolute_path, ensure_not_protected_target};

/// Canonical content written to a Codex manual-invocation policy sidecar (`agents/openai.yaml`).
pub const CODEX_MANUAL_SIDECAR_YAML: &str = "policy:\n  allow_implicit_invocation: false\n";

/// Secret-free structured representation of an Instep-managed MCP server entry.
///
/// Only env-var reference names (`env_refs`, `header_env_refs`), transport command/args/URL,
/// exposure mode, and enabled flag are permitted; literal secret values are never accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedMcpState {
    pub spec: McpSpecTransport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<McpExposure>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_enabled: Option<bool>,
    #[serde(default)]
    pub use_server_url: bool,
    #[serde(default)]
    pub v2_servers_wrapper: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jsonc_container: Option<JsoncMcpLayout>,
}

impl ManagedMcpState {
    /// Resolve the typed JSONC container layout while preserving Unit 2 wire compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`EditError::InvalidDocument`] if `v2_servers_wrapper` conflicts with `jsonc_container`.
    pub fn jsonc_layout(&self) -> Result<JsoncMcpLayout, EditError> {
        match (self.v2_servers_wrapper, self.jsonc_container) {
            (false, None | Some(JsoncMcpLayout::McpServers)) => Ok(JsoncMcpLayout::McpServers),
            (true, None | Some(JsoncMcpLayout::OpenCodeV2)) => Ok(JsoncMcpLayout::OpenCodeV2),
            (false, Some(JsoncMcpLayout::AmpMcpServers)) => Ok(JsoncMcpLayout::AmpMcpServers),
            (true, Some(JsoncMcpLayout::McpServers | JsoncMcpLayout::AmpMcpServers))
            | (false, Some(JsoncMcpLayout::OpenCodeV2)) => Err(EditError::InvalidDocument {
                format: "WAL",
                path: "<managed-mcp-state>".to_owned(),
                detail: "managed MCP state has conflicting v2_servers_wrapper and jsonc_container"
                    .to_owned(),
            }),
        }
    }
}

/// Result of inspecting an existing MCP entry in a configuration file without copying secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExistingMcpEntry {
    /// The server entry is not present in the document.
    Absent,
    /// The server entry exists and conforms strictly to Instep's non-secret env-ref-only schema.
    Managed(ManagedMcpState),
    /// The server entry exists but contains custom fields or literal (non-env-ref) values.
    UnmanagedOrSecret { reason: String },
}

fn jsonc_parse_options() -> ParseOptions {
    ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..ParseOptions::default()
    }
}

fn strict_json_parse_options() -> ParseOptions {
    ParseOptions {
        allow_comments: false,
        allow_trailing_commas: false,
        allow_loose_object_property_names: false,
        ..ParseOptions::default()
    }
}

fn ensure_trailing_newline(mut text: String) -> String {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

/// Returns `true` if `name` is a strict POSIX environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn url_has_embedded_credentials(url: &str) -> bool {
    if url.trim().is_empty()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#'))
    {
        return true;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return true;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    rest.is_empty()
}

fn is_env_ref_token(raw: &str) -> bool {
    extract_dollar_env_ref(raw).is_some() || extract_opencode_env_ref(raw).is_some()
}

fn is_header_flag(arg: &str) -> bool {
    arg == "-H"
        || arg.eq_ignore_ascii_case("--header")
        || arg.eq_ignore_ascii_case("--headers")
        || arg.eq_ignore_ascii_case("-header")
}

const SECRET_FLAG_SUFFIXES: &[&str] = &[
    "token",
    "api-key",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "auth",
    "authorization",
    "bearer",
    "cookie",
    "cookies",
    "session",
    "jwt",
    "private-key",
    "private_key",
    "credential",
    "credentials",
];

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AIza",
    "AKIA",
    "ASIA",
    "glpat-",
];

fn looks_like_secret_flag_name(flag: &str) -> bool {
    let trimmed = flag.trim_start_matches('-').to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    SECRET_FLAG_SUFFIXES.iter().any(|suffix| {
        trimmed == *suffix
            || trimmed.ends_with(&format!("-{suffix}"))
            || trimmed.ends_with(&format!("_{suffix}"))
    })
}

fn contains_literal_auth_scheme(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    for scheme in ["bearer ", "basic ", "token "] {
        if let Some(pos) = lower.find(scheme) {
            let after = arg.get(pos + scheme.len()..).map_or("", str::trim);
            let token = after.split_whitespace().next().unwrap_or("");
            if !token.is_empty() && !is_env_ref_token(token) {
                return true;
            }
        }
    }
    false
}

fn header_value_is_secret_or_unreferenced(header_arg: &str) -> bool {
    let trimmed = header_arg.trim();
    if trimmed.is_empty() {
        return false;
    }
    if contains_literal_auth_scheme(trimmed) {
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once(':') {
        let val = rhs.trim();
        !val.is_empty() && !is_env_ref_token(val)
    } else {
        !is_env_ref_token(trimmed)
    }
}

fn looks_like_inline_secret_value(arg: &str) -> bool {
    if arg.contains("://") && url_has_embedded_credentials(arg) {
        return true;
    }
    if let Some(attached_header) = arg.strip_prefix("-H")
        && !attached_header.is_empty()
        && header_value_is_secret_or_unreferenced(attached_header)
    {
        return true;
    }
    if SECRET_PREFIXES.iter().any(|prefix| arg.starts_with(prefix)) {
        return true;
    }
    if contains_literal_auth_scheme(arg) {
        return true;
    }
    if let Some((lhs, rhs)) = arg.split_once('=') {
        if is_header_flag(lhs) && header_value_is_secret_or_unreferenced(rhs) {
            return true;
        }
        if looks_like_secret_flag_name(lhs) && !rhs.is_empty() && !is_env_ref_token(rhs) {
            return true;
        }
    }
    if let Some((lhs, rhs)) = arg.split_once(':')
        && !lhs.contains('/')
        && looks_like_secret_flag_name(lhs.trim())
        && !rhs.trim().is_empty()
        && !is_env_ref_token(rhs.trim())
    {
        return true;
    }
    false
}

fn stdio_args_contain_secret_like_value(args: &[String]) -> bool {
    for (idx, arg) in args.iter().enumerate() {
        if looks_like_inline_secret_value(arg) {
            return true;
        }
        if is_header_flag(arg)
            && let Some(next) = args.get(idx + 1)
            && header_value_is_secret_or_unreferenced(next)
        {
            return true;
        }
        if arg.starts_with('-')
            && !arg.contains('=')
            && looks_like_secret_flag_name(arg)
            && let Some(next) = args.get(idx + 1)
            && !next.is_empty()
            && !is_env_ref_token(next)
        {
            return true;
        }
    }
    false
}

fn extract_dollar_env_ref(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("${")?.strip_suffix('}')?;
    is_valid_env_var_name(inner).then_some(inner)
}

fn extract_opencode_env_ref(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("{env:")?.strip_suffix('}')?;
    is_valid_env_var_name(inner).then_some(inner)
}

fn normalize_env_ref_name(raw: &str) -> Option<&str> {
    if is_valid_env_var_name(raw) {
        Some(raw)
    } else if let Some(inner) = extract_dollar_env_ref(raw) {
        Some(inner)
    } else {
        extract_opencode_env_ref(raw)
    }
}

/// Verify that an [`McpSpecTransport`] carries only env-var identifiers (never literal tokens)
/// and URLs without embedded credentials so no secret can enter a plan or WAL journal.
///
/// # Errors
///
/// Returns [`EditError::InvalidOperation`] when any env reference or URL contains literal secrets.
pub fn validate_mcp_transport_env_refs(spec: &McpSpecTransport) -> Result<(), EditError> {
    match spec {
        McpSpecTransport::Stdio { args, env_refs, .. } => {
            if stdio_args_contain_secret_like_value(args) {
                return Err(EditError::InvalidOperation {
                    detail: "MCP stdio args must not contain inline credentials or secret values (use env_refs instead)".to_owned(),
                });
            }
            for var in env_refs {
                if normalize_env_ref_name(var).is_none() {
                    return Err(EditError::InvalidOperation {
                        detail: "MCP env_refs must contain environment variable names only (never literal secrets)".to_owned(),
                    });
                }
            }
        }
        McpSpecTransport::Http {
            url,
            header_env_refs,
        } => {
            if url_has_embedded_credentials(url) {
                return Err(EditError::InvalidOperation {
                    detail: "MCP HTTP URL must not contain embedded credentials, query strings, fragments, or whitespace"
                        .to_owned(),
                });
            }
            for var in header_env_refs.values() {
                if normalize_env_ref_name(var).is_none() {
                    return Err(EditError::InvalidOperation {
                        detail: "MCP header_env_refs must reference environment variable names only (never literal header secrets)".to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn toml_string_array(items: &[String]) -> Array {
    let mut arr = Array::new();
    for item in items {
        arr.push(item.as_str());
    }
    arr
}

fn toml_item_as_string_vec(item: Option<&Item>) -> Option<Vec<String>> {
    let arr = item?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        out.push(elem.as_str()?.to_owned());
    }
    Some(out)
}

fn toml_item_as_string_map(item: Option<&Item>) -> Option<BTreeMap<String, String>> {
    let item = item?;
    let mut map = BTreeMap::new();
    if let Some(inline) = item.as_inline_table() {
        for (k, v) in inline {
            map.insert(k.to_owned(), v.as_str()?.to_owned());
        }
        return Some(map);
    }
    if let Some(tbl) = item.as_table() {
        for (k, v) in tbl {
            map.insert(k.to_owned(), v.as_str()?.to_owned());
        }
        return Some(map);
    }
    None
}

fn toml_server_converged(sub: &Table, spec: &McpSpecTransport, enabled: bool) -> bool {
    let enabled_ok = matches!(
        (enabled, sub.get("enabled").and_then(Item::as_bool)),
        (true, None | Some(true)) | (false, Some(false))
    );
    if !enabled_ok {
        return false;
    }

    match spec {
        McpSpecTransport::Stdio {
            command,
            args,
            env_refs,
        } => {
            if sub
                .iter()
                .any(|(k, _)| !matches!(k, "command" | "args" | "env_vars" | "enabled"))
            {
                return false;
            }
            if sub.get("command").and_then(Item::as_str) != Some(command.as_str()) {
                return false;
            }
            let args_ok = if args.is_empty() {
                sub.get("args").is_none()
            } else {
                toml_item_as_string_vec(sub.get("args")).as_ref() == Some(args)
            };
            let env_ok = if env_refs.is_empty() {
                sub.get("env_vars").is_none()
            } else {
                toml_item_as_string_vec(sub.get("env_vars")).as_ref() == Some(env_refs)
            };
            args_ok && env_ok
        }
        McpSpecTransport::Http {
            url,
            header_env_refs,
        } => {
            if sub
                .iter()
                .any(|(k, _)| !matches!(k, "url" | "env_http_headers" | "enabled"))
            {
                return false;
            }
            if sub.get("url").and_then(Item::as_str) != Some(url.as_str()) {
                return false;
            }
            if header_env_refs.is_empty() {
                sub.get("env_http_headers").is_none()
            } else {
                toml_item_as_string_map(sub.get("env_http_headers")).as_ref()
                    == Some(header_env_refs)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnabledWriteMode {
    DefaultPolicy(bool),
    Exact(Option<bool>),
}

fn populate_toml_mcp_table(
    sub: &mut Table,
    spec: &McpSpecTransport,
    enabled_mode: EnabledWriteMode,
) {
    match spec {
        McpSpecTransport::Stdio {
            command,
            args,
            env_refs,
        } => {
            sub.remove("url");
            sub.remove("env_http_headers");
            sub.insert("command", toml_edit::value(command.as_str()));
            if args.is_empty() {
                sub.remove("args");
            } else {
                sub.insert(
                    "args",
                    Item::Value(TomlValue::Array(toml_string_array(args))),
                );
            }
            if env_refs.is_empty() {
                sub.remove("env_vars");
            } else {
                sub.insert(
                    "env_vars",
                    Item::Value(TomlValue::Array(toml_string_array(env_refs))),
                );
            }
        }
        McpSpecTransport::Http {
            url,
            header_env_refs,
        } => {
            sub.remove("command");
            sub.remove("args");
            sub.remove("env_vars");
            sub.insert("url", toml_edit::value(url.as_str()));
            if header_env_refs.is_empty() {
                sub.remove("env_http_headers");
            } else {
                let mut inline = InlineTable::new();
                for (header, env_var) in header_env_refs {
                    inline.insert(header, TomlValue::from(env_var.as_str()));
                }
                sub.insert(
                    "env_http_headers",
                    Item::Value(TomlValue::InlineTable(inline)),
                );
            }
        }
    }

    match enabled_mode {
        EnabledWriteMode::Exact(Some(val)) => {
            sub.insert("enabled", toml_edit::value(val));
        }
        EnabledWriteMode::Exact(None) => {
            sub.remove("enabled");
        }
        EnabledWriteMode::DefaultPolicy(enabled) => {
            if enabled {
                if sub.get("enabled").and_then(Item::as_bool) == Some(false) {
                    sub.insert("enabled", toml_edit::value(true));
                }
            } else {
                sub.insert("enabled", toml_edit::value(false));
            }
        }
    }
}

fn parse_toml_managed_stdio(sub: &Table, explicit_enabled: Option<bool>) -> ExistingMcpEntry {
    for (k, _) in sub {
        if !matches!(k, "command" | "args" | "env_vars" | "enabled") {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: format!("unexpected TOML key '{k}' in managed stdio server"),
            };
        }
    }
    let Some(command) = sub.get("command").and_then(Item::as_str) else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "TOML stdio server 'command' is not a string".to_owned(),
        };
    };
    let args = match sub.get("args") {
        None => Vec::new(),
        Some(item) => match toml_item_as_string_vec(Some(item)) {
            Some(v) => v,
            None => {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "TOML stdio server 'args' is not a string array".to_owned(),
                };
            }
        },
    };
    if stdio_args_contain_secret_like_value(&args) {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "TOML stdio server 'args' contains inline credentials or secret-bearing flags"
                .to_owned(),
        };
    }
    let env_refs = match sub.get("env_vars") {
        None => Vec::new(),
        Some(item) => match toml_item_as_string_vec(Some(item)) {
            Some(v) if v.iter().all(|name| is_valid_env_var_name(name)) => v,
            _ => {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "TOML stdio server 'env_vars' contains non-identifier values"
                        .to_owned(),
                };
            }
        },
    };
    ExistingMcpEntry::Managed(ManagedMcpState {
        spec: McpSpecTransport::Stdio {
            command: command.to_owned(),
            args,
            env_refs,
        },
        exposure: None,
        enabled: explicit_enabled.unwrap_or(true),
        explicit_enabled,
        use_server_url: false,
        v2_servers_wrapper: false,
        jsonc_container: None,
    })
}

fn parse_toml_managed_http(sub: &Table, explicit_enabled: Option<bool>) -> ExistingMcpEntry {
    for (k, _) in sub {
        if !matches!(k, "url" | "env_http_headers" | "enabled") {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: format!("unexpected TOML key '{k}' in managed HTTP server"),
            };
        }
    }
    let Some(url) = sub.get("url").and_then(Item::as_str) else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "TOML HTTP server 'url' is not a string".to_owned(),
        };
    };
    if url_has_embedded_credentials(url) {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "TOML HTTP server 'url' contains embedded credentials".to_owned(),
        };
    }
    let header_env_refs = match sub.get("env_http_headers") {
        None => BTreeMap::new(),
        Some(item) => match toml_item_as_string_map(Some(item)) {
            Some(m) if m.values().all(|val| is_valid_env_var_name(val)) => m,
            _ => {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "TOML HTTP server 'env_http_headers' contains non-env-ref values"
                        .to_owned(),
                };
            }
        },
    };
    ExistingMcpEntry::Managed(ManagedMcpState {
        spec: McpSpecTransport::Http {
            url: url.to_owned(),
            header_env_refs,
        },
        exposure: None,
        enabled: explicit_enabled.unwrap_or(true),
        explicit_enabled,
        use_server_url: false,
        v2_servers_wrapper: false,
        jsonc_container: None,
    })
}

/// Inspect `[mcp_servers.<server_name>]` in a TOML document without copying or retaining any
/// literal secrets or unrelated keys.
///
/// # Errors
///
/// Returns [`EditError::Parse`] on invalid TOML or [`EditError::InvalidDocument`] if
/// `mcp_servers` or `mcp_servers.<server_name>` exists as a non-table value.
pub fn toml_inspect_mcp(
    raw: Option<&str>,
    server_name: &str,
) -> Result<ExistingMcpEntry, EditError> {
    let Some(source) = raw else {
        return Ok(ExistingMcpEntry::Absent);
    };
    let doc = source
        .parse::<DocumentMut>()
        .map_err(|err| EditError::Parse {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: err.message().to_owned(),
        })?;
    let Some(servers_item) = doc.get("mcp_servers") else {
        return Ok(ExistingMcpEntry::Absent);
    };
    let Some(servers) = servers_item.as_table() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: "'mcp_servers' exists but is not a table".to_owned(),
        });
    };
    let Some(srv_item) = servers.get(server_name) else {
        return Ok(ExistingMcpEntry::Absent);
    };
    let Some(sub) = srv_item.as_table() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: format!("'mcp_servers.{server_name}' exists but is not a table"),
        });
    };

    let explicit_enabled = match sub.get("enabled") {
        None => None,
        Some(item) => match item.as_bool() {
            Some(b) => Some(b),
            None => {
                return Ok(ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "'enabled' is not a boolean".to_owned(),
                });
            }
        },
    };

    if sub.contains_key("command") && !sub.contains_key("url") {
        Ok(parse_toml_managed_stdio(sub, explicit_enabled))
    } else if sub.contains_key("url") && !sub.contains_key("command") {
        Ok(parse_toml_managed_http(sub, explicit_enabled))
    } else {
        Ok(ExistingMcpEntry::UnmanagedOrSecret {
            reason: "TOML server entry does not match managed stdio or HTTP shape".to_owned(),
        })
    }
}

/// Set or update `[mcp_servers.<server_name>]` inside a TOML document while preserving all user
/// comments, `[projects]`, `[hooks.state]`, model pins, and unrelated keys.
///
/// Returns `Ok(None)` when the entry is already converged.
///
/// # Errors
///
/// Returns [`EditError::Parse`] if `raw` is not valid TOML, or [`EditError::InvalidDocument`] if
/// `mcp_servers` or `mcp_servers.<server_name>` exists as a non-table value.
pub fn toml_set_mcp(
    raw: Option<&str>,
    server_name: &str,
    spec: &McpSpecTransport,
    enabled: bool,
) -> Result<Option<String>, EditError> {
    toml_write_mcp_inner(
        raw,
        server_name,
        spec,
        EnabledWriteMode::DefaultPolicy(enabled),
    )
}

/// Restore a previously Instep-owned `[mcp_servers.<server_name>]` entry during rollback while
/// preserving unrelated keys and user comments.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn toml_restore_managed_mcp(
    raw: Option<&str>,
    server_name: &str,
    state: &ManagedMcpState,
) -> Result<Option<String>, EditError> {
    toml_write_mcp_inner(
        raw,
        server_name,
        &state.spec,
        EnabledWriteMode::Exact(state.explicit_enabled),
    )
}

fn toml_write_mcp_inner(
    raw: Option<&str>,
    server_name: &str,
    spec: &McpSpecTransport,
    enabled_mode: EnabledWriteMode,
) -> Result<Option<String>, EditError> {
    let source = raw.unwrap_or("");
    let mut doc = source
        .parse::<DocumentMut>()
        .map_err(|err| EditError::Parse {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: err.message().to_owned(),
        })?;

    if let EnabledWriteMode::DefaultPolicy(enabled) = enabled_mode
        && let Some(existing_table) = doc.get("mcp_servers")
    {
        let Some(servers) = existing_table.as_table() else {
            return Err(EditError::InvalidDocument {
                format: "TOML",
                path: "<toml>".to_owned(),
                detail: "'mcp_servers' exists but is not a table".to_owned(),
            });
        };
        if let Some(existing_srv) = servers.get(server_name) {
            let Some(sub) = existing_srv.as_table() else {
                return Err(EditError::InvalidDocument {
                    format: "TOML",
                    path: "<toml>".to_owned(),
                    detail: format!("'mcp_servers.{server_name}' exists but is not a table"),
                });
            };
            if toml_server_converged(sub, spec, enabled) {
                return Ok(None);
            }
        }
    }

    let servers_item = doc.entry("mcp_servers").or_insert_with(|| {
        let mut t = Table::new();
        t.set_implicit(true);
        Item::Table(t)
    });
    let Some(servers_tbl) = servers_item.as_table_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: "'mcp_servers' is not a table".to_owned(),
        });
    };
    let sub_item = servers_tbl
        .entry(server_name)
        .or_insert_with(|| Item::Table(Table::new()));
    let Some(sub_tbl) = sub_item.as_table_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: format!("'mcp_servers.{server_name}' is not a table"),
        });
    };

    populate_toml_mcp_table(sub_tbl, spec, enabled_mode);
    let rendered = ensure_trailing_newline(doc.to_string());
    if raw.is_some_and(|orig| orig == rendered) {
        return Ok(None);
    }
    Ok(Some(rendered))
}

/// Remove `[mcp_servers.<server_name>]` from a TOML document without touching unrelated entries
/// or comments. Returns `Ok(None)` if the entry is already absent.
///
/// # Errors
///
/// Returns [`EditError::Parse`] if `raw` is not valid TOML, or [`EditError::InvalidDocument`] if
/// `mcp_servers` is not a table.
pub fn toml_remove_mcp(raw: Option<&str>, server_name: &str) -> Result<Option<String>, EditError> {
    let Some(source) = raw else {
        return Ok(None);
    };
    let mut doc = source
        .parse::<DocumentMut>()
        .map_err(|err| EditError::Parse {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: err.message().to_owned(),
        })?;

    let remove_empty_parent = {
        let Some(servers_item) = doc.get_mut("mcp_servers") else {
            return Ok(None);
        };
        let Some(servers_tbl) = servers_item.as_table_mut() else {
            return Err(EditError::InvalidDocument {
                format: "TOML",
                path: "<toml>".to_owned(),
                detail: "'mcp_servers' is not a table".to_owned(),
            });
        };
        if servers_tbl.remove(server_name).is_none() {
            return Ok(None);
        }
        let empty = servers_tbl.is_empty();
        if empty {
            servers_tbl.set_implicit(true);
        }
        empty
    };
    if remove_empty_parent {
        doc.remove("mcp_servers");
    }
    Ok(Some(ensure_trailing_newline(doc.to_string())))
}

/// Returns `true` when a rendered TOML document contains no keys, tables, or comments.
#[must_use]
pub fn toml_doc_is_empty(rendered: &str) -> bool {
    rendered.trim().is_empty()
}

fn compat_flag_segments(flag: &str) -> Result<Vec<String>, EditError> {
    let normalized = match flag {
        "cursor_rules" => "compat.cursor.rules",
        "claude_rules" => "compat.claude.rules",
        other => other,
    };
    let segs: Vec<String> = if normalized.contains('.') {
        normalized.split('.').map(ToOwned::to_owned).collect()
    } else {
        vec!["compat".to_owned(), normalized.to_owned()]
    };
    if segs.len() < 2 || segs.iter().any(|s| s.trim().is_empty()) {
        return Err(EditError::InvalidOperation {
            detail: format!("invalid compat flag path '{flag}'"),
        });
    }
    Ok(segs)
}

fn read_toml_nested_bool(
    doc: &DocumentMut,
    segs: &[String],
    flag: &str,
) -> Result<Option<bool>, EditError> {
    let Some((leaf, parents)) = segs.split_last() else {
        return Ok(None);
    };
    let mut current: &Table = doc.as_table();
    for seg in parents {
        match current.get(seg) {
            None => return Ok(None),
            Some(item) => {
                let Some(next) = item.as_table() else {
                    return Err(EditError::InvalidDocument {
                        format: "TOML",
                        path: "<toml>".to_owned(),
                        detail: format!("'{seg}' exists but is not a table"),
                    });
                };
                current = next;
            }
        }
    }
    match current.get(leaf) {
        None => Ok(None),
        Some(item) => item
            .as_bool()
            .map(Some)
            .ok_or_else(|| EditError::InvalidDocument {
                format: "TOML",
                path: "<toml>".to_owned(),
                detail: format!("compat flag '{flag}' exists but is not a boolean"),
            }),
    }
}

/// Inspect a compatibility boolean flag in a TOML document without copying unrelated keys.
///
/// # Errors
///
/// Returns [`EditError::Parse`], [`EditError::InvalidDocument`], or [`EditError::InvalidOperation`].
pub fn toml_inspect_compat(raw: Option<&str>, flag: &str) -> Result<Option<bool>, EditError> {
    let segs = compat_flag_segments(flag)?;
    let Some(source) = raw else {
        return Ok(None);
    };
    let doc = source
        .parse::<DocumentMut>()
        .map_err(|err| EditError::Parse {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: err.message().to_owned(),
        })?;
    read_toml_nested_bool(&doc, &segs, flag)
}

/// Set a compatibility boolean flag (e.g. `compat.cursor.rules` or `cursor_rules`) in a TOML
/// document while preserving comments and unrelated keys. Returns `Ok(None)` when already set.
///
/// # Errors
///
/// Returns [`EditError::Parse`], [`EditError::InvalidDocument`], or [`EditError::InvalidOperation`].
pub fn toml_set_compat(
    raw: Option<&str>,
    flag: &str,
    enabled: bool,
) -> Result<Option<String>, EditError> {
    let segs = compat_flag_segments(flag)?;
    let source = raw.unwrap_or("");
    let mut doc = source
        .parse::<DocumentMut>()
        .map_err(|err| EditError::Parse {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: err.message().to_owned(),
        })?;

    if read_toml_nested_bool(&doc, &segs, flag)? == Some(enabled) {
        return Ok(None);
    }

    let Some((leaf, parents)) = segs.split_last() else {
        return Err(EditError::InvalidOperation {
            detail: format!("invalid compat flag path '{flag}'"),
        });
    };
    let mut current: &mut Table = doc.as_table_mut();
    for (idx, seg) in parents.iter().enumerate() {
        let is_intermediate = idx + 1 < parents.len();
        let entry = current.entry(seg).or_insert_with(|| {
            let mut t = Table::new();
            if is_intermediate {
                t.set_implicit(true);
            }
            Item::Table(t)
        });
        let Some(next) = entry.as_table_mut() else {
            return Err(EditError::InvalidDocument {
                format: "TOML",
                path: "<toml>".to_owned(),
                detail: format!("'{seg}' exists but is not a table"),
            });
        };
        current = next;
    }
    current.insert(leaf, toml_edit::value(enabled));

    let rendered = ensure_trailing_newline(doc.to_string());
    if raw.is_some_and(|orig| orig == rendered) {
        return Ok(None);
    }
    Ok(Some(rendered))
}

fn remove_nested_compat_key(table: &mut Table, segs: &[String]) -> Result<bool, EditError> {
    let Some((head, rest)) = segs.split_first() else {
        return Ok(false);
    };
    if rest.is_empty() {
        return Ok(table.remove(head).is_some());
    }
    let Some(child_item) = table.get_mut(head) else {
        return Ok(false);
    };
    let Some(child_tbl) = child_item.as_table_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: format!("'{head}' exists but is not a table"),
        });
    };
    let removed = remove_nested_compat_key(child_tbl, rest)?;
    if removed && child_tbl.is_empty() {
        table.remove(head);
    }
    Ok(removed)
}

/// Remove a compatibility boolean flag from a TOML document during rollback, pruning empty
/// parent tables while preserving unrelated entries and comments.
///
/// # Errors
///
/// Returns [`EditError::Parse`], [`EditError::InvalidDocument`], or [`EditError::InvalidOperation`].
pub fn toml_remove_compat(raw: Option<&str>, flag: &str) -> Result<Option<String>, EditError> {
    let segs = compat_flag_segments(flag)?;
    let Some(source) = raw else {
        return Ok(None);
    };
    let mut doc = source
        .parse::<DocumentMut>()
        .map_err(|err| EditError::Parse {
            format: "TOML",
            path: "<toml>".to_owned(),
            detail: err.message().to_owned(),
        })?;
    if !remove_nested_compat_key(doc.as_table_mut(), &segs)? {
        return Ok(None);
    }
    Ok(Some(ensure_trailing_newline(doc.to_string())))
}

fn format_opencode_env_ref(var: &str) -> String {
    let clean = normalize_env_ref_name(var).unwrap_or(var);
    format!("{{env:{clean}}}")
}

fn format_dollar_env_ref(var: &str) -> String {
    let clean = normalize_env_ref_name(var).unwrap_or(var);
    format!("${{{clean}}}")
}

fn build_opencode_mcp_value(spec: &McpSpecTransport, enabled_mode: EnabledWriteMode) -> Value {
    let mut obj = Map::new();
    match spec {
        McpSpecTransport::Stdio {
            command,
            args,
            env_refs,
        } => {
            obj.insert("type".to_owned(), Value::String("local".to_owned()));
            let mut cmd = Vec::with_capacity(args.len().saturating_add(1));
            cmd.push(Value::String(command.clone()));
            for arg in args {
                cmd.push(Value::String(arg.clone()));
            }
            obj.insert("command".to_owned(), Value::Array(cmd));
            if !env_refs.is_empty() {
                let mut env_map = Map::new();
                for var in env_refs {
                    let clean = normalize_env_ref_name(var).unwrap_or(var);
                    env_map.insert(
                        clean.to_owned(),
                        Value::String(format_opencode_env_ref(clean)),
                    );
                }
                obj.insert("environment".to_owned(), Value::Object(env_map));
            }
        }
        McpSpecTransport::Http {
            url,
            header_env_refs,
        } => {
            obj.insert("type".to_owned(), Value::String("remote".to_owned()));
            obj.insert("url".to_owned(), Value::String(url.clone()));
            if !header_env_refs.is_empty() {
                let mut hdrs = Map::new();
                for (header, env_var) in header_env_refs {
                    hdrs.insert(
                        header.clone(),
                        Value::String(format_opencode_env_ref(env_var)),
                    );
                }
                obj.insert("headers".to_owned(), Value::Object(hdrs));
            }
        }
    }
    match enabled_mode {
        EnabledWriteMode::Exact(Some(b)) => {
            obj.insert("enabled".to_owned(), Value::Bool(b));
        }
        EnabledWriteMode::Exact(None) => {}
        EnabledWriteMode::DefaultPolicy(enabled) => {
            obj.insert("enabled".to_owned(), Value::Bool(enabled));
        }
    }
    Value::Object(obj)
}

fn build_standard_mcp_value(
    spec: &McpSpecTransport,
    exposure: Option<McpExposure>,
    enabled_mode: EnabledWriteMode,
    use_server_url: bool,
) -> Value {
    let mut obj = Map::new();
    match spec {
        McpSpecTransport::Stdio {
            command,
            args,
            env_refs,
        } => {
            obj.insert("command".to_owned(), Value::String(command.clone()));
            if !args.is_empty() {
                let arr = args.iter().cloned().map(Value::String).collect();
                obj.insert("args".to_owned(), Value::Array(arr));
            }
            if !env_refs.is_empty() {
                let mut env_map = Map::new();
                for var in env_refs {
                    let clean = normalize_env_ref_name(var).unwrap_or(var);
                    env_map.insert(
                        clean.to_owned(),
                        Value::String(format_dollar_env_ref(clean)),
                    );
                }
                obj.insert("env".to_owned(), Value::Object(env_map));
            }
        }
        McpSpecTransport::Http {
            url,
            header_env_refs,
        } => {
            let url_key = if use_server_url { "serverUrl" } else { "url" };
            obj.insert(url_key.to_owned(), Value::String(url.clone()));
            if !header_env_refs.is_empty() {
                let mut hdrs = Map::new();
                for (header, env_var) in header_env_refs {
                    hdrs.insert(
                        header.clone(),
                        Value::String(format_dollar_env_ref(env_var)),
                    );
                }
                obj.insert("headers".to_owned(), Value::Object(hdrs));
            }
        }
    }
    if let Some(exp) = exposure {
        let label = match exp {
            McpExposure::Direct => "direct",
            McpExposure::Deferred => "deferred",
            McpExposure::Codemode => "codemode",
            McpExposure::Unknown => "unknown",
        };
        obj.insert("exposure".to_owned(), Value::String(label.to_owned()));
    }
    match enabled_mode {
        EnabledWriteMode::Exact(Some(b)) => {
            obj.insert("enabled".to_owned(), Value::Bool(b));
        }
        EnabledWriteMode::Exact(None) => {}
        EnabledWriteMode::DefaultPolicy(enabled) => {
            if !enabled {
                obj.insert("enabled".to_owned(), Value::Bool(false));
            }
        }
    }
    Value::Object(obj)
}

fn parse_exposure_str(raw: &str) -> Option<McpExposure> {
    match raw {
        "direct" => Some(McpExposure::Direct),
        "deferred" => Some(McpExposure::Deferred),
        "codemode" => Some(McpExposure::Codemode),
        "unknown" => Some(McpExposure::Unknown),
        _ => None,
    }
}

fn parse_opencode_managed_local(
    obj: &Map<String, Value>,
    explicit_enabled: Option<bool>,
) -> ExistingMcpEntry {
    for k in obj.keys() {
        if !matches!(k.as_str(), "type" | "command" | "environment" | "enabled") {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: format!("unexpected OpenCode local MCP key '{k}'"),
            };
        }
    }
    let Some(cmd_arr) = obj.get("command").and_then(Value::as_array) else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "OpenCode local MCP 'command' must be a non-empty string array".to_owned(),
        };
    };
    let mut parts = Vec::with_capacity(cmd_arr.len());
    for elem in cmd_arr {
        let Some(s) = elem.as_str() else {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: "OpenCode local MCP 'command' contains non-string element".to_owned(),
            };
        };
        parts.push(s.to_owned());
    }
    let Some((command, args)) = parts.split_first() else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "OpenCode local MCP 'command' array is empty".to_owned(),
        };
    };
    if stdio_args_contain_secret_like_value(args) {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason:
                "OpenCode local MCP 'command' args contain inline credentials or secret-bearing flags"
                    .to_owned(),
        };
    }
    let mut env_refs = Vec::new();
    if let Some(env_val) = obj.get("environment") {
        let Some(env_map) = env_val.as_object() else {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: "OpenCode local MCP 'environment' must be an object".to_owned(),
            };
        };
        for (k, v) in env_map {
            let Some(v_str) = v.as_str() else {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "OpenCode 'environment' entry is not a string".to_owned(),
                };
            };
            if !is_valid_env_var_name(k) || extract_opencode_env_ref(v_str) != Some(k.as_str()) {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "OpenCode 'environment' contains a literal value rather than {env:VAR}"
                        .to_owned(),
                };
            }
            env_refs.push(k.clone());
        }
    }
    ExistingMcpEntry::Managed(ManagedMcpState {
        spec: McpSpecTransport::Stdio {
            command: command.clone(),
            args: args.to_vec(),
            env_refs,
        },
        exposure: None,
        enabled: explicit_enabled.unwrap_or(true),
        explicit_enabled,
        use_server_url: false,
        v2_servers_wrapper: true,
        jsonc_container: None,
    })
}

fn parse_opencode_managed_remote(
    obj: &Map<String, Value>,
    explicit_enabled: Option<bool>,
) -> ExistingMcpEntry {
    for k in obj.keys() {
        if !matches!(k.as_str(), "type" | "url" | "headers" | "enabled") {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: format!("unexpected OpenCode remote MCP key '{k}'"),
            };
        }
    }
    let Some(url) = obj.get("url").and_then(Value::as_str) else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "OpenCode remote MCP 'url' must be a string".to_owned(),
        };
    };
    if url_has_embedded_credentials(url) {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "OpenCode remote MCP 'url' contains embedded credentials".to_owned(),
        };
    }
    let mut header_env_refs = BTreeMap::new();
    if let Some(hdrs_val) = obj.get("headers") {
        let Some(hdrs_map) = hdrs_val.as_object() else {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: "OpenCode remote MCP 'headers' must be an object".to_owned(),
            };
        };
        for (header, v) in hdrs_map {
            let Some(env_var) = v.as_str().and_then(extract_opencode_env_ref) else {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason:
                        "OpenCode remote MCP 'headers' contains literal value rather than {env:VAR}"
                            .to_owned(),
                };
            };
            header_env_refs.insert(header.clone(), env_var.to_owned());
        }
    }
    ExistingMcpEntry::Managed(ManagedMcpState {
        spec: McpSpecTransport::Http {
            url: url.to_owned(),
            header_env_refs,
        },
        exposure: None,
        enabled: explicit_enabled.unwrap_or(true),
        explicit_enabled,
        use_server_url: false,
        v2_servers_wrapper: true,
        jsonc_container: None,
    })
}

fn parse_managed_opencode_value(val: &Value) -> ExistingMcpEntry {
    let Some(obj) = val.as_object() else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "OpenCode MCP entry is not an object".to_owned(),
        };
    };
    let explicit_enabled = match obj.get("enabled") {
        None => None,
        Some(v) => match v.as_bool() {
            Some(b) => Some(b),
            None => {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "OpenCode MCP 'enabled' is not a boolean".to_owned(),
                };
            }
        },
    };
    match obj.get("type").and_then(Value::as_str) {
        Some("local") => parse_opencode_managed_local(obj, explicit_enabled),
        Some("remote") => parse_opencode_managed_remote(obj, explicit_enabled),
        _ => ExistingMcpEntry::UnmanagedOrSecret {
            reason: "OpenCode MCP entry 'type' is neither 'local' nor 'remote'".to_owned(),
        },
    }
}

fn parse_standard_managed_stdio(
    obj: &Map<String, Value>,
    exposure: Option<McpExposure>,
    explicit_enabled: Option<bool>,
) -> ExistingMcpEntry {
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "command" | "args" | "env" | "exposure" | "enabled"
        ) {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: format!("unexpected JSON stdio MCP key '{k}'"),
            };
        }
    }
    let Some(command) = obj.get("command").and_then(Value::as_str) else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "JSON stdio MCP 'command' must be a string".to_owned(),
        };
    };
    let mut args = Vec::new();
    if let Some(args_val) = obj.get("args") {
        let Some(arr) = args_val.as_array() else {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: "JSON stdio MCP 'args' must be an array".to_owned(),
            };
        };
        for elem in arr {
            let Some(s) = elem.as_str() else {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "JSON stdio MCP 'args' contains non-string element".to_owned(),
                };
            };
            args.push(s.to_owned());
        }
    }
    if stdio_args_contain_secret_like_value(&args) {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "JSON stdio MCP 'args' contains inline credentials or secret-bearing flags"
                .to_owned(),
        };
    }
    let mut env_refs = Vec::new();
    if let Some(env_val) = obj.get("env") {
        let Some(env_map) = env_val.as_object() else {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: "JSON stdio MCP 'env' must be an object".to_owned(),
            };
        };
        for (k, v) in env_map {
            let Some(v_str) = v.as_str() else {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "JSON stdio MCP 'env' value is not a string".to_owned(),
                };
            };
            if !is_valid_env_var_name(k) || extract_dollar_env_ref(v_str) != Some(k.as_str()) {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "JSON stdio MCP 'env' contains literal value rather than ${VAR}"
                        .to_owned(),
                };
            }
            env_refs.push(k.clone());
        }
    }
    ExistingMcpEntry::Managed(ManagedMcpState {
        spec: McpSpecTransport::Stdio {
            command: command.to_owned(),
            args,
            env_refs,
        },
        exposure,
        enabled: explicit_enabled.unwrap_or(true),
        explicit_enabled,
        use_server_url: false,
        v2_servers_wrapper: false,
        jsonc_container: None,
    })
}

fn parse_standard_managed_http(
    obj: &Map<String, Value>,
    use_server_url: bool,
    exposure: Option<McpExposure>,
    explicit_enabled: Option<bool>,
) -> ExistingMcpEntry {
    let url_key = if use_server_url { "serverUrl" } else { "url" };
    for k in obj.keys() {
        if k != url_key && !matches!(k.as_str(), "headers" | "exposure" | "enabled") {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: format!("unexpected JSON HTTP MCP key '{k}'"),
            };
        }
    }
    let Some(url) = obj.get(url_key).and_then(Value::as_str) else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: format!("JSON HTTP MCP '{url_key}' must be a string"),
        };
    };
    if url_has_embedded_credentials(url) {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "JSON HTTP MCP URL contains embedded credentials".to_owned(),
        };
    }
    let mut header_env_refs = BTreeMap::new();
    if let Some(hdrs_val) = obj.get("headers") {
        let Some(hdrs_map) = hdrs_val.as_object() else {
            return ExistingMcpEntry::UnmanagedOrSecret {
                reason: "JSON HTTP MCP 'headers' must be an object".to_owned(),
            };
        };
        for (header, v) in hdrs_map {
            let Some(env_var) = v.as_str().and_then(extract_dollar_env_ref) else {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "JSON HTTP MCP 'headers' contains literal value rather than ${VAR}"
                        .to_owned(),
                };
            };
            header_env_refs.insert(header.clone(), env_var.to_owned());
        }
    }
    ExistingMcpEntry::Managed(ManagedMcpState {
        spec: McpSpecTransport::Http {
            url: url.to_owned(),
            header_env_refs,
        },
        exposure,
        enabled: explicit_enabled.unwrap_or(true),
        explicit_enabled,
        use_server_url,
        v2_servers_wrapper: false,
        jsonc_container: None,
    })
}

fn parse_managed_standard_value(val: &Value) -> ExistingMcpEntry {
    let Some(obj) = val.as_object() else {
        return ExistingMcpEntry::UnmanagedOrSecret {
            reason: "JSON MCP entry is not an object".to_owned(),
        };
    };
    let explicit_enabled = match obj.get("enabled") {
        None => None,
        Some(v) => match v.as_bool() {
            Some(b) => Some(b),
            None => {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "JSON MCP 'enabled' is not a boolean".to_owned(),
                };
            }
        },
    };
    let exposure = match obj.get("exposure") {
        None => None,
        Some(v) => match v.as_str().and_then(parse_exposure_str) {
            Some(exp) => Some(exp),
            None => {
                return ExistingMcpEntry::UnmanagedOrSecret {
                    reason: "JSON MCP 'exposure' is invalid".to_owned(),
                };
            }
        },
    };
    let has_cmd = obj.contains_key("command");
    let has_url = obj.contains_key("url");
    let has_srv_url = obj.contains_key("serverUrl");

    match (has_cmd, has_url, has_srv_url) {
        (true, false, false) => parse_standard_managed_stdio(obj, exposure, explicit_enabled),
        (false, true, false) => parse_standard_managed_http(obj, false, exposure, explicit_enabled),
        (false, false, true) => parse_standard_managed_http(obj, true, exposure, explicit_enabled),
        _ => ExistingMcpEntry::UnmanagedOrSecret {
            reason: "JSON MCP entry does not match managed stdio or HTTP shape".to_owned(),
        },
    }
}

fn serde_value_to_cst(val: &Value) -> CstInputValue {
    match val {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(arr) => CstInputValue::Array(arr.iter().map(serde_value_to_cst).collect()),
        Value::Object(map) => CstInputValue::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), serde_value_to_cst(v)))
                .collect(),
        ),
    }
}

fn lookup_jsonc_top_key_readonly(
    root_obj: &CstObject,
    key: &str,
) -> Result<Option<CstObject>, EditError> {
    let server_props: Vec<_> = root_obj
        .properties()
        .into_iter()
        .filter(|p| p.name().and_then(|n| n.decoded_value().ok()).as_deref() == Some(key))
        .collect();
    if server_props.len() > 1 {
        return Err(EditError::InvalidDocument {
            format: "JSONC",
            path: "<jsonc>".to_owned(),
            detail: format!("duplicate '{key}' key in JSONC object"),
        });
    }
    let Some(prop) = server_props.into_iter().next() else {
        return Ok(None);
    };
    let Some(obj) = prop.object_value() else {
        return Err(EditError::InvalidDocument {
            format: "JSONC",
            path: "<jsonc>".to_owned(),
            detail: format!("'{key}' exists but is not an object"),
        });
    };
    Ok(Some(obj))
}

fn lookup_jsonc_servers_readonly(
    root_obj: &CstObject,
    layout: JsoncMcpLayout,
) -> Result<Option<CstObject>, EditError> {
    match layout {
        JsoncMcpLayout::OpenCodeV2 => {
            let Some(mcp_obj) = lookup_jsonc_top_key_readonly(root_obj, "mcp")? else {
                return Ok(None);
            };
            let server_props: Vec<_> = mcp_obj
                .properties()
                .into_iter()
                .filter(|p| {
                    p.name().and_then(|n| n.decoded_value().ok()).as_deref() == Some("servers")
                })
                .collect();
            if server_props.len() > 1 {
                return Err(EditError::InvalidDocument {
                    format: "JSONC",
                    path: "<jsonc>".to_owned(),
                    detail: "duplicate 'mcp.servers' key in JSONC object".to_owned(),
                });
            }
            let Some(servers_prop) = server_props.into_iter().next() else {
                return Ok(None);
            };
            let Some(servers_obj) = servers_prop.object_value() else {
                return Err(EditError::InvalidDocument {
                    format: "JSONC",
                    path: "<jsonc>".to_owned(),
                    detail: "'mcp.servers' exists but is not an object".to_owned(),
                });
            };
            Ok(Some(servers_obj))
        }
        JsoncMcpLayout::McpServers => lookup_jsonc_top_key_readonly(root_obj, "mcpServers"),
        JsoncMcpLayout::AmpMcpServers => lookup_jsonc_top_key_readonly(root_obj, "amp.mcpServers"),
    }
}

fn find_unique_cst_property(
    obj: &CstObject,
    key: &str,
    format: &'static str,
) -> Result<Option<jsonc_parser::cst::CstObjectProp>, EditError> {
    let mut matches = obj
        .properties()
        .into_iter()
        .filter(|p| p.name().and_then(|n| n.decoded_value().ok()).as_deref() == Some(key));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(EditError::InvalidDocument {
            format,
            path: format!("<{}>", format.to_ascii_lowercase()),
            detail: format!("duplicate key '{key}' in {format} object"),
        });
    }
    Ok(first)
}

fn ensure_jsonc_child_object(parent: &CstObject, key: &str) -> Result<CstObject, EditError> {
    if let Some(prop) = parent.get(key) {
        prop.object_value()
            .ok_or_else(|| EditError::InvalidDocument {
                format: "JSONC",
                path: "<jsonc>".to_owned(),
                detail: format!("'{key}' exists but is not an object"),
            })
    } else {
        parent.ensure_multiline();
        let prop = parent.append(key, CstInputValue::Object(Vec::new()));
        let obj = prop
            .object_value()
            .ok_or_else(|| EditError::InvalidDocument {
                format: "JSONC",
                path: "<jsonc>".to_owned(),
                detail: format!("could not initialize '{key}' object"),
            })?;
        obj.ensure_multiline();
        Ok(obj)
    }
}

/// Inspect a single MCP server entry in a JSONC document without retaining raw JSON or secrets.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn jsonc_inspect_mcp(
    raw: Option<&str>,
    server_name: &str,
    layout: JsoncMcpLayout,
) -> Result<ExistingMcpEntry, EditError> {
    let Some(source) = raw else {
        return Ok(ExistingMcpEntry::Absent);
    };
    if source.trim().is_empty() {
        return Ok(ExistingMcpEntry::Absent);
    }
    let opts = jsonc_parse_options();
    let root = CstRootNode::parse(source, &opts).map_err(|err| EditError::Parse {
        format: "JSONC",
        path: "<jsonc>".to_owned(),
        detail: err.to_string(),
    })?;
    let Some(root_obj) = root.object_value() else {
        return Err(EditError::InvalidDocument {
            format: "JSONC",
            path: "<jsonc>".to_owned(),
            detail: "root JSONC value must be an object".to_owned(),
        });
    };
    let Some(servers_obj) = lookup_jsonc_servers_readonly(&root_obj, layout)? else {
        return Ok(ExistingMcpEntry::Absent);
    };
    let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSONC")? else {
        return Ok(ExistingMcpEntry::Absent);
    };
    let Some(val_node) = prop.value() else {
        return Ok(ExistingMcpEntry::UnmanagedOrSecret {
            reason: "JSONC MCP property has no value".to_owned(),
        });
    };
    let parsed: Value =
        jsonc_parser::parse_to_serde_value(&val_node.to_string(), &opts).map_err(|err| {
            EditError::Parse {
                format: "JSONC",
                path: "<jsonc>".to_owned(),
                detail: err.to_string(),
            }
        })?;
    let mut entry = match layout {
        JsoncMcpLayout::OpenCodeV2 => parse_managed_opencode_value(&parsed),
        JsoncMcpLayout::McpServers | JsoncMcpLayout::AmpMcpServers => {
            parse_managed_standard_value(&parsed)
        }
    };
    if let ExistingMcpEntry::Managed(state) = &mut entry {
        let (v2_servers_wrapper, amp_mcp_key) = layout.to_flags();
        state.v2_servers_wrapper = v2_servers_wrapper;
        state.jsonc_container = amp_mcp_key.then_some(JsoncMcpLayout::AmpMcpServers);
    }
    Ok(entry)
}

/// Set or update an MCP server in a JSONC document using `jsonc-parser`'s CST so line/block
/// comments, trailing commas, and unrelated properties stay intact.
///
/// Selects the container path (`mcp.servers`, `mcpServers`, or `"amp.mcpServers"`) and schema
/// according to `layout`. Returns `Ok(None)` when already converged.
///
/// # Errors
///
/// Returns [`EditError::Parse`] on syntax errors or [`EditError::InvalidDocument`] on unexpected
/// non-object containers.
pub fn jsonc_set_mcp(
    raw: Option<&str>,
    server_name: &str,
    spec: &McpSpecTransport,
    enabled: bool,
    layout: JsoncMcpLayout,
) -> Result<Option<String>, EditError> {
    let mode = EnabledWriteMode::DefaultPolicy(enabled);
    let desired_val = match layout {
        JsoncMcpLayout::OpenCodeV2 => build_opencode_mcp_value(spec, mode),
        JsoncMcpLayout::McpServers | JsoncMcpLayout::AmpMcpServers => {
            build_standard_mcp_value(spec, None, mode, false)
        }
    };
    jsonc_write_value(raw, server_name, &desired_val, layout)
}

/// Restore a previously Instep-owned JSONC MCP server entry during rollback while preserving
/// comments, trailing commas, and unrelated properties.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn jsonc_restore_managed_mcp(
    raw: Option<&str>,
    server_name: &str,
    state: &ManagedMcpState,
) -> Result<Option<String>, EditError> {
    let layout = state.jsonc_layout()?;
    let mode = EnabledWriteMode::Exact(state.explicit_enabled);
    let desired_val = match layout {
        JsoncMcpLayout::OpenCodeV2 => build_opencode_mcp_value(&state.spec, mode),
        JsoncMcpLayout::McpServers | JsoncMcpLayout::AmpMcpServers => {
            build_standard_mcp_value(&state.spec, state.exposure, mode, state.use_server_url)
        }
    };
    jsonc_write_value(raw, server_name, &desired_val, layout)
}

fn jsonc_write_value(
    raw: Option<&str>,
    server_name: &str,
    desired_val: &Value,
    layout: JsoncMcpLayout,
) -> Result<Option<String>, EditError> {
    let opts = jsonc_parse_options();
    let initial = match raw {
        Some(text) if !text.trim().is_empty() => text,
        _ => "{}\n",
    };
    let root = CstRootNode::parse(initial, &opts).map_err(|err| EditError::Parse {
        format: "JSONC",
        path: "<jsonc>".to_owned(),
        detail: err.to_string(),
    })?;
    let Some(root_obj) = root.object_value_or_create() else {
        return Err(EditError::InvalidDocument {
            format: "JSONC",
            path: "<jsonc>".to_owned(),
            detail: "root JSONC value must be an object".to_owned(),
        });
    };

    if let Some(servers_obj) = lookup_jsonc_servers_readonly(&root_obj, layout)?
        && let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSONC")?
        && let Some(val_node) = prop.value()
    {
        let existing =
            jsonc_parser::parse_to_serde_value::<Value>(&val_node.to_string(), &opts).ok();
        if existing.as_ref() == Some(desired_val) {
            return Ok(None);
        }
    }

    let servers_obj = match layout {
        JsoncMcpLayout::OpenCodeV2 => {
            let mcp_obj = ensure_jsonc_child_object(&root_obj, "mcp")?;
            ensure_jsonc_child_object(&mcp_obj, "servers")?
        }
        JsoncMcpLayout::McpServers => ensure_jsonc_child_object(&root_obj, "mcpServers")?,
        JsoncMcpLayout::AmpMcpServers => ensure_jsonc_child_object(&root_obj, "amp.mcpServers")?,
    };

    let desired_cst = serde_value_to_cst(desired_val);
    if let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSONC")? {
        prop.set_value(desired_cst);
    } else {
        servers_obj.ensure_multiline();
        servers_obj.append(server_name, desired_cst);
    }

    let rendered = ensure_trailing_newline(root.to_string());
    if raw.is_some_and(|orig| orig == rendered) {
        return Ok(None);
    }
    Ok(Some(rendered))
}

/// Remove an MCP server entry from a JSONC document via CST while preserving comments and
/// formatting. Returns `Ok(None)` when the entry is already absent.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn jsonc_remove_mcp(
    raw: Option<&str>,
    server_name: &str,
    layout: JsoncMcpLayout,
) -> Result<Option<String>, EditError> {
    let Some(source) = raw else {
        return Ok(None);
    };
    if source.trim().is_empty() {
        return Ok(None);
    }
    let opts = jsonc_parse_options();
    let root = CstRootNode::parse(source, &opts).map_err(|err| EditError::Parse {
        format: "JSONC",
        path: "<jsonc>".to_owned(),
        detail: err.to_string(),
    })?;
    let Some(root_obj) = root.object_value() else {
        return Err(EditError::InvalidDocument {
            format: "JSONC",
            path: "<jsonc>".to_owned(),
            detail: "root JSONC value must be an object".to_owned(),
        });
    };
    let Some(servers_obj) = lookup_jsonc_servers_readonly(&root_obj, layout)? else {
        return Ok(None);
    };
    let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSONC")? else {
        return Ok(None);
    };
    prop.remove();
    Ok(Some(ensure_trailing_newline(root.to_string())))
}

/// Returns `true` if a rendered JSONC document has no comments and only empty MCP containers.
#[must_use]
pub fn jsonc_doc_is_effectively_empty(rendered: &str, layout: JsoncMcpLayout) -> bool {
    if rendered.contains("//") || rendered.contains("/*") {
        return false;
    }
    let opts = jsonc_parse_options();
    let Ok(Value::Object(root)) = jsonc_parser::parse_to_serde_value::<Value>(rendered, &opts)
    else {
        return false;
    };
    if root.is_empty() {
        return true;
    }
    if root.len() != 1 {
        return false;
    }
    match layout {
        JsoncMcpLayout::OpenCodeV2 => {
            root.get("mcp")
                .and_then(Value::as_object)
                .is_some_and(|mcp| {
                    mcp.is_empty()
                        || (mcp.len() == 1
                            && mcp
                                .get("servers")
                                .and_then(Value::as_object)
                                .is_some_and(Map::is_empty))
                })
        }
        JsoncMcpLayout::McpServers => root
            .get("mcpServers")
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty),
        JsoncMcpLayout::AmpMcpServers => root
            .get("amp.mcpServers")
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty),
    }
}

struct SingleMcpServerMapSeed<'a> {
    server_name: &'a str,
}

impl<'de> DeserializeSeed<'de> for SingleMcpServerMapSeed<'_> {
    type Value = Result<Option<Value>, &'static str>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ServersVisitor<'a> {
            server_name: &'a str,
        }

        impl<'de> Visitor<'de> for ServersVisitor<'_> {
            type Value = Result<Option<Value>, &'static str>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON mcpServers object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut found = None;
                let mut duplicate = false;
                while let Some(key) = map.next_key::<String>()? {
                    if key == self.server_name {
                        if found.is_some() {
                            duplicate = true;
                            let _ = map.next_value::<IgnoredAny>()?;
                        } else {
                            found = Some(map.next_value::<Value>()?);
                        }
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                if duplicate {
                    return Ok(Err("duplicate MCP server key in JSON object"));
                }
                Ok(Ok(found))
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Err("'mcpServers' exists but is not an object"))
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Err("'mcpServers' exists but is not an object"))
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Err("'mcpServers' exists but is not an object"))
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Err("'mcpServers' exists but is not an object"))
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Err("'mcpServers' exists but is not an object"))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Err("'mcpServers' exists but is not an object"))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Err("'mcpServers' exists but is not an object"))
            }
        }

        deserializer.deserialize_any(ServersVisitor {
            server_name: self.server_name,
        })
    }
}

struct RootMcpSliceSeed<'a> {
    server_name: &'a str,
}

impl<'de> DeserializeSeed<'de> for RootMcpSliceSeed<'_> {
    type Value = Result<Option<Value>, &'static str>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RootVisitor<'a> {
            server_name: &'a str,
        }

        impl<'de> Visitor<'de> for RootVisitor<'_> {
            type Value = Result<Option<Value>, &'static str>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("root JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut found: Result<Option<Value>, &'static str> = Ok(None);
                let mut seen_servers = false;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "mcpServers" {
                        if seen_servers {
                            let _ = map.next_value::<IgnoredAny>()?;
                            found = Err("duplicate 'mcpServers' key in root JSON object");
                        } else {
                            seen_servers = true;
                            found = map.next_value_seed(SingleMcpServerMapSeed {
                                server_name: self.server_name,
                            })?;
                        }
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(found)
            }

            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Err("root JSON value must be an object"))
            }

            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Err("root JSON value must be an object"))
            }

            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Err("root JSON value must be an object"))
            }

            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Err("root JSON value must be an object"))
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(Err("root JSON value must be an object"))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Err("root JSON value must be an object"))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Err("root JSON value must be an object"))
            }
        }

        deserializer.deserialize_any(RootVisitor {
            server_name: self.server_name,
        })
    }
}

/// Inspect a single `mcpServers.<server_name>` key from a JSON stream using allowlist
/// deserialization (`IgnoredAny` for all unrelated top-level keys such as OAuth tokens and all
/// sibling servers), without building a full JSON DOM.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn json_key_slice_inspect_mcp_reader<R: Read>(
    reader: R,
    server_name: &str,
) -> Result<ExistingMcpEntry, EditError> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let outcome = RootMcpSliceSeed { server_name }
        .deserialize(&mut de)
        .map_err(|err| EditError::Parse {
            format: "JSON",
            path: "<json>".to_owned(),
            detail: format!("line {}, column {}", err.line(), err.column()),
        })?;
    de.end().map_err(|err| EditError::Parse {
        format: "JSON",
        path: "<json>".to_owned(),
        detail: format!("line {}, column {}", err.line(), err.column()),
    })?;
    let entry_opt = outcome.map_err(|detail| EditError::InvalidDocument {
        format: "JSON",
        path: "<json>".to_owned(),
        detail: detail.to_owned(),
    })?;
    match entry_opt {
        None => Ok(ExistingMcpEntry::Absent),
        Some(val) => Ok(parse_managed_standard_value(&val)),
    }
}

/// Stream-inspect `mcpServers.<server_name>` directly from disk without buffering unrelated keys
/// (such as OAuth tokens in `~/.claude.json`) into memory. Returns `Ok(None)` if `path` is absent.
///
/// # Errors
///
/// Returns [`EditError::RelativePathNotAllowed`], [`EditError::ProtectedTarget`],
/// [`EditError::Parse`], [`EditError::InvalidDocument`], or [`EditError::Io`].
pub fn json_key_slice_inspect_mcp_from_path(
    path: &Path,
    server_name: &str,
    home: &Path,
) -> Result<Option<ExistingMcpEntry>, EditError> {
    ensure_absolute_path(path)?;
    ensure_not_protected_target(path, home)?;
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(EditError::Io {
                path: normalize_home_path(path, home),
                message: e.to_string(),
            });
        }
    };
    let meta = file.metadata().map_err(|e| EditError::Io {
        path: normalize_home_path(path, home),
        message: e.to_string(),
    })?;
    if meta.len() == 0 {
        return Ok(Some(ExistingMcpEntry::Absent));
    }
    let entry =
        json_key_slice_inspect_mcp_reader(BufReader::new(file), server_name).map_err(|err| {
            let norm = normalize_home_path(path, home);
            match err {
                EditError::Parse { format, detail, .. } => EditError::Parse {
                    format,
                    path: norm,
                    detail,
                },
                EditError::InvalidDocument { format, detail, .. } => EditError::InvalidDocument {
                    format,
                    path: norm,
                    detail,
                },
                other => other,
            }
        })?;
    Ok(Some(entry))
}

/// Inspect a single `mcpServers.<server_name>` key in a JSON document via streaming allowlist
/// deserialization without retaining unrelated keys (such as OAuth tokens) or literal secrets.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn json_key_slice_inspect_mcp(
    raw: Option<&str>,
    server_name: &str,
) -> Result<ExistingMcpEntry, EditError> {
    let Some(source) = raw else {
        return Ok(ExistingMcpEntry::Absent);
    };
    if source.trim().is_empty() {
        return Ok(ExistingMcpEntry::Absent);
    }
    json_key_slice_inspect_mcp_reader(source.as_bytes(), server_name)
}

/// Returns `true` when an inspected `mcpServers.<server_name>` entry already matches the desired
/// standard JSON MCP projection without needing to read or rewrite the full file.
#[must_use]
pub fn json_key_slice_entry_converged(
    existing: &ExistingMcpEntry,
    spec: &McpSpecTransport,
    exposure: Option<McpExposure>,
    enabled: bool,
    use_server_url: bool,
) -> bool {
    let desired = build_standard_mcp_value(
        spec,
        exposure,
        EnabledWriteMode::DefaultPolicy(enabled),
        use_server_url,
    );
    let expected = parse_managed_standard_value(&desired);
    matches!(expected, ExistingMcpEntry::Managed(_)) && *existing == expected
}

/// Strictly update ONLY `mcpServers.<server_name>` in a JSON object via a strict-JSON CST without
/// deserializing or reformatting unrelated top-level keys (such as OAuth tokens or account state)
/// or sibling servers.
///
/// Returns `Ok(None)` when the key is already equal to the desired value (zero writes).
///
/// # Errors
///
/// Returns [`EditError::Parse`] on invalid JSON or [`EditError::InvalidDocument`] if root or
/// `mcpServers` is not an object.
pub fn json_key_slice_set_mcp(
    raw: Option<&str>,
    server_name: &str,
    spec: &McpSpecTransport,
    exposure: Option<McpExposure>,
    enabled: bool,
    use_server_url: bool,
) -> Result<Option<String>, EditError> {
    let desired = build_standard_mcp_value(
        spec,
        exposure,
        EnabledWriteMode::DefaultPolicy(enabled),
        use_server_url,
    );
    json_key_slice_write_value(raw, server_name, &desired)
}

/// Restore a previously Instep-owned `mcpServers.<server_name>` entry during rollback without
/// touching unrelated keys (such as OAuth tokens refreshed after apply).
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn json_key_slice_restore_managed_mcp(
    raw: Option<&str>,
    server_name: &str,
    state: &ManagedMcpState,
) -> Result<Option<String>, EditError> {
    let desired = build_standard_mcp_value(
        &state.spec,
        state.exposure,
        EnabledWriteMode::Exact(state.explicit_enabled),
        state.use_server_url,
    );
    json_key_slice_write_value(raw, server_name, &desired)
}

fn ensure_strict_json_child_object(parent: &CstObject, key: &str) -> Result<CstObject, EditError> {
    if let Some(prop) = parent.get(key) {
        prop.object_value()
            .ok_or_else(|| EditError::InvalidDocument {
                format: "JSON",
                path: "<json>".to_owned(),
                detail: format!("'{key}' exists but is not an object"),
            })
    } else {
        let prop = parent.append(key, CstInputValue::Object(Vec::new()));
        prop.object_value()
            .ok_or_else(|| EditError::InvalidDocument {
                format: "JSON",
                path: "<json>".to_owned(),
                detail: format!("could not initialize '{key}' object"),
            })
    }
}

fn json_key_slice_write_value(
    raw: Option<&str>,
    server_name: &str,
    desired: &Value,
) -> Result<Option<String>, EditError> {
    let opts = strict_json_parse_options();
    let initial = match raw {
        Some(text) if !text.trim().is_empty() => text,
        _ => "{}\n",
    };
    let root = CstRootNode::parse(initial, &opts).map_err(|err| EditError::Parse {
        format: "JSON",
        path: "<json>".to_owned(),
        detail: err.to_string(),
    })?;
    let Some(root_obj) = root.object_value() else {
        return Err(EditError::InvalidDocument {
            format: "JSON",
            path: "<json>".to_owned(),
            detail: "root JSON value must be an object".to_owned(),
        });
    };

    if let Some(servers_prop) = find_unique_cst_property(&root_obj, "mcpServers", "JSON")? {
        let Some(servers_obj) = servers_prop.object_value() else {
            return Err(EditError::InvalidDocument {
                format: "JSON",
                path: "<json>".to_owned(),
                detail: "'mcpServers' exists but is not an object".to_owned(),
            });
        };
        if let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSON")?
            && let Some(val_node) = prop.value()
        {
            let existing = serde_json::from_str::<Value>(&val_node.to_string()).ok();
            if existing.as_ref() == Some(desired) {
                return Ok(None);
            }
        }
    }

    let servers_obj = ensure_strict_json_child_object(&root_obj, "mcpServers")?;
    let desired_cst = serde_value_to_cst(desired);
    if let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSON")? {
        prop.set_value(desired_cst);
    } else {
        servers_obj.ensure_multiline();
        servers_obj.append(server_name, desired_cst);
    }

    let rendered = ensure_trailing_newline(root.to_string());
    if raw.is_some_and(|orig| orig == rendered) {
        return Ok(None);
    }
    Ok(Some(rendered))
}

/// Strictly remove ONLY `mcpServers.<server_name>` from a JSON object via strict-JSON CST without
/// deserializing or disturbing any unrelated keys. Returns `Ok(None)` when already absent.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`].
pub fn json_key_slice_remove_mcp(
    raw: Option<&str>,
    server_name: &str,
) -> Result<Option<String>, EditError> {
    let Some(source) = raw else {
        return Ok(None);
    };
    if source.trim().is_empty() {
        return Ok(None);
    }
    let opts = strict_json_parse_options();
    let root = CstRootNode::parse(source, &opts).map_err(|err| EditError::Parse {
        format: "JSON",
        path: "<json>".to_owned(),
        detail: err.to_string(),
    })?;
    let Some(root_obj) = root.object_value() else {
        return Err(EditError::InvalidDocument {
            format: "JSON",
            path: "<json>".to_owned(),
            detail: "root JSON value must be an object".to_owned(),
        });
    };
    let Some(servers_prop) = find_unique_cst_property(&root_obj, "mcpServers", "JSON")? else {
        return Ok(None);
    };
    let Some(servers_obj) = servers_prop.object_value() else {
        return Err(EditError::InvalidDocument {
            format: "JSON",
            path: "<json>".to_owned(),
            detail: "'mcpServers' is not an object".to_owned(),
        });
    };
    let Some(prop) = find_unique_cst_property(&servers_obj, server_name, "JSON")? else {
        return Ok(None);
    };
    prop.remove();
    Ok(Some(ensure_trailing_newline(root.to_string())))
}

struct EmptyMapCheck;

impl<'de> Deserialize<'de> for EmptyMapCheck {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = EmptyMapCheck;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("empty JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                if map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("non-empty object"));
                }
                Ok(EmptyMapCheck)
            }
        }
        deserializer.deserialize_map(V)
    }
}

struct EffectivelyEmptyRoot;

impl<'de> Deserialize<'de> for EffectivelyEmptyRoot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = EffectivelyEmptyRoot;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("empty root object or object with empty mcpServers")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while let Some(key) = map.next_key::<String>()? {
                    if key == "mcpServers" {
                        let _ = map.next_value::<EmptyMapCheck>()?;
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                        return Err(de::Error::custom("has unrelated top-level key"));
                    }
                }
                Ok(EffectivelyEmptyRoot)
            }
        }
        deserializer.deserialize_map(V)
    }
}

/// Returns `true` if a rendered JSON document contains only an empty object or empty `mcpServers`
/// without deserializing unrelated values.
#[must_use]
pub fn json_doc_is_effectively_empty(rendered: &str) -> bool {
    serde_json::from_str::<EffectivelyEmptyRoot>(rendered).is_ok()
}

/// Returns `true` if `content` already disables Codex implicit invocation under `policy:`.
#[must_use]
pub fn codex_sidecar_already_converged(content: &str) -> bool {
    let mut in_policy = false;
    let mut child_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());
        if indent == 0 {
            child_indent = None;
            in_policy = trimmed
                .split_once(':')
                .is_some_and(|(k, v)| k.trim() == "policy" && strip_yaml_comment(v).is_empty());
            continue;
        }
        if !in_policy {
            continue;
        }
        let expected = *child_indent.get_or_insert(indent);
        if indent == expected
            && let Some((key, val)) = trimmed.split_once(':')
            && key.trim() == "allow_implicit_invocation"
        {
            let cleaned = strip_yaml_comment(val)
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            return cleaned == "false";
        }
    }
    false
}

fn strip_yaml_comment(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.starts_with('#') {
        return "";
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return trimmed;
    }
    let idx = trimmed
        .find(" #")
        .into_iter()
        .chain(trimmed.find("\t#"))
        .min();
    match idx {
        Some(pos) => trimmed.get(..pos).unwrap_or(trimmed).trim(),
        None => trimmed,
    }
}
