//! Strictly read-only, secret-free MCP server adoption across installed harnesses.
//!
//! Adopts clean remote HTTP / OAuth MCP servers (plain credential-free `url` with no inline
//! secret headers; each client performs its own OAuth flow locally) and clean stdio MCP servers
//! (converting `env` keys to `env_refs` without reading or retaining secret values).
//!
//! Never opens OAuth token files or protected credential stores, and never echoes secret values
//! into adoption reports, manifests, or conflict messages.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, ErrorKind};
use std::path::Path;

use instep_core::{
    HarnessId, McpExposure, McpSpecTransport, extract_dollar_env_ref, extract_opencode_env_ref,
    is_valid_env_var_name, stdio_args_contain_secret_like_value, url_has_embedded_credentials,
};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use toml_edit::{DocumentMut, Item, Table};

use crate::{
    DiscoverError, DiscoverOptions, PathSafety, SafeRead, check_manifest_mixed_state,
    check_path_safety, codex_root, copilot_root, detect_installed_harnesses, normalize_home_path,
    pi_root, safe_read_to_string,
};

/// One secret-free MCP server safely adopted from one or more installed harnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptedMcpServer {
    pub name: String,
    pub transport: McpSpecTransport,
    pub harnesses: Vec<HarnessId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<McpExposure>,
    pub enabled: bool,
    /// `true` when one or more source configs held an `env` map whose keys were converted to
    /// `env_refs` without copying secret values.
    #[serde(default)]
    pub env_keys_stripped: bool,
}

/// One existing MCP server that could not be adopted automatically without user review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAdoptConflict {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessId>,
    pub path: String,
    pub detail: String,
    pub next_action: String,
}

/// Combined result of inspecting installed harnesses for secret-free MCP adoption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAdoptReport {
    pub adoptable: Vec<AdoptedMcpServer>,
    pub conflicts: Vec<McpAdoptConflict>,
}

#[derive(Debug, Clone)]
struct ObservedCandidate {
    harness: HarnessId,
    path: String,
    outcome: CandidateOutcome,
}

#[derive(Debug, Clone)]
enum CandidateOutcome {
    Clean {
        transport: McpSpecTransport,
        exposure: Option<McpExposure>,
        enabled: bool,
        env_keys_stripped: bool,
    },
    Conflict {
        detail: String,
        next_action: String,
    },
}

/// Inspect all detected harnesses strictly read-only and partition existing MCP servers into
/// safely adoptable entries and explicit secret-bearing or divergent conflicts.
///
/// # Errors
///
/// Returns [`DiscoverError::MissingHome`] if `options.home_dir` does not exist.
pub fn discover_adoptable_mcp(options: &DiscoverOptions) -> Result<McpAdoptReport, DiscoverError> {
    let installed = detect_installed_harnesses(options)?;
    let mut by_name: BTreeMap<String, Vec<ObservedCandidate>> = BTreeMap::new();

    for harness in installed {
        collect_harness_mcp_candidates(options, harness, &mut by_name);
    }

    let mut adoptable = Vec::new();
    let mut conflicts = Vec::new();

    for (name, candidates) in by_name {
        merge_candidates_for_server(name, candidates, &mut adoptable, &mut conflicts);
    }

    conflicts.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.harness.cmp(&b.harness))
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(McpAdoptReport {
        adoptable,
        conflicts,
    })
}

fn merge_candidates_for_server(
    name: String,
    candidates: Vec<ObservedCandidate>,
    adoptable: &mut Vec<AdoptedMcpServer>,
    conflicts: &mut Vec<McpAdoptConflict>,
) {
    if !is_safe_mcp_name(&name) {
        conflicts.push(McpAdoptConflict {
            name: name.clone(),
            harness: candidates.first().map(|c| c.harness),
            path: candidates
                .first()
                .map_or_else(|| format!("mcp:{name}"), |c| c.path.clone()),
            detail: "MCP server name contains control characters or '${' interpolation syntax"
                .to_owned(),
            next_action: "rename the MCP server entry before adopting it".to_owned(),
        });
        return;
    }

    let mut clean_items = Vec::new();
    let mut had_conflict = false;
    for cand in candidates {
        match cand.outcome {
            CandidateOutcome::Clean {
                transport,
                exposure,
                enabled,
                env_keys_stripped,
            } => clean_items.push((
                cand.harness,
                transport,
                exposure,
                enabled,
                env_keys_stripped,
            )),
            CandidateOutcome::Conflict {
                detail,
                next_action,
            } => {
                had_conflict = true;
                conflicts.push(McpAdoptConflict {
                    name: name.clone(),
                    harness: Some(cand.harness),
                    path: cand.path,
                    detail,
                    next_action,
                });
            }
        }
    }

    if had_conflict || clean_items.is_empty() {
        return;
    }

    let Some((_, first_transport, first_exposure, first_enabled, _)) = clean_items.first().cloned()
    else {
        return;
    };
    let divergent = clean_items.iter().any(|(_, t, exp, en, _)| {
        *t != first_transport || *exp != first_exposure || *en != first_enabled
    });
    if divergent {
        let harness_list: Vec<&str> = clean_items
            .iter()
            .map(|(h, _, _, _, _)| h.as_str())
            .collect();
        conflicts.push(McpAdoptConflict {
            name: name.clone(),
            harness: None,
            path: format!("mcp:{name}"),
            detail: format!(
                "MCP server '{name}' has different definitions across harnesses ({})",
                harness_list.join(", ")
            ),
            next_action: format!(
                "remove or align the conflicting '{name}' entries in those client configs, then run `instep add mcp {name} --url ...` or `--command ...`"
            ),
        });
        return;
    }

    let mut harnesses: Vec<HarnessId> = clean_items.iter().map(|(h, _, _, _, _)| *h).collect();
    harnesses.sort();
    harnesses.dedup();
    let env_keys_stripped = clean_items.iter().any(|(_, _, _, _, s)| *s);

    adoptable.push(AdoptedMcpServer {
        name,
        transport: first_transport,
        harnesses,
        exposure: first_exposure,
        enabled: first_enabled,
        env_keys_stripped,
    });
}

fn contains_unsafe_manifest_text(raw: &str) -> bool {
    raw.chars().any(char::is_control) || raw.contains("${")
}

fn is_safe_mcp_name(name: &str) -> bool {
    !name.trim().is_empty() && !contains_unsafe_manifest_text(name)
}

fn collect_harness_mcp_candidates(
    options: &DiscoverOptions,
    harness: HarnessId,
    out: &mut BTreeMap<String, Vec<ObservedCandidate>>,
) {
    let home = &options.home_dir;
    match harness {
        HarnessId::Claude => {
            collect_standard_json_mcp(&home.join(".claude.json"), harness, true, false, out, home);
        }
        HarnessId::Antigravity => {
            collect_standard_json_mcp(
                &home.join(".gemini").join("config").join("mcp_config.json"),
                harness,
                false,
                true,
                out,
                home,
            );
        }
        HarnessId::Pi => {
            collect_standard_json_mcp(
                &pi_root(options).join("mcp.json"),
                harness,
                false,
                false,
                out,
                home,
            );
        }
        HarnessId::Copilot => {
            collect_jsonc_standard_mcp(
                &copilot_root(options).join("mcp-config.json"),
                harness,
                false,
                out,
                home,
            );
        }
        HarnessId::Cursor => {
            collect_standard_json_mcp(
                &home.join(".cursor").join("mcp.json"),
                harness,
                false,
                false,
                out,
                home,
            );
        }
        HarnessId::Codex => {
            collect_toml_mcp(&codex_root(options).join("config.toml"), harness, out, home);
        }
        HarnessId::Grok => {
            collect_toml_mcp(&home.join(".grok").join("config.toml"), harness, out, home);
        }
        HarnessId::OpenCode => {
            collect_opencode_mcp(home, out);
        }
        HarnessId::Amp => {
            collect_amp_mcp(home, out);
        }
        HarnessId::T3Code => {
            collect_t3_mcp(
                &home.join(".t3").join("userdata").join("settings.json"),
                out,
                home,
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvRefStyle {
    Dollar,
    OpenCode,
}

impl EnvRefStyle {
    fn extract(self, raw: &str) -> Option<&str> {
        match self {
            Self::Dollar => extract_dollar_env_ref(raw),
            Self::OpenCode => extract_opencode_env_ref(raw),
        }
    }
}

/// Inspect a JSON `env`/`environment` value without ever allocating or retaining literal secrets.
struct EnvRefCheckSeed<'a> {
    key: &'a str,
    style: EnvRefStyle,
}

impl<'de> DeserializeSeed<'de> for EnvRefCheckSeed<'_> {
    type Value = bool;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ValVisitor<'a> {
            key: &'a str,
            style: EnvRefStyle,
        }

        impl<'de> Visitor<'de> for ValVisitor<'_> {
            type Value = bool;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON env value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(self.style.extract(v) == Some(self.key))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(false)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(false)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(false)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(false)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(false)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(false)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(false)
            }
        }

        deserializer.deserialize_any(ValVisitor {
            key: self.key,
            style: self.style,
        })
    }
}

/// Deserialize a JSON `env`/`environment` object retaining ONLY its keys and whether every value
/// matched the harness's exact env-var reference syntax (never storing any literal secret value).
#[derive(Debug, Default)]
struct SafeEnvMap {
    keys: Vec<String>,
    has_literal_values: bool,
}

fn deserialize_safe_env_map<'de, D>(
    deserializer: D,
    style: EnvRefStyle,
) -> Result<SafeEnvMap, D::Error>
where
    D: Deserializer<'de>,
{
    struct KeysVisitor {
        style: EnvRefStyle,
    }
    impl<'de> Visitor<'de> for KeysVisitor {
        type Value = SafeEnvMap;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON object mapping env var names to values")
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut keys = Vec::new();
            let mut has_literal_values = false;
            while let Some(k) = map.next_key::<String>()? {
                let is_ref = map.next_value_seed(EnvRefCheckSeed {
                    key: &k,
                    style: self.style,
                })?;
                if !is_ref {
                    has_literal_values = true;
                }
                keys.push(k);
            }
            Ok(SafeEnvMap {
                keys,
                has_literal_values,
            })
        }
    }
    deserializer.deserialize_map(KeysVisitor { style })
}

#[derive(Debug, Default)]
struct SafeDollarEnvMap(SafeEnvMap);

impl<'de> Deserialize<'de> for SafeDollarEnvMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_safe_env_map(deserializer, EnvRefStyle::Dollar).map(Self)
    }
}

#[derive(Debug, Default)]
struct SafeOpenCodeEnvMap(SafeEnvMap);

impl<'de> Deserialize<'de> for SafeOpenCodeEnvMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_safe_env_map(deserializer, EnvRefStyle::OpenCode).map(Self)
    }
}

/// Inspect a JSON HTTP header value without allocating literal secrets.
struct HeaderEnvRefSeed {
    style: EnvRefStyle,
}

impl<'de> DeserializeSeed<'de> for HeaderEnvRefSeed {
    type Value = Option<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct HdrValVisitor {
            style: EnvRefStyle,
        }

        impl<'de> Visitor<'de> for HdrValVisitor {
            type Value = Option<String>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON HTTP header value")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(self.style.extract(v).map(ToOwned::to_owned))
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(HdrValVisitor { style: self.style })
    }
}

fn deserialize_safe_headers_map<'de, D>(
    deserializer: D,
    style: EnvRefStyle,
) -> Result<BTreeMap<String, Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct HeadersVisitor {
        style: EnvRefStyle,
    }
    impl<'de> Visitor<'de> for HeadersVisitor {
        type Value = BTreeMap<String, Option<String>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON object mapping header names to string values")
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some(k) = map.next_key::<String>()? {
                let parsed = map.next_value_seed(HeaderEnvRefSeed { style: self.style })?;
                out.insert(k, parsed);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(HeadersVisitor { style })
}

#[derive(Debug, Default)]
struct SafeDollarHeadersMap(BTreeMap<String, Option<String>>);

impl<'de> Deserialize<'de> for SafeDollarHeadersMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_safe_headers_map(deserializer, EnvRefStyle::Dollar).map(Self)
    }
}

#[derive(Debug, Default)]
struct SafeOpenCodeHeadersMap(BTreeMap<String, Option<String>>);

impl<'de> Deserialize<'de> for SafeOpenCodeHeadersMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_safe_headers_map(deserializer, EnvRefStyle::OpenCode).map(Self)
    }
}

#[derive(Debug, Deserialize)]
struct StreamingStandardMcpRoot {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, StreamingStandardServer>,
}

#[derive(Debug, Default)]
struct StreamingStandardServer {
    kind: Option<String>,
    command: Option<String>,
    args: Option<Vec<String>>,
    env: Option<SafeDollarEnvMap>,
    url: Option<String>,
    server_url: Option<String>,
    headers: Option<SafeDollarHeadersMap>,
    enabled: Option<bool>,
    exposure: Option<String>,
    extra_keys: Vec<String>,
}

fn next_non_null<'de, A, T>(
    map: &mut A,
    k: String,
    extra: &mut Vec<String>,
) -> Result<Option<T>, A::Error>
where
    A: MapAccess<'de>,
    T: Deserialize<'de>,
{
    if let Some(v) = map.next_value::<Option<T>>()? {
        Ok(Some(v))
    } else {
        extra.push(k);
        Ok(None)
    }
}

impl<'de> Deserialize<'de> for StreamingStandardServer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SrvVisitor;
        impl<'de> Visitor<'de> for SrvVisitor {
            type Value = StreamingStandardServer;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("MCP server JSON object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut srv = StreamingStandardServer::default();
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "type" => srv.kind = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "command" => srv.command = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "args" => srv.args = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "env" => srv.env = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "url" => srv.url = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "serverUrl" => {
                            srv.server_url = next_non_null(&mut map, k, &mut srv.extra_keys)?;
                        }
                        "headers" => srv.headers = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "enabled" => srv.enabled = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "exposure" => {
                            srv.exposure = next_non_null(&mut map, k, &mut srv.extra_keys)?;
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                            srv.extra_keys.push(k);
                        }
                    }
                }
                Ok(srv)
            }
        }
        deserializer.deserialize_map(SrvVisitor)
    }
}

fn parse_exposure(raw: Option<&str>) -> Result<Option<McpExposure>, String> {
    match raw {
        None => Ok(None),
        Some("direct") => Ok(Some(McpExposure::Direct)),
        Some("deferred") => Ok(Some(McpExposure::Deferred)),
        Some("codemode") => Ok(Some(McpExposure::Codemode)),
        Some(other) => Err(other.to_owned()),
    }
}

fn match_standard_http_url(
    name: &str,
    url: Option<String>,
    server_url: Option<String>,
    harness: HarnessId,
    require_server_url: bool,
) -> Result<Option<String>, CandidateOutcome> {
    if require_server_url {
        if url.is_some() {
            return Err(CandidateOutcome::Conflict {
                detail: format!(
                    "MCP server '{name}' in {} uses 'url' instead of 'serverUrl'",
                    harness.display_name()
                ),
                next_action: format!(
                    "rename 'url' to 'serverUrl' in {} or remove it before running `instep add mcp {name} --url https://...`",
                    harness.display_name()
                ),
            });
        }
        return Ok(server_url);
    }
    if server_url.is_some() {
        return Err(CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} uses 'serverUrl' instead of 'url'",
                harness.display_name()
            ),
            next_action: format!(
                "rename 'serverUrl' to 'url' in {} or remove it before running `instep add mcp {name} --url https://...`",
                harness.display_name()
            ),
        });
    }
    Ok(url)
}

fn classify_standard_stdio(
    name: &str,
    command: String,
    srv: StreamingStandardServer,
    exposure: Option<McpExposure>,
    enabled: bool,
    harness: HarnessId,
) -> CandidateOutcome {
    if srv.url.is_some() || srv.server_url.is_some() {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} sets both command and url",
                harness.display_name()
            ),
            next_action: format!(
                "clean up the entry in {}, then run `instep add mcp {name}`",
                harness.display_name()
            ),
        };
    }
    if let Some(kind) = srv.kind.as_deref()
        && kind != "stdio"
    {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} uses unsupported stdio type '{kind}'",
                harness.display_name()
            ),
            next_action: format!(
                "update or remove the entry in {}, then run `instep add mcp {name}`",
                harness.display_name()
            ),
        };
    }
    validate_adopted_stdio(
        name,
        command,
        srv.args.unwrap_or_default(),
        srv.env.map(|m| m.0),
        exposure,
        enabled,
        harness,
    )
}

fn classify_standard_server(
    name: &str,
    mut srv: StreamingStandardServer,
    harness: HarnessId,
    require_server_url: bool,
) -> CandidateOutcome {
    if let Some(first_extra) = srv.extra_keys.first() {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} has custom field '{first_extra}' that cannot be represented losslessly",
                harness.display_name()
            ),
            next_action: format!(
                "remove the unmanaged entry from {} or declare [mcp.{name}] with `--no-sync`",
                harness.display_name()
            ),
        };
    }
    let enabled = srv.enabled.unwrap_or(true);
    let exposure = match parse_exposure(srv.exposure.as_deref()) {
        Ok(exp) => exp,
        Err(bad) => {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "MCP server '{name}' in {} has unrecognized exposure '{bad}'",
                    harness.display_name()
                ),
                next_action: format!(
                    "update or remove the entry in {}, then run `instep add mcp {name}`",
                    harness.display_name()
                ),
            };
        }
    };
    if exposure.is_some() && matches!(harness, HarnessId::Copilot | HarnessId::Amp) {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} sets custom field 'exposure' which is not preserved on JSONC targets",
                harness.display_name()
            ),
            next_action: format!(
                "remove 'exposure' from {} or declare [mcp.{name}] with `--no-sync`",
                harness.display_name()
            ),
        };
    }

    if let Some(command) = srv.command.take() {
        return classify_standard_stdio(name, command, srv, exposure, enabled, harness);
    }

    let matched_url =
        match match_standard_http_url(name, srv.url, srv.server_url, harness, require_server_url) {
            Ok(url) => url,
            Err(conflict) => return conflict,
        };

    if let Some(url) = matched_url {
        if let Some(kind) = srv.kind.as_deref()
            && kind != "http"
        {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "MCP server '{name}' in {} uses transport type '{kind}' rather than 'http'",
                    harness.display_name()
                ),
                next_action: format!(
                    "update or remove the entry in {}, then run `instep add mcp {name} --url https://...` if compatible",
                    harness.display_name()
                ),
            };
        }
        return validate_adopted_http(
            name,
            url,
            srv.headers.map_or_default(|m| m.0),
            exposure,
            enabled,
            harness,
        );
    }

    CandidateOutcome::Conflict {
        detail: format!(
            "MCP server '{name}' in {} has neither a stdio command nor an HTTP url",
            harness.display_name()
        ),
        next_action: format!("declare [mcp.{name}] manually if needed"),
    }
}

fn validate_adopted_stdio(
    name: &str,
    command: String,
    args: Vec<String>,
    env: Option<SafeEnvMap>,
    exposure: Option<McpExposure>,
    enabled: bool,
    harness: HarnessId,
) -> CandidateOutcome {
    if command.trim().is_empty()
        || contains_unsafe_manifest_text(&command)
        || args.iter().any(|a| contains_unsafe_manifest_text(a))
    {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} has unsafe command/arg characters or interpolation tokens",
                harness.display_name()
            ),
            next_action: format!(
                "re-declare with `instep add mcp {name} --command <cmd> --env-ref <VAR>`"
            ),
        };
    }
    if stdio_args_contain_secret_like_value(&args) {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} appears to pass inline credentials in stdio args",
                harness.display_name()
            ),
            next_action: format!(
                "move secrets to environment variables and run `instep add mcp {name} --command <cmd> --env-ref <VAR>`"
            ),
        };
    }
    let mut env_refs = Vec::new();
    if let Some(env_map) = env {
        let mut unique = BTreeSet::new();
        for key in env_map.keys {
            if !is_valid_env_var_name(&key) {
                return CandidateOutcome::Conflict {
                    detail: format!(
                        "MCP server '{name}' in {} has non-POSIX env key '{key}'",
                        harness.display_name()
                    ),
                    next_action: format!(
                        "re-declare with `instep add mcp {name} --command <cmd> --env-ref <VAR>`"
                    ),
                };
            }
            unique.insert(key);
        }
        env_refs = unique.into_iter().collect();
        if env_map.has_literal_values {
            let flags: Vec<String> = env_refs.iter().map(|k| format!("--env-ref {k}")).collect();
            let flag_hint = if flags.is_empty() {
                String::new()
            } else {
                format!(" {}", flags.join(" "))
            };
            return CandidateOutcome::Conflict {
                detail: format!(
                    "MCP server '{name}' in {} has literal env value(s) for [{}]; not auto-adopted so existing secrets stay untouched",
                    harness.display_name(),
                    env_refs.join(", ")
                ),
                next_action: format!(
                    "replace literal env values in {} with ${{VAR}} references (or remove the unmanaged entry), export them in your shell, then run `instep add mcp {name} --command {command}{flag_hint}`",
                    harness.display_name()
                ),
            };
        }
    }
    CandidateOutcome::Clean {
        transport: McpSpecTransport::Stdio {
            command,
            args,
            env_refs,
        },
        exposure,
        enabled,
        env_keys_stripped: false,
    }
}

fn validate_adopted_http(
    name: &str,
    url: String,
    headers: BTreeMap<String, Option<String>>,
    exposure: Option<McpExposure>,
    enabled: bool,
    harness: HarnessId,
) -> CandidateOutcome {
    if contains_unsafe_manifest_text(&url) || url_has_embedded_credentials(&url) {
        return CandidateOutcome::Conflict {
            detail: format!(
                "MCP server '{name}' in {} has an HTTP URL with embedded credentials, query/fragment, or unsafe characters",
                harness.display_name()
            ),
            next_action: format!(
                "re-declare using a clean URL and env headers: `instep add mcp {name} --url https://... --header-env Authorization=MY_TOKEN`"
            ),
        };
    }
    let mut header_env_refs = BTreeMap::new();
    for (header, maybe_var) in headers {
        if contains_unsafe_manifest_text(&header) {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "MCP server '{name}' in {} has an unsafe header name",
                    harness.display_name()
                ),
                next_action: format!(
                    "re-declare with `instep add mcp {name} --url {url} --header-env <Header>=<ENV_VAR>`"
                ),
            };
        }
        let Some(env_var) = maybe_var else {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "MCP server '{name}' in {} has literal secret header '{header}' rather than an env-var reference",
                    harness.display_name()
                ),
                next_action: format!(
                    "remove the literal header entry from {}, export <ENV_VAR>, then run `instep add mcp {name} --url {url} --header-env {header}=<ENV_VAR>`",
                    harness.display_name()
                ),
            };
        };
        header_env_refs.insert(header, env_var);
    }
    CandidateOutcome::Clean {
        transport: McpSpecTransport::Http {
            url,
            header_env_refs,
        },
        exposure,
        enabled,
        env_keys_stripped: false,
    }
}

fn collect_standard_json_mcp(
    path: &Path,
    harness: HarnessId,
    allow_claude_json: bool,
    require_server_url: bool,
    out: &mut BTreeMap<String, Vec<ObservedCandidate>>,
    home: &Path,
) {
    if !allow_claude_json && check_manifest_mixed_state(path, home).is_err() {
        return;
    }
    if !matches!(check_path_safety(path, home), PathSafety::Clean { .. }) {
        return;
    }
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(_) => return,
    };
    let Ok(parsed) = serde_json::from_reader::<_, StreamingStandardMcpRoot>(BufReader::new(file))
    else {
        return;
    };
    let norm_path = normalize_home_path(path, home);
    for (name, srv) in parsed.mcp_servers {
        let outcome = classify_standard_server(&name, srv, harness, require_server_url);
        out.entry(name).or_default().push(ObservedCandidate {
            harness,
            path: norm_path.clone(),
            outcome,
        });
    }
}

fn collect_jsonc_standard_mcp(
    path: &Path,
    harness: HarnessId,
    amp_key: bool,
    out: &mut BTreeMap<String, Vec<ObservedCandidate>>,
    home: &Path,
) {
    if check_manifest_mixed_state(path, home).is_err() {
        return;
    }
    let SafeRead::Ok(raw) = safe_read_to_string(path, home) else {
        return;
    };
    let opts = jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..jsonc_parser::ParseOptions::default()
    };
    let Ok(val) = jsonc_parser::parse_to_serde_value::<serde_json::Value>(&raw, &opts) else {
        return;
    };
    let norm_path = normalize_home_path(path, home);
    if amp_key
        && val.get("amp.mcpServers").is_none()
        && let Some(legacy) = val.get("mcpServers").and_then(serde_json::Value::as_object)
    {
        for name in legacy.keys() {
            out.entry(name.clone())
                .or_default()
                .push(ObservedCandidate {
                    harness,
                    path: norm_path.clone(),
                    outcome: CandidateOutcome::Conflict {
                        detail: format!(
                            "Amp MCP server '{name}' uses top-level `mcpServers` instead of `amp.mcpServers`"
                        ),
                        next_action: format!(
                            "move '{name}' under `amp.mcpServers` in {norm_path} before adopting"
                        ),
                    },
                });
        }
        return;
    }
    let servers_val = if amp_key {
        val.get("amp.mcpServers")
    } else {
        val.get("mcpServers")
    };
    let Some(servers_obj) = servers_val.and_then(serde_json::Value::as_object) else {
        return;
    };
    for (name, entry_val) in servers_obj {
        let outcome = serde_json::from_value::<StreamingStandardServer>(entry_val.clone())
            .map_or_else(
                |_| CandidateOutcome::Conflict {
                    detail: format!(
                        "MCP server '{name}' in {} has non-standard JSON fields",
                        harness.display_name()
                    ),
                    next_action: format!(
                        "declare [mcp.{name}] explicitly with `instep add mcp {name}`"
                    ),
                },
                |srv| classify_standard_server(name, srv, harness, false),
            );
        out.entry(name.clone())
            .or_default()
            .push(ObservedCandidate {
                harness,
                path: norm_path.clone(),
                outcome,
            });
    }
}

fn collect_amp_mcp(home: &Path, out: &mut BTreeMap<String, Vec<ObservedCandidate>>) {
    for filename in ["settings.json", "settings.jsonc"] {
        let path = home.join(".config").join("amp").join(filename);
        if matches!(check_path_safety(&path, home), PathSafety::Clean { .. }) {
            collect_jsonc_standard_mcp(&path, HarnessId::Amp, true, out, home);
            return;
        }
    }
}

#[derive(Debug, Deserialize)]
struct StreamingT3Root {
    #[serde(rename = "mcpServers", default)]
    mcp_servers: BTreeMap<String, StreamingStandardServer>,
}

fn collect_t3_mcp(path: &Path, out: &mut BTreeMap<String, Vec<ObservedCandidate>>, home: &Path) {
    if check_manifest_mixed_state(path, home).is_err() {
        return;
    }
    if !matches!(check_path_safety(path, home), PathSafety::Clean { .. }) {
        return;
    }
    let Ok(file) = File::open(path) else {
        return;
    };
    let Ok(parsed) = serde_json::from_reader::<_, StreamingT3Root>(BufReader::new(file)) else {
        return;
    };
    let norm_path = normalize_home_path(path, home);
    for (name, srv) in parsed.mcp_servers {
        let outcome = classify_standard_server(&name, srv, HarnessId::T3Code, false);
        out.entry(name).or_default().push(ObservedCandidate {
            harness: HarnessId::T3Code,
            path: norm_path.clone(),
            outcome,
        });
    }
}

#[derive(Debug, Deserialize)]
struct OpenCodeAdoptRoot {
    mcp: Option<OpenCodeAdoptMcp>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OpenCodeAdoptMcp {
    V2 {
        servers: BTreeMap<String, OpenCodeAdoptServer>,
    },
    Legacy(BTreeMap<String, OpenCodeAdoptServer>),
}

#[derive(Debug, Default)]
struct OpenCodeAdoptServer {
    kind: Option<String>,
    command: Option<Vec<String>>,
    environment: Option<SafeOpenCodeEnvMap>,
    url: Option<String>,
    headers: Option<SafeOpenCodeHeadersMap>,
    enabled: Option<bool>,
    extra_keys: Vec<String>,
}

impl<'de> Deserialize<'de> for OpenCodeAdoptServer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OcVisitor;
        impl<'de> Visitor<'de> for OcVisitor {
            type Value = OpenCodeAdoptServer;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("OpenCode MCP server object")
            }
            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut srv = OpenCodeAdoptServer::default();
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "type" => srv.kind = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "command" => srv.command = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "environment" => {
                            srv.environment = next_non_null(&mut map, k, &mut srv.extra_keys)?;
                        }
                        "url" => srv.url = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "headers" => srv.headers = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        "enabled" => srv.enabled = next_non_null(&mut map, k, &mut srv.extra_keys)?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                            srv.extra_keys.push(k);
                        }
                    }
                }
                Ok(srv)
            }
        }
        deserializer.deserialize_map(OcVisitor)
    }
}

fn collect_opencode_mcp(home: &Path, out: &mut BTreeMap<String, Vec<ObservedCandidate>>) {
    let opts = jsonc_parser::ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..jsonc_parser::ParseOptions::default()
    };
    for filename in ["opencode.json", "opencode.jsonc"] {
        let path = home.join(".config").join("opencode").join(filename);
        if check_manifest_mixed_state(&path, home).is_err() {
            return;
        }
        let SafeRead::Ok(raw) = safe_read_to_string(&path, home) else {
            continue;
        };
        let Ok(val) = jsonc_parser::parse_to_serde_value::<serde_json::Value>(&raw, &opts) else {
            return;
        };
        let Ok(parsed) = serde_json::from_value::<OpenCodeAdoptRoot>(val) else {
            return;
        };
        let Some(mcp) = parsed.mcp else {
            return;
        };
        let norm_path = normalize_home_path(&path, home);
        match mcp {
            OpenCodeAdoptMcp::V2 { servers } => {
                for (name, srv) in servers {
                    let outcome = classify_opencode_server(&name, srv);
                    out.entry(name).or_default().push(ObservedCandidate {
                        harness: HarnessId::OpenCode,
                        path: norm_path.clone(),
                        outcome,
                    });
                }
            }
            OpenCodeAdoptMcp::Legacy(servers) => {
                for name in servers.into_keys() {
                    out.entry(name.clone()).or_default().push(ObservedCandidate {
                        harness: HarnessId::OpenCode,
                        path: norm_path.clone(),
                        outcome: CandidateOutcome::Conflict {
                            detail: format!(
                                "OpenCode MCP server '{name}' uses legacy `mcp.{name}` layout rather than `mcp.servers.{name}`"
                            ),
                            next_action: format!(
                                "migrate '{name}' under `mcp.servers` in {norm_path} before adopting"
                            ),
                        },
                    });
                }
            }
        }
        return;
    }
}

fn classify_opencode_server(name: &str, srv: OpenCodeAdoptServer) -> CandidateOutcome {
    if let Some(first_extra) = srv.extra_keys.first() {
        return CandidateOutcome::Conflict {
            detail: format!(
                "OpenCode MCP server '{name}' has custom field '{first_extra}' that cannot be represented losslessly"
            ),
            next_action: format!("declare [mcp.{name}] explicitly with `instep add mcp {name}`"),
        };
    }
    let enabled = srv.enabled.unwrap_or(true);
    match srv.kind.as_deref() {
        Some("local") => {
            let Some(parts) = srv.command else {
                return CandidateOutcome::Conflict {
                    detail: format!("OpenCode local MCP server '{name}' is missing command"),
                    next_action: format!("declare [mcp.{name}] explicitly"),
                };
            };
            let Some((command, args)) = parts.split_first() else {
                return CandidateOutcome::Conflict {
                    detail: format!("OpenCode local MCP server '{name}' has empty command"),
                    next_action: format!("declare [mcp.{name}] explicitly"),
                };
            };
            validate_adopted_stdio(
                name,
                command.clone(),
                args.to_vec(),
                srv.environment.map(|m| m.0),
                None,
                enabled,
                HarnessId::OpenCode,
            )
        }
        Some("remote") => {
            let Some(url) = srv.url else {
                return CandidateOutcome::Conflict {
                    detail: format!("OpenCode remote MCP server '{name}' is missing url"),
                    next_action: format!("declare [mcp.{name}] explicitly"),
                };
            };
            validate_adopted_http(
                name,
                url,
                srv.headers.map_or_default(|m| m.0),
                None,
                enabled,
                HarnessId::OpenCode,
            )
        }
        _ => CandidateOutcome::Conflict {
            detail: format!("OpenCode MCP server '{name}' has unknown or missing transport type"),
            next_action: format!("declare [mcp.{name}] explicitly with `instep add mcp {name}`"),
        },
    }
}

fn collect_toml_mcp(
    path: &Path,
    harness: HarnessId,
    out: &mut BTreeMap<String, Vec<ObservedCandidate>>,
    home: &Path,
) {
    if check_manifest_mixed_state(path, home).is_err() {
        return;
    }
    let SafeRead::Ok(raw) = safe_read_to_string(path, home) else {
        return;
    };
    let Ok(doc) = raw.parse::<DocumentMut>() else {
        return;
    };
    let Some(table) = doc.get("mcp_servers").and_then(Item::as_table) else {
        return;
    };
    let norm_path = normalize_home_path(path, home);
    for (name, item) in table {
        let Some(sub) = item.as_table() else {
            continue;
        };
        let outcome = classify_toml_server(name, sub, harness);
        out.entry(name.to_owned())
            .or_default()
            .push(ObservedCandidate {
                harness,
                path: norm_path.clone(),
                outcome,
            });
    }
}

fn toml_string_vec(item: Option<&Item>) -> Option<Vec<String>> {
    let arr = item?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        out.push(elem.as_str()?.to_owned());
    }
    Some(out)
}

fn toml_table_keys(item: Option<&Item>) -> Option<Vec<String>> {
    let item = item?;
    if let Some(tbl) = item.as_table() {
        return Some(tbl.iter().map(|(k, _)| k.to_owned()).collect());
    }
    if let Some(inline) = item.as_inline_table() {
        return Some(inline.iter().map(|(k, _)| k.to_owned()).collect());
    }
    None
}

fn classify_toml_server(name: &str, sub: &Table, harness: HarnessId) -> CandidateOutcome {
    let enabled = sub.get("enabled").and_then(Item::as_bool).unwrap_or(true);
    if sub.contains_key("command") && !sub.contains_key("url") {
        return classify_toml_stdio_server(name, sub, harness, enabled);
    }
    if sub.contains_key("url") && !sub.contains_key("command") {
        return classify_toml_http_server(name, sub, harness, enabled);
    }
    CandidateOutcome::Conflict {
        detail: format!(
            "TOML MCP server '{name}' in {} does not match stdio or HTTP transport shape",
            harness.display_name()
        ),
        next_action: format!("declare [mcp.{name}] explicitly with `instep add mcp {name}`"),
    }
}

fn classify_toml_stdio_server(
    name: &str,
    sub: &Table,
    harness: HarnessId,
    enabled: bool,
) -> CandidateOutcome {
    for (k, _) in sub {
        if !matches!(k, "command" | "args" | "env_vars" | "env" | "enabled") {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "TOML MCP server '{name}' in {} has custom field '{k}' that cannot be represented losslessly",
                    harness.display_name()
                ),
                next_action: format!(
                    "declare [mcp.{name}] explicitly with `instep add mcp {name}`"
                ),
            };
        }
    }
    let Some(command) = sub.get("command").and_then(Item::as_str) else {
        return CandidateOutcome::Conflict {
            detail: format!(
                "TOML MCP server '{name}' in {} has non-string command",
                harness.display_name()
            ),
            next_action: format!("declare [mcp.{name}] explicitly"),
        };
    };
    let args = match sub.get("args") {
        None => Vec::new(),
        Some(item) => match toml_string_vec(Some(item)) {
            Some(v) => v,
            None => {
                return CandidateOutcome::Conflict {
                    detail: format!(
                        "TOML MCP server '{name}' in {} has non-string args",
                        harness.display_name()
                    ),
                    next_action: format!("declare [mcp.{name}] explicitly"),
                };
            }
        },
    };
    let mut keys = Vec::new();
    if let Some(vars_item) = sub.get("env_vars") {
        let Some(vars) = toml_string_vec(Some(vars_item)) else {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "TOML MCP server '{name}' in {} has invalid env_vars",
                    harness.display_name()
                ),
                next_action: format!("declare [mcp.{name}] explicitly"),
            };
        };
        keys.extend(vars);
    }
    let has_inline_env = sub.contains_key("env");
    if let Some(inline_keys) = toml_table_keys(sub.get("env")) {
        keys.extend(inline_keys);
    } else if has_inline_env {
        return CandidateOutcome::Conflict {
            detail: format!(
                "TOML MCP server '{name}' in {} has non-table env",
                harness.display_name()
            ),
            next_action: format!("declare [mcp.{name}] explicitly"),
        };
    }
    validate_adopted_stdio(
        name,
        command.to_owned(),
        args,
        if keys.is_empty() && !has_inline_env {
            None
        } else {
            Some(SafeEnvMap {
                keys,
                has_literal_values: has_inline_env,
            })
        },
        None,
        enabled,
        harness,
    )
}

fn classify_toml_http_server(
    name: &str,
    sub: &Table,
    harness: HarnessId,
    enabled: bool,
) -> CandidateOutcome {
    let Some(url) = sub.get("url").and_then(Item::as_str) else {
        return CandidateOutcome::Conflict {
            detail: format!(
                "TOML MCP server '{name}' in {} has non-string url",
                harness.display_name()
            ),
            next_action: format!("declare [mcp.{name}] explicitly"),
        };
    };
    // Validate the URL before referencing it in any conflict message so embedded credentials,
    // query tokens, or fragments are never echoed into reports or hints.
    if contains_unsafe_manifest_text(url) || url_has_embedded_credentials(url) {
        return CandidateOutcome::Conflict {
            detail: format!(
                "TOML MCP server '{name}' in {} has an HTTP URL with embedded credentials, query/fragment, or unsafe characters",
                harness.display_name()
            ),
            next_action: format!(
                "remove the credential-bearing entry from {}, then run `instep add mcp {name} --url https://... --header-env Authorization=MY_TOKEN`",
                harness.display_name()
            ),
        };
    }
    if sub.contains_key("http_headers") {
        return CandidateOutcome::Conflict {
            detail: format!(
                "TOML MCP server '{name}' in {} uses literal http_headers rather than env_http_headers",
                harness.display_name()
            ),
            next_action: format!(
                "remove the literal http_headers entry from {}, export <ENV_VAR>, then run `instep add mcp {name} --url {url} --header-env <Header>=<ENV_VAR>`",
                harness.display_name()
            ),
        };
    }
    for (k, _) in sub {
        if !matches!(k, "url" | "env_http_headers" | "enabled") {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "TOML MCP server '{name}' in {} has custom field '{k}' that cannot be represented losslessly",
                    harness.display_name()
                ),
                next_action: format!(
                    "declare [mcp.{name}] explicitly with `instep add mcp {name}`"
                ),
            };
        }
    }
    let mut headers = BTreeMap::new();
    if let Some(eh_item) = sub.get("env_http_headers") {
        let pairs: Option<Vec<(String, String)>> = if let Some(tbl) = eh_item.as_table() {
            tbl.iter()
                .map(|(k, v)| Some((k.to_owned(), v.as_str()?.to_owned())))
                .collect()
        } else if let Some(inline) = eh_item.as_inline_table() {
            inline
                .iter()
                .map(|(k, v)| Some((k.to_owned(), v.as_str()?.to_owned())))
                .collect()
        } else {
            None
        };
        let Some(pairs) = pairs else {
            return CandidateOutcome::Conflict {
                detail: format!(
                    "TOML MCP server '{name}' in {} has invalid env_http_headers",
                    harness.display_name()
                ),
                next_action: format!("declare [mcp.{name}] explicitly"),
            };
        };
        for (h, var) in pairs {
            let valid = is_valid_env_var_name(&var).then_some(var);
            headers.insert(h, valid);
        }
    }
    validate_adopted_http(name, url.to_owned(), headers, None, enabled, harness)
}
