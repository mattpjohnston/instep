//! Comment-preserving `toml_edit` mutations for `profile.toml` and `local.toml`.
//!
//! All functions return rendered TOML text preserving existing comments, formatting, and
//! unrelated sections. Callers should parse and layer-validate the returned TOML before
//! atomically writing it to disk.

use std::collections::BTreeMap;

use instep_core::{
    HarnessId, MANIFEST_SCHEMA_V1, McpExposure, McpSpecTransport, ProjectionMode, SkillOrigin,
};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value as TomlValue};

use crate::EditError;
use crate::structural::validate_mcp_transport_env_refs;

/// Resource kind supported by `instep remove`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovableResourceKind {
    Skill,
    Mcp,
    File,
    Agent,
}

/// Parameters for creating or updating one `[[skills]]` block in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillManifestEdit {
    pub id: String,
    pub source: SkillOrigin,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub rename: BTreeMap<String, String>,
    pub harnesses: Vec<HarnessId>,
    pub target: Option<String>,
    pub local_only: bool,
}

/// Parameters for creating or updating one `[mcp.<name>]` table in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpManifestEdit {
    pub name: String,
    pub transport: McpSpecTransport,
    pub harnesses: Vec<HarnessId>,
    pub exposure: Option<McpExposure>,
    pub enabled: bool,
    pub local_only: bool,
}

/// Parameters for creating or updating one `[[files]]` block in a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifestEdit {
    pub id: String,
    pub source: String,
    pub target: String,
    pub mode: ProjectionMode,
    pub os_filter: Vec<String>,
    pub local_only: bool,
}

fn ensure_trailing_newline(mut text: String) -> String {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

fn parse_or_init_manifest(
    raw: Option<&str>,
    is_local_file: bool,
) -> Result<DocumentMut, EditError> {
    if let Some(source) = raw
        && !source.trim().is_empty()
    {
        return source
            .parse::<DocumentMut>()
            .map_err(|err| EditError::Parse {
                format: "TOML",
                path: "<manifest>".to_owned(),
                detail: err.message().to_owned(),
            });
    }
    let mut doc = DocumentMut::new();
    doc.insert("schema", toml_edit::value(MANIFEST_SCHEMA_V1));
    if is_local_file {
        doc.insert("local_only", toml_edit::value(true));
    }
    Ok(doc)
}

fn toml_string_array(items: &[String]) -> Array {
    let mut arr = Array::new();
    for item in items {
        arr.push(item.as_str());
    }
    arr
}

fn toml_harness_array(harnesses: &[HarnessId]) -> Array {
    let mut arr = Array::new();
    for h in harnesses {
        arr.push(h.as_str());
    }
    arr
}

fn populate_skill_table(tbl: &mut Table, entry: &SkillManifestEdit) {
    tbl.insert("id", toml_edit::value(entry.id.as_str()));
    let mut src_inline = InlineTable::new();
    match &entry.source {
        SkillOrigin::Git {
            url,
            git_ref,
            subpath,
        } => {
            src_inline.insert("kind", TomlValue::from("git"));
            src_inline.insert("url", TomlValue::from(url.as_str()));
            src_inline.insert("ref", TomlValue::from(git_ref.as_str()));
            if let Some(sub) = subpath
                && !sub.is_empty()
                && sub != "."
            {
                src_inline.insert("subpath", TomlValue::from(sub.as_str()));
            }
        }
        SkillOrigin::Local { path } => {
            src_inline.insert("kind", TomlValue::from("local"));
            src_inline.insert("path", TomlValue::from(path.as_str()));
        }
    }
    tbl.insert("source", Item::Value(TomlValue::InlineTable(src_inline)));

    if entry.include.is_empty() {
        tbl.remove("include");
    } else {
        tbl.insert(
            "include",
            Item::Value(TomlValue::Array(toml_string_array(&entry.include))),
        );
    }
    if entry.exclude.is_empty() {
        tbl.remove("exclude");
    } else {
        tbl.insert(
            "exclude",
            Item::Value(TomlValue::Array(toml_string_array(&entry.exclude))),
        );
    }
    if entry.rename.is_empty() {
        tbl.remove("rename");
    } else {
        let mut ren = InlineTable::new();
        for (k, v) in &entry.rename {
            ren.insert(k, TomlValue::from(v.as_str()));
        }
        tbl.insert("rename", Item::Value(TomlValue::InlineTable(ren)));
    }
    if entry.harnesses.is_empty() {
        tbl.remove("harnesses");
    } else {
        tbl.insert(
            "harnesses",
            Item::Value(TomlValue::Array(toml_harness_array(&entry.harnesses))),
        );
    }
    if let Some(target) = &entry.target {
        tbl.insert("target", toml_edit::value(target.as_str()));
    } else {
        tbl.remove("target");
    }
    if entry.local_only {
        tbl.insert("local_only", toml_edit::value(true));
    } else {
        tbl.remove("local_only");
    }
}

/// Insert or update a `[[skills]]` entry by `id` while preserving comments and unrelated blocks.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`] if the manifest is malformed.
pub fn manifest_upsert_skill(
    raw: Option<&str>,
    entry: &SkillManifestEdit,
    is_local_file: bool,
) -> Result<String, EditError> {
    let mut doc = parse_or_init_manifest(raw, is_local_file)?;
    let arr_item = doc
        .entry("skills")
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
    let Some(arr) = arr_item.as_array_of_tables_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<manifest>".to_owned(),
            detail: "'skills' exists but is not an array of tables".to_owned(),
        });
    };

    let mut updated = false;
    for tbl in arr.iter_mut() {
        if tbl.get("id").and_then(Item::as_str) == Some(entry.id.as_str()) {
            populate_skill_table(tbl, entry);
            updated = true;
            break;
        }
    }

    if !updated {
        let mut tbl = Table::new();
        populate_skill_table(&mut tbl, entry);
        arr.push(tbl);
    }
    Ok(ensure_trailing_newline(doc.to_string()))
}

/// Update only `source.ref` on a git `[[skills]]` block matching `skill_id`, preserving all
/// comments and sibling fields verbatim. Returns `Ok(None)` when `skill_id` is absent or already
/// pinned to `new_ref`.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`] on malformed TOML.
pub fn manifest_update_skill_ref(
    raw: &str,
    skill_id: &str,
    new_ref: &str,
) -> Result<Option<String>, EditError> {
    let mut doc = raw.parse::<DocumentMut>().map_err(|err| EditError::Parse {
        format: "TOML",
        path: "<manifest>".to_owned(),
        detail: err.message().to_owned(),
    })?;
    let Some(skills_item) = doc.get_mut("skills") else {
        return Ok(None);
    };
    let Some(arr) = skills_item.as_array_of_tables_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<manifest>".to_owned(),
            detail: "'skills' exists but is not an array of tables".to_owned(),
        });
    };

    let mut updated = false;
    for tbl in arr.iter_mut() {
        if tbl.get("id").and_then(Item::as_str) != Some(skill_id) {
            continue;
        }
        let Some(src_item) = tbl.get_mut("source") else {
            return Err(EditError::InvalidDocument {
                format: "TOML",
                path: "<manifest>".to_owned(),
                detail: format!("skill '{skill_id}' is missing 'source'"),
            });
        };
        if let Some(inline) = src_item.as_inline_table_mut() {
            if inline.get("ref").and_then(TomlValue::as_str) == Some(new_ref) {
                return Ok(None);
            }
            inline.insert("ref", TomlValue::from(new_ref));
            updated = true;
            break;
        }
        if let Some(sub) = src_item.as_table_mut() {
            if sub.get("ref").and_then(Item::as_str) == Some(new_ref) {
                return Ok(None);
            }
            sub.insert("ref", toml_edit::value(new_ref));
            updated = true;
            break;
        }
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<manifest>".to_owned(),
            detail: format!("skill '{skill_id}' source is neither an inline table nor a table"),
        });
    }

    if !updated {
        return Ok(None);
    }
    Ok(Some(ensure_trailing_newline(doc.to_string())))
}

/// Insert or update a secret-free `[mcp.<name>]` table while preserving comments and unrelated
/// sections.
///
/// # Errors
///
/// Rejects inline credentials or non-env-ref headers via [`validate_mcp_transport_env_refs`],
/// and returns [`EditError::Parse`] or [`EditError::InvalidDocument`] on malformed TOML.
pub fn manifest_upsert_mcp(
    raw: Option<&str>,
    entry: &McpManifestEdit,
    is_local_file: bool,
) -> Result<String, EditError> {
    validate_mcp_transport_env_refs(&entry.transport)?;
    let mut doc = parse_or_init_manifest(raw, is_local_file)?;

    let mcp_item = doc.entry("mcp").or_insert_with(|| {
        let mut t = Table::new();
        t.set_implicit(true);
        Item::Table(t)
    });
    let Some(mcp_tbl) = mcp_item.as_table_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<manifest>".to_owned(),
            detail: "'mcp' exists but is not a table".to_owned(),
        });
    };

    let srv_item = mcp_tbl
        .entry(&entry.name)
        .or_insert_with(|| Item::Table(Table::new()));
    let Some(srv_tbl) = srv_item.as_table_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<manifest>".to_owned(),
            detail: format!("'mcp.{}' exists but is not a table", entry.name),
        });
    };

    if entry.harnesses.is_empty() {
        srv_tbl.remove("harnesses");
    } else {
        srv_tbl.insert(
            "harnesses",
            Item::Value(TomlValue::Array(toml_harness_array(&entry.harnesses))),
        );
    }
    if let Some(exp) = entry.exposure {
        let label = match exp {
            McpExposure::Direct => "direct",
            McpExposure::Deferred => "deferred",
            McpExposure::Codemode => "codemode",
            McpExposure::Unknown => "unknown",
        };
        srv_tbl.insert("exposure", toml_edit::value(label));
    } else {
        srv_tbl.remove("exposure");
    }
    if entry.enabled {
        srv_tbl.remove("enabled");
    } else {
        srv_tbl.insert("enabled", toml_edit::value(false));
    }
    if entry.local_only {
        srv_tbl.insert("local_only", toml_edit::value(true));
    } else {
        srv_tbl.remove("local_only");
    }

    let mut transport_tbl = Table::new();
    match &entry.transport {
        McpSpecTransport::Http {
            url,
            header_env_refs,
        } => {
            transport_tbl.insert("kind", toml_edit::value("http"));
            transport_tbl.insert("url", toml_edit::value(url.as_str()));
            if !header_env_refs.is_empty() {
                let mut hdrs = InlineTable::new();
                for (h, var) in header_env_refs {
                    hdrs.insert(h, TomlValue::from(var.as_str()));
                }
                transport_tbl.insert("header_env_refs", Item::Value(TomlValue::InlineTable(hdrs)));
            }
        }
        McpSpecTransport::Stdio {
            command,
            args,
            env_refs,
        } => {
            transport_tbl.insert("kind", toml_edit::value("stdio"));
            transport_tbl.insert("command", toml_edit::value(command.as_str()));
            if !args.is_empty() {
                transport_tbl.insert(
                    "args",
                    Item::Value(TomlValue::Array(toml_string_array(args))),
                );
            }
            if !env_refs.is_empty() {
                transport_tbl.insert(
                    "env_refs",
                    Item::Value(TomlValue::Array(toml_string_array(env_refs))),
                );
            }
        }
    }
    srv_tbl.insert("transport", Item::Table(transport_tbl));

    Ok(ensure_trailing_newline(doc.to_string()))
}

fn populate_file_table(tbl: &mut Table, entry: &FileManifestEdit) {
    tbl.insert("id", toml_edit::value(entry.id.as_str()));
    tbl.insert("source", toml_edit::value(entry.source.as_str()));
    tbl.insert("target", toml_edit::value(entry.target.as_str()));
    tbl.insert("mode", toml_edit::value(entry.mode.as_str()));
    if entry.os_filter.is_empty() {
        tbl.remove("when");
    } else {
        let mut when_inline = InlineTable::new();
        when_inline.insert("os", TomlValue::Array(toml_string_array(&entry.os_filter)));
        tbl.insert("when", Item::Value(TomlValue::InlineTable(when_inline)));
    }
    if entry.local_only {
        tbl.insert("local_only", toml_edit::value(true));
    } else {
        tbl.remove("local_only");
    }
}

/// Insert or update a `[[files]]` block by `id` while preserving comments and unrelated blocks.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`] on malformed TOML.
pub fn manifest_upsert_file(
    raw: Option<&str>,
    entry: &FileManifestEdit,
    is_local_file: bool,
) -> Result<String, EditError> {
    let mut doc = parse_or_init_manifest(raw, is_local_file)?;
    let arr_item = doc
        .entry("files")
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
    let Some(arr) = arr_item.as_array_of_tables_mut() else {
        return Err(EditError::InvalidDocument {
            format: "TOML",
            path: "<manifest>".to_owned(),
            detail: "'files' exists but is not an array of tables".to_owned(),
        });
    };

    let mut updated = false;
    for tbl in arr.iter_mut() {
        if tbl.get("id").and_then(Item::as_str) == Some(entry.id.as_str()) {
            populate_file_table(tbl, entry);
            updated = true;
            break;
        }
    }

    if !updated {
        let mut tbl = Table::new();
        populate_file_table(&mut tbl, entry);
        arr.push(tbl);
    }
    Ok(ensure_trailing_newline(doc.to_string()))
}

/// Remove a declared `skill`, `mcp`, `file`, or `agent` entry by `id` while preserving comments
/// and all unrelated manifest declarations. Returns `Ok(None)` if `id` is not present.
///
/// # Errors
///
/// Returns [`EditError::Parse`] or [`EditError::InvalidDocument`] on malformed TOML.
pub fn manifest_remove_resource(
    raw: &str,
    kind: RemovableResourceKind,
    id: &str,
) -> Result<Option<String>, EditError> {
    let mut doc = raw.parse::<DocumentMut>().map_err(|err| EditError::Parse {
        format: "TOML",
        path: "<manifest>".to_owned(),
        detail: err.message().to_owned(),
    })?;

    match kind {
        RemovableResourceKind::Skill | RemovableResourceKind::File => {
            let section = if kind == RemovableResourceKind::Skill {
                "skills"
            } else {
                "files"
            };
            let remove_empty = {
                let Some(item) = doc.get_mut(section) else {
                    return Ok(None);
                };
                let Some(arr) = item.as_array_of_tables_mut() else {
                    return Err(EditError::InvalidDocument {
                        format: "TOML",
                        path: "<manifest>".to_owned(),
                        detail: format!("'{section}' exists but is not an array of tables"),
                    });
                };
                let before = arr.len();
                arr.retain(|tbl| tbl.get("id").and_then(Item::as_str) != Some(id));
                if arr.len() == before {
                    return Ok(None);
                }
                arr.is_empty()
            };
            if remove_empty {
                doc.remove(section);
            }
            Ok(Some(ensure_trailing_newline(doc.to_string())))
        }
        RemovableResourceKind::Mcp | RemovableResourceKind::Agent => {
            let section = if kind == RemovableResourceKind::Mcp {
                "mcp"
            } else {
                "agents"
            };
            let remove_empty = {
                let Some(item) = doc.get_mut(section) else {
                    return Ok(None);
                };
                let Some(tbl) = item.as_table_mut() else {
                    return Err(EditError::InvalidDocument {
                        format: "TOML",
                        path: "<manifest>".to_owned(),
                        detail: format!("'{section}' exists but is not a table"),
                    });
                };
                if tbl.remove(id).is_none() {
                    return Ok(None);
                }
                let empty = tbl.is_empty();
                if empty {
                    tbl.set_implicit(true);
                }
                empty
            };
            if remove_empty {
                doc.remove(section);
            }
            Ok(Some(ensure_trailing_newline(doc.to_string())))
        }
    }
}
