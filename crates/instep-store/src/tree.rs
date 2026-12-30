use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::signals::{Evidence, Patterns};
use crate::{StoreError, walk};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileSummary {
    pub size: u64,
    pub sha256: String,
    pub is_script: bool,
    #[serde(flatten)]
    pub payload: PayloadFlags,
}

/// Independent characteristics which can introduce a SEC-002 payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PayloadFlags {
    pub is_binary: bool,
    pub is_archive: bool,
    pub is_node_modules: bool,
}

impl std::ops::Deref for FileSummary {
    type Target = PayloadFlags;

    fn deref(&self) -> &Self::Target {
        &self.payload
    }
}

impl PayloadFlags {
    pub(super) fn introduced(self, previous: Option<Self>) -> Option<&'static str> {
        if self.is_binary && !previous.is_some_and(|f| f.is_binary) {
            Some("The file now contains binary data.")
        } else if self.is_archive && previous.is_none() {
            Some("The update adds an archive.")
        } else if self.is_node_modules && previous.is_none() {
            Some("The update adds a file under node_modules/.")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillTreeSnapshot {
    pub tree_digest: String,
    pub disable_model_invocation: bool,
    pub allowed_tools: BTreeSet<String>,
    pub description_bytes: u64,
    pub scripts: BTreeMap<String, String>,
    pub files: BTreeMap<String, FileSummary>,
}

#[derive(Default)]
pub(super) struct Inspection {
    pub(super) snapshot: SkillTreeSnapshot,
    pub(super) evidence: BTreeMap<String, Evidence>,
    pub(super) frontmatter_hooks_digest: Option<String>,
}

/// Hash a confined tree in UTF-8 path order. Only regular files enter the digest.
///
/// # Errors
/// Returns an error on unsafe entries, unreadable files or malformed frontmatter.
pub fn hash_skill_tree(root: &Path) -> Result<SkillTreeSnapshot, StoreError> {
    Ok(inspect(root, None)?.snapshot)
}

pub(super) fn inspect(root: &Path, patterns: Option<&Patterns>) -> Result<Inspection, StoreError> {
    let mut tree = Sha256::new();
    let mut result = Inspection::default();
    walk::visit(root, |path, file| {
        let mut evidence = Evidence::for_path(path);
        let mut header = (path == "SKILL.md").then(String::new);
        let mut pending = String::new();
        let mut first_line = true;
        if let Some(patterns) = patterns {
            evidence.observe_hidden(patterns, path);
        }
        let summary = read_file(file, path, &mut tree, |text, complete, eof| {
            if header.is_none() && patterns.is_none() {
                return Ok(());
            }
            pending.push_str(text);
            if !complete {
                return Ok(());
            }
            let raw_line = pending.as_str();
            let line = if first_line {
                first_line = false;
                raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
            } else {
                raw_line
            };
            if let Some(patterns) = patterns {
                evidence.observe(patterns, line, eof);
            }
            if let Some(yaml) = &mut header {
                let marker = line.trim_end() == "---";
                if yaml.is_empty() && !marker {
                    header = None;
                } else if !yaml.is_empty() && marker {
                    result.frontmatter_hooks_digest = parse_header(yaml, &mut result.snapshot)?;
                    header = None;
                } else {
                    yaml.push_str(line);
                }
            }
            pending.clear();
            Ok(())
        })?;
        if !evidence.is_empty() {
            result.evidence.insert(path.to_owned(), evidence);
        }
        if summary.is_script {
            result
                .snapshot
                .scripts
                .insert(path.to_owned(), summary.sha256.clone());
        }
        result.snapshot.files.insert(path.to_owned(), summary);
        Ok(())
    })?;
    result.snapshot.tree_digest = format!("agent-tree-v1:sha256:{:x}", tree.finalize());
    Ok(result)
}

fn read_file(
    file: File,
    path: &str,
    tree: &mut Sha256,
    mut observe: impl FnMut(&str, bool, bool) -> Result<(), StoreError>,
) -> Result<FileSummary, StoreError> {
    const BLOCK: u64 = 64 * 1024;
    let error = |e| walk::io_error(Path::new(path), e);
    let metadata = file.metadata().map_err(error)?;
    let size = metadata.len();
    let mut reader = BufReader::new(file);
    let prefix = reader.fill_buf().map_err(error)?;
    let lower_path = path.to_ascii_lowercase();
    let is_script =
        lower_path.starts_with("scripts/") || prefix.starts_with(b"#!") || executable(&metadata);
    let mut is_binary = binary_magic(prefix);
    let mut hash = Sha256::new();
    tree.update(format!("F\0{path}\0{size}\0"));

    // Keep at most three incomplete UTF-8 bytes between blocks. Only the
    // frontmatter parser and diff patterns need to assemble full text lines.
    let mut block = Vec::new();
    let mut total = 0;
    loop {
        let start = block.len();
        let count = reader
            .by_ref()
            .take(BLOCK)
            .read_until(b'\n', &mut block)
            .map_err(error)?;
        if count == 0 {
            break;
        }
        let bytes = block
            .get(start..)
            .ok_or_else(|| error(io::ErrorKind::InvalidData.into()))?;
        tree.update(bytes);
        hash.update(bytes);
        total += count as u64;
        is_binary |= bytes.contains(&0);
        let eof = total >= size;
        let complete = block.ends_with(b"\n") || eof;
        if !is_binary && let Some(text) = utf8_prefix(&block, complete) {
            observe(text, complete, eof)?;
            let consumed = text.len();
            block.drain(..consumed);
        } else {
            is_binary = true;
            block.clear();
        }
    }
    if total != size {
        return Err(error(io::Error::other(
            "file size changed during inspection",
        )));
    }
    tree.update(b"\n");
    let lower = path.to_ascii_lowercase();
    Ok(FileSummary {
        size,
        sha256: format!("{:x}", hash.finalize()),
        is_script,
        payload: PayloadFlags {
            is_binary,
            is_archive: [".zip", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".7z", ".rar"]
                .iter()
                .any(|ext| lower.ends_with(ext)),
            is_node_modules: lower.split('/').rev().skip(1).any(|s| s == "node_modules"),
        },
    })
}

fn utf8_prefix(block: &[u8], complete: bool) -> Option<&str> {
    match std::str::from_utf8(block) {
        Ok(text) => Some(text),
        Err(err) if !complete && err.error_len().is_none() => {
            std::str::from_utf8(block.get(..err.valid_up_to())?).ok()
        }
        Err(_) => None,
    }
}

fn binary_magic(prefix: &[u8]) -> bool {
    prefix.starts_with(b"MZ")
        || matches!(
            prefix.get(..4),
            Some(
                b"\x7fELF"
                    | b"\xfe\xed\xfa\xce"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xca\xfe\xba\xbe"
                    | b"\xbe\xba\xfe\xca"
                    | b"\xca\xfe\xba\xbf"
                    | b"\xbf\xba\xfe\xca"
            )
        )
}

#[cfg(unix)]
fn executable(metadata: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_: &Metadata) -> bool {
    false
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Header {
    disable_model_invocation: Option<String>,
    allowed_tools: Option<Tools>,
    description: Option<String>,
    hooks: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Tools {
    List(Vec<String>),
    Scalar(String),
}

fn split_tools_top_level(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth: usize = 0;

    for ch in input.chars() {
        match ch {
            '(' => {
                depth = depth.saturating_add(1);
                current.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            c if depth == 0 && (c.is_whitespace() || c == ',') => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
                current.clear();
            }
            c => current.push(c),
        }
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        out.push(trimmed.to_owned());
    }
    out
}

fn parse_header(
    yaml: &str,
    snapshot: &mut SkillTreeSnapshot,
) -> Result<Option<String>, StoreError> {
    let header: Option<Header> =
        serde_saphyr::from_str(yaml).map_err(|_| StoreError::InvalidFrontmatter)?;
    let Some(header) = header else {
        return Ok(None);
    };
    snapshot.disable_model_invocation = header
        .disable_model_invocation
        .is_some_and(|value| value.eq_ignore_ascii_case("true"));
    snapshot.description_bytes = header.description.map_or(0, |text| text.len() as u64);
    match header.allowed_tools {
        Some(Tools::List(list)) => {
            for item in list {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    snapshot.allowed_tools.insert(trimmed.to_owned());
                }
            }
        }
        Some(Tools::Scalar(value)) => {
            snapshot.allowed_tools.extend(split_tools_top_level(&value));
        }
        None => {}
    }
    let hooks_digest = match header.hooks {
        Some(val) if !val.is_null() => {
            let bytes = serde_json::to_vec(&val).map_err(|_| StoreError::InvalidFrontmatter)?;
            Some(format!("{:x}", Sha256::digest(bytes)))
        }
        _ => None,
    };
    Ok(hooks_digest)
}
