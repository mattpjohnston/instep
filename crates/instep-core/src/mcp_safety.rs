//! Pure, secret-free MCP transport validation helpers shared by discovery,
//! adoption, manifest editing, and WAL execution.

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

/// Returns `true` when an MCP HTTP(S) URL embeds credentials, query parameters, fragments,
/// whitespace, control characters, or uses a non-HTTP(S) scheme.
#[must_use]
pub fn url_has_embedded_credentials(url: &str) -> bool {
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

/// Extract `VAR` from `${VAR}` when `VAR` is a valid POSIX env var identifier.
#[must_use]
pub fn extract_dollar_env_ref(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("${")?.strip_suffix('}')?;
    is_valid_env_var_name(inner).then_some(inner)
}

/// Extract `VAR` from `{env:VAR}` when `VAR` is a valid POSIX env var identifier.
#[must_use]
pub fn extract_opencode_env_ref(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix("{env:")?.strip_suffix('}')?;
    is_valid_env_var_name(inner).then_some(inner)
}

/// Normalize a raw env-var reference (`VAR`, `${VAR}`, or `{env:VAR}`) to its bare POSIX identifier.
#[must_use]
pub fn normalize_env_ref_name(raw: &str) -> Option<&str> {
    if is_valid_env_var_name(raw) {
        Some(raw)
    } else if let Some(inner) = extract_dollar_env_ref(raw) {
        Some(inner)
    } else {
        extract_opencode_env_ref(raw)
    }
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

/// Returns `true` when an individual CLI argument appears to embed credentials, tokens, or
/// literal auth headers rather than an env-var reference.
#[must_use]
pub fn looks_like_inline_secret_value(arg: &str) -> bool {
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

/// Returns `true` when a stdio MCP `args` list embeds literal credentials, tokens, or header values.
#[must_use]
pub fn stdio_args_contain_secret_like_value(args: &[String]) -> bool {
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
