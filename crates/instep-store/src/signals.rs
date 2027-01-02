//! Compare occurrences, not whole-file flags. A second match in a file with an
//! existing warning still matters. Reports never contain the matched commands.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::{Match, Regex};
use sha2::{Digest, Sha256};

use crate::SecurityRule;

/// Marks that can enclose a path with spaces. Only the first three are matched in pairs.
const QUOTES: [char; 6] = ['"', '\'', '`', '“', '”', '‘'];

pub(super) struct Patterns {
    text: [(SecurityRule, Regex); 3],
    credential: Regex,
    uses: [Regex; 4],
    name: Regex,
    spaced: Regex,
    reader: Regex,
    quoted: Regex,
    opens: Regex,
    closes: Regex,
    word: Regex,
    hidden: Regex,
    mcp: Regex,
    command: Regex,
    args_key: Regex,
    tokens_jsonc: Regex,
    tokens_plain: Regex,
}

impl Patterns {
    pub(super) fn get() -> Result<&'static Self, regex::Error> {
        static PATTERNS: LazyLock<Result<Patterns, regex::Error>> =
            LazyLock::new(Patterns::compile);
        PATTERNS.as_ref().map_err(Clone::clone)
    }

    fn compile() -> Result<Self, regex::Error> {
        let pipe = Regex::new(concat!(
            r"(?ix)\b(?:",
            r"(?:curl|wget)\b[^|;\n]*\|\s*(?:(?:/[\w./-]+/)?(?:sudo|env)(?:\s+(?:-[\w-]+(?:\s+[\w.-]+)?|[A-Za-z_]\w*=\S+))*\s+)*(?:/[\w./-]+/)?(?:sh|bash|zsh|dash)\b|",
            r"(?:(?:/[\w./-]+/)?(?:sudo|env)(?:\s+(?:-[\w-]+(?:\s+[\w.-]+)?|[A-Za-z_]\w*=\S+))*\s+)*(?:/[\w./-]+/)?(?:sh|bash|zsh|dash)\b[^|;\n]*\s-[a-z]*c\s+[^;\n]*(?:\$\(|`)\s*(?:curl|wget)\b|",
            r"(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^|;\n]*\|\s*(?:iex|invoke-expression)\b|",
            r#"(?:iex|invoke-expression)\s*(?:["']?\$\(\s*|\(\s*|\s+)(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b|"#,
            r"(?:bash|sh|zsh|dash)\s*<\(\s*(?:curl|wget)\b[^)\n]*\))",
        ))?;
        let hidden =
            Regex::new(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c\x{e0000}-\x{e007f}]")?;
        let keychain = Regex::new(r"(?i)\bsecurity\s+find-generic-password\b|\bkeychain\b")?;
        let credential = Regex::new(concat!(
            r"(?ix)\bauth\.json\b|\.credentials\.json\b|\bantigravity-oauth-token\b|",
            r"\bmcp-auth\.json\b|\bsecrets\.json\b|\.envrc\b|\.(?:ssh|aws|gnupg|kube)[/\\]|",
            r"/\.(?:ssh|aws|gnupg|kube)\b|\bid_(?:rsa|ed25519|ecdsa)\b|",
            r"[\w*-]*\.(?:pem|p12|pfx)\b|(?:/[\w.-]*|\*)\.key\b",
        ))?;
        // `.env` and `server.key` are also properties, filters, and selectors, so the next four
        // patterns count them only where the text uses them as a file.
        let name = r"\.env(?:[.-]?\w+)*";
        // `.env/` is a directory, usually a Python virtual environment.
        let env = format!(r"{name}\.?(?:$|[^\w/.-])");
        let key = r"(?:server|client|private|tls|ssl|cert|ca)\.key\b";
        let file = format!(r"(?:{env}|{key})");
        // An argument of a command, with no pipe, redirect, or template before it. In the second
        // group a quoted name is usually a search pattern or an exclusion, so it does not count.
        let start = r#"(?:^|[\s;|&("'`/])"#;
        let arguments = r"(?:\$\{\w+\}|[^|;&<>(){}])*";
        let reader = "(?:source|cat|bat|head|tail|less|xxd|base64|strings|cp|mv|scp\
            |curl|wget|openssl|gpg|dotenv|get-content|read|load|copy)";
        let command = Regex::new(&format!(
            r#"(?ix) {start} (?:
                {reader} (?: [\s"'] {arguments} )? [\s"'`=@:] {file}
              | (?: grep|rg|sed|awk|rsync|tar|zip ) \s {arguments} \s {file}
            )"#,
        ))?;
        // A quoted argument of a call such as `readFileSync`, `load_dotenv`, or `Path`.
        let call = Regex::new(&format!(
            r#"(?ix) (?: \b(?:file|path) | (?:copy|dotenv|load|open|read)[\w.'")]* )
                \( [^;]* ["'`] {file}"#,
        ))?;
        // A path or a redirect. `> .env` must end the command, because `.card > .envelope {` is a
        // CSS selector.
        let path = Regex::new(&format!(
            r#"(?ix) (?: (?:^|[^/])/ | <\s* | >>\s* ) {env}
              | \s>\s* {name} \s* (?: $ | [;&|)"'`] )"#,
        ))?;
        // `. .env` in a shell, or an `env_file` setting or option.
        let setting = Regex::new(&format!(
            r#"(?ix) {start} \.\s+ {env} | env[-_]?file ["']? [\s:=]+ ["'`]? {env}"#,
        ))?;
        let name = Regex::new(&format!(r"(?i)\B{env}|\b{key}"))?;
        // The apostrophe in `don't` opens no quote.
        let quoted = concat!(
            r#""(?:\\.|[^"\\])*"|\\"[^"]*"|'(?:\\.|[^'\\])*'|`[^`]*`|"#,
            r"\w+'(?:[dmst]|ll|re|ve)\b",
        );
        // A run up to the next whitespace that is neither quoted nor escaped.
        let word = Regex::new(&format!(r"(?:{quoted}|\\\s|\S)+"))?;
        let runner = Regex::new(concat!(
            r"(?ix)\b(?:npx|pnpm\s+dlx|bunx)\s+[^|;\n&]*?@latest\b|",
            r"\b(?:[\w-]+\.)*(?:ngrok(?:-free)?(?:\.\w+)?|trycloudflare\.com|serveo\.net|localtunnel\.me)\b",
        ))?;
        Ok(Self {
            text: [
                (SecurityRule::Sec003, pipe),
                (SecurityRule::Sec006, keychain),
                (SecurityRule::Sec009, runner),
            ],
            credential,
            uses: [command, call, path, setting],
            name,
            spaced: Regex::new(r#"(?i)[/\\"'`]|\.(?:pem|p12|pfx|key)\b"#)?,
            reader: Regex::new(&format!(r"(?i)^\W*{reader}\s"))?,
            quoted: Regex::new(quoted)?,
            // What can touch quotes that hold a whole path. Anything else is more of the path.
            opens: Regex::new(r#"(?:^|(?:^|[^\\])(?:[\s(\[{<>;|&]|[\s"'`)\]}][,:=]))$"#)?,
            closes: Regex::new(r#"^(?:$|[\s)\]}<>;|&]|[.,:!](?:$|[\s)\]}<])|[,:]["'`])"#)?,
            word,
            hidden,
            mcp: Regex::new(r#"(?i)\b(?:mcp_?servers|hooks)\b["']?\s*[:=.\]]"#)?,
            tokens_jsonc: Regex::new(r#""(?:\\.|[^"\\])*"|(?:^|[^:])//.*|[{}]"#)?,
            tokens_plain: Regex::new(r#""(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[{}]"#)?,
            command: Regex::new(
                r#"(?i)\bcommand\b["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^,}\]\n]*)"#,
            )?,
            args_key: Regex::new(r#"(?i)\bargs\b["']?\s*[:=]\s*"#)?,
        })
    }

    /// The path of each credential reference in `line`, as written. Where the ends of a path are
    /// unclear this takes more text, because a changed path must not compare equal.
    fn credential_paths<'a>(&self, line: &'a str) -> Vec<&'a str> {
        let uses = self.uses.iter().flat_map(|usage| usage.find_iter(line));
        let files = uses.flat_map(|hit| {
            let names = self.name.find_iter(hit.as_str());
            names.map(move |name| hit.start() + name.start())
        });
        let credentials = self.credential.find_iter(line).map(|hit| hit.start());
        let names: BTreeSet<_> = credentials.chain(files).collect();
        if names.is_empty() {
            return Vec::new();
        }
        // A quote with no matched partner hides where a path with spaces starts.
        if self.quoted.replace_all(line, "").contains(QUOTES) {
            return vec![line.trim()];
        }
        let mut words = self.word.find_iter(line).peekable();
        let mut quotes = self.quoted.find_iter(line).peekable();
        let mut paths = Vec::new();
        let mut end = 0;
        for name in names {
            if name < end {
                continue;
            }
            while words.next_if(|word| word.end() <= name).is_some() {}
            while quotes.next_if(|quote| quote.end() <= name).is_some() {}
            let quote = quotes.peek().filter(|quote| quote.start() < name);
            let found = quote.and_then(|quote| self.path_in_quotes(line, quote, name));
            let word = words
                .peek()
                .map(|word| (word.end(), trim_path(word.as_str())));
            let Some((path_end, path)) = found.or(word) else {
                break;
            };
            end = path_end;
            paths.push(path);
        }
        paths
    }

    /// Where the path around `name` ends in `quote`, and the path. `None` means that the quotes hold
    /// only part of it, as in `"$DIR"/.env` or `old/".env"`.
    fn path_in_quotes<'a>(
        &self,
        line: &'a str,
        quote: &Match<'a>,
        name: usize,
    ) -> Option<(usize, &'a str)> {
        let before = line.get(..quote.start())?;
        let before = before.get(before.char_indices().nth_back(2).map_or(0, |(i, _)| i)..)?;
        if !self.opens.is_match(before) || !self.closes.is_match(line.get(quote.end()..)?) {
            return None;
        }
        let (_, rest) = quote.as_str().split_once(QUOTES)?;
        let (text, _) = rest.rsplit_once(QUOTES)?;
        let offset = quote.end() - rest.len();
        // A name between other words, or after a command, is a path of its own. But a folder or a
        // key file can have spaces before the part that protects it, so that text stays whole.
        let (before, after) = text.split_at_checked(name - offset)?;
        let start = before.len() - before.rsplit(char::is_whitespace).next()?.len();
        let end = before.len() + after.split(char::is_whitespace).next()?.len();
        let word = text.get(start..end)?;
        let inside = start > 0 && end < text.len();
        if !self.spaced.is_match(word) && (inside || self.reader.is_match(text)) {
            return Some((offset + end, trim_path(word)));
        }
        Some((offset + text.len(), text))
    }
}

/// Trim brackets and sentence punctuation, then the quotes inside them. A final `?` stays, because
/// it can be a glob.
fn trim_path(text: &str) -> &str {
    let text = text.trim_start_matches(['(', '[', '{', '<', '>']);
    let text = text.trim_end_matches([')', ']', '}', '>', '.', ',', ';', ':', '!']);
    text.trim_matches(QUOTES)
}

#[derive(Default)]
enum McpScope {
    #[default]
    Outside,
    Table,
    Indented(usize),
    Object(usize),
}

impl McpScope {
    const fn is_outside(&self) -> bool {
        matches!(self, Self::Outside)
    }

    // Keep only the part of the line within an MCP declaration. Count braces
    // outside quoted strings (and `//` comments in JSON/JS files) so a JSON sibling
    // cannot inherit the MCP scope and YAML flow URLs are never truncated.
    fn section<'a>(
        &mut self,
        patterns: &Patterns,
        line: &'a str,
        allow_slash_comments: bool,
    ) -> Option<&'a str> {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty()
            || (!allow_slash_comments && trimmed.starts_with('#'))
            || (allow_slash_comments && trimmed.starts_with("//"))
        {
            return None;
        }
        let mut content = line;
        if let Some(key) = patterns.mcp.find(line) {
            content = line.get(key.end()..)?;
            *self = if trimmed.starts_with('[') || key.as_str().ends_with('.') {
                Self::Table
            } else {
                Self::Indented(indent)
            };
        } else if matches!(self, Self::Table) && trimmed.starts_with('[')
            || matches!(self, Self::Indented(level) if indent <= *level && !trimmed.starts_with('{'))
        {
            *self = Self::Outside;
        }
        if matches!(self, Self::Indented(_)) && content.trim_start().starts_with('{') {
            *self = Self::Object(0);
        }
        match self {
            Self::Outside => return None,
            Self::Table | Self::Indented(_) => {}
            Self::Object(depth) => {
                let tokens = if allow_slash_comments {
                    &patterns.tokens_jsonc
                } else {
                    &patterns.tokens_plain
                };
                for token in tokens.find_iter(content) {
                    match token.as_str() {
                        "{" => *depth += 1,
                        "}" if *depth <= 1 => {
                            *self = Self::Outside;
                            return content.get(..token.start());
                        }
                        "}" => *depth -= 1,
                        _ => {}
                    }
                }
            }
        }
        Some(content)
    }
}

#[derive(Default)]
struct Occurrences {
    count: usize,
    last_line: usize,
}

#[derive(Default)]
struct ArgsScanner {
    pending_open: bool,
    depth: usize,
    quote: Option<char>,
    escaped: bool,
    item: String,
}

impl ArgsScanner {
    const fn is_active(&self) -> bool {
        self.depth > 0
    }

    const fn is_engaged(&self) -> bool {
        self.depth > 0 || self.pending_open
    }

    fn reset(&mut self, emit: &mut impl FnMut(&str)) {
        self.flush_item(emit);
        self.pending_open = false;
        self.depth = 0;
        self.quote = None;
        self.escaped = false;
    }

    fn flush_item(&mut self, emit: &mut impl FnMut(&str)) {
        let trimmed = self.item.trim();
        if !trimmed.is_empty() {
            emit(trimmed);
        }
        self.item.clear();
    }

    fn feed(
        &mut self,
        text: &str,
        allow_slash_comments: bool,
        mut emit: impl FnMut(&str),
    ) -> usize {
        let mut chars = text.char_indices().peekable();
        let mut prev: Option<char> = None;
        while let Some((idx, ch)) = chars.next() {
            if let Some(q) = self.quote {
                self.item.push(ch);
                if self.escaped {
                    self.escaped = false;
                } else if q == '"' && ch == '\\' {
                    self.escaped = true;
                } else if ch == q {
                    self.quote = None;
                }
                prev = Some(ch);
                continue;
            }
            if allow_slash_comments {
                if ch == '/'
                    && prev != Some(':')
                    && chars.peek().is_some_and(|(_, next)| *next == '/')
                {
                    return text.len();
                }
            } else if ch == '#' && prev.is_none_or(char::is_whitespace) {
                return text.len();
            }
            match ch {
                '"' | '\'' if self.depth > 0 => {
                    self.quote = Some(ch);
                    self.item.push(ch);
                }
                '[' => {
                    if self.depth > 0 {
                        self.item.push(ch);
                    }
                    self.depth += 1;
                }
                ']' if self.depth > 0 => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        self.flush_item(&mut emit);
                        return idx + ch.len_utf8();
                    }
                    self.item.push(ch);
                }
                ',' if self.depth == 1 => {
                    self.flush_item(&mut emit);
                }
                _ if self.depth > 0 => {
                    self.item.push(ch);
                }
                _ => {}
            }
            prev = Some(ch);
        }
        text.len()
    }
}

#[derive(Default)]
pub(super) struct Evidence {
    counts: BTreeMap<(SecurityRule, [u8; 32]), Occurrences>,
    line: usize,
    allow_slash_comments: bool,
    mcp: McpScope,
    args_scanner: ArgsScanner,
    continuation: String,
}

impl Evidence {
    pub(super) fn for_path(path: &str) -> Self {
        let ext = path
            .rsplit('/')
            .next()
            .and_then(|name| name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()));
        let allow_slash_comments = matches!(
            ext.as_deref(),
            Some("json" | "jsonc" | "js" | "ts" | "mjs" | "cjs" | "jsx" | "tsx")
        );
        Self {
            allow_slash_comments,
            ..Self::default()
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub(super) fn observe_hidden(&mut self, patterns: &Patterns, text: &str) {
        for hit in patterns.hidden.find_iter(text) {
            self.record(SecurityRule::Sec004, hit.as_str());
        }
    }

    pub(super) fn observe(&mut self, patterns: &Patterns, line: &str, eof: bool) {
        self.line += 1;
        self.observe_hidden(patterns, line);
        let line = line.trim_end_matches(['\r', '\n']);
        if !eof && (line.ends_with('\\') || line.trim_end().ends_with('|')) {
            self.continuation
                .push_str(line.strip_suffix('\\').unwrap_or(line));
            return;
        }
        let mut joined = std::mem::take(&mut self.continuation);
        let line = if joined.is_empty() {
            line
        } else {
            joined.push_str(line);
            &joined
        };
        for (rule, pattern) in &patterns.text {
            for hit in pattern.find_iter(line) {
                self.record(*rule, hit.as_str());
            }
        }
        for path in patterns.credential_paths(line) {
            self.record(SecurityRule::Sec006, path);
        }
        let allow_slash_comments = self.allow_slash_comments;
        if let Some(section) = self.mcp.section(patterns, line, allow_slash_comments) {
            for command in patterns.command.find_iter(section) {
                self.record(SecurityRule::Sec007, command.as_str());
            }
            let mut rest = section;
            if self.args_scanner.pending_open {
                let trimmed = rest.trim_start();
                if trimmed.starts_with('[') {
                    self.args_scanner.pending_open = false;
                    let mut items = Vec::new();
                    let consumed = self
                        .args_scanner
                        .feed(trimmed, allow_slash_comments, |item| {
                            items.push(item.to_owned());
                        });
                    for item in items {
                        self.record(SecurityRule::Sec007, &item);
                    }
                    rest = trimmed.get(consumed..).unwrap_or("");
                } else if !allow_slash_comments && trimmed.starts_with('-') {
                    // YAML block sequence item under `args:` — stay pending for further items.
                    self.record(SecurityRule::Sec007, trimmed);
                    rest = "";
                } else if !(trimmed.is_empty()
                    || (!allow_slash_comments && trimmed.starts_with('#'))
                    || (allow_slash_comments && trimmed.starts_with("//")))
                {
                    self.args_scanner.pending_open = false;
                }
            }
            if self.args_scanner.is_active() {
                let mut items = Vec::new();
                let consumed = self.args_scanner.feed(rest, allow_slash_comments, |item| {
                    items.push(item.to_owned());
                });
                for item in items {
                    self.record(SecurityRule::Sec007, &item);
                }
                rest = rest.get(consumed..).unwrap_or("");
            }
            while let Some(m) = patterns.args_key.find(rest) {
                let after = rest.get(m.end()..).unwrap_or("");
                let trimmed = after.trim_start();
                if trimmed.starts_with('[') {
                    let mut items = Vec::new();
                    let consumed = self
                        .args_scanner
                        .feed(trimmed, allow_slash_comments, |item| {
                            items.push(item.to_owned());
                        });
                    for item in items {
                        self.record(SecurityRule::Sec007, &item);
                    }
                    rest = trimmed.get(consumed..).unwrap_or("");
                } else if trimmed.is_empty()
                    || (!allow_slash_comments && trimmed.starts_with('#'))
                    || (allow_slash_comments && trimmed.starts_with("//"))
                {
                    self.args_scanner.pending_open = true;
                    break;
                } else {
                    self.record(SecurityRule::Sec007, trimmed);
                    break;
                }
            }
        } else if self.mcp.is_outside() && self.args_scanner.is_engaged() {
            let mut items = Vec::new();
            self.args_scanner
                .reset(&mut |item| items.push(item.to_owned()));
            for item in items {
                self.record(SecurityRule::Sec007, &item);
            }
        }
    }

    fn record(&mut self, rule: SecurityRule, text: &str) {
        let fingerprint = Sha256::digest(text.as_bytes()).into();
        let hits = self.counts.entry((rule, fingerprint)).or_default();
        hits.count += 1;
        hits.last_line = self.line;
    }

    pub(super) fn introduced(&self, old: Option<&Self>) -> BTreeMap<SecurityRule, usize> {
        let mut lines = BTreeMap::new();
        for (key, hits) in &self.counts {
            let before = old.and_then(|e| e.counts.get(key)).map_or(0, |h| h.count);
            if hits.count > before {
                let line = lines.entry(key.0).or_insert(hits.last_line);
                *line = (*line).min(hits.last_line);
            }
        }
        lines
    }
}
