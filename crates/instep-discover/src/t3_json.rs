//! Strictly streaming RFC 8259 JSON allowlist parser for T3 Code `settings.json`.
//!
//! Only inspects `mcpServers` (transport presence, `enabled`, `exposure`) and
//! `disabledSkills`. All other keys, server arguments, URLs, environment blocks,
//! headers, and malformed values are validated and skipped directly off the
//! buffered reader without allocating or parsing numeric literals into `f64`.

use std::collections::BTreeMap;
use std::io::BufRead;

use serde::de::IgnoredAny;

use crate::AllowlistedServer;

const MAX_DEPTH: usize = 128;
const MAX_KEY_RAW_BYTES: usize = 128;
const MAX_NAME_RAW_BYTES: usize = 64 * 1024;

#[derive(Debug, Default)]
pub(crate) struct ParsedT3Settings {
    pub(crate) servers: BTreeMap<String, AllowlistedServer>,
    pub(crate) mcp_invalid: bool,
    pub(crate) disabled_skills: Vec<String>,
    pub(crate) disabled_skills_invalid: bool,
}

pub(crate) fn parse_t3_settings<R: BufRead>(reader: R) -> Result<ParsedT3Settings, ()> {
    let mut scanner = JsonScanner::new(reader);
    scanner.skip_ws()?;
    if scanner.peek_byte()? != Some(b'{') {
        return Err(());
    }
    scanner.next_byte()?;

    let mut parsed = ParsedT3Settings::default();
    scanner.skip_ws()?;
    if scanner.peek_byte()? == Some(b'}') {
        scanner.next_byte()?;
        scanner.ensure_eof()?;
        return Ok(parsed);
    }

    loop {
        scanner.skip_ws()?;
        let key = scanner.read_bounded_string(MAX_KEY_RAW_BYTES)?;
        scanner.expect_colon()?;
        scanner.skip_ws()?;

        match key.as_deref() {
            Some("mcpServers") => scanner.parse_mcp_servers(&mut parsed)?,
            Some("disabledSkills") => scanner.parse_disabled_skills(&mut parsed)?,
            _ => scanner.skip_value(1)?,
        }

        scanner.skip_ws()?;
        match scanner.next_byte()? {
            Some(b',') => {}
            Some(b'}') => break,
            _ => return Err(()),
        }
    }

    scanner.ensure_eof()?;
    Ok(parsed)
}

#[derive(Clone, Copy)]
enum SkipFrame {
    Array,
    Object,
}

struct JsonScanner<R: BufRead> {
    reader: R,
    peeked: Option<u8>,
}

impl<R: BufRead> JsonScanner<R> {
    const fn new(reader: R) -> Self {
        Self {
            reader,
            peeked: None,
        }
    }

    fn peek_byte(&mut self) -> Result<Option<u8>, ()> {
        if let Some(b) = self.peeked {
            return Ok(Some(b));
        }
        let buf = self.reader.fill_buf().map_err(|_| ())?;
        let Some(&b) = buf.first() else {
            return Ok(None);
        };
        self.reader.consume(1);
        self.peeked = Some(b);
        Ok(Some(b))
    }

    fn next_byte(&mut self) -> Result<Option<u8>, ()> {
        if let Some(b) = self.peeked.take() {
            return Ok(Some(b));
        }
        let buf = self.reader.fill_buf().map_err(|_| ())?;
        let Some(&b) = buf.first() else {
            return Ok(None);
        };
        self.reader.consume(1);
        Ok(Some(b))
    }

    fn require_byte(&mut self) -> Result<u8, ()> {
        self.next_byte()?.ok_or(())
    }

    fn skip_ws(&mut self) -> Result<(), ()> {
        while let Some(b) = self.peek_byte()? {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.next_byte()?;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn ensure_eof(&mut self) -> Result<(), ()> {
        self.skip_ws()?;
        if self.peek_byte()?.is_some() {
            return Err(());
        }
        Ok(())
    }

    fn expect_colon(&mut self) -> Result<(), ()> {
        self.skip_ws()?;
        if self.next_byte()? != Some(b':') {
            return Err(());
        }
        Ok(())
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), ()> {
        for &expected in literal {
            if self.next_byte()? != Some(expected) {
                return Err(());
            }
        }
        Ok(())
    }

    fn parse_mcp_servers(&mut self, parsed: &mut ParsedT3Settings) -> Result<(), ()> {
        if self.peek_byte()? != Some(b'{') {
            self.skip_value(1)?;
            parsed.servers.clear();
            parsed.mcp_invalid = true;
            return Ok(());
        }
        self.next_byte()?;
        parsed.servers.clear();

        self.skip_ws()?;
        if self.peek_byte()? == Some(b'}') {
            self.next_byte()?;
            return Ok(());
        }

        loop {
            self.skip_ws()?;
            let name = self.read_bounded_string(MAX_NAME_RAW_BYTES)?;
            self.expect_colon()?;
            self.skip_ws()?;

            if let Some(server) = self.parse_server_entry()? {
                if let Some(server_name) = name {
                    parsed.servers.insert(server_name, server);
                } else {
                    parsed.mcp_invalid = true;
                }
            } else {
                if let Some(server_name) = name {
                    parsed.servers.remove(&server_name);
                }
                parsed.mcp_invalid = true;
            }

            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => {}
                Some(b'}') => break,
                _ => return Err(()),
            }
        }
        Ok(())
    }

    fn parse_server_entry(&mut self) -> Result<Option<AllowlistedServer>, ()> {
        if self.peek_byte()? != Some(b'{') {
            self.skip_value(2)?;
            return Ok(None);
        }
        self.next_byte()?;

        let mut server = AllowlistedServer {
            command: None,
            url: None,
            server_url: None,
            enabled: None,
            exposure: None,
        };
        let mut entry_invalid = false;

        self.skip_ws()?;
        if self.peek_byte()? == Some(b'}') {
            self.next_byte()?;
            return Ok(Some(server));
        }

        loop {
            self.skip_ws()?;
            let field = self.read_bounded_string(MAX_KEY_RAW_BYTES)?;
            self.expect_colon()?;
            self.skip_ws()?;

            match field.as_deref() {
                Some("command") => server.command = self.skip_optional_presence(3)?,
                Some("url") => server.url = self.skip_optional_presence(3)?,
                Some("serverUrl") => server.server_url = self.skip_optional_presence(3)?,
                Some("enabled") => match self.peek_byte()? {
                    Some(b'n') => {
                        self.expect_literal(b"null")?;
                        server.enabled = None;
                    }
                    Some(b't') => {
                        self.expect_literal(b"true")?;
                        server.enabled = Some(true);
                    }
                    Some(b'f') => {
                        self.expect_literal(b"false")?;
                        server.enabled = Some(false);
                    }
                    _ => {
                        self.skip_value(3)?;
                        entry_invalid = true;
                    }
                },
                Some("exposure") => match self.peek_byte()? {
                    Some(b'n') => {
                        self.expect_literal(b"null")?;
                        server.exposure = None;
                    }
                    Some(b'"') => {
                        server.exposure = Some(
                            self.read_bounded_string(MAX_KEY_RAW_BYTES)?
                                .unwrap_or_default(),
                        );
                    }
                    _ => {
                        self.skip_value(3)?;
                        entry_invalid = true;
                    }
                },
                _ => self.skip_value(3)?,
            }

            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => {}
                Some(b'}') => break,
                _ => return Err(()),
            }
        }

        if entry_invalid {
            Ok(None)
        } else {
            Ok(Some(server))
        }
    }

    fn skip_optional_presence(&mut self, base_depth: usize) -> Result<Option<IgnoredAny>, ()> {
        if self.peek_byte()? == Some(b'n') {
            self.expect_literal(b"null")?;
            Ok(None)
        } else {
            self.skip_value(base_depth)?;
            Ok(Some(IgnoredAny))
        }
    }

    fn parse_disabled_skills(&mut self, parsed: &mut ParsedT3Settings) -> Result<(), ()> {
        if self.peek_byte()? != Some(b'[') {
            self.skip_value(1)?;
            parsed.disabled_skills.clear();
            parsed.disabled_skills_invalid = true;
            return Ok(());
        }
        self.next_byte()?;
        parsed.disabled_skills.clear();

        self.skip_ws()?;
        if self.peek_byte()? == Some(b']') {
            self.next_byte()?;
            return Ok(());
        }

        loop {
            self.skip_ws()?;
            if self.peek_byte()? == Some(b'"') {
                if let Some(skill) = self.read_bounded_string(MAX_NAME_RAW_BYTES)? {
                    parsed.disabled_skills.push(skill);
                } else {
                    parsed.disabled_skills_invalid = true;
                }
            } else {
                self.skip_value(2)?;
                parsed.disabled_skills_invalid = true;
            }

            self.skip_ws()?;
            match self.next_byte()? {
                Some(b',') => {}
                Some(b']') => break,
                _ => return Err(()),
            }
        }
        Ok(())
    }

    fn read_bounded_string(&mut self, max_raw_bytes: usize) -> Result<Option<String>, ()> {
        if self.next_byte()? != Some(b'"') {
            return Err(());
        }
        let mut raw = vec![b'"'];
        let mut overflow = false;

        loop {
            let b = self.require_byte()?;
            if b == b'"' {
                if overflow {
                    return Ok(None);
                }
                raw.push(b'"');
                let decoded = serde_json::from_slice::<String>(&raw).map_err(|_| ())?;
                return Ok(Some(decoded));
            }
            if b < 0x20 {
                return Err(());
            }
            if b == b'\\' {
                self.consume_escape(&mut raw, &mut overflow, max_raw_bytes)?;
            } else if b >= 0x80 {
                self.consume_multibyte_utf8(b, &mut raw, &mut overflow, max_raw_bytes)?;
            } else if !overflow {
                if raw.len() < max_raw_bytes {
                    raw.push(b);
                } else {
                    overflow = true;
                    raw.clear();
                }
            }
        }
    }

    fn skip_string(&mut self) -> Result<(), ()> {
        if self.next_byte()? != Some(b'"') {
            return Err(());
        }
        let mut unused = Vec::new();
        let mut overflow = true;
        loop {
            let b = self.require_byte()?;
            if b == b'"' {
                return Ok(());
            }
            if b < 0x20 {
                return Err(());
            }
            if b == b'\\' {
                self.consume_escape(&mut unused, &mut overflow, 0)?;
            } else if b >= 0x80 {
                self.consume_multibyte_utf8(b, &mut unused, &mut overflow, 0)?;
            }
        }
    }

    fn consume_escape(
        &mut self,
        raw: &mut Vec<u8>,
        overflow: &mut bool,
        max_raw_bytes: usize,
    ) -> Result<(), ()> {
        let esc = self.require_byte()?;
        match esc {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                push_bounded(raw, &[b'\\', esc], overflow, max_raw_bytes);
                Ok(())
            }
            b'u' => {
                let (first_hex, first_val) = self.read_hex4()?;
                let mut seq = [b'\\', b'u', 0, 0, 0, 0];
                seq[2..6].copy_from_slice(&first_hex);
                push_bounded(raw, &seq, overflow, max_raw_bytes);

                if (0xD800..=0xDBFF).contains(&first_val) {
                    if self.require_byte()? != b'\\' || self.require_byte()? != b'u' {
                        return Err(());
                    }
                    let (second_hex, second_val) = self.read_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&second_val) {
                        return Err(());
                    }
                    let mut low_seq = [b'\\', b'u', 0, 0, 0, 0];
                    low_seq[2..6].copy_from_slice(&second_hex);
                    push_bounded(raw, &low_seq, overflow, max_raw_bytes);
                } else if (0xDC00..=0xDFFF).contains(&first_val) {
                    return Err(());
                }
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn read_hex4(&mut self) -> Result<([u8; 4], u16), ()> {
        let mut hex = [0u8; 4];
        let mut val = 0u16;
        for slot in &mut hex {
            let b = self.require_byte()?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(()),
            };
            *slot = b;
            val = (val << 4) | digit;
        }
        Ok((hex, val))
    }

    fn consume_multibyte_utf8(
        &mut self,
        first: u8,
        raw: &mut Vec<u8>,
        overflow: &mut bool,
        max_raw_bytes: usize,
    ) -> Result<(), ()> {
        let width = match first {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => return Err(()),
        };
        let mut buf = [0u8; 4];
        buf[0] = first;
        for slot in buf.iter_mut().take(width).skip(1) {
            *slot = self.require_byte()?;
        }
        let slice = buf.get(..width).ok_or(())?;
        if std::str::from_utf8(slice).is_err() {
            return Err(());
        }
        push_bounded(raw, slice, overflow, max_raw_bytes);
        Ok(())
    }

    fn skip_number(&mut self) -> Result<(), ()> {
        if self.peek_byte()? == Some(b'-') {
            self.next_byte()?;
        }
        match self.next_byte()? {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek_byte()?, Some(b'0'..=b'9')) {
                    self.next_byte()?;
                }
            }
            _ => return Err(()),
        }
        if self.peek_byte()? == Some(b'.') {
            self.next_byte()?;
            if !matches!(self.next_byte()?, Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek_byte()?, Some(b'0'..=b'9')) {
                self.next_byte()?;
            }
        }
        if matches!(self.peek_byte()?, Some(b'e' | b'E')) {
            self.next_byte()?;
            if matches!(self.peek_byte()?, Some(b'+' | b'-')) {
                self.next_byte()?;
            }
            if !matches!(self.next_byte()?, Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek_byte()?, Some(b'0'..=b'9')) {
                self.next_byte()?;
            }
        }
        Ok(())
    }

    fn skip_value(&mut self, base_depth: usize) -> Result<(), ()> {
        let mut stack: Vec<SkipFrame> = Vec::new();
        loop {
            self.skip_ws()?;
            match self.peek_byte()? {
                Some(b'n') => self.expect_literal(b"null")?,
                Some(b't') => self.expect_literal(b"true")?,
                Some(b'f') => self.expect_literal(b"false")?,
                Some(b'"') => self.skip_string()?,
                Some(b'-' | b'0'..=b'9') => self.skip_number()?,
                Some(b'[') => {
                    if base_depth + stack.len() >= MAX_DEPTH {
                        return Err(());
                    }
                    self.next_byte()?;
                    self.skip_ws()?;
                    if self.peek_byte()? == Some(b']') {
                        self.next_byte()?;
                    } else {
                        stack.push(SkipFrame::Array);
                        continue;
                    }
                }
                Some(b'{') => {
                    if base_depth + stack.len() >= MAX_DEPTH {
                        return Err(());
                    }
                    self.next_byte()?;
                    self.skip_ws()?;
                    if self.peek_byte()? == Some(b'}') {
                        self.next_byte()?;
                    } else {
                        self.skip_string()?;
                        self.expect_colon()?;
                        stack.push(SkipFrame::Object);
                        continue;
                    }
                }
                _ => return Err(()),
            }

            loop {
                let Some(frame) = stack.last().copied() else {
                    return Ok(());
                };
                self.skip_ws()?;
                match (frame, self.next_byte()?) {
                    (SkipFrame::Array, Some(b',')) => break,
                    (SkipFrame::Array, Some(b']')) | (SkipFrame::Object, Some(b'}')) => {
                        stack.pop();
                    }
                    (SkipFrame::Object, Some(b',')) => {
                        self.skip_ws()?;
                        self.skip_string()?;
                        self.expect_colon()?;
                        break;
                    }
                    _ => return Err(()),
                }
            }
        }
    }
}

fn push_bounded(raw: &mut Vec<u8>, bytes: &[u8], overflow: &mut bool, max_raw_bytes: usize) {
    if *overflow {
        return;
    }
    if raw.len().saturating_add(bytes.len()) <= max_raw_bytes {
        raw.extend_from_slice(bytes);
    } else {
        *overflow = true;
        raw.clear();
    }
}
