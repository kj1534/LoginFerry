use std::ops::Range;

use serde_json::Value;

const HIDDEN: &str = "[hidden]";
const SECRET_KEYS: &[&str] = &[
    "refresh_token",
    "access_token",
    "id_token",
    "api_key",
    "openai_api_key",
    "codex_api_key",
    "codex_access_token",
    "token",
    "secret",
    "password",
    "key",
    "accessToken",
    "refreshToken",
    "idToken",
    "client_secret",
    "clientSecret",
    "apiKey",
    "x-api-key",
    "x-goog-api-key",
];
const HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

fn matches_key(keys: &[&str], key: &str) -> bool {
    keys.iter().any(|k| k.eq_ignore_ascii_case(key))
}

pub fn redact_text(text: &str, secrets: &[&str]) -> String {
    let mut ranges = Vec::new();
    redact_fields(text, &mut ranges);
    redact_tokens(text, &mut ranges);
    // Match against the original text so overlapping patterns cannot mask only
    // part of a known secret. Preserve markers from earlier redaction.
    if secrets.iter().any(|secret| !secret.is_empty()) {
        let mut offset = 0;
        for part in text.split(HIDDEN) {
            for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
                ranges.extend(
                    part.match_indices(secret)
                        .map(|(start, value)| offset + start..offset + start + value.len()),
                );
            }
            offset += part.len() + HIDDEN.len();
        }
    }
    ranges.sort_unstable_by_key(|span| span.start);
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for span in ranges {
        if span.start >= copied {
            out.push_str(&text[copied..span.start]);
            out.push_str(HIDDEN);
        }
        copied = copied.max(span.end);
    }
    out.push_str(&text[copied..]);
    out
}

fn redact_fields(text: &str, spans: &mut Vec<Range<usize>>) {
    let key_char = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-');
    let mut copied = 0;
    for (start, ch) in text.char_indices() {
        if start < copied
            || !ch.is_ascii_alphabetic()
            || (start > 0 && key_char(text.as_bytes()[start - 1].into()))
        {
            continue;
        }
        let word = &text[start..];
        let end = word.find(|ch| !key_char(ch)).unwrap_or(word.len());
        let key = &word[..end];
        let header = matches_key(HEADERS, key);
        if !header && !matches_key(SECRET_KEYS, key) {
            continue;
        }
        let rest = &word[end..];
        let rest = rest.strip_prefix('\\').unwrap_or(rest);
        let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
        let trimmed = rest.trim_start_matches([' ', '\t']);
        let separator = trimmed
            .strip_prefix([':', '='])
            .or_else(|| trimmed.strip_prefix("%3d"))
            .or_else(|| trimmed.strip_prefix("%3D"));
        let value = match separator {
            Some(value) => value.trim_start_matches([' ', '\t']),
            // Legacy diagnostics can write "refresh_token VALUE".
            None if !header && trimmed.len() < rest.len() => trimmed,
            None => continue,
        };
        let (value, len) = field_span(key, header, value);
        if len != 0 && &value[..len] != HIDDEN {
            let offset = text.len() - value.len();
            copied = offset + len;
            spans.push(offset..copied);
        }
    }
}

fn field_span<'a>(key: &str, header: bool, value: &'a str) -> (&'a str, usize) {
    let line = value.split(['\r', '\n']).next().unwrap_or_default();
    let framed = quoted_span(line);
    let (mut content, end) = framed.unwrap_or((line, line.trim_end().len()));
    let offset = line.len() - content.len();
    content = &value[offset..];
    let authorization = key.eq_ignore_ascii_case("authorization")
        || key.eq_ignore_ascii_case("proxy-authorization");
    if header && !authorization {
        if framed.is_some() {
            return (content, end);
        }
        return (value, end);
    }
    let mut remaining = end;
    if let Some(split) = content[..end].find([' ', '\t']) {
        let scheme = &content[..split];
        if scheme.eq_ignore_ascii_case("bearer")
            || (authorization && scheme.eq_ignore_ascii_case("basic"))
        {
            let credentials = content[split..end].trim_start_matches([' ', '\t']);
            let skipped = end - credentials.len();
            content = &value[offset + skipped..];
            remaining = credentials.len();
        }
    }
    if framed.is_some() || authorization {
        return (content, remaining);
    }
    let bare = &content[..remaining];
    let marker_len = usize::from(bare.starts_with(HIDDEN)) * HIDDEN.len();
    let tail = &bare[marker_len..];
    let len = tail
        .find(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '&' | ',' | ';' | '}' | ']' | '\'' | '"' | '\\' | '<' | '>'
                )
        })
        .unwrap_or(tail.len());
    (content, marker_len + len)
}

fn quoted_span(line: &str) -> Option<(&str, usize)> {
    let (escaped, value) = if let Some(value) = line.strip_prefix('\\') {
        (true, value)
    } else {
        (false, line)
    };
    let quote = value.chars().next().filter(|ch| matches!(ch, '\'' | '"'))?;
    let content = &value[1..];
    let mut slashes = 0;
    for (i, ch) in content.char_indices() {
        if ch == quote && slashes % 2 == usize::from(escaped) {
            return Some((content, i - usize::from(escaped)));
        }
        slashes = if ch == '\\' { slashes + 1 } else { 0 };
    }
    Some((content, content.len()))
}

fn redact_tokens(text: &str, spans: &mut Vec<Range<usize>>) {
    let delimiter =
        |ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '/' | '_' | '-' | '+');
    let mut offset = 0;
    let mut bearer = false;
    let mut previous = "";
    for part in text.split_inclusive(delimiter) {
        let token = part.trim_end_matches(delimiter);
        let separator = &part[token.len()..];
        if !token.is_empty() {
            let hidden = previous == "[" && token == "hidden" && separator == "]";
            let recognizable = token.split('/').any(|segment| {
                segment.starts_with("ya29.")
                    || segment.starts_with("sk-")
                    || segment.starts_with("ghp_")
                    || (segment.starts_with("eyJ") && segment.matches('.').count() >= 2)
            }) || token.starts_with("1//")
                || token.contains("/1//");
            if recognizable || (bearer && !hidden) {
                spans.push(offset..offset + token.len());
                bearer = false;
            } else {
                bearer = token.eq_ignore_ascii_case("bearer");
            }
        }
        if separator.contains(['\r', '\n']) {
            bearer = false;
        }
        previous = separator;
        offset += part.len();
    }
}

pub fn redact_value(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_text(&text, &[])),
        Value::Array(values) => Value::Array(values.into_iter().map(redact_value).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| {
                    let safe = if matches_key(SECRET_KEYS, &key) || matches_key(HEADERS, &key) {
                        Value::String(HIDDEN.into())
                    } else {
                        redact_value(value)
                    };
                    (redact_text(&key, &[]), safe)
                })
                .collect(),
        ),
        other => other,
    }
}
