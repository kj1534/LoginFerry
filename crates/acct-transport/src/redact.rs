//! Redaction of credentials in text that reaches logs, errors or the desktop UI.
//!
//! Keep captured bytes at the transport boundary and sanitize values before reporting them.

use serde_json::Value;

use crate::chrome;

const FIELD_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "accessToken",
    "refreshToken",
    "idToken",
    "client_secret",
    "clientSecret",
    "api_key",
    "apiKey",
    "openai_api_key",
    "codex_api_key",
    "codex_access_token",
    "secret",
    "key",
    "password",
    "token",
];
const HEADER_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-goog-api-key",
];
/// URL-valued keys whose query and fragment survive redaction after the allowlist validates them.
const SAFE_URL_KEYS: &[&str] = &["action_url"];

pub(crate) fn credential_key(key: &str) -> bool {
    FIELD_KEYS
        .iter()
        .chain(HEADER_KEYS)
        .any(|candidate| key.eq_ignore_ascii_case(candidate))
}

pub(crate) fn redact_json(value: &mut Value) {
    match value {
        Value::String(text) => *text = redact_text(text, &[]),
        Value::Array(items) => items.iter_mut().for_each(redact_json),
        Value::Object(fields) => {
            for (key, mut value) in std::mem::take(fields) {
                let key = redact_text(&key, &[]);
                if credential_key(&key) && !value.is_null() {
                    value = Value::String("[hidden]".into());
                } else if SAFE_URL_KEYS
                    .iter()
                    .any(|safe| key.eq_ignore_ascii_case(safe))
                {
                    match &value {
                        // A link the shared policy rejects is dropped instead of left behind as a
                        // redacted string the UI could still show and copy.
                        Value::String(text) => match safe_action_url(text) {
                            Some(url) => value = Value::String(url),
                            None => continue,
                        },
                        _ => redact_json(&mut value),
                    }
                } else {
                    redact_json(&mut value);
                }
                fields.insert(key, value);
            }
        }
        _ => {}
    }
}

/// Keep a validated provider action link readable.
///
/// A blanket wipe of every URL parameter would turn `action_url` into a link the user cannot
/// follow. The link is kept only when the shared policy in `acct_protocol` (via
/// [`chrome::safe_url`]) accepts it, which already rejects credential-bearing query and
/// fragment parameters; anything else is dropped by [`redact_json`].
fn safe_action_url(value: &str) -> Option<String> {
    chrome::safe_url(value)?;
    // Token shapes can still sit in a path segment, so keep the value-level check.
    (redact_token_values(value) == value).then(|| value.to_owned())
}

/// Replace every recognizable secret in `text` with `[hidden]`.
///
/// `secrets` carries additional verbatim values (for example a token this process already
/// knows) that must never be echoed. An empty list still redacts headers, credential fields
/// and recognizable OAuth token shapes.
pub fn redact_text(text: &str, secrets: &[&str]) -> String {
    let text = redact_known_secrets(text, secrets);
    let redacted = redact_plain(&text);
    // Diagnostics can embed serialized strings and encoded URL components. Check decoded
    // forms without returning decoded bytes, which could expose a different secret.
    let mut decoded = redacted.clone();
    for _ in 0..4 {
        let Some(next) = decode_escapes(&decoded) else {
            return redacted;
        };
        if redact_plain(&next) != next {
            return "[hidden]".into();
        }
        decoded = next;
    }
    if decode_escapes(&decoded).is_some() {
        "[hidden]".into()
    } else {
        redacted
    }
}

fn redact_plain(text: &str) -> String {
    redact_token_values(&redact_key_values(&redact_headers(&redact_urls(text))))
}

/// Redact a raw output stream, decoding invalid UTF-8 lossily.
pub fn redact_bytes(bytes: &[u8]) -> String {
    redact_text(&String::from_utf8_lossy(bytes), &[])
}

/// Header values that name no secret key: `Authorization: Basic …` carries raw credentials and a
/// `Cookie` / `Set-Cookie` value is a session. The value is hidden to the end of the line unless
/// it is a quoted or bracketed item, as in a JSON or Python dump of headers.
fn redact_headers(text: &str) -> String {
    let is_key_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut sanitized = String::with_capacity(text.len());
    let mut copied = 0;
    for (start, ch) in text.char_indices() {
        let previous = text.as_bytes()[..start].last().copied();
        if start < copied
            || !ch.is_ascii_alphabetic()
            || previous.is_some_and(|b| is_key_char(b.into()))
        {
            continue;
        }
        let word = &text[start..];
        let Some(key) = HEADER_KEYS.iter().find(|key| {
            word.get(..key.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(key))
        }) else {
            continue;
        };
        let after_key = &word[key.len()..];
        if after_key.starts_with(is_key_char) {
            continue;
        }
        let after_key = after_key.strip_prefix('\\').unwrap_or(after_key);
        let after_key = after_key.strip_prefix(['"', '\'']).unwrap_or(after_key);
        let Some(value) = after_key
            .trim_start_matches([' ', '\t'])
            .strip_prefix([':', '='])
            .map(|value| value.trim_start_matches([' ', '\t']))
        else {
            continue;
        };
        let structured = matches!(previous, Some(b'\'' | b'"'));
        let len = header_len(value, structured);
        let mut start_shift = 0;
        if !structured && key.ends_with("authorization") {
            // Preserve a familiar scheme while hiding the rest of the header value.
            let body = &value[..len];
            if let Some(end) = body.find([' ', '\t']) {
                let scheme = &body[..end];
                if scheme.eq_ignore_ascii_case("basic") || scheme.eq_ignore_ascii_case("bearer") {
                    start_shift = body.len() - body[end..].trim_start_matches([' ', '\t']).len();
                }
            }
        }
        let value_start = text.len() - value.len();
        if len > start_shift {
            sanitized.push_str(&text[copied..value_start + start_shift]);
            sanitized.push_str("[hidden]");
            copied = value_start + len;
        }
    }
    sanitized.push_str(&text[copied..]);
    sanitized
}

fn line_len(value: &str) -> usize {
    value.find(['\r', '\n']).unwrap_or(value.len())
}

fn header_len(value: &str, structured: bool) -> usize {
    if structured {
        if value.starts_with(['\'', '"']) {
            return sensitive_value_len(value);
        }
        if value.starts_with('[') {
            let mut quote = None;
            let mut escaped = false;
            let mut depth = 0;
            for (index, ch) in value.char_indices() {
                if let Some(open) = quote {
                    if ch == open && !escaped {
                        quote = None;
                    }
                    escaped = ch == '\\' && !escaped;
                } else {
                    match ch {
                        '\'' | '"' => quote = Some(ch),
                        '[' => depth += 1,
                        ']' => {
                            depth -= 1;
                            if depth == 0 {
                                return index + 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let mut end = line_len(value);
    while let Some(rest) = value[end..]
        .strip_prefix("\r\n")
        .or_else(|| value[end..].strip_prefix(['\r', '\n']))
    {
        if !rest.starts_with([' ', '\t']) {
            break;
        }
        end = value.len() - rest.len() + line_len(rest);
    }
    end
}

fn redact_urls(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for part in
        text.split_inclusive(|ch: char| ch.is_whitespace() || matches!(ch, '\'' | '"' | '<' | '>'))
    {
        let word = part.trim_end_matches(|ch: char| {
            ch.is_whitespace() || matches!(ch, '\'' | '"' | '<' | '>')
        });
        if let Some((prefix, rest)) = word
            .split_once("://")
            .or_else(|| word.strip_prefix("//").map(|rest| ("", rest)))
        {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            result.push_str(prefix);
            result.push_str(if word.starts_with("//") { "//" } else { "://" });
            if let Some((_, host)) = rest[..end].rsplit_once('@') {
                result.push_str("[hidden]@");
                result.push_str(host);
            } else {
                result.push_str(&rest[..end]);
            }
            if let Some((at, _)) = rest
                .char_indices()
                .skip_while(|(at, _)| *at < end)
                .find(|(_, ch)| matches!(ch, '?' | '#'))
            {
                result.push_str(&rest[end..=at]);
                result.push_str("[hidden]");
            } else {
                result.push_str(&rest[end..]);
            }
        } else if let Some(at) = word
            .starts_with(['/', '?'])
            .then(|| word.find(['?', '#']))
            .flatten()
        {
            result.push_str(&word[..=at]);
            result.push_str("[hidden]");
        } else {
            result.push_str(word);
        }
        result.push_str(&part[word.len()..]);
    }
    result
}

pub(crate) fn decode_escapes(text: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut source = text.as_bytes();
    let mut changed = false;
    while let Some((&first, rest)) = source.split_first() {
        let escaped = match source {
            [b'%', a, b, ..] => hex_byte(*a, *b).map(|byte| (byte, 3)),
            [b'\\', b'x', a, b, ..] => hex_byte(*a, *b).map(|byte| (byte, 4)),
            [b'\\', b'u', b'0', b'0', a, b, ..] => hex_byte(*a, *b).map(|byte| (byte, 6)),
            [b'\\', byte @ (b'\\' | b'"' | b'\'' | b'/'), ..] => Some((*byte, 2)),
            _ => None,
        };
        if let Some((byte, consumed)) = escaped {
            bytes.push(byte);
            source = &source[consumed..];
            changed = true;
        } else {
            bytes.push(first);
            source = rest;
        }
    }
    changed.then(|| String::from_utf8_lossy(&bytes).into_owned())
}

fn hex_byte(a: u8, b: u8) -> Option<u8> {
    Some((char::from(a).to_digit(16)? * 16 + char::from(b).to_digit(16)?) as u8)
}

fn redact_known_secrets(text: &str, secrets: &[&str]) -> String {
    let mut text = text.to_owned();
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        text = text.replace(secret, "[hidden]");
    }
    text
}

pub(crate) fn redact_token_values(text: &str) -> String {
    // External tools may echo OAuth token values in fields that name no key at all, such as a
    // version string or a session title. Strip recognizable token shapes wherever they appear.
    let mut sanitized = String::with_capacity(text.len());
    let mut bearer = false;
    let mut previous_delimiter = "";
    for part in text.split_inclusive(|ch: char| {
        !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '/' | '_' | '-' | '+')
    }) {
        let token = part.trim_end_matches(|ch: char| {
            !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '/' | '_' | '-' | '+')
        });
        let delimiter = &part[token.len()..];
        if !token.is_empty() {
            let already_hidden = previous_delimiter == "[" && token == "hidden" && delimiter == "]";
            if (bearer && !already_hidden)
                || token.contains("ya29.")
                || token.contains("1//")
                || token
                    .split('/')
                    .any(|segment| segment.starts_with("sk-") || segment.starts_with("ghp_"))
                || token
                    .split_once("eyJ")
                    .is_some_and(|(_, jwt)| jwt.matches('.').count() >= 2)
            {
                sanitized.push_str("[hidden]");
                bearer = false;
            } else {
                sanitized.push_str(token);
                bearer = token.eq_ignore_ascii_case("bearer");
            }
        }
        sanitized.push_str(delimiter);
        previous_delimiter = delimiter;
    }
    sanitized
}

fn redact_key_values(text: &str) -> String {
    let is_key_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut sanitized = String::with_capacity(text.len());
    let mut copied = 0;
    for (start, ch) in text.char_indices() {
        let previous = text.as_bytes()[..start].last().copied();
        if start < copied
            || !ch.is_ascii_alphabetic()
            || previous.is_some_and(|b| is_key_char(b.into()))
        {
            continue;
        }
        let word = &text[start..];
        let key_end = word.find(|ch| !is_key_char(ch)).unwrap_or(word.len());
        if !FIELD_KEYS
            .iter()
            .any(|key| word[..key_end].eq_ignore_ascii_case(key))
        {
            continue;
        }
        let mut after_key = &word[key_end..];
        if let Some(quote @ (b'\'' | b'"')) = previous {
            after_key = after_key
                .strip_prefix(char::from(quote))
                .unwrap_or(after_key);
        }
        let trimmed = after_key.trim_start_matches(char::is_whitespace);
        let separator = trimmed
            .strip_prefix(['=', ':'])
            .or_else(|| trimmed.strip_prefix("%3d"))
            .or_else(|| trimmed.strip_prefix("%3D"));
        let value = match separator {
            Some(rest) => rest.trim_start_matches(char::is_whitespace),
            None if trimmed.len() < after_key.len() => trimmed,
            None => continue,
        };
        let value_len = sensitive_value_len(value);
        if value_len > 0 {
            let value_start = text.len() - value.len();
            sanitized.push_str(&text[copied..value_start]);
            sanitized.push_str("[hidden]");
            copied = value_start + value_len;
        }
    }
    sanitized.push_str(&text[copied..]);
    sanitized
}

fn sensitive_value_len(value: &str) -> usize {
    let content = match value.split_at_checked(6) {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("bearer") && rest.starts_with(char::is_whitespace) =>
        {
            rest.trim_start_matches(char::is_whitespace)
        }
        _ => value,
    };
    let prefix_len = value.len() - content.len();
    if let Some(quote @ ('\'' | '"')) = content.chars().next() {
        let mut escaped = false;
        for (index, ch) in content[1..].char_indices() {
            if ch == quote && !escaped {
                return prefix_len + index + 2;
            }
            escaped = ch == '\\' && !escaped;
        }
        return value.len();
    }
    let bare = content.strip_prefix("[hidden]").unwrap_or(content);
    let bare_len = bare
        .find(|ch: char| {
            ch.is_whitespace() || matches!(ch, '&' | ',' | ';' | '}' | ']' | '\'' | '"')
        })
        .unwrap_or(bare.len());
    value.len() - bare.len() + bare_len
}

#[cfg(test)]
mod tests {
    use super::{redact_bytes, redact_json, redact_text};
    use serde_json::json;

    #[test]
    fn redacts_sensitive_assignments_without_changing_other_keys() {
        let input = r#"ACCESS_Token=one refresh_token: two ID_Token%3dthree CLIENT_SECRET%3Dfour API_KEY five "password": "six \" in quotes" other_password=visible"#;
        let expected = r#"ACCESS_Token=[hidden] refresh_token: [hidden] ID_Token%3d[hidden] CLIENT_SECRET%3D[hidden] API_KEY [hidden] "password": [hidden] other_password=visible"#;
        assert_eq!(redact_text(input, &[]), expected);
        assert_eq!(redact_text(expected, &[]), expected);
        assert_eq!(
            redact_text("password=Bearer secret&api_key='two words'", &[]),
            "password=[hidden]&api_key=[hidden]"
        );
        assert_eq!(redact_text("Bearer [hidden]", &[]), "Bearer [hidden]");
    }

    #[test]
    fn redacts_environment_and_generic_keys_in_text_and_structured_details() {
        for key in [
            "OPENAI_API_KEY",
            "codex_api_key",
            "Codex_Access_Token",
            "secret",
            "key",
        ] {
            let text = format!("{key}=fixture-value");
            assert_eq!(redact_text(&text, &[]), format!("{key}=[hidden]"));
            let mut data = json!({(key): "fixture-value", "monkey": "visible"});
            redact_json(&mut data);
            assert_eq!(data, json!({(key): "[hidden]", "monkey": "visible"}));
        }
        assert_eq!(
            redact_text("task-name sk-fixture-value path/ghp_fixture", &[]),
            "task-name [hidden] [hidden]"
        );
    }

    #[test]
    fn redacts_basic_credentials_and_cookie_headers_idempotently() {
        // An HTTP header block: each cookie value runs to the end of its line.
        let headers = "GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic dXNlcjpwYXNz==\r\nCookie: SAPISID=fixture-a; SID=fixture-b; Path=/\r\nSet-Cookie: sid=fixture-c; Expires=Wed, 21 Oct 2015 07:28:00 GMT; HttpOnly\r\nAccept: */*\r\nProxy-Authorization: basic fixture-d\r\n";
        let expected = "GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic [hidden]\r\nCookie: [hidden]\r\nSet-Cookie: [hidden]\r\nAccept: */*\r\nProxy-Authorization: basic [hidden]\r\n";
        assert_eq!(redact_text(headers, &[]), expected);
        assert_eq!(redact_text(expected, &[]), expected);

        let dump = r#"{"cookie": "SAPISID=fixture-a", "accept": "*/*"} {'Set-Cookie': ['sid=fixture-b; Path=/', 'other=fixture-c'], 'host': 'example.com'} {'Authorization': 'Basic fixture-d'} authorization=basic fixture-e"#;
        let expected = r#"{"cookie": [hidden], "accept": "*/*"} {'Set-Cookie': [hidden], 'host': 'example.com'} {'Authorization': [hidden]} authorization=basic [hidden]"#;
        assert_eq!(redact_text(dump, &[]), expected);
        assert_eq!(redact_text(expected, &[]), expected);

        let headers = "cookies: 3 cookie_monster=1 Cookie: \nAuthorization: Digest fixture-d\n";
        assert_eq!(
            redact_text(headers, &[]),
            "cookies: 3 cookie_monster=1 Cookie: \nAuthorization: [hidden]\n"
        );
        assert_eq!(
            redact_text("Authorization: Bearer ya29.fixture-e", &[]),
            "Authorization: Bearer [hidden]"
        );
    }

    #[test]
    fn redacts_recognizable_token_shapes_and_known_secrets() {
        let text =
            "jwt eyJhbGciOiJub25lIn0.eyJzdWIiOiJmaXh0dXJlIn0.c2ln refresh 1//fixture-google \
                    access ya29.fixture-google Bearer fixture-bearer done";
        assert_eq!(
            redact_text(text, &[]),
            "jwt [hidden] refresh [hidden] access [hidden] Bearer [hidden] done"
        );
        assert_eq!(
            redact_text("token fixture-secret in text", &["fixture-secret"]),
            "token [hidden] in text"
        );
    }

    #[test]
    fn preserves_allowlisted_action_urls_and_drops_rejected_ones() {
        let allowed = "https://accounts.google.com/o/oauth2/auth?continue=https%3A%2F%2Fantigravity.google.com%2F&hl=en&pli=1";
        let mut data = json!({
            "action_url": allowed,
            "support": "https://support.google.com/accounts/answer/1?hl=en&authuser=0",
            "tokens": {
                "access_token": "fixture-secret",
                "action_url": "https://accounts.google.com/signin?access_token=fixture-secret"
            },
            "rejected": [
                { "action_url": "https://accounts.google.com/signin?state=fixture-secret" },
                { "action_url": "https://accounts.google.com/signin?rapt=fixture-secret" },
                { "action_url": "https://accounts.google.com/signin?session=fixture-secret" },
                { "action_url": "https://evil.example.com/signin?hl=en" },
                { "action_url": "https://user:pass@accounts.google.com/signin" },
                { "action_url": "http://accounts.google.com/signin" },
                { "action_url": "https://accounts.google.com/signin?next=ya29.fixture-secret" }
            ],
            "notes": ["open https://antigravity.google.com/usage?period=week then retry"]
        });
        redact_json(&mut data);
        let text = data.to_string();
        assert!(!text.contains("fixture-secret"), "{text}");
        assert_eq!(data["action_url"].as_str(), Some(allowed));
        // Only `action_url` keeps its parameters; other URL fields stay fully redacted.
        assert_eq!(
            data["support"].as_str(),
            Some("https://support.google.com/accounts/answer/1?[hidden]")
        );
        assert_eq!(data["tokens"]["access_token"], json!("[hidden]"));
        // A link that carries credentials or leaves the allowlist is dropped, not redacted.
        assert!(data["tokens"].get("action_url").is_none(), "{text}");
        for entry in data["rejected"].as_array().unwrap() {
            assert!(entry.get("action_url").is_none(), "{entry}");
        }
        assert_eq!(
            data["notes"][0].as_str(),
            Some("open https://antigravity.google.com/usage?[hidden] then retry")
        );
        // Redaction stays idempotent.
        let once = data.clone();
        redact_json(&mut data);
        assert_eq!(data, once);
    }

    #[test]
    fn keeps_a_safe_action_url_intact_and_hides_a_rejected_one() {
        let mut safe = json!({
            "action_url": "https://accounts.google.com/signin?hl=en&pli=1"
        });
        redact_json(&mut safe);
        assert_eq!(
            safe["action_url"].as_str(),
            Some("https://accounts.google.com/signin?hl=en&pli=1")
        );

        let mut rejected =
            json!({ "action_url": "https://accounts.google.com/signin?state=secret" });
        redact_json(&mut rejected);
        assert_eq!(rejected, json!({}));
    }

    #[test]
    fn decodes_invalid_utf8_output_lossily() {
        let mut bytes = b"Authorization: Bearer fixture\n".to_vec();
        bytes.push(0xff);
        assert_eq!(
            redact_bytes(&bytes),
            "Authorization: Bearer [hidden]\n\u{fffd}"
        );
    }

    #[test]
    fn hides_escaped_and_folded_credentials_and_opaque_url_parameters() {
        for input in [
            r#"{\"refresh_token\": \"fixture-secret\"}"#,
            r#"\u0069d_token=fixture-secret"#,
            "access%255Ftoken%253Dfixture-secret",
            "Authorization: Digest username=\"fixture-secret\", realm=\"safe\"",
            "Authorization: Bearer first, second=fixture-secret",
            "Cookie: session=one\r\n  continued=fixture-secret\r\n",
            "Cookie: [first] continued=fixture-secret",
            r#"cookie: "a=\"fixture-secret\"" "#,
            "https://user:fixture-secret@example.invalid/path",
            "https://example.invalid/path?unlabelled=fixture-secret",
            "https://example.invalid/#fragment=fixture-secret",
            "GET /login?unlabelled=fixture-secret",
            "prefix/ya29.fixture-secret",
            "prefix/1//fixture-secret",
            "prefix/eyJhbGci.fixture-secret.signature",
        ] {
            let redacted = redact_text(input, &[]);
            assert!(!redacted.contains("fixture-secret"), "{redacted}");
            assert_eq!(redact_text(&redacted, &[]), redacted);
        }
    }
}
