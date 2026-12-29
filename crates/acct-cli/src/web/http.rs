//! One bounded HTTP/1.1 request per connection. The listener serves a fixed
//! page and JSON operations on the same numeric loopback origin.
use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 512;
const READ_LIMIT: Duration = Duration::from_secs(3);
pub(super) struct Request {
    pub route: String,
    pub token: String,
    pub body: Vec<u8>,
}
pub(super) struct Response {
    status: &'static str,
    kind: &'static str,
    body: String,
}

impl Response {
    pub fn json(data: Value) -> Self {
        Self {
            status: "200 OK",
            kind: "application/json",
            body: data.to_string(),
        }
    }
    pub fn error(status: &'static str, reason: &'static str) -> Self {
        Self {
            status,
            ..Self::json(json!({"error":reason}))
        }
    }
    pub fn asset(kind: &'static str, body: &'static str) -> Self {
        Self {
            status: "200 OK",
            kind,
            body: body.into(),
        }
    }
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        write!(out,"HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\nContent-Length: {}\r\n\
            Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\
            Referrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n\
            Cross-Origin-Resource-Policy: same-origin\r\n\
            Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\r\n",
            self.status,self.kind,self.body.len())?;
        out.write_all(self.body.as_bytes())
    }
}

fn invalid() -> Response {
    Response::error("400 Bad Request", "invalid_request")
}

pub(super) fn read(stream: &mut TcpStream, host: &str) -> Result<Request, Response> {
    let deadline = Instant::now() + READ_LIMIT;
    let mut buffer = [0; MAX_HEAD + MAX_BODY];
    let mut next = |out: &mut [u8]| -> Result<usize, Response> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(invalid)?;
        stream.set_read_timeout(Some(left)).map_err(|_| invalid())?;
        let n = stream.read(out).map_err(|_| invalid())?;
        if n == 0 {
            return Err(invalid());
        }
        Ok(n)
    };
    let mut used = 0;
    let head = loop {
        let previous = used;
        used += next(&mut buffer[used..])?;
        let start = previous.saturating_sub(3);
        if let Some(pos) = buffer[start..used]
            .windows(4)
            .position(|b| b == b"\r\n\r\n")
        {
            break start + pos + 4;
        }
        if used >= MAX_HEAD {
            return Err(invalid());
        }
    };
    if head > MAX_HEAD {
        return Err(invalid());
    }
    let (mut request, size) = parse_head(&buffer[..head], host)?;
    if used > head + size {
        return Err(invalid());
    }
    while used < head + size {
        used += next(&mut buffer[used..head + size])?
    }
    request.body.extend_from_slice(&buffer[head..used]);
    Ok(request)
}

fn parse_head(bytes: &[u8], host: &str) -> Result<(Request, usize), Response> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut parsed = httparse::Request::new(&mut headers);
    if parsed.parse(bytes).map_err(|_| invalid())? != httparse::Status::Complete(bytes.len())
        || parsed.version != Some(1)
    {
        return Err(invalid());
    }
    for (i, field) in parsed.headers.iter().enumerate() {
        if parsed.headers[..i]
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case(field.name))
            || ["transfer-encoding", "content-encoding", "upgrade", "expect"]
                .iter()
                .any(|key| field.name.eq_ignore_ascii_case(key))
        {
            return Err(invalid());
        }
    }
    let header = |name: &str| {
        parsed
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value)
    };
    let origin = format!("http://{host}");
    let post = parsed.method == Some("POST");
    if header("host") != Some(host.as_bytes())
        || header("origin").is_some_and(|value| value != origin.as_bytes())
        || (post && header("origin").is_none())
        || header("sec-fetch-site").is_some_and(|value| !matches!(value, b"same-origin" | b"none"))
    {
        return Err(Response::error("403 Forbidden", "wrong_origin"));
    }
    let route = parsed.path.ok_or_else(invalid)?;
    let size = if post {
        if !matches!(
            route,
            "/api/pair"
                | "/api/status"
                | "/api/host-overview"
                | "/api/quota"
                | "/api/prepare"
                | "/api/switch"
                | "/api/end"
        ) {
            return Err(Response::error("404 Not Found", "not_found"));
        }
        if header("content-type") != Some(b"application/json") {
            return Err(invalid());
        }
        let len = header("content-length").ok_or_else(invalid)?;
        if len.is_empty() || !len.iter().all(u8::is_ascii_digit) {
            return Err(invalid());
        }
        std::str::from_utf8(len)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| (2..=MAX_BODY).contains(n))
            .ok_or_else(invalid)?
    } else if parsed.method == Some("GET")
        && matches!(route, "/" | "/app.css" | "/app.js" | "/icon.svg")
        && header("content-length").is_none()
    {
        0
    } else {
        return Err(Response::error("404 Not Found", "not_found"));
    };
    let token =
        std::str::from_utf8(header("x-acct-session").unwrap_or_default()).map_err(|_| invalid())?;
    if token.len() > 64 {
        return Err(invalid());
    }
    Ok((
        Request {
            route: route.into(),
            token: token.into(),
            body: Vec::with_capacity(size),
        },
        size,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_cross_site_ambiguous_and_unbounded_requests() {
        let host = "127.0.0.1:58987";
        let base=format!("POST /api/status HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n");
        for base in [
            base.clone(),
            base.replace("/api/status", "/api/host-overview"),
        ] {
            assert!(parse_head(base.as_bytes(), host).is_ok());
            for invalid in [
                base.replace("POST", "GET"),
                base.replace(" HTTP/1.1", "?id=target HTTP/1.1"),
                base.replace("POST", "OPTIONS"),
                base.replace("http://127.0.0.1", "http://other.test"),
                base.replace("Host: 127.0.0.1", "Host: localhost"),
                base.replace("Origin:", "Not-Origin:"),
                base.replace("Length: 2", "Length: 513"),
                base.replace("Length: 2", "Length: -8"),
                base.replace("Length: 2", "Length: 2\r\nContent-Length: 2"),
                base.replace("Length: 2", "Length: 2\r\nTransfer-Encoding: chunked"),
                base.replace("Length: 2", "Length: 2\r\nSec-Fetch-Site: cross-site"),
                base.replace("application/json", "text/plain"),
            ] {
                assert!(parse_head(invalid.as_bytes(), host).is_err());
            }
        }
    }
}
