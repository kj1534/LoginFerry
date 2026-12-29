//! Explicit foreground service, reachable only on the same loopback port.
//! One pairing per process. The browser keeps the capability in memory.
mod host_overview;
mod http;
mod operations;

use acct_core::{paths::Paths, CoreError};
use http::{Request, Response};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{
    io::{self, IsTerminal},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const PAIR_TTL: Duration = Duration::from_secs(120);
const SESSION_TTL: Duration = Duration::from_secs(15 * 60);
const CONNECTIONS: usize = 4;
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("Secure randomness unavailable"))?;
    Ok(bytes)
}

fn opaque<const N: usize>() -> Result<String, Response> {
    use std::fmt::Write;
    let mut id = String::with_capacity(N * 2);
    for byte in
        random::<N>().map_err(|_| Response::error("500 Internal Server Error", "unavailable"))?
    {
        write!(id, "{byte:02x}").expect("writing a string");
    }
    Ok(id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn decode<T: DeserializeOwned>(input: &[u8]) -> Result<T, Response> {
    serde_json::from_slice(input).map_err(|_| Response::error("400 Bad Request", "invalid_request"))
}

fn busy() -> Response {
    Response::error("409 Conflict", "busy")
}
fn limited() -> Response {
    Response::error("429 Too Many Requests", "slow_down")
}

struct Session {
    host_overview: bool,
    key: hmac::Key,
    pairing: Option<hmac::Tag>,
    capability: Option<hmac::Tag>,
    deadline: Instant,
    denied: u8,
    requests: u8,
    reset: Instant,
    operations: operations::Operations,
}

impl Session {
    fn new(host_overview: bool) -> io::Result<(Self, String)> {
        let code: String = random::<16>()?
            .iter()
            .map(|byte| ALPHABET[(byte & 31) as usize] as char)
            .collect();
        let key = hmac::Key::new(hmac::HMAC_SHA256, &random::<32>()?);
        let pairing = Some(hmac::sign(&key, code.as_bytes()));
        let now = Instant::now();
        Ok((
            Self {
                host_overview,
                key,
                pairing,
                capability: None,
                deadline: now + PAIR_TTL,
                denied: 0,
                requests: 0,
                reset: now,
                operations: Default::default(),
            },
            code,
        ))
    }

    fn valid(&self, tag: Option<&hmac::Tag>, input: &str) -> bool {
        tag.is_some_and(|tag| hmac::verify(&self.key, input.as_bytes(), tag.as_ref()).is_ok())
    }

    fn api(&mut self, paths: &Paths, request: Request) -> Result<Value, Response> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(Response::error("410 Gone", "expired"));
        }
        if now >= self.reset {
            self.requests = 0;
            self.reset = now + Duration::from_secs(10);
        }
        if self.requests >= 30 {
            return Err(limited());
        }
        self.requests += 1;
        if request.route == "/api/pair" {
            if self.pairing.is_none() {
                return Err(Response::error("409 Conflict", "already_paired"));
            }
            let Pair { code } = decode(&request.body)?;
            let code: String = code
                .chars()
                .filter(|c| !matches!(c, '-' | ' '))
                .map(|c| c.to_ascii_uppercase())
                .collect();
            if !self.valid(self.pairing.as_ref(), &code) {
                self.denied += 1;
                if self.denied >= 5 {
                    self.deadline = now;
                    return Err(Response::error("429 Too Many Requests", "pair_locked"));
                }
                return Err(Response::error("401 Unauthorized", "bad_code"));
            }
            let token = opaque::<32>()?;
            self.capability = Some(hmac::sign(&self.key, token.as_bytes()));
            self.pairing = None;
            self.denied = 0;
            self.deadline = now + SESSION_TTL;
            return Ok(json!({"session":token,"seconds":SESSION_TTL.as_secs(),
                "host_overview":self.host_overview}));
        }
        if !self.valid(self.capability.as_ref(), &request.token) {
            return Err(Response::error("401 Unauthorized", "expired"));
        }
        if request.route == "/api/end" {
            let _: Empty = decode(&request.body)?;
            self.capability = None;
            self.deadline = now;
            return Ok(json!({}));
        }
        if request.route == "/api/host-overview" {
            if !self.host_overview {
                return Err(Response::error("404 Not Found", "not_found"));
            }
            let _: Empty = decode(&request.body)?;
            return host_overview::read(paths);
        }
        self.operations.handle(paths, request)
    }
}

struct Server {
    host: String,
    paths: Paths,
    state: Mutex<Session>,
}

impl Server {
    fn dispatch(&self, request: Request) -> Response {
        match request.route.as_str() {
            "/" => Response::asset("text/html", include_str!("index.html")),
            "/app.js" => Response::asset("text/javascript", include_str!("app.js")),
            "/app.css" => Response::asset("text/css", include_str!("app.css")),
            "/icon.svg" => Response::asset("image/svg+xml", include_str!("icon.svg")),
            _ => {
                let Ok(mut state) = self.state.try_lock() else {
                    return busy();
                };
                state
                    .api(&self.paths, request)
                    .map(Response::json)
                    .unwrap_or_else(|error| error)
            }
        }
    }

    fn serve_one(&self, mut stream: TcpStream) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let response = http::read(&mut stream, &self.host)
            .map(|request| self.dispatch(request))
            .unwrap_or_else(|error| error);
        let _ = response.write(&mut stream);
    }

    fn serve(self, listener: TcpListener) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        let server = Arc::new(self);
        let mut connections = Vec::<thread::JoinHandle<()>>::new();
        loop {
            match server.state.try_lock() {
                Ok(session) if Instant::now() >= session.deadline => break,
                Err(std::sync::TryLockError::Poisoned(_)) => break,
                _ => {}
            }
            connections.retain(|handle| !handle.is_finished());
            match listener.accept() {
                Ok((stream, address))
                    if address.ip().is_loopback() && connections.len() < CONNECTIONS =>
                {
                    let worker = Arc::clone(&server);
                    connections
                        .push(thread::Builder::new().spawn(move || worker.serve_one(stream))?);
                }
                Ok(_) => thread::sleep(Duration::from_millis(20)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(40))
                }
                Err(error) => return Err(error),
            }
        }
        drop(listener);
        for job in connections {
            let _ = job.join();
        }
        Ok(())
    }
}

pub(super) fn run(
    paths: Paths,
    port: u16,
    json: bool,
    host_overview: bool,
) -> Result<(), CoreError> {
    if json || !io::stderr().is_terminal() {
        return Err(CoreError::InvalidArgs(
            "Run acct web in a private interactive terminal without --json".into(),
        ));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let host = listener.local_addr()?.to_string();
    let (session, code) = Session::new(host_overview)?;
    eprintln!("LoginFerry   http://{host}\nPair within 2 minutes   {}-{}-{}-{}\nOne 15-minute session. Ctrl+C stops the server.",&code[..4],&code[4..8],&code[8..12],&code[12..]);
    drop(code);
    Server {
        host,
        paths,
        state: Mutex::new(session),
    }
    .serve(listener)?;
    eprintln!("LoginFerry session closed.");
    Ok(())
}

#[cfg(test)]
mod tests;
