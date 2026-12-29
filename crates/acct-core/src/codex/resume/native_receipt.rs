//! Streaming receipt for this invocation's own stdout. Never persist or log
//! response bodies. A completed rollout by itself is not a successful RPC.
use serde::Deserialize;
use std::{
    io::{self, Read},
    sync::mpsc::{sync_channel, Receiver},
    thread,
};
const LIMIT: usize = 1 << 20;

pub(super) struct Completion {
    turn: Option<String>,
}
impl Completion {
    pub(super) fn matches(&self, id: &str) -> bool {
        self.turn.as_deref().is_none_or(|v| v == id)
    }
}
#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    thread_id: Option<String>,
    turn_id: Option<String>,
    usage: Option<Usage>,
    #[serde(default)]
    error: Option<serde::de::IgnoredAny>,
}
#[derive(Deserialize)]
struct Usage {
    input_tokens: u64,
    output_tokens: u64,
}
struct Scan<'a> {
    thread: &'a str,
    step: u8,
    turn: Option<String>,
}
impl Scan<'_> {
    fn consume(&mut self, line: &[u8]) -> Option<()> {
        let e: Event = serde_json::from_slice(line).ok()?;
        if e.error.is_some()
            || e.thread_id.as_ref().is_some_and(|v| v != self.thread)
            || e.turn_id.as_deref().is_some_and(|v| !super::valid_turn(v))
        {
            return None;
        }
        if let Some(t) = e.turn_id {
            if self.turn.as_ref().is_some_and(|v| v != &t) {
                return None;
            }
            self.turn = Some(t);
        }
        match (self.step, e.kind.as_str()) {
            (0, "thread.started") if e.thread_id.as_deref() == Some(self.thread) => self.step = 1,
            (1, "turn.started") => self.step = 2,
            (2, "item.started" | "item.updated" | "item.completed") => {}
            (2, "turn.completed") => {
                let u = e.usage?;
                if u.input_tokens == 0 && u.output_tokens == 0 {
                    return None;
                }
                self.step = 3;
            }
            _ => return None,
        }
        Some(())
    }
}
fn scan(mut reader: impl Read, thread_id: &str) -> Option<Completion> {
    let mut scan = Scan {
        thread: thread_id,
        step: 0,
        turn: None,
    };
    let mut valid = true;
    let mut line = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if n == 0 {
            break;
        }
        if !valid {
            continue;
        } // Drain without retaining any more content.
        for &b in &buf[..n] {
            if b == b'\n' {
                if scan.consume(&line).is_none() {
                    valid = false;
                    break;
                }
                line.clear();
            } else if line.len() >= LIMIT {
                valid = false;
                break;
            } else {
                line.push(b);
            }
        }
    }
    if valid && line.is_empty() && scan.step == 3 {
        Some(Completion { turn: scan.turn })
    } else {
        None
    }
}
pub(super) fn start_reader(
    reader: impl Read + Send + 'static,
    thread_id: String,
) -> io::Result<Receiver<Option<Completion>>> {
    let (tx, rx) = sync_channel(1);
    thread::Builder::new()
        .name("resume-native-receipt".into())
        .spawn(move || {
            let _ = tx.send(scan(reader, &thread_id));
        })?;
    Ok(rx)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_one_native_transaction_is_required_even_when_root_and_rollout_look_successful() {
        let start = r#"{"type":"thread.started","thread_id":"expected"}"#;
        let turn = r#"{"type":"turn.started","turn_id":"new"}"#;
        let done = r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":2}}"#;
        let wire = |rows: &[&str]| format!("{}\n", rows.join("\n"));
        let ok = scan(wire(&[start, turn, done]).as_bytes(), "expected").unwrap();
        assert!(ok.matches("new") && !ok.matches("different"));
        for rows in [
            vec![turn, done],
            vec![start, turn],
            vec![start, done],
            vec![start, turn, turn, done],
            vec![start, turn, done, done],
            vec![start, turn, r#"{"type":"turn.failed"}"#, done],
            vec![start, turn, r#"{"type":"turn.completed"}"#],
            vec![
                start,
                turn,
                r#"{"type":"turn.completed","turn_id":"other","usage":{"input_tokens":5,"output_tokens":5}}"#,
            ],
        ] {
            assert!(scan(wire(&rows).as_bytes(), "expected").is_none());
        }
        assert!(scan(wire(&[start, turn, done]).as_bytes(), "foreign").is_none());
        assert!(scan(wire(&[start, turn, done]).trim_end().as_bytes(), "expected").is_none());
        assert!(scan([b'x'; 64].as_slice(), "expected").is_none());
    }
}
