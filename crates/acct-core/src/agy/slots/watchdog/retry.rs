//! Only native diagnostics start a retry window. The original prompt and the
//! model's output are never searched for error strings.
use std::{
    collections::HashMap,
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use serde_json::Value;

use crate::{codex::headless::Capture, vault::reject_reparse_or_symlink};

#[derive(Default)]
pub(super) struct RetryWindow {
    since: Option<Instant>,
}

impl RetryWindow {
    pub(super) fn expired(&self, now: Instant, budget: Duration) -> bool {
        self.since
            .is_some_and(|start| now.duration_since(start) >= budget)
    }

    pub(super) fn diagnostic(&mut self, line: &str, now: Instant) {
        let retry = if let Some(json) = line.strip_prefix("AGY_ERROR:") {
            serde_json::from_str::<Value>(json).is_ok_and(|error| {
                let code = &error["error_code"];
                let code = code.as_u64().or_else(|| code.as_str()?.parse().ok());
                let status = error["status"].as_str();
                let retryable = error.get("retryable");
                match (code, status) {
                    (Some(429), Some("RESOURCE_EXHAUSTED")) => {
                        retryable.is_none_or(|flag| flag == true)
                    }
                    (Some(500), Some("INTERNAL"))
                    | (Some(503), Some("UNAVAILABLE"))
                    | (Some(504), Some("DEADLINE_EXCEEDED")) => {
                        retryable.is_some_and(|flag| flag == true)
                    }
                    _ => false,
                }
            })
        } else if let Some(reason) = generation_failure(line) {
            [
                "RESOURCE_EXHAUSTED (code 429)",
                "INTERNAL (code 500)",
                "UNAVAILABLE (code 503)",
                "DEADLINE_EXCEEDED (code 504)",
            ]
            .iter()
            .any(|prefix| reason.starts_with(prefix))
                && reason.contains("retrying in ")
        } else {
            return;
        };
        if retry {
            self.since.get_or_insert(now);
        } else {
            self.since = None;
        }
    }

    pub(super) fn output(&mut self, line: &str) -> bool {
        if !line.starts_with('{') {
            return false;
        }
        let Ok(event) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        let progress = match event["event"].as_str() {
            Some("step_update") => {
                event["step_update"].is_object() && event["step_update"]["error"].is_null()
            }
            Some("result") => event["result"].is_object(),
            None => matches!(event["status"].as_str(), Some("SUCCESS" | "ERROR")),
            _ => false,
        };
        if progress {
            self.since = None;
        }
        progress
    }
}

/// AGY writes Go diagnostics to its own log even when stderr is quiet.
fn generation_failure(line: &str) -> Option<&str> {
    let mut words = line.split_ascii_whitespace();
    let date = words.next()?;
    if date.len() != 5
        || !date.starts_with(['I', 'W', 'E', 'F'])
        || !date[1..].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let time = words.next()?;
    if !time.contains(':')
        || !time
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.'))
    {
        return None;
    }
    words.next()?.parse::<u64>().ok()?;
    let source = words.next()?;
    source
        .strip_prefix("machine_generate.go:")?
        .strip_suffix(']')?
        .parse::<u32>()
        .ok()?;
    let rest = line.split_once(source)?.1.strip_prefix(" Run: attempt ")?;
    let (attempt, reason) = rest.split_once(" failed (")?;
    attempt.parse::<u32>().ok()?;
    Some(reason)
}

/// The native log name has one-second precision. If a second invocation appends
/// to the same file, start at its old EOF and ignore all earlier diagnostics.
pub(super) struct RunLog {
    dir: PathBuf,
    previous: HashMap<OsString, u64>,
    file: Option<File>,
    lines: Capture,
    last_poll: Instant,
}

impl RunLog {
    pub(super) fn before_spawn(home: &Path) -> Option<Self> {
        let dir = home.join("antigravity-cli/log");
        let previous = names(&dir).ok()?;
        Some(Self {
            dir,
            previous,
            file: None,
            lines: Capture::default(),
            last_poll: Instant::now(),
        })
    }

    pub(super) fn poll(&mut self, window: &mut RetryWindow, now: Instant) -> io::Result<()> {
        // AGY normally opens its log at launch. Bound directory scans and log
        // reads so they cannot starve process output or cancellation.
        if now.duration_since(self.last_poll) < Duration::from_millis(200) {
            return Ok(());
        }
        self.last_poll = now;
        self.read_pending(window, now)
    }

    /// A successful step may arrive before the next log poll. Discard queued
    /// retry lines that predate this observed progress, including partial lines.
    pub(super) fn progressed(&mut self, now: Instant) -> io::Result<()> {
        if self.file.is_none() {
            self.read_pending(&mut RetryWindow::default(), now)?;
        }
        if let Some(file) = self.file.as_mut() {
            file.seek(SeekFrom::End(0))?;
            self.lines = Capture::default();
        }
        Ok(())
    }

    fn read_pending(&mut self, window: &mut RetryWindow, now: Instant) -> io::Result<()> {
        if self.file.is_none() {
            let files = names(&self.dir)?;
            let mut changed = files
                .into_iter()
                .filter(|(name, size)| self.previous.get(name) != Some(size));
            let Some((name, size)) = changed.next() else {
                return Ok(());
            };
            if changed.next().is_some() {
                return Err(io::Error::other("ambiguous AGY log"));
            }
            let offset = self
                .previous
                .get(&name)
                .copied()
                .filter(|old| *old < size)
                .unwrap_or(0);
            let path = self.dir.join(name);
            crate::vault::check_file(&path).map_err(io::Error::other)?;
            let mut file = File::open(path)?;
            file.seek(SeekFrom::Start(offset))?;
            self.file = Some(file);
            self.previous.clear();
        }
        let mut bytes = [0; 16384];
        let file = self.file.as_mut().expect("opened AGY log");
        for _ in 0..16 {
            let n = file.read(&mut bytes)?;
            self.lines.feed_with(&bytes[..n], false, |line| {
                if line.contains("machine_generate.go:") {
                    window.diagnostic(line, now);
                }
            });
            if n < bytes.len() {
                break;
            }
        }
        Ok(())
    }
}

fn names(dir: &Path) -> io::Result<HashMap<OsString, u64>> {
    reject_reparse_or_symlink(dir.parent().expect("AGY directory")).map_err(io::Error::other)?;
    reject_reparse_or_symlink(dir).map_err(io::Error::other)?;
    let mut files = HashMap::new();
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(files),
        other => other?,
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if entry.file_type()?.is_file()
            && name.to_str().is_some_and(|name| {
                name.strip_prefix("cli-")
                    .and_then(|s| s.strip_suffix(".log"))
                    .is_some_and(|stamp| {
                        stamp.len() == 15
                            && stamp.bytes().enumerate().all(|(i, c)| {
                                if i == 8 {
                                    c == b'_'
                                } else {
                                    c.is_ascii_digit()
                                }
                            })
                    })
            })
        {
            // NTFS directory entries can retain the old length until AGY closes
            // its writer. Read the current EOF through a separate file handle.
            #[cfg(windows)]
            let size = {
                let path = entry.path();
                crate::vault::check_file(&path).map_err(io::Error::other)?;
                File::open(path)?.metadata()?.len()
            };
            #[cfg(not(windows))]
            let size = entry.metadata()?.len();
            files.insert(name, size);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    const RETRY: &str = "I1214 21:53:09.449945     498 machine_generate.go:598] Run: attempt 1 failed (RESOURCE_EXHAUSTED (code 429)), retrying in 4s";
    const DIAG: &str =
        r#"AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":true}"#;

    #[test]
    fn only_continuous_retries_consume_the_window() {
        let mut window = RetryWindow::default();
        let budget = Duration::from_secs(180);
        let now = Instant::now() + Duration::from_secs(600);
        window.output(DIAG);
        window.diagnostic(&format!("quotation: {RETRY}"), now);
        assert!(!window.expired(now + budget, budget));
        window.diagnostic(RETRY, now);
        window.diagnostic(DIAG, now + Duration::from_secs(179));
        assert!(!window.expired(now + Duration::from_secs(179), budget));
        assert!(window.expired(now + budget, budget));
        window.output(r#"{"event":"step_update","step_update":{"text":"working"}}"#);
        assert!(!window.expired(now + budget * 4, budget));
        window.diagnostic(DIAG, now + budget * 4);
        assert!(!window.expired(now + budget * 4, budget));
        assert!(window.expired(now + budget * 5, budget));
    }

    #[test]
    fn refusals_and_terminal_results_clear_a_previous_retry() {
        let mut window = RetryWindow::default();
        let now = Instant::now();
        for refusal in [
            r#"AGY_ERROR: {"status":"PERMISSION_DENIED","error_code":403,"retryable":true}"#,
            r#"AGY_ERROR: {"status":"UNAUTHENTICATED","error_code":401}"#,
            r#"AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":false}"#,
            "AGY_ERROR: bad diagnostic",
        ] {
            window.diagnostic(DIAG, now);
            window.diagnostic(refusal, now);
            assert!(window.since.is_none());
        }
        window.diagnostic(
            r#"AGY_ERROR: {"status":"UNAVAILABLE","error_code":"503","retryable":true}"#,
            now,
        );
        assert_eq!(window.since, Some(now));
        window.output(r#"{"event":"result","result":{"status":"SUCCESS","response":"429"}}"#);
        assert!(window.since.is_none());
    }

    #[test]
    fn ignores_prior_failures_when_native_reuses_the_same_log_name() {
        use std::io::Write;
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("antigravity-cli/log");
        fs::create_dir_all(&dir).unwrap();
        let mut file = File::create(dir.join("cli-20261214_220755.log")).unwrap();
        writeln!(file, "{RETRY}").unwrap();
        let mut tail = RunLog::before_spawn(home.path()).unwrap();
        let mut window = RetryWindow::default();
        let now = Instant::now() + Duration::from_secs(1);
        writeln!(file, "new invocation").unwrap();
        tail.poll(&mut window, now).unwrap();
        assert!(window.since.is_none());
        writeln!(file, "{RETRY}").unwrap();
        tail.poll(&mut window, now + Duration::from_secs(1))
            .unwrap();
        assert_eq!(window.since, Some(now + Duration::from_secs(1)));
    }

    #[test]
    fn progress_before_the_first_poll_cancels_already_logged_retries() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("antigravity-cli/log");
        fs::create_dir_all(&dir).unwrap();
        let mut tail = RunLog::before_spawn(home.path()).unwrap();
        let mut window = RetryWindow::default();
        let now = Instant::now();
        fs::write(dir.join("cli-20261214_220755.log"), format!("{RETRY}\n")).unwrap();
        assert!(window.output(r#"{"event":"step_update","step_update":{"text":"resumed"}}"#));
        tail.progressed(now).unwrap();
        tail.poll(&mut window, now + Duration::from_secs(1))
            .unwrap();
        assert!(!window.expired(now + Duration::from_secs(181), Duration::from_secs(180)));
    }

    #[test]
    fn reads_only_the_current_private_log_and_handles_split_lines() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("antigravity-cli/log");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cli-20261214_220755.log"), format!("{RETRY}\n")).unwrap();
        let mut tail = RunLog::before_spawn(home.path()).unwrap();
        let mut window = RetryWindow::default();
        let now = Instant::now() + Duration::from_secs(1);
        tail.poll(&mut window, now).unwrap();
        assert!(window.since.is_none());
        let file = dir.join("cli-20261214_221755.log");
        fs::write(&file, &RETRY[..40]).unwrap();
        tail.poll(&mut window, now + Duration::from_secs(1))
            .unwrap();
        assert!(window.since.is_none());
        fs::write(&file, format!("{RETRY}\n")).unwrap();
        tail.poll(&mut window, now + Duration::from_secs(2))
            .unwrap();
        assert_eq!(window.since, Some(now + Duration::from_secs(2)));
    }
}
