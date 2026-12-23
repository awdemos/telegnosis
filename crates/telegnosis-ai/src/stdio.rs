//! JSON-over-stdio adapter for external AI processes.
//!
//! The adapter writes a JSON request line to the child's stdin and reads a
//! JSON response line on stdout. The protocol is deliberately MINIMAL and
//! deterministic:
//!
//!   request:  {"op":"on_message","msg_id":"...","type":3,"sender":"...","text":"...","has_seed":false}
//!   response: {"decision":"reply_draft","text":"..."}
//!
//! Child stderr is discarded, stdout lines are bounded, and an overall deadline
//! kills and reaps the child so a misbehaving AI process can never hang the
//! listener or fill an unread pipe buffer. Any failure is a clean AiError.

use std::io::{BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::{AiAdapter, AiDecision, AiDecisionKind, AiError, AiInbound};

/// Default maximum time to wait for a child AI response.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Grace period for a child that already wrote a response line to exit on its own.
const EXIT_GRACE: Duration = Duration::from_millis(200);
/// Maximum response line size (1 MiB).
const MAX_RESPONSE_LINE: usize = 1_048_576;

pub struct StdioAiAdapter {
    program: String,
    args: Vec<String>,
    timeout: Duration,
}

impl StdioAiAdapter {
    pub fn new(program: &str, args: Vec<String>) -> Self {
        Self {
            program: program.to_string(),
            args,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(10));
        self
    }

    pub fn name(&self) -> &str {
        "stdio"
    }

    fn decide_from_line(&self, line: &str) -> Result<AiDecision, AiError> {
        let parsed: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| AiError::BadResponse(format!("bad json: {}", e)))?;
        let decision_raw = parsed
            .get("decision")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AiError::BadResponse("missing decision".into()))?;
        let kind = match decision_raw {
            "reply_draft" => AiDecisionKind::ReplyDraft,
            "announce_seed" => AiDecisionKind::AnnounceSeed,
            "reconstruct_seed" => AiDecisionKind::ReconstructSeed,
            "escalate" => AiDecisionKind::Escalate,
            "ignore" => AiDecisionKind::Ignore,
            other => return Err(AiError::BadResponse(format!("unknown decision: {}", other))),
        };
        Ok(AiDecision {
            kind,
            text: parsed
                .get("text")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            seed_announcement: None,
        })
    }
}

impl AiAdapter for StdioAiAdapter {
    fn name(&self) -> &str {
        self.name()
    }

    fn on_message(&mut self, msg: &AiInbound) -> Result<AiDecision, AiError> {
        let request = serde_json::json!({
            "op": "on_message",
            "msg_id": msg.msg_id_hex,
            "type": msg.msg_type,
            "sender": msg.sender_fingerprint_hex,
            "text": msg.text,
            "has_seed": msg.seed.is_some(),
            "has_readout": msg.readout_available,
        });
        let stdin_data =
            serde_json::to_string(&request).map_err(|e| AiError::BadResponse(e.to_string()))?;

        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // Isolate the child in its own process group so timeouts kill grandchildren
        // too (preventing orphan grandchildren from holding stdout open forever).
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| AiError::Unavailable(format!("spawn failed: {e}")))?;

        let mut stdin = match child.stdin.take() {
            Some(s) => s,
            None => {
                reap_child(&mut child);
                return Err(AiError::Unavailable("child stdin missing".into()));
            }
        };
        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                reap_child(&mut child);
                return Err(AiError::Unavailable("child stdout missing".into()));
            }
        };

        // Worker thread performs blocking pipe I/O. It exits once one complete
        // line (up to MAX_RESPONSE_LINE bytes) or EOF is read, so it never
        // deadlocks on child exit. The parent retains ownership of `child` and
        // can kill/reap it on timeout.
        let (tx, rx) = mpsc::channel::<Result<String, AiError>>();
        let worker = std::thread::spawn(move || {
            let res = run_pipe_io(&mut stdin, stdout, &stdin_data);
            let _ = tx.send(res);
        });

        match rx.recv_timeout(self.timeout) {
            Ok(Ok(line)) => {
                let natural_status = wait_briefly(&mut child, EXIT_GRACE);
                match natural_status {
                    Some(status) if status.success() => {}
                    Some(status) => {
                        reap_child(&mut child);
                        let _ = worker.join();
                        return Err(AiError::Unavailable(format!("child exited with {status}")));
                    }
                    None => {
                        // Child printed a complete line but stayed alive: reap its
                        // process group so pipes and threads are released.
                        reap_child(&mut child);
                    }
                }
                let _ = worker.join();
                self.decide_from_line(&line)
            }
            Ok(Err(e)) => {
                reap_child(&mut child);
                let _ = worker.join();
                Err(e)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                reap_child(&mut child);
                let _ = worker.join();
                Err(AiError::Unavailable(format!(
                    "child timed out after {:?}",
                    self.timeout
                )))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                reap_child(&mut child);
                let _ = worker.join();
                Err(AiError::Internal("AI worker thread disconnected".into()))
            }
        }
    }
}

fn run_pipe_io(
    stdin: &mut impl Write,
    stdout: impl Read,
    stdin_data: &str,
) -> Result<String, AiError> {
    stdin
        .write_all(stdin_data.as_bytes())
        .and_then(|()| stdin.write_all(b"\n"))
        .and_then(|()| stdin.flush())
        .map_err(|e| AiError::Unavailable(format!("stdin write failed: {e}")))?;

    let mut reader = BufReader::new(stdout);
    let mut line = Vec::with_capacity(256);
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| AiError::BadResponse(format!("stdout read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if let Some(pos) = chunk[..n].iter().position(|b| *b == b'\n') {
            line.extend_from_slice(&chunk[..=pos]);
            if line.len() > MAX_RESPONSE_LINE {
                return Err(AiError::BadResponse("response line exceeds 1 MiB".into()));
            }
            break;
        }
        line.extend_from_slice(&chunk[..n]);
        if line.len() > MAX_RESPONSE_LINE {
            return Err(AiError::BadResponse("response line exceeds 1 MiB".into()));
        }
    }
    String::from_utf8(line).map_err(|e| AiError::BadResponse(format!("response is not utf-8: {e}")))
}

fn wait_briefly(child: &mut Child, grace: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

fn reap_child(child: &mut Child) {
    #[cfg(unix)]
    kill_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    if pid > 0 {
        // SAFETY: kill(2) with a negative pid and SIGKILL sends a signal to the
        // process group led by `pid` (created with process_group(0)). No pointers
        // or memory are involved.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_msg() -> AiInbound {
        AiInbound {
            msg_id_hex: "aa".into(),
            msg_type: 3,
            sender_fingerprint_hex: "bb".into(),
            text: Some("hi".into()),
            seed: None,
            seed_sampler: None,
            readout_available: false,
        }
    }

    #[test]
    fn bad_program_is_clean_error() {
        let mut a = StdioAiAdapter::new("/nonexistent/binary-xyz", vec![]);
        let err = a.on_message(&sample_msg()).unwrap_err();
        assert!(matches!(err, AiError::Unavailable(_)));
    }

    #[test]
    fn heavy_stderr_output_does_not_deadlock() {
        let script = "i=0; while [ $i -lt 3000 ]; do printf '012345678901234567890123456789012345678901234567890123456789012345\\n' >&2; i=$((i+1)); done; printf '{\"decision\":\"ignore\"}\\n'";
        let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.into()])
            .with_timeout(Duration::from_secs(5));
        let d = a.on_message(&sample_msg()).expect("heavy stderr ok");
        assert_eq!(d.kind, AiDecisionKind::Ignore);
    }

    #[test]
    fn child_hanging_after_response_line_does_not_hang_adapter() {
        let script = "printf '{\"decision\":\"ignore\"}\\n'; sleep 30";
        let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.into()])
            .with_timeout(Duration::from_secs(5));
        let start = Instant::now();
        let d = a.on_message(&sample_msg()).expect("response used");
        assert_eq!(d.kind, AiDecisionKind::Ignore);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn partial_output_without_newline_times_out_cleanly() {
        let script = "printf '{\"decision\":\"ignore\"'; sleep 30";
        let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.into()])
            .with_timeout(Duration::from_millis(300));
        let start = Instant::now();
        let err = a.on_message(&sample_msg()).unwrap_err();
        assert!(matches!(err, AiError::Unavailable(_)));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn large_200k_response_line_does_not_deadlock() {
        let script = "printf '{\"decision\":\"reply_draft\",\"text\":\"'; head -c 200000 /dev/zero | tr '\\0' 'A'; printf '\"}\\n'";
        let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.into()])
            .with_timeout(Duration::from_secs(5));
        let d = a.on_message(&sample_msg()).expect("large response ok");
        assert_eq!(d.kind, AiDecisionKind::ReplyDraft);
        assert_eq!(d.text.map(|t| t.len()), Some(200_000));
    }

    #[test]
    fn silent_forever_child_is_killed_at_deadline() {
        // Child writes nothing and sleeps forever -> bounded timeout, no lingering child.
        let script = "sleep 30";
        let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.into()])
            .with_timeout(Duration::from_millis(250));
        let start = Instant::now();
        let err = a.on_message(&sample_msg()).unwrap_err();
        assert!(matches!(err, AiError::Unavailable(_)));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn timeout_with_background_grandchild_leaks_no_threads_or_processes() {
        let token = format!("tg-grandchild-{}", std::process::id());
        // Background grandchild inherits stdout and sleeps long after direct shell exits.
        let script = format!("exec -a {token} sleep 60 & exec sleep 60");
        let threads_before = count_threads();
        for _ in 0..5 {
            let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.clone()])
                .with_timeout(Duration::from_millis(120));
            let err = a.on_message(&sample_msg()).unwrap_err();
            assert!(matches!(err, AiError::Unavailable(_)));
        }
        std::thread::sleep(Duration::from_millis(200));
        let threads_after = count_threads();
        assert!(
            threads_after <= threads_before + 1,
            "worker threads leaked: before={threads_before} after={threads_after}"
        );
        let orphans = count_processes_with_token(&token);
        assert_eq!(
            orphans, 0,
            "orphan grandchild processes survived: {orphans}"
        );
    }

    #[cfg(unix)]
    fn count_threads() -> usize {
        std::fs::read_dir("/proc/self/task")
            .map(|d| d.count())
            .unwrap_or(0)
    }

    #[cfg(not(unix))]
    fn count_threads() -> usize {
        0
    }

    #[cfg(target_os = "linux")]
    fn count_processes_with_token(token: &str) -> usize {
        let mut count = 0;
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for e in entries.flatten() {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                if !name.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(format!("/proc/{name}/cmdline")) {
                    let argv0 = bytes.split(|b| *b == 0).next().unwrap_or(&[]);
                    if argv0 == token.as_bytes() {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    #[cfg(not(target_os = "linux"))]
    fn count_processes_with_token(_token: &str) -> usize {
        0
    }
}
