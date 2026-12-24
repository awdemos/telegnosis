//! JSON-over-stdio adapter for external AI processes.
//!
//! The adapter writes a JSON request line to the child's stdin and reads a
//! JSON response line on stdout. The protocol is deliberately MINIMAL and
//! deterministic:
//!
//!   request:  {"op":"on_message","msg_id":"...","type":3,"sender":"...","text":"...","has_seed":false}
//!   response: {"decision":"reply_draft","text":"..."}
//!
//! On Unix the adapter uses non-blocking pipe descriptors and `poll` with an
//! absolute deadline on the calling thread (no helper threads at all), so even a
//! daemonized (`setsid`) grandchild that escapes the child's process group and
//! keeps pipes open cannot hang `on_message` or leak threads. Child stderr is
//! discarded, stdout lines are bounded, and cleanup kills/reaps the process group.

use std::process::{Child, Command, Stdio};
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
    cancel_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl StdioAiAdapter {
    pub fn new(program: &str, args: Vec<String>) -> Self {
        Self {
            program: program.to_string(),
            args,
            timeout: DEFAULT_TIMEOUT,
            cancel_flag: None,
        }
    }

    /// Attach a shared cancellation flag: when set to true, an in-progress roundtrip
    /// aborts promptly and `on_message` kills/reaps its child group via normal cleanup.
    pub fn with_cancel_flag(mut self, flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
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
            .map_err(|e| AiError::BadResponse(format!("bad json: {e}")))?;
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
            other => return Err(AiError::BadResponse(format!("unknown decision: {other}"))),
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

    fn build_request(&self, msg: &AiInbound) -> Result<String, AiError> {
        let request = serde_json::json!({
            "op": "on_message",
            "msg_id": msg.msg_id_hex,
            "type": msg.msg_type,
            "sender": msg.sender_fingerprint_hex,
            "text": msg.text,
            "has_seed": msg.seed.is_some(),
            "has_readout": msg.readout_available,
        });
        serde_json::to_string(&request).map_err(|e| AiError::BadResponse(e.to_string()))
    }

    fn finish_after_line(
        &self,
        child: &mut Child,
        line_result: Result<String, AiError>,
    ) -> Result<AiDecision, AiError> {
        match line_result {
            Ok(line) => {
                let natural_status = wait_briefly(child, EXIT_GRACE);
                match natural_status {
                    Some(status) if status.success() => self.decide_from_line(&line),
                    Some(status) => {
                        // Direct child already exited (reaped by try_wait); clean up
                        // any group members still alive before reporting failure.
                        reap_child(child);
                        Err(AiError::Unavailable(format!("child exited with {status}")))
                    }
                    None => {
                        // Child gave a complete line but stayed alive: reap its process
                        // group and use the response line it already produced.
                        reap_child(child);
                        self.decide_from_line(&line)
                    }
                }
            }
            Err(e) => {
                // Timeout errors have already hit the absolute deadline: do not add grace sleep.
                // BadResponse early-EOF gets a tiny 10ms window for child exit status reporting.
                let grace = if matches!(e, AiError::BadResponse(_)) {
                    Duration::from_millis(10)
                } else {
                    Duration::ZERO
                };
                let early = wait_briefly(child, grace);
                reap_child(child);
                match early {
                    Some(status) if !status.success() => {
                        Err(AiError::Unavailable(format!("child exited with {status}")))
                    }
                    _ => Err(e),
                }
            }
        }
    }
}

impl AiAdapter for StdioAiAdapter {
    fn name(&self) -> &str {
        self.name()
    }

    fn on_message(&mut self, msg: &AiInbound) -> Result<AiDecision, AiError> {
        let stdin_data = self.build_request(msg)?;

        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // Isolate child in its own process group so cleanup kills ordinary helpers too.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| AiError::Unavailable(format!("spawn failed: {e}")))?;

        let stdin = match child.stdin.take() {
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

        // `stdin` and `stdout` are owned by the roundtrip helper and dropped BEFORE
        // it returns, so pipes are closed before any process-group cleanup runs.
        #[cfg(unix)]
        let io_result = unix_pipe_roundtrip(
            stdin,
            stdout,
            &stdin_data,
            self.timeout,
            self.cancel_flag.as_deref(),
        );
        #[cfg(not(unix))]
        let io_result = nonunix_pipe_roundtrip(
            stdin,
            stdout,
            &stdin_data,
            self.timeout,
            self.cancel_flag.as_deref(),
        );

        self.finish_after_line(&mut child, io_result)
    }
}

#[cfg(unix)]
fn set_nonblocking(fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
    // SAFETY: fcntl on a valid owned file descriptor with integer commands only.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Unix thread-free roundtrip over O_NONBLOCK pipes. Both pipe handles are dropped
/// on return so no descriptor or thread remains behind for setsid escapees to hold.
#[cfg(unix)]
fn unix_pipe_roundtrip(
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    stdin_data: &str,
    timeout: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, AiError> {
    use std::os::unix::io::AsRawFd;

    let mut stdin_opt = Some(stdin);
    let in_fd = stdin_opt.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1);
    let out_fd = stdout.as_raw_fd();
    set_nonblocking(in_fd).map_err(|e| AiError::Unavailable(format!("fcntl stdin: {e}")))?;
    set_nonblocking(out_fd).map_err(|e| AiError::Unavailable(format!("fcntl stdout: {e}")))?;

    let mut pending = stdin_data.as_bytes().to_vec();
    pending.push(b'\n');
    let mut written = 0usize;
    let mut line: Vec<u8> = Vec::with_capacity(256);
    let mut got_line = false;
    let mut eof = false;
    let mut stdin_closed = false;
    let mut read_chunk = [0u8; 8192];
    let deadline = Instant::now() + timeout;

    while !got_line {
        if cancel
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(false)
        {
            return Err(AiError::Unavailable("cancelled".into()));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(AiError::Unavailable(format!(
                "child timed out after {timeout:?}"
            )));
        }

        // 1. Bounded non-blocking write progress.
        if !stdin_closed && written < pending.len() {
            for _ in 0..16 {
                // SAFETY: writing from a valid slice pointer for `len` bytes to an owned fd.
                let n = unsafe {
                    libc::write(
                        in_fd,
                        pending[written..].as_ptr() as *const libc::c_void,
                        pending.len() - written,
                    )
                };
                if n > 0 {
                    written += n as usize;
                    if written == pending.len() {
                        // Close stdin so child sees EOF after consuming the request.
                        drop(stdin_opt.take());
                        stdin_closed = true;
                        break;
                    }
                } else if n == 0 {
                    break;
                } else {
                    let e = std::io::Error::last_os_error();
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    if e.kind() == std::io::ErrorKind::BrokenPipe {
                        drop(stdin_opt.take());
                        stdin_closed = true;
                        break;
                    }
                    return Err(AiError::Unavailable(format!("stdin write failed: {e}")));
                }
            }
        }

        // 2. Bounded non-blocking read drain (up to MAX_RESPONSE_LINE per pass).
        if !eof {
            for _ in 0..128 {
                // SAFETY: reading into a valid mutable buffer of `read_chunk.len()` bytes on owned fd.
                let n = unsafe {
                    libc::read(
                        out_fd,
                        read_chunk.as_mut_ptr() as *mut libc::c_void,
                        read_chunk.len(),
                    )
                };
                if n > 0 {
                    let slice = &read_chunk[..n as usize];
                    if let Some(pos) = slice.iter().position(|b| *b == b'\n') {
                        line.extend_from_slice(&slice[..=pos]);
                        if line.len() > MAX_RESPONSE_LINE {
                            return Err(AiError::BadResponse("response line exceeds 1 MiB".into()));
                        }
                        got_line = true;
                        break;
                    }
                    line.extend_from_slice(slice);
                    if line.len() > MAX_RESPONSE_LINE {
                        return Err(AiError::BadResponse("response line exceeds 1 MiB".into()));
                    }
                } else if n == 0 {
                    eof = true;
                    if !line.is_empty() {
                        got_line = true;
                    }
                    break;
                } else {
                    let e = std::io::Error::last_os_error();
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(AiError::BadResponse(format!("stdout read failed: {e}")));
                }
            }
        }

        if got_line {
            break;
        }
        if eof && line.is_empty() {
            return Err(AiError::BadResponse(
                "child closed stdout without a response".into(),
            ));
        }

        // 3. poll with a short bounded tick so deadline is always respected.
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 25) as libc::c_int;
        let mut fds = [
            libc::pollfd {
                fd: if !stdin_closed && written < pending.len() {
                    in_fd
                } else {
                    -1
                },
                events: libc::POLLOUT,
                revents: 0,
            },
            libc::pollfd {
                fd: out_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: fds points to a 2-element stack array valid for the poll call duration.
        unsafe {
            libc::poll(fds.as_mut_ptr(), 2, remaining_ms);
        }
    }

    String::from_utf8(line).map_err(|e| AiError::BadResponse(format!("response is not utf-8: {e}")))
}

/// Fallback for non-Unix platforms: bounded worker thread with timeout and no
/// unbounded `join()` after cleanup.
#[cfg(not(unix))]
fn nonunix_pipe_roundtrip(
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    stdin_data: &str,
    timeout: Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<String, AiError> {
    use std::io::{BufRead, Write};
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel::<Result<String, AiError>>();
    let mut req = stdin_data.as_bytes().to_vec();
    req.push(b'\n');
    let worker = std::thread::spawn(move || {
        let res = (|| -> Result<String, AiError> {
            let mut s = stdin;
            s.write_all(&req)
                .map_err(|e| AiError::Unavailable(format!("stdin write failed: {e}")))?;
            let mut line = String::new();
            let mut reader = std::io::BufReader::new(stdout);
            reader
                .read_line(&mut line)
                .map_err(|e| AiError::BadResponse(format!("stdout read failed: {e}")))?;
            if line.len() > MAX_RESPONSE_LINE {
                return Err(AiError::BadResponse("response line exceeds 1 MiB".into()));
            }
            Ok(line)
        })();
        let _ = tx.send(res);
    });
    if cancel
        .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(false)
    {
        drop(rx);
        return Err(AiError::Unavailable("cancelled".into()));
    }
    let out = rx.recv_timeout(timeout).unwrap_or_else(|_| {
        Err(AiError::Unavailable(format!(
            "child timed out after {timeout:?}"
        )))
    });
    // Give worker a brief window to finish after pipes closed/reap, never block forever.
    let end = Instant::now() + Duration::from_millis(200);
    while !worker.is_finished() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(worker);
    out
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
    // If try_wait already reaped the child, do not signal its numeric PGID (reuse safety).
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    #[cfg(unix)]
    kill_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    if pid > 0 {
        // SAFETY: kill(2) with negative pid sends a signal to process group `pid`. No pointers.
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

    #[cfg(unix)]
    #[test]
    fn nonzero_exit_with_empty_or_partial_stdout_maps_to_unavailable() {
        let mut empty =
            StdioAiAdapter::new("sh", vec!["-c".into(), "cat >/dev/null; exit 7".into()]);
        let err = empty.on_message(&sample_msg()).unwrap_err();
        assert!(matches!(err, AiError::Unavailable(_)), "got {err:?}");

        let mut partial = StdioAiAdapter::new(
            "sh",
            vec![
                "-c".into(),
                "cat >/dev/null; printf '{\"decision\":' ; exit 3".into(),
            ],
        );
        let err = partial.on_message(&sample_msg()).unwrap_err();
        assert!(matches!(err, AiError::Unavailable(_)), "got {err:?}");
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
        let script = format!("exec -a {token} sleep 60 & exec sleep 60");
        for _ in 0..5 {
            let mut a = StdioAiAdapter::new("/bin/sh", vec!["-c".into(), script.clone()])
                .with_timeout(Duration::from_millis(120));
            let start = Instant::now();
            let err = a.on_message(&sample_msg()).unwrap_err();
            assert!(matches!(err, AiError::Unavailable(_)));
            assert!(start.elapsed() < Duration::from_secs(2));
        }
        let orphans = count_processes_with_token(&token);
        assert_eq!(
            orphans, 0,
            "orphan grandchild processes survived: {orphans}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn setsid_escapee_cannot_hang_adapter_or_leak_threads() {
        let token = format!("tg-setsid-{}", std::process::id());
        // Python child spawns a setsid grandchild holding stdout open and sleeping,
        // then itself never writes a response. Adapter timeout must still win.
        let script = format!(
            "import subprocess,time; subprocess.Popen(['bash','-c','exec -a {token} sleep 60'], start_new_session=True); time.sleep(60)"
        );
        for _ in 0..4 {
            let mut a = StdioAiAdapter::new("python3", vec!["-c".into(), script.clone()])
                .with_timeout(Duration::from_millis(150));
            let start = Instant::now();
            let err = a.on_message(&sample_msg()).unwrap_err();
            assert!(matches!(err, AiError::Unavailable(_)));
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "setsid escapee delayed adapter past deadline: {:?}",
                start.elapsed()
            );
        }
        // Clean up any setsid escapees (they are outside the killed process group by design).
        let pids = pids_with_token(&token);
        kill_pids(&pids);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            pids_with_token(&token).len(),
            0,
            "cleanup removed all escapees"
        );
    }

    #[cfg(target_os = "linux")]
    fn pids_with_token(token: &str) -> Vec<i32> {
        let mut pids = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for e in entries.flatten() {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                let Ok(pid) = name.parse::<i32>() else {
                    continue;
                };
                if pid == std::process::id() as i32 {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) {
                    let argv0 = bytes.split(|b| *b == 0).next().unwrap_or(&[]);
                    if argv0 == token.as_bytes() {
                        pids.push(pid);
                    }
                }
            }
        }
        pids
    }

    #[cfg(target_os = "linux")]
    fn kill_pids(pids: &[i32]) {
        for &pid in pids {
            // SAFETY: kill(2) on integer pid from our own test-spawned marker processes.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn count_processes_with_token(token: &str) -> usize {
        pids_with_token(token).len()
    }

    #[cfg(not(target_os = "linux"))]
    fn count_processes_with_token(_token: &str) -> usize {
        0
    }

    #[cfg(unix)]
    #[test]
    fn timeout_path_respects_deadline_without_50ms_extra_grace() {
        use std::os::unix::process::CommandExt;
        let a = StdioAiAdapter::new("sh", vec![]);
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        let mut child = cmd.spawn().unwrap();
        let t0 = Instant::now();
        let err = a
            .finish_after_line(
                &mut child,
                Err(AiError::Unavailable("child timed out after 30ms".into())),
            )
            .unwrap_err();
        let elapsed = t0.elapsed();
        assert!(matches!(err, AiError::Unavailable(_)), "got {err:?}");
        assert!(
            elapsed < Duration::from_millis(40),
            "elapsed {elapsed:?} exceeded 40ms"
        );
    }
}
