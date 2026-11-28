//! JSON-over-stdio adapter for external AI processes.
//!
//! The adapter writes a JSON request line to the child's stdin and reads a
//! JSON response line on stdout. The protocol is deliberately MINIMAL and
//! deterministic:
//!
//!   request:  {"op":"on_message","msg_id":"...","type":3,"sender":"...","text":"...","has_seed":false}
//!   response: {"decision":"reply_draft","text":"..."}
//!
//! Any mismatch or failure is a clean AiError, never a panic.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use crate::{AiAdapter, AiDecision, AiDecisionKind, AiError, AiInbound};

pub struct StdioAiAdapter {
    program: String,
    args: Vec<String>,
}

impl StdioAiAdapter {
    pub fn new(program: &str, args: Vec<String>) -> Self {
        Self {
            program: program.to_string(),
            args,
        }
    }
}

impl AiAdapter for StdioAiAdapter {
    fn name(&self) -> &str {
        "stdio"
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
        let output = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AiError::Unavailable(format!("spawn failed: {}", e)))?;
        let mut child = output;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| AiError::Unavailable("child stdin missing".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AiError::Unavailable("child stdout missing".into()))?;
        let stdin_handle = std::thread::spawn(move || {
            let _ = stdin.write_all(stdin_data.as_bytes());
            let _ = stdin.write_all(b"\n");
            let _ = stdin.flush();
        });
        let mut reader = BufReader::new(&mut stdout);
        let mut line = String::new();
        // Read at most 8KB from stdout
        let _ = reader.by_ref().take(8192).read_line(&mut line);
        let _ = stdin_handle.join();
        let status = child.wait().map_err(|e| AiError::Internal(e.to_string()))?;
        if !status.success() {
            return Err(AiError::Unavailable(format!(
                "child exited with {}",
                status
            )));
        }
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
            seed_announcement: None, // seed announcements are always operator-gated; AI cannot set one
        })
    }
}

use std::io::Read;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_program_is_clean_error() {
        let mut a = StdioAiAdapter::new("/nonexistent/binary-xyz", vec![]);
        let msg = AiInbound {
            msg_id_hex: "aa".into(),
            msg_type: 3,
            sender_fingerprint_hex: "bb".into(),
            text: Some("hi".into()),
            seed: None,
            seed_sampler: None,
            readout_available: false,
        };
        let err = a.on_message(&msg).unwrap_err();
        assert!(matches!(err, AiError::Unavailable(_)));
    }
}
