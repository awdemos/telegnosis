//! telegnosis-ai: local AI adapter interface.
//!
//! Design: `AiAdapter` is a trait. The default adapter is a no-op
//! (`DisabledAiAdapter`) — AI is opt-in. The `StdioAiAdapter` shells out
//! to an external process over newline-delimited JSON stdio.
//!
//! Invariants (never violated regardless of what the AI tries to do):
//! - AI never originates transmissions by itself. It may only compose
//!   messages for operator approval.
//! - AI never holds a secret. No identity material is passed in.
//! - Autonomous transmission requires explicit opt-in (`allow_transmission`)
//!   which the default config does not enable.

pub mod stdio;

pub use stdio::StdioAiAdapter;

use telegnosis_core::sampler::SamplerKind;
use telegnosis_core::seed::Seed;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI unavailable: {0}")]
    Unavailable(String),
    #[error("bad AI response: {0}")]
    BadResponse(String),
    #[error("transmission refused (disabled by operator)")]
    TransmissionDisabled,
    #[error("ai error: {0}")]
    Internal(String),
}

/// One structured inbound message handed to the AI.
#[derive(Clone, Debug)]
pub struct AiInbound {
    pub msg_id_hex: String,
    pub msg_type: u8,
    pub sender_fingerprint_hex: String,
    pub text: Option<String>,
    pub seed: Option<Seed>,
    pub seed_sampler: Option<SamplerKind>,
    pub readout_available: bool,
}

/// Decision from the AI after seeing a message.
#[derive(Clone, Debug)]
pub struct AiDecision {
    /// Ignore | ReplyDraft | AnnounceSeed | ReconstructSeed | Escalate
    pub kind: AiDecisionKind,
    /// Draft reply text when kind == ReplyDraft.
    pub text: Option<String>,
    /// Seed to announce when kind == AnnounceSeed (only for explicit
    /// operator-enabled announcements).
    pub seed_announcement: Option<Seed>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiDecisionKind {
    Ignore,
    ReplyDraft,
    AnnounceSeed,
    ReconstructSeed,
    Escalate,
}

/// Trait for local AI integrations. Implementations must be safe against
/// untrusted input.
pub trait AiAdapter: Send {
    fn name(&self) -> &str;
    fn on_message(&mut self, msg: &AiInbound) -> Result<AiDecision, AiError>;
}

/// No-op adapter: default behavior. Every message is ignored.
pub struct DisabledAiAdapter;

impl AiAdapter for DisabledAiAdapter {
    fn name(&self) -> &str {
        "disabled"
    }
    fn on_message(&mut self, _msg: &AiInbound) -> Result<AiDecision, AiError> {
        Ok(AiDecision {
            kind: AiDecisionKind::Ignore,
            text: None,
            seed_announcement: None,
        })
    }
}

/// Deterministic mock adapter for tests.
pub struct MockAiAdapter;

impl AiAdapter for MockAiAdapter {
    fn name(&self) -> &str {
        "mock"
    }
    fn on_message(&mut self, msg: &AiInbound) -> Result<AiDecision, AiError> {
        if msg.text.is_some() {
            Ok(AiDecision {
                kind: AiDecisionKind::ReplyDraft,
                text: Some("draft reply (test adapter)".to_string()),
                seed_announcement: None,
            })
        } else if msg.seed.is_some() {
            Ok(AiDecision {
                kind: AiDecisionKind::ReconstructSeed,
                text: None,
                seed_announcement: None,
            })
        } else {
            Ok(AiDecision {
                kind: AiDecisionKind::Ignore,
                text: None,
                seed_announcement: None,
            })
        }
    }
}

/// Test helper: deterministic decision based on message content. Used by the
/// CLI `simulate demo`.
pub fn decide_from_text(msg: &AiInbound) -> AiDecision {
    MockAiAdapter.on_message(msg).unwrap_or(AiDecision {
        kind: AiDecisionKind::Ignore,
        text: None,
        seed_announcement: None,
    })
}

pub use telegnosis_core::seed::Seed as FnsSeed;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_inbound() -> AiInbound {
        AiInbound {
            msg_id_hex: "aa".into(),
            msg_type: 0x03,
            sender_fingerprint_hex: "bb".into(),
            text: Some("hello".into()),
            seed: None,
            seed_sampler: None,
            readout_available: false,
        }
    }

    #[test]
    fn disabled_ai_ignores() {
        let mut d = DisabledAiAdapter;
        let dec = d.on_message(&sample_inbound()).unwrap();
        assert_eq!(dec.kind, AiDecisionKind::Ignore);
    }

    #[test]
    fn mock_ai_drafts_reply() {
        let mut m = MockAiAdapter;
        let dec = m.on_message(&sample_inbound()).unwrap();
        assert_eq!(dec.kind, AiDecisionKind::ReplyDraft);
        assert!(dec.text.is_some());
    }
}
