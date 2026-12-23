//! Canonical wire protocol constants, header layout, and message types.

use std::fmt;

pub const MAGIC: [u8; 2] = [0x46, 0x4C]; // "FL"
pub const PROTOCOL_VERSION: u8 = 1;

pub const TYPE_BEACON: u8 = 0x01;
pub const TYPE_CAPABILITY: u8 = 0x02;
pub const TYPE_TEXT: u8 = 0x03;
pub const TYPE_AI_REQUEST: u8 = 0x04;
pub const TYPE_AI_RESPONSE: u8 = 0x05;
pub const TYPE_SEED_ANNOUNCEMENT: u8 = 0x06;
pub const TYPE_READOUT: u8 = 0x07;
pub const TYPE_ACK: u8 = 0x08;
pub const TYPE_ERROR: u8 = 0x09;

pub const FLAG_ACK_REQUESTED: u8 = 0x01;
pub const FLAG_FRAGMENT: u8 = 0x02;
pub const FLAG_RETRANSMIT: u8 = 0x04;
pub const FLAG_ENCRYPTED: u8 = 0x08;
pub const KNOWN_FLAGS_MASK: u8 =
    FLAG_ACK_REQUESTED | FLAG_FRAGMENT | FLAG_RETRANSMIT | FLAG_ENCRYPTED;

pub const MAX_PAYLOAD_LEN: usize = 4096;
pub const MAX_ENVELOPE_LEN: usize = 8192;

pub const HEADER_LEN: usize = 2 + 1 + 1 + 1 + 1 + 16 + 8 + 4 + 32 + 32 + 8 + 8 + 4;
// = magic(2) + version(1) + type(1) + flags(1) + reserved(1)
//   + msg_id(16) + session_id(8) + seq(4) + sender(32) + dest(32)
//   + created_ms(8) + expires_ms(8) + payload_len(4)
pub const SIGNATURE_LEN: usize = 64;
pub const CRC_LEN: usize = 4;
pub const MAX_SIGNING_LEN: usize = HEADER_LEN + MAX_PAYLOAD_LEN;

/// The message types (a bounded, well-specified set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageType {
    Beacon,
    Capability,
    Text,
    AiRequest,
    AiResponse,
    SeedAnnouncement,
    Readout,
    Ack,
    Error,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            TYPE_BEACON => Some(Self::Beacon),
            TYPE_CAPABILITY => Some(Self::Capability),
            TYPE_TEXT => Some(Self::Text),
            TYPE_AI_REQUEST => Some(Self::AiRequest),
            TYPE_AI_RESPONSE => Some(Self::AiResponse),
            TYPE_SEED_ANNOUNCEMENT => Some(Self::SeedAnnouncement),
            TYPE_READOUT => Some(Self::Readout),
            TYPE_ACK => Some(Self::Ack),
            TYPE_ERROR => Some(Self::Error),
            _ => None,
        }
    }
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Beacon => TYPE_BEACON,
            Self::Capability => TYPE_CAPABILITY,
            Self::Text => TYPE_TEXT,
            Self::AiRequest => TYPE_AI_REQUEST,
            Self::AiResponse => TYPE_AI_RESPONSE,
            Self::SeedAnnouncement => TYPE_SEED_ANNOUNCEMENT,
            Self::Readout => TYPE_READOUT,
            Self::Ack => TYPE_ACK,
            Self::Error => TYPE_ERROR,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Beacon => "beacon",
            Self::Capability => "capability",
            Self::Text => "text",
            Self::AiRequest => "ai-request",
            Self::AiResponse => "ai-response",
            Self::SeedAnnouncement => "seed-announcement",
            Self::Readout => "readout",
            Self::Ack => "ack",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Immutable 24-byte-ish message header (pure data, no signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageHeader {
    pub version: u8,
    pub msg_type: MessageType,
    pub flags: u8,
    pub msg_id: [u8; 16],
    pub session_id: [u8; 8],
    pub seq: u32,
    pub sender: [u8; 32],
    pub dest: [u8; 32], // zeros = broadcast
    pub created_ms: u64,
    pub expires_ms: u64,
    pub payload_len: u32,
}

impl MessageHeader {
    /// The canonical signed byte range: header fields through payload_len,
    /// followed by the payload. Signature covers this whole range.
    pub fn encode_header_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..2].copy_from_slice(&MAGIC);
        out[2] = self.version;
        out[3] = self.msg_type.to_u8();
        out[4] = self.flags;
        out[5] = 0; // reserved
        out[6..22].copy_from_slice(&self.msg_id);
        out[22..30].copy_from_slice(&self.session_id);
        out[30..34].copy_from_slice(&self.seq.to_le_bytes());
        out[34..66].copy_from_slice(&self.sender);
        out[66..98].copy_from_slice(&self.dest);
        out[98..106].copy_from_slice(&self.created_ms.to_le_bytes());
        out[106..114].copy_from_slice(&self.expires_ms.to_le_bytes());
        out[114..118].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    pub fn decode_header_bytes(bytes: &[u8]) -> Result<Self, crate::error::ProtocolError> {
        use crate::error::ProtocolError;
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::Truncated {
                need: HEADER_LEN,
                have: bytes.len(),
            });
        }
        if bytes[0..2] != MAGIC {
            return Err(ProtocolError::BadMagic);
        }
        let version = bytes[2];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let msg_type =
            MessageType::from_u8(bytes[3]).ok_or(ProtocolError::UnknownType(bytes[3]))?;
        let flags = bytes[4];
        if bytes[5] != 0 {
            return Err(ProtocolError::Malformed("nonzero reserved header byte"));
        }
        let mut msg_id = [0u8; 16];
        msg_id.copy_from_slice(&bytes[6..22]);
        let mut session_id = [0u8; 8];
        session_id.copy_from_slice(&bytes[22..30]);
        let seq = u32::from_le_bytes(bytes[30..34].try_into().unwrap());
        let mut sender = [0u8; 32];
        sender.copy_from_slice(&bytes[34..66]);
        let mut dest = [0u8; 32];
        dest.copy_from_slice(&bytes[66..98]);
        let created_ms = u64::from_le_bytes(bytes[98..106].try_into().unwrap());
        let expires_ms = u64::from_le_bytes(bytes[106..114].try_into().unwrap());
        let payload_len = u32::from_le_bytes(bytes[114..118].try_into().unwrap());
        Ok(MessageHeader {
            version,
            msg_type,
            flags,
            msg_id,
            session_id,
            seq,
            sender,
            dest,
            created_ms,
            expires_ms,
            payload_len,
        })
    }

    pub fn is_broadcast(&self) -> bool {
        self.dest.iter().all(|&b| b == 0)
    }

    pub fn is_fragment(&self) -> bool {
        self.flags & FLAG_FRAGMENT != 0
    }
}
