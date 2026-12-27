use thiserror::Error;

/// Mandatory core unlock capability implemented by all v1 servers (including ESP32).
pub const CAP_CORE_UNLOCK_V1: u32 = 0x0000_0001;
/// Optional opaque beacon relay capability (full-featured appliances only).
pub const CAP_BEACON_RELAY: u32 = 0x0000_0002;
/// Optional replay-protected duress token capability.
pub const CAP_DURESS_TOKENS: u32 = 0x0000_0004;

/// Protocol reason and error codes (`u16`) matching `contracts/wire-protocol.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ReasonCode {
    Ok = 0,
    VersionIncompatible = 100,
    CapabilityMismatch = 101,
    MalformedFrame = 102,
    AuthFailed = 200,
    NonceExpiredOrReplayed = 201,
    UnknownClient = 202,
    EpochMismatch = 203,
    PolicyMissingSignal = 300,
    PolicySignalMismatch = 301,
    PolicyQuorumNotMetMissing = 302,
    PolicyQuorumNotMetMismatch = 303,
    ClientLockedOut = 310,
    ClientRevoked = 311,
    RateLimited = 312,
    DeadmanLockdown = 320,
    HostileIndicatorConfirmed = 330,
    AdminPanicActive = 331,
}

impl ReasonCode {
    pub fn from_u16(code: u16) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            100 => Some(Self::VersionIncompatible),
            101 => Some(Self::CapabilityMismatch),
            102 => Some(Self::MalformedFrame),
            200 => Some(Self::AuthFailed),
            201 => Some(Self::NonceExpiredOrReplayed),
            202 => Some(Self::UnknownClient),
            203 => Some(Self::EpochMismatch),
            300 => Some(Self::PolicyMissingSignal),
            301 => Some(Self::PolicySignalMismatch),
            302 => Some(Self::PolicyQuorumNotMetMissing),
            303 => Some(Self::PolicyQuorumNotMetMismatch),
            310 => Some(Self::ClientLockedOut),
            311 => Some(Self::ClientRevoked),
            312 => Some(Self::RateLimited),
            320 => Some(Self::DeadmanLockdown),
            330 => Some(Self::HostileIndicatorConfirmed),
            331 => Some(Self::AdminPanicActive),
            _ => None,
        }
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }

    /// Whether a client should retry with backoff rather than immediately giving up.
    pub fn is_transient(self) -> bool {
        matches!(
            self,
            Self::NonceExpiredOrReplayed
                | Self::PolicyMissingSignal
                | Self::PolicyQuorumNotMetMissing
                | Self::RateLimited
                | Self::DeadmanLockdown
        )
    }

    /// Whether this failure increments a client's lockout `strike_count` (FR-013).
    pub fn increments_strike(self) -> bool {
        matches!(
            self,
            Self::MalformedFrame
                | Self::AuthFailed
                | Self::NonceExpiredOrReplayed
                | Self::PolicySignalMismatch
                | Self::PolicyQuorumNotMetMismatch
        )
    }
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid frame magic bytes")]
    InvalidMagic,
    #[error("unsupported major protocol version: {0}")]
    UnsupportedVersion(u8),
    #[error("capability mismatch: missing mandatory CORE_UNLOCK_V1")]
    CapabilityMismatch,
    #[error("unknown message type: 0x{0:02x}")]
    UnknownMsgType(u8),
    #[error("frame payload too large: {0} bytes (max 16384)")]
    FrameTooLarge(usize),
    #[error("truncated frame: expected {expected} bytes, got {actual}")]
    TruncatedFrame { expected: usize, actual: usize },
    #[error("encryption flag mismatch: expected encrypted={expected}")]
    UnexpectedEncryptionFlag { expected: bool },
    #[error("CBOR encoding/decoding error: {0}")]
    Cbor(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("signature verification failed")]
    SignatureInvalid,
    #[error("AEAD authentication failed")]
    AeadFailed,
    #[error("invalid Shamir threshold parameters: M={m}, N={n}")]
    InvalidShamirParams { m: u8, n: u8 },
    #[error("insufficient or invalid Shamir shares: {0}")]
    InvalidShares(String),
    #[error("challenge nonce expired or replayed")]
    NonceInvalid,
    #[error("invalid canary payload: {0}")]
    InvalidCanary(String),
}
