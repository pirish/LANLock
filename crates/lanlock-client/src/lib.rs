pub mod orchestrator;
pub mod transport;

/// Deterministic process exit code signaling early-boot glue (`dracut`) to invoke
/// the standard local console LUKS passphrase prompt cleanly (`FR-009`).
pub const EXIT_FALLBACK_CONSOLE: i32 = 10;
/// Deterministic exit code when a cryptographically verified opt-in duress token was received.
pub const EXIT_DURESS_VERIFIED: i32 = 20;
