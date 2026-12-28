pub mod adapters;
pub mod askpass;
pub mod duress;
pub mod orchestrator;
pub mod transport;

/// Deterministic process exit code signaling non-systemd early-boot glue to invoke
/// the standard local console LUKS passphrase prompt cleanly (`FR-009`).
pub const EXIT_FALLBACK_CONSOLE: i32 = 10;
/// Deterministic exit code when a cryptographically verified opt-in duress action executed.
pub const EXIT_DURESS_VERIFIED: i32 = 20;
