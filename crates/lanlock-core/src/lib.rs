//! Distro-agnostic domain models, client configuration bundle, LUKS & TPM/file key protection
//! adapters, deterministic attestation policy evaluator, encrypted storage, single-use enrollment
//! tokens, monotonic rate limiting, redacted audit logging, and Linux/mock signal collectors.

#[cfg(feature = "native")]
pub mod appliance;
pub mod audit;
#[cfg(feature = "native")]
pub mod collectors;
#[cfg(feature = "native")]
pub mod config;
#[cfg(feature = "native")]
pub mod keyprotect;
#[cfg(feature = "native")]
pub mod luks;
pub mod metrics;
pub mod model;
pub mod policy;
pub mod ratelimit;
pub mod store;
#[cfg(feature = "native")]
pub mod tokens;

/// Generate a cryptographically random RFC 4122 UUIDv4 using `rand_core::OsRng`.
/// Works cleanly on both native OS targets and `wasm32-unknown-unknown` without pulling
/// `wasm-bindgen` or `js-sys`.
pub fn new_uuid_v4() -> uuid::Uuid {
    use rand_core::{OsRng, RngCore};
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}
