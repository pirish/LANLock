//! Distro-agnostic domain models, client configuration bundle, LUKS & TPM/file key protection
//! adapters, deterministic attestation policy evaluator, encrypted storage, single-use enrollment
//! tokens, monotonic rate limiting, redacted audit logging, and Linux/mock signal collectors.

pub mod appliance;
pub mod audit;
pub mod collectors;
pub mod config;
pub mod keyprotect;
pub mod luks;
pub mod metrics;
pub mod model;
pub mod policy;
pub mod ratelimit;
pub mod store;
pub mod tokens;
