# Implementation Plan: Prometheus Metrics & Service Monitoring

**Branch**: `008-prometheus-metrics-monitoring` | **Date**: 2026-12-28 | **Spec**: [spec.md](spec.md)
**Input**: Feature specification from `/specs/008-prometheus-metrics-monitoring/spec.md`

## Summary

Add standardized Prometheus / OpenMetrics pull-based `/metrics` endpoints and lightweight `/livez` & `/readyz` health probes across all three long-running LAN Lock services (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`). Metrics exposition will be powered by a minimal, zero-extra-dependency, 100% safe-Rust (`unsafe_code = "forbid"`) atomic registry and text-format 0.0.4 encoder in `lanlock-core::metrics`, served on a dedicated, opt-in Axum HTTP/HTTPS monitoring listener per service with optional constant-time Bearer token authentication and optional TLS. All persisted state gauges will be read live from persisted storage / monotonic trackers on scrape for immediate post-restart accuracy, while bounded label cardinality (including opt-in per-enrolled-client labels on `lanlock-server` with strict `unknown` bucketing) guarantees flat memory usage on 512 MB Raspberry Pi Zero hardware. Packaging updates will wire monitoring ports, `prometheus.io/*` annotations, opt-in `ServiceMonitor` / `PrometheusRule` CRDs, and `/livez` + `/readyz` probes across all three Helm charts, paired with standalone Prometheus alerting rules and operator documentation.

## Technical Context

**Language/Version**: Rust 1.86+ (2021 edition, workspace `unsafe_code = "forbid"`, `unused_must_use = "deny"`), Helm v3 templates (YAML), Prometheus YAML rule/scrape configs
**Primary Dependencies**: Existing workspace crates only — `axum 0.7`, `axum-server 0.7` (`tls-rustls`), `tokio 1`, `serde` / `serde_json`, `clap 4`, `chrono 0.4`, `rusqlite 0.32`, `zeroize 1.8`. Zero new third-party Cargo crates required.
**Storage**: Existing SQLite WAL stores (`SqliteServerStore`, `SqliteBeaconStore`, `SqliteWatchdogStore`) queried read-only for persisted state gauges on scrape; in-memory `AtomicU64` counters/histograms and bounded `RwLock<BTreeMap>` for opted-in enrolled clients and cached beacon probe snapshots.
**Testing**: Rust `cargo test --workspace` (unit tests for Prometheus text escaping/formatting/histograms/auth + end-to-end integration test suite `tests/integration_monitoring.rs` covering all 3 services, restart persistence, 10,000-ID cardinality flood, auth rejection, zero-secret audit, and latency overhead), `helm lint --strict` & `helm template` matrix across all 3 charts, `pre-commit` YAML/lint checks.
**Target Platform**: Linux (`x86_64`, `aarch64`, and Raspberry Pi Zero `arm-unknown-linux-gnueabihf` 512 MB RAM) + Kubernetes (Helm v3, plain clusters and Prometheus Operator / `kube-prometheus-stack`).
**Project Type**: Multi-crate Rust workspace + Kubernetes Helm charts + standalone Prometheus configs + operator documentation.
**Performance Goals**: `< 5 MB` metrics memory overhead on Raspberry Pi Zero even under 10,000-ID spoofed flood (`SC-025`); `< 2%` latency overhead on concurrent unlocks at 5s scrape interval (`SC-026`); `< 1s` visibility of state transitions (`SC-024`); zero blocking outbound I/O inside `/metrics` handlers (`FR-059`).
**Constraints**: `unsafe_code = "forbid"`, zero secrets/tokens/shares/passphrases/hardware serials in metrics (`FR-058`), metrics listener disabled by default (`FR-057`), no disruption to `:7443` binary unlock wire protocol (Principle 4), Helm charts must install cleanly on clusters without Prometheus Operator CRDs (`FR-061`).
**Scale/Scope**: 3 long-running services (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`), ~32 total bounded metric families across the 3 services, 3 Helm charts, 1 standalone alerting rule pack, 1 operator guide.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Principle | Compliance Assessment | Status |
|-----------|-----------------------|--------|
| **Principle 1: Cryptographic Joint-Seizure Defense** | Monitoring adds read-only telemetry and health probes only; no shares, keys, or unlock logic are altered or co-located. | PASS |
| **Principle 2: Secure by Default & Fail-Closed Boot Safety** | Dedicated monitoring listener is disabled by default; supports constant-time Bearer token + rustls TLS; zero secrets, keys, shares, nonces, tokens, or hardware serials ever appear in metrics or probe responses; `/metrics` failures never affect unlock fail-closed behavior. | PASS |
| **Principle 3: Tiered Duress Discipline** | Metrics observe verdicts (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), panic flags, and Watchdog states without altering duress policy or introducing any automated destructive triggers. | PASS |
| **Principle 4: Minimal, Constrained-Hardware-Ready Wire Protocol** | `:7443` binary unlock wire protocol is untouched; zero new Cargo crates keep ARMv6 Pi Zero binary size and RAM overhead minimal (`< 5 MB`); ESP32 companion remains unmodified and out of scope for Prometheus exposition. | PASS |
| **Principle 5: Minimal Early-Boot Footprint & Distro-Agnostic Core** | `lanlock-core::metrics` is zero-dependency pure Rust (no `axum` pulled into `lanlock-core` or `lanlock-client`); early-boot initramfs footprint is completely unchanged. | PASS |
| **Principle 6: Mandatory Recoverability & Break-Glass** | Backup/export success & failure counters increase visibility into disaster-recovery hygiene without altering backup encryption or break-glass flows. | PASS |
| **Principle 7: Spec-Driven Boundaries & Verification Gates** | `spec.md` remains technology-agnostic; comprehensive automated unit, integration (including cardinality flood, restart gauge accuracy, auth enforcement, and zero-secret scan), and Helm lint/template tests are planned. | PASS |
| **Principle 8: Documentation Required** | Dedicated operator guide (`docs/monitoring-prometheus.md`), metric catalog, starter alerting rules (`deploy/monitoring/lanlock-alerts.yml`), scrape example, and links from `README.md` & `docs/containers-and-helm.md` are first-class deliverables. | PASS |

**Post-Design Re-Check**: All 8 principles remain satisfied after Phase 1 data-model and contract design. No Constitution violations or exemptions required.

## Project Structure

### Documentation (this feature)

```text
specs/008-prometheus-metrics-monitoring/
├── plan.md                         # This file
├── research.md                     # Phase 0 architecture & Prometheus format decisions
├── data-model.md                   # Phase 1 metric families, state models, cardinality bounds
├── quickstart.md                   # Phase 1 end-to-end validation guide
├── contracts/
│   └── metrics-and-probes.md       # Phase 1 endpoints, auth/TLS, metric catalog, CLI & Helm contracts
└── checklists/
    └── requirements.md             # Spec quality validation checklist
```

### Source Code & Packaging (repository root)

```text
crates/
├── lanlock-core/src/
│   ├── lib.rs                      # Export `pub mod metrics;`
│   └── metrics.rs                  # Zero-dep Prometheus 0.0.4 encoder, AtomicCounter, AtomicHistogram,
│                                   # constant-time Bearer verifier, ProbeResponse, MetricsListenerConfig
├── lanlock-server/src/
│   ├── lib.rs                      # Attach `metrics: Arc<ServerMetrics>` & beacon health cache to ServerRuntimeState
│   ├── metrics.rs                  # ServerMetrics registry, render(), dedicated HTTP/HTTPS metrics listener,
│   │                               # /livez & /readyz handlers, background beacon health probe cache loop
│   ├── session.rs                  # Record unlock verdict, latency, signal mismatches, duress & per-client stats
│   ├── webui.rs                    # Mount unauthenticated /livez & /readyz; record auth failures & backup outcomes
│   ├── admin.rs                    # Mount unauthenticated /livez & /readyz; record admin auth failures
│   ├── management.rs               # Record backup export outcomes via shared management service
│   └── main.rs                     # CLI flags: --metrics-bind, --metrics-auth-token-env, --metrics-tls-cert,
│                                   # --metrics-tls-key, --metrics-per-client-labels, --health-bind
├── lanlock-beacon/src/
│   ├── lib.rs                      # Attach `metrics: Arc<BeaconMetrics>`, mount /livez & /readyz on primary router
│   ├── metrics.rs                  # BeaconMetrics registry, render(), dedicated HTTP/HTTPS metrics listener
│   ├── handler.rs                  # Record share-release outcomes, latencies, duress directives
│   ├── admin.rs                    # Record beacon admin auth failures
│   └── main.rs                     # CLI flags: --metrics-bind, --metrics-auth-token-env, --metrics-tls-cert, --metrics-tls-key
└── lanlock-watchdog/src/
    ├── lib.rs                      # Attach `metrics: Arc<WatchdogMetrics>` to WatchdogRuntimeState
    ├── metrics.rs                  # WatchdogMetrics registry, render(), dedicated HTTP/HTTPS metrics listener
    ├── http.rs                     # Mount /livez & /readyz on primary router; record check-in & admin auth outcomes
    ├── engine.rs                   # Record target delivery attempts & pre-trip/failure alert notification outcomes
    └── main.rs                     # CLI flags: --metrics-bind, --metrics-auth-token-env, --metrics-tls-cert, --metrics-tls-key

tests/
└── integration_monitoring.rs       # End-to-end tests across all 3 services (SC-023..SC-027)

deploy/
├── monitoring/
│   ├── lanlock-alerts.yml          # Starter Prometheus alerting rules for Server, Beacon, Watchdog
│   └── prometheus-scrape-example.yml # Reference Prometheus scrape_configs (loopback, TLS+Bearer, K8s)
├── pi-zero/lanlock-server.service  # Document optional metrics flags in unit comments
└── watchdog/lanlock-watchdog.service # Document optional metrics flags in unit comments

charts/
├── lanlock-server/                 # values.yaml, statefulset.yaml, service.yaml, servicemonitor.yaml, prometheusrule.yaml
├── lanlock-beacon/                 # values.yaml, statefulset.yaml, service.yaml, servicemonitor.yaml, prometheusrule.yaml
└── lanlock-watchdog/               # values.yaml, statefulset.yaml, service.yaml, servicemonitor.yaml, prometheusrule.yaml

docs/
├── monitoring-prometheus.md        # Complete operator guide, metric catalog, security & alerting runbook
├── containers-and-helm.md          # Link and document Helm metrics / ServiceMonitor / PrometheusRule options
└── README.md (repo root)           # Link docs/monitoring-prometheus.md in documentation index

.github/workflows/ci.yml            # Extend Helm lint/template checks to validate metrics/ServiceMonitor/PrometheusRule & alerts YAML
```

**Structure Decision**: Keep `lanlock-core` strictly free of HTTP/Axum dependencies so `lanlock-client` (initramfs binary) stays minimal. Place pure-Rust Prometheus formatting, atomic metric primitives, and constant-time token verification in `lanlock-core::metrics`, and place the lightweight Axum `/metrics` + `/livez` + `/readyz` listener wiring inside each of the three daemon crates (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`).

## Complexity Tracking

No Constitution violations or extra complexity justifications required — zero new external crates are introduced.
