# Tasks: Prometheus Metrics & Service Monitoring

**Input**: Design documents from `/specs/008-prometheus-metrics-monitoring/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/metrics-and-probes.md](contracts/metrics-and-probes.md), [quickstart.md](quickstart.md)

**Tests**: Automated unit, integration, security/cardinality, and Helm validation tests are explicitly required by `spec.md` (`SC-023`–`SC-027`) and Constitution Principle 7.

**Organization**: Tasks are grouped by user story to enable independent implementation and verification of each increment.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`, `[US4]`) for user story phases only
- Exact repository-relative file paths are included in every task description

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Prepare workspace directories and verify clean baseline compilation

- [X] T001 Create monitoring deployment directory scaffold `deploy/monitoring/` and verify clean workspace baseline via `cargo check --workspace`
- [X] T002 Declare `pub mod metrics;` module entry in `crates/lanlock-core/src/lib.rs`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Shared zero-dependency Prometheus exposition primitives, constant-time auth helper, and health probe response types used by all three services

**⚠️ CRITICAL**: No user story implementation can begin until this phase is complete

- [X] T003 Implement lock-free `AtomicCounter`, 11-bucket `AtomicHistogram`, `PromWriter` (Prometheus text format 0.0.4 with strict label/help escaping and `lanlock_build_info` + `lanlock_process_start_time_seconds` helpers) in `crates/lanlock-core/src/metrics.rs`
- [X] T004 Implement `MetricsListenerConfig` (with TLS cert/key pair validation and non-empty Bearer token loader from env var), constant-time `verify_metrics_bearer_token`, and `ProbeResponse` JSON struct in `crates/lanlock-core/src/metrics.rs`
- [X] T005 Add unit tests and a strict Prometheus 0.0.4 text format validator helper covering escaping, histogram bucket monotonicity, constant-time Bearer token comparison, and TLS config validation in `crates/lanlock-core/src/metrics.rs`

**Checkpoint**: Shared metrics engine and probe contracts compile with zero new Cargo dependencies and pass unit tests — service instrumentation can now begin in parallel.

---

## Phase 3: User Story 1 - Real-Time Visibility into LAN Lock Server Unlock & Security Health (Priority: P1) 🎯 MVP

**Goal**: Expose Prometheus `/metrics` on a dedicated opt-in listener and unauthenticated `/livez` + `/readyz` health probes on `lanlock-server`, capturing unlock verdicts, latencies, signal mismatches, enrolled client counts, panic flags, duress directives, cached off-site Beacon reachability/latency, Watchdog status, backup operations, admin auth failures, and optional opt-in per-enrolled-client telemetry.

**Independent Test**: Start `lanlock-server` with `--metrics-bind`, execute unlocks (allow, mismatch soft-fail, lockout, duress), panic toggle, and backup export, scrape `/metrics`, `/livez`, and `/readyz`, and confirm valid Prometheus output and accurate live/persisted gauges.

### Implementation for User Story 1

- [X] T006 [US1] Implement `ServerMetrics`, `BeaconHealthCache`, live SQLite/Watchdog gauge snapshot renderer, unauthenticated `/livez` & `/readyz` handlers, dedicated HTTP/HTTPS metrics listener (`spawn_server_metrics_listener`), and optional standalone health listener (`spawn_server_health_http`) in `crates/lanlock-server/src/metrics.rs` and export `pub mod metrics;` in `crates/lanlock-server/src/lib.rs`
- [X] T007 [US1] Attach `metrics: Arc<ServerMetrics>` and `beacon_health_cache` to `ServerRuntimeState` in `crates/lanlock-server/src/lib.rs` and add non-blocking background beacon probe refresher (`spawn_beacon_health_probe_loop`) in `crates/lanlock-server/src/health.rs`
- [X] T008 [US1] Instrument unlock request verdicts, durations, bounded signal-class mismatches, duress directive issuance, and opt-in per-enrolled-client counters (strictly bucketing unknown callers as `unknown`) in `crates/lanlock-server/src/session.rs`
- [X] T009 [P] [US1] Mount unauthenticated `/livez` and `/readyz` routes on Web UI and Admin routers, and instrument admin auth failures (`webui`, `admin_api`) and backup/export/verify/restore operation outcomes in `crates/lanlock-server/src/webui.rs`, `crates/lanlock-server/src/admin.rs`, and `crates/lanlock-server/src/management.rs`
- [X] T010 [US1] Add CLI flags (`--metrics-bind`, `--metrics-auth-token-env`, `--metrics-tls-cert`, `--metrics-tls-key`, `--metrics-per-client-labels`, `--metrics-beacon-probe-secs`, `--health-bind`) and wire listener/prober lifecycle in `crates/lanlock-server/src/main.rs`

**Checkpoint**: `lanlock-server` exposes complete Prometheus metrics and `/livez` + `/readyz` probes independently of Web UI status.

---

## Phase 4: User Story 2 - Off-Site Beacon & Verification Watchdog Observability (Priority: P1)

**Goal**: Expose Prometheus `/metrics` on dedicated opt-in listeners and unauthenticated `/livez` + `/readyz` probes on both `lanlock-beacon` and `lanlock-watchdog`, covering share-release outcomes/latencies, panic & dead-man lockdown states, Watchdog state machine, silence countdowns, check-in outcomes, per-target dead-man delivery statuses/retries, and alert webhook results.

**Independent Test**: Start `lanlock-beacon` and `lanlock-watchdog` with `--metrics-bind`, exercise share grants/denials, Watchdog check-ins, pre-trip warning, silence trip with a simulated 5xx target error, and authenticated reset; verify all transitions appear cleanly on `/metrics`, `/livez`, and `/readyz`.

### Implementation for User Story 2

- [X] T011 [P] [US2] Implement `BeaconMetrics`, live persisted panic/dead-man gauge rendering, `/livez` & `/readyz` handlers, and dedicated HTTP/HTTPS metrics listener (`spawn_beacon_metrics_listener`) in `crates/lanlock-beacon/src/metrics.rs`
- [X] T012 [US2] Attach `metrics: Arc<BeaconMetrics>` to `BeaconRuntimeState` and mount unauthenticated `/livez` & `/readyz` on primary router in `crates/lanlock-beacon/src/lib.rs`, instrument share-release outcomes/latencies/duress in `crates/lanlock-beacon/src/handler.rs`, and instrument admin auth failures in `crates/lanlock-beacon/src/admin.rs`
- [X] T013 [US2] Add CLI flags (`--metrics-bind`, `--metrics-auth-token-env`, `--metrics-tls-cert`, `--metrics-tls-key`) and spawn dedicated metrics listener in `crates/lanlock-beacon/src/main.rs`
- [X] T014 [P] [US2] Implement `WatchdogMetrics`, live persisted server state / monotonic remaining countdown / last check-in age / maintenance / per-target delivery gauge rendering, `/livez` & `/readyz` handlers, and dedicated HTTP/HTTPS metrics listener (`spawn_watchdog_metrics_listener`) in `crates/lanlock-watchdog/src/metrics.rs`
- [X] T015 [US2] Attach `metrics: Arc<WatchdogMetrics>` to `WatchdogRuntimeState` in `crates/lanlock-watchdog/src/lib.rs`, mount unauthenticated `/livez` & `/readyz` on primary router, and instrument check-in outcomes and remote admin auth failures in `crates/lanlock-watchdog/src/http.rs`
- [X] T016 [US2] Instrument dead-man target delivery attempt counters (`dns_txt`, `https_beacon`, `https_webhook`) and pre-trip warning / delivery-failure alert webhook counters in `crates/lanlock-watchdog/src/engine.rs`
- [X] T017 [US2] Add CLI flags (`--metrics-bind`, `--metrics-auth-token-env`, `--metrics-tls-cert`, `--metrics-tls-key`) and spawn dedicated metrics listener in `crates/lanlock-watchdog/src/main.rs`

**Checkpoint**: All three services (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`) independently expose Prometheus `/metrics`, `/livez`, and `/readyz`.

---

## Phase 5: User Story 3 - Secure-by-Default Metrics Access, Isolation & Zero Secret Leakage (Priority: P1)

**Goal**: Prove end-to-end compliance with all security, isolation, bounded-cardinality, restart-persistence, latency-overhead, and zero-secret invariants (`FR-057`–`FR-060`, `SC-023`–`SC-027`).

**Independent Test**: Run `cargo test --test integration_monitoring` verifying Prometheus syntax, restart gauge hydration, default isolation, Bearer auth + TLS enforcement, 10,000-ID spoofed cardinality flood, zero-secret scan, and non-blocking scrape performance across all three services.

### Tests & Verification for User Story 3

- [X] T018 [US3] Write end-to-end integration tests verifying Prometheus 0.0.4 syntax compliance, live state transitions across Server/Beacon/Watchdog, `/livez` & `/readyz` ready vs. uninitialized/degraded responses, and immediate first-scrape persisted gauge accuracy after service restarts (`SC-023`, `SC-024`, `FR-060`) in `tests/integration_monitoring.rs`
- [X] T019 [US3] Add integration tests verifying default disabled metrics isolation (no `/metrics` on primary/Web UI ports), constant-time Bearer token enforcement (401 on missing/invalid token with `metrics` auth failure counter increment, 200 on valid token, unauthenticated `/livez` & `/readyz`), and native rustls HTTPS scraping across Server, Beacon, and Watchdog (`FR-057`, `SC-027`) in `tests/integration_monitoring.rs`
- [X] T020 [US3] Add integration tests verifying 10,000-distinct-unknown-ID flood cardinality bounds (both default aggregated mode and opt-in `--metrics-per-client-labels` mode with `unknown` bucketing) and bounded rendered/registry memory overhead (`< 5 MB`), exhaustive zero-secret leakage scan across all three services' `/metrics`/`/livez`/`/readyz` outputs, non-blocking concurrent scrape unlock latency overhead, and Watchdog dead-man trip deadline adherence under continuous rapid scraping (`FR-058`, `FR-059`, `SC-025`, `SC-026`, `SC-027`) in `tests/integration_monitoring.rs`

**Checkpoint**: All functional, security, cardinality, restart-persistence, and performance criteria (`SC-023`–`SC-027`) are verified by automated tests.

---

## Phase 6: User Story 4 - Ready-to-Use Monitoring Integration, Alerting Guidance & Operator Documentation (Priority: P2)

**Goal**: Deliver turnkey Kubernetes Helm monitoring integration (dedicated metrics port, `prometheus.io/*` annotations, opt-in `ServiceMonitor` & `PrometheusRule` CRDs, `/livez` + `/readyz` probes), standalone Prometheus scrape & alerting rule files, systemd unit guidance, CI validation, and complete operator documentation.

**Independent Test**: Lint and render all three Helm charts across default, annotations, and Prometheus Operator configurations; validate standalone Prometheus YAML files; verify every metric referenced in alerting rules matches live exported telemetry.

### Implementation for User Story 4

- [X] T021 [P] [US4] Update `charts/lanlock-server/values.yaml`, `charts/lanlock-server/templates/statefulset.yaml`, and `charts/lanlock-server/templates/service.yaml`, and add opt-in `charts/lanlock-server/templates/servicemonitor.yaml` and `charts/lanlock-server/templates/prometheusrule.yaml` with dedicated metrics port (`9108`), auth/TLS/perClientLabels args, `prometheus.io/*` annotations, and `/livez` + `/readyz` probes
- [X] T022 [P] [US4] Update `charts/lanlock-beacon/values.yaml`, `charts/lanlock-beacon/templates/statefulset.yaml`, and `charts/lanlock-beacon/templates/service.yaml`, and add opt-in `charts/lanlock-beacon/templates/servicemonitor.yaml` and `charts/lanlock-beacon/templates/prometheusrule.yaml` with dedicated metrics port (`9109`), auth/TLS args, `prometheus.io/*` annotations, and HTTP/HTTPS `/livez` + `/readyz` probes
- [X] T023 [P] [US4] Update `charts/lanlock-watchdog/values.yaml`, `charts/lanlock-watchdog/templates/statefulset.yaml`, and `charts/lanlock-watchdog/templates/service.yaml`, and add opt-in `charts/lanlock-watchdog/templates/servicemonitor.yaml` and `charts/lanlock-watchdog/templates/prometheusrule.yaml` with dedicated metrics port (`9110`), auth/TLS args, `prometheus.io/*` annotations, and HTTP/HTTPS `/livez` + `/readyz` probes
- [X] T024 [P] [US4] Create standalone starter Prometheus alerting rules in `deploy/monitoring/lanlock-alerts.yml` and reference Prometheus scrape configurations in `deploy/monitoring/prometheus-scrape-example.yml`
- [X] T025 [P] [US4] Update systemd unit documentation comments with optional `--metrics-bind` / `--metrics-auth-token-env` guidance in `deploy/pi-zero/lanlock-server.service` and `deploy/watchdog/lanlock-watchdog.service`
- [X] T026 [P] [US4] Write comprehensive operator monitoring documentation and full metric catalog in `docs/monitoring-prometheus.md`, and add cross-links in `README.md` and `docs/containers-and-helm.md` (`FR-061`, Constitution Principle 8)
- [X] T027 [US4] Extend Helm and YAML validation checks in `.github/workflows/ci.yml` to test all three charts with `metrics.enabled=true`, `metrics.annotations.enabled=true`, `metrics.serviceMonitor.enabled=true`, `metrics.prometheusRule.enabled=true`, `metrics.authTokenSecretName`, `metrics.tlsSecretName`, and `metrics.perClientLabels=true` (`lanlock-server`), plus validate `deploy/monitoring/*.yml`

**Checkpoint**: All deployment packages, starter alerting rules, CI checks, and operator docs are complete and validated.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Final formatting, static analysis, full workspace test verification, Helm matrix checks, and pre-commit hygiene

- [X] T028 Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` across the repository
- [X] T029 Run `helm lint --strict` and `helm template` validation matrix across `charts/lanlock-server`, `charts/lanlock-beacon`, and `charts/lanlock-watchdog` (default disabled, metrics + annotations, metrics + `ServiceMonitor` + `PrometheusRule` + auth + TLS + `perClientLabels` on `lanlock-server`)
- [X] T030 Run `pre-commit run` on all added/modified files and verify all alert metric names in `deploy/monitoring/lanlock-alerts.yml` match exported metrics per `specs/008-prometheus-metrics-monitoring/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: Starts immediately (`T001`–`T002`)
- **Phase 2 (Foundational)**: Depends on Phase 1 — BLOCKS all user stories (`T003`–`T005`)
- **Phase 3 (US1 — Server)** and **Phase 4 (US2 — Beacon & Watchdog)**: Both depend only on Phase 2 and can proceed in parallel
- **Phase 5 (US3 — Security, Cardinality & E2E Tests)**: Depends on Phases 3 and 4 (`T018`–`T020`)
- **Phase 6 (US4 — Helm, Alerts, Docs & CI)**: Depends on finalized metric names/CLI flags from Phases 3 & 4 (`T021`–`T027`, most tasks parallelizable)
- **Phase 7 (Polish)**: Depends on Phases 5 & 6 (`T028`–`T030`)

### Parallel Opportunities

- **Phase 2**: `T003` → `T004` → `T005` execute sequentially within `crates/lanlock-core/src/metrics.rs`.
- **Phases 3 & 4**: `lanlock-server` (`T006`–`T010`), `lanlock-beacon` (`T011`–`T013`), and `lanlock-watchdog` (`T014`–`T017`) live in separate crates and can be implemented in parallel once Phase 2 completes.
- **Phase 6**: All three Helm charts (`T021`, `T022`, `T023`), standalone Prometheus configs (`T024`), systemd unit comments (`T025`), and operator documentation (`T026`) touch independent files and can be executed in parallel.

### Parallel Example: Phase 4 (US2 — Beacon & Watchdog)

```text
# Implement Beacon and Watchdog metrics modules concurrently:
T011 [P] [US2] Implement BeaconMetrics & listener in crates/lanlock-beacon/src/metrics.rs
T014 [P] [US2] Implement WatchdogMetrics & listener in crates/lanlock-watchdog/src/metrics.rs
```

### Parallel Example: Phase 6 (US4 — Packaging & Docs)

```text
# Update all three Helm charts, alerting rules, systemd docs, and operator guide concurrently:
T021 [P] [US4] Update charts/lanlock-server/ monitoring templates & values
T022 [P] [US4] Update charts/lanlock-beacon/ monitoring templates & values
T023 [P] [US4] Update charts/lanlock-watchdog/ monitoring templates & values
T024 [P] [US4] Create deploy/monitoring/lanlock-alerts.yml & prometheus-scrape-example.yml
T025 [P] [US4] Update deploy/pi-zero/lanlock-server.service & deploy/watchdog/lanlock-watchdog.service
T026 [P] [US4] Write docs/monitoring-prometheus.md & update README.md / docs/containers-and-helm.md
```

---

## Implementation Strategy

### MVP First (User Story 1)
1. Complete Phase 1 (Setup) + Phase 2 (Foundational `lanlock-core::metrics`).
2. Complete Phase 3 (US1 — `lanlock-server` metrics + `/livez` & `/readyz`).
3. Validate `lanlock-server` metrics output and probes independently before expanding.

### Full Incremental Delivery
1. Phases 1–2 → Zero-dependency Prometheus exposition & auth foundation.
2. Phase 3 (US1) → LAN Lock Server metrics & probes (MVP).
3. Phase 4 (US2) → Off-Site Beacon & Verification Watchdog metrics & probes.
4. Phase 5 (US3) → Full security, cardinality flood, restart persistence, and zero-secret E2E test suite (`tests/integration_monitoring.rs`).
5. Phase 6 (US4) → Helm charts (`ServiceMonitor`, `PrometheusRule`, annotations, probes), standalone alerts, systemd hints, CI checks, and operator docs.
6. Phase 7 → Workspace lint/test/Helm/pre-commit final verification.
