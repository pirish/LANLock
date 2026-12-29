# Feature Specification: Prometheus Metrics & Service Monitoring

**Feature Branch**: `008-prometheus-metrics-monitoring`

**Created**: 2026-12-28

**Status**: Draft

**Input**: User description: "Monitoring — Add metrics or monitoring endpoints suitable for monitoring by industry standard tools (prometheus)"

## Clarifications

### Session 2026-12-28

- Q: How should each LAN Lock service (Server, Off-Site Beacon, and Verification Watchdog) expose its Prometheus `/metrics` endpoint on the network? → A: Dedicated monitoring listener per service (separate configurable bind address/port, disabled by default until explicitly enabled).
- Q: What authentication and transport security should the dedicated `/metrics` listener enforce when an operator enables it? → A: Optional Bearer token authentication and optional TLS per service (unauthenticated allowed on loopback/isolated monitoring networks; Bearer token + TLS recommended and configurable for remote scrapes).
- Q: Should LAN Lock Server metrics stay strictly aggregated across all clients, or allow an opt-in label identifying individual enrolled hosts? → A: Aggregated by default, with an explicit opt-in config flag that adds a label strictly for already-enrolled clients (unknown/unregistered client IDs are always bucketed as `unknown`).
- Q: What level of Prometheus integration should be added to the three LAN Lock Kubernetes Helm charts (`lanlock-server`, `lanlock-beacon`, and `lanlock-watchdog`)? → A: Metrics port + optional `prometheus.io/*` scrape annotations + opt-in `ServiceMonitor` and `PrometheusRule` CRD templates (all disabled by default).
- Q: Where should the lightweight liveness (`/livez`) and readiness (`/readyz`) health probes be exposed on each LAN Lock service? → A: Always expose `/livez` and `/readyz` on each service's primary listener (and also on the dedicated metrics listener when enabled), independent of whether Prometheus metrics are turned on.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Real-Time Visibility into LAN Lock Server Unlock & Security Health (Priority: P1)

As an infrastructure or homelab administrator running LAN Lock, I want the LAN Lock server to expose industry-standard Prometheus-compatible metrics and service health/readiness probes so my monitoring stack can track unlock activity, attestation mismatches, client lockouts, duress activations, off-site beacon health, Watchdog liveness, and server availability in real time.

**Why this priority**: The LAN Lock server is the central coordination point for early-boot decryption across all protected hosts; without continuous observability, silent beacon degradation, creeping attestation mismatches, or unexpected lockout spikes go unnoticed until a power outage causes failed unattended boots.

**Independent Test**: Enable the metrics endpoint on a LAN Lock server, execute a mix of successful unlocks, signal-mismatch soft failures, lockouts, panic toggles, and backup operations, scrape the metrics and health endpoints with a Prometheus-compatible scraper, and verify all counters, gauges, latency histograms, and probe responses accurately reflect observed activity.

**Acceptance Scenarios**:

1. **Given** a running LAN Lock server with monitoring enabled, **When** a Prometheus-compatible monitoring tool scrapes the metrics endpoint, **Then** the server returns valid Prometheus/OpenMetrics exposition text containing unlock verdict totals and latencies (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), attestation signal mismatch counts, enrolled client counts by status, panic status, off-site beacon health, Watchdog verification state, and service uptime/version metadata.
2. **Given** a client unlock fails due to an unexpected gateway change and subsequently hits its lockout threshold, **When** the next scrape runs, **Then** the signal mismatch counter, `SOFT_FAIL` and `LOCKOUT` verdict counters, and `locked_out` client count gauge all reflect the exact transition.
3. **Given** an orchestrator or uptime monitor queries the server's liveness and readiness endpoints during normal operation vs. degraded state (such as unavailable backing storage), **When** each probe is evaluated, **Then** liveness reflects process health and readiness distinguishes whether the server is ready to process unlock requests.

---

### User Story 2 - Off-Site Beacon & Verification Watchdog Observability (Priority: P1)

As an administrator operating distributed LAN Lock components—an off-site Beacon and an off-site Verification Watchdog—I want both standalone services to expose Prometheus-compatible metrics and health probes so I can alert immediately on Beacon share-release errors, Watchdog silence-timer erosion, pre-trip warnings, latched dead-man trips, or dead-man target update failures.

**Why this priority**: Because the Beacon and Watchdog run outside the local premises, undetected downtime, expiring silence timers, or failing DNS/HTTPS dead-man target updates directly undermine either availability (blocking legitimate boots) or anti-seizure security (failing to lock down on seizure).

**Independent Test**: Scrape the metrics and health endpoints of both the Off-Site Beacon and the Verification Watchdog across nominal check-ins, rejected probes, a pre-trip warning window, a simulated silence-timeout trip, a transient dead-man target delivery error, and an authenticated reset; verify every transition is reflected cleanly in the scraped telemetry.

**Acceptance Scenarios**:

1. **Given** a running Off-Site Beacon with monitoring enabled, **When** scraped, **Then** it reports share-release request counts and latencies by outcome (granted, denied-panic, denied-deadman, denied-unauthorized, replay-rejected, error), active panic and dead-man lockdown indicators, duress directive issuance counts, admin auth failure counts, and service metadata.
2. **Given** a running Verification Watchdog paired with a LAN Lock server, **When** scraped, **Then** it reports its current state (`ARMED`, `WARNING`, `MAINTENANCE`, `TRIPPED`), remaining silence countdown seconds, elapsed seconds since the last verified server check-in, check-in counts by outcome, maintenance window state, pre-trip alert delivery counts, and per-target dead-man actuator delivery status and retry counts.
3. **Given** the Watchdog enters `WARNING` or encounters a delivery error while updating a configured DNS or HTTPS dead-man target during a trip, **When** scraped, **Then** the state gauge and target delivery failure counters immediately reflect the degraded condition so alerting rules fire within one scrape interval.

---

### User Story 3 - Secure-by-Default Metrics Access, Isolation & Zero Secret Leakage (Priority: P1)

As a security-conscious administrator, I want monitoring endpoints to be isolated from untrusted networks, support authenticated scraping, stay strictly bounded in memory usage on constrained Raspberry Pi Zero hardware, and guarantee that no cryptographic secrets, shares, passphrases, or sensitive client identifiers ever appear in metrics output.

**Why this priority**: LAN Lock protects full-disk encryption keys; poorly designed monitoring endpoints could otherwise leak operational intelligence to an attacker on the LAN, expose sensitive identifiers, or enable a trivial memory-exhaustion denial-of-service on a 512 MB RAM Pi Zero via high-cardinality spoofed requests.

**Independent Test**: Start each service under default settings and verify metrics are not exposed on untrusted network interfaces; enable authenticated scraping and verify unauthenticated requests are rejected; flood unlock and check-in endpoints with 10,000 fabricated client IDs and verify metric series count stays strictly bounded; audit full metrics payloads to confirm zero secret leakage.

**Acceptance Scenarios**:

1. **Given** a LAN Lock service started with default configuration, **When** an unauthenticated external host probes standard metrics paths on the public/LAN unlock listener, **Then** metrics are not exposed unless explicitly enabled and configured by the administrator.
2. **Given** metrics scraping is enabled with authentication required, **When** a scraper sends a request without valid credentials, **Then** the request is rejected without exposing telemetry, while a request with valid credentials succeeds.
3. **Given** an attacker sends 10,000 requests bearing distinct fabricated client IDs or source addresses, **When** metrics are scraped during and after the flood, **Then** total exported metric time series remain strictly bounded and memory consumption remains flat within Pi Zero constraints.
4. **Given** active enrollments, unlocks, duress events, panic toggles, and encrypted backups have executed, **When** the full metrics output of Server, Beacon, and Watchdog is inspected, **Then** zero cryptographic keys, secret shares, passphrases, enrollment tokens, session nonces, or raw hardware serial numbers appear anywhere in metric names, labels, values, or descriptions.

---

### User Story 4 - Ready-to-Use Monitoring Integration, Alerting Guidance & Operator Documentation (Priority: P2)

As an operator deploying LAN Lock on Raspberry Pi Zero, bare-metal Linux, or Kubernetes, I want turnkey scrape configuration (including Kubernetes monitoring support), recommended alerting rules for critical security and availability events, and clear operator documentation so I can integrate LAN Lock into an existing Prometheus and alerting stack quickly and reliably.

**Why this priority**: Consistent metric names and health probes deliver full operational value only when operators know what to scrape, how to secure it, and which threshold/state rules warrant urgent paging versus routine triage (Constitution Principle 8).

**Independent Test**: Deploy the provided Kubernetes manifests/charts with monitoring enabled and validate scrape endpoint annotations/service targets render cleanly; load the documented starter alerting rules into a Prometheus rule checker and verify all referenced metric names and expressions validate cleanly against live service output.

**Acceptance Scenarios**:

1. **Given** an operator deploys LAN Lock Server, Beacon, or Watchdog using the provided container/Kubernetes deployment packages with monitoring enabled, **When** configuration is rendered and deployed, **Then** the dedicated metrics port, liveness/readiness probes, optional `prometheus.io/*` scrape annotations, and optional Prometheus Operator `ServiceMonitor` and `PrometheusRule` resources render cleanly when enabled and remain disabled by default so plain Kubernetes clusters without Prometheus Operator CRDs install without error.
2. **Given** an operator imports the documented starter Prometheus alerting rules, **When** evaluated against live metrics from the three services, **Then** all metric names match exported telemetry and alerts accurately trigger for Watchdog warning/tripped states, dead-man actuator delivery failures, unreachable Beacon, active panic mode, duress activations, and elevated lockout or authentication failure rates.

---

### Edge Cases

- **High-cardinality spoofed traffic on constrained hardware**: What happens if a hostile LAN device floods the server or Watchdog with thousands of unique unknown client IDs, invalid paths, or rotating source IPs? By default, metric labels MUST be strictly limited to bounded, pre-defined enumerations (verdict types, signal categories, outcome codes, state names, configured target identifiers) with zero client labels. Even when the optional per-client label mode is explicitly opted in on the LAN Lock Server, labels MUST ONLY be emitted for already-enrolled clients—any unknown or unregistered client identifier MUST be bucketed under a single fixed `unknown` label value, preventing unbounded memory growth on 512 MB RAM devices.
- **Slow, stalled, or aggressive scrapers**: What happens if a misconfigured scraper polls rapidly or holds connections open without reading? Metrics rendering and serving MUST be decoupled from critical unlock verification, share release, and Watchdog countdown timers so monitoring traffic cannot stall early-boot unlocks or delay dead-man tripping.
- **Headless server with Web UI disabled**: What happens when an administrator disables the management Web UI (per FR-029) and manages the server strictly over SSH/TUI? The metrics and health endpoints MUST remain independently configurable and operational without requiring the Web UI to be enabled.
- **Service restart and persisted state accuracy**: What happens immediately after a service restarts (e.g., after a power outage on a Pi Zero or a Watchdog VPS reboot)? Cumulative counters naturally restart from zero alongside a service start-time indicator per Prometheus conventions, while persisted state gauges (enrolled client counts per status, active panic flags, Beacon dead-man state, Watchdog latched `TRIPPED` state and remaining countdown) MUST report the restored persisted state immediately on the very first scrape—even before any new unlock or check-in request arrives.
- **Constrained microcontroller companion (ESP32)**: What happens with the optional v2 ESP32/MicroPython companion server? Because microcontroller memory and CPU constraints make full Prometheus exposition impractical, the ESP32 companion is explicitly out of scope for Prometheus metrics scraping; operators monitor its availability through standard network/unlock probes and existing serial diagnostics.
- **Ephemeral early-boot client and CLI/TUI tools**: Early-boot initramfs clients and interactive CLI/TUI utilities are short-lived processes rather than scrapeable daemons; their operational outcomes are observed centrally via the LAN Lock Server, Beacon, and Watchdog metrics.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-053**: All three long-running LAN Lock services—the **LAN Lock Server**, the **Off-Site Beacon**, and the **Verification Watchdog**—MUST expose:
  - A pull-based `/metrics` endpoint compliant with the Prometheus / OpenMetrics text exposition format on a dedicated, opt-in monitoring listener; and
  - Lightweight, unauthenticated liveness (`/livez` — process alive) and readiness (`/readyz` — backing storage and state initialized and ready, exposing zero secrets) health check endpoints always available on each service's HTTP listener(s) (primary listener for Off-Site Beacon and Verification Watchdog; management/admin HTTP listeners and an optional standalone health listener for LAN Lock Server so its minimal binary unlock listener remains untouched per Principle 4), and mirrored on the dedicated monitoring listener when enabled, independent of whether Prometheus metrics are enabled.
- **FR-054**: The **LAN Lock Server** metrics endpoint MUST expose bounded-cardinality telemetry covering:
  - Unlock request totals and latency distributions categorized by deterministic policy verdict (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`) and error class (aggregated across all clients by default, with an optional explicit opt-in configuration flag to also emit per-enrolled-client unlock/status telemetry strictly restricted to registered client identifiers and bucketing all unknown/unregistered callers as `unknown`);
  - Attestation signal mismatch totals categorized by bounded signal class (hardware identity, local gateway/topology, subnet, time/NTP, external network/ASN, off-site beacon canary, Watchdog verification);
  - Current enrolled client counts grouped by lifecycle status (`active`, `locked_out`, `duress_armed`, `revoked`);
  - Active panic state indicator and duress directive issuance totals by action type;
  - Off-site Beacon reachability status and probe latency, plus Verification Watchdog pairing status, reported state, and remaining countdown margin;
  - Encrypted backup/export operation totals (succeeded vs. failed) and administrative authentication failure totals;
  - Service version/build information and process start timestamp / uptime.
- **FR-055**: The **Off-Site Beacon** metrics endpoint MUST expose bounded-cardinality telemetry covering:
  - Share-release request totals and latency distributions categorized by outcome (granted, denied-panic, denied-deadman, denied-unauthorized, replay-rejected, error);
  - Active panic and dead-man lockdown state indicators;
  - Signed duress directive issuance totals by action type;
  - Administrative authentication failure totals and service version/build/uptime metadata.
- **FR-056**: The **Verification Watchdog** metrics endpoint MUST expose bounded-cardinality telemetry covering:
  - Current state machine indicator (`ARMED`, `WARNING`, `MAINTENANCE`, `TRIPPED`);
  - Remaining silence countdown seconds and elapsed seconds since the last verified LAN Lock server check-in;
  - Server check-in request totals categorized by outcome (accepted, rejected-auth, rejected-replay, rejected-source, rejected-while-tripped);
  - Active maintenance window indicator and remaining maintenance duration seconds;
  - Per-configured dead-man target delivery status (`pending`, `confirmed`, `failed`), update attempt totals, and pending retry counts;
  - Pre-trip warning and delivery-failure alert notification totals (succeeded vs. failed) and service version/build/uptime metadata.
- **FR-057**: Monitoring endpoints MUST enforce secure-by-default isolation and access control:
  - Each service (LAN Lock Server, Off-Site Beacon, Verification Watchdog) MUST expose `/metrics` exclusively on its own dedicated, opt-in monitoring listener (separate configurable bind address and port, disabled by default until explicitly enabled), completely isolated from the client unlock listener, public ingress paths, and management Web UI (remaining operational even when the Web UI is disabled);
  - Each service MUST support optional static Bearer token authentication (verified in constant time) and optional TLS transport on its dedicated metrics listener: unauthenticated scraping is permitted only when intentionally configured on loopback or an isolated monitoring network, while Bearer token + TLS can be enabled for any remote or non-isolated scrape (such as off-site Beacon or Watchdog instances).
- **FR-058**: All exported metrics MUST strictly uphold zero-secret-leakage and bounded-cardinality invariants:
  - Metric names, label keys, label values, and help text MUST NEVER contain cryptographic keys, secret shares, passphrases, enrollment tokens, session nonces, raw hardware serial numbers, or unredacted sensitive payloads (Constitution Principle 2 & Prohibited Patterns);
  - Metric label values MUST be drawn exclusively from bounded, low-cardinality enumerations (or explicitly operator-configured target names, plus already-enrolled client identifiers ONLY when the server's per-client label option is explicitly enabled, with all unknown/unregistered client IDs strictly bucketed as `unknown`) so arbitrary or hostile traffic cannot cause unbounded memory growth on Raspberry Pi Zero-class devices.
- **FR-059**: Metrics recording and scraping MUST be non-blocking and isolated from critical unlock verification, share-release, and Watchdog dead-man countdown execution paths so high-frequency scrapes or stalled scrapers cannot degrade early-boot unlock latency or delay dead-man switch tripping.
- **FR-060**: Persisted state gauges across all three services (enrolled client counts by status, active panic flags, Beacon dead-man state, Watchdog latched `TRIPPED` state and remaining countdown) MUST be populated from persisted state immediately upon service startup and restart recovery, ensuring accurate telemetry on the very first scrape prior to any new incoming request.
- **FR-061**: Deployment packaging and operator documentation MUST be added and updated to provide: (a) dedicated metrics listener configuration and health probe wiring across bare-metal/systemd and Kubernetes Helm charts (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`), including dedicated metrics port exposure, optional `prometheus.io/*` scrape annotations, and opt-in Prometheus Operator `ServiceMonitor` and `PrometheusRule` templates (all disabled by default so clusters without Prometheus Operator CRDs install cleanly); (b) a standalone starter set of Prometheus alerting rules covering critical security and availability events (Watchdog warning/tripped, dead-man target delivery failure, unreachable Beacon, panic armed, duress issued, lockout spikes, repeated auth failures); and (c) complete operator documentation covering configuration options, access control, full metric catalog, and troubleshooting workflows (Constitution Principle 8).

### Key Entities

- **Metrics Endpoint**: Pull-based observability interface exposed by each long-running LAN Lock service (Server, Beacon, Watchdog) serving standardized Prometheus/OpenMetrics telemetry under an operator-configured network binding and authentication policy.
- **Telemetry Metric Family**: A named, typed, bounded-cardinality measurement (counter, gauge, or latency histogram) with clear units, descriptive help text, and strictly enumerated labels representing operational health or security posture.
- **Health & Readiness Probe**: Lightweight status endpoint distinguishing whether a service process is alive (liveness) and fully initialized with healthy backing state to serve traffic (readiness).
- **Starter Alerting Rule Set**: Operator-ready collection of threshold and state-change alerting expressions mapping exported LAN Lock metrics to actionable security and availability alerts.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-023**: 100% of metrics endpoints across LAN Lock Server, Off-Site Beacon, and Verification Watchdog pass standard Prometheus/OpenMetrics exposition format validation and are scraped without parse errors on first configuration.
- **SC-024**: 100% of critical operational and security state transitions (unlock verdicts, attestation mismatches, client lockouts, panic activation, Beacon dead-man lockdown, Watchdog warning/tripped states, and dead-man target delivery failures) appear in scraped telemetry within 1 second of occurrence, and 100% of persisted state gauges report accurate values on the very first scrape following a service restart.
- **SC-025**: Under a simulated high-cardinality probe flood of 10,000 distinct unknown client identifiers or source addresses, total exported metric series count increases by 0 unbounded series and Raspberry Pi Zero-class server memory overhead attributable to metrics stays under 5 MB.
- **SC-026**: Continuous monitoring scrapes at 5-second intervals introduce less than 2% latency overhead on concurrent client unlock requests and cause 0 missed or delayed Watchdog dead-man trip deadlines.
- **SC-027**: Automated security verification across Server, Beacon, and Watchdog metrics outputs under active workloads confirms 0 leaked cryptographic secrets, shares, passphrases, tokens, or raw client hardware identifiers, and 100% rejection of unauthenticated scrape requests whenever metrics authentication is enabled.

## Assumptions

- **In-scope services**: Only the three long-running network services (LAN Lock Server, Off-Site Beacon, Verification Watchdog) expose pull-based Prometheus metrics endpoints; ephemeral early-boot clients, CLI/TUI tools, and the resource-constrained ESP32 companion are out of scope for hosting a Prometheus scrape server.
- **Scraping model**: Standard pull-based Prometheus / OpenMetrics text exposition over HTTP/HTTPS is the primary integration contract, compatible with Prometheus, VictoriaMetrics, Grafana Alloy, OpenTelemetry Collector Prometheus receivers, and similar industry-standard scrapers.
- **Push-based metrics (Pushgateway/OTLP push)**: Out of scope for this feature; operators needing push delivery can use a standard sidecar/agent scraping the local pull endpoint.
- **Default security posture**: Metrics listeners default to disabled so upgrading an existing installation never unexpectedly opens a new network port or exposes telemetry to untrusted hosts; lightweight `/livez` and `/readyz` probes remain available on each service's HTTP listener(s) (preserving the LAN Lock Server's minimal binary unlock listener untouched per Principle 4, while also offering a standalone health listener when Web UI and metrics are both disabled) and are mirrored on the dedicated metrics listener when enabled without exposing secrets.
- **Metric naming convention**: All exported metrics will share a consistent, well-documented `lanlock_` namespace prefix following standard Prometheus naming and unit conventions (e.g., `_total` for counters, `_seconds` for durations) to avoid collisions in shared monitoring deployments.
