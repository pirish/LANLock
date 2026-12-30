# Feature Specification: Cloudflare Workers Deployment for Off-Site Beacon & Verification Watchdog

**Feature Branch**: `009-cloudflare-workers-deployment`

**Created**: 2026-12-29

**Status**: Draft

**Input**: User description: "Cloudflare workers offer a lightweight and affordable environment to host small application. Add support for deploying beacon and watchdog on cloudflare workers."

## Clarifications

### Session 2026-12-29

- Q: Should the Cloudflare Workers Beacon and Verification Watchdog be packaged as two separate, independently deployable Workers or a single combined Worker? → A: Two separate, independently deployable Workers (separate configs, Durable Object namespaces, and encrypted secret scopes).
- Q: How should operators register and manage monitored LAN Lock servers, dead-man targets, and alert webhooks on the serverless Cloudflare Workers Watchdog (which has no local SSH shell)? → A: Authenticated remote-admin CRUD endpoints on Watchdog (servers, targets, alerts) plus `--remote-url` support in the existing `lanlock-watchdog` CLI.
- Q: How should administrative endpoints (`/v1/admin/*`) on the serverless Cloudflare Workers Off-Site Beacon be authenticated? → A: High-entropy master admin secret (`LANLOCK_BEACON_ADMIN_TOKEN`) for full admin access plus durable scoped token minting (`Enroll`, `Deadman`, `Rotate`, `Revoke`) for least-privilege automation.
- Q: Which Cloudflare Durable Objects storage backend should the deployment manifests target to balance cost and compatibility? → A: SQLite-backed Durable Objects (`new_sqlite_classes`) — compatible with both Cloudflare Workers Free and Paid plans.
- Q: How should GitHub Actions CI and the Release workflow verify and package the Cloudflare Workers targets? → A: CI verifies WebAssembly compilation + full Rust unit/integration tests + local Wrangler/Miniflare smoke tests on every push/PR; Release workflow attaches ready-to-deploy Cloudflare Workers bundle archives to GitHub Releases.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Serverless Off-Site Beacon on Cloudflare Workers (Priority: P1)

As a homelab or small-office administrator who wants true off-site physical separation without provisioning, patching, or securing a dedicated Linux VPS, I want to deploy the LAN Lock Off-Site Beacon on Cloudflare Workers so my existing unmodified LAN Lock clients and local server can perform split-secret unlocks, live BGP ASN and IP verification, instant scoped panic lockdowns, and signed opt-in duress directives at minimal cost.

**Why this priority**: Hosting an off-site beacon outside the physical premises is mandatory under Constitution Principle 1, yet maintaining a separate remote Linux server is the single largest operational hurdle for homelab adopters. Supporting Cloudflare Workers removes that friction while adding automatic edge BGP ASN detection.

**Independent Test**: Deploy the Cloudflare Workers Beacon (or run it in a local Workers test environment), enroll an unmodified LAN Lock client, complete an unattended split-secret unlock, simulate a foreign-ASN/IP boot to verify joint-seizure denial, verify single-use replay rejection, and activate panic mode to confirm immediate share revocation.

**Acceptance Scenarios**:

1. **Given** a deployed Cloudflare Workers Off-Site Beacon configured with an enrolled client's encrypted remote share and allowed ASN/CIDR policy, **When** an unmodified LAN Lock client requests a share (directly or via the LAN Lock server relay), **Then** the Beacon verifies the client's cryptographic identity, populates the signed context receipt with the edge-observed client IP and live BGP ASN, and releases the remote share so the client reconstructs the LUKS unlock key.
2. **Given** a seized client boots on a foreign network whose edge-observed IP or BGP ASN does not match the client's allowlist, **When** the client contacts the Cloudflare Workers Beacon, **Then** the Beacon refuses share release, increments strike counters atomically, and records a tamper-evident hash-chained audit entry.
3. **Given** an administrator triggers panic mode (or the Watchdog triggers dead-man lockdown) on the Cloudflare Workers Beacon, **When** any targeted client immediately attempts an unlock from any edge location, **Then** the lockdown is enforced with strong linearizable consistency (zero eventual-consistency bypass window), denying share release and emitting a signed duress directive only if the client explicitly opted in.

---

### User Story 2 - Serverless Verification Watchdog & Automated Dead-Man Switch on Cloudflare Workers (Priority: P1)

As an administrator who wants an automated dead-man switch without operating a second off-site server, I want to deploy the LAN Lock Verification Watchdog on Cloudflare Workers so it verifies periodic and on-demand check-ins from my local LAN Lock server, tracks silence timeouts accurately even while completely idle, emits pre-trip warnings, latches `TRIPPED` state durably, and drives HTTPS dead-man switch actuators with automatic retries until confirmed.

**Why this priority**: Running the Watchdog on an independent off-site serverless platform guarantees continuous dead-man monitoring during unnoticed premises seizures without requiring an always-on VPS or manual OS maintenance.

**Independent Test**: Deploy the Cloudflare Workers Watchdog (or run it in a local Workers test environment) paired with a LAN Lock server and mock DNS-API + Beacon HTTPS dead-man targets; send valid and replayed check-ins, stop check-ins to let the silence timeout expire while idle, verify pre-trip warning delivery, latched `TRIPPED` enforcement across late check-ins, automatic retry recovery from transient 5xx target failures, and authenticated admin reset.

**Acceptance Scenarios**:

1. **Given** an armed Cloudflare Workers Watchdog paired with a LAN Lock server, **When** the server sends an authenticated verification check-in, **Then** the Watchdog validates the server signature, single-use challenge, and optional source IP/ASN allowlist (using edge-observed IP/ASN), resets the silence deadline, schedules the next alarm wake-up, and returns a signed `ARMED_OK` response.
2. **Given** no valid check-in arrives before the warning threshold and silence timeframe elapse (even with zero inbound traffic), **When** the scheduled alarms fire, **Then** the Watchdog emits pre-trip warning webhooks, transitions to a persistently latched `TRIPPED` state upon silence expiration, and updates all configured HTTPS dead-man targets (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`) with exponential-backoff retry alarms until every target confirms delivery.
3. **Given** the Workers Watchdog is latched `TRIPPED`, **When** a late automated check-in arrives from the LAN Lock server, **Then** the Watchdog MUST NOT un-trip and MUST return a signed `LOCKED_DOWN` status until an authenticated administrator invokes reset and re-arm.
4. **Given** an authenticated administrator starts a strictly time-bounded maintenance window on the Workers Watchdog, **When** the maintenance window is active, **Then** silence tripping is suspended until either the administrator cancels maintenance or the scheduled maintenance alarm expires and automatically re-arms monitoring.

---

### User Story 3 - Secure Edge Operation, Monitoring & Zero Secret Leakage (Priority: P1)

As a security-conscious administrator hosting LAN Lock services on a public edge platform, I want cryptographic identities and storage keys stored exclusively in encrypted platform secrets, remote shares and actuator credentials authenticated-encrypted at rest, optional Prometheus metrics strictly gated behind mandatory authentication, and lightweight `/livez` + `/readyz` health probes available without exposing secrets.

**Why this priority**: Public edge endpoints are reachable from the entire internet; enforcing strict secret isolation, encryption at rest, and mandatory metrics authentication prevents operational intelligence leakage or accidental credential exposure.

**Independent Test**: Audit deployment manifests, durable storage records, `/livez`, `/readyz`, and `/metrics` responses across both Workers; verify zero plaintext secrets exist in config or storage, confirm `/metrics` is disabled by default and rejects unauthenticated requests (`401`) whenever enabled, and verify valid Prometheus 0.0.4 exposition output when authenticated.

**Acceptance Scenarios**:

1. **Given** an operator deploys either Worker using the provided configuration manifests, **When** secrets are provisioned, **Then** node signing keys, storage encryption keys, admin tokens, and optional metrics Bearer tokens are supplied exclusively via encrypted platform secrets (never committed in deployment files), and stored client shares and Watchdog target credentials remain authenticated-encrypted at rest.
2. **Given** Prometheus metrics are left at their default configuration on either Worker, **When** an external caller requests `/metrics`, **Then** the endpoint is unavailable (`404`) and exposes zero telemetry; `/livez` and `/readyz` remain lightweight and return zero secrets.
3. **Given** an operator explicitly enables Prometheus metrics on either Worker with a configured Bearer token secret, **When** a scraper requests `/metrics` without a valid Bearer token, **Then** the request is unconditionally rejected (`401`), while a request with the valid Bearer token returns valid Prometheus exposition text matching the `008` metric catalog.

---

### User Story 4 - Turnkey Deployment Packaging, Compatibility Verification & Threat-Model Guidance (Priority: P2)

As an operator evaluating or deploying Cloudflare Workers for LAN Lock, I want ready-to-use deployment manifests, automated CI build verification, clear rejection of unsupported platform features, and comprehensive operator documentation covering deployment, Free vs. Paid tier sizing, secret provisioning, and single-provider threat-model trade-offs.

**Why this priority**: Serverless edge hosting introduces distinct operational and threat-model considerations (such as single-account blast radius and lack of raw UDP/TCP port 53); clear packaging and documentation prevent dangerous misconfigurations (Constitution Principle 8).

**Independent Test**: Follow the operator guide using the provided deployment manifests to build, test locally, configure secrets, and deploy both Workers; verify CI validates Worker builds cleanly; confirm attempting to register a raw-socket `DnsRfc2136` target on the Workers Watchdog yields an immediate, actionable error.

**Acceptance Scenarios**:

1. **Given** an operator follows the Cloudflare Workers guide from a fresh checkout, **When** they build, configure platform secrets, and deploy the Beacon and Watchdog Workers, **Then** deployment succeeds without manual code edits and pairs cleanly with an existing LAN Lock server and client.
2. **Given** an operator attempts to add an unsupported raw-socket `DnsRfc2136` dead-man target to a Cloudflare Workers Watchdog, **When** the request is validated, **Then** the Worker rejects it cleanly with a clear error explaining that raw UDP/TCP port 53 is unavailable on Cloudflare Workers and recommending `DnsCloudflare` or `DnsWebhook` instead.

---

### Edge Cases

- **Cross-POP replay & eventual-consistency attacks**: What happens if an attacker simultaneously replays a captured Beacon challenge or Watchdog check-in against two geographically separate Cloudflare edge locations, or races a share request immediately after panic activation? All security-critical mutable state (single-use challenges, strike counters, panic/dead-man flags, Watchdog deadlines, and hash-chained audit logs) MUST be serialized through strongly consistent, single-writer durable stateful storage rather than eventually consistent key-value storage.
- **Idle isolate eviction during Watchdog countdown**: What happens when a healthy or seized LAN Lock server sends zero traffic for hours or days and Cloudflare evicts the idle Worker isolate from memory? Silence timeouts, pre-trip warnings, maintenance expirations, and delivery retry backoffs MUST be driven by durable platform alarms persisted alongside deadline checkpoints—never in-memory sleep loops—so eviction never delays or cancels a dead-man trip.
- **Unsupported raw DNS (`DnsRfc2136`) on Workers**: Because Cloudflare Workers cannot open raw UDP sockets or outbound port 53 TCP connections, `DnsRfc2136` dead-man targets MUST be explicitly rejected on the Workers Watchdog with a clear diagnostic message directing operators to `DnsCloudflare` (HTTPS API) or `DnsWebhook` alternatives.
- **Edge CPU and memory limits during admin authentication**: Serverless edge isolates enforce strict per-request CPU and memory limits; Watchdog remote admin token verification on Workers MUST authenticate high-entropy random operator admin tokens in constant time within tight edge CPU budgets without exhausting isolate limits.
- **Public edge exposure of Prometheus `/metrics`**: Because Cloudflare Workers cannot bind a second private internal monitoring port, `/metrics` MUST default to disabled and MUST refuse to serve telemetry unless a non-empty Bearer token secret is configured and verified in constant time on every scrape.
- **Cloudflare account suspension, billing lapse, or regional outage**: If a Cloudflare Workers Beacon becomes unreachable, booting clients MUST fail closed cleanly to the local console LUKS passphrase prompt and remain fully recoverable via the offline Break-Glass Emergency Recovery Package (Principles 2 & 6).
- **Single-provider / single-account correlation risk**: Hosting both a user's sole Beacon and their Watchdog inside one Cloudflare account creates a shared account-takeover or legal-compulsion boundary; operator documentation MUST prominently warn against single-account concentration for high-threat environments and recommend pairing a Cloudflare Workers Beacon with an independent provider in an `M`-of-`N` quorum (or separate hardware-2FA-protected accounts).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-062**: The system MUST provide a standalone, independently deployable Cloudflare Workers target for the **Off-Site Beacon** (with its own deployment config, isolated Durable Object namespace, and dedicated encrypted secret scope) maintaining 100% wire-protocol compatibility with the v1 Beacon protocol (`001-split-secret-unlock-protocol`, `003-tiered-policy-duress-lockdown`, `006-watchdog-dead-man-switch`) so unmodified LAN Lock clients, LAN Lock servers, and enrollment CLIs operate with zero protocol changes.
- **FR-063**: The Cloudflare Workers Off-Site Beacon MUST automatically extract the client's verified source IP address and live BGP Autonomous System Number (ASN) from Cloudflare edge request metadata (with deterministic test override support for automated testing) and use them for signed Beacon context receipts and ASN/CIDR allowlist verification.
- **FR-064**: The system MUST provide a standalone, independently deployable Cloudflare Workers target for the **Verification Watchdog** (with its own deployment config, isolated Durable Object namespace, and dedicated encrypted secret scope) maintaining 100% wire-protocol compatibility with the LAN Lock Server check-in and remote-admin protocols (`006-watchdog-dead-man-switch`), including mutual Ed25519 challenge-response verification, single-use replay protection, optional source IP/ASN allowlists (populated from Cloudflare edge metadata), pre-trip warnings, strictly time-bounded maintenance windows, latched `TRIPPED` state enforcement, and authenticated remote admin management (status, CRUD endpoints for monitored servers, dead-man targets, and alert webhooks, maintenance, reset, and audit export), paired with `--remote-url` support in the `lanlock-watchdog` CLI for server, target, and alert management.
- **FR-065**: Both Cloudflare Workers targets MUST persist all security-critical mutable state—single-use challenges, rate-limiting and strike counters, encrypted remote shares, scoped panic and dead-man states, Watchdog silence deadlines, target delivery retry states, and tamper-evident hash-chained audit logs—in strongly consistent, SQLite-backed Durable Objects (`new_sqlite_classes`, compatible with both Cloudflare Workers Free and Paid plans; prohibiting eventually consistent key-value storage for security-critical state).
- **FR-066**: The Cloudflare Workers Verification Watchdog MUST drive pre-trip warnings, silence-timeout trips, maintenance window expirations, and exponential-backoff dead-man target retries via durable platform alarms persisted with wall-clock deadline checkpoints so timers execute reliably across idle isolate evictions and platform restarts without requiring continuous inbound requests.
- **FR-067**: The Cloudflare Workers Verification Watchdog MUST support all HTTPS dead-man actuators (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`) and all four alert webhook formats (`GenericJson`, `Ntfy`, `Gotify`, `SlackDiscord`), and MUST explicitly reject `DnsRfc2136` target configuration with a clear, actionable error explaining the platform limitation and supported HTTPS alternatives.
- **FR-068**: Both Cloudflare Workers targets MUST uphold Constitution Principles 1, 2, and Prohibited Patterns:
  - Node Ed25519 identity private keys, storage encryption keys, master admin tokens, and metrics tokens MUST be provided exclusively via encrypted platform secrets (never hardcoded or committed in configuration manifests); the Workers Beacon MUST verify its master `LANLOCK_BEACON_ADMIN_TOKEN` in constant time for full administration and support durable scoped token minting (`Enroll`, `Deadman`, `Rotate`, `Revoke`) for least-privilege Watchdog and enrollment automation;
  - Stored client remote shares and Watchdog actuator/alert credentials MUST remain authenticated-encrypted at rest inside durable storage;
  - Neither Worker MAY ever receive, derive, or store a complete standalone LUKS unlock key or client passphrase.
- **FR-069**: Both Cloudflare Workers targets MUST expose lightweight unauthenticated `/livez` and `/readyz` health probes (leaking zero secrets) and an opt-in Prometheus `/metrics` endpoint compatible with the `lanlock_beacon_*` and `lanlock_watchdog_*` catalog (`008-prometheus-metrics-monitoring`), where `/metrics` is disabled by default and **unconditionally requires constant-time Bearer token authentication** whenever enabled on the public edge.
- **FR-070**: Core protocol framing, cryptographic handshakes, attestation/duress token signing, hash-chained audit logging, and Prometheus metric formatting MUST be shared with the native Linux services rather than forked or independently re-implemented, ensuring behavioral parity and preventing security drift.
- **FR-071**: Deployment manifests, automated CI/Release verification and packaging (verifying WebAssembly compilation, pure-Rust unit/integration tests, and local Wrangler/Miniflare smoke tests on every push/PR, and attaching ready-to-deploy Cloudflare Workers bundle archives to GitHub Releases without storing Cloudflare credentials in CI), and comprehensive operator documentation MUST be provided covering: (a) local development/testing, encrypted secret provisioning, and deployment steps for both Beacon and Watchdog Workers; (b) Cloudflare Free vs. Paid tier quotas, SQLite-backed Durable Objects storage/alarm usage, and cost sizing; (c) single-provider / single-account threat-model trade-offs and `M`-of-`N` multi-provider beacon quorum guidance; (d) `DnsRfc2136` exclusion and HTTPS DNS alternatives; and (e) mandatory Bearer-authenticated `/metrics` scraping from Prometheus (Constitution Principle 8).

### Key Entities

- **Cloudflare Workers Beacon Deployment**: Serverless edge deployment of the Off-Site Beacon combining an edge HTTPS entry point (extracting edge-verified client IP and live BGP ASN) with a strongly consistent stateful coordinator managing encrypted shares, challenges, strikes, panic/dead-man state, and the hash-chained audit log.
- **Cloudflare Workers Watchdog Deployment**: Serverless edge deployment of the Verification Watchdog combining an edge HTTPS verification and remote-admin entry point with a strongly consistent stateful coordinator and durable alarm schedule driving countdowns, pre-trip warnings, latched trips, and HTTPS dead-man retries.
- **Worker Secret Bundle**: Set of platform-encrypted runtime secrets (node signing identity key, storage encryption key, admin authentication token, and optional metrics Bearer token) kept strictly outside version-controlled deployment manifests.
- **Durable Alarm Schedule**: Persisted next-event deadline coordinated with the platform alarm service so Watchdog warnings, silence trips, maintenance expirations, and delivery retries fire reliably while idle.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-028**: An unmodified LAN Lock client and LAN Lock server pass 100% of nominal split-secret unlocks, foreign-ASN/CIDR joint-seizure denials, scoped panic lockdowns, and signed opt-in duress flows against the Cloudflare Workers Beacon with zero protocol modifications.
- **SC-029**: The Cloudflare Workers Verification Watchdog triggers silence-timeout lockdown within 5 seconds of the configured silence deadline (including after simulated idle isolate eviction), recovers from simulated transient 5xx dead-man target failures via durable retry alarms, and preserves latched `TRIPPED` state across restarts with 100% reliability.
- **SC-030**: Under concurrent replay and panic-race tests, 100% of replayed single-use challenges are rejected and 100% of post-panic share requests are denied immediately with zero eventual-consistency leakage.
- **SC-031**: 100% of raw-socket `DnsRfc2136` target configuration attempts on the Workers Watchdog are rejected with a clear, actionable error, while 100% of supported HTTPS dead-man targets (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`) and all 4 alert webhook formats execute cleanly.
- **SC-032**: When `/metrics` is enabled on either Worker, 100% of unauthenticated scrape requests are rejected (`401`), 100% of authenticated requests return valid Prometheus 0.0.4 output matching the `008` metric catalog, and 0 secret keys, shares, or tokens appear in deployment configs, probes, or metrics.
- **SC-033**: Automated CI checks verify WebAssembly compilation, Rust unit/integration tests, and local Wrangler/Miniflare smoke tests for both Cloudflare Workers targets on every push and pull request; the Release workflow attaches ready-to-deploy Worker bundle archives to GitHub Releases; and an operator following the documentation can configure secrets and deploy a working Beacon or Watchdog Worker in under 10 minutes.

## Assumptions

- **In-scope components**: Only the two off-site services (**Off-Site Beacon** and **Verification Watchdog**) are targeted for Cloudflare Workers. The local **LAN Lock Server** (`lanlock-server`, which must sit physically on the local LAN serving raw TCP `:7443`), early-boot clients, and CLI/TUI tools are explicitly out of scope for Cloudflare Workers.
- **Cloudflare Durable Objects requirement**: Both Workers require Cloudflare Durable Objects with persistent storage (available on Cloudflare Workers Free and Paid plans) to provide strong consistency and durable Watchdog alarms.
- **Remote-only management for Workers**: Because Workers have no local SSH shell or filesystem, all Beacon and Watchdog administrative operations (client enrollment/rotation/revocation, panic arm/clear, Watchdog server/target/alert setup, maintenance snooze, and latched-trip reset) are performed over the authenticated HTTPS admin APIs (using the existing CLI/API tooling) with an operator-defined high-entropy admin secret.
- **Independent deployability**: Operators can deploy **only** the Beacon on Cloudflare Workers, **only** the Watchdog on Cloudflare Workers, or **both** as separate Workers (recommended across independent accounts or paired with a non-Cloudflare provider for `M`-of-`N` quorum diversity).
