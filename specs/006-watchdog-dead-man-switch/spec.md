# Feature Specification: Lock-Server Verification Watchdog & Automated Dead-Man Switch

**Feature Branch**: `006-watchdog-dead-man-switch`

**Created**: 2026-12-28

**Status**: Draft

**Input**: User description: "Lock-Server Verification Watchdog & Automated Dead-Man Switch — Additional standalone application queried as part of the LAN Lock server verification process; if it does not receive an authenticated request within a configurable timeframe, it automatically updates a dead-man switch endpoint (DNS and/or HTTPS) to lock everything down."

## Clarifications

### Session 2026-12-28

- Q: Which DNS update mechanisms should the Watchdog support in v1 for updating DNS dead-man switch records? → A: Option A — Support Cloudflare DNS API (HTTPS Bearer token), a generic authenticated HTTPS DNS-update webhook (for other DNS providers or custom bridges), and RFC 2136 Dynamic DNS (TSIG-authenticated UPDATE) for self-hosted authoritative DNS servers.
- Q: How should the LAN Lock server handle a client unlock attempt when its paired Watchdog is temporarily unreachable? → A: Option A — Fail closed strictly by default (`SOFT_FAIL` console fallback, zero LUKS destruction) whenever the Watchdog is unreachable or returns `LOCKED_DOWN`, with an optional operator-configured short cached-grace window (default `0s`, disabled by default) for recent verified `ARMED_OK` responses on high-jitter links (never bypassing a `LOCKED_DOWN` state).
- Q: Which outbound notification channels should the Watchdog support in v1 for pre-trip warnings and dead-man target delivery failures? → A: Option A — Authenticated HTTPS alert webhook(s) (supporting generic JSON webhooks and common push services like ntfy/Gotify/Slack/Discord) plus structured Watchdog audit/log events, with no SMTP dependency in v1.
- Q: How should administrators authenticate to the Watchdog to start/cancel maintenance windows or reset a latched `TRIPPED` state? → A: Option A — Support both local root-shell CLI on the Watchdog host AND an optional TLS-protected remote admin API authenticated by an independent administrator credential provisioned at Watchdog init (strictly separate from the LAN Lock server's pairing key so seizing the LAN Lock server never grants reset or snooze capability).
- Q: Should a single Watchdog instance monitor one or multiple paired LAN Lock servers, and what minimum production silence timeframe floor should it enforce? → A: Option A — Support monitoring one or more paired LAN Lock servers per Watchdog instance (each independently tracked with its own identity, silence timeout, state machine, maintenance window, and dead-man targets), enforcing a 60-second minimum production silence floor (with a test-only override flag).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Authenticated Query Participation in Lock-Server Verification (Priority: P1)

As a LAN Lock administrator, I want the LAN Lock server to query a dedicated standalone Watchdog application as part of its verification workflow (both during client unlock verification and via periodic server liveness check-ins), so the Watchdog continuously confirms the lock server is alive and operating from its authorized environment while returning a signed verification status to the lock server.

**Why this priority**: Integrates the Watchdog directly into the lock server's verification loop so server silence, prolonged outage, or unauthorized relocation is detected reliably.

**Independent Test**: Configure a LAN Lock server paired with a Watchdog instance; execute both a client unlock verification and a scheduled liveness check-in, and verify the Watchdog validates the server's cryptographic identity, replay nonce, and optional origin policy, resets its dead-man countdown timer, and returns a signed `ARMED_OK` verification response—while rejecting unauthenticated, replayed, or unauthorized-origin queries without resetting the timer.

**Acceptance Scenarios**:

1. **Given** an armed Watchdog paired with a LAN Lock server, **When** the LAN Lock server sends an authenticated verification query during client unlock processing or a scheduled liveness check-in, **Then** the Watchdog verifies the server's cryptographic identity, fresh nonce, and optional source IP/ASN allowlist, resets the dead-man countdown timer, and returns a signed `ARMED_OK` verification response.
2. **Given** an attacker sends an unauthenticated, replayed, tampered, or unauthorized-origin query to the Watchdog, **When** the Watchdog evaluates the request, **Then** the request is rejected, recorded in the audit log as an anomaly, and MUST NOT reset the dead-man countdown timer.

---

### User Story 2 - Automated Dead-Man Switch Trip on Silence (DNS & HTTPS) (Priority: P1)

As a security-conscious owner, if my LAN Lock server stops querying the Watchdog for longer than my configured timeframe (for example, because my premises were raided and hardware was seized or kept powered off in evidence storage before I noticed), I want the Watchdog to automatically trip my configured DNS and/or HTTPS dead-man switch endpoints to lock everything down.

**Why this priority**: Eliminates reliance on manual human reaction time during an unnoticed physical seizure or prolonged forced disconnection.

**Independent Test**: Configure a Watchdog with a short test timeout (for example, 60 seconds) and mock DNS-TXT and HTTPS dead-man endpoints; halt queries from the LAN Lock server, let the timer expire, and verify the Watchdog updates both configured endpoints to `LOCKED_DOWN`, latches itself as `TRIPPED`, refuses to un-trip on late server queries, and causes protected client unlock attempts to be denied.

**Acceptance Scenarios**:

1. **Given** an armed Watchdog whose configured silence timeframe elapses without a valid authenticated query from the LAN Lock server, **When** the timer expires, **Then** the Watchdog updates all configured dead-man switch targets (DNS record and/or HTTPS endpoint) to `LOCKED_DOWN` and latches itself in `TRIPPED` state.
2. **Given** the dead-man switch has tripped into `LOCKED_DOWN`, **When** any client or seized LAN Lock server subsequently attempts an unlock against the off-site beacon or checks the DNS/HTTPS canary, **Then** automated unlock is denied across all protected clients.
3. **Given** the Watchdog is already in a latched `TRIPPED` state, **When** a late automated query arrives from the LAN Lock server (potentially booted inside a foreign forensic lab), **Then** the Watchdog MUST NOT un-trip the dead-man switch and MUST return a signed `LOCKED_DOWN` status.

---

### User Story 3 - Safe Outage Tolerance, Pre-Trip Warnings & Maintenance Snooze (Priority: P1)

As an administrator who experiences occasional power or ISP outages, I want configurable grace windows, pre-trip warning alerts, a time-bounded authenticated maintenance pause, and a safe non-destructive default lockdown mode so routine outages never cause accidental data destruction or surprise lockouts.

**Why this priority**: Upholds Constitution Principle 3 (zero false-positive data destruction) while keeping automated dead-man protection practical for real-world homelabs and small offices.

**Independent Test**: Configure a Watchdog with a 2-minute timeout and 1-minute pre-trip alert threshold; verify the warning alert fires without tripping, activate an authenticated time-bounded maintenance window and confirm no trip occurs while paused (and automatic re-arming occurs when the window expires), and verify that an unpaused silence trip defaults to non-destructive lockdown (`LOCKOUT` / beacon share denial) with zero LUKS keyslot destruction.

**Acceptance Scenarios**:

1. **Given** a Watchdog configured with a pre-trip warning threshold (for example, 75% of the silence timeframe elapsed), **When** no valid server query has arrived by that threshold, **Then** the Watchdog transitions to `WARNING` and emits an administrator warning notification before tripping.
2. **Given** an administrator schedules planned network or server maintenance, **When** they authenticate and activate a strictly time-bounded maintenance window on the Watchdog, **Then** the Watchdog transitions to `MAINTENANCE`, suspends tripping until the window expires or is cancelled, and automatically resumes normal armed countdown upon expiration.
3. **Given** the Watchdog trips due to a silence timeout under default configuration, **When** dead-man endpoints are updated, **Then** the emitted lockdown directive is strictly non-destructive (`LOCKOUT` / deny off-site unlock shares, falling back to console passphrase); destructive duress escalation MUST ONLY be emitted if explicitly opted in and confirmed per policy.

---

### User Story 4 - Authenticated Reset, Re-Arming & Crash-Safe Persistence (Priority: P2)

As an administrator recovering after a tripped dead-man switch (or after a Watchdog host reboot), I want the Watchdog's countdown state and latched trip status to survive host restarts, and I want an explicit authenticated reset workflow to restore DNS/HTTPS endpoints to normal operation and re-arm monitoring.

**Why this priority**: A Watchdog that loses its latched trip state on reboot creates a trivial bypass; an unrecoverable trip creates an operational nightmare.

**Independent Test**: Trip the Watchdog, restart the Watchdog process/host, confirm it reloads `TRIPPED` state and refuses to auto-clear on server queries; then authenticate as administrator, execute reset and re-arm, and verify all configured DNS/HTTPS dead-man endpoints revert to `ACTIVE`, the silence timer resets, an audit entry is recorded, and normal client unlocks resume.

**Acceptance Scenarios**:

1. **Given** a Watchdog in `TRIPPED` state whose host reboots or crashes, **When** the Watchdog restarts, **Then** it reloads its persisted `TRIPPED` latch from durable crash-safe storage, continues enforcing lockdown, and refuses to revert to `ARMED` on automated server queries.
2. **Given** an authenticated administrator verifies physical security of the premises and invokes reset and re-arm, **When** reset completes, **Then** the Watchdog updates all configured DNS/HTTPS dead-man endpoints back to `ACTIVE`, resets the silence countdown, transitions to `ARMED`, and records a tamper-evident audit event.

---

### Edge Cases

- **Watchdog co-located on seized premises**: Hosting the Watchdog on the same physical premises as the LAN Lock server weakens seizure protection. Operator documentation MUST strongly recommend hosting the Watchdog off-site (for example, on an independent VPS or secondary trusted location outside the physical seizure perimeter) and clearly document the reduced threat-model guarantees if hosted locally.
- **Transient failure updating DNS or HTTPS dead-man targets on trip**: If a DNS provider or HTTPS dead-man endpoint returns a transient error (such as a network timeout, 5xx response, or rate limit) at the moment the silence timer expires, the Watchdog MUST latch `TRIPPED` immediately, persist pending target delivery state, retry failed updates with exponential backoff until confirmed succeeded, and alert the administrator on repeated delivery failure.
- **Partial success across multiple dead-man targets**: When multiple targets are configured (such as both a DNS-TXT record and an HTTPS off-site beacon endpoint) and one succeeds while another fails, each target MUST be tracked and retried independently so failure in one channel never blocks locking down the other.
- **Clock jump or NTP drift across Watchdog restarts**: Countdown tracking MUST rely on monotonic elapsed time while running and persist conservative remaining-window checkpoints on disk so wall-clock jumps or NTP manipulation cannot indefinitely postpone a dead-man trip.
- **Healthy idle LAN with zero client boots for days**: When no client machines reboot for days on a healthy LAN, the LAN Lock server MUST send periodic authenticated liveness verification queries well inside the Watchdog's silence timeframe (in addition to on-demand queries during client unlock verification) so healthy idle servers never trigger false trips.
- **Watchdog temporarily unreachable during a normal client unlock**: If a paired Watchdog is momentarily unreachable during an on-demand client unlock query (e.g., brief ISP hiccup), the LAN Lock server MUST fail closed strictly by default (`SOFT_FAIL`, denying automatic unlock and falling back to console passphrase with zero LUKS destruction). Operators on high-jitter WAN links MAY optionally configure a short cached-grace window (default `0` seconds / disabled) honoring only a recent verified `ARMED_OK` response, which MUST NEVER override a received `LOCKED_DOWN` verdict.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-036**: The system MUST include a standalone **Watchdog Dead-Man Switch** application deployable independently from the LAN Lock server (strongly recommended off-site) that exposes an authenticated verification/heartbeat endpoint queried by the LAN Lock server both during client unlock verification and on a configurable periodic liveness schedule.
- **FR-037**: The Watchdog MUST mutually authenticate every incoming LAN Lock server verification query (with single-use challenge/nonce replay protection and optional source IP/ASN allowlist validation), reset its silence countdown timer ONLY upon valid authenticated queries while in `ARMED` or `WARNING` state, and return a cryptographically signed status response (`ARMED_OK`, `MAINTENANCE`, or `LOCKED_DOWN`) verified by the LAN Lock server during unlock evaluation. When a paired Watchdog is unreachable during client unlock verification, the LAN Lock server MUST fail closed strictly by default (`SOFT_FAIL` console fallback, zero destruction), while supporting an optional operator-configured short cached-grace window (default `0s`, disabled by default) for recent verified `ARMED_OK` responses that MUST NEVER bypass a `LOCKED_DOWN` status.
- **FR-038**: The Watchdog MUST support monitoring one or more independently paired LAN Lock servers per instance, enforcing a configurable per-server silence timeframe with a 60-second minimum production safety floor (overridable only via an explicit test-mode flag for automated tests) up to multi-day windows, tracking elapsed silence monotonically with crash-safe persisted checkpoints, and automatically transitioning that server's independent state machine to a persistent, latched `TRIPPED` state if no valid authenticated query arrives before its timeframe expires.
- **FR-039**: Upon entering `TRIPPED` state, the Watchdog MUST update all configured dead-man switch targets across at least two supported actuator channels:
  - **DNS Dead-Man Target**: Authenticated update of a designated DNS-TXT canary record to advertise signed/structured `LOCKED_DOWN` status, supporting three v1 update mechanisms: (1) Cloudflare DNS API (HTTPS Bearer token), (2) a generic authenticated HTTPS DNS-update webhook (for other DNS providers or custom bridges), and (3) RFC 2136 Dynamic DNS (TSIG-authenticated UPDATE) for self-hosted authoritative DNS servers.
  - **HTTPS Dead-Man Target**: Authenticated HTTPS invocation of the LAN Lock off-site beacon lockdown/panic endpoint and/or administrator-defined webhook endpoint to enforce `LOCKED_DOWN`.
- **FR-040**: Each configured dead-man target update MUST execute independently with persistent retry-until-confirmed semantics (surviving Watchdog restarts) and read-back verification where supported by the target channel.
- **FR-041**: Once `TRIPPED`, the Watchdog MUST remain latched in `LOCKED_DOWN` state across restarts and MUST NEVER auto-clear upon receiving subsequent automated LAN Lock server queries; clearing lockdown, reverting dead-man targets to `ACTIVE`, managing maintenance windows, and re-arming MUST require explicit authenticated administrator action via either the local root-shell Watchdog CLI or an optional TLS-protected remote Watchdog admin endpoint authenticated by an independent administrator credential provisioned at Watchdog initialization (strictly separate from any paired LAN Lock server's identity key).
- **FR-042**: Automated dead-man silence-timeout trips MUST default strictly to non-destructive lockdown (`LOCKOUT` / off-site beacon share denial, forcing local console passphrase fallback); escalating a silence-timeout trip to destructive duress directives MUST require explicit per-policy administrator opt-in and confirmation per Constitution Principle 3.
- **FR-043**: The Watchdog MUST support configurable pre-trip warning notifications (triggered at a configurable fraction/lead time prior to timeout) and dead-man target delivery-failure alerts delivered via authenticated HTTPS alert webhook(s) (supporting generic JSON webhooks and push bridges such as ntfy/Gotify/Slack/Discord, with no SMTP dependency in v1) alongside structured Watchdog audit events, AND an authenticated, strictly time-bounded maintenance/snooze window that suspends tripping while active and automatically re-arms upon expiration or manual cancellation.
- **FR-044**: The LAN Lock server Web UI (`004-server-appliance-webui-backup`) MUST display Watchdog pairing status, last successful verification timestamp, remaining countdown margin, and current Watchdog state (`ARMED`, `WARNING`, `MAINTENANCE`, `TRIPPED`) in read-only operational visibility without granting unauthenticated reset capability.
- **FR-045**: Comprehensive operator documentation MUST be added covering standalone off-site Watchdog deployment and pairing with the LAN Lock server, silence timeframe and heartbeat interval sizing, DNS and HTTPS dead-man target configuration, pre-trip warning setup, authenticated maintenance snooze, and latched-trip recovery/reset procedures (Constitution Principle 8).

### Key Entities *(include if feature involves data)*

- **Watchdog Instance**: Standalone monitoring and verification service holding its own cryptographic signing identity, independent administrator credential, tamper-evident audit log, and registry of one or more **Monitored Server** records—each with its own paired LAN Lock server public identity, optional origin IP/ASN allowlist, silence timeframe (`>= 60s` in production), pre-trip warning threshold, durable crash-safe state machine (`ARMED`, `WARNING`, `MAINTENANCE`, `TRIPPED`), and independent dead-man targets.
- **Verification Check-In**: Authenticated, replay-protected request from the LAN Lock server (triggered either on-demand during client unlock verification or via periodic server liveness heartbeat) and the Watchdog's cryptographically signed status response (`ARMED_OK`, `MAINTENANCE`, or `LOCKED_DOWN`).
- **Dead-Man Switch Target**: Configured external lockdown actuator—DNS-TXT target (Cloudflare DNS API, generic authenticated HTTPS DNS webhook, or RFC 2136 TSIG Dynamic DNS) or HTTPS target (off-site beacon lockdown endpoint or custom authenticated webhook)—holding target credentials, `ACTIVE` vs. `LOCKED_DOWN` state payloads, independent delivery status (`synced`, `pending_retry`, `failed`), and verification read-back status.
- **Maintenance Window**: Authenticated, strictly time-bounded suspension record (`started_at`, `expires_at`, `reason`, `activated_by`) preventing false silence trips during planned maintenance and automatically expiring back to `ARMED`.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-015**: In automated silence-timeout tests, the Watchdog trips within 5 seconds of the configured silence timeframe expiring and updates both configured DNS and HTTPS dead-man endpoints to `LOCKED_DOWN` with 100% reliability (including automatic recovery from simulated transient 5xx endpoint errors).
- **SC-016**: 100% of unauthenticated, replayed, or unauthorized-source check-ins fail to reset the Watchdog silence timer, and 100% of late server check-ins after a latched `TRIPPED` state (including across Watchdog process restarts) fail to clear lockdown.
- **SC-017**: Under default configuration, 100% of silence-timeout trips result in non-destructive lockdown (off-site beacon share denial and console passphrase fallback) with zero LUKS keyslot destruction.
- **SC-018**: During normal LAN Lock server operation, querying the Watchdog during client unlock verification adds less than 1 second of latency under nominal network conditions.

## Assumptions

- **Existing LAN Lock Foundation**: Builds directly on the split-secret unlock & signed canary/beacon architecture (`001-split-secret-unlock-protocol`), four-tier policy/panic/tamper-evident audit model (`003-tiered-policy-duress-lockdown`), and Raspberry Pi Zero server appliance + Web UI (`004-server-appliance-webui-backup`), leaving the `:7443` `CORE_UNLOCK_V1` client-to-server wire protocol and minimal `lanlock-client` early-boot footprint completely untouched (Constitution Principles 4 and 5).
- **Recommended Off-Site Hosting**: The Watchdog is designed as a lightweight standalone service intended to run outside the physical premises (e.g., small VPS or secondary site), independent of the local LAN Lock server appliance.
- **Optional Pairing**: Watchdog integration is opt-in per LAN Lock server deployment; servers deployed without a configured Watchdog continue operating normally without degradation.
- **Non-Destructive Silence Default**: Consistent with Constitution Principle 3, dead-man silence expiration never triggers destructive LUKS keyslot wipes unless an administrator explicitly opts in to destructive escalation on both policy and Watchdog configuration.
- **Heartbeat Sizing**: Periodic LAN Lock server check-in intervals default to well inside the Watchdog silence timeframe (for example, checking in every few minutes against an hour-to-day silence window) to tolerate normal jitter without false trips.
