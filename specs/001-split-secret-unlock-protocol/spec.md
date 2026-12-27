# Feature Specification: Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol

**Feature Branch**: `001-split-secret-unlock-protocol`

**Created**: 2026-12-26

**Status**: Draft

**Input**: User description: "Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol: Standalone client/server/beacon unlock protocol combining hardware identity, local LAN signals, external ASN/IP context, and an off-site split-secret beacon to defeat joint client+server seizure while keeping wire framing compatible with future ESP32 companions."

## Clarifications

### Session 2026-12-26

- Q: How should an enrolled client reach the off-site beacon during early boot to retrieve the remote cryptographic share? → A: Direct client-to-beacon by default, with optional opaque end-to-end encrypted relay through full-featured LAN Lock servers (capability-negotiated; not required on constrained servers).
- Q: What split-secret structure and off-site beacon delivery model should v1 support for holding the remote share? → A: Local server share combined with a configurable M-of-N threshold across interactive off-site beacons (M >= 1, supporting 1-of-1, 1-of-2 failover, or higher quorums); DNS-TXT endpoints serve as attestation/dead-man canaries.
- Q: How should the LAN Lock server evaluate multi-signal attestation policies when deciding whether to release its local share? → A: Deterministic required, optional, and hostile-indicator rules combined with optional K-of-N signal group quorums (e.g., requiring at least K of N signals within a category to pass).
- Q: How should the server and off-site beacons handle repeated failed unlock attempts and transition a client into the `locked_out` state? → A: Rate-limit all failed attempts; transient/missing-signal failures never auto-lock, while repeated cryptographic authentication failures or active signal mismatches transition the client to `locked_out` after a configurable threshold (cleared by administrator reset or an optional configured cooldown).
- Q: What should the default maximum early-boot retry window and local operator override behavior be when waiting for the network, LAN Lock server, or off-site beacons after a power outage? → A: Default 180-second (3-minute) configurable retry window with backoff, immediately interruptible at the local console to jump straight to the LUKS passphrase prompt.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Unattended Legitimate LAN Unlock (Priority: P1)

As a homelab or small-office administrator, when my encrypted systems cold-boot after a power outage on my legitimate local network, they automatically attest their hardware and network environment, retrieve split cryptographic shares from both the local LAN Lock server and my off-site beacon(s), and unlock their LUKS volumes without manual console entry.

**Why this priority**: Solves the core problem statement (automated recovery from cold start / power outage) while enforcing the joint-seizure security model from day one.

**Independent Test**: Boot an enrolled client in a simulated trusted LAN with an active LAN Lock server and reachable off-site beacon(s); verify the unlock secret is reconstructed in client volatile memory only when the local share, threshold M of N beacon shares, and all required attestation checks pass.

**Acceptance Scenarios**:

1. **Given** an enrolled client whose hardware identity, local LAN signals, external network context, and off-site canary match its active policy, **When** the client initiates an unlock handshake, **Then** the LAN Lock server releases its local share, at least the configured threshold M of N off-site beacons release their remote shares, and the client reconstructs the LUKS unlock secret in volatile memory.
2. **Given** a successful unlock handshake, **When** the unlock completes, **Then** neither the LAN Lock server nor any subset of fewer than M off-site beacons (nor all beacons without the local server share) ever possesses the complete reconstructed unlock secret, and all temporary share material is cleared from client memory after unlock.
3. **Given** an attacker replays a previously captured valid unlock request, **When** the server or beacon receives the replayed message, **Then** the request is rejected due to single-use challenge/nonce expiration.
4. **Given** an enrolled client attempting unlock when either the LAN Lock server is unreachable/refuses or fewer than M of N off-site beacons release valid shares, **When** the configured retry budget expires (default 180 seconds with backoff) or a local operator triggers console interrupt, **Then** the client fails closed without hanging, clears any partial share from memory, and falls back cleanly to the local console LUKS passphrase prompt.

---

### User Story 2 - Joint Seizure Defense via Off-Site Beacon (Priority: P1)

As a security-conscious owner, if an adversary physically seizes both my client machine and my LAN Lock server and powers them on inside a foreign lab network (or extracts the LAN Lock server's storage), my encrypted drives remain unrecoverable.

**Why this priority**: Directly satisfies LAN Lock's defining differentiator over single-server network-bound disk encryption approaches.

**Independent Test**: Copy the LAN Lock server's persistent store and the client's unencrypted boot artifacts into an isolated foreign network (different public IP/ASN or revoked/locked-down off-site beacons); attempt automatic unlock and offline key recovery and verify both fail completely.

**Acceptance Scenarios**:

1. **Given** both the client and LAN Lock server are booted on a network whose public IP/ASN does not match the off-site beacons' allowed origin policy (or where fewer than M of N off-site beacons remain active and unlocked), **When** unlock is attempted, **Then** the off-site beacon(s) refuse to release their shares and the client cannot reconstruct the LUKS unlock secret.
2. **Given** an adversary has full offline read access to the LAN Lock server's storage and the client's `/boot` partition, **When** they attempt to derive the LUKS unlock secret without active participation from at least M of N off-site beacons, **Then** key reconstruction is cryptographically infeasible.
3. **Given** an adversary compromises or impersonates the local LAN Lock server in an attempt to intercept off-site beacon shares during a legitimate or spoofed unlock, **When** the off-site beacon(s) release their shares, **Then** each share remains end-to-end protected for the enrolled client so the local server cannot read or reconstruct the client's unlock secret.

---

### User Story 3 - Configurable Multi-Signal Attestation Policy (Priority: P2)

As an administrator, I want to configure per-client attestation rules combining hardware identity, local LAN topology, external network context, and off-site canary checks so I can tune strictness to my network's stability (for example, tolerating dynamic residential public IPs while requiring a specific ISP AS Number and local gateway MAC).

**Why this priority**: Real-world networks vary; rigid hardcoding of all signals would cause chronic false lockouts after routine ISP changes or power restoration.

**Independent Test**: Enroll a client with a custom policy requiring Hardware ID + Gateway MAC + Public ASN (treating exact public IP as optional); change the client's public IP within the same ASN and verify unlock succeeds, then change the ASN and verify unlock is refused with the mismatch recorded in the audit log.

**Acceptance Scenarios**:

1. **Given** a client policy configured with required, optional, and K-of-N group quorum rules (for example, requiring Hardware ID and Public ASN plus at least 2 of 3 local LAN signals), **When** an optional signal changes or one non-required signal within a satisfied quorum group is unavailable, **Then** attestation still passes and unlock succeeds.
2. **Given** a required signal mismatches or a signal group falls below its K-of-N quorum threshold (for example, unrecognized gateway MAC or unauthorized hardware identity), **When** attestation is evaluated, **Then** the server refuses to release its share and records the specific mismatch or quorum failure reason in the audit log.
3. **Given** a client policy that classifies specific signal combinations as confirmed hostile indicators while leaving missing or delayed signals non-destructive, **When** a signal is merely missing or delayed (such as slow NTP recovery after a power outage), **Then** the server denies automatic unlock without issuing any duress signal.

---

### User Story 4 - Constrained-Server Protocol Interoperability (Priority: P2)

As a future user planning to deploy a stripped-down ESP32 companion server, I want the client-to-server unlock protocol to be compact, versioned, and capability-negotiated so existing enrolled clients can talk to lightweight servers without protocol redesign.

**Why this priority**: Preserves the v2 microcontroller server roadmap commitment at negligible v1 cost while enforcing a clean separation between unlock operations and server administration.

**Independent Test**: Run a minimal reference test responder implementing only the core unlock protocol profile (without Web UI or management endpoints) and verify a standard client completes authentication, attestation submission, and share retrieval cleanly.

**Acceptance Scenarios**:

1. **Given** a server advertising only the core unlock protocol profile, **When** a v1 client initiates a handshake, **Then** the client completes authentication, attestation submission, and share retrieval using only the minimal unlock protocol.
2. **Given** a client and server with incompatible major protocol versions or mutually unsupported required capabilities, **When** the handshake begins, **Then** both peers reject the session deterministically and the client fails closed to console passphrase entry.

---

### Edge Cases

- **Regional ISP or single-beacon outage while LAN is healthy**: When one of multiple configured off-site beacons is down but at least M of N beacons remain reachable and approve the request, unlock MUST still succeed seamlessly. When fewer than M of N off-site beacons are reachable (such as during a regional ISP outage) while the local LAN Lock server is healthy, the client MUST exhaust its configured retry budget, clear any partial shares held in memory, fail closed cleanly, and fall back to local console passphrase entry with zero destructive actions triggered.
- **Cold-boot clock skew (no battery-backed RTC)**: When a cold-booted server (such as a Raspberry Pi Zero without a battery-backed RTC) or client boots with an inaccurate wall clock, replay protection MUST rely on fresh server- and beacon-issued cryptographic nonces rather than strict wall-clock timestamp equality, while NTP availability is evaluated as an attestation signal rather than a single point of failure for challenge-response authentication.
- **Multi-NIC and bonded client interfaces**: When a client has multiple network interfaces or bonded links, hardware and network attestation signal collection MUST bind deterministically to the interface(s) designated during enrollment rather than fluctuating across boot enumeration order.
- **IPv6, NAT, and CGNAT environments**: External network context attestation MUST handle IPv4-only, IPv6-only, dual-stack, and CGNAT networks gracefully, allowing ASN-based and prefix-based matching independent of single-address NAT churn.
- **Partial share arrival and power-outage boot races**: When a client boots faster than the local gateway, switch, LAN Lock server, or WAN link after power restoration, bounded retries with backoff (default 180-second total budget, configurable per client) MUST allow the client to complete unlock once peers come online, while allowing a local operator to interrupt waiting at any moment and strictly bounding total wait time so an offline dependency never causes an indefinite boot hang.
- **Tampered or truncated protocol frames**: Any malformed, truncated, oversized, or unauthenticated message received by the client, server, or off-site beacon MUST be discarded immediately without leaking internal state or secret material.
- **Repeated unlock failures vs. power-outage retries**: Transient missing-signal retries during slow infrastructure startup after a power outage MUST NOT trigger `locked_out`, whereas repeated invalid cryptographic signatures or active signal mismatches MUST be rate-limited and trigger `locked_out` once the configured threshold is reached.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST implement a split-secret unlock scheme in which the LUKS unlock secret is reconstructed exclusively inside client volatile memory by combining the cryptographic share from the local LAN Lock server with a configurable M-of-N threshold quorum of cryptographic shares from independent interactive off-site beacons (with `1 <= M <= N`, supporting 1-of-1 single-beacon setups, 1-of-2 failover, and higher quorums). Neither the local share alone, nor fewer than M beacon shares with the local share, nor all N beacon shares without the local share MUST allow key reconstruction.
- **FR-002**: The protocol MUST perform mutual cryptographic authentication between the client and the LAN Lock server, and mutually authenticated, end-to-end protected communication between the client and each off-site beacon, using per-client identities provisioned at enrollment. Clients MUST support direct communication with off-site beacons by default, and MAY use an optional, capability-negotiated opaque relay through a full-featured LAN Lock server for isolated-VLAN clients; relayed beacon messages MUST remain end-to-end encrypted and authenticated between client and beacon so the server cannot inspect, alter, or extract any beacon share.
- **FR-003**: Every unlock handshake MUST use fresh, single-use cryptographic nonces/challenges issued by the local server and each contacted off-site beacon to prevent replay attacks without requiring synchronized battery-backed real-time clocks on the client or server.
- **FR-004**: The client MUST be capable of collecting and cryptographically signing a nonce-bound attestation bundle covering four signal categories:
  - **Hardware Identity**: Platform security module endorsement/quote (when present), motherboard/system firmware identifiers, target LUKS volume/disk UUID, and enrolled network interface MAC address.
  - **Local LAN Signals**: Local subnet/CIDR, default gateway IP and Layer-2 MAC address, configured local NTP server reachability/identity, configured local DNS resolver fingerprint, and optional local LAN peer/neighbor presence checks.
  - **External Network Context**: Observed public IP address(es) and corresponding BGP Autonomous System Number (ASN) verified via off-site beacon(s) or a configured authenticated lookup.
  - **Off-Site Canary / Dead-Man Signal**: Reachability and authenticated state/challenge response from an external off-site endpoint (HTTPS or DNS-TXT canary) controlled by the administrator.
- **FR-005**: The LAN Lock server MUST evaluate submitted attestation bundles deterministically against per-client configurable policies that classify signals as `required` (must match), `optional` (recorded in audit logs without blocking), or `hostile_indicator` (opt-in duress trigger), and MUST support optional K-of-N group quorums across signal categories (requiring at least K of N configured signals in a group to match, with `K = N` representing strict all-match).
- **FR-006**: Each off-site beacon MUST independently verify client/request authenticity, fresh challenge binding, optional source IP/prefix/ASN allowlists, and dead-man/revocation status before releasing its cryptographic share.
- **FR-007**: The client-to-server unlock protocol MUST carry explicit version identifiers and capability negotiation in every session, remain compact and deterministic, and stay strictly separated from server management and UI interfaces so resource-constrained servers (such as future microcontroller companions) can implement the core unlock profile without client modification. Optional capabilities such as opaque beacon relaying MUST be negotiated separately and MUST NOT be required for the core constrained-server unlock profile.
- **FR-008**: Neither the LAN Lock server nor any off-site beacon MUST ever receive, log, persist, or be able to derive the client's complete reconstructed LUKS unlock secret or administrator recovery passphrase; off-site beacon shares MUST remain unreadable to the local LAN Lock server even if network traffic is observed or relayed locally.
- **FR-009**: On any network timeout, unreachable peer, authentication failure, attestation refusal, or version incompatibility, the client MUST retry transient reachability failures with backoff up to its configured retry budget (default 180 seconds, configurable per client), MUST allow an operator at the local console to interrupt waiting at any time, and upon expiry, permanent refusal, or operator interrupt MUST fail closed cleanly, zeroize any partial shares from volatile memory, and yield directly to the local console LUKS passphrase prompt without triggering destructive duress actions.
- **FR-010**: Both the LAN Lock server and each off-site beacon MUST emit structured audit records for every unlock attempt—capturing client identifier, protocol outcome, policy decision, and specific mismatched or missing signal categories—while strictly redacting all cryptographic shares, passphrases, and private keys.
- **FR-011**: The protocol MUST enforce deterministic signal collection bound to the client's enrolled network interface(s) and target LUKS volume identifier(s), and MUST support IPv4, IPv6, dual-stack, NAT, and CGNAT external network context evaluation.
- **FR-012**: Where an administrator explicitly opts a client into duress policy evaluation, the protocol MUST require cryptographically signed, replay-protected duress tokens bound to the active handshake nonce and MUST default all missing, delayed, or ambiguous signals (including silent beacon/dead-man timeouts unless explicitly escalated by policy) to non-destructive unlock refusal.
- **FR-013**: Both the LAN Lock server and off-site beacons MUST rate-limit repeated failed unlock attempts per client. Transient missing-signal failures MUST NEVER trigger automatic lockout; repeated cryptographic authentication failures or active signal mismatches MUST transition the client to `locked_out` after a configurable failure threshold, refusing share release non-destructively until cleared by an administrator reset or an optional policy-configured cooldown.

### Key Entities *(include if feature involves data)*

- **Client Identity**: Unique enrolled machine record containing its public cryptographic identity, expected hardware fingerprint, target LUKS volume identifier(s), policy assignment, lifecycle status (`active` for normal evaluation, `locked_out` for non-destructive temporary/admin-reset refusal after repeated auth/mismatch failures or manual/Watchdog lockdown, `duress_armed` for active opt-in duress policy evaluation, `revoked` for permanently decommissioned clients), and reference to its encrypted local secret share.
- **Attestation Bundle**: Signed, nonce-bound snapshot of hardware identity, local LAN signals, external network context, and off-site canary measurements collected by a client during early boot.
- **Attestation Policy**: Per-client or group rule set defining `required`, `optional`, and `hostile_indicator` signal rules, optional K-of-N group quorums, allowed values or ranges (such as permitted ASNs, gateway MACs, subnets, and NTP servers), off-site beacon M-of-N threshold configuration, retry/timeout budgets, and opt-in confirmed-hostile duress escalation rules.
- **Secret Share (Local & Beacon)**: Independent cryptographic shares held separately by the LAN Lock server (single local share) and N off-site beacons (M-of-N threshold remote shares); the local share alone, all N beacon shares without the local share, or the local share plus fewer than M beacon shares reveal no information about the LUKS unlock secret, and combining the local share with at least M beacon shares in client volatile memory reconstructs it.
- **Off-Site Beacon**: External interactive service operated outside the local physical premises that independently authenticates unlock requests, checks external network origin and dead-man/revocation state, and releases one remote threshold share; deployments may configure 1 to N independent beacons alongside optional DNS-TXT dead-man canary endpoints.
- **Audit Event**: Tamper-evident or structured log entry generated by the LAN Lock server and off-site beacon recording unlock attempts, attestation signal evaluation results, refusals, and policy triggers without sensitive key material.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a healthy trusted LAN with an online LAN Lock server and at least M of N reachable off-site beacons, 99% of enrolled client unlock handshakes (attestation collection, mutual verification, split-share retrieval, and in-memory key reconstruction) complete in under 10 seconds after network link-up.
- **SC-002**: In automated joint-seizure simulation tests where both client boot media and LAN Lock server persistent storage are transplanted to an unauthorized foreign network (disallowed ASN or fewer than M of N active/unlocked off-site beacons), 100% of automated unlock and offline key-recovery attempts fail to reconstruct the LUKS unlock secret.
- **SC-003**: 100% of replayed, altered, truncated, or unauthenticated handshake messages are rejected by both the LAN Lock server and off-site beacons across automated negative security test suites.
- **SC-004**: In simulated power-outage and WAN-outage failure tests (unreachable beacons, offline server, or slow NTP recovery), 100% of clients either unlock once dependencies recover within the configured retry window (default 180 seconds) or fail closed to the console passphrase prompt upon window expiry or immediate local console interrupt, with 0% indefinite boot hangs and 0% false-positive destructive duress triggers.
- **SC-005**: A standard v1 client completes 100% of core unlock test scenarios against a minimal constrained-server reference responder implementing only the core unlock protocol profile, with zero client configuration changes required.
- **SC-006**: Administrators can modify a client's attestation policy (e.g., permitting dynamic IP rotation within a single ASN while enforcing gateway MAC and hardware identity) and observe expected allow/deny outcomes with specific signal-level audit reasons in 100% of policy verification test cases.

## Assumptions

- **Enrollment Prerequisite**: Clients are pre-enrolled with their local LAN Lock server and off-site beacon prior to automated boot unlock, establishing mutual cryptographic identities, secret shares, and mandatory break-glass recovery artifacts (covered in a separate enrollment/recovery workflow specification).
- **Network Connectivity to Beacon**: During normal trusted-LAN operation, clients reach the off-site beacon directly over outbound internet connectivity by default; clients on isolated VLANs without direct WAN egress can optionally tunnel end-to-end encrypted beacon messages through a full-featured LAN Lock server that advertises relay capability. Constrained servers are not required to support beacon relaying.
- **Scope Boundaries**: This specification covers the standalone unlock protocol, split-secret reconstruction contract, multi-signal environmental attestation model, policy evaluation rules, and off-site beacon share-release behavior. The Raspberry Pi Zero appliance Web UI and encrypted backup/restore, the standalone Verification Watchdog & Dead-Man Switch application, the RHEL early-boot (`dracut`) / enrollment CLI / Anaconda packaging, and client-side destructive LUKS keyslot execution mechanics are governed by sibling feature specifications that build directly upon this protocol.
- **External Network Context Accuracy**: Administrators choosing ASN-based or IP-prefix-based attestation rely on an authoritative ASN/IP resolution source provided by the off-site beacon or a configured authenticated lookup service.
- **No Battery-Backed RTC Required**: Target server hardware (such as Raspberry Pi Zero) and booting clients may lack synchronized wall-clock time immediately after a cold start; protocol security does not assume pre-synchronized clocks prior to unlock.
