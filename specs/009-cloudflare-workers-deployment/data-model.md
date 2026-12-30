# Phase 1 Data Model: Cloudflare Workers Beacon & Watchdog

**Feature**: `009-cloudflare-workers-deployment` | **Date**: 2026-12-29

## 1. Durable Object SQLite Schemas (`new_sqlite_classes`)

Both Workers use a single named SQLite-backed Durable Object (`idFromName("primary")`) with strict single-writer transactional persistence (`FR-065`).

### 1.1 `LanLockBeaconDO` Schema (`workers/beacon`)

Using a single-row atomic `beacon_core` table paired with a dedicated indexed `beacon_audits` table inside the single-threaded Durable Object guarantees 100% linearizable read-modify-write atomicity across challenge consumption, strike increments, panic arming, share deletion on duress, and audit chain sequence advancement while keeping row sizes well within Cloudflare Durable Object SQLite limits:

| Table | Columns | Purpose & Invariants |
|-------|---------|----------------------|
| `beacon_core` | `id INTEGER PRIMARY KEY CHECK (id = 1)`, `data_json TEXT NOT NULL`, `updated_at_ms INTEGER NOT NULL` | Clients (`BeaconClientRecord`), ChaCha20-Poly1305 encrypted shares (`RemoteBeaconShare`), scoped panic states (`PanicStateRecord`), SHA-256-hashed durable scoped tokens, active single-use challenges, rate-limit windows, audit chain head anchor (`seq`, `last_hash_hex`), and cumulative metrics counters. |
| `beacon_audits` | `seq INTEGER PRIMARY KEY`, `entry_hash_hex TEXT NOT NULL`, `event_json TEXT NOT NULL` | Append-only tamper-evident hash-chained audit log (bounded by pruning oldest entries above `AUDIT_MAX_ENTRIES`, default 2,000, while preserving last hash/seq anchor in `beacon_core`). |

### 1.2 `LanLockWatchdogDO` Schema (`workers/watchdog`)

| Table | Columns | Purpose & Invariants |
|-------|---------|----------------------|
| `watchdog_core` | `id INTEGER PRIMARY KEY CHECK (id = 1)`, `data_json TEXT NOT NULL`, `updated_at_ms INTEGER NOT NULL` | Monitored servers (`MonitoredServerRecord` with `deadline_ms`, `maintenance_expires_ms`, `state`), dead-man targets (`DeadManTargetRecord` with ChaCha20-Poly1305 encrypted actuator credentials), alert webhooks (`AlertWebhookRecord` with encrypted optional bearer secrets), target delivery states (`TargetDeliveryRecord` with `next_retry_at_ms`), active single-use challenges (`expires_at_ms`), rate-limit windows, and cumulative metrics counters. |
| `watchdog_audits` | `seq INTEGER PRIMARY KEY`, `entry_hash_hex TEXT NOT NULL`, `event_json TEXT NOT NULL` | Append-only tamper-evident hash-chained audit log (bounded with preserved head anchor in `watchdog_core`). |

---

## 2. Durable Scoped Token Model (`BeaconEngine`)

Stored inside `beacon_core` (`scoped_tokens: Vec<DurableScopedToken>`):
- `token_id: Uuid` — Unique identifier (safe for logs/listing).
- `scope: ScopedTokenKind` — `Enroll`, `Deadman`, `Rotate`, or `Revoke`.
- `token_hash_hex: String` — `SHA-256("lanlock-beacon-token-v1:" || raw_token)` (plaintext token returned ONLY once at creation, never persisted).
- `remaining_uses: u32` — Decremented atomically on consumption (`0` = exhausted/pruned).
- `expires_at_ms: i64` — Wall-clock Unix millisecond expiration.
- `created_at_utc: String` — RFC 3339 creation timestamp.

**Validation Rules**:
- Master `LANLOCK_BEACON_ADMIN_TOKEN` (from Cloudflare Worker Secrets) is checked first in constant time and grants all admin scopes plus token minting/listing/revocation.
- Otherwise, the Bearer token's SHA-256 digest is matched in constant time against unexpired tokens in `scoped_tokens` matching the required `scope`, atomically decrementing `remaining_uses` (except `Deadman` tokens with `max_uses == 0` meaning unlimited until revoked/expired, or bounded `max_uses` per operator choice).

---

## 3. WASM Dispatch Envelope (`lanlock-workers-core` ↔ `lanlock-workers-wasm`)

### Inbound Request Envelope (`WorkerDispatchInput`)
- `kind: "http" | "alarm" | "delivery_results"`
- `now_unix_ms: i64` — Current UTC wall-clock milliseconds from Worker runtime (`Date.now()`).
- `started_at_unix_ms: i64` — Durable Object instance start timestamp for uptime/Prometheus `lanlock_process_start_time_seconds`.
- `secrets: WorkerSecrets` — Runtime-only secrets injected from Cloudflare `env` (NEVER persisted to SQLite):
  - Beacon: `beacon_id`, `beacon_key_hex`, `storage_key_hex`, `admin_token`, `metrics_enabled`, `metrics_token`.
  - Watchdog: `watchdog_id`, `watchdog_key_hex`, `storage_key_hex`, `admin_token`, `test_mode`, `metrics_enabled`, `metrics_token`.
- `state_json: String` — Current serialized `beacon_core` / `watchdog_core` JSON (empty string on first boot).
- `audits_json: Option<String>` — Serialized JSON array of persisted `AuditEvent` rows from `beacon_audits` / `watchdog_audits`, populated by the Durable Object specifically on `GET /v1/admin/audit/export` requests so export formatting stays inside shared Rust.
- `http: Option<HttpRequestInput>` — `{ method, path, headers, body_b64, client_ip, client_asn }` (for `kind == "http"`).
- `delivery_results: Vec<OutboundHttpResult>` — Outcomes of JS `fetch()` calls (for `kind == "delivery_results"`).

### Outbound Response Envelope (`WorkerDispatchOutput`)
- `state_json: Option<String>` — Updated `*_core` JSON to persist atomically if state mutated (`None` on pure read-only requests).
- `new_audits: Vec<AuditEvent>` — Newly sealed hash-chained audit events to insert into `*_audits`.
- `http_response: Option<HttpResponseOutput>` — `{ status, headers, body_b64 }`.
- `outbound_requests: Vec<OutboundHttpRequest>` — HTTPS requests for the Watchdog DO to execute via `fetch()` (target updates, read-back verification, and alert webhooks), tagged with correlation metadata (`kind`, `target_id`, `alert_kind`).
- `next_alarm_unix_ms: Option<i64>` — Next alarm timestamp for `LanLockWatchdogDO` (`Some(ms)` → `ctx.storage.setAlarm(ms)`, `None` → no alarm needed).

---

## 4. Watchdog Alarm State Transitions (`FR-066`)

1. **`Armed`**:
   - Deadline `deadline_ms = last_checkin_ms + silence_timeout_secs * 1000`.
   - Warning time `warn_at_ms = deadline_ms - warning_lead_secs * 1000`.
   - Next alarm = `warn_at_ms` (if `!warning_emitted_for_cycle` and `warn_at_ms > now_ms`) else `deadline_ms`.
   - On `alarm()` at `now_ms >= warn_at_ms && now_ms < deadline_ms`: transition to `Warning`, emit `PreTripWarning` alert webhook tasks, schedule next alarm at `deadline_ms`.
2. **`Armed` or `Warning` at `now_ms >= deadline_ms`**:
   - Immediately latch `Tripped` (`canary_epoch += 1`, `remaining_secs_checkpoint = 0`), queue `DesiredTargetState::LockedDown` for all enabled targets, emit `DeadmanTripped` alerts + target update HTTP tasks.
   - Any failed target schedules exponential-backoff `next_retry_at_ms = now_ms + backoff_secs * 1000` (`1s` in `test_mode`, `2^attempt` capped at `60s` in production) and sets Durable Object alarm to `min(next_retry_at_ms)`.
3. **`Maintenance`**:
   - `maintenance_expires_ms = started_ms + duration_secs * 1000`.
   - Next alarm = `maintenance_expires_ms`.
   - On `alarm()` at `now_ms >= maintenance_expires_ms`: automatically re-arm to `Armed` with full `silence_timeout_secs` budget and schedule next warning/deadline alarm.
4. **`Tripped` (Latched)**:
   - Late server check-ins NEVER clear `Tripped` and always return signed `LOCKED_DOWN`.
   - Only authenticated `POST /v1/admin/reset` transitions `Tripped -> Armed`, queues `DesiredTargetState::Active` target updates in `outbound_requests`, and re-arms monitoring.
   - **Unified Outbound Execution**: `LanLockWatchdogDO` runs the same outbound HTTPS `fetch()` + `delivery_results` feedback loop on **both** HTTP `fetch()` dispatches (such as `POST /v1/admin/reset`) and `alarm()` dispatches whenever `outbound_requests` is non-empty, persisting updated target statuses and scheduling retry alarms if any target fails.
