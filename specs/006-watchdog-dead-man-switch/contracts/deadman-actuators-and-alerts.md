# Contract: Dead-Man Switch Actuators (DNS & HTTPS) & Pre-Trip Alert Webhooks

**Feature**: `006-watchdog-dead-man-switch`  
**Date**: 2026-12-28

---

## 1. Signed Canary TXT Payload (`LANLOCK_CANARY_V1`)

All DNS-TXT targets (Cloudflare, DNS Webhook, RFC 2136) and HTTPS Webhook payloads embed a canonical Ed25519-signed canary string produced by `lanlock_proto::canary::sign_canary_record`:

- **Active**: `v=1;id=<canary_id>;state=ok;epoch=<canary_epoch>;sig=<base64url-ed25519-sig>`
- **Locked Down**: `v=1;id=<canary_id>;state=lockdown;epoch=<canary_epoch>;sig=<base64url-ed25519-sig>`

Existing `lanlock-client` and `lanlock-server` canary verifiers validate this exact format without any protocol changes.

---

## 2. DNS Dead-Man Actuators (`FR-039`, `FR-040`)

### 2.1 Cloudflare DNS API (`DnsCloudflare`)
- **Update**: `PUT <api_base_url>/zones/<zone_id>/dns_records/<record_id>`
  - Headers: `Authorization: Bearer <cf_api_token>`, `Content-Type: application/json`
  - Body: `{"type":"TXT","name":"<record_name>","content":"<signed_canary_txt>","ttl":<ttl>}`
  - Expects `2xx` + JSON `success == true`.
- **Read-Back Verification**: `GET <api_base_url>/zones/<zone_id>/dns_records/<record_id>` verifying `result.content` matches `<signed_canary_txt>`.

### 2.2 Generic Authenticated HTTPS DNS Webhook (`DnsWebhook`)
- **Update**: `PUT <endpoint_url>`
  - Headers: `Authorization: Bearer <token>` (if configured), `Content-Type: application/json`
  - Body:
    ```json
    {
      "record_name": "_lanlock.example.com",
      "canary_id": "home-canary",
      "state": "LOCKED_DOWN",
      "txt_value": "v=1;id=home-canary;state=lockdown;epoch=2;sig=...",
      "epoch": 2,
      "watchdog_pk_hex": "<64-hex>"
    }
    ```
  - Expects `2xx`.
- **Optional Read-Back Verification**: If `verify_url` is set, `GET <verify_url>` and confirm response body contains `<signed_canary_txt>`.

### 2.3 RFC 2136 Dynamic DNS with TSIG (`DnsRfc2136`)
- **Wire Protocol**: Standard RFC 2136 DNS `OPCODE=5 (UPDATE)` message over TCP (2-byte length prefix, default) or UDP:
  - Zone Section: `<zone>`, `QTYPE=SOA`, `QCLASS=IN`
  - Prerequisite Section: empty
  - Update Section:
    1. Delete RRset: `<record_name>`, `TYPE=TXT (16)`, `CLASS=ANY (255)`, `TTL=0`, `RDLENGTH=0`
    2. Add RR: `<record_name>`, `TYPE=TXT (16)`, `CLASS=IN (1)`, `TTL=<ttl>`, `RDATA=<txt-character-strings>` containing `<signed_canary_txt>`
  - Additional Section: RFC 2845 / RFC 4635 `TSIG` RR (`TYPE=250`, `CLASS=ANY`, algorithm `hmac-sha256.`, `time_signed`, `fudge=300`, HMAC-SHA256 MAC using base64-decoded shared secret).
  - Expects response `RCODE == 0 (NOERROR)` with verified TSIG response MAC (when server signs response).
- **Read-Back Verification**: Standard DNS `QUERY` (`OPCODE=0`, `QTYPE=TXT`, `QCLASS=IN`) to `<server_addr>` for `<record_name>`, asserting an answer TXT record contains `<signed_canary_txt>`.

---

## 3. HTTPS Dead-Man Actuators (`FR-039`, `FR-040`, `FR-042`)

### 3.1 Off-Site Beacon Lockdown (`HttpsBeacon`)
- Calls `POST <admin_base_url>/v1/admin/deadman/set` with `state = "lockdown"` (on trip) or `"armed_ok"` (on admin reset) and `escalate_to_duress = server.escalate_to_duress && target.allow_duress_escalation` (strictly `false` by default).
- Verifies read-back via `GET <admin_base_url>/v1/admin/deadman/status`.

### 3.2 Generic Authenticated HTTPS Lockdown Webhook (`HttpsWebhook`)
- Calls `POST <endpoint_url>` with `Authorization: Bearer <token>` and JSON body:
  ```json
  {
    "server_id": "lanlock-server-1",
    "state": "LOCKED_DOWN",
    "canary_record": "v=1;id=lanlock-server-1;state=lockdown;epoch=2;sig=...",
    "epoch": 2,
    "escalate_to_duress": false,
    "watchdog_pk_hex": "<64-hex>",
    "timestamp_utc": "2026-12-28T17:05:00Z"
  }
  ```

---

## 4. Pre-Trip Warning & Delivery-Failure Alert Webhooks (`FR-043`)

Supported `AlertWebhookFormat` renderers (all over HTTPS with optional `Authorization: Bearer <token>`):
- `GenericJson`: `{"event":"pre_trip_warning"|"deadman_tripped"|"delivery_failure"|"admin_reset","server_id":"...","state":"...","remaining_secs":...,"message":"...","timestamp_utc":"..."}`
- `Ntfy`: Plain-text body with `Title: LAN Lock Watchdog: <event>` and `Priority: high|urgent` headers.
- `Gotify`: `{"title":"LAN Lock Watchdog: <event>","message":"...","priority":8}`
- `SlackDiscord`: `{"text":"[LAN Lock Watchdog] ...","content":"[LAN Lock Watchdog] ..."}`
