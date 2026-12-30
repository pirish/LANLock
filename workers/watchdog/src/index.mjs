// Cloudflare Workers entrypoint & SQLite Durable Object for LAN Lock Verification Watchdog
// (`FR-064`, `FR-065`, `FR-066`, `FR-067`, `FR-068`, `FR-069`).

import { DurableObject } from "cloudflare:workers";
import { callWasmDispatch } from "./wasm-bridge.mjs";

function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function parseBool(val) {
  return String(val ?? "").trim().toLowerCase() === "true";
}

function parseAuditMax(val) {
  const n = Number.parseInt(String(val ?? "2000"), 10);
  return Number.isFinite(n) && n >= 100 ? n : 2000;
}

async function executeOutboundRequest(req) {
  const bodyBytes = base64ToBytes(req.body_b64 || "");
  const headers = new Headers(req.headers || {});
  try {
    const resp = await fetch(req.url, {
      method: req.method,
      headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBytes,
    });
    const respText = await resp.text();
    if (!resp.ok) {
      return {
        correlation_id: req.correlation_id,
        ok: false,
        status: resp.status,
        verified_readback: false,
        error: `HTTP ${resp.status}: ${respText.slice(0, 200)}`,
        meta: req.meta,
      };
    }

    // Check Cloudflare API `{ success: false }` envelope when present
    if (req.meta?.kind === "target_update" && req.meta.target_kind_class === "dns_txt") {
      try {
        const parsed = JSON.parse(respText);
        if (parsed && parsed.success === false) {
          return {
            correlation_id: req.correlation_id,
            ok: false,
            status: resp.status,
            verified_readback: false,
            error: "DNS API returned success=false",
            meta: req.meta,
          };
        }
      } catch {
        // Non-JSON 2xx response from custom webhook is acceptable.
      }
    }

    // Perform read-back verification (`FR-040`, `FR-066`) when `verify_url` is set.
    let verifiedReadback = false;
    if (req.meta?.kind === "target_update" && req.meta.verify_url) {
      const rbHeaders = new Headers();
      if (headers.has("authorization")) {
        rbHeaders.set("authorization", headers.get("authorization"));
      }
      const rbResp = await fetch(req.meta.verify_url, {
        method: "GET",
        headers: rbHeaders,
      });
      const rbText = await rbResp.text();
      if (!rbResp.ok) {
        return {
          correlation_id: req.correlation_id,
          ok: false,
          status: rbResp.status,
          verified_readback: false,
          error: `read-back GET HTTP ${rbResp.status}`,
          meta: req.meta,
        };
      }

      // Validate expected state or TXT record in read-back payload
      if (req.meta.target_kind_class === "https_beacon") {
        try {
          const rbJson = JSON.parse(rbText);
          const total = Number(rbJson.total_clients ?? 0);
          if (total > 0) {
            if (req.meta.desired_state === "locked_down") {
              const locked =
                Number(rbJson.lockdown_count ?? 0) + Number(rbJson.panic_duress_count ?? 0);
              if (locked === 0) {
                return {
                  correlation_id: req.correlation_id,
                  ok: false,
                  status: rbResp.status,
                  verified_readback: false,
                  error: "beacon read-back shows 0 clients in lockdown after trip",
                  meta: req.meta,
                };
              }
            } else {
              const armed = Number(rbJson.armed_ok_count ?? 0);
              if (armed === 0) {
                return {
                  correlation_id: req.correlation_id,
                  ok: false,
                  status: rbResp.status,
                  verified_readback: false,
                  error: "beacon read-back shows 0 clients armed_ok after reset",
                  meta: req.meta,
                };
              }
            }
          }
        } catch {
          return {
            correlation_id: req.correlation_id,
            ok: false,
            status: rbResp.status,
            verified_readback: false,
            error: "beacon read-back was not valid JSON",
            meta: req.meta,
          };
        }
        verifiedReadback = true;
      } else if (req.meta.target_kind_class === "dns_txt") {
        try {
          const sentBody = JSON.parse(new TextDecoder().decode(bodyBytes));
          const expectedTxt = String(sentBody.content || sentBody.txt_value || "");
          if (expectedTxt) {
            let matched = rbText.includes(expectedTxt);
            if (!matched) {
              try {
                const rbJson = JSON.parse(rbText);
                const actual = String(rbJson?.result?.content ?? "").trim().replace(/^"|"$/g, "");
                matched = actual === expectedTxt;
              } catch {
                // Keep substring check result.
              }
            }
            if (!matched) {
              return {
                correlation_id: req.correlation_id,
                ok: false,
                status: rbResp.status,
                verified_readback: false,
                error: "DNS read-back did not match updated signed TXT record",
                meta: req.meta,
              };
            }
          }
        } catch {
          // Best-effort check when body was not JSON.
        }
        verifiedReadback = true;
      } else {
        verifiedReadback = true;
      }
    }

    return {
      correlation_id: req.correlation_id,
      ok: true,
      status: resp.status,
      verified_readback: verifiedReadback,
      error: null,
      meta: req.meta,
    };
  } catch (err) {
    return {
      correlation_id: req.correlation_id,
      ok: false,
      status: 0,
      verified_readback: false,
      error: String(err?.message || err),
      meta: req.meta,
    };
  }
}

export default {
  async fetch(request, env) {
    const allowTestHeaders = parseBool(env.ALLOW_TEST_EDGE_HEADERS);
    const clientIp =
      (allowTestHeaders ? request.headers.get("x-test-client-ip") : null) ||
      request.headers.get("cf-connecting-ip") ||
      "127.0.0.1";
    const testAsnRaw = allowTestHeaders ? request.headers.get("x-test-client-asn") : null;
    const clientAsn = testAsnRaw !== null ? Number.parseInt(testAsnRaw, 10) || 0 : Number(request.cf?.asn ?? 0);

    const headers = new Headers(request.headers);
    headers.delete("x-lanlock-client-ip");
    headers.delete("x-lanlock-client-asn");
    headers.set("x-lanlock-client-ip", clientIp);
    headers.set("x-lanlock-client-asn", String(clientAsn));

    const forwarded = new Request(request.url, {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    });

    const id = env.LANLOCK_WATCHDOG.idFromName("primary");
    const stub = env.LANLOCK_WATCHDOG.get(id);
    return stub.fetch(forwarded);
  },
};

export class LanLockWatchdogDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.startedAtMs = Date.now();
    this.schemaReady = false;
  }

  ensureSchema() {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS watchdog_core (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        state_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS watchdog_audits (
        seq INTEGER PRIMARY KEY,
        event_json TEXT NOT NULL
      );
    `);
    this.schemaReady = true;
  }

  loadStateJson() {
    const rows = this.ctx.storage.sql
      .exec("SELECT state_json FROM watchdog_core WHERE id = 1")
      .toArray();
    return rows.length > 0 ? String(rows[0].state_json) : "";
  }

  loadAuditsJson() {
    const rows = this.ctx.storage.sql
      .exec("SELECT event_json FROM watchdog_audits ORDER BY seq ASC")
      .toArray();
    const events = rows.map((r) => JSON.parse(String(r.event_json)));
    return JSON.stringify(events);
  }

  async persistOutput(out, nowMs) {
    const hasState = typeof out.state_json === "string";
    const audits = Array.isArray(out.new_audits) ? out.new_audits : [];
    const maxEntries = parseAuditMax(this.env.AUDIT_MAX_ENTRIES);

    if (hasState || audits.length > 0) {
      this.ctx.storage.transactionSync(() => {
        if (hasState) {
          this.ctx.storage.sql.exec(
            "INSERT INTO watchdog_core (id, state_json, updated_at_ms) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET state_json = excluded.state_json, updated_at_ms = excluded.updated_at_ms",
            out.state_json,
            nowMs,
          );
        }
        for (const ev of audits) {
          this.ctx.storage.sql.exec(
            "INSERT OR REPLACE INTO watchdog_audits (seq, event_json) VALUES (?, ?)",
            Number(ev.seq ?? 0),
            JSON.stringify(ev),
          );
        }
        if (audits.length > 0) {
          this.ctx.storage.sql.exec(
            "DELETE FROM watchdog_audits WHERE seq NOT IN (SELECT seq FROM watchdog_audits ORDER BY seq DESC LIMIT ?)",
            maxEntries,
          );
        }
      });
    }

    if (typeof out.next_alarm_unix_ms === "number" && Number.isFinite(out.next_alarm_unix_ms)) {
      await this.ctx.storage.setAlarm(out.next_alarm_unix_ms);
    } else if (hasState) {
      await this.ctx.storage.deleteAlarm();
    }
  }

  buildSecrets() {
    return {
      watchdog_id: String(this.env.WATCHDOG_ID || "cf-watchdog-1"),
      watchdog_key_hex: String(this.env.LANLOCK_WATCHDOG_KEY_HEX || ""),
      storage_key_hex: String(this.env.LANLOCK_WATCHDOG_STORAGE_KEY_HEX || ""),
      admin_token: String(this.env.LANLOCK_WATCHDOG_ADMIN_TOKEN || ""),
      metrics_enabled: parseBool(this.env.METRICS_ENABLED),
      metrics_token: this.env.LANLOCK_METRICS_TOKEN
        ? String(this.env.LANLOCK_METRICS_TOKEN)
        : null,
      test_mode: parseBool(this.env.TEST_MODE),
    };
  }

  /**
   * Execute outbound target/alert HTTP requests and feed delivery results back to Rust WASM.
   * Shared by BOTH `fetch()` (e.g., `POST /v1/admin/reset`) and `alarm()` (`FR-066`, U2).
   */
  async executeOutboundAndReport(initialRequests) {
    let queue = Array.isArray(initialRequests) ? initialRequests : [];
    for (let round = 0; round < 3 && queue.length > 0; round++) {
      const results = await Promise.all(queue.map((req) => executeOutboundRequest(req)));
      const nowMs = Date.now();
      const out = await callWasmDispatch("watchdog_dispatch", {
        kind: "delivery_results",
        now_unix_ms: nowMs,
        started_at_unix_ms: this.startedAtMs,
        state_json: this.loadStateJson(),
        audits_json: null,
        secrets: this.buildSecrets(),
        http: null,
        delivery_results: results,
      });
      await this.persistOutput(out, nowMs);
      queue = Array.isArray(out.outbound_requests) ? out.outbound_requests : [];
    }
  }

  async fetch(request) {
    this.ensureSchema();
    const nowMs = Date.now();
    const url = new URL(request.url);
    const headersObj = {};
    for (const [k, v] of request.headers.entries()) {
      headersObj[k.toLowerCase()] = v;
    }

    const clientIp = headersObj["x-lanlock-client-ip"] || "127.0.0.1";
    const clientAsn = Number.parseInt(headersObj["x-lanlock-client-asn"] || "0", 10) || 0;
    delete headersObj["x-lanlock-client-ip"];
    delete headersObj["x-lanlock-client-asn"];

    const rawBody =
      request.method === "GET" || request.method === "HEAD"
        ? new Uint8Array(0)
        : new Uint8Array(await request.arrayBuffer());

    const auditsJson =
      request.method === "GET" && url.pathname === "/v1/admin/audit/export"
        ? this.loadAuditsJson()
        : null;

    const out = await callWasmDispatch("watchdog_dispatch", {
      kind: "http",
      now_unix_ms: nowMs,
      started_at_unix_ms: this.startedAtMs,
      state_json: this.loadStateJson(),
      audits_json: auditsJson,
      secrets: this.buildSecrets(),
      http: {
        method: request.method,
        path: url.pathname,
        headers: headersObj,
        body_b64: bytesToBase64(rawBody),
        client_ip: clientIp,
        client_asn: clientAsn,
      },
      delivery_results: [],
    });

    await this.persistOutput(out, nowMs);
    if (Array.isArray(out.outbound_requests) && out.outbound_requests.length > 0) {
      await this.executeOutboundAndReport(out.outbound_requests);
    }

    const resp = out.http_response || {
      status: 500,
      headers: { "content-type": "application/json" },
      body_b64: bytesToBase64(new TextEncoder().encode('{"error":"empty_wasm_response"}')),
    };
    return new Response(base64ToBytes(resp.body_b64 || ""), {
      status: Number(resp.status || 500),
      headers: new Headers(resp.headers || {}),
    });
  }

  async alarm() {
    this.ensureSchema();
    const nowMs = Date.now();
    const out = await callWasmDispatch("watchdog_dispatch", {
      kind: "alarm",
      now_unix_ms: nowMs,
      started_at_unix_ms: this.startedAtMs,
      state_json: this.loadStateJson(),
      audits_json: null,
      secrets: this.buildSecrets(),
      http: null,
      delivery_results: [],
    });
    await this.persistOutput(out, nowMs);
    if (Array.isArray(out.outbound_requests) && out.outbound_requests.length > 0) {
      await this.executeOutboundAndReport(out.outbound_requests);
    }
  }
}
