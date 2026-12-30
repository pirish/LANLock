// Cloudflare Workers entrypoint & SQLite Durable Object for LAN Lock Off-Site Beacon (`FR-062`, `FR-063`, `FR-068`, `FR-069`).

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

    const id = env.LANLOCK_BEACON.idFromName("primary");
    const stub = env.LANLOCK_BEACON.get(id);
    return stub.fetch(forwarded);
  },
};

export class LanLockBeaconDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.startedAtMs = Date.now();
    this.schemaReady = false;
  }

  ensureSchema() {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS beacon_core (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        state_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS beacon_audits (
        seq INTEGER PRIMARY KEY,
        event_json TEXT NOT NULL
      );
    `);
    this.schemaReady = true;
  }

  loadStateJson() {
    const rows = this.ctx.storage.sql
      .exec("SELECT state_json FROM beacon_core WHERE id = 1")
      .toArray();
    return rows.length > 0 ? String(rows[0].state_json) : "";
  }

  loadAuditsJson() {
    const rows = this.ctx.storage.sql
      .exec("SELECT event_json FROM beacon_audits ORDER BY seq ASC")
      .toArray();
    const events = rows.map((r) => JSON.parse(String(r.event_json)));
    return JSON.stringify(events);
  }

  persistOutput(out, nowMs) {
    const hasState = typeof out.state_json === "string";
    const audits = Array.isArray(out.new_audits) ? out.new_audits : [];
    if (!hasState && audits.length === 0) return;

    const maxEntries = parseAuditMax(this.env.AUDIT_MAX_ENTRIES);
    this.ctx.storage.transactionSync(() => {
      if (hasState) {
        this.ctx.storage.sql.exec(
          "INSERT INTO beacon_core (id, state_json, updated_at_ms) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET state_json = excluded.state_json, updated_at_ms = excluded.updated_at_ms",
          out.state_json,
          nowMs,
        );
      }
      for (const ev of audits) {
        this.ctx.storage.sql.exec(
          "INSERT OR REPLACE INTO beacon_audits (seq, event_json) VALUES (?, ?)",
          Number(ev.seq ?? 0),
          JSON.stringify(ev),
        );
      }
      if (audits.length > 0) {
        this.ctx.storage.sql.exec(
          "DELETE FROM beacon_audits WHERE seq NOT IN (SELECT seq FROM beacon_audits ORDER BY seq DESC LIMIT ?)",
          maxEntries,
        );
      }
    });
  }

  buildSecrets() {
    return {
      beacon_id: String(this.env.BEACON_ID || "cf-beacon-1"),
      beacon_key_hex: String(this.env.LANLOCK_BEACON_KEY_HEX || ""),
      storage_key_hex: String(this.env.LANLOCK_BEACON_STORAGE_KEY_HEX || ""),
      admin_token: String(this.env.LANLOCK_BEACON_ADMIN_TOKEN || ""),
      metrics_enabled: parseBool(this.env.METRICS_ENABLED),
      metrics_token: this.env.LANLOCK_METRICS_TOKEN
        ? String(this.env.LANLOCK_METRICS_TOKEN)
        : null,
    };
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

    const dispatchInput = {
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
    };

    const out = await callWasmDispatch("beacon_dispatch", dispatchInput);
    this.persistOutput(out, nowMs);

    const resp = out.http_response || {
      status: 500,
      headers: { "content-type": "application/json" },
      body_b64: bytesToBase64(new TextEncoder().encode('{"error":"empty_wasm_response"}')),
    };
    const respHeaders = new Headers(resp.headers || {});
    return new Response(base64ToBytes(resp.body_b64 || ""), {
      status: Number(resp.status || 500),
      headers: respHeaders,
    });
  }
}
