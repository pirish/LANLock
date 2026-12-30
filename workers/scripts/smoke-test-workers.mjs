#!/usr/bin/env node
// Local Cloudflare Workers (Wrangler/Miniflare) smoke-test harness (`T023`, `SC-032`).
// Boots BOTH `workers/beacon` and `workers/watchdog` locally with real SQLite-backed Durable Objects
// (`new_sqlite_classes`) and verifies probes, mandatory Bearer `/metrics`, Beacon scoped tokens +
// panic + audit export, Watchdog remote CRUD + `DnsRfc2136` rejection + silence alarm trip.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const BEACON_DIR = path.join(REPO_ROOT, "workers/beacon");
const WATCHDOG_DIR = path.join(REPO_ROOT, "workers/watchdog");

function randomHex32() {
  return crypto.randomBytes(32).toString("hex");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = http.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolve(addr.port));
    });
    srv.on("error", reject);
  });
}

async function waitForLivez(baseUrl, label, timeoutMs = 45000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`${baseUrl}/livez`);
      if (r.status === 200) return;
    } catch {
      // Worker still starting up
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${label} at ${baseUrl}/livez`);
}

function findWranglerBin(workerDir) {
  for (const candidate of [
    path.join(workerDir, "node_modules/.bin/wrangler"),
    path.join(BEACON_DIR, "node_modules/.bin/wrangler"),
    path.join(WATCHDOG_DIR, "node_modules/.bin/wrangler"),
    path.join(REPO_ROOT, "node_modules/.bin/wrangler"),
  ]) {
    if (fs.existsSync(candidate)) return { cmd: candidate, prefix: [] };
  }
  return { cmd: "npx", prefix: ["--yes", "wrangler@4"] };
}

function spawnWranglerDev(workerDir, port, inspectorPort, persistDir, vars, label) {
  const { cmd, prefix } = findWranglerBin(workerDir);
  const args = [
    ...prefix,
    "dev",
    "--local",
    "--ip",
    "127.0.0.1",
    "--port",
    String(port),
    "--inspector-port",
    String(inspectorPort),
    "--persist-to",
    persistDir,
    "--show-interactive-dev-session=false",
  ];
  for (const [k, v] of Object.entries(vars)) {
    args.push("--var", `${k}:${v}`);
  }
  const child = spawn(cmd, args, {
    cwd: workerDir,
    env: {
      ...process.env,
      CI: "true",
      WRANGLER_SEND_METRICS: "false",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let logs = "";
  child.stdout.on("data", (d) => {
    logs += d.toString();
  });
  child.stderr.on("data", (d) => {
    logs += d.toString();
  });
  child.on("exit", (code) => {
    if (code !== null && code !== 0) {
      console.error(`[${label}] exited with code ${code}\n${logs}`);
    }
  });
  return {
    child,
    getLogs: () => logs,
    stop: async () => {
      if (child.killed || child.exitCode !== null) return;
      child.kill("SIGTERM");
      await new Promise((r) => setTimeout(r, 400));
      if (child.exitCode === null) child.kill("SIGKILL");
    },
  };
}

async function main() {
  for (const dir of [BEACON_DIR, WATCHDOG_DIR]) {
    const wasmPath = path.join(dir, "src/lanlock_workers_wasm.wasm");
    assert(
      fs.existsSync(wasmPath),
      `Missing ${wasmPath} — run ./workers/scripts/build-workers.sh first`,
    );
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "lanlock-cf-smoke-"));
  const beaconPort = await getFreePort();
  const beaconInspectorPort = await getFreePort();
  const watchdogPort = await getFreePort();
  const watchdogInspectorPort = await getFreePort();
  const beaconUrl = `http://127.0.0.1:${beaconPort}`;
  const watchdogUrl = `http://127.0.0.1:${watchdogPort}`;

  const beaconAdmin = "smoke-beacon-admin-secret";
  const watchdogAdmin = "smoke-watchdog-admin-secret";
  const metricsToken = "smoke-metrics-bearer-secret";
  const beaconKeyHex = randomHex32();
  const beaconStorageHex = randomHex32();
  const watchdogKeyHex = randomHex32();
  const watchdogStorageHex = randomHex32();

  // Start a local mock webhook receiver to confirm Watchdog alarm delivers HTTPS webhook!
  let webhookHits = [];
  const mockWebhook = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString();
    });
    req.on("end", () => {
      webhookHits.push({ url: req.url, method: req.method, body });
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  await new Promise((resolve) => mockWebhook.listen(0, "127.0.0.1", resolve));
  const webhookPort = mockWebhook.address().port;

  const beaconProc = spawnWranglerDev(
    BEACON_DIR,
    beaconPort,
    beaconInspectorPort,
    path.join(tmpRoot, "beacon-state"),
    {
      BEACON_ID: "cf-smoke-beacon",
      LANLOCK_BEACON_KEY_HEX: beaconKeyHex,
      LANLOCK_BEACON_STORAGE_KEY_HEX: beaconStorageHex,
      LANLOCK_BEACON_ADMIN_TOKEN: beaconAdmin,
      METRICS_ENABLED: "true",
      LANLOCK_METRICS_TOKEN: metricsToken,
      ALLOW_TEST_EDGE_HEADERS: "true",
    },
    "beacon",
  );

  const watchdogProc = spawnWranglerDev(
    WATCHDOG_DIR,
    watchdogPort,
    watchdogInspectorPort,
    path.join(tmpRoot, "watchdog-state"),
    {
      WATCHDOG_ID: "cf-smoke-watchdog",
      LANLOCK_WATCHDOG_KEY_HEX: watchdogKeyHex,
      LANLOCK_WATCHDOG_STORAGE_KEY_HEX: watchdogStorageHex,
      LANLOCK_WATCHDOG_ADMIN_TOKEN: watchdogAdmin,
      METRICS_ENABLED: "true",
      LANLOCK_METRICS_TOKEN: metricsToken,
      TEST_MODE: "true",
      ALLOW_TEST_EDGE_HEADERS: "true",
    },
    "watchdog",
  );

  try {
    await Promise.all([
      waitForLivez(beaconUrl, "beacon"),
      waitForLivez(watchdogUrl, "watchdog"),
    ]);
    console.log(`Workers booted: beacon=${beaconUrl}, watchdog=${watchdogUrl}`);

    // 1. Verify /readyz on both Workers
    assert.equal((await fetch(`${beaconUrl}/readyz`)).status, 200);
    assert.equal((await fetch(`${watchdogUrl}/readyz`)).status, 200);

    // 2. Verify mandatory Bearer /metrics auth on both Workers (`FR-069`)
    assert.equal((await fetch(`${beaconUrl}/metrics`)).status, 401);
    assert.equal((await fetch(`${watchdogUrl}/metrics`)).status, 401);
    const bMetricsResp = await fetch(`${beaconUrl}/metrics`, {
      headers: { authorization: `Bearer ${metricsToken}` },
    });
    assert.equal(bMetricsResp.status, 200);
    const bMetrics = await bMetricsResp.text();
    assert(bMetrics.includes('lanlock_build_info{service="lanlock-beacon"'));
    assert(!bMetrics.includes(beaconAdmin));
    assert(!bMetrics.includes(beaconKeyHex));

    const wMetricsResp = await fetch(`${watchdogUrl}/metrics`, {
      headers: { authorization: `Bearer ${metricsToken}` },
    });
    assert.equal(wMetricsResp.status, 200);
    const wMetrics = await wMetricsResp.text();
    assert(wMetrics.includes('lanlock_build_info{service="lanlock-watchdog"'));
    assert(!wMetrics.includes(watchdogAdmin));
    assert(!wMetrics.includes(watchdogKeyHex));

    // 3. Beacon identity, durable scoped Deadman token minting, and audit export
    const ident = await (
      await fetch(`${beaconUrl}/v1/admin/identity`, {
        headers: { authorization: `Bearer ${beaconAdmin}` },
      })
    ).json();
    assert.equal(ident.beacon_id, "cf-smoke-beacon");
    assert.equal(ident.beacon_ed25519_pk_hex.length, 64);

    const mintResp = await fetch(`${beaconUrl}/v1/admin/tokens`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${beaconAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ scope: "deadman", ttl_secs: 3600, max_uses: 0, label: "wd-smoke" }),
    });
    assert.equal(mintResp.status, 200);
    const { token: deadmanToken } = await mintResp.json();
    assert(deadmanToken.length >= 64);

    // Enroll a test client on Beacon so lockdown_count/armed_ok_count transitions are observable
    const enrollResp = await fetch(`${beaconUrl}/v1/admin/enroll`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${beaconAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        client_id: crypto.randomUUID(),
        client_ed25519_pk_hex: randomHex32(),
        share_index: 1,
        threshold_m: 1,
        total_n: 1,
        share_epoch: 1,
        remote_share_hex: randomHex32(),
        allowed_asns: [7922],
        allowed_cidrs: [],
        duress_opt_in: false,
      }),
    });
    assert.equal(enrollResp.status, 200);

    // 4. Watchdog remote CRUD: reject DnsRfc2136 (400), register server + Beacon target + HTTPS webhook
    const serverPkHex = randomHex32();
    const srvResp = await fetch(`${watchdogUrl}/v1/admin/servers`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${watchdogAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        server_id: "smoke-srv-1",
        server_ed25519_pk_hex: serverPkHex,
        silence_timeout_secs: 3,
        warning_threshold_pct: 50,
      }),
    });
    assert.equal(srvResp.status, 200);

    const rfcResp = await fetch(`${watchdogUrl}/v1/admin/targets`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${watchdogAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        server_id: "smoke-srv-1",
        name: "bad-rfc2136",
        kind: {
          kind: "dns_rfc2136",
          server_addr: "192.0.2.53:53",
          zone: "example.com.",
          record_name: "_lanlock.example.com.",
          canary_id: "c1",
          tsig_key_name: "k1.",
          ttl: 60,
          use_tcp: true,
        },
        secret: "dGVzdA==",
      }),
    });
    assert.equal(rfcResp.status, 400);
    const rfcBody = await rfcResp.json();
    assert.equal(rfcBody.error, "unsupported_target_kind");

    // Register Workers Beacon + local webhook as dead-man targets
    const t1 = await fetch(`${watchdogUrl}/v1/admin/targets`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${watchdogAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        server_id: "smoke-srv-1",
        name: "cf-beacon-target",
        kind: {
          kind: "https_beacon",
          admin_base_url: beaconUrl,
          scope: { type: "global" },
          allow_duress_escalation: false,
        },
        secret: deadmanToken,
      }),
    });
    assert.equal(t1.status, 200);

    const t2 = await fetch(`${watchdogUrl}/v1/admin/targets`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${watchdogAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        server_id: "smoke-srv-1",
        name: "local-https-webhook",
        kind: {
          kind: "https_webhook",
          endpoint_url: `http://127.0.0.1:${webhookPort}/deadman`,
          verify_url: null,
        },
        secret: "",
      }),
    });
    assert.equal(t2.status, 200);

    // 5. Wait for Durable Object alarm to fire (silence_timeout_secs = 3s) -> Watchdog trips & locks down Beacon!
    let tripped = false;
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      const st = await (
        await fetch(`${watchdogUrl}/v1/admin/status`, {
          headers: { authorization: `Bearer ${watchdogAdmin}` },
        })
      ).json();
      const srv = st.servers.find((s) => s.server_id === "smoke-srv-1");
      if (srv && srv.state === "tripped") {
        tripped = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 400));
    }
    assert(tripped, "Watchdog Durable Object alarm did not trip within 15s");

    // Verify Workers Beacon was automatically locked down by Watchdog Durable Object!
    const bDeadman = await (
      await fetch(`${beaconUrl}/v1/admin/deadman/status`, {
        headers: { authorization: `Bearer ${beaconAdmin}` },
      })
    ).json();
    assert.equal(bDeadman.lockdown_count, 1);
    assert.equal(bDeadman.armed_ok_count, 0);
    assert(webhookHits.length >= 1, "Expected Watchdog to deliver HTTPS webhook on trip");

    // 6. Authenticated reset reverts BOTH Watchdog and Workers Beacon back to armed_ok!
    const resetResp = await fetch(`${watchdogUrl}/v1/admin/reset`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${watchdogAdmin}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        server_id: "smoke-srv-1",
        reason: "smoke_test_reset",
        actor: "smoke-script",
      }),
    });
    assert.equal(resetResp.status, 200);
    const bDeadmanAfter = await (
      await fetch(`${beaconUrl}/v1/admin/deadman/status`, {
        headers: { authorization: `Bearer ${beaconAdmin}` },
      })
    ).json();
    assert.equal(bDeadmanAfter.armed_ok_count, 1);
    assert.equal(bDeadmanAfter.lockdown_count, 0);

    // 7. Verify Beacon & Watchdog audit exports succeed
    const bAudit = await (
      await fetch(`${beaconUrl}/v1/admin/audit/export`, {
        headers: { authorization: `Bearer ${beaconAdmin}` },
      })
    ).json();
    assert(bAudit.event_count >= 2);
    const wAudit = await (
      await fetch(`${watchdogUrl}/v1/admin/audit/export`, {
        headers: { authorization: `Bearer ${watchdogAdmin}` },
      })
    ).json();
    assert(wAudit.event_count >= 2);

    console.log("SUCCESS: All Cloudflare Workers Beacon & Watchdog local Miniflare smoke tests passed!");
  } finally {
    await Promise.all([beaconProc.stop(), watchdogProc.stop()]);
    mockWebhook.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("Workers smoke test FAILED:", err);
  process.exit(1);
});
