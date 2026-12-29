# Quickstart Validation Guide: Prometheus Metrics & Service Monitoring

**Feature**: `008-prometheus-metrics-monitoring` | **Date**: 2026-12-28

Use this guide to validate all acceptance scenarios (`SC-023`–`SC-027`) end-to-end once implementation is complete.

## Prerequisites

- Rust toolchain (`source "$HOME/.cargo/env"`)
- `helm` v3 (for Kubernetes chart lint/render validation)
- Optional: `curl` and `promtool` (for manual smoke checks)

## Scenario 1: Automated Full-Stack Integration Suite (`SC-023`–`SC-027`)

Run the dedicated monitoring integration test suite alongside the full workspace suite:

```bash
source "$HOME/.cargo/env"
cargo test --test integration_monitoring -- --nocapture
cargo test --workspace
```

**Expected outcomes**:
- Prometheus text format 0.0.4 syntax parser validates 100% of output from Server, Beacon, and Watchdog (`SC-023`).
- Unlock verdicts (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), signal mismatches, panic toggles, Beacon share releases/dead-man lockdown, Watchdog `ARMED` → `WARNING` → `TRIPPED` transitions, and target delivery errors appear immediately in `/metrics` (`SC-024`).
- Restarting each service against persisted SQLite storage produces accurate state gauges on the very first scrape prior to any new requests (`FR-060`, `SC-024`).
- 10,000 spoofed unknown client IDs produce 0 unbounded series in both default aggregated mode and opt-in `--metrics-per-client-labels` mode (`SC-025`).
- Concurrent 5-second-cadence scraping adds `< 2%` unlock latency overhead (`SC-026`).
- Zero secret tokens, keys, shares, nonces, passphrases, or raw hardware serials appear in any `/metrics`, `/livez`, or `/readyz` response; unauthenticated requests to Bearer-protected `/metrics` return `401 Unauthorized` while `/livez` and `/readyz` remain `200 OK` (`SC-027`).

## Scenario 2: Live Local Smoke Test (Dedicated Listener + Bearer Auth + TLS)

1. Start a local `lanlock-server` (or `lanlock-beacon` / `lanlock-watchdog`) with monitoring enabled:
   ```bash
   export LANLOCK_METRICS_TOKEN="smoke-test-token-32-bytes-minimum"
   lanlock-server run \
     --data-dir /tmp/lanlock-srv \
     --bind 127.0.0.1:7443 \
     --metrics-bind 127.0.0.1:9108 \
     --metrics-auth-token-env LANLOCK_METRICS_TOKEN
   ```
2. Verify unauthenticated probes succeed while unauthenticated `/metrics` is rejected:
   ```bash
   curl -fsS http://127.0.0.1:9108/livez
   curl -fsS http://127.0.0.1:9108/readyz
   curl -i http://127.0.0.1:9108/metrics   # Expect HTTP 401 Unauthorized
   ```
3. Verify authenticated `/metrics` scrape returns valid Prometheus exposition text:
   ```bash
   curl -fsS -H "Authorization: Bearer ${LANLOCK_METRICS_TOKEN}" \
     http://127.0.0.1:9108/metrics | head -n 40
   ```

## Scenario 3: Helm Chart & Alert Rule Validation (`FR-061`)

Validate default (disabled) rendering, enabled metrics + annotations, and opt-in Prometheus Operator CRDs across all three charts:

```bash
for chart in lanlock-server lanlock-beacon lanlock-watchdog; do
  helm lint --strict "charts/${chart}"
  helm template "default-${chart}" "charts/${chart}" >/dev/null
  helm template "mon-${chart}" "charts/${chart}" \
    --set metrics.enabled=true \
    --set metrics.annotations.enabled=true \
    --set metrics.serviceMonitor.enabled=true \
    --set metrics.prometheusRule.enabled=true \
    --set metrics.authTokenSecretName=metrics-auth >/dev/null
done
```

Verify standalone YAML syntax for `deploy/monitoring/lanlock-alerts.yml` and `deploy/monitoring/prometheus-scrape-example.yml`:

```bash
pre-commit run --files deploy/monitoring/lanlock-alerts.yml deploy/monitoring/prometheus-scrape-example.yml
```
