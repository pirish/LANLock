# Container Images & Kubernetes Helm Charts Guide

LAN Lock publishes multi-architecture (`linux/amd64`, `linux/arm64`) OCI container images and Helm v3 charts to **GitHub Container Registry (GHCR)** on every SemVer release.

> [!IMPORTANT]
> **Physical Separation Mandate (Principle 1)**: Always deploy `lanlock-beacon` and `lanlock-watchdog` in an **off-site** cluster or external VPS outside the physical premises of your `lanlock-server` and encrypted hosts. Never co-locate all three charts on the same home/office cluster.

---

## Container Images (`ghcr.io/pirish`)

| Service | Image | Exposed Ports | Persistent Volume |
| :--- | :--- | :--- | :--- |
| **LAN Lock Server (+ TUI)** | `ghcr.io/pirish/lanlock-server` | `7443/tcp` (unlock), `8443/tcp` (HTTPS Web UI) | `/var/lib/lanlock-server` |
| **Off-Site Beacon** | `ghcr.io/pirish/lanlock-beacon` | `8443/tcp` | `/var/lib/lanlock-beacon` |
| **Verification Watchdog** | `ghcr.io/pirish/lanlock-watchdog` | `8553/tcp` | `/var/lib/lanlock-watchdog` |

All images run non-root (`uid=10001`, `gid=10001`) on `debian:bookworm-slim` with `ca-certificates` and zero hardcoded credentials.

### Building Locally (`docker` or `podman`)

```bash
docker build --target lanlock-server   -t lanlock-server:local .
docker build --target lanlock-beacon   -t lanlock-beacon:local .
docker build --target lanlock-watchdog -t lanlock-watchdog:local .
```

### Running `lanlock-server` in Docker / Podman

```bash
# 1. Initialize persistent volume securely (creates unique Ed25519 keys, Argon2id admin, TLS cert)
docker run --rm -it -v lanlock-server-data:/var/lib/lanlock-server \
  ghcr.io/pirish/lanlock-server:latest \
  init --data-dir /var/lib/lanlock-server

# 2. Run unlock (:7443) + HTTPS Management Web UI (:8443)
docker run -d --name lanlock-server --restart unless-stopped \
  -p 7443:7443 -p 8443:8443 \
  -v lanlock-server-data:/var/lib/lanlock-server \
  ghcr.io/pirish/lanlock-server:latest

# 3. Optional: launch bundled Server TUI inside the running container
docker exec -it lanlock-server lanlock-tui --data-dir /var/lib/lanlock-server
```

---

## Kubernetes Helm Charts (`charts/`)

Three independently deployable Helm charts are published both as OCI charts (`oci://ghcr.io/pirish/charts/<chart>`) and as `.tgz` archives attached to each GitHub Release:

### 1. Local LAN Lock Server (`charts/lanlock-server`)

```bash
helm install lanlock-server oci://ghcr.io/pirish/charts/lanlock-server \
  --namespace lanlock --create-namespace \
  --set service.unlock.type=LoadBalancer \
  --set server.webui.enabled=true

# First-run initialization inside the StatefulSet pod
kubectl -n lanlock exec -it lanlock-server-0 -- \
  lanlock-server init --data-dir /var/lib/lanlock-server
```

To disable the Web UI and manage exclusively via the bundled `lanlock-tui`:

```bash
helm upgrade --install lanlock-server oci://ghcr.io/pirish/charts/lanlock-server \
  --namespace lanlock --set server.webui.enabled=false
kubectl -n lanlock exec -it lanlock-server-0 -- lanlock-tui --data-dir /var/lib/lanlock-server
```

### 2. Off-Site Beacon (`charts/lanlock-beacon`)

Create a Kubernetes Secret holding your persistent 32-byte Ed25519 identity key and 32-byte storage key (never put secrets in `values.yaml`):

```bash
kubectl -n lanlock-offsite create secret generic beacon-keys \
  --from-literal=LANLOCK_BEACON_KEY_HEX="$(openssl rand -hex 32)" \
  --from-literal=LANLOCK_BEACON_STORAGE_KEY_HEX="$(openssl rand -hex 32)"

helm install lanlock-beacon oci://ghcr.io/pirish/charts/lanlock-beacon \
  --namespace lanlock-offsite --create-namespace \
  --set beacon.id=offsite-beacon-1 \
  --set beacon.existingSecret=beacon-keys \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=beacon.example.com
```

### 3. Off-Site Verification Watchdog (`charts/lanlock-watchdog`)

```bash
helm install lanlock-watchdog oci://ghcr.io/pirish/charts/lanlock-watchdog \
  --namespace lanlock-offsite --create-namespace \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=watchdog.example.com

# Initialize persistent Watchdog state (latched TRIPPED states survive pod restarts on the PVC)
kubectl -n lanlock-offsite exec -it lanlock-watchdog-0 -- \
  lanlock-watchdog init --data-dir /var/lib/lanlock-watchdog
```

---

## Prometheus Monitoring in Kubernetes

All three Helm charts support dedicated internal Prometheus `/metrics` Services, HTTP/HTTPS `/livez` & `/readyz` probes, optional `prometheus.io/*` annotations, and opt-in Prometheus Operator `ServiceMonitor` and `PrometheusRule` CRDs (all disabled by default). See **[Prometheus Metrics & Service Monitoring Guide](monitoring-prometheus.md)** for full values, Bearer/TLS secret setup, and the complete metric catalog.

---

## CI & Release Automation

- **Every Push & PR** ([ci.yml](../.github/workflows/ci.yml)): Runs `helm lint --strict`, renders all chart configurations via `helm template`, and verifies all 3 `Dockerfile` build targets with Docker Buildx.
- **Release on `main`** ([release.yml](../.github/workflows/release.yml)): Builds & pushes multi-arch (`linux/amd64`, `linux/arm64`) Docker images from the pre-compiled release binaries (`deploy/docker/Dockerfile.prebuilt`), packages and pushes version-synced OCI Helm charts (`--version X.Y.Z --app-version vX.Y.Z`) to `oci://ghcr.io/<owner>/charts`, and attaches `.tgz` chart bundles + `SHA256SUMS.txt` to the GitHub Release.
