# ⚡ WireGuard WebUI (Rust + Single Binary + Docker)

[![CI & Build Release](https://github.com/ahmaddxb/Wireguard-UI/actions/workflows/ci-release.yml/badge.svg)](https://github.com/ahmaddxb/Wireguard-UI/actions/workflows/ci-release.yml)
[![Docker Image](https://img.shields.io/badge/docker-ghcr.io%2Fahmaddxb%2Fwireguard--ui-blue?logo=docker)](https://github.com/ahmaddxb/Wireguard-UI/pkgs/container/wireguard-ui)
[![Release](https://img.shields.io/github/v/release/ahmaddxb/Wireguard-UI?include_prereleases&color=emerald)](https://github.com/ahmaddxb/Wireguard-UI/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A high-performance, ultra-low footprint WireGuard management portal built with **Rust (Axum + Tokio + SQLite)** and an embedded **Single-Page Application (SPA)** dashboard.

Designed for modern home labs, Proxmox VE hypervisors, cloud VPS instances, and enterprise site-to-site VPN networks.

---

## 🌟 Key Features

- **🚀 Ultra-Low Footprint**: ~6.1 MB single binary, ~18 MB Docker image, consuming under **8 MB of RAM**.
- **⚡ Sub-Millisecond Telemetry Engine**: Asynchronous in-memory RAM caching serving `/api/overview`, `/api/peers`, and `/api/topology` in **0.8 ms** with zero UI lag.
- **🛡️ Multi-Interface Architecture**: Run multiple isolated interfaces concurrently (e.g. `wg0` roadwarrior on port 51821, `wg1` mesh on port 51850) with instant 0ms header tab switching.
- **⚡ Zero-Downtime Kernel Sync & Dynamic Host OS Routing**: Dynamically syncs WireGuard configurations (`/etc/wireguard/*.conf`) live using `wg syncconf` and `wg set` without dropping active tunnels or restarting interfaces. Automatically supplements `wg syncconf` with atomic host OS routing table updates (`ip route replace` / `ip route del`), ensuring new site-to-site subnets are immediately routable while filtering out redundant `/32` client entries.
- **🌐 Site-to-Site Auto-Setup Assistant**: 1-line auto-install scripts pre-detect egress interfaces (`enp0s3`), pre-allocate the next free Hub tunnel IP (`10.100.90.x/32`), and dynamically format `SUBNETS:` output.
- **📶 Full IPv6 Dual-Stack, Fwmark-Scoped NAT & MTU Clamping**: Automated IPv4/IPv6 CIDR pool allocation (`fd00:90::/64`), per-interface fwmark-scoped `MASQUERADE` rules (`0x90`, `0x91`, ...) so bridged LXC-to-LXC traffic on `vmbr0` preserves real source IPs, configurable MTU, and automated TCP MSS clamping (`iptables -t mangle`).
- **🔍 Gateway Endpoint, WAN IP Badge & Service Control**: Configure the Hub Gateway Public Key and Public Endpoint with 1-click IP Auto-Detection, view the live Hub Public WAN IP (`🌐 WAN`) in the top bar, and trigger `systemctl restart wg-quick@<iface>` directly from Settings.
- **🎯 Inbound UDP Port Tester, MTU Optimizer & Speedtest History**: Built-in `tcpdump` inbound UDP port reachability test (via optional remote Probe SSH host or manual 1-line command) to detect ISP port blocks or missing port-forwards, a non-disruptive PMTU (`ping -M do`) + `iperf3 -M` throughput sweep to find and apply the optimal WireGuard MTU, and SQLite-persisted per-peer `iperf3` speedtest history shown on peer cards and the Speedtest modal.
- **📊 Interactive 24-Hour Bandwidth Graphs**: SQLite-backed periodic 60s per-interface and aggregate sampling rendering smooth SVG gradient curves for Inbound (Rx - Emerald Green) and Outbound (Tx - Vibrant Purple) throughput. Features auto-scaled Y-axis reference grid lines, real-time Peak Rx/Tx telemetry badges, and an interactive crosshair tooltip with edge-aware coordinate clamping.
- **🟢 Non-Blocking Parallel Ping, Live SSE & Prometheus**: Real-time Server-Sent Events (`/api/events`) streaming, non-blocking parallel ICMP latency probing for active peers, kernel config drift detection (`/api/diagnostics/drift`) with expandable peer-level details (`🔍 View Details`), and native Prometheus exposition (`/metrics`, `/api/metrics`).
- **🔔 Resilient Webhook & Ntfy Status Alerts**: Instant 24/7 background push notifications via Ntfy, Telegram, Discord, or custom HTTP webhooks with Bearer/Basic token authentication when tunnels go offline or come back online—featuring SQLite-persisted alert state across restarts, per-peer notification muting (`🔕`), multi-interface "Apply to All", offline confirmation debouncing, a post-boot grace window, SSH poll-failure isolation, and automatic delivery retries.
- **🔐 Optional Portal Auth, Secret Redaction & Strict Input Validation**: Optional password/session-cookie/Bearer or reverse-proxy header authentication (`AUTH_PASSWORD`, `AUTH_PROXY_HEADER`), restrictive CORS (`CORS_ALLOWED_ORIGINS`), redaction of private keys, PSKs, and webhook tokens from polling responses, strict CIDR/key/endpoint/IP validation, and SQLite WAL mode with online `VACUUM INTO` backups.
- **📋 One-Click Copy & Batch Client Export**: Copy raw client `.conf` files directly to clipboard (with HTTP cross-browser fallback) or export all client configurations in one batch.
- **📱 Native Curve25519 Cryptography & QR Codes**: Native `wireguard-tools` keypair generation (`wg genkey`, `wg pubkey`), optional Pre-Shared Keys (`wg genpsk`), and instant QR code profiles for mobile devices.
- **🗺️ Visual Network Topology Map**: Interactive SVG graph rendering hub-and-spoke topologies across all connected gateways and client devices.
- **🔒 Proxmox VE & OpenSSH Multiplexing**: Remote hypervisor telemetry using persistent OpenSSH `ControlMaster` sockets (~10ms round-trip) so stats inside LXC containers match hypervisor host kernel stats 1:1 with containerized security.
- **🛡️ Audit Logging & Security**: Persistent SQLite audit logging for every peer addition, edit, toggle, notification test, and system event.

---

## 📁 Directory Structure

```text
Wireguard-UI/
├── .github/
│   └── workflows/ci-release.yml # Multi-arch binary build & GHCR container publisher
├── src/                        # Rust backend source code
│   ├── main.rs                 # Axum REST API, SSE stream, Prometheus & startup engine
│   ├── auth.rs                 # Optional session/Bearer/proxy auth & CORS configuration
│   ├── validation.rs           # Strict CIDR, Curve25519 key, interface ID & host validators
│   ├── models.rs               # Interface, Peer, Drift, Bandwidth & Topology structs
│   ├── store.rs                # SQLite WAL persistence, migrations, online backup & history
│   ├── wg_engine.rs            # Curve25519 keys, parallel ping, webhooks, drift & wg syncconf
│   └── embedded_ui.rs          # Static web asset embedding (rust-embed)
├── ui/                         # Single-Page Web App source files
│   ├── index.html              # Glassmorphism HTML dashboard & modals
│   ├── style.css               # Dark theme CSS stylesheet & metric badges
│   └── js/                     # Modular ES6 frontend (state, api, charts, peers, settings, topology, main)
├── Dockerfile                  # Multi-stage Rust build -> Alpine runtime
├── docker-compose.yml          # Production Docker Compose specification
└── Cargo.toml                  # Rust project manifest & dependencies
```

---

## 🚀 Quick Start: Docker (Recommended)

Pre-built multi-architecture container images (`linux/amd64` and `linux/arm64`) are automatically published to the **GitHub Container Registry (GHCR)**.

### 1. `docker-compose.yml`

```yaml
services:
  wireguard-ui:
    image: ghcr.io/ahmaddxb/wireguard-ui:latest
    container_name: wireguard-ui
    restart: unless-stopped
    network_mode: host # Allows container to bind to host interface ports
    cap_add:
      - NET_ADMIN
      - SYS_MODULE
    volumes:
      # SQLite database persistence (directory mount keeps -wal and -shm on host)
      - ./data:/app/data
      # Server WireGuard configuration directory
      - /etc/wireguard:/etc/wireguard
      # Kernel modules directory
      - /lib/modules:/lib/modules
      # Passwordless SSH keys for remote Proxmox Host orchestration (Read-Only)
      - /root/.ssh:/root/.ssh:ro
    environment:
      # Web portal port
      - PORT=8085
      # SQLite database path inside persistent data volume
      - DB_PATH=/app/data/wireguard_ui.db
      # Logging level
      - RUST_LOG=wireguard_ui=info
      # Remote SSH Synchronization:
      # Set ENABLE_SSH_SYNC=true to control a remote Proxmox Host over SSH.
      # Set ENABLE_SSH_SYNC=false when running natively on Proxmox VE or local Linux host.
      - ENABLE_SSH_SYNC=true
      # Target Proxmox VE Hypervisor IP address
      - SSH_HOST=192.168.1.101
      # Remote SSH user
      - SSH_USER=root
      # Optional Alert Webhook URL & Token (Ntfy / Telegram / Discord):
      - WEBHOOK_URL=https://ntfy.sh/my_wireguard_alerts
      - WEBHOOK_TOKEN=tk_1a2b3c4d5e...
```

### 2. Launch Container

```bash
docker compose up -d
```

Access the dashboard at: **`http://<YOUR_SERVER_IP>:8085`**

---

### ⚡ 1-Line Docker Run Command

```bash
docker run -d \
  --name wireguard-ui \
  --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --cap-add SYS_MODULE \
  -v ./wireguard_ui.db:/app/wireguard_ui.db \
  -v /etc/wireguard:/etc/wireguard \
  -v /lib/modules:/lib/modules \
  -v /root/.ssh:/root/.ssh:ro \
  -e PORT=8085 \
  -e ENABLE_SSH_SYNC=true \
  -e SSH_HOST=192.168.1.101 \
  -e SSH_USER=root \
  ghcr.io/ahmaddxb/wireguard-ui:latest
```

---

## 📦 Deployment Option 2: Pre-Built Standalone Binary

Statically linked Musl binaries with zero external dependencies are published on [GitHub Releases](https://github.com/ahmaddxb/Wireguard-UI/releases) for every release and tag.

### 1. Download & Run

```bash
# Download latest x86_64 binary
curl -sL https://github.com/ahmaddxb/Wireguard-UI/releases/latest/download/wireguard-ui-linux-amd64.tar.gz | tar -xz

# Or ARM64 (Raspberry Pi / AWS Graviton)
# curl -sL https://github.com/ahmaddxb/Wireguard-UI/releases/latest/download/wireguard-ui-linux-arm64.tar.gz | tar -xz

# Make executable & launch
chmod +x wireguard-ui
PORT=8085 ./wireguard-ui
```

---

### 2. Install as a `systemd` Service (Proxmox VE / Debian / Ubuntu)

To run `wireguard-ui` automatically on system boot:

1. **Install Binary**:
   ```bash
   cp wireguard-ui /usr/local/bin/wireguard-ui
   chmod +x /usr/local/bin/wireguard-ui
   ```

2. **Create Service Unit File** (`/etc/systemd/system/wireguard-ui.service`):
   ```ini
   [Unit]
   Description=WireGuard WebUI Management Portal
   After=network.target wireguard.service

   [Service]
   Type=simple
   WorkingDirectory=/etc/wireguard
   ExecStart=/usr/local/bin/wireguard-ui
   Restart=always
   RestartSec=5
   Environment=PORT=8085
   Environment=RUST_LOG=wireguard_ui=info
   Environment=WEBHOOK_URL=https://ntfy.sh/my_wireguard_alerts
   Environment=WEBHOOK_TOKEN=tk_1a2b3c4d5e...

   [Install]
   WantedBy=multi-user.target
   ```

3. **Enable and Start Service**:
   ```bash
   systemctl daemon-reload
   systemctl enable --now wireguard-ui
   ```

---

## ⚙️ Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8085` | HTTP web portal listening port |
| `ENABLE_SSH_SYNC` | `false` | Enable/Disable remote SSH synchronization (`true`/`false`) |
| `SSH_HOST` | `192.168.1.101` | Remote host IP/hostname for SSH sync |
| `SSH_USER` | `root` | Remote SSH username |
| `WEBHOOK_URL` | *None* | Webhook URL for Ntfy, Telegram, Discord, or custom HTTP alerts |
| `WEBHOOK_TOKEN` | *None* | Bearer Token / Ntfy Auth Token for notification webhooks |
| `AUTH_PASSWORD` | *None* | Optional portal password (enables cookie/Bearer login & `/metrics` auth) |
| `AUTH_PROXY_HEADER` | *None* | Optional trusted reverse-proxy header (e.g. `Remote-User` for Authentik) |
| `CORS_ALLOWED_ORIGINS` | *None* | Comma-separated allowed CORS origins (same-origin only when unset) |
| `RUST_LOG` | `wireguard_ui=info` | Logging verbosity (`trace`, `debug`, `info`, `warn`, `error`, `off`) |
| `DB_PATH` | `wireguard_ui.db` | Path to SQLite database file |
| `WG_CONF_PATH` | `/etc/wireguard/wg0.conf` | Path to server WireGuard configuration file |

### 📊 `RUST_LOG` Verbosity Levels

| Level | Value | Description |
| :--- | :--- | :--- |
| **`trace`** | `wireguard_ui=trace` | Ultra-verbose execution traces (database parameters, internal loops). |
| **`debug`** | `wireguard_ui=debug` | Detailed troubleshooting logs (SSH outputs, ping RTTs, webhook payloads). |
| **`info`** *(Default)* | `wireguard_ui=info` | Normal operational logging (startup, peer creation, status toggles). |
| **`warn`** | `wireguard_ui=warn` | Minor warnings only (ping timeouts, non-fatal webhook failures). |
| **`error`** | `wireguard_ui=error` | Critical errors only (database connection failures, port bind errors). |
| **`off`** | `off` | Completely disables all logging output. |

#### Useful Logging Examples:
- **App Debug Mode (Recommended for troubleshooting)**:
  `RUST_LOG=wireguard_ui=debug ./wireguard-ui`
- **Target Specific Submodule (e.g. Engine or Webhooks)**:
  `RUST_LOG=wireguard_ui::wg_engine=debug,wireguard_ui=info`
- **Full Debug Mode (Includes HTTP web framework requests)**:
  `RUST_LOG=debug`

---

## ⚡ Architecture & Performance: LXC Container vs. Proxmox Host

WireGuard WebUI utilizes an **Asynchronous In-Memory Telemetry Cache** paired with **OpenSSH Connection Multiplexing (`ControlMaster`)**. This delivers bare-metal sub-millisecond dashboard speed while preserving full container isolation.

### 📊 Performance & Security Comparison

| Dimension / Metric | 🐳 LXC Container (Default / Recommended) | 🖥️ Bare-Metal Proxmox Host | Verdict |
| :--- | :--- | :--- | :--- |
| **API Response Time (`/api/overview`)** | **~0.8 ms** *(Sub-millisecond from RAM)* | **~0.8 ms** *(Sub-millisecond from RAM)* | 🤝 **Tie (Identical)** — Zero perceptible difference; served from memory cache. |
| **Background Kernel Polling (`wg show all dump`)** | **~10–20 ms** *(Over persistent SSH ControlMaster socket)* | **~2–5 ms** *(Local subprocess execution)* | ⚡ **Negligible** — Runs in background Tokio worker every 2s, completely invisible to the UI. |
| **Config Sync Latency (`wg syncconf` on save)** | **~25–40 ms** *(Multiplexed SSH)* | **~5–10 ms** *(Local shell)* | ⚡ **Imperceptible** — Applying peer changes takes under 0.05s in both modes. |
| **Security & Blast Radius** | 🟢 **High Isolation**: Web portal and SQLite database are isolated in an unprivileged/isolated container. | 🔴 **Hypervisor Risk**: Web server runs as `root` directly on the hypervisor hosting all VMs, storage pools, and cluster networks. | 🏆 **LXC Container** |
| **Hypervisor Host Cleanliness** | 🟢 **Zero host clutter**: No custom systemd units, SQLite DBs, or non-PVE ports on PVE root filesystem. | 🟠 **Host Clutter**: Custom systemd unit, SQLite database file, and logs placed on hypervisor storage. | 🏆 **LXC Container** |
| **Backups & Disaster Recovery** | 🟢 **1-Click PBS Backup**: Fully snapshotted & restored with Proxmox Backup Server. | 🟠 **Manual**: Host configs must be manually tracked outside PVE backup routines. | 🏆 **LXC Container** |

### 🚀 How the Sub-Millisecond Telemetry Engine Works

1. **In-Memory RAM Cache (0ms REST latency)**:
   A dedicated Tokio background worker refreshes peer speeds, transfer bytes, and ICMP ping latencies every **2 seconds** in memory. Web UI requests (`/api/overview`, `/api/peers`, `/api/topology`) read directly from RAM in **0.8ms** without waiting on remote or local shell executions.

2. **OpenSSH Connection Multiplexing (`ControlMaster`)**:
   When communicating with the Proxmox host (`192.168.1.101`), OpenSSH maintains a persistent background UNIX control socket (`/tmp/ssh_mux_*`) with `ControlPersist=10m`. Subsequent kernel queries skip the TCP 3-way handshake and SSH cryptographic key exchange, dropping SSH round-trip latency from **~250ms down to ~10ms**.

3. **Autonomous 24/7 Webhook Worker**:
   Tunnel status transitions (Online 🟢 / Offline 🔴) are evaluated against checked `wg show all dump` kernel handshakes in real time with strict SSH isolation when `ENABLE_SSH_SYNC=true` (transient SSH or poll failures preserve the RAM cache and skip transition checks rather than triggering false offline storms). Peer alert states are persisted in SQLite (`peer_alert_states`) so `🟢 Tunnel Online` recovery notifications still fire immediately after container or host restarts. Offline transitions require `5` consecutive offline polls (~10s debounce after the 180s handshake TTL) and respect a `60s` post-boot offline grace period while excluding disabled peers, whereas `🟢 Tunnel Online` recovery alerts fire immediately. Webhooks use `curl` with timeouts (`10s` connect / `15s` max), HTTP 2xx verification, structured logging, and up to 3 delivery attempts (5s and 15s backoff), recording `PEER_ONLINE` and `PEER_OFFLINE` events to the audit log.

4. **Strict Remote vs. Local Kernel Isolation**:
   When `ENABLE_SSH_SYNC=true`, the container purely acts as an orchestration control plane and completely bypasses local `wg-quick` and `wg syncconf` calls. All WireGuard kernel operations execute exclusively on the remote target (`192.168.1.101`), preventing rogue/duplicate WireGuard interfaces (`wg0`, `wg1`) and listening ports (`51821`, `51850`) from spawning inside the container or LXC host network namespace.

---

## 🔔 Setting Up Notifications (Ntfy / Telegram / Discord)

1. Open **Settings → Notifications & Alerts** in the WebUI (per selected WireGuard interface, or set `WEBHOOK_URL` / `WEBHOOK_TOKEN` environment variables as a global fallback).
2. Enter your **Alert Webhook URL** (e.g. `https://ntfy.sh/my_wireguard_alerts`).
3. Enter your **Alert Webhook Auth Token / Ntfy Token / Traefik Key** if required by your server.
4. Click **Save Notification Settings**.
5. Click **`🔔 Send Test Notification`** to test your setup!

---

## 🛠️ Building from Source

To compile a fresh standalone binary from source into `build/`:

```bash
# Using Cargo (requires Rust toolchain)
cargo build --release
cp target/release/wireguard-ui build/wireguard-ui

# Or using Docker Builder (produces clean Linux x86_64 binary)
docker build --target builder -t wg-builder .
docker run --rm -v $(pwd)/build:/out wg-builder cp /usr/src/wireguard-ui/target/release/wireguard-ui /out/wireguard-ui
```

---

## 📡 REST API Reference

### 🛡️ Interfaces & Overview
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/interfaces` | List all configured WireGuard interfaces (`wg0`, `wg1`, etc.) |
| `POST` | `/api/interfaces` | Create a new isolated WireGuard interface |
| `PUT` | `/api/interfaces/:id` | Update interface settings (port, pool, MTU, MSS clamping, scripts) |
| `DELETE` | `/api/interfaces/:id` | Delete an interface and its associated peers |
| `GET` | `/api/interfaces/:id/overview` | Fetch interface-specific telemetry, totals & live speeds |
| `POST` | `/api/interfaces/:id/sync` | Force live `wg syncconf` + host OS route sync |
| `POST` | `/api/interfaces/:id/restart` | Run `systemctl restart wg-quick@<id>` on host |
| `POST` | `/api/interfaces/:id/port-test` | Start inbound UDP port reachability test (auto-SSH or 15s manual listener) |
| `GET` | `/api/interfaces/:id/port-test/:test_id` | Poll status of a manual inbound UDP port test |
| `GET` | `/api/interface/public-ip` | Fetch cached Hub Public WAN IP (`?refresh=true` to bypass cache) |
| `GET` | `/api/interfaces/:id/export` | Download `<interface>.conf` server configuration file |
| `GET` | `/api/config/export` | Export server configuration (accepts optional `?interface_id=<id>` or `?id=<id>`) |
| `GET` | `/api/overview` | Global active interface overview, client counts & speeds |

### 👥 Peers & Tunnels
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/peers` | List all peers enriched with live traffic telemetry & ping latencies |
| `POST` | `/api/peers/client` | Create new client (auto IP allocation + keypair) |
| `POST` | `/api/peers/site` | Establish new Site-to-Site subnet route |
| `PUT` | `/api/peers/:id` | Update peer configuration, subnet routes, PSK clear & mute flag |
| `POST` | `/api/peers/:id/toggle` | Enable / Disable peer & hot-reload kernel live |
| `POST` | `/api/peers/:id/mute` | Toggle per-peer online/offline webhook alert muting |
| `DELETE` | `/api/peers/:id` | Remove peer, alert state & purge kernel route |
| `GET` | `/api/peers/:id/qr` | Get QR Code SVG data URI & config download |
| `POST` | `/api/peers/:id/iperf3` | Run active `iperf3` throughput & diagnostic test against peer |
| `POST` | `/api/peers/:id/optimize-mtu` | Run PMTU discovery (`ping -M do`) + `iperf3 -M` sweep for best MTU |
| `GET` | `/api/peers/site/probe-command` | Generate dynamic 1-line auto-install script (`?interface_id=`) |

### 📊 Analytics, Diagnostics, Auth & System
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/analytics/bandwidth` | Fetch 24-hour historical bandwidth telemetry (`?interface_id=`) |
| `GET` | `/api/topology` | Fetch multi-interface SVG visual network topology nodes & links |
| `GET` | `/api/events` | Real-time Server-Sent Events (SSE) live telemetry stream |
| `GET` | `/metrics`, `/api/metrics` | Prometheus 0.0.4 text exposition metrics endpoint |
| `GET` | `/api/diagnostics/drift` | Compare SQLite peer state vs. live WireGuard kernel state |
| `GET` | `/api/database/backup` | Download consistent SQLite online snapshot (`VACUUM INTO`) |
| `POST` | `/api/notifications/test` | Trigger a test alert to the configured Webhook URL |
| `POST` | `/api/notifications/apply-all` | Apply webhook URL/token across all WireGuard interfaces |
| `GET` | `/api/auth/status`, `POST /login`, `POST /logout` | Optional portal authentication endpoints |
| `GET` | `/api/logs` | Fetch system audit log history |

---

## 📜 License

MIT License. Free for personal, home lab, and commercial deployments.
