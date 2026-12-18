# 📋 WireGuard WebUI - Project Roadmap & TODO

This document tracks upcoming features, architectural improvements, and planned enhancements for **WireGuard WebUI**.

---

## 🔐 1. Authentication & Access Control

- [x] **Admin Authentication**:
  - Optional password/token protection for WebUI (`AUTH_PASSWORD`).
  - `HttpOnly` session cookie (`wgui_session`) and Bearer token support.
- [ ] **Role-Based Access Control (RBAC)**:
  - `Admin`: Full control (Interface, Peers, Engine, Config sync).
  - `Viewer / Read-Only`: Dashboard telemetry & topology view without modification rights.
  - `User Portal`: Self-service portal for users to view/download only their assigned peer config & QR code.
- [x] **Reverse Proxy Header Authentication**:
  - Reverse proxy header authentication (`AUTH_PROXY_HEADER`, e.g. `X-Forwarded-User`, `Remote-User`).
  - [ ] Full OAuth2/OIDC flow (Authentik, Authelia, Keycloak, GitHub, Google).

---

## 👥 2. Peer & Client Management

- [ ] **Peer Expiration & Time-Limited Access**:
  - Set optional expiry date/time per peer (auto-disable expired clients).
  - Guest/temporary access tunnels.
- [ ] **Custom DNS & Routing Presets per Peer**:
  - Override interface-level DNS with client-specific DNS servers (e.g., AdGuard, Pi-hole).
  - Config preset selector: **Full Tunnel** (`0.0.0.0/0, ::/0`) vs. **Split Tunnel** (LAN subnets only).
- [ ] **Peer Grouping & Tags**:
  - Tagging system (e.g., `#homelab`, `#mobile`, `#office`, `#iot`).
  - Filter and bulk-manage peers by tag.
- [x] **Client Keypair & PSK Management**:
  - [x] Native `wireguard-tools` Curve25519 keypair generation (`wg genkey`, `wg pubkey`).
  - [x] Optional Pre-Shared Keys (`wg genpsk`) with zero-downtime PSK removal (`/dev/null`).
  - [x] Custom client public key input and live Edit Client modal.
- [x] **Interface Selector in Modals**:
  - [x] Target interface dropdown selector in Add Client Peer and Add Site Tunnel modals.
  - [x] Auto-switching to target interface upon creation.
- [ ] **Bulk Operations & Batch Export**:
  - Multi-select peers for batch enable, disable, or delete.
  - Download all active peer configs as a single `.zip` bundle.
  - Direct 1-click QR code image download (`.png` / `.svg`) in UI.

---

## 🌐 3. Multi-Interface & Advanced Networking

- [x] **Multiple WireGuard Interfaces**:
  - [x] Support multiple concurrent interfaces (e.g., `wg0` on port 51821, `wg1` on port 51850).
  - [x] Interface switcher tabs in WebUI header with instant 0ms cached rendering.
  - [x] Multi-interface kernel telemetry querying `wg show all dump`.
  - [x] Per-interface server config export (`GET /api/interfaces/:id/export` & dynamic `Export <id>.conf` button).
- [x] **Full IPv6 Dual-Stack Support**:
  - [x] IPv6 CIDR pool allocation (e.g., `fd00:90::/64`).
  - [x] Dual-stack client configuration templates (`Address = 10.100.90.2/32, fd00:90::2/128`).
- [x] **MTU & MSS Clamping Controls**:
  - [x] Configurable MTU per interface / peer (e.g. `1280` for mobile 4G/5G compatibility).
  - [x] Automated TCP MSS clamping in `PostUp` firewall rules (`iptables -t mangle ... TCPMSS --clamp-mss-to-pmtu`).
- [x] **Zero-Downtime Host Kernel Route Synchronization**:
  - [x] Dynamic injection of peer subnets into host OS `ip route` via `ip route replace` alongside `wg syncconf`.
  - [x] Connected subnet pool deduplication (suppresses redundant `/32` & `/128` client routes covered by interface IP pool).
  - [x] Automated stale peer route pruning on deleted/edited routes while preserving `proto kernel` routes.
  - [x] Strict default gateway safeguards (`0.0.0.0/0`, `::/0`, `default`).

---

## 📊 4. Telemetry, Analytics & Monitoring

- [x] **Resilient Tunnel Online/Offline Alerting**:
  - [x] SQLite `peer_alert_states` persistence so `🟢 Tunnel Online` recovery alerts survive container/host restarts.
  - [x] Checked `wg show all dump` polling with SSH poll-failure isolation (preserves cache and skips transition checks on errors).
  - [x] 5-poll offline confirmation debounce (~10s), 60s startup offline grace window, and disabled-peer exclusion.
  - [x] 3-attempt retrying `curl` webhook delivery with HTTP 2xx verification, timeouts, and `PEER_ONLINE`/`PEER_OFFLINE` audit logging.
- [x] **Prometheus Metrics Endpoint**:
  - Expose `/api/metrics` and `/metrics` for Prometheus scraping and Grafana dashboards.
  - Metrics: Total Rx/Tx bytes, active/enabled peer status, handshake timestamps, current speeds, ping RTTs.
- [x] **Per-Interface Bandwidth History & Per-Peer Notification Muting**:
  - Per-interface `bandwidth_history` tracking (`?interface_id=`) with automatic aggregate fallback.
  - Per-peer notification mute toggle (`POST /api/peers/:id/mute`) and multi-interface webhook broadcast (`POST /api/notifications/apply-all`).
- [ ] **Per-Peer Historical Bandwidth & Quotas**:
  - Hourly / Daily / Monthly bandwidth breakdown per individual peer.
  - Optional monthly transfer quota limits (with alert/auto-disable on threshold).
- [ ] **Advanced Ping & Health Telemetry**:
  - Packet loss percentage and jitter tracking in addition to RTT latency.
  - Configurable peer dead-man alert if no handshake seen for > *X* minutes.

---

## 💾 5. Backup, Restore & Migration

- [ ] **1-Click WebUI Backup & Restore**:
  - Export entire database + interface configuration as a `.json` or `.db` snapshot.
  - Restore / import wizard with configuration validation.
- [ ] **Config Importer**:
  - Import existing `/etc/wireguard/wg0.conf` or configurations from *wg-easy* / *Subspace*.
- [ ] **Scheduled Automated Backups**:
  - Background cron to dump SQLite database to a local backup path or remote WebDAV / S3.

---

## 🎨 6. UI / UX Enhancements

- [x] **Client & Site-to-Site Card Action Revamp**:
  - [x] Streamlined SVG icon buttons with unified small-pill layout.
  - [x] Distinct visual state pills for tunnel status (`🟢 Active` vs `⏸️ Paused`).
  - [x] Compact crimson-hover trash icon button for peer deletion.
- [x] **Modern Button Design System (Linear / Raycast / Vercel Aesthetic)**:
  - [x] Top-edge inner highlight specular lines (`box-shadow: inset 0 1px 0 rgba(255,255,255,0.25)`).
  - [x] Micro-interactions & tactile press scaling (`transform: scale(0.97)` on active click).
  - [x] Interface switcher active glow indicators on `[ 🛡️ wg0 ] [ 🌐 wg1 ]`.
- [x] **Search & Smart Live Filtering & Drag-and-Drop**:
  - [x] Instant search input on Clients and Site-to-Site tabs to filter peers by Name, IP, Notes, or Public Key in real time.
  - [x] Multi-mode sorting (Custom arrangement, Name A-Z/Z-A, Online Status, Ping Latency, Real-Time Speed, Total Traffic).
  - [x] HTML5 drag-and-drop peer card reordering with persistent local arrangement caching.
- [x] **Overview & Bandwidth Chart Enhancements**:
  - [x] Interactive SVG hover crosshair & glassmorphic tooltip showing exact timestamp, elapsed time, and inbound/outbound speeds.
  - [x] Y-axis background reference grid lines with auto-scaled transfer rate units (`B/s`, `KB/s`, `MB/s`, `GB/s`).
  - [x] Real-time Peak Rx and Peak Tx telemetry badges in the chart header.
  - [x] Edge-aware pixel bounding calculation preventing tooltip clipping across all viewport boundaries.
  - [x] Distinct visual styling: Emerald Green (`#10b981`) Inbound (Rx) and Vibrant Purple (`#a855f7`) Outbound (Tx).
- [ ] **Ergonomics & Modal Upgrades**:
  - [x] Auto-suggest and pre-fill next available IP address in Add Client Peer modal.
  - [ ] Custom glassmorphic confirmation modal with destructive warning prompts (replacing browser `confirm()`).
  - [ ] Click-to-copy micro-tooltips on IP badges throughout tables and cards.
- [ ] **Responsive & Mobile Layout**:
  - [ ] Collapsible sidebar drawer with top hamburger toggle for tablet/mobile devices.
  - [ ] Responsive card grid margins and touch-friendly targets for mobile browsers.
- [ ] **Theme Selector**:
  - [ ] Dark Mode (current default), Cyberpunk/Neon Dark, and Clean Light Mode.
- [x] **Real-Time WebSockets / SSE**:
  - [x] Server-Sent Events (`/api/events` SSE) for continuous telemetry streaming with automatic polling fallback.
- [ ] **PWA (Progressive Web App) Support**:
  - [ ] Web app manifest and service worker for mobile home screen installation.

---

## ⚙️ 7. Comprehensive Settings Hub & App Management

- [x] **Unified Settings Architecture**:
  - [x] Reorganize sidebar "Interface Settings" and "Notifications & Alerts" into a multi-section **Settings Hub** with sub-tabs / pills:
    - `[ 🛡️ WireGuard Interfaces ]` `[ ⚙️ App Preferences ]` `[ 🖥️ Engine & Diagnostics ]` `[ 🔔 Notifications ]` `[ 💾 Backup & Restore ]`
- [x] **Interface Settings & Firewall Snippets Upgrade**:
  - [x] **1-Click Firewall Snippet Buttons** for `PostUp` and `PostDown`:
    - `[ + NAT Masquerade ]` (auto-injects paired `iptables -t nat -A/-D POSTROUTING -o <iface> -j MASQUERADE`).
    - `[ + LAN Bidirectional Forwarding ]` (`iptables -A/-D FORWARD -i %i -j ACCEPT; iptables -A/-D FORWARD -o %i -j ACCEPT`).
    - `[ + Client Isolation ]` (Zero-trust peer separation: `iptables -I/-D FORWARD -i %i -o %i -j DROP`).
    - `[ + TCP MSS Clamping ]` (`iptables -t mangle -A/-D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o %i -j TCPMSS --clamp-mss-to-pmtu`).
    - Synchronized dual-box injection (appending rule in `PostUp` while automatically generating paired teardown `-D` rule in `PostDown`).
    - Safe "Clear Scripts" reset helper.
  - [x] **Live IP Pool & CIDR Inspector**:
    - Real-time address pool stats badge (usable IP range, total assignable slots, active peer allocation percentage).
    - Inline input validation for CIDRs, port bounds (1–65535), and Curve25519 44-character Base64 public keys.
  - [x] **Server Keypair Helper**:
    - "Auto-Derive Public Key" trigger querying interface private key / host kernel.
  - [x] **Live Server Configuration Preview**:
    - Embedded syntax-highlighted modal/drawer previewing assembled `<iface>.conf` with all associated peers before export.
  - [x] **Kernel Lifecycle Actions**:
    - "⚡ Force Kernel Sync (`wg syncconf`)" action trigger directly from the interface settings card.
- [x] **Global App & Client Presets**:
  - [x] Default Tunnel Mode preset for new clients (**Full Tunnel** `0.0.0.0/0, ::/0` vs **Split Tunnel**).
  - [x] Default Client MTU (`1420` default, or `1280` for mobile cellular).
  - [x] Default Client DNS servers (e.g. Pi-hole, AdGuard Home, Cloudflare).
  - [x] Configurable telemetry polling interval (`1s`, `2s`, `5s`, `10s`).
- [x] **Hypervisor & Engine Diagnostics**:
  - [x] Live OpenSSH connection status & multiplexing socket check (`/tmp/ssh_mux_...`).
  - [x] "Test Remote SSH Connection" diagnostic trigger directly from UI.
  - [x] Kernel wireguard and iptables module version detection.
- [x] **Database & Telemetry Maintenance**:
  - [x] 1-click manual download of SQLite database snapshot (`wireguard_ui.db`).
  - [x] Telemetry history pruning (clean up bandwidth samples older than *X* days).

---

## 🛠️ 8. DevOps, CI/CD & Cross-Platform

- [x] **GitHub Actions CI/CD Pipeline**:
  - [x] Automated `cargo test` and `cargo check` validation workflow.
  - [x] Multi-architecture Docker builds (`linux/amd64`, `linux/arm64` for Raspberry Pi) published automatically to GHCR (`ghcr.io/ahmaddxb/wireguard-ui`).
  - [x] Automated Musl static binary compilation (`x86_64` & `aarch64`) with automated GitHub Releases publishing on tag.
- [x] **Unit & Integration Tests**:
  - [x] Alert state SQLite round-trip (`store::tests::peer_alert_states_round_trip`), mute/cleanup, per-interface history & online backup (`VACUUM INTO`) tests.
  - [x] Input validation (`validation::tests`), auth/session (`auth::tests`), transition state machine, config drift, and Prometheus escaping tests (`wg_engine::tests`).
  - [ ] IP allocation collision tests.
  - [ ] Zero-downtime `wg syncconf` configuration parser tests.
  - [ ] SQLite schema migration regression tests.
