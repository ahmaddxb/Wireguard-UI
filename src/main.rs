mod auth;
mod embedded_ui;
mod models;
mod store;
mod validation;
mod wg_engine;

use axum::{
    extract::{FromRef, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use futures_util::stream;
use models::*;
use std::convert::Infallible;
use std::net::SocketAddr;
use store::DbStore;
use tokio::sync::broadcast;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
pub struct AppState {
    pub store: DbStore,
    pub events_tx: broadcast::Sender<String>,
    pub auth: auth::AuthConfig,
}

impl FromRef<AppState> for DbStore {
    fn from_ref(state: &AppState) -> Self {
        state.store.clone()
    }
}

impl FromRef<AppState> for auth::AuthConfig {
    fn from_ref(state: &AppState) -> Self {
        state.auth.clone()
    }
}

struct ApiError(StatusCode, String);

impl ApiError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self(StatusCode::NOT_FOUND, msg.into())
    }

    fn internal<E: std::fmt::Display>(err: E) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

#[tokio::main]
async fn main() {
    eprintln!(">>> Starting WireGuard WebUI server...");

    // Initialize logging
    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "wireguard_ui=info,tower_http=info".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .try_init();

    // Initialize SQLite store (creates wireguard_ui.db file in working dir or DB_PATH)
    eprintln!(">>> Initializing database store...");
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "wireguard_ui.db".into());
    let store = DbStore::new(&db_path)
        .or_else(|_| DbStore::in_memory())
        .expect("Failed to initialize database store");

    // Ensure default interface exists
    let _ = store.get_or_create_default_interface();

    // Ensure Hub iperf3 daemon is running
    wg_engine::start_iperf3_daemon();

    let (events_tx, _) = broadcast::channel::<String>(64);
    let auth_cfg = auth::AuthConfig::from_env();
    let app_state = AppState {
        store: store.clone(),
        events_tx: events_tx.clone(),
        auth: auth_cfg.clone(),
    };

    let public_api_routes = Router::new()
        .route("/auth/status", get(auth::auth_status_handler))
        .route("/auth/login", post(auth::auth_login_handler))
        .route("/auth/logout", post(auth::auth_logout_handler));

    let protected_api_routes = Router::new()
        .route("/overview", get(get_overview))
        .route("/interfaces", get(list_interfaces).post(create_interface_handler))
        .route(
            "/interfaces/:id",
            get(get_interface_by_id_handler)
                .put(update_interface_by_id_handler)
                .delete(delete_interface_handler),
        )
        .route("/interfaces/:id/overview", get(get_interface_overview))
        .route("/interfaces/:id/export", get(export_interface_config_handler))
        .route("/interfaces/:id/sync", post(sync_interface_handler))
        .route("/interfaces/:id/restart", post(restart_interface_handler))
        .route("/interfaces/:id/preview", get(preview_interface_config_handler))
        .route("/interfaces/:id/derive-key", post(derive_interface_key_handler))
        .route("/interfaces/:id/port-test", post(start_interface_port_test_handler))
        .route(
            "/interfaces/:id/port-test/:test_id",
            get(get_interface_port_test_handler),
        )
        .route("/interface", get(get_interface).put(update_interface))
        .route("/interface/detect-subnets", get(detect_subnets_handler))
        .route("/interface/public-ip", get(get_public_ip_handler))
        .route("/peers", get(list_peers))
        .route("/peers/client", post(create_client_peer))
        .route("/peers/site", post(create_site_peer))
        .route("/peers/site/probe-command", get(get_probe_command))
        .route("/peers/:id/qr", get(get_peer_qr))
        .route("/peers/:id/site-config", get(get_site_config))
        .route("/peers/:id/download", get(download_peer_config))
        .route("/peers/:id/toggle", post(toggle_peer))
        .route("/peers/:id/mute", post(toggle_peer_mute))
        .route("/peers/:id/iperf3", post(run_peer_iperf3))
        .route("/peers/:id/optimize-mtu", post(optimize_peer_mtu_handler))
        .route("/peers/:id", axum::routing::put(update_peer).delete(delete_peer))
        .route("/iperf3/run", post(run_custom_iperf3))
        .route("/config/export", get(export_server_config))
        .route("/analytics/bandwidth", get(get_bandwidth_analytics))
        .route("/analytics/prune", post(prune_bandwidth_handler))
        .route("/notifications/test", post(send_test_notification))
        .route("/notifications/apply-all", post(apply_notifications_all_handler))
        .route("/diagnostics", get(get_diagnostics_handler))
        .route("/diagnostics/ssh-test", post(test_ssh_handler))
        .route("/diagnostics/drift", get(get_drift_handler))
        .route("/database/backup", get(download_db_backup_handler))
        .route("/database/stats", get(get_db_stats_handler))
        .route("/logs", get(get_logs))
        .route("/topology", get(get_topology))
        .route("/events", get(sse_events_handler))
        .route("/metrics", get(get_metrics_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            auth::auth_middleware,
        ));

    let api_routes = Router::new()
        .merge(public_api_routes)
        .merge(protected_api_routes);

    let metrics_route = Router::new()
        .route("/metrics", get(get_metrics_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            auth::auth_middleware,
        ));

    let app = Router::new()
        .nest("/api", api_routes)
        .merge(metrics_route)
        .fallback(embedded_ui::static_handler)
        .with_state(app_state)
        .layer(auth::build_cors_layer());

    let port: u16 = std::env::var("PORT")
        .unwrap_or_else(|_| "8080".into())
        .parse()
        .unwrap_or(8080);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    eprintln!(">>> WireGuard WebUI listening on http://{}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Failed to bind TcpListener");
    eprintln!(">>> TcpListener bound successfully, starting axum::serve...");

    // Sync WireGuard config on startup
    sync_wireguard(&store, false);

    // Start background telemetry, parallel ping, SSE broadcaster & bandwidth sampler worker
    wg_engine::start_background_telemetry_loop(store.clone(), events_tx);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("axum::serve failed");

    store.checkpoint_wal();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("Shutdown signal received, checkpointing SQLite WAL...");
}

fn sync_wireguard(store: &DbStore, force_restart: bool) {
    if let Ok(interfaces) = store.get_interfaces() {
        for mut iface in interfaces {
            if let Some(true_pub) = wg_engine::derive_public_key(&iface.private_key) {
                if true_pub != iface.public_key {
                    tracing::info!(
                        "Auto-repairing interface {} public key to true Curve25519 {}",
                        iface.id,
                        true_pub
                    );
                    iface.public_key = true_pub;
                    let _ = store.save_interface(&iface);
                }
            }

            if let Ok(mut peers) = store.get_peers_by_interface(&iface.id) {
                for peer in peers.iter_mut() {
                    if let Some(ref privk) = peer.private_key {
                        if let Some(true_pub) = wg_engine::derive_public_key(privk) {
                            if true_pub != peer.public_key {
                                tracing::info!(
                                    "Auto-repairing peer {} ({}) public key to true Curve25519 {}",
                                    peer.name,
                                    peer.id,
                                    true_pub
                                );
                                peer.public_key = true_pub;
                                let _ = store.save_peer(peer);
                            }
                        }
                    }
                }
                if let Err(e) = wg_engine::apply_wireguard_config(&iface, &peers, force_restart) {
                    tracing::warn!("Failed to apply WireGuard config for {}: {}", iface.id, e);
                }
            }
        }
    }
}

fn enrich_peers(peers: &mut [WgPeer], live_stats: &std::collections::HashMap<String, wg_engine::LivePeerStat>) {
    for peer in peers.iter_mut() {
        if let Some(stat) = live_stats.get(&peer.public_key) {
            peer.bytes_rcvd = stat.bytes_rcvd;
            peer.bytes_sent = stat.bytes_sent;
            peer.rx_speed_bps = stat.rx_speed_bps;
            peer.tx_speed_bps = stat.tx_speed_bps;
            peer.last_handshake = stat.last_handshake;
            peer.ping_latency_ms = stat.ping_latency_ms;
            if stat.endpoint.is_some() {
                peer.endpoint = stat.endpoint.clone();
            }
        }
    }
}

fn build_overview(iface: WgInterface, peers: &[WgPeer]) -> InterfaceOverview {
    let total_clients = peers.iter().filter(|p| p.peer_type == PeerType::Client).count();
    let active_clients = peers
        .iter()
        .filter(|p| p.peer_type == PeerType::Client && p.enabled)
        .count();

    let total_site_tunnels = peers
        .iter()
        .filter(|p| p.peer_type == PeerType::SiteToSite)
        .count();
    let active_site_tunnels = peers
        .iter()
        .filter(|p| p.peer_type == PeerType::SiteToSite && p.enabled)
        .count();

    InterfaceOverview {
        interface: iface,
        total_clients,
        active_clients,
        total_site_tunnels,
        active_site_tunnels,
        total_bytes_rcvd: peers.iter().map(|p| p.bytes_rcvd).sum(),
        total_bytes_sent: peers.iter().map(|p| p.bytes_sent).sum(),
        total_rx_speed_bps: peers.iter().map(|p| p.rx_speed_bps).sum(),
        total_tx_speed_bps: peers.iter().map(|p| p.tx_speed_bps).sum(),
    }
}

fn validate_optional_gateway_endpoint(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains(':') && !trimmed.parse::<std::net::IpAddr>().is_ok() {
        validation::validate_endpoint(trimmed)
            .map(Some)
            .map_err(ApiError::bad_request)
    } else {
        validation::validate_ip_or_host(trimmed)
            .map(Some)
            .map_err(ApiError::bad_request)
    }
}

fn validate_optional_cidr_list(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        return Ok(None);
    }
    validation::validate_cidr_list(&val)
        .map(Some)
        .map_err(ApiError::bad_request)
}

fn validate_optional_dns_list(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if val.trim().is_empty() {
        return Ok(None);
    }
    validation::validate_dns_list(&val)
        .map(Some)
        .map_err(ApiError::bad_request)
}

async fn list_interfaces(State(store): State<DbStore>) -> Result<Json<Vec<WgInterface>>, ApiError> {
    let mut ifaces = store.get_interfaces().map_err(ApiError::internal)?;
    if ifaces.is_empty() {
        if let Ok(def) = store.get_or_create_default_interface() {
            ifaces.push(def);
        }
    }
    Ok(Json(ifaces))
}

async fn create_interface_handler(
    State(store): State<DbStore>,
    Json(payload): Json<models::CreateInterfacePayload>,
) -> Result<Json<WgInterface>, ApiError> {
    let id = validation::validate_interface_id(&payload.id).map_err(ApiError::bad_request)?;
    if payload.listen_port == 0 {
        return Err(ApiError::bad_request("Listen port must be between 1 and 65535"));
    }
    let address_pool = validation::validate_cidr_list(&payload.address_pool).map_err(ApiError::bad_request)?;
    let address_pool_v6 = validate_optional_cidr_list(payload.address_pool_v6)?;
    let dns = match payload.dns {
        Some(d) => validation::validate_dns_list(&d).map_err(ApiError::bad_request)?,
        None => "1.1.1.1, 8.8.8.8".to_string(),
    };
    let dns_v6 = validate_optional_dns_list(payload.dns_v6)?;
    let gateway_endpoint = validate_optional_gateway_endpoint(payload.gateway_endpoint)?;
    let hub_subnets = validate_optional_cidr_list(payload.hub_subnets)?;

    let (priv_key, pub_key) = wg_engine::generate_keypair();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let iface = WgInterface {
        id: id.clone(),
        name: payload.name.trim().to_string(),
        private_key: priv_key,
        public_key: pub_key,
        listen_port: payload.listen_port,
        address_pool,
        address_pool_v6,
        dns,
        dns_v6,
        post_up: format!(
            "iptables -A FORWARD -i {0} -j ACCEPT; iptables -A FORWARD -o {0} -j ACCEPT; iptables -t nat -A POSTROUTING -o vmbr0 -j MASQUERADE; iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o {0} -j TCPMSS --clamp-mss-to-pmtu",
            id
        ),
        post_down: format!(
            "iptables -D FORWARD -i {0} -j ACCEPT; iptables -D FORWARD -o {0} -j ACCEPT; iptables -t nat -D POSTROUTING -o vmbr0 -j MASQUERADE; iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o {0} -j TCPMSS --clamp-mss-to-pmtu",
            id
        ),
        webhook_url: None,
        webhook_token: None,
        has_webhook_token: false,
        gateway_endpoint,
        hub_subnets,
        mtu: payload.mtu,
        mss_clamping: payload.mss_clamping,
        enabled: true,
        created_at: now,
    };

    store.save_interface(&iface).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("CREATE_INTERFACE", &iface.name, &format!("Created interface {}", iface.id));
    sync_wireguard(&store, false);

    Ok(Json(iface))
}

async fn get_interface_by_id_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<WgInterface>, ApiError> {
    let iface = store
        .get_interface_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Interface not found"))?;
    Ok(Json(iface))
}

async fn update_interface_by_id_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
    Json(payload): Json<models::UpdateInterfacePayload>,
) -> Result<Json<WgInterface>, ApiError> {
    let mut iface = store
        .get_interface_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Interface not found"))?;

    if payload.listen_port == 0 {
        return Err(ApiError::bad_request("Listen port must be between 1 and 65535"));
    }

    iface.name = payload.name;
    iface.listen_port = payload.listen_port;
    iface.address_pool = validation::validate_cidr_list(&payload.address_pool).map_err(ApiError::bad_request)?;
    iface.address_pool_v6 = validate_optional_cidr_list(payload.address_pool_v6)?;
    iface.dns = validation::validate_dns_list(&payload.dns).map_err(ApiError::bad_request)?;
    iface.dns_v6 = validate_optional_dns_list(payload.dns_v6)?;
    iface.post_up = payload.post_up;
    iface.post_down = payload.post_down;
    iface.webhook_url = payload.webhook_url.filter(|u| !u.trim().is_empty());

    // Preserve existing webhook_token unless explicitly cleared or replaced with a non-empty value.
    if payload.clear_webhook_token == Some(true) {
        iface.webhook_token = None;
    } else if let Some(tok) = payload.webhook_token {
        let trimmed = tok.trim().to_string();
        if !trimmed.is_empty() {
            iface.webhook_token = Some(trimmed);
        }
    }
    iface.has_webhook_token = iface
        .webhook_token
        .as_deref()
        .map_or(false, |s| !s.trim().is_empty());

    iface.gateway_endpoint = validate_optional_gateway_endpoint(payload.gateway_endpoint)?;
    iface.hub_subnets = validate_optional_cidr_list(payload.hub_subnets)?;
    iface.mtu = payload.mtu;
    if let Some(m) = payload.mss_clamping {
        iface.mss_clamping = m;
    }
    if let Some(pk) = payload.public_key {
        if !pk.trim().is_empty() {
            iface.public_key = validation::validate_wg_key(&pk).map_err(ApiError::bad_request)?;
        }
    }

    store.update_interface(&iface).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("UPDATE_INTERFACE", &iface.name, &format!("Updated interface {}", iface.id));
    sync_wireguard(&store, false);

    Ok(Json(iface))
}

async fn delete_interface_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    store.delete_interface(&id).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("DELETE_INTERFACE", &id, &format!("Deleted interface {}", id));
    Ok(StatusCode::NO_CONTENT)
}

async fn get_interface_overview(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<InterfaceOverview>, ApiError> {
    let iface = store
        .get_interface_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Interface not found"))?;
    let mut peers = store.get_peers_by_interface(&id).map_err(ApiError::internal)?;
    let live_stats = wg_engine::fetch_live_wireguard_stats();
    enrich_peers(&mut peers, &live_stats);

    Ok(Json(build_overview(iface, &peers)))
}

async fn get_overview(State(store): State<DbStore>) -> Result<Json<InterfaceOverview>, ApiError> {
    let iface = store
        .get_or_create_default_interface()
        .map_err(ApiError::internal)?;
    let mut peers = store.get_peers().map_err(ApiError::internal)?;
    let live_stats = wg_engine::fetch_live_wireguard_stats();
    enrich_peers(&mut peers, &live_stats);

    Ok(Json(build_overview(iface, &peers)))
}

async fn send_test_notification(
    State(store): State<DbStore>,
    Json(payload): Json<TestNotificationPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let iface = store
        .get_or_create_default_interface()
        .map_err(ApiError::internal)?;

    let url = payload
        .webhook_url
        .filter(|u| !u.trim().is_empty())
        .or(iface.webhook_url)
        .or_else(|| std::env::var("WEBHOOK_URL").ok())
        .ok_or_else(|| ApiError::bad_request("Webhook URL is missing. Please enter a Webhook URL."))?;

    let token = payload
        .webhook_token
        .filter(|t| !t.trim().is_empty())
        .or(iface.webhook_token)
        .or_else(|| std::env::var("WEBHOOK_TOKEN").ok());

    wg_engine::send_webhook_alert(
        &url,
        token.as_deref(),
        "🔔 WireGuard-UI Test Alert",
        "This is a test notification from your WireGuard-UI portal! Webhook & authentication are working perfectly.",
    );

    let _ = store.add_audit_log("TEST_NOTIFICATION", "WEBHOOK", &format!("Sent test notification to {}", url));

    Ok(Json(serde_json::json!({
        "status": "success",
        "message": "Test notification dispatched to Webhook server!"
    })))
}

async fn apply_notifications_all_handler(
    State(store): State<DbStore>,
    Json(payload): Json<ApplyWebhookAllPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let url = payload
        .webhook_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    let clear_token = payload.clear_webhook_token.unwrap_or(false);
    let token = payload
        .webhook_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    let updated = store
        .apply_webhook_to_all_interfaces(url.as_deref(), token.as_deref(), clear_token)
        .map_err(ApiError::internal)?;

    let _ = store.add_audit_log(
        "APPLY_WEBHOOK_ALL",
        "INTERFACES",
        &format!("Applied webhook settings across {} interface(s)", updated),
    );

    Ok(Json(serde_json::json!({
        "status": "success",
        "updated_interfaces": updated,
        "message": format!("Applied notification settings to {} interface(s)", updated)
    })))
}

async fn get_bandwidth_analytics(
    State(store): State<DbStore>,
    Query(query): Query<ExportConfigQuery>,
) -> Result<Json<Vec<BandwidthSample>>, ApiError> {
    let iface_id = query.interface_id.as_deref().or(query.id.as_deref());
    let samples = store
        .get_bandwidth_history(iface_id, 144)
        .map_err(ApiError::internal)?;
    Ok(Json(samples))
}

async fn get_interface(State(store): State<DbStore>) -> Result<Json<WgInterface>, ApiError> {
    let iface = store
        .get_or_create_default_interface()
        .map_err(ApiError::internal)?;
    Ok(Json(iface))
}

async fn detect_subnets_handler() -> Result<Json<serde_json::Value>, ApiError> {
    let subnets = wg_engine::detect_hub_subnets();
    Ok(Json(serde_json::json!({
        "subnets": subnets.join(", ")
    })))
}

async fn update_interface(
    State(store): State<DbStore>,
    Json(mut payload): Json<WgInterface>,
) -> Result<Json<WgInterface>, ApiError> {
    if payload.listen_port == 0 {
        return Err(ApiError::bad_request("Listen port must be between 1 and 65535"));
    }
    payload.address_pool = validation::validate_cidr_list(&payload.address_pool).map_err(ApiError::bad_request)?;
    payload.address_pool_v6 = validate_optional_cidr_list(payload.address_pool_v6)?;
    payload.dns = validation::validate_dns_list(&payload.dns).map_err(ApiError::bad_request)?;
    payload.dns_v6 = validate_optional_dns_list(payload.dns_v6)?;
    payload.gateway_endpoint = validate_optional_gateway_endpoint(payload.gateway_endpoint)?;
    payload.hub_subnets = validate_optional_cidr_list(payload.hub_subnets)?;

    if let Some(existing) = store.get_interface_by_id(&payload.id).map_err(ApiError::internal)? {
        if payload.private_key.trim().is_empty() {
            payload.private_key = existing.private_key;
        }
        if payload.public_key.trim().is_empty() {
            payload.public_key = existing.public_key;
        } else {
            payload.public_key = validation::validate_wg_key(&payload.public_key).map_err(ApiError::bad_request)?;
        }
        if payload.webhook_token.as_deref().map_or(true, |s| s.trim().is_empty()) {
            payload.webhook_token = existing.webhook_token;
        }
    }

    payload.has_webhook_token = payload
        .webhook_token
        .as_deref()
        .map_or(false, |s| !s.trim().is_empty());

    store.update_interface(&payload).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("UPDATE_INTERFACE", &payload.name, "Updated WireGuard interface settings");
    sync_wireguard(&store, false);
    Ok(Json(payload))
}

async fn list_peers(State(store): State<DbStore>) -> Result<Json<Vec<WgPeer>>, ApiError> {
    let mut peers = store.get_peers().map_err(ApiError::internal)?;
    let live_stats = wg_engine::fetch_live_wireguard_stats();
    enrich_peers(&mut peers, &live_stats);
    Ok(Json(peers))
}

async fn create_client_peer(
    State(store): State<DbStore>,
    Json(payload): Json<CreateClientPayload>,
) -> Result<Json<WgPeer>, ApiError> {
    let iface = if let Some(ref if_id) = payload.interface_id {
        store
            .get_interface_by_id(if_id)
            .map_err(ApiError::internal)?
            .unwrap_or(
                store
                    .get_or_create_default_interface()
                    .map_err(ApiError::internal)?,
            )
    } else {
        store
            .get_or_create_default_interface()
            .map_err(ApiError::internal)?
    };

    let existing_peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;

    let (priv_key, pub_key) = if let Some(ref pk) = payload.public_key {
        if !pk.trim().is_empty() {
            (None, validation::validate_wg_key(pk).map_err(ApiError::bad_request)?)
        } else {
            let (privk, pubk) = wg_engine::generate_keypair();
            (Some(privk), pubk)
        }
    } else {
        let (privk, pubk) = wg_engine::generate_keypair();
        (Some(privk), pubk)
    };

    let ps_key: Option<String> = if let Some(ref psk) = payload.preshared_key {
        if !psk.trim().is_empty() {
            Some(validation::validate_wg_key(psk).map_err(ApiError::bad_request)?)
        } else {
            None
        }
    } else if payload.generate_psk == Some(true) {
        Some(wg_engine::generate_preshared_key())
    } else {
        None
    };

    let existing_ips: Vec<String> = existing_peers.iter().map(|p| p.allowed_ips.clone()).collect();
    let allocated_v4 = match payload.custom_ip {
        Some(ip) if !ip.trim().is_empty() => {
            let normalized = validation::validate_single_cidr(&ip).map_err(ApiError::bad_request)?;
            if normalized.contains('/') {
                normalized
            } else {
                format!("{}/32", normalized)
            }
        }
        _ => wg_engine::allocate_next_ip(&iface.address_pool, &existing_ips),
    };

    let allocated_v6 = match payload.custom_ip_v6 {
        Some(ip) if !ip.trim().is_empty() => {
            let normalized = validation::validate_single_cidr(&ip).map_err(ApiError::bad_request)?;
            if normalized.contains('/') {
                Some(normalized)
            } else {
                Some(format!("{}/128", normalized))
            }
        }
        _ => {
            if let Some(ref v6_pool) = iface.address_pool_v6 {
                if !v6_pool.trim().is_empty() {
                    Some(wg_engine::allocate_next_ipv6(v6_pool.trim(), &existing_ips))
                } else {
                    None
                }
            } else {
                None
            }
        }
    };

    let allocated_ip = if let Some(v6) = allocated_v6 {
        format!("{}, {}", allocated_v4, v6)
    } else {
        allocated_v4
    };

    let id = format!("peer-{}", rand::random::<u32>());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let has_preshared_key = ps_key.as_deref().map_or(false, |s| !s.trim().is_empty());

    let peer = WgPeer {
        id: id.clone(),
        interface_id: iface.id.clone(),
        name: payload.name,
        peer_type: PeerType::Client,
        public_key: pub_key,
        private_key: priv_key,
        preshared_key: ps_key,
        has_preshared_key,
        notifications_muted: payload.notifications_muted.unwrap_or(false),
        allowed_ips: allocated_ip,
        endpoint: None,
        persistent_keepalive: 25,
        enabled: true,
        notes: payload.notes,
        created_at: now,
        last_handshake: None,
        bytes_rcvd: 0,
        bytes_sent: 0,
        rx_speed_bps: 0,
        tx_speed_bps: 0,
        ping_latency_ms: None,
        last_speedtest_speed: None,
        last_speedtest_reverse: None,
        last_speedtest_retransmits: None,
        last_speedtest_at: None,
    };

    store.save_peer(&peer).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("CREATE_CLIENT_PEER", &peer.name, &format!("Allocated IP: {}", peer.allowed_ips));
    sync_wireguard(&store, false);
    Ok(Json(peer))
}

async fn create_site_peer(
    State(store): State<DbStore>,
    Json(payload): Json<CreateSitePayload>,
) -> Result<Json<WgPeer>, ApiError> {
    let iface = if let Some(ref if_id) = payload.interface_id {
        store
            .get_interface_by_id(if_id)
            .map_err(ApiError::internal)?
            .unwrap_or(
                store
                    .get_or_create_default_interface()
                    .map_err(ApiError::internal)?,
            )
    } else {
        store
            .get_or_create_default_interface()
            .map_err(ApiError::internal)?
    };

    let remote_public_key =
        validation::validate_wg_key(&payload.remote_public_key).map_err(ApiError::bad_request)?;

    let preshared_key = match payload.preshared_key {
        Some(ref psk) if !psk.trim().is_empty() => {
            Some(validation::validate_wg_key(psk).map_err(ApiError::bad_request)?)
        }
        _ => None,
    };

    let endpoint = match payload.endpoint {
        Some(ref ep) if !ep.trim().is_empty() => {
            Some(validation::validate_endpoint(ep).map_err(ApiError::bad_request)?)
        }
        _ => None,
    };

    let existing_peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;
    let existing_ips: Vec<String> = existing_peers.iter().map(|p| p.allowed_ips.clone()).collect();
    let next_tunnel_ip = wg_engine::allocate_next_ip(&iface.address_pool, &existing_ips);

    let allowed_ips = if payload.remote_allowed_ips.trim().is_empty() {
        next_tunnel_ip
    } else {
        let validated =
            validation::validate_cidr_list(&payload.remote_allowed_ips).map_err(ApiError::bad_request)?;
        if validated.contains(&next_tunnel_ip) || validated.contains("/32") {
            validated
        } else {
            format!("{}, {}", next_tunnel_ip, validated)
        }
    };

    let id = format!("site-{}", rand::random::<u32>());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let has_preshared_key = preshared_key.as_deref().map_or(false, |s| !s.trim().is_empty());

    let peer = WgPeer {
        id: id.clone(),
        interface_id: iface.id.clone(),
        name: payload.name,
        peer_type: PeerType::SiteToSite,
        public_key: remote_public_key,
        private_key: None,
        preshared_key,
        has_preshared_key,
        notifications_muted: payload.notifications_muted.unwrap_or(false),
        allowed_ips,
        endpoint,
        persistent_keepalive: payload.persistent_keepalive.unwrap_or(25),
        enabled: true,
        notes: payload.notes,
        created_at: now,
        last_handshake: None,
        bytes_rcvd: 0,
        bytes_sent: 0,
        rx_speed_bps: 0,
        tx_speed_bps: 0,
        ping_latency_ms: None,
        last_speedtest_speed: None,
        last_speedtest_reverse: None,
        last_speedtest_retransmits: None,
        last_speedtest_at: None,
    };

    store.save_peer(&peer).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("CREATE_SITE_PEER", &peer.name, &format!("Routes: {}", peer.allowed_ips));
    sync_wireguard(&store, false);

    Ok(Json(peer))
}

async fn get_peer_qr(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<PeerQrResponse>, ApiError> {
    let peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    let iface = store
        .get_interface_by_id(&peer.interface_id)
        .map_err(ApiError::internal)?
        .unwrap_or(
            store
                .get_or_create_default_interface()
                .map_err(ApiError::internal)?,
        );

    let client_priv = peer.private_key.as_deref().unwrap_or("<PRIVATE_KEY_HIDDEN>");
    let server_endpoint = wg_engine::get_hub_endpoint(&iface);

    let dns_str = if let Some(ref v6_dns) = iface.dns_v6 {
        if !v6_dns.trim().is_empty() {
            format!("{}, {}", iface.dns, v6_dns.trim())
        } else {
            iface.dns.clone()
        }
    } else {
        iface.dns.clone()
    };

    let conf = wg_engine::build_client_config(
        client_priv,
        &peer.allowed_ips,
        &iface.public_key,
        &server_endpoint,
        &dns_str,
        peer.preshared_key.as_deref(),
        peer.persistent_keepalive,
        iface.mtu,
    );

    let qr_svg = wg_engine::generate_qr_svg_data_uri(&conf).map_err(ApiError::internal)?;

    Ok(Json(PeerQrResponse {
        peer_id: peer.id,
        config_content: conf,
        qr_svg_data_uri: qr_svg,
    }))
}

async fn get_site_config(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<SiteConfigResponse>, ApiError> {
    let peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;
    let iface = store
        .get_interface_by_id(&peer.interface_id)
        .map_err(ApiError::internal)?
        .unwrap_or(
            store
                .get_or_create_default_interface()
                .map_err(ApiError::internal)?,
        );

    let existing_peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;
    let existing_ips: Vec<String> = existing_peers.iter().map(|p| p.allowed_ips.clone()).collect();
    let next_ip = wg_engine::allocate_next_ip(&iface.address_pool, &existing_ips);

    let remote_config = wg_engine::build_site_config(&peer, &iface);
    let probe_cmd = wg_engine::get_remote_probe_command(&next_ip);

    let bootstrap_cmd = format!(
        "(command -v wg >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1) || {{ S=\"\"; [ \"$(id -u)\" -ne 0 ] && S=\"sudo\"; if command -v apt-get >/dev/null 2>&1; then $S apt-get update -qq && $S apt-get install -y -qq wireguard-tools iptables; elif command -v apk >/dev/null 2>&1; then $S apk add --no-cache wireguard-tools iptables; elif command -v dnf >/dev/null 2>&1; then $S dnf install -y wireguard-tools iptables; elif command -v yum >/dev/null 2>&1; then $S yum install -y wireguard-tools iptables; elif command -v pacman >/dev/null 2>&1; then $S pacman -Sy --noconfirm wireguard-tools iptables; fi; }}\nIFACE=$(ip route show default | awk 'NR==1{{print $5}}')\n(umask 077 && mkdir -p /etc/wireguard && chmod 700 /etc/wireguard && ([ -s /etc/wireguard/private.key ] || wg genkey > /etc/wireguard/private.key) && wg pubkey < /etc/wireguard/private.key > /etc/wireguard/public.key && chmod 600 /etc/wireguard/*.key)\ncat << EOF > /etc/wireguard/wg0.conf\n{}\nEOF\n((systemctl enable wg-quick@wg0 >/dev/null 2>&1 && systemctl restart wg-quick@wg0) || (wg-quick down wg0 2>/dev/null || true; wg-quick up wg0)) && echo -e \"\\n✅ WireGuard setup complete! Public Key: $(cat /etc/wireguard/public.key 2>/dev/null)\" || echo -e \"\\n❌ WireGuard setup failed! Check the error output above.\"",
        remote_config
            .replace("<PASTE_REMOTE_PRIVATE_KEY_HERE_OR_AUTOGENERATED>", "$(cat /etc/wireguard/private.key)")
            .replace("WGUI_IFACE", "$IFACE")
    );

    Ok(Json(SiteConfigResponse {
        peer_id: peer.id,
        peer_name: peer.name,
        remote_config,
        bootstrap_cmd,
        probe_cmd,
    }))
}

async fn get_probe_command(
    State(store): State<DbStore>,
    Query(query): Query<ExportConfigQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let iface = if let Some(ref req_id) = query.interface_id.as_ref().or(query.id.as_ref()) {
        store
            .get_interface_by_id(req_id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found("Interface not found"))?
    } else {
        store
            .get_or_create_default_interface()
            .map_err(ApiError::internal)?
    };

    let existing_peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;
    let existing_ips: Vec<String> = existing_peers.iter().map(|p| p.allowed_ips.clone()).collect();
    let next_ip = wg_engine::allocate_next_ip(&iface.address_pool, &existing_ips);
    let probe_cmd = wg_engine::get_remote_probe_command(&next_ip);

    Ok(Json(serde_json::json!({
        "interface_id": iface.id,
        "next_ip": next_ip,
        "probe_cmd": probe_cmd
    })))
}

async fn download_peer_config(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    let iface = store
        .get_interface_by_id(&peer.interface_id)
        .map_err(ApiError::internal)?
        .unwrap_or(
            store
                .get_or_create_default_interface()
                .map_err(ApiError::internal)?,
        );
    let client_priv = peer.private_key.as_deref().unwrap_or("<PRIVATE_KEY_HIDDEN>");
    let server_endpoint = wg_engine::get_hub_endpoint(&iface);

    let dns_str = if let Some(ref v6_dns) = iface.dns_v6 {
        if !v6_dns.trim().is_empty() {
            format!("{}, {}", iface.dns, v6_dns.trim())
        } else {
            iface.dns.clone()
        }
    } else {
        iface.dns.clone()
    };

    let conf = wg_engine::build_client_config(
        client_priv,
        &peer.allowed_ips,
        &iface.public_key,
        &server_endpoint,
        &dns_str,
        peer.preshared_key.as_deref(),
        peer.persistent_keepalive,
        iface.mtu,
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{}.conf\"", peer.name.to_lowercase().replace(' ', "_"))
            .parse()
            .unwrap(),
    );

    Ok((headers, conf).into_response())
}

async fn run_peer_iperf3(
    State(store): State<DbStore>,
    Path(id): Path<String>,
    Json(payload): Json<models::IperfTestPayload>,
) -> Result<Json<models::IperfTestResult>, ApiError> {
    let peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    let raw_target = if let Some(ref custom_ip) = payload.target_ip {
        if !custom_ip.trim().is_empty() {
            custom_ip.clone()
        } else {
            peer.allowed_ips.split(',').next().unwrap_or("").trim().to_string()
        }
    } else {
        peer.allowed_ips.split(',').next().unwrap_or("").trim().to_string()
    };

    let clean_ip = raw_target.split('/').next().unwrap_or(&raw_target).trim();
    let target_ip = validation::validate_ip_or_host(clean_ip).map_err(ApiError::bad_request)?;

    let result = wg_engine::run_iperf3_client(
        &target_ip,
        payload.port,
        payload.duration,
        payload.reverse,
        payload.parallel,
        &peer.interface_id,
    )
    .await;

    if result.success {
        let tested_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let _ = store.save_peer_speedtest(
            &peer.id,
            &result.formatted_speed,
            result.reverse,
            result.retransmits,
            tested_at,
        );
    }

    let _ = store.add_audit_log(
        "IPERF3_TEST",
        &peer.name,
        &format!("Target: {}, Speed: {}, Success: {}", target_ip, result.formatted_speed, result.success),
    );

    Ok(Json(result))
}

async fn optimize_peer_mtu_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
    Json(payload): Json<models::MtuOptimizePayload>,
) -> Result<Json<models::MtuOptimizeResult>, ApiError> {
    let peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    let raw_target = payload
        .target_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| peer.allowed_ips.split(',').next().unwrap_or("").trim().to_string());

    let clean_ip = raw_target.split('/').next().unwrap_or(&raw_target).trim();
    let target_ip = validation::validate_ip_or_host(clean_ip).map_err(ApiError::bad_request)?;

    let result = wg_engine::optimize_mtu_for_peer(
        &target_ip,
        payload.port,
        payload.duration,
        payload.reverse,
        &peer.interface_id,
    )
    .await;

    if result.iperf_available {
        if let Some(best) = result
            .results
            .iter()
            .find(|r| r.success && r.mtu == result.recommended_mtu)
        {
            let tested_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let _ = store.save_peer_speedtest(
                &peer.id,
                &best.formatted_speed,
                payload.reverse,
                best.retransmits,
                tested_at,
            );
        }
    }

    let _ = store.add_audit_log(
        "MTU_OPTIMIZE",
        &peer.name,
        &format!(
            "Target: {}, PMTU: {:?}, Recommended MTU: {}, iperf3: {}",
            target_ip, result.pmtu_ceiling, result.recommended_mtu, result.iperf_available
        ),
    );

    Ok(Json(result))
}

async fn run_custom_iperf3(
    State(store): State<DbStore>,
    Json(payload): Json<models::IperfTestPayload>,
) -> Result<Json<models::IperfTestResult>, ApiError> {
    let raw_target = payload.target_ip.as_deref().unwrap_or("127.0.0.1");
    let clean_ip = raw_target.split('/').next().unwrap_or(raw_target).trim();
    let target_ip = validation::validate_ip_or_host(clean_ip).map_err(ApiError::bad_request)?;
    let default_iface = store
        .get_or_create_default_interface()
        .map(|i| i.id)
        .unwrap_or_else(|_| "wg0".to_string());

    let result = wg_engine::run_iperf3_client(
        &target_ip,
        payload.port,
        payload.duration,
        payload.reverse,
        payload.parallel,
        &default_iface,
    )
    .await;

    let _ = store.add_audit_log(
        "IPERF3_CUSTOM_TEST",
        &target_ip,
        &format!("Speed: {}, Success: {}", result.formatted_speed, result.success),
    );

    Ok(Json(result))
}

async fn toggle_peer(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<WgPeer>, ApiError> {
    let mut peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    peer.enabled = !peer.enabled;
    store
        .toggle_peer_enabled(&id, peer.enabled)
        .map_err(ApiError::internal)?;
    let _ = store.add_audit_log("TOGGLE_PEER", &peer.name, &format!("Enabled: {}", peer.enabled));
    sync_wireguard(&store, false);

    Ok(Json(peer))
}

async fn toggle_peer_mute(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<WgPeer>, ApiError> {
    let mut peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    peer.notifications_muted = !peer.notifications_muted;
    store
        .set_peer_notifications_muted(&id, peer.notifications_muted)
        .map_err(ApiError::internal)?;
    let _ = store.add_audit_log(
        "TOGGLE_PEER_MUTE",
        &peer.name,
        &format!("Notifications muted: {}", peer.notifications_muted),
    );

    Ok(Json(peer))
}

async fn delete_peer(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let peer = store.get_peer_by_id(&id).map_err(ApiError::internal)?;
    if let Some(p) = peer {
        store.delete_peer(&id).map_err(ApiError::internal)?;
        let _ = store.add_audit_log("DELETE_PEER", &p.name, "Peer removed");
        sync_wireguard(&store, false);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn update_peer(
    State(store): State<DbStore>,
    Path(id): Path<String>,
    Json(payload): Json<UpdatePeerPayload>,
) -> Result<Json<WgPeer>, ApiError> {
    let mut peer = store
        .get_peer_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Peer not found"))?;

    let old_pubkey = peer.public_key.clone();
    let old_endpoint = peer.endpoint.clone();

    peer.name = payload.name;
    peer.public_key = validation::validate_wg_key(&payload.public_key).map_err(ApiError::bad_request)?;
    peer.allowed_ips = validation::validate_cidr_list(&payload.allowed_ips).map_err(ApiError::bad_request)?;
    peer.endpoint = match payload.endpoint {
        Some(ref ep) if !ep.trim().is_empty() => {
            Some(validation::validate_endpoint(ep).map_err(ApiError::bad_request)?)
        }
        _ => None,
    };

    let had_live_endpoint = wg_engine::fetch_live_wireguard_stats()
        .get(&old_pubkey)
        .and_then(|s| s.endpoint.as_ref())
        .is_some();
    let endpoint_cleared = peer.endpoint.is_none() && (old_endpoint.is_some() || had_live_endpoint);

    // Preserve existing PSK unless explicitly cleared or replaced with a non-empty key.
    let mut psk_cleared = false;
    if payload.clear_preshared_key == Some(true) {
        if peer.preshared_key.is_some() {
            psk_cleared = true;
        }
        peer.preshared_key = None;
    } else if let Some(Some(psk)) = payload.preshared_key {
        let trimmed = psk.trim();
        if !trimmed.is_empty() {
            peer.preshared_key = Some(validation::validate_wg_key(trimmed).map_err(ApiError::bad_request)?);
        }
    }
    peer.has_preshared_key = peer
        .preshared_key
        .as_deref()
        .map_or(false, |s| !s.trim().is_empty());

    if let Some(muted) = payload.notifications_muted {
        peer.notifications_muted = muted;
    }
    peer.persistent_keepalive = payload.persistent_keepalive.unwrap_or(25);
    peer.notes = payload.notes;

    let safe_iface = validation::validate_interface_id(&peer.interface_id)
        .map_err(ApiError::bad_request)?;

    if endpoint_cleared {
        // `wg syncconf` does not clear an existing kernel endpoint when `Endpoint` is omitted;
        // remove the peer from kernel memory so `sync_wireguard` re-adds it with no endpoint.
        let cmd_str = format!(
            "wg set {} peer {} remove 2>/dev/null || true",
            safe_iface, old_pubkey
        );
        if wg_engine::is_ssh_sync_enabled() {
            let ssh_target = wg_engine::get_ssh_target();
            let _ = std::process::Command::new("ssh")
                .args(wg_engine::ssh_cmd_args(&ssh_target, &cmd_str))
                .output();
        } else {
            let _ = std::process::Command::new("sh")
                .args(["-c", &cmd_str])
                .output();
        }
    } else if psk_cleared {
        let pubkey = &peer.public_key;
        let cmd_str = format!(
            "wg set {} peer {} preshared-key /dev/null 2>/dev/null || true",
            safe_iface, pubkey
        );
        if wg_engine::is_ssh_sync_enabled() {
            let ssh_target = wg_engine::get_ssh_target();
            let _ = std::process::Command::new("ssh")
                .args(wg_engine::ssh_cmd_args(&ssh_target, &cmd_str))
                .output();
        } else {
            let _ = std::process::Command::new("sh")
                .args(["-c", &cmd_str])
                .output();
        }
    }

    store.save_peer(&peer).map_err(ApiError::internal)?;
    let _ = store.add_audit_log("UPDATE_PEER", &peer.name, &format!("Updated routes: {}", peer.allowed_ips));
    sync_wireguard(&store, false);
    if endpoint_cleared {
        let _ = tokio::task::spawn_blocking(wg_engine::refresh_live_wireguard_stats_checked).await;
    }

    Ok(Json(peer))
}

#[derive(serde::Deserialize)]
struct ExportConfigQuery {
    interface_id: Option<String>,
    id: Option<String>,
}

fn serve_interface_config(store: &DbStore, id: &str) -> Result<Response, ApiError> {
    let iface = store
        .get_interface_by_id(id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Interface not found"))?;
    let peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;

    let server_conf = wg_engine::build_server_config(&iface, &peers);

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{}.conf\"", iface.id)
            .parse()
            .unwrap(),
    );

    Ok((headers, server_conf).into_response())
}

async fn export_interface_config_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    serve_interface_config(&store, &id)
}

async fn export_server_config(
    State(store): State<DbStore>,
    Query(query): Query<ExportConfigQuery>,
) -> Result<Response, ApiError> {
    if let Some(ref id) = query.interface_id.as_ref().or(query.id.as_ref()) {
        serve_interface_config(&store, id)
    } else {
        let iface = store
            .get_or_create_default_interface()
            .map_err(ApiError::internal)?;
        serve_interface_config(&store, &iface.id)
    }
}

async fn get_logs(State(store): State<DbStore>) -> Result<Json<Vec<AuditLog>>, ApiError> {
    let logs = store.get_audit_logs(50).map_err(ApiError::internal)?;
    Ok(Json(logs))
}

#[derive(serde::Serialize)]
struct TopologyData {
    nodes: Vec<TopologyNode>,
    links: Vec<TopologyLink>,
}

#[derive(serde::Serialize)]
struct TopologyNode {
    id: String,
    label: String,
    node_type: String, // "hub", "client", "site"
    status: String,    // "online", "offline", "disabled"
    details: String,
}

#[derive(serde::Serialize)]
struct TopologyLink {
    source: String,
    target: String,
    label: String,
}

async fn get_topology(
    State(store): State<DbStore>,
    Query(query): Query<ExportConfigQuery>,
) -> Result<Json<TopologyData>, ApiError> {
    let mut interfaces = store.get_interfaces().map_err(ApiError::internal)?;
    if interfaces.is_empty() {
        interfaces.push(
            store
                .get_or_create_default_interface()
                .map_err(ApiError::internal)?,
        );
    }

    let filter_iface = query
        .interface_id
        .as_deref()
        .or(query.id.as_deref())
        .filter(|s| !s.trim().is_empty() && *s != "all");

    if let Some(target_id) = filter_iface {
        interfaces.retain(|i| i.id == target_id);
    }

    let peers = store.get_peers().map_err(ApiError::internal)?;
    let live_stats = wg_engine::fetch_live_wireguard_stats();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mut nodes = Vec::new();
    let mut links = Vec::new();
    let iface_ids: std::collections::HashSet<String> =
        interfaces.iter().map(|i| i.id.clone()).collect();

    for iface in &interfaces {
        nodes.push(TopologyNode {
            id: iface.id.clone(),
            label: format!("Gateway {} ({})", iface.id, iface.name),
            node_type: "hub".to_string(),
            status: if iface.enabled { "online" } else { "disabled" }.to_string(),
            details: format!("Port: {} | Pool: {}", iface.listen_port, iface.address_pool),
        });
    }

    for peer in peers {
        if !iface_ids.contains(&peer.interface_id) {
            continue;
        }
        let n_type = match peer.peer_type {
            PeerType::Client => "client",
            PeerType::SiteToSite => "site",
        };

        let is_handshake_active = if let Some(stat) = live_stats.get(&peer.public_key) {
            stat.last_handshake.map_or(false, |ts| (now - ts) < 180)
        } else {
            peer.last_handshake.map_or(false, |ts| (now - ts) < 180)
        };

        let status_str = if !peer.enabled {
            "disabled"
        } else if is_handshake_active {
            "online"
        } else {
            "offline"
        };

        nodes.push(TopologyNode {
            id: peer.id.clone(),
            label: peer.name.clone(),
            node_type: n_type.to_string(),
            status: status_str.to_string(),
            details: peer.allowed_ips.clone(),
        });

        links.push(TopologyLink {
            source: peer.interface_id.clone(),
            target: peer.id.clone(),
            label: peer.allowed_ips.clone(),
        });
    }

    Ok(Json(TopologyData { nodes, links }))
}

// ============================================================================
// Settings Hub, Diagnostics, SSE, Prometheus & Database Handlers
// ============================================================================

async fn sync_interface_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let iface = store
        .get_interface_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Interface not found"))?;

    let peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;

    let iface_id = iface.id.clone();
    let iface_name = iface.name.clone();
    let sync_res = tokio::task::spawn_blocking(move || wg_engine::apply_wireguard_config(&iface, &peers, false))
        .await
        .map_err(ApiError::internal)?;

    if let Err(err) = sync_res {
        return Err(ApiError(
            StatusCode::BAD_GATEWAY,
            format!("Failed to sync {}: {}", iface_id, err),
        ));
    }

    let _ = tokio::task::spawn_blocking(wg_engine::refresh_live_wireguard_stats_checked).await;
    let _ = store.add_audit_log(
        "SYNC_INTERFACE",
        &iface_name,
        &format!("Forced kernel syncconf for {}", iface_id),
    );

    Ok(Json(serde_json::json!({
        "status": "success",
        "message": format!("Successfully synchronized {} kernel state via wg syncconf", iface_id)
    })))
}

async fn preview_interface_config_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let iface = store
        .get_interface_by_id(&id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found("Interface not found"))?;
    let peers = store
        .get_peers_by_interface(&iface.id)
        .map_err(ApiError::internal)?;

    let server_conf = wg_engine::build_server_config(&iface, &peers);
    Ok(Json(serde_json::json!({
        "interface_id": iface.id,
        "config": server_conf
    })))
}

#[derive(serde::Deserialize)]
struct DeriveKeyPayload {
    private_key: Option<String>,
}

async fn derive_interface_key_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
    Json(payload): Json<DeriveKeyPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let priv_key = if let Some(pk) = payload.private_key.filter(|k| !k.trim().is_empty()) {
        pk
    } else {
        let iface = store
            .get_interface_by_id(&id)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found("Interface not found"))?;
        iface.private_key
    };

    if let Some(pubkey) = wg_engine::derive_public_key(&priv_key) {
        Ok(Json(serde_json::json!({
            "public_key": pubkey
        })))
    } else {
        Err(ApiError::bad_request(
            "Could not derive Curve25519 public key. Ensure private key is a valid 32-byte Base64 key.",
        ))
    }
}

async fn get_diagnostics_handler(State(store): State<DbStore>) -> Result<Json<serde_json::Value>, ApiError> {
    let is_ssh = wg_engine::is_ssh_sync_enabled();
    let ssh_target = wg_engine::get_ssh_target();
    let ssh_host = std::env::var("SSH_HOST").unwrap_or_else(|_| "192.168.1.101".into());
    let ssh_user = std::env::var("SSH_USER").unwrap_or_else(|_| "root".into());
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "wireguard_ui.db".into());

    let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let (sample_count, audit_count) = store.get_db_stats().unwrap_or((0, 0));

    let mux_socket = format!("/tmp/ssh_mux_{}_22_{}", ssh_host, ssh_user);
    let mux_active = std::path::Path::new(&mux_socket).exists()
        || std::path::Path::new("/tmp")
            .read_dir()
            .map(|mut r| {
                r.any(|e| {
                    e.map(|entry| entry.file_name().to_string_lossy().starts_with("ssh_mux_"))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

    let drift = wg_engine::compute_config_drift(&store);

    Ok(Json(serde_json::json!({
        "ssh_sync_enabled": is_ssh,
        "ssh_target": ssh_target,
        "ssh_host": ssh_host,
        "ssh_user": ssh_user,
        "ssh_mux_active": mux_active,
        "db_path": db_path,
        "db_size_bytes": db_size,
        "bandwidth_samples_count": sample_count,
        "audit_logs_count": audit_count,
        "config_drift": drift,
    })))
}

async fn get_drift_handler(State(store): State<DbStore>) -> Result<Json<DriftReport>, ApiError> {
    Ok(Json(wg_engine::compute_config_drift(&store)))
}

async fn test_ssh_handler() -> Result<Json<serde_json::Value>, ApiError> {
    let start = std::time::Instant::now();
    let is_ssh = wg_engine::is_ssh_sync_enabled();
    let target = wg_engine::get_ssh_target();

    let output = if is_ssh {
        let args = wg_engine::ssh_cmd_args(
            &target,
            "echo 'SSH_OK' && uname -srm && wg --version 2>&1 | head -n 1",
        );
        tokio::process::Command::new("ssh")
            .args(&args)
            .output()
            .await
    } else {
        tokio::process::Command::new("sh")
            .args(["-c", "echo 'LOCAL_OK' && uname -srm && wg --version 2>&1 | head -n 1"])
            .output()
            .await
    };

    let elapsed_ms = start.elapsed().as_millis() as u64;

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let success = out.status.success();
            let combined = if stdout.is_empty() { stderr } else { stdout };

            Ok(Json(serde_json::json!({
                "success": success,
                "latency_ms": elapsed_ms,
                "target": if is_ssh { target } else { "Local Host".to_string() },
                "output": combined
            })))
        }
        Err(e) => Ok(Json(serde_json::json!({
            "success": false,
            "latency_ms": elapsed_ms,
            "target": if is_ssh { target } else { "Local Host".to_string() },
            "output": format!("Execution failed: {}", e)
        }))),
    }
}

async fn get_db_stats_handler(State(store): State<DbStore>) -> Result<Json<serde_json::Value>, ApiError> {
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "wireguard_ui.db".into());
    let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    let (sample_count, audit_count) = store.get_db_stats().unwrap_or((0, 0));

    Ok(Json(serde_json::json!({
        "db_path": db_path,
        "db_size_bytes": db_size,
        "bandwidth_samples_count": sample_count,
        "audit_logs_count": audit_count,
    })))
}

async fn download_db_backup_handler(State(store): State<DbStore>) -> Result<Response, ApiError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let tmp_path = std::env::temp_dir().join(format!("wireguard_ui_backup_{}_{}.db", now, rand::random::<u32>()));
    let tmp_str = tmp_path.to_string_lossy().to_string();

    store
        .create_online_backup(&tmp_str)
        .map_err(ApiError::internal)?;
    let data = std::fs::read(&tmp_path).map_err(ApiError::internal)?;
    let _ = std::fs::remove_file(&tmp_path);

    let filename = format!("wireguard_ui_backup_{}.db", now);

    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/x-sqlite3".parse().unwrap());
    headers.insert(
        header::CONTENT_DISPOSITION,
        format!("attachment; filename=\"{}\"", filename)
            .parse()
            .unwrap(),
    );

    Ok((headers, data).into_response())
}

#[derive(serde::Deserialize)]
struct PrunePayload {
    days: Option<i64>,
}

async fn prune_bandwidth_handler(
    State(store): State<DbStore>,
    Json(payload): Json<PrunePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let days = payload.days.unwrap_or(7).max(1);
    let seconds = days * 86400;
    let deleted = store
        .prune_bandwidth_history(seconds)
        .map_err(ApiError::internal)?;

    let _ = store.add_audit_log(
        "PRUNE_HISTORY",
        "DATABASE",
        &format!("Pruned {} bandwidth samples older than {} days", deleted, days),
    );

    Ok(Json(serde_json::json!({
        "status": "success",
        "deleted_count": deleted,
        "message": format!("Successfully pruned {} samples older than {} days", deleted, days)
    })))
}

async fn get_metrics_handler(State(store): State<DbStore>) -> Response {
    let body = wg_engine::render_prometheus_metrics(&store);
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

async fn sse_events_handler(
    State(app): State<AppState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = app.events_tx.subscribe();
    let stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    let evt = Event::default().event("telemetry").data(msg);
                    return Some((Ok::<Event, Infallible>(evt), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn start_interface_port_test_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
    Json(payload): Json<PortTestPayload>,
) -> Result<Json<PortTestStatus>, ApiError> {
    let iface_id = validation::validate_interface_id(&id).map_err(ApiError::bad_request)?;
    let iface = store
        .get_interface_by_id(&iface_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found(format!("Interface {} not found", iface_id)))?;

    let port = payload.port.unwrap_or(iface.listen_port);
    if port == 0 {
        return Err(ApiError::bad_request("Port must be between 1 and 65535"));
    }

    let raw_target = payload
        .target_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            iface
                .gateway_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let target_host = match raw_target {
        Some(h) => validation::validate_ip_or_host(&h).map_err(ApiError::bad_request)?,
        None => tokio::task::spawn_blocking(wg_engine::detect_public_ip_for_port_test)
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(|| {
                ApiError::bad_request(
                    "Gateway Endpoint is empty and public IP auto-detection failed",
                )
            })?,
    };

    let probe_ssh_host = match payload
        .probe_ssh_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validation::validate_ssh_target(raw).map_err(ApiError::bad_request)?),
        None => None,
    };

    let result = tokio::task::spawn_blocking(move || {
        wg_engine::start_inbound_port_test(&iface_id, port, target_host, probe_ssh_host)
    })
    .await
    .map_err(ApiError::internal)?;

    Ok(Json(result))
}

async fn get_interface_port_test_handler(
    Path((_id, test_id)): Path<(String, String)>,
) -> Result<Json<PortTestStatus>, ApiError> {
    let status = wg_engine::get_inbound_port_test(&test_id)
        .ok_or_else(|| ApiError::not_found(format!("Port test {} not found", test_id)))?;
    Ok(Json(status))
}

#[derive(Debug, serde::Deserialize)]
struct PublicIpQuery {
    #[serde(default)]
    refresh: bool,
}

async fn get_public_ip_handler(
    Query(query): Query<PublicIpQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = tokio::task::spawn_blocking(move || wg_engine::get_cached_hub_public_ip(query.refresh))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(serde_json::json!({ "public_ip": ip })))
}

async fn restart_interface_handler(
    State(store): State<DbStore>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let safe_id = validation::validate_interface_id(&id).map_err(ApiError::bad_request)?;
    let iface = store
        .get_interface_by_id(&safe_id)
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::not_found(format!("Interface {} not found", safe_id)))?;

    let iface_id = iface.id.clone();
    let msg = tokio::task::spawn_blocking(move || wg_engine::restart_wireguard_service(&iface_id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;

    let _ = tokio::task::spawn_blocking(wg_engine::refresh_live_wireguard_stats_checked).await;
    let _ = store.add_audit_log("INTERFACE_RESTART", &iface.id, &msg);

    Ok(Json(serde_json::json!({
        "status": "ok",
        "interface": iface.id,
        "message": msg,
    })))
}
