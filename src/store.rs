use crate::models::{AuditLog, PeerType, WgInterface, WgPeer};
use rusqlite::{params, Connection, Result};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

fn lock_or_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Clone)]
pub struct DbStore {
    conn: Arc<Mutex<Connection>>,
}

impl DbStore {
    pub fn new(db_path: &str) -> Result<Self> {
        if db_path != ":memory:" {
            if let Some(parent) = std::path::Path::new(db_path).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
        }
        let conn = Connection::open(db_path)?;
        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;",
        );
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_tables()?;
        Ok(store)
    }

    pub fn checkpoint_wal(&self) {
        let conn = lock_or_recover(&self.conn);
        if let Err(e) = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
            tracing::warn!("SQLite WAL checkpoint failed: {}", e);
        } else {
            tracing::info!("SQLite WAL checkpoint completed");
        }
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let _ = conn.execute_batch("PRAGMA busy_timeout=5000;");
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_tables()?;
        Ok(store)
    }

    fn init_tables(&self) -> Result<()> {
        let conn = lock_or_recover(&self.conn);

        conn.execute(
            "CREATE TABLE IF NOT EXISTS interfaces (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                private_key TEXT NOT NULL,
                public_key TEXT NOT NULL,
                listen_port INTEGER NOT NULL,
                address_pool TEXT NOT NULL,
                dns TEXT NOT NULL,
                post_up TEXT NOT NULL,
                post_down TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );",
            [],
        )?;

        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN webhook_url TEXT;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN webhook_token TEXT;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN public_key_override TEXT;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN gateway_endpoint TEXT;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN hub_subnets TEXT;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN mtu INTEGER DEFAULT 1420;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN mss_clamping INTEGER DEFAULT 1;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN address_pool_v6 TEXT;", []);
        let _ = conn.execute("ALTER TABLE interfaces ADD COLUMN dns_v6 TEXT;", []);

        conn.execute(
            "CREATE TABLE IF NOT EXISTS peers (
                id TEXT PRIMARY KEY,
                interface_id TEXT NOT NULL,
                name TEXT NOT NULL,
                peer_type TEXT NOT NULL,
                public_key TEXT NOT NULL,
                private_key TEXT,
                preshared_key TEXT,
                allowed_ips TEXT NOT NULL,
                endpoint TEXT,
                persistent_keepalive INTEGER NOT NULL,
                enabled INTEGER NOT NULL,
                notes TEXT,
                created_at INTEGER NOT NULL,
                last_handshake INTEGER,
                bytes_rcvd INTEGER DEFAULT 0,
                bytes_sent INTEGER DEFAULT 0
            );",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL,
                timestamp INTEGER NOT NULL
            );",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS bandwidth_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                rx_speed_bps INTEGER NOT NULL,
                tx_speed_bps INTEGER NOT NULL,
                total_rx_bytes INTEGER NOT NULL,
                total_tx_bytes INTEGER NOT NULL
            );",
            [],
        )?;

        let _ = conn.execute("ALTER TABLE peers ADD COLUMN notifications_muted INTEGER DEFAULT 0;", []);
        let _ = conn.execute("ALTER TABLE peers ADD COLUMN last_speedtest_speed TEXT;", []);
        let _ = conn.execute("ALTER TABLE peers ADD COLUMN last_speedtest_reverse INTEGER;", []);
        let _ = conn.execute("ALTER TABLE peers ADD COLUMN last_speedtest_retransmits INTEGER;", []);
        let _ = conn.execute("ALTER TABLE peers ADD COLUMN last_speedtest_at INTEGER;", []);
        let _ = conn.execute("ALTER TABLE bandwidth_history ADD COLUMN interface_id TEXT DEFAULT 'all';", []);

        conn.execute(
            "CREATE TABLE IF NOT EXISTS peer_alert_states (
                public_key TEXT PRIMARY KEY,
                is_online INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );",
            [],
        )?;

        Ok(())
    }

    fn row_to_interface(row: &rusqlite::Row<'_>) -> rusqlite::Result<WgInterface> {
        let webhook_token: Option<String> = row.get(12).ok().flatten();
        let has_webhook_token = webhook_token
            .as_deref()
            .map_or(false, |s| !s.trim().is_empty());

        Ok(WgInterface {
            id: row.get(0)?,
            name: row.get(1)?,
            private_key: row.get(2)?,
            public_key: row.get(3)?,
            listen_port: row.get(4)?,
            address_pool: row.get(5)?,
            dns: row.get(6)?,
            post_up: row.get(7)?,
            post_down: row.get(8)?,
            enabled: row.get::<_, i32>(9)? != 0,
            created_at: row.get(10)?,
            webhook_url: row.get(11).ok().flatten(),
            webhook_token,
            has_webhook_token,
            gateway_endpoint: row.get(13).ok().flatten(),
            hub_subnets: row.get(14).ok().flatten(),
            mtu: row.get::<_, Option<u32>>(15).unwrap_or(Some(1420)),
            mss_clamping: row.get::<_, Option<i32>>(16).unwrap_or(Some(1)).unwrap_or(1) != 0,
            address_pool_v6: row.get(17).ok().flatten(),
            dns_v6: row.get(18).ok().flatten(),
        })
    }

    pub fn get_interfaces(&self) -> Result<Vec<WgInterface>> {
        let conn = lock_or_recover(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, name, private_key, public_key, listen_port, address_pool, dns, post_up, post_down, enabled, created_at, webhook_url, webhook_token, gateway_endpoint, hub_subnets, mtu, mss_clamping, address_pool_v6, dns_v6 FROM interfaces ORDER BY id ASC;"
        )?;
        let rows = stmt.query_map([], Self::row_to_interface)?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    pub fn get_interface_by_id(&self, id: &str) -> Result<Option<WgInterface>> {
        let conn = lock_or_recover(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, name, private_key, public_key, listen_port, address_pool, dns, post_up, post_down, enabled, created_at, webhook_url, webhook_token, gateway_endpoint, hub_subnets, mtu, mss_clamping, address_pool_v6, dns_v6 FROM interfaces WHERE id = ?1 LIMIT 1;"
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(Self::row_to_interface(row)?))
        } else {
            Ok(None)
        }
    }

    pub fn get_or_create_default_interface(&self) -> Result<WgInterface> {
        if let Ok(interfaces) = self.get_interfaces() {
            if let Some(first) = interfaces.into_iter().next() {
                return Ok(first);
            }
        }

        let conn = lock_or_recover(&self.conn);

        // Check if an existing /etc/wireguard/wg0.conf file exists locally or remotely via SSH if enabled
        let conf_content = std::fs::read_to_string("/etc/wireguard/wg0.conf").or_else(|_| {
            if crate::wg_engine::is_ssh_sync_enabled() {
                let target = crate::wg_engine::get_ssh_target();
                let output = std::process::Command::new("ssh")
                    .args(crate::wg_engine::ssh_cmd_args(&target, "cat /etc/wireguard/wg0.conf"))
                    .output();
                match output {
                    Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).to_string()),
                    _ => Err(std::io::Error::new(std::io::ErrorKind::NotFound, "No remote conf")),
                }
            } else {
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "SSH sync disabled"))
            }
        });

        if let Ok(existing_conf) = conf_content {
            if let Some(parsed) = crate::wg_engine::parse_existing_wg_conf(&existing_conf) {
                let iface = parsed.interface;
                conn.execute(
                    "INSERT INTO interfaces (id, name, private_key, public_key, listen_port, address_pool, dns, post_up, post_down, enabled, created_at, webhook_url, webhook_token, mtu, mss_clamping, address_pool_v6, dns_v6)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17);",
                    params![
                        iface.id,
                        iface.name,
                        iface.private_key,
                        iface.public_key,
                        iface.listen_port,
                        iface.address_pool,
                        iface.dns,
                        iface.post_up,
                        iface.post_down,
                        iface.enabled as i32,
                        iface.created_at,
                        iface.webhook_url,
                        iface.webhook_token,
                        iface.mtu,
                        iface.mss_clamping as i32,
                        iface.address_pool_v6,
                        iface.dns_v6
                    ],
                )?;

                for peer in parsed.peers {
                    let _ = conn.execute(
                        "INSERT OR REPLACE INTO peers (id, interface_id, name, peer_type, public_key, private_key, preshared_key, allowed_ips, endpoint, persistent_keepalive, enabled, notes, created_at, last_handshake, bytes_rcvd, bytes_sent)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16);",
                        params![
                            peer.id,
                            peer.interface_id,
                            peer.name,
                            peer.peer_type.to_string(),
                            peer.public_key,
                            peer.private_key,
                            peer.preshared_key,
                            peer.allowed_ips,
                            peer.endpoint,
                            peer.persistent_keepalive,
                            peer.enabled as i32,
                            peer.notes,
                            peer.created_at,
                            peer.last_handshake,
                            peer.bytes_rcvd as i64,
                            peer.bytes_sent as i64
                        ],
                    )?;
                }

                return Ok(iface);
            }
        }

        // Generate keypair for initial default wg0 interface
        let (priv_key, pub_key) = crate::wg_engine::generate_keypair();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let webhook_url = std::env::var("WEBHOOK_URL").ok();
        let webhook_token = std::env::var("WEBHOOK_TOKEN").ok();
        let has_webhook_token = webhook_token
            .as_deref()
            .map_or(false, |s| !s.trim().is_empty());

        let iface = WgInterface {
            id: "wg0".to_string(),
            name: "wg0".to_string(),
            private_key: priv_key,
            public_key: pub_key,
            listen_port: 51820,
            address_pool: "10.8.0.1/24".to_string(),
            dns: "1.1.1.1, 8.8.8.8".to_string(),
            post_up: crate::wg_engine::default_post_up(
                "%i",
                "eth0",
                &crate::wg_engine::interface_fwmark("wg0"),
                false,
            ),
            post_down: crate::wg_engine::default_post_down(
                "%i",
                "eth0",
                &crate::wg_engine::interface_fwmark("wg0"),
                false,
            ),
            webhook_url,
            webhook_token,
            has_webhook_token,
            gateway_endpoint: None,
            hub_subnets: None,
            mtu: Some(1420),
            mss_clamping: true,
            address_pool_v6: None,
            dns_v6: None,
            enabled: true,
            created_at: now,
        };

        conn.execute(
            "INSERT INTO interfaces (id, name, private_key, public_key, listen_port, address_pool, dns, post_up, post_down, enabled, created_at, webhook_url, webhook_token, mtu, mss_clamping, address_pool_v6, dns_v6)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17);",
            params![
                iface.id,
                iface.name,
                iface.private_key,
                iface.public_key,
                iface.listen_port,
                iface.address_pool,
                iface.dns,
                iface.post_up,
                iface.post_down,
                iface.enabled as i32,
                iface.created_at,
                iface.webhook_url,
                iface.webhook_token,
                iface.mtu,
                iface.mss_clamping as i32,
                iface.address_pool_v6,
                iface.dns_v6
            ],
        )?;

        Ok(iface)
    }

    pub fn save_interface(&self, iface: &WgInterface) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "INSERT OR REPLACE INTO interfaces (id, name, private_key, public_key, listen_port, address_pool, dns, post_up, post_down, enabled, created_at, webhook_url, webhook_token, gateway_endpoint, hub_subnets, mtu, mss_clamping, address_pool_v6, dns_v6)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19);",
            params![
                iface.id,
                iface.name,
                iface.private_key,
                iface.public_key,
                iface.listen_port,
                iface.address_pool,
                iface.dns,
                iface.post_up,
                iface.post_down,
                iface.enabled as i32,
                iface.created_at,
                iface.webhook_url,
                iface.webhook_token,
                iface.gateway_endpoint,
                iface.hub_subnets,
                iface.mtu,
                iface.mss_clamping as i32,
                iface.address_pool_v6,
                iface.dns_v6
            ],
        )?;
        Ok(())
    }

    pub fn delete_interface(&self, id: &str) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "DELETE FROM peer_alert_states WHERE public_key IN (SELECT public_key FROM peers WHERE interface_id = ?1);",
            params![id],
        )?;
        conn.execute("DELETE FROM peers WHERE interface_id = ?1;", params![id])?;
        conn.execute("DELETE FROM interfaces WHERE id = ?1;", params![id])?;
        Ok(())
    }

    pub fn update_interface(&self, iface: &WgInterface) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "UPDATE interfaces SET name=?1, listen_port=?2, address_pool=?3, dns=?4, post_up=?5, post_down=?6, enabled=?7, webhook_url=?8, webhook_token=?9, public_key=?11, gateway_endpoint=?12, hub_subnets=?13, mtu=?14, mss_clamping=?15, address_pool_v6=?16, dns_v6=?17 WHERE id=?10;",
            params![
                iface.name,
                iface.listen_port,
                iface.address_pool,
                iface.dns,
                iface.post_up,
                iface.post_down,
                iface.enabled as i32,
                iface.webhook_url,
                iface.webhook_token,
                iface.id,
                iface.public_key,
                iface.gateway_endpoint,
                iface.hub_subnets,
                iface.mtu,
                iface.mss_clamping as i32,
                iface.address_pool_v6,
                iface.dns_v6
            ],
        )?;
        Ok(())
    }

    pub fn apply_webhook_to_all_interfaces(
        &self,
        webhook_url: Option<&str>,
        webhook_token: Option<&str>,
        clear_token: bool,
    ) -> Result<usize> {
        let conn = lock_or_recover(&self.conn);
        let updated = if clear_token {
            conn.execute(
                "UPDATE interfaces SET webhook_url = ?1, webhook_token = NULL;",
                params![webhook_url],
            )?
        } else if let Some(tok) = webhook_token.filter(|t| !t.trim().is_empty()) {
            conn.execute(
                "UPDATE interfaces SET webhook_url = ?1, webhook_token = ?2;",
                params![webhook_url, tok.trim()],
            )?
        } else {
            conn.execute(
                "UPDATE interfaces SET webhook_url = ?1;",
                params![webhook_url],
            )?
        };
        Ok(updated)
    }

    pub fn get_peers_by_interface(&self, iface_id: &str) -> Result<Vec<WgPeer>> {
        let all = self.get_peers()?;
        Ok(all.into_iter().filter(|p| p.interface_id == iface_id).collect())
    }

    pub fn get_peers(&self) -> Result<Vec<WgPeer>> {
        let conn = lock_or_recover(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, interface_id, name, peer_type, public_key, private_key, preshared_key, allowed_ips, endpoint, persistent_keepalive, enabled, notes, created_at, last_handshake, bytes_rcvd, bytes_sent, COALESCE(notifications_muted, 0), last_speedtest_speed, last_speedtest_reverse, last_speedtest_retransmits, last_speedtest_at FROM peers ORDER BY created_at DESC;"
        )?;

        let peer_iter = stmt.query_map([], |row| {
            let p_type_str: String = row.get(3)?;
            let p_type = p_type_str.parse::<PeerType>().unwrap_or(PeerType::Client);
            let preshared_key: Option<String> = row.get(6)?;
            let has_preshared_key = preshared_key
                .as_deref()
                .map_or(false, |s| !s.trim().is_empty());
            Ok(WgPeer {
                id: row.get(0)?,
                interface_id: row.get(1)?,
                name: row.get(2)?,
                peer_type: p_type,
                public_key: row.get(4)?,
                private_key: row.get(5)?,
                preshared_key,
                has_preshared_key,
                notifications_muted: row.get::<_, i32>(16).unwrap_or(0) != 0,
                allowed_ips: row.get(7)?,
                endpoint: row.get(8)?,
                persistent_keepalive: row.get(9)?,
                enabled: row.get::<_, i32>(10)? != 0,
                notes: row.get(11)?,
                created_at: row.get(12)?,
                last_handshake: row.get(13)?,
                bytes_rcvd: row.get::<_, Option<i64>>(14)?.unwrap_or(0) as u64,
                bytes_sent: row.get::<_, Option<i64>>(15)?.unwrap_or(0) as u64,
                rx_speed_bps: 0,
                tx_speed_bps: 0,
                ping_latency_ms: None,
                last_speedtest_speed: row.get(17)?,
                last_speedtest_reverse: row.get::<_, Option<i32>>(18)?.map(|v| v != 0),
                last_speedtest_retransmits: row.get::<_, Option<i64>>(19)?.map(|v| v.max(0) as u64),
                last_speedtest_at: row.get(20)?,
            })
        })?;

        let mut peers = Vec::new();
        for peer in peer_iter {
            peers.push(peer?);
        }
        Ok(peers)
    }

    pub fn get_peer_by_id(&self, id: &str) -> Result<Option<WgPeer>> {
        let peers = self.get_peers()?;
        Ok(peers.into_iter().find(|p| p.id == id))
    }

    pub fn save_peer_speedtest(
        &self,
        peer_id: &str,
        formatted_speed: &str,
        reverse: bool,
        retransmits: Option<u64>,
        tested_at: i64,
    ) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "UPDATE peers SET last_speedtest_speed = ?1, last_speedtest_reverse = ?2, last_speedtest_retransmits = ?3, last_speedtest_at = ?4 WHERE id = ?5;",
            params![
                formatted_speed,
                if reverse { 1 } else { 0 },
                retransmits.map(|r| r as i64),
                tested_at,
                peer_id,
            ],
        )?;
        Ok(())
    }

    pub fn save_peer(&self, peer: &WgPeer) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "INSERT OR REPLACE INTO peers (id, interface_id, name, peer_type, public_key, private_key, preshared_key, allowed_ips, endpoint, persistent_keepalive, enabled, notes, created_at, last_handshake, bytes_rcvd, bytes_sent, notifications_muted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17);",
            params![
                peer.id,
                peer.interface_id,
                peer.name,
                peer.peer_type.to_string(),
                peer.public_key,
                peer.private_key,
                peer.preshared_key,
                peer.allowed_ips,
                peer.endpoint,
                peer.persistent_keepalive,
                peer.enabled as i32,
                peer.notes,
                peer.created_at,
                peer.last_handshake,
                peer.bytes_rcvd as i64,
                peer.bytes_sent as i64,
                peer.notifications_muted as i32
            ],
        )?;
        Ok(())
    }

    pub fn delete_peer(&self, id: &str) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "DELETE FROM peer_alert_states WHERE public_key IN (SELECT public_key FROM peers WHERE id = ?1);",
            params![id],
        )?;
        conn.execute("DELETE FROM peers WHERE id = ?1;", params![id])?;
        Ok(())
    }

    pub fn toggle_peer_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "UPDATE peers SET enabled = ?1 WHERE id = ?2;",
            params![enabled as i32, id],
        )?;
        Ok(())
    }

    pub fn set_peer_notifications_muted(&self, id: &str, muted: bool) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute(
            "UPDATE peers SET notifications_muted = ?1 WHERE id = ?2;",
            params![muted as i32, id],
        )?;
        Ok(())
    }

    pub fn add_audit_log(&self, action: &str, target: &str, details: &str) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        let id = format!("log-{}", rand::random::<u32>());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        conn.execute(
            "INSERT INTO audit_logs (id, action, target, details, timestamp) VALUES (?1, ?2, ?3, ?4, ?5);",
            params![id, action, target, details, now],
        )?;
        Ok(())
    }

    pub fn get_audit_logs(&self, limit: usize) -> Result<Vec<AuditLog>> {
        let conn = lock_or_recover(&self.conn);
        let mut stmt = conn.prepare(
            "SELECT id, action, target, details, timestamp FROM audit_logs ORDER BY timestamp DESC LIMIT ?1;"
        )?;
        let logs_iter = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditLog {
                id: row.get(0)?,
                action: row.get(1)?,
                target: row.get(2)?,
                details: row.get(3)?,
                timestamp: row.get(4)?,
            })
        })?;

        let mut logs = Vec::new();
        for log in logs_iter {
            logs.push(log?);
        }
        Ok(logs)
    }

    pub fn save_bandwidth_sample(
        &self,
        interface_id: &str,
        rx_sp: u64,
        tx_sp: u64,
        rx_bytes: u64,
        tx_bytes: u64,
    ) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        conn.execute(
            "INSERT INTO bandwidth_history (timestamp, rx_speed_bps, tx_speed_bps, total_rx_bytes, total_tx_bytes, interface_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            params![now, rx_sp as i64, tx_sp as i64, rx_bytes as i64, tx_bytes as i64, interface_id],
        )?;

        // Prune entries older than 24 hours
        let cutoff = now - 86400;
        let _ = conn.execute("DELETE FROM bandwidth_history WHERE timestamp < ?1;", params![cutoff]);

        Ok(())
    }

    pub fn get_bandwidth_history(
        &self,
        interface_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<crate::models::BandwidthSample>> {
        let conn = lock_or_recover(&self.conn);

        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<crate::models::BandwidthSample> {
            let ts: i64 = row.get(0)?;
            let rx_sp: i64 = row.get(1)?;
            let tx_sp: i64 = row.get(2)?;
            let rx_b: i64 = row.get(3)?;
            let tx_b: i64 = row.get(4)?;

            Ok(crate::models::BandwidthSample {
                timestamp: ts,
                rx_speed_bps: rx_sp as u64,
                tx_speed_bps: tx_sp as u64,
                total_rx_bytes: rx_b as u64,
                total_tx_bytes: tx_b as u64,
            })
        };

        let mut samples = Vec::new();
        if let Some(iface_id) = interface_id.filter(|id| !id.trim().is_empty() && *id != "all") {
            let mut stmt = conn.prepare(
                "SELECT timestamp, rx_speed_bps, tx_speed_bps, total_rx_bytes, total_tx_bytes
                 FROM bandwidth_history WHERE interface_id = ?1 ORDER BY id DESC LIMIT ?2;",
            )?;
            let rows = stmt.query_map(params![iface_id, limit as i64], map_row)?;
            for r in rows {
                samples.push(r?);
            }
        }

        if samples.is_empty() {
            let mut stmt = conn.prepare(
                "SELECT timestamp, rx_speed_bps, tx_speed_bps, total_rx_bytes, total_tx_bytes
                 FROM bandwidth_history WHERE interface_id = 'all' OR interface_id IS NULL ORDER BY id DESC LIMIT ?1;",
            )?;
            let rows = stmt.query_map(params![limit as i64], map_row)?;
            for r in rows {
                samples.push(r?);
            }
        }

        samples.reverse();
        Ok(samples)
    }

    pub fn prune_bandwidth_history(&self, older_than_seconds: i64) -> Result<usize> {
        let conn = lock_or_recover(&self.conn);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let cutoff = now - older_than_seconds;
        let deleted = conn.execute("DELETE FROM bandwidth_history WHERE timestamp < ?1;", params![cutoff])?;
        Ok(deleted)
    }

    pub fn get_db_stats(&self) -> Result<(u64, u64)> {
        let conn = lock_or_recover(&self.conn);
        let samples_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM bandwidth_history;", [], |r| r.get(0))
            .unwrap_or(0);
        let audit_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_logs;", [], |r| r.get(0))
            .unwrap_or(0);
        Ok((samples_count as u64, audit_count as u64))
    }

    pub fn create_online_backup(&self, dest_path: &str) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        conn.execute("VACUUM INTO ?1;", params![dest_path])?;
        Ok(())
    }

    pub fn get_peer_alert_states(&self) -> Result<std::collections::HashMap<String, bool>> {
        let conn = lock_or_recover(&self.conn);
        let mut stmt = conn.prepare("SELECT public_key, is_online FROM peer_alert_states;")?;
        let rows = stmt.query_map([], |row| {
            let pk: String = row.get(0)?;
            let is_online: i32 = row.get(1)?;
            Ok((pk, is_online != 0))
        })?;

        let mut states = std::collections::HashMap::new();
        for row in rows {
            let (pk, is_online) = row?;
            states.insert(pk, is_online);
        }
        Ok(states)
    }

    pub fn set_peer_alert_state(&self, public_key: &str, is_online: bool) -> Result<()> {
        let conn = lock_or_recover(&self.conn);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        conn.execute(
            "INSERT OR REPLACE INTO peer_alert_states (public_key, is_online, updated_at)
             VALUES (?1, ?2, ?3);",
            params![public_key, is_online as i32, now],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::DbStore;
    use crate::models::{PeerType, WgInterface, WgPeer};

    fn sample_interface(id: &str) -> WgInterface {
        WgInterface {
            id: id.to_string(),
            name: id.to_string(),
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            listen_port: 51820,
            address_pool: "10.8.0.1/24".to_string(),
            dns: "1.1.1.1".to_string(),
            post_up: String::new(),
            post_down: String::new(),
            webhook_url: None,
            webhook_token: None,
            has_webhook_token: false,
            gateway_endpoint: None,
            hub_subnets: None,
            mtu: Some(1420),
            mss_clamping: true,
            address_pool_v6: None,
            dns_v6: None,
            enabled: true,
            created_at: 100,
        }
    }

    fn sample_peer(id: &str, iface: &str, pubkey: &str) -> WgPeer {
        WgPeer {
            id: id.to_string(),
            interface_id: iface.to_string(),
            name: format!("Peer {}", id),
            peer_type: PeerType::Client,
            public_key: pubkey.to_string(),
            private_key: None,
            preshared_key: Some("psk_secret".to_string()),
            has_preshared_key: true,
            notifications_muted: false,
            allowed_ips: "10.8.0.2/32".to_string(),
            endpoint: None,
            persistent_keepalive: 25,
            enabled: true,
            notes: None,
            created_at: 100,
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
        }
    }

    #[test]
    fn peer_alert_states_round_trip() {
        let store = DbStore::in_memory().expect("in-memory DB should initialize");
        assert!(store.get_peer_alert_states().unwrap().is_empty());

        store.set_peer_alert_state("pk_alpha", false).unwrap();
        store.set_peer_alert_state("pk_beta", true).unwrap();

        let states = store.get_peer_alert_states().unwrap();
        assert_eq!(states.get("pk_alpha"), Some(&false));
        assert_eq!(states.get("pk_beta"), Some(&true));

        store.set_peer_alert_state("pk_alpha", true).unwrap();
        let updated = store.get_peer_alert_states().unwrap();
        assert_eq!(updated.get("pk_alpha"), Some(&true));
    }

    #[test]
    fn delete_peer_cleans_up_alert_state_and_mute_toggles() {
        let store = DbStore::in_memory().unwrap();
        let peer = sample_peer("p1", "wg0", "pk_1");
        store.save_peer(&peer).unwrap();
        store.set_peer_alert_state("pk_1", true).unwrap();
        store.set_peer_notifications_muted("p1", true).unwrap();

        let fetched = store.get_peer_by_id("p1").unwrap().unwrap();
        assert!(fetched.notifications_muted);
        assert!(fetched.has_preshared_key);

        store.delete_peer("p1").unwrap();
        assert!(store.get_peer_by_id("p1").unwrap().is_none());
        assert!(!store.get_peer_alert_states().unwrap().contains_key("pk_1"));
    }

    #[test]
    fn per_interface_bandwidth_history_and_apply_webhook_all() {
        let store = DbStore::in_memory().unwrap();
        let mut wg0 = sample_interface("wg0");
        wg0.webhook_token = Some("existing_tok".to_string());
        let wg1 = sample_interface("wg1");
        store.save_interface(&wg0).unwrap();
        store.save_interface(&wg1).unwrap();

        store.save_bandwidth_sample("wg0", 100, 200, 10, 20).unwrap();
        store.save_bandwidth_sample("wg1", 500, 600, 50, 60).unwrap();
        store.save_bandwidth_sample("all", 600, 800, 60, 80).unwrap();

        let wg0_hist = store.get_bandwidth_history(Some("wg0"), 10).unwrap();
        assert_eq!(wg0_hist.len(), 1);
        assert_eq!(wg0_hist[0].rx_speed_bps, 100);

        let wg1_hist = store.get_bandwidth_history(Some("wg1"), 10).unwrap();
        assert_eq!(wg1_hist.len(), 1);
        assert_eq!(wg1_hist[0].rx_speed_bps, 500);

        // Fallback to "all" when an interface has no samples yet
        let wg2_hist = store.get_bandwidth_history(Some("wg2"), 10).unwrap();
        assert_eq!(wg2_hist.len(), 1);
        assert_eq!(wg2_hist[0].rx_speed_bps, 600);

        // Preserves existing token when empty token passed and clear_token=false
        store
            .apply_webhook_to_all_interfaces(Some("https://ntfy.example/topic"), None, false)
            .unwrap();
        let wg0_after = store.get_interface_by_id("wg0").unwrap().unwrap();
        assert_eq!(wg0_after.webhook_url.as_deref(), Some("https://ntfy.example/topic"));
        assert_eq!(wg0_after.webhook_token.as_deref(), Some("existing_tok"));
        assert!(wg0_after.has_webhook_token);
    }

    #[test]
    fn create_online_backup_writes_valid_sqlite_file() {
        let store = DbStore::in_memory().unwrap();
        store.save_interface(&sample_interface("wg0")).unwrap();
        let backup_path = std::env::temp_dir().join(format!("wgui_test_backup_{}.db", rand::random::<u32>()));
        let backup_str = backup_path.to_string_lossy().to_string();

        store.create_online_backup(&backup_str).unwrap();
        let bytes = std::fs::read(&backup_path).unwrap();
        assert!(bytes.starts_with(b"SQLite format 3\0"));
        let _ = std::fs::remove_file(&backup_path);
    }
}
