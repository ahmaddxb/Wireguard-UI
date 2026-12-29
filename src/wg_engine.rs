use base64::{engine::general_purpose::STANDARD, Engine as _};
use qrcode::render::svg;
use qrcode::QrCode;
use std::io::Write;
use std::process::{Command, Stdio};

fn safe_fill_random_bytes(dest: &mut [u8]) {
    use std::fs::File;
    use std::io::Read;
    
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(dest).is_ok() {
            return;
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    
    let mut state = (now ^ 0xDEADBEEFCAFEBABE) as u64;
    for slot in dest.iter_mut() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *slot = (state >> 33) as u8;
    }
}

/// Generate WireGuard private/public keypair using native `wg genkey` and `wg pubkey`
pub fn generate_keypair() -> (String, String) {
    if let Ok(output) = Command::new("wg").arg("genkey").output() {
        if output.status.success() {
            let private_key = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if let Some(public_key) = derive_public_key(&private_key) {
                return (private_key, public_key);
            }
        }
    }

    // Fallback if `wg` CLI is not in PATH
    let mut private_bytes = [0u8; 32];
    safe_fill_random_bytes(&mut private_bytes);
    private_bytes[0] &= 248;
    private_bytes[31] &= 127;
    private_bytes[31] |= 64;
    let private_key = STANDARD.encode(private_bytes);
    let public_key = derive_public_key(&private_key).unwrap_or_else(|| STANDARD.encode([0u8; 32]));
    (private_key, public_key)
}

/// Derive WireGuard Public Key from Base64 Private Key using native `wg pubkey`
pub fn derive_public_key(private_key_b64: &str) -> Option<String> {
    let clean_priv = private_key_b64.trim();
    if clean_priv.is_empty() {
        return None;
    }

    if let Ok(mut child) = Command::new("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(clean_priv.as_bytes());
            let _ = stdin.write_all(b"\n");
        }
        if let Ok(output) = child.wait_with_output() {
            if output.status.success() {
                let pubkey = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !pubkey.is_empty() {
                    return Some(pubkey);
                }
            }
        }
    }

    None
}

/// Generate WireGuard Pre-Shared Key using native `wg genpsk`
pub fn generate_preshared_key() -> String {
    if let Ok(output) = Command::new("wg").arg("genpsk").output() {
        if output.status.success() {
            let psk = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !psk.is_empty() {
                return psk;
            }
        }
    }

    let mut psk_bytes = [0u8; 32];
    safe_fill_random_bytes(&mut psk_bytes);
    STANDARD.encode(psk_bytes)
}

/// Allocate next available IP in CIDR pool (e.g. 10.8.0.1/24 -> 10.8.0.2/32, 10.8.0.3/32)
pub fn allocate_next_ip(address_pool: &str, existing_ips: &[String]) -> String {
    let base_ip = address_pool
        .split('/')
        .next()
        .unwrap_or("10.8.0.1")
        .trim();
    let parts: Vec<&str> = base_ip.split('.').collect();

    if parts.len() == 4 {
        let prefix = format!("{}.{}.{}", parts[0], parts[1], parts[2]);
        let mut used_octets: Vec<u8> = Vec::new();

        // Extract used last octets from all comma-separated allowed_ips lists
        for ip_entry in existing_ips {
            for item in ip_entry.split(',') {
                let clean_item = item.trim();
                let ip_only = clean_item.split('/').next().unwrap_or("").trim();
                if ip_only.starts_with(&prefix) {
                    if let Some(last) = ip_only.split('.').last() {
                        if let Ok(octet) = last.parse::<u8>() {
                            used_octets.push(octet);
                        }
                    }
                }
            }
        }

        // Reserve .1 host
        used_octets.push(1);
        if let Ok(server_octet) = parts[3].parse::<u8>() {
            used_octets.push(server_octet);
        }

        for candidate in 2..254 {
            if !used_octets.contains(&candidate) {
                return format!("{}.{}/32", prefix, candidate);
            }
        }
    }

    // Fallback default
    format!("{}.{}/32", base_ip, rand::random::<u8>())
}

/// Allocate the next available IPv6 address from pool (e.g. fd00:90::1/64 -> fd00:90::2/128)
pub fn allocate_next_ipv6(pool_v6: &str, existing_ips: &[String]) -> String {
    let prefix = if let Some(slash_idx) = pool_v6.find('/') {
        &pool_v6[..slash_idx]
    } else {
        pool_v6
    };

    let base_prefix = if prefix.ends_with("::1") {
        &prefix[..prefix.len() - 1]
    } else if prefix.ends_with("::") {
        prefix
    } else if let Some(last_colon) = prefix.rfind(':') {
        &prefix[..=last_colon]
    } else {
        "fd00:90::"
    };

    let mut used_suffixes = Vec::new();
    for ip_str in existing_ips {
        for part in ip_str.split(',') {
            let part = part.trim();
            if part.contains(':') {
                let clean = part.split('/').next().unwrap_or(part);
                if let Some(suffix) = clean.strip_prefix(base_prefix) {
                    if let Ok(num) = u32::from_str_radix(suffix, 16) {
                        used_suffixes.push(num);
                    }
                }
            }
        }
    }

    used_suffixes.push(1); // Reserve ::1 for server

    for candidate in 2..65535 {
        if !used_suffixes.contains(&candidate) {
            return format!("{}{:x}/128", base_prefix, candidate);
        }
    }

    format!("{}2/128", base_prefix)
}

/// Generate WireGuard client configuration (.conf)
pub fn build_client_config(
    client_private_key: &str,
    client_ip: &str,
    server_public_key: &str,
    server_endpoint: &str,
    dns_servers: &str,
    preshared_key: Option<&str>,
    persistent_keepalive: u16,
    mtu: Option<u32>,
) -> String {
    let mut conf = String::new();
    conf.push_str("[Interface]\n");
    conf.push_str(&format!("PrivateKey = {}\n", client_private_key));
    conf.push_str(&format!("Address = {}\n", client_ip));

    if let Some(m) = mtu {
        if m > 0 && m != 1500 {
            conf.push_str(&format!("MTU = {}\n", m));
        }
    }

    if !dns_servers.trim().is_empty() {
        conf.push_str(&format!("DNS = {}\n", dns_servers));
    }

    conf.push_str("\n[Peer]\n");
    conf.push_str(&format!("PublicKey = {}\n", server_public_key));

    if let Some(psk) = preshared_key {
        if !psk.is_empty() {
            conf.push_str(&format!("PresharedKey = {}\n", psk));
        }
    }

    conf.push_str(&format!("Endpoint = {}\n", server_endpoint));
    conf.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");

    if persistent_keepalive > 0 {
        conf.push_str(&format!(
            "PersistentKeepalive = {}\n",
            persistent_keepalive
        ));
    }

    conf
}

/// Generate WireGuard server configuration (.conf)
pub fn build_server_config(
    iface: &crate::models::WgInterface,
    peers: &[crate::models::WgPeer],
) -> String {
    let mut conf = String::new();
    conf.push_str(&format!("# WireGuard Interface {} Managed by Wireguard-UI\n", iface.name));
    conf.push_str("[Interface]\n");
    conf.push_str(&format!("PrivateKey = {}\n", iface.private_key));

    let address_line = if let Some(ref v6) = iface.address_pool_v6 {
        if !v6.trim().is_empty() {
            format!("{}, {}", iface.address_pool, v6.trim())
        } else {
            iface.address_pool.clone()
        }
    } else {
        iface.address_pool.clone()
    };
    conf.push_str(&format!("Address = {}\n", address_line));
    conf.push_str(&format!("ListenPort = {}\n", iface.listen_port));

    if let Some(m) = iface.mtu {
        if m > 0 && m != 1500 {
            conf.push_str(&format!("MTU = {}\n", m));
        }
    }

    let mut post_up = iface.post_up.clone();
    let mut post_down = iface.post_down.clone();

    if iface.mss_clamping {
        let mss_rule_up = format!("iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o {} -j TCPMSS --clamp-mss-to-pmtu", iface.id);
        let mss_rule_down = format!("iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o {} -j TCPMSS --clamp-mss-to-pmtu", iface.id);
        if !post_up.contains("TCPMSS") {
            if !post_up.is_empty() { post_up.push_str("; "); }
            post_up.push_str(&mss_rule_up);
        }
        if !post_down.contains("TCPMSS") {
            if !post_down.is_empty() { post_down.push_str("; "); }
            post_down.push_str(&mss_rule_down);
        }
    }

    if !post_up.is_empty() {
        conf.push_str(&format!("PostUp = {}\n", post_up));
    }
    if !post_down.is_empty() {
        conf.push_str(&format!("PostDown = {}\n", post_down));
    }

    for peer in peers {
        if !peer.enabled {
            continue;
        }

        conf.push_str(&format!("\n# Peer: {} ({})\n", peer.name, peer.peer_type));
        conf.push_str("[Peer]\n");
        conf.push_str(&format!("PublicKey = {}\n", peer.public_key));

        if let Some(psk) = &peer.preshared_key {
            if !psk.is_empty() {
                conf.push_str(&format!("PresharedKey = {}\n", psk));
            }
        }

        conf.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips));

        if let Some(endpoint) = &peer.endpoint {
            if !endpoint.is_empty() {
                conf.push_str(&format!("Endpoint = {}\n", endpoint));
            }
        }

        if peer.persistent_keepalive > 0 {
            conf.push_str(&format!(
                "PersistentKeepalive = {}\n",
                peer.persistent_keepalive
            ));
        }
    }

    conf
}

pub fn get_remote_probe_command(next_ip: &str) -> String {
    format!(
        "command -v wg >/dev/null 2>&1 || {{ S=\"\"; [ \"$(id -u)\" -ne 0 ] && S=\"sudo\"; if command -v apt-get >/dev/null 2>&1; then $S apt-get update -qq && $S apt-get install -y -qq wireguard-tools; elif command -v apk >/dev/null 2>&1; then $S apk add --no-cache wireguard-tools; elif command -v dnf >/dev/null 2>&1; then $S dnf install -y wireguard-tools; elif command -v yum >/dev/null 2>&1; then $S yum install -y wireguard-tools; elif command -v pacman >/dev/null 2>&1; then $S pacman -Sy --noconfirm wireguard-tools; fi; }}; (umask 077 && mkdir -p /etc/wireguard && chmod 700 /etc/wireguard && ([ -s /etc/wireguard/private.key ] || wg genkey > /etc/wireguard/private.key) && wg pubkey < /etc/wireguard/private.key > /etc/wireguard/public.key && chmod 600 /etc/wireguard/*.key); PUB=$(cat /etc/wireguard/public.key 2>/dev/null); IP=$(curl -s --connect-timeout 3 https://api.ipify.org 2>/dev/null || curl -s --connect-timeout 3 https://ifconfig.me 2>/dev/null || wget -qO- --timeout=3 https://api.ipify.org 2>/dev/null || echo 'YOUR_PUBLIC_IP'); ROUTES=$(ip -o route | awk '$1 ~ /\\// && $1 !~ /^default|^169\\.254|^127\\./ {{print $1}}' | sort -u | head -n 3 | tr '\\n' ',' | sed 's/,$//'); echo -e \"\\n=== REMOTE HOST INFO ===\" && echo \"PUBLIC_KEY:  ${{PUB:-INSTALL_WIREGUARD_TOOLS}}\" && echo \"ENDPOINT:    ${{IP}}:51820\" && echo \"SUBNETS:     {}${{ROUTES:+,$ROUTES}}\"",
        next_ip
    )
}

pub fn get_hub_endpoint(iface: &crate::models::WgInterface) -> String {
    if let Some(ref ep) = iface.gateway_endpoint {
        if !ep.trim().is_empty() {
            return if ep.contains(':') {
                ep.trim().to_string()
            } else {
                format!("{}:{}", ep.trim(), iface.listen_port)
            };
        }
    }
    if let Ok(host) = std::env::var("SSH_HOST") {
        return format!("{}:{}", host, iface.listen_port);
    }
    format!("10.1.100.90:{}", iface.listen_port)
}

fn normalize_network_cidr(cidr: &str) -> String {
    let trimmed = cidr.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip_part.trim().parse::<std::net::IpAddr>(), prefix_part.trim().parse::<u32>()) {
            match ip {
                std::net::IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 { 0 } else { (!0u32) << (32 - prefix) };
                    let net = std::net::Ipv4Addr::from(u32::from(v4) & mask);
                    return format!("{}/{}", net, prefix);
                }
                std::net::IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 { 0 } else { (!0u128) << (128 - prefix) };
                    let net = std::net::Ipv6Addr::from(u128::from(v6) & mask);
                    return format!("{}/{}", net, prefix);
                }
                _ => {}
            }
        }
    }
    trimmed.to_string()
}

/// Derive a deterministic per-interface fwmark (e.g. wg0 -> 0x90, wg1 -> 0x91)
/// so NAT masquerading only matches traffic originating from that WireGuard interface.
pub fn interface_fwmark(interface_id: &str) -> String {
    if let Some(num_str) = interface_id.strip_prefix("wg") {
        if let Ok(idx) = num_str.parse::<u32>() {
            return format!("0x{:x}", 0x90 + (idx & 0xff));
        }
    }
    let mut hash: u32 = 0;
    for b in interface_id.bytes() {
        hash = hash.wrapping_mul(31).wrapping_add(b as u32);
    }
    format!("0x{:x}", 0xa0 + (hash % 0x5f))
}

pub fn default_post_up(wg_iface: &str, out_iface: &str, mark: &str, include_mss: bool) -> String {
    let mut parts = vec![
        format!("iptables -A FORWARD -i {} -j ACCEPT", wg_iface),
        format!("iptables -A FORWARD -o {} -j ACCEPT", wg_iface),
        format!("iptables -t mangle -A PREROUTING -i {} -j MARK --set-mark {}", wg_iface, mark),
        format!("iptables -t nat -A POSTROUTING -m mark --mark {} -o {} -j MASQUERADE", mark, out_iface),
    ];
    if include_mss {
        parts.push(format!(
            "iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o {} -j TCPMSS --clamp-mss-to-pmtu",
            wg_iface
        ));
    }
    parts.join("; ")
}

pub fn default_post_down(wg_iface: &str, out_iface: &str, mark: &str, include_mss: bool) -> String {
    let mut parts = vec![
        format!("iptables -D FORWARD -i {} -j ACCEPT", wg_iface),
        format!("iptables -D FORWARD -o {} -j ACCEPT", wg_iface),
        format!("iptables -t mangle -D PREROUTING -i {} -j MARK --set-mark {}", wg_iface, mark),
        format!("iptables -t nat -D POSTROUTING -m mark --mark {} -o {} -j MASQUERADE", mark, out_iface),
    ];
    if include_mss {
        parts.push(format!(
            "iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -o {} -j TCPMSS --clamp-mss-to-pmtu",
            wg_iface
        ));
    }
    parts.join("; ")
}

pub fn build_site_config(
    peer: &crate::models::WgPeer,
    iface: &crate::models::WgInterface,
) -> String {
    let hub_endpoint = get_hub_endpoint(iface);

    let peer_address: String = peer
        .allowed_ips
        .split(',')
        .map(|s| s.trim())
        .find(|s| s.ends_with("/32") || s.ends_with("/128"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            let first = peer.allowed_ips.split(',').next().unwrap_or("10.100.90.50/32").trim();
            if first.ends_with(".0/24") {
                first.replace(".0/24", ".1/32")
            } else if !first.contains('/') {
                format!("{}/32", first)
            } else {
                first.to_string()
            }
        });

    let mut allowed_ips_list: Vec<String> = vec![normalize_network_cidr(&iface.address_pool)];
    if let Some(ref v6) = iface.address_pool_v6 {
        if !v6.trim().is_empty() {
            allowed_ips_list.push(normalize_network_cidr(v6));
        }
    }
    if let Some(ref subnets) = iface.hub_subnets {
        for s in subnets.split(',') {
            let s_trim = s.trim();
            if !s_trim.is_empty() {
                let norm = normalize_network_cidr(s_trim);
                if !allowed_ips_list.contains(&norm) {
                    allowed_ips_list.push(norm);
                }
            }
        }
    }
    let hub_allowed_ips = allowed_ips_list.join(", ");

    let mut conf = String::new();
    conf.push_str(&format!("# WireGuard Site-to-Site Gateway Config: {}\n", peer.name));
    conf.push_str("# Save to /etc/wireguard/wg0.conf on Remote Gateway Host\n\n");
    conf.push_str("[Interface]\n");
    conf.push_str("# Remote Host Private Key:\n");
    conf.push_str("PrivateKey = <PASTE_REMOTE_PRIVATE_KEY_HERE_OR_AUTOGENERATED>\n");
    conf.push_str(&format!("Address = {}\n", peer_address));
    conf.push_str("ListenPort = 51820\n");

    if let Some(m) = iface.mtu {
        if m > 0 && m != 1500 {
            conf.push_str(&format!("MTU = {}\n", m));
        }
    }

    let remote_mark = interface_fwmark("wg0");
    conf.push_str(&format!(
        "PostUp = {}\n",
        default_post_up("wg0", "WGUI_IFACE", &remote_mark, false)
    ));
    conf.push_str(&format!(
        "PostDown = {}\n\n",
        default_post_down("wg0", "WGUI_IFACE", &remote_mark, false)
    ));
    conf.push_str("# Central WireGuard Hub Gateway Node\n");
    conf.push_str("[Peer]\n");
    conf.push_str(&format!("PublicKey = {}\n", iface.public_key));
    if let Some(ref psk) = peer.preshared_key {
        if !psk.trim().is_empty() {
            conf.push_str(&format!("PresharedKey = {}\n", psk.trim()));
        }
    }
    conf.push_str(&format!("Endpoint = {}\n", hub_endpoint));
    conf.push_str(&format!("AllowedIPs = {}\n", hub_allowed_ips));
    conf.push_str(&format!("PersistentKeepalive = {}\n", peer.persistent_keepalive));

    conf
}

fn is_ip_in_pool_v4(cidr: &str, pool: &str) -> bool {
    let parse_cidr = |s: &str| -> Option<(u32, u32)> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.is_empty() { return None; }
        let ip: std::net::Ipv4Addr = parts[0].parse().ok()?;
        let prefix: u32 = if parts.len() > 1 { parts[1].parse().ok()? } else { 32 };
        if prefix > 32 { return None; }
        let mask = if prefix == 0 { 0 } else { (!0u32) << (32 - prefix) };
        Some((u32::from(ip), mask))
    };

    if let (Some((ip, _)), Some((pool_ip, pool_mask))) = (parse_cidr(cidr), parse_cidr(pool)) {
        return (ip & pool_mask) == (pool_ip & pool_mask);
    }
    false
}

fn is_ip_in_pool_v6(cidr: &str, pool: &str) -> bool {
    let parse_cidr = |s: &str| -> Option<(u128, u128)> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.is_empty() { return None; }
        let ip: std::net::Ipv6Addr = parts[0].parse().ok()?;
        let prefix: u32 = if parts.len() > 1 { parts[1].parse().ok()? } else { 128 };
        if prefix > 128 { return None; }
        let mask = if prefix == 0 { 0 } else { (!0u128) << (128 - prefix) };
        Some((u128::from(ip), mask))
    };

    if let (Some((ip, _)), Some((pool_ip, pool_mask))) = (parse_cidr(cidr), parse_cidr(pool)) {
        return (ip & pool_mask) == (pool_ip & pool_mask);
    }
    false
}

fn is_covered_by_interface_pool_v4(cidr: &str, pool_str: &str) -> bool {
    let is_host = cidr.ends_with("/32") || !cidr.contains('/');
    if !is_host {
        return false;
    }
    for pool in pool_str.split(',') {
        if is_ip_in_pool_v4(cidr, pool.trim()) {
            return true;
        }
    }
    false
}

fn is_covered_by_interface_pool_v6(cidr: &str, pool_opt: Option<&str>) -> bool {
    let is_host = cidr.ends_with("/128") || !cidr.contains('/');
    if !is_host {
        return false;
    }
    if let Some(pool_str) = pool_opt {
        for pool in pool_str.split(',') {
            if is_ip_in_pool_v6(cidr, pool.trim()) {
                return true;
            }
        }
    }
    false
}

pub fn build_route_sync_script(iface: &crate::models::WgInterface, peers: &[crate::models::WgPeer]) -> String {
    let safe_iface = match crate::validation::validate_interface_id(&iface.id) {
        Ok(id) => id,
        Err(_) => return String::new(),
    };
    let mut ipv4_routes: Vec<String> = Vec::new();
    let mut ipv6_routes: Vec<String> = Vec::new();

    for peer in peers {
        if !peer.enabled {
            continue;
        }
        for cidr_raw in peer.allowed_ips.split(',') {
            let Ok(cidr_norm) = crate::validation::validate_single_cidr(cidr_raw) else {
                continue;
            };
            let cidr = cidr_norm.as_str();
            // CRITICAL: Protect default gateway / host connectivity
            if cidr == "0.0.0.0/0" || cidr == "::/0" || cidr.eq_ignore_ascii_case("default") {
                continue;
            }
            if cidr.contains(':') {
                // If it's a /128 client IP already covered by the interface connected IPv6 pool, skip adding redundant host route
                if is_covered_by_interface_pool_v6(cidr, iface.address_pool_v6.as_deref()) {
                    continue;
                }
                if !ipv6_routes.contains(&cidr_norm) {
                    ipv6_routes.push(cidr_norm);
                }
            } else if cidr.contains('.') {
                // If it's a /32 client IP already covered by the interface connected IPv4 pool, skip adding redundant host route
                if is_covered_by_interface_pool_v4(cidr, &iface.address_pool) {
                    continue;
                }
                if !ipv4_routes.contains(&cidr_norm) {
                    ipv4_routes.push(cidr_norm);
                }
            }
        }
    }

    let mut script = String::new();
    // 1. Add / update all desired IPv4 routes
    for r in &ipv4_routes {
        script.push_str(&format!("ip -4 route replace {} dev {} 2>/dev/null || true\n", r, safe_iface));
    }
    // 2. Add / update all desired IPv6 routes
    for r in &ipv6_routes {
        script.push_str(&format!("ip -6 route replace {} dev {} 2>/dev/null || true\n", r, safe_iface));
    }

    // 3. Remove stale IPv4 routes (ignoring kernel-assigned interface addresses/subnets)
    let v4_list = ipv4_routes.join(" ");
    script.push_str(&format!(
        "for cur in $(ip -4 route show dev {} 2>/dev/null | awk '$0 !~ /proto kernel/ {{print $1}}'); do\n\
         found=0\n\
         for wanted in __NONE__ {}; do\n\
           if [ \"$cur\" = \"$wanted\" ] || [ \"${{cur}}/32\" = \"$wanted\" ]; then found=1; break; fi\n\
         done\n\
         if [ \"$found\" -eq 0 ]; then\n\
           ip -4 route del \"$cur\" dev {} 2>/dev/null || true\n\
         fi\n\
       done\n",
        safe_iface, v4_list, safe_iface
    ));

    // 4. Remove stale IPv6 routes (ignoring kernel-assigned link-local/subnets)
    let v6_list = ipv6_routes.join(" ");
    script.push_str(&format!(
        "for cur in $(ip -6 route show dev {} 2>/dev/null | awk '$0 !~ /proto kernel/ {{print $1}}'); do\n\
         found=0\n\
         for wanted in __NONE__ {}; do\n\
           if [ \"$cur\" = \"$wanted\" ] || [ \"${{cur}}/128\" = \"$wanted\" ]; then found=1; break; fi\n\
         done\n\
         if [ \"$found\" -eq 0 ]; then\n\
           ip -6 route del \"$cur\" dev {} 2>/dev/null || true\n\
         fi\n\
       done\n",
        safe_iface, v6_list, safe_iface
    ));

    script
}

pub fn apply_wireguard_config(
    iface: &crate::models::WgInterface,
    peers: &[crate::models::WgPeer],
    force_restart: bool,
) -> Result<String, String> {
    let safe_id = crate::validation::validate_interface_id(&iface.id)?;
    let conf = build_server_config(iface, peers);
    let route_script = build_route_sync_script(iface, peers);

    let conf_path = format!("/etc/wireguard/{}.conf", safe_id);
    if let Err(e) = std::fs::write(&conf_path, &conf) {
        tracing::warn!("Could not write {}: {}", conf_path, e);
    } else {
        tracing::info!("Updated {}", conf_path);
    }

    let sync_body = if force_restart {
        format!(
            "wg-quick down {0} 2>/dev/null || true\nwg-quick up {0}\nSYNC_RC=$?\nif [ \"$SYNC_RC\" -ne 0 ]; then exit \"$SYNC_RC\"; fi\n{1}",
            safe_id, route_script
        )
    } else {
        format!(
            "if ip link show dev {0} >/dev/null 2>&1; then\n  wg-quick strip {0} > /tmp/{0}_strip.conf && wg syncconf {0} /tmp/{0}_strip.conf\nelse\n  wg-quick up {0}\nfi\nSYNC_RC=$?\nif [ \"$SYNC_RC\" -ne 0 ]; then exit \"$SYNC_RC\"; fi\n{1}",
            safe_id, route_script
        )
    };

    let output = if is_ssh_sync_enabled() {
        let ssh_target = get_ssh_target();
        let proxmox_cmd = format!(
            "cat << 'EOF' > /etc/wireguard/{0}.conf\n{1}\nEOF\n{2}",
            safe_id, conf, sync_body
        );
        std::process::Command::new("ssh")
            .args(ssh_cmd_args(&ssh_target, &proxmox_cmd))
            .output()
            .map_err(|e| format!("Failed to execute SSH sync to {}: {}", ssh_target, e))?
    } else {
        std::process::Command::new("sh")
            .args(["-c", &sync_body])
            .output()
            .map_err(|e| format!("Failed to execute local sync for {}: {}", safe_id, e))?
    };

    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|l| !l.contains("ControlSocket") || !l.contains("disabling multiplexing"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string();

    if !output.status.success() {
        let detail = if !stderr_str.is_empty() {
            stderr_str
        } else if !stdout_str.is_empty() {
            stdout_str
        } else {
            format!("exit status {}", output.status)
        };
        tracing::warn!("WireGuard sync failed for {}: {}", safe_id, detail);
        return Err(detail);
    }

    tracing::info!(
        "WireGuard sync for {} succeeded (stdout: {}, stderr: {})",
        safe_id,
        stdout_str,
        stderr_str
    );
    Ok(stdout_str)
}

pub fn detect_hub_subnets() -> Vec<String> {
    let route_cmd = "ip -o route | awk '$1 ~ /\\// && $1 !~ /^default|^169\\.254|^127\\.|^172\\.(1[6-9]|2[0-9]|3[0-1])\\./ && $0 !~ /dev docker0|dev br-/ {print $1}'";
    let output = if is_ssh_sync_enabled() {
        let target = get_ssh_target();
        std::process::Command::new("ssh")
            .args(ssh_cmd_args(&target, route_cmd))
            .output()
    } else {
        std::process::Command::new("sh")
            .arg("-c")
            .arg(route_cmd)
            .output()
    };

    let mut subnets = Vec::new();
    if let Ok(out) = output {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let item = line.trim();
                if !item.is_empty() && item.contains('/') && !subnets.contains(&item.to_string()) {
                    subnets.push(item.to_string());
                }
            }
        }
    }
    subnets
}

pub fn is_ssh_sync_enabled() -> bool {
    if let Ok(v) = std::env::var("ENABLE_SSH_SYNC") {
        return matches!(v.to_lowercase().trim(), "true" | "1" | "yes" | "enabled");
    }
    std::env::var("SSH_HOST").is_ok()
}

pub fn get_ssh_target() -> String {
    let user = std::env::var("SSH_USER").unwrap_or_else(|_| "root".into());
    let host = std::env::var("SSH_HOST").unwrap_or_else(|_| "192.168.1.101".into());
    format!("{}@{}", user, host)
}

/// Standardized OpenSSH multiplexing arguments (ControlMaster / ControlPersist)
/// Enables sub-10ms SSH command execution over persistent UNIX control socket.
pub fn ssh_cmd_args(target: &str, remote_cmd: &str) -> Vec<String> {
    vec![
        "-o".into(), "StrictHostKeyChecking=no".into(),
        "-o".into(), "ControlMaster=auto".into(),
        "-o".into(), "ControlPath=/tmp/ssh_mux_%h_%p_%r".into(),
        "-o".into(), "ControlPersist=10m".into(),
        "-o".into(), "ConnectTimeout=3".into(),
        target.to_string(),
        remote_cmd.to_string(),
    ]
}

/// Generate SVG Data URI for QR Code scanning
pub fn generate_qr_svg_data_uri(content: &str) -> Result<String, String> {
    let code = QrCode::new(content.as_bytes()).map_err(|e| format!("QR Code Error: {}", e))?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(300, 300)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();

    let encoded_svg = STANDARD.encode(image.as_bytes());
    Ok(format!("data:image/svg+xml;base64,{}", encoded_svg))
}

pub struct ParsedWgConf {
    pub interface: crate::models::WgInterface,
    pub peers: Vec<crate::models::WgPeer>,
}

/// Parse an existing /etc/wireguard/wg0.conf file into interface and peer models
pub fn parse_existing_wg_conf(conf_str: &str) -> Option<ParsedWgConf> {
    let mut priv_key = String::new();
    let mut address_pool = "10.100.90.2/24".to_string();
    let mut listen_port: u16 = 51821;
    let mut post_up = String::new();
    let mut post_down = String::new();
    let mut dns = "1.1.1.1, 8.8.8.8".to_string();

    let mut peers = Vec::new();
    let mut in_interface = false;
    let mut in_peer = false;
    let mut current_comment = String::new();

    let mut peer_pubkey = String::new();
    let mut peer_psk = Option::<String>::None;
    let mut peer_allowed_ips = String::new();
    let mut peer_endpoint = Option::<String>::None;
    let mut peer_keepalive: u16 = 25;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    for line in conf_str.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with('#') {
            let comment_text = trimmed.trim_start_matches('#').trim();
            if !comment_text.is_empty() && !comment_text.starts_with("WireGuard") {
                current_comment = comment_text.to_string();
            }
            continue;
        }

        if trimmed.eq_ignore_ascii_case("[Interface]") {
            in_interface = true;
            in_peer = false;
            continue;
        }

        if trimmed.eq_ignore_ascii_case("[Peer]") {
            if in_peer && !peer_pubkey.is_empty() {
                // Save previous peer
                let name = if !current_comment.is_empty() {
                    let n = current_comment.clone();
                    current_comment.clear();
                    n
                } else {
                    format!("Peer-{}", &peer_pubkey[..6.min(peer_pubkey.len())])
                };

                let p_type = if peer_endpoint.is_some() || peer_allowed_ips.contains("/24") || peer_allowed_ips.contains("/22") {
                    crate::models::PeerType::SiteToSite
                } else {
                    crate::models::PeerType::Client
                };

                let has_psk = peer_psk.as_deref().map_or(false, |s| !s.trim().is_empty());
                peers.push(crate::models::WgPeer {
                    id: format!("peer-{}", rand::random::<u32>()),
                    interface_id: "wg0".to_string(),
                    name,
                    peer_type: p_type,
                    public_key: peer_pubkey.clone(),
                    private_key: None,
                    preshared_key: peer_psk.clone(),
                    has_preshared_key: has_psk,
                    notifications_muted: false,
                    allowed_ips: peer_allowed_ips.clone(),
                    endpoint: peer_endpoint.clone(),
                    persistent_keepalive: peer_keepalive,
                    enabled: true,
                    notes: None,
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
                });
            }

            in_interface = false;
            in_peer = true;
            peer_pubkey.clear();
            peer_psk = None;
            peer_allowed_ips.clear();
            peer_endpoint = None;
            peer_keepalive = 25;
            continue;
        }

        if let Some((key, val)) = trimmed.split_once('=') {
            let key = key.trim();
            let val = val.trim();

            if in_interface {
                match key.to_lowercase().as_str() {
                    "privatekey" => priv_key = val.to_string(),
                    "address" => address_pool = val.to_string(),
                    "listenport" => listen_port = val.parse().unwrap_or(51821),
                    "dns" => dns = val.to_string(),
                    "postup" => post_up = val.to_string(),
                    "postdown" => post_down = val.to_string(),
                    _ => {}
                }
            } else if in_peer {
                match key.to_lowercase().as_str() {
                    "publickey" => peer_pubkey = val.to_string(),
                    "presharedkey" => peer_psk = Some(val.to_string()),
                    "allowedips" => peer_allowed_ips = val.to_string(),
                    "endpoint" => peer_endpoint = Some(val.to_string()),
                    "persistentkeepalive" => peer_keepalive = val.parse().unwrap_or(25),
                    _ => {}
                }
            }
        }
    }

    if in_peer && !peer_pubkey.is_empty() {
        let name = if !current_comment.is_empty() {
            current_comment
        } else {
            format!("Peer-{}", &peer_pubkey[..6.min(peer_pubkey.len())])
        };

        let p_type = if peer_endpoint.is_some() || peer_allowed_ips.contains("/24") || peer_allowed_ips.contains("/22") {
            crate::models::PeerType::SiteToSite
        } else {
            crate::models::PeerType::Client
        };

        let has_psk = peer_psk.as_deref().map_or(false, |s| !s.trim().is_empty());
        peers.push(crate::models::WgPeer {
            id: format!("peer-{}", rand::random::<u32>()),
            interface_id: "wg0".to_string(),
            name,
            peer_type: p_type,
            public_key: peer_pubkey,
            private_key: None,
            preshared_key: peer_psk,
            has_preshared_key: has_psk,
            notifications_muted: false,
            allowed_ips: peer_allowed_ips,
            endpoint: peer_endpoint,
            persistent_keepalive: peer_keepalive,
            enabled: true,
            notes: None,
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
        });
    }

    if priv_key.is_empty() {
        return None;
    }

    let pub_key = derive_public_key(&priv_key).unwrap_or_else(|| generate_keypair().1);

    let iface = crate::models::WgInterface {
        id: "wg0".to_string(),
        name: "wg0".to_string(),
        private_key: priv_key,
        public_key: pub_key,
        listen_port,
        address_pool,
        dns,
        post_up,
        post_down,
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
        created_at: now,
    };

    Some(ParsedWgConf { interface: iface, peers })
}

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

fn lock_or_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

static PREV_STATS: Mutex<Option<HashMap<String, (u64, u64, std::time::Instant)>>> = Mutex::new(None);
static PING_CACHE: Mutex<Option<HashMap<String, (Option<u32>, std::time::Instant)>>> = Mutex::new(None);
static LIVE_STATS_CACHE: Mutex<Option<HashMap<String, LivePeerStat>>> = Mutex::new(None);

#[derive(Clone, Debug)]
pub struct LivePeerStat {
    pub interface_id: String,
    #[allow(dead_code)]
    pub public_key: String,
    pub endpoint: Option<String>,
    pub last_handshake: Option<i64>,
    pub bytes_rcvd: u64,
    pub bytes_sent: u64,
    pub rx_speed_bps: u64,
    pub tx_speed_bps: u64,
    pub ping_latency_ms: Option<u32>,
}

fn extract_primary_ip(ip_subnet: &str) -> Option<String> {
    let raw_ip = ip_subnet.split(',').next()?.trim();
    let clean_ip = raw_ip.split('/').next()?.trim();
    if clean_ip.is_empty() {
        return None;
    }
    clean_ip.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

fn get_cached_ping(ip_subnet: &str) -> Option<u32> {
    let clean_ip = extract_primary_ip(ip_subnet)?;
    let now = std::time::Instant::now();
    let guard = lock_or_recover(&PING_CACHE);
    if let Some(ref cache) = *guard {
        if let Some((cached_val, cached_time)) = cache.get(&clean_ip) {
            if now.duration_since(*cached_time).as_secs() < 60 {
                return *cached_val;
            }
        }
    }
    None
}

fn parse_ping_rtt_ms(out_str: &str) -> Option<u32> {
    if let Some(pos) = out_str.find("time=") {
        let after = &out_str[pos + 5..];
        let num_str = after.split_whitespace().next()?;
        num_str
            .trim_end_matches("ms")
            .parse::<f64>()
            .ok()
            .map(|ms| ms.round() as u32)
    } else if let Some(pos) = out_str.find("rtt min/avg/max") {
        let after = &out_str[pos..];
        if let Some(eq_pos) = after.find('=') {
            let values = &after[eq_pos + 1..];
            let parts: Vec<&str> = values.trim().split('/').collect();
            if parts.len() >= 2 {
                parts[1]
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .map(|avg| avg.round() as u32)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    }
}

async fn ping_ip_async(clean_ip: String) -> Option<u32> {
    let validated_ip = clean_ip.parse::<std::net::IpAddr>().ok()?.to_string();
    let is_ssh = is_ssh_sync_enabled();
    let ssh_target = get_ssh_target();

    let output = if is_ssh {
        tokio::process::Command::new("ssh")
            .args(ssh_cmd_args(&ssh_target, &format!("ping -c 1 -W 1 {}", validated_ip)))
            .output()
            .await
            .ok()?
    } else {
        tokio::process::Command::new("ping")
            .args(["-c", "1", "-W", "1", &validated_ip])
            .output()
            .await
            .ok()?
    };

    let result = if !output.status.success() {
        None
    } else {
        let out_str = String::from_utf8_lossy(&output.stdout);
        parse_ping_rtt_ms(&out_str)
    };

    let now = std::time::Instant::now();
    let mut guard = lock_or_recover(&PING_CACHE);
    let cache = guard.get_or_insert_with(HashMap::new);
    cache.insert(validated_ip, (result, now));
    result
}

/// Instant retrieval of live WireGuard statistics directly from in-memory cache (0ms latency).
/// If cache is empty upon startup, automatically triggers a synchronous refresh.
pub fn fetch_live_wireguard_stats() -> HashMap<String, LivePeerStat> {
    {
        let guard = lock_or_recover(&LIVE_STATS_CACHE);
        if let Some(ref cached) = *guard {
            return cached.clone();
        }
    }
    refresh_live_wireguard_stats()
}

/// Query live WireGuard transfer stats, calculate real-time speeds (B/s), and update memory cache.
/// On poll failure, preserves the previous cache rather than returning false offline stats.
pub fn refresh_live_wireguard_stats() -> HashMap<String, LivePeerStat> {
    match refresh_live_wireguard_stats_checked() {
        Ok(stats) => stats,
        Err(err) => {
            tracing::warn!("Live WireGuard stats refresh failed: {}", err);
            let guard = lock_or_recover(&LIVE_STATS_CACHE);
            if let Some(ref cached) = *guard {
                return cached.clone();
            }
            HashMap::new()
        }
    }
}

/// Checked query of live WireGuard transfer stats via SSH (when enabled) or local `wg`.
/// Never falls back to local `wg` when `ENABLE_SSH_SYNC=true` to preserve strict host isolation.
pub fn refresh_live_wireguard_stats_checked() -> Result<HashMap<String, LivePeerStat>, String> {
    let mut results = HashMap::new();

    let output = if is_ssh_sync_enabled() {
        let ssh_target = get_ssh_target();
        std::process::Command::new("ssh")
            .args(ssh_cmd_args(&ssh_target, "wg show all dump"))
            .output()
            .map_err(|e| format!("SSH wg show all dump spawn error: {}", e))?
    } else {
        std::process::Command::new("wg")
            .args(["show", "all", "dump"])
            .output()
            .map_err(|e| format!("Local wg show all dump spawn error: {}", e))?
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "wg show all dump failed (status: {}): {}",
            output.status, stderr
        ));
    }

    let conf_str = String::from_utf8_lossy(&output.stdout).to_string();
    if conf_str.trim().is_empty() {
        return Err("wg show all dump returned empty output".to_string());
    }

    let now_instant = std::time::Instant::now();
    let mut prev_map_guard = lock_or_recover(&PREV_STATS);
    let prev_map = prev_map_guard.get_or_insert_with(HashMap::new);

    for line in conf_str.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        let (iface_id, pubkey, endpoint, allowed_ips, hs_ts, rx, tx) = if parts.len() >= 9 {
            // "wg show all dump" format (interface prefix)
            let iface_id = parts[0].to_string();
            let pubkey = parts[1].to_string();
            let endpoint = if parts[3] != "(none)" && !parts[3].is_empty() { Some(parts[3].to_string()) } else { None };
            let allowed_ips = parts[4].to_string();
            let hs_ts: i64 = parts[5].parse().unwrap_or(0);
            let rx: u64 = parts[6].parse().unwrap_or(0);
            let tx: u64 = parts[7].parse().unwrap_or(0);
            (iface_id, pubkey, endpoint, allowed_ips, hs_ts, rx, tx)
        } else if parts.len() >= 8 {
            // "wg show <iface> dump" format (no interface prefix)
            let pubkey = parts[0].to_string();
            let endpoint = if parts[2] != "(none)" && !parts[2].is_empty() { Some(parts[2].to_string()) } else { None };
            let allowed_ips = parts[3].to_string();
            let hs_ts: i64 = parts[4].parse().unwrap_or(0);
            let rx: u64 = parts[5].parse().unwrap_or(0);
            let tx: u64 = parts[6].parse().unwrap_or(0);
            ("wg0".to_string(), pubkey, endpoint, allowed_ips, hs_ts, rx, tx)
        } else {
            continue;
        };

        let last_handshake = if hs_ts > 0 { Some(hs_ts) } else { None };
        // Non-blocking read from PING_CACHE; active peers are pinged concurrently in the background ping loop.
        let ping_latency_ms = if last_handshake.is_some() {
            get_cached_ping(&allowed_ips)
        } else {
            None
        };

        let (rx_speed, tx_speed) = if let Some((prev_rx, prev_tx, prev_inst)) = prev_map.get(&pubkey) {
            let elapsed_secs = now_instant.duration_since(*prev_inst).as_secs_f64();
            if elapsed_secs > 0.1 && rx >= *prev_rx && tx >= *prev_tx {
                let rx_sp = ((rx - prev_rx) as f64 / elapsed_secs) as u64;
                let tx_sp = ((tx - prev_tx) as f64 / elapsed_secs) as u64;
                (rx_sp, tx_sp)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };

        prev_map.insert(pubkey.clone(), (rx, tx, now_instant));

        results.insert(pubkey.clone(), LivePeerStat {
            interface_id: iface_id,
            public_key: pubkey,
            endpoint,
            last_handshake,
            bytes_rcvd: rx,
            bytes_sent: tx,
            rx_speed_bps: rx_speed,
            tx_speed_bps: tx_speed,
            ping_latency_ms,
        });
    }

    // Save snapshot to memory cache
    {
        let mut guard = lock_or_recover(&LIVE_STATS_CACHE);
        *guard = Some(results.clone());
    }

    Ok(results)
}

/// Start high-performance asynchronous background telemetry loop (2s poll, 15s parallel active ping, 60s bandwidth sample)
pub fn start_background_telemetry_loop(
    store: crate::store::DbStore,
    events_tx: tokio::sync::broadcast::Sender<String>,
) {
    PROCESS_START.get_or_init(std::time::Instant::now);

    // Parallel active-only ICMP ping worker (runs every 15s without stalling the 2s telemetry loop)
    let ping_store = store.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(15));
        loop {
            ping_interval.tick().await;
            let live_stats = {
                let guard = lock_or_recover(&LIVE_STATS_CACHE);
                guard.clone().unwrap_or_default()
            };
            let peers = ping_store.get_peers().unwrap_or_default();
            let now_sec = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;

            let mut target_ips: HashSet<String> = HashSet::new();
            for peer in peers {
                if !peer.enabled {
                    continue;
                }
                if let Some(stat) = live_stats.get(&peer.public_key) {
                    let is_active = stat
                        .last_handshake
                        .map_or(false, |ts| (now_sec - ts) < HANDSHAKE_ONLINE_TTL_SECS);
                    if is_active {
                        if let Some(ip) = extract_primary_ip(&peer.allowed_ips) {
                            target_ips.insert(ip);
                        }
                    }
                }
            }

            let mut handles = Vec::with_capacity(target_ips.len());
            for ip in target_ips {
                handles.push(tokio::spawn(async move {
                    let _ = ping_ip_async(ip).await;
                }));
            }
            for handle in handles {
                let _ = handle.await;
            }
        }
    });

    tokio::spawn(async move {
        // Initial warmup
        let _ = tokio::task::spawn_blocking(refresh_live_wireguard_stats_checked).await;

        let mut poll_interval = tokio::time::interval(std::time::Duration::from_secs(2));
        let mut sample_counter: u32 = 0;

        loop {
            poll_interval.tick().await;

            // 1. Refresh live telemetry in background thread without blocking async I/O
            let poll_res = tokio::task::spawn_blocking(refresh_live_wireguard_stats_checked)
                .await
                .unwrap_or_else(|e| Err(format!("Telemetry task join error: {}", e)));

            match poll_res {
                Ok(live_stats) => {
                    let interfaces = store.get_interfaces().unwrap_or_default();
                    let mut all_peers = store.get_peers().unwrap_or_default();

                    for peer in all_peers.iter_mut() {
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

                    // 2. Continuous online/offline transition checking and webhook alerts per interface
                    let mut overviews: Vec<crate::models::InterfaceOverview> = Vec::with_capacity(interfaces.len());
                    for iface in &interfaces {
                        let iface_peers: Vec<crate::models::WgPeer> = all_peers
                            .iter()
                            .filter(|p| p.interface_id == iface.id)
                            .cloned()
                            .collect();

                        check_peer_transitions_and_notify(
                            &store,
                            &iface_peers,
                            iface.webhook_url.as_deref(),
                            iface.webhook_token.as_deref(),
                        );

                        let total_clients = iface_peers
                            .iter()
                            .filter(|p| p.peer_type == crate::models::PeerType::Client)
                            .count();
                        let active_clients = iface_peers
                            .iter()
                            .filter(|p| p.peer_type == crate::models::PeerType::Client && p.enabled)
                            .count();
                        let total_site_tunnels = iface_peers
                            .iter()
                            .filter(|p| p.peer_type == crate::models::PeerType::SiteToSite)
                            .count();
                        let active_site_tunnels = iface_peers
                            .iter()
                            .filter(|p| p.peer_type == crate::models::PeerType::SiteToSite && p.enabled)
                            .count();

                        overviews.push(crate::models::InterfaceOverview {
                            interface: iface.clone(),
                            total_clients,
                            active_clients,
                            total_site_tunnels,
                            active_site_tunnels,
                            total_bytes_rcvd: iface_peers.iter().map(|p| p.bytes_rcvd).sum(),
                            total_bytes_sent: iface_peers.iter().map(|p| p.bytes_sent).sum(),
                            total_rx_speed_bps: iface_peers.iter().map(|p| p.rx_speed_bps).sum(),
                            total_tx_speed_bps: iface_peers.iter().map(|p| p.tx_speed_bps).sum(),
                        });
                    }

                    // Broadcast live snapshot to any active SSE clients
                    if events_tx.receiver_count() > 0 {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs() as i64;
                        let payload = serde_json::json!({
                            "type": "telemetry",
                            "timestamp": now_sec,
                            "peers": &all_peers,
                            "overviews": &overviews,
                        });
                        if let Ok(json_str) = serde_json::to_string(&payload) {
                            let _ = events_tx.send(json_str);
                        }
                    }

                    // 3. Every 60 seconds (30 ticks), record per-interface + aggregate bandwidth samples
                    sample_counter += 1;
                    if sample_counter >= 30 {
                        sample_counter = 0;
                        let mut agg_rx_bps: u64 = 0;
                        let mut agg_tx_bps: u64 = 0;
                        let mut agg_rx: u64 = 0;
                        let mut agg_tx: u64 = 0;

                        for ov in &overviews {
                            agg_rx_bps = agg_rx_bps.saturating_add(ov.total_rx_speed_bps);
                            agg_tx_bps = agg_tx_bps.saturating_add(ov.total_tx_speed_bps);
                            agg_rx = agg_rx.saturating_add(ov.total_bytes_rcvd);
                            agg_tx = agg_tx.saturating_add(ov.total_bytes_sent);
                            let _ = store.save_bandwidth_sample(
                                &ov.interface.id,
                                ov.total_rx_speed_bps,
                                ov.total_tx_speed_bps,
                                ov.total_bytes_rcvd,
                                ov.total_bytes_sent,
                            );
                        }
                        let _ = store.save_bandwidth_sample("all", agg_rx_bps, agg_tx_bps, agg_rx, agg_tx);
                    }
                }
                Err(err) => {
                    tracing::warn!("Skipping transition check due to WireGuard poll failure: {}", err);
                }
            }
        }
    });
}

const HANDSHAKE_ONLINE_TTL_SECS: i64 = 180;
const OFFLINE_CONFIRM_POLLS: u32 = 5;
const STARTUP_OFFLINE_GRACE_SECS: u64 = 60;

static PEER_ONLINE_STATES: Mutex<Option<HashMap<String, bool>>> = Mutex::new(None);
static OFFLINE_STREAKS: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);
static PROCESS_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[derive(Debug, PartialEq, Eq)]
enum PeerAlertEvent {
    None,
    Initialized(bool),
    WentOffline,
    CameOnline,
}

fn evaluate_peer_transition(
    prev_state: Option<bool>,
    offline_streak: &mut u32,
    is_online: bool,
    allow_offline_alerts: bool,
) -> PeerAlertEvent {
    match (prev_state, is_online) {
        (None, online) => {
            *offline_streak = 0;
            PeerAlertEvent::Initialized(online)
        }
        (Some(true), true) => {
            *offline_streak = 0;
            PeerAlertEvent::None
        }
        (Some(true), false) => {
            if !allow_offline_alerts {
                *offline_streak = 0;
                PeerAlertEvent::None
            } else {
                *offline_streak += 1;
                if *offline_streak >= OFFLINE_CONFIRM_POLLS {
                    *offline_streak = 0;
                    PeerAlertEvent::WentOffline
                } else {
                    PeerAlertEvent::None
                }
            }
        }
        (Some(false), true) => {
            *offline_streak = 0;
            PeerAlertEvent::CameOnline
        }
        (Some(false), false) => {
            *offline_streak = 0;
            PeerAlertEvent::None
        }
    }
}

pub fn check_peer_transitions_and_notify(
    store: &crate::store::DbStore,
    peers: &[crate::models::WgPeer],
    webhook_url: Option<&str>,
    webhook_token: Option<&str>,
) {
    let url_opt = webhook_url.map(|s| s.to_string()).or_else(|| std::env::var("WEBHOOK_URL").ok());
    let url = match url_opt {
        Some(u) if !u.trim().is_empty() => u.trim().to_string(),
        _ => return,
    };

    let allow_offline_alerts = PROCESS_START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
        >= STARTUP_OFFLINE_GRACE_SECS;

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    // Load persisted states from SQLite before acquiring in-memory mutexes to avoid lock nesting.
    let needs_db_init = {
        let states_guard = lock_or_recover(&PEER_ONLINE_STATES);
        states_guard.is_none()
    };
    let initial_persisted = if needs_db_init {
        Some(store.get_peer_alert_states().unwrap_or_default())
    } else {
        None
    };

    let mut db_updates: Vec<(String, bool)> = Vec::new();
    let mut audit_entries: Vec<(&'static str, String, String)> = Vec::new();
    let mut webhook_alerts: Vec<(String, String)> = Vec::new();

    {
        let mut states_guard = lock_or_recover(&PEER_ONLINE_STATES);
        let states = states_guard.get_or_insert_with(|| initial_persisted.unwrap_or_default());
        let mut streaks_guard = lock_or_recover(&OFFLINE_STREAKS);
        let streaks = streaks_guard.get_or_insert_with(HashMap::new);

        for peer in peers {
            if !peer.enabled || peer.notifications_muted {
                streaks.remove(&peer.public_key);
                continue;
            }

            let is_online = peer
                .last_handshake
                .map_or(false, |ts| (now_sec - ts) < HANDSHAKE_ONLINE_TTL_SECS);
            let prev_state = states.get(&peer.public_key).copied();
            let streak = streaks.entry(peer.public_key.clone()).or_insert(0);

            match evaluate_peer_transition(prev_state, streak, is_online, allow_offline_alerts) {
                PeerAlertEvent::Initialized(val) => {
                    states.insert(peer.public_key.clone(), val);
                    db_updates.push((peer.public_key.clone(), val));
                }
                PeerAlertEvent::WentOffline => {
                    states.insert(peer.public_key.clone(), false);
                    db_updates.push((peer.public_key.clone(), false));
                    let title = format!("🔴 Tunnel Offline: {}", peer.name);
                    let msg = format!(
                        "🔴 WireGuard Alert: Peer '{}' ({}) is OFFLINE! Handshake expired.",
                        peer.name, peer.allowed_ips
                    );
                    audit_entries.push((
                        "PEER_OFFLINE",
                        peer.name.clone(),
                        format!("{} ({}) went offline", peer.name, peer.allowed_ips),
                    ));
                    webhook_alerts.push((title, msg));
                }
                PeerAlertEvent::CameOnline => {
                    states.insert(peer.public_key.clone(), true);
                    db_updates.push((peer.public_key.clone(), true));
                    let lat_str = peer
                        .ping_latency_ms
                        .map_or_else(|| "".to_string(), |ms| format!(" Latency: {}ms.", ms));
                    let title = format!("🟢 Tunnel Online: {}", peer.name);
                    let msg = format!(
                        "🟢 WireGuard Alert: Peer '{}' ({}) is ONLINE!{}",
                        peer.name, peer.allowed_ips, lat_str
                    );
                    audit_entries.push((
                        "PEER_ONLINE",
                        peer.name.clone(),
                        format!("{} ({}) came online.{}", peer.name, peer.allowed_ips, lat_str),
                    ));
                    webhook_alerts.push((title, msg));
                }
                PeerAlertEvent::None => {}
            }
        }
    }

    for (pubkey, state) in db_updates {
        if let Err(e) = store.set_peer_alert_state(&pubkey, state) {
            tracing::warn!("Failed to persist alert state for {}: {}", pubkey, e);
        }
    }

    for (action, target, details) in audit_entries {
        tracing::info!("{}: {}", action, details);
        let _ = store.add_audit_log(action, &target, &details);
    }

    for (title, msg) in webhook_alerts {
        send_webhook_alert(&url, webhook_token, &title, &msg);
    }
}

async fn send_webhook_alert_async(
    url_clone: String,
    token_clone: Option<String>,
    title_clone: String,
    msg_clone: String,
) {
    let retry_delays_secs = [5u64, 15u64];

    for attempt in 1..=3 {
        let mut cmd = tokio::process::Command::new("curl");
        cmd.args([
            "-sS",
            "--connect-timeout",
            "10",
            "--max-time",
            "15",
            "-w",
            "\n%{http_code}",
            "-X",
            "POST",
        ]);

        if let Some(ref tk) = token_clone {
            let tk_trimmed = tk.trim();
            if !tk_trimmed.is_empty() {
                let auth_hdr = if tk_trimmed.starts_with("Bearer ") || tk_trimmed.starts_with("Basic ") {
                    tk_trimmed.to_string()
                } else if tk_trimmed.contains('=') || tk_trimmed.len() >= 16 {
                    format!("Basic {}", tk_trimmed)
                } else {
                    format!("Bearer {}", tk_trimmed)
                };
                cmd.args(["-H", &format!("Authorization: {}", auth_hdr)]);
            }
        }

        if url_clone.contains("ntfy") || url_clone.contains("/WireguardUI") {
            cmd.args([
                "-H", &format!("Title: {}", title_clone),
                "-H", "Tags: wireguard,network",
                "-d", &msg_clone,
                &url_clone,
            ]);
        } else {
            let payload = serde_json::json!({
                "topic": "wireguard",
                "title": title_clone,
                "message": msg_clone,
                "content": msg_clone,
                "text": msg_clone,
                "tags": ["wireguard", "network"]
            });
            cmd.args([
                "-H", "Content-Type: application/json",
                "-d", &payload.to_string(),
                &url_clone,
            ]);
        }

        match cmd.output().await {
            Ok(out) => {
                let stdout_str = String::from_utf8_lossy(&out.stdout);
                let stderr_str = String::from_utf8_lossy(&out.stderr);
                let http_code: u16 = stdout_str
                    .trim_end()
                    .rsplit('\n')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .parse()
                    .unwrap_or(0);

                if out.status.success() && (200..300).contains(&http_code) {
                    tracing::info!("Webhook alert delivered (HTTP {}): {}", http_code, title_clone);
                    break;
                }

                tracing::warn!(
                    "Webhook alert attempt {}/3 failed for '{}' (exit={:?}, http={}, stderr='{}')",
                    attempt,
                    title_clone,
                    out.status.code(),
                    http_code,
                    stderr_str.trim()
                );
            }
            Err(e) => {
                tracing::warn!(
                    "Webhook alert attempt {}/3 failed to spawn curl for '{}': {}",
                    attempt,
                    title_clone,
                    e
                );
            }
        }

        if attempt < 3 {
            tokio::time::sleep(std::time::Duration::from_secs(retry_delays_secs[attempt - 1])).await;
        }
    }
}

pub fn send_webhook_alert(url: &str, token: Option<&str>, title: &str, message: &str) {
    let url_clone = url.to_string();
    let token_clone = token.map(|t| t.to_string()).or_else(|| std::env::var("WEBHOOK_TOKEN").ok());
    let title_clone = title.to_string();
    let msg_clone = message.to_string();

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(send_webhook_alert_async(
            url_clone,
            token_clone,
            title_clone,
            msg_clone,
        ));
    } else {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(rt) = rt {
                rt.block_on(send_webhook_alert_async(
                    url_clone,
                    token_clone,
                    title_clone,
                    msg_clone,
                ));
            }
        });
    }
}

pub fn start_iperf3_daemon() {
    std::thread::spawn(|| {
        if is_ssh_sync_enabled() {
            let target = get_ssh_target();
            let _ = std::process::Command::new("ssh")
                .args(ssh_cmd_args(&target, "iperf3 -s -D -p 5201 2>/dev/null || true"))
                .output();
        } else {
            let _ = std::process::Command::new("iperf3")
                .args(["-s", "-D", "-p", "5201"])
                .output();
        }
    });
}

async fn collect_iperf_diagnostics(
    clean_ip: &str,
    port: u16,
    executed_cmd: &str,
    iface_id: &str,
) -> crate::models::IperfTestDiagnostics {
    let safe_iface = crate::validation::validate_interface_id(iface_id).unwrap_or_else(|_| "wg0".to_string());
    let (route_out, ping_out, port_out, hub_ip_out) = if is_ssh_sync_enabled() {
        let target = get_ssh_target();
        let diag_script = format!(
            "ip route get {0} 2>&1; echo '===DIAG_SPLIT==='; ping -c 1 -W 2 {0} 2>&1; echo '===DIAG_SPLIT==='; nc -zv -w 2 {0} {1} 2>&1 || true; echo '===DIAG_SPLIT==='; ip -4 addr show dev {2} | grep inet | awk '{{print $2}}' | head -n1 || true",
            clean_ip, port, safe_iface
        );
        let out = tokio::process::Command::new("ssh")
            .args(ssh_cmd_args(&target, &diag_script))
            .output()
            .await;
        match out {
            Ok(o) => {
                let full = String::from_utf8_lossy(&o.stdout).to_string();
                let parts: Vec<&str> = full.split("===DIAG_SPLIT===").collect();
                (
                    parts.get(0).map(|s| s.trim().to_string()).unwrap_or_default(),
                    parts.get(1).map(|s| s.trim().to_string()).unwrap_or_default(),
                    parts.get(2).map(|s| s.trim().to_string()).unwrap_or_default(),
                    parts.get(3).map(|s| s.trim().to_string()).unwrap_or_default(),
                )
            }
            Err(_) => (String::new(), String::new(), String::new(), String::new()),
        }
    } else {
        let r = std::process::Command::new("ip").args(["route", "get", clean_ip]).output().ok();
        let p = std::process::Command::new("ping").args(["-c", "1", "-W", "2", clean_ip]).output().ok();
        let pt = std::process::Command::new("nc").args(["-zv", "-w", "2", clean_ip, &port.to_string()]).output().ok();
        let h = std::process::Command::new("ip").args(["-4", "addr", "show", "dev", &safe_iface]).output().ok();
        (
            r.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default(),
            p.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default(),
            pt.map(|o| String::from_utf8_lossy(&o.stderr).to_string()).unwrap_or_default(),
            h.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default(),
        )
    };

    let ping_reachable = ping_out.contains("bytes from") || ping_out.contains("1 received") || ping_out.contains("1 packets received");
    let ping_rtt_ms = if ping_reachable {
        ping_out.lines().find(|l| l.contains("time=")).and_then(|l| {
            l.split("time=").nth(1)?.split_whitespace().next()?.replace("ms", "").trim().parse::<f64>().ok()
        })
    } else {
        None
    };

    let tcp_port_open = port_out.contains("open") || port_out.contains("succeeded") || port_out.contains("Connected");

    let hub_tunnel_ip = if !hub_ip_out.trim().is_empty() {
        let first_ip = hub_ip_out.lines().find(|l| l.contains('.')).unwrap_or(&hub_ip_out);
        Some(first_ip.split('/').next().unwrap_or(first_ip).trim().to_string())
    } else {
        Some("10.100.90.2".to_string())
    };

    let (recommendation, remote_fix_command) = if !ping_reachable {
        (
            Some(format!("Tunnel IP {} is unreachable via ICMP Ping. The remote peer may be offline, WireGuard tunnel handshake is missing, or interface {} is down.", clean_ip, safe_iface)),
            Some(format!("(command -v wg >/dev/null || sudo apt-get install -y wireguard) && sudo wg-quick up {}", safe_iface))
        )
    } else if !tcp_port_open {
        (
            Some(format!("WireGuard tunnel to {} is ONLINE (Ping: {:.1} ms), but no iperf3 server daemon is responding on port {}. Run the fix command below on the remote router to start iperf3.", clean_ip, ping_rtt_ms.unwrap_or(0.0), port)),
            Some(format!("(command -v iperf3 >/dev/null || sudo apt-get update && sudo apt-get install -y iperf3 || sudo apk add iperf3 || sudo yum install -y iperf3) && sudo iperf3 -s -p {}", port))
        )
    } else {
        (
            Some("Network routing and port 5201 handshake are healthy.".to_string()),
            None
        )
    };

    crate::models::IperfTestDiagnostics {
        route_info: if !route_out.is_empty() { Some(route_out) } else { None },
        ping_reachable,
        ping_rtt_ms,
        tcp_port_open,
        executed_command: executed_cmd.to_string(),
        hub_tunnel_ip,
        recommendation,
        remote_fix_command,
    }
}

pub async fn run_iperf3_client(
    target_ip: &str,
    port: u16,
    duration: u32,
    reverse: bool,
    parallel: u32,
    iface_id: &str,
) -> crate::models::IperfTestResult {
    run_iperf3_client_with_mss(target_ip, port, duration, reverse, parallel, iface_id, None).await
}

pub async fn run_iperf3_client_with_mss(
    target_ip: &str,
    port: u16,
    duration: u32,
    reverse: bool,
    parallel: u32,
    iface_id: &str,
    mss: Option<u16>,
) -> crate::models::IperfTestResult {
    let raw_clean_ip = target_ip.split('/').next().unwrap_or(target_ip).trim();
    let clean_ip = match crate::validation::validate_ip_or_host(raw_clean_ip) {
        Ok(valid) => valid,
        Err(err_msg) => {
            return crate::models::IperfTestResult {
                success: false,
                target_ip: raw_clean_ip.to_string(),
                port,
                duration_seconds: duration as f64,
                reverse,
                bits_per_second: 0.0,
                formatted_speed: "0 bps".to_string(),
                bytes_transferred: 0,
                retransmits: None,
                rtt_ms: None,
                raw_summary: None,
                error: Some(format!("Invalid target IP/host: {}", err_msg)),
                diagnostics: None,
            };
        }
    };
    let clean_ip = clean_ip.as_str();
    let port_str = port.to_string();
    let duration_str = duration.max(1).min(60).to_string();
    let parallel_str = parallel.max(1).min(16).to_string();
    let mss_str = mss.map(|m| m.to_string());

    let full_cmd_str = format!(
        "iperf3 -c {} -p {} -t {} -P {}{}{} -J",
        clean_ip,
        port,
        duration,
        parallel,
        if reverse { " -R" } else { "" },
        mss.map(|m| format!(" -M {}", m)).unwrap_or_default()
    );

    let mut args = vec![
        "-c", clean_ip,
        "-p", &port_str,
        "-t", &duration_str,
        "-P", &parallel_str,
        "-J",
    ];

    if reverse {
        args.push("-R");
    }
    if let Some(ref m) = mss_str {
        args.push("-M");
        args.push(m.as_str());
    }

    let cmd_output = if is_ssh_sync_enabled() {
        let target = get_ssh_target();
        tokio::time::timeout(
            std::time::Duration::from_secs((duration + 10) as u64),
            tokio::process::Command::new("ssh")
                .args(ssh_cmd_args(&target, &full_cmd_str))
                .output(),
        )
        .await
    } else {
        tokio::time::timeout(
            std::time::Duration::from_secs((duration + 10) as u64),
            tokio::process::Command::new("iperf3")
                .args(&args)
                .output(),
        )
        .await
    };

    match cmd_output {
        Ok(Ok(out)) => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).to_string();

            if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&stdout) {
                if let Some(err_str) = json_val.get("error").and_then(|e| e.as_str()) {
                    let diags = collect_iperf_diagnostics(clean_ip, port, &full_cmd_str, iface_id).await;
                    return crate::models::IperfTestResult {
                        success: false,
                        target_ip: clean_ip.to_string(),
                        port,
                        duration_seconds: duration as f64,
                        reverse,
                        bits_per_second: 0.0,
                        formatted_speed: "0 bps".to_string(),
                        bytes_transferred: 0,
                        retransmits: None,
                        rtt_ms: None,
                        raw_summary: Some(stdout),
                        error: Some(err_str.to_string()),
                        diagnostics: Some(diags),
                    };
                }

                let end = json_val.get("end");
                let sum_received = end.and_then(|e| e.get("sum_received"));
                let sum_sent = end.and_then(|e| e.get("sum_sent"));

                let effective_sum = sum_received.or(sum_sent).or_else(|| end.and_then(|e| e.get("sum")));

                let bps = effective_sum
                    .and_then(|s| s.get("bits_per_second"))
                    .and_then(|b| b.as_f64())
                    .unwrap_or(0.0);

                let bytes = effective_sum
                    .and_then(|s| s.get("bytes"))
                    .and_then(|b| b.as_u64())
                    .unwrap_or(0);

                let retransmits = sum_sent.and_then(|s| s.get("retransmits")).and_then(|r| r.as_u64());

                let formatted_speed = if bps >= 1_000_000_000.0 {
                    format!("{:.2} Gbps", bps / 1_000_000_000.0)
                } else if bps >= 1_000_000.0 {
                    format!("{:.2} Mbps", bps / 1_000_000.0)
                } else if bps >= 1_000.0 {
                    format!("{:.2} Kbps", bps / 1_000.0)
                } else {
                    format!("{:.0} bps", bps)
                };

                let dur = effective_sum
                    .and_then(|s| s.get("seconds"))
                    .and_then(|sec| sec.as_f64())
                    .unwrap_or(duration as f64);

                crate::models::IperfTestResult {
                    success: true,
                    target_ip: clean_ip.to_string(),
                    port,
                    duration_seconds: dur,
                    reverse,
                    bits_per_second: bps,
                    formatted_speed,
                    bytes_transferred: bytes,
                    retransmits,
                    rtt_ms: None,
                    raw_summary: Some(stdout),
                    error: None,
                    diagnostics: None,
                }
            } else {
                let err_msg = if !stderr.trim().is_empty() {
                    stderr
                } else if !stdout.trim().is_empty() {
                    stdout
                } else {
                    "Connection refused or remote host does not have iperf3 server listening on port 5201".to_string()
                };

                let diags = collect_iperf_diagnostics(clean_ip, port, &full_cmd_str, iface_id).await;

                crate::models::IperfTestResult {
                    success: false,
                    target_ip: clean_ip.to_string(),
                    port,
                    duration_seconds: duration as f64,
                    reverse,
                    bits_per_second: 0.0,
                    formatted_speed: "0 bps".to_string(),
                    bytes_transferred: 0,
                    retransmits: None,
                    rtt_ms: None,
                    raw_summary: None,
                    error: Some(err_msg),
                    diagnostics: Some(diags),
                }
            }
        }
        Ok(Err(e)) => {
            let diags = collect_iperf_diagnostics(clean_ip, port, &full_cmd_str, iface_id).await;
            crate::models::IperfTestResult {
                success: false,
                target_ip: clean_ip.to_string(),
                port,
                duration_seconds: duration as f64,
                reverse,
                bits_per_second: 0.0,
                formatted_speed: "0 bps".to_string(),
                bytes_transferred: 0,
                retransmits: None,
                rtt_ms: None,
                raw_summary: None,
                error: Some(format!("Failed to execute iperf3 binary: {}", e)),
                diagnostics: Some(diags),
            }
        }
        Err(_) => {
            let diags = collect_iperf_diagnostics(clean_ip, port, &full_cmd_str, iface_id).await;
            crate::models::IperfTestResult {
                success: false,
                target_ip: clean_ip.to_string(),
                port,
                duration_seconds: duration as f64,
                reverse,
                bits_per_second: 0.0,
                formatted_speed: "0 bps".to_string(),
                bytes_transferred: 0,
                retransmits: None,
                rtt_ms: None,
                raw_summary: None,
                error: Some(format!("iperf3 test timed out after {} seconds", duration + 10)),
                diagnostics: Some(diags),
            }
        }
    }
}

pub fn compute_config_drift_from_stats(
    interfaces: &[crate::models::WgInterface],
    peers: &[crate::models::WgPeer],
    live_stats: Option<&HashMap<String, LivePeerStat>>,
) -> crate::models::DriftReport {
    let Some(live_map) = live_stats else {
        return crate::models::DriftReport {
            telemetry_ready: false,
            in_sync: true,
            interfaces: Vec::new(),
        };
    };

    let mut report_ifaces = Vec::with_capacity(interfaces.len());
    let mut all_in_sync = true;

    for iface in interfaces {
        let iface_peers: Vec<&crate::models::WgPeer> = peers
            .iter()
            .filter(|p| p.interface_id == iface.id)
            .collect();

        let kernel_for_iface: HashMap<&str, &LivePeerStat> = live_map
            .iter()
            .filter(|(_, stat)| stat.interface_id == iface.id)
            .map(|(pk, stat)| (pk.as_str(), stat))
            .collect();

        let mut missing_in_kernel = Vec::new();
        for peer in &iface_peers {
            if peer.enabled && !kernel_for_iface.contains_key(peer.public_key.as_str()) {
                missing_in_kernel.push(crate::models::DriftPeerInfo {
                    name: Some(peer.name.clone()),
                    public_key: peer.public_key.clone(),
                });
            }
        }

        let mut unmanaged_in_kernel = Vec::new();
        for pk in kernel_for_iface.keys() {
            let db_peer = iface_peers.iter().find(|p| p.public_key == *pk);
            match db_peer {
                Some(p) if !p.enabled => {
                    unmanaged_in_kernel.push(crate::models::DriftPeerInfo {
                        name: Some(format!("{} (disabled in DB)", p.name)),
                        public_key: (*pk).to_string(),
                    });
                }
                None => {
                    unmanaged_in_kernel.push(crate::models::DriftPeerInfo {
                        name: None,
                        public_key: (*pk).to_string(),
                    });
                }
                _ => {}
            }
        }

        let iface_in_sync = missing_in_kernel.is_empty() && unmanaged_in_kernel.is_empty();
        if !iface_in_sync {
            all_in_sync = false;
        }

        report_ifaces.push(crate::models::InterfaceDriftReport {
            interface_id: iface.id.clone(),
            in_sync: iface_in_sync,
            missing_in_kernel,
            unmanaged_in_kernel,
        });
    }

    crate::models::DriftReport {
        telemetry_ready: true,
        in_sync: all_in_sync,
        interfaces: report_ifaces,
    }
}

pub fn compute_config_drift(store: &crate::store::DbStore) -> crate::models::DriftReport {
    let live_opt = {
        let guard = lock_or_recover(&LIVE_STATS_CACHE);
        guard.clone()
    };
    let interfaces = store.get_interfaces().unwrap_or_default();
    let peers = store.get_peers().unwrap_or_default();
    compute_config_drift_from_stats(&interfaces, &peers, live_opt.as_ref())
}

fn escape_prom_label(val: &str) -> String {
    val.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn render_prometheus_metrics_from_data(
    interfaces: &[crate::models::WgInterface],
    peers: &[crate::models::WgPeer],
    live_stats: &HashMap<String, LivePeerStat>,
    now_sec: i64,
) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(4096);

    let _ = writeln!(out, "# HELP wireguard_interface_info Configured WireGuard interface metadata.");
    let _ = writeln!(out, "# TYPE wireguard_interface_info gauge");
    for iface in interfaces {
        let _ = writeln!(
            out,
            "wireguard_interface_info{{interface=\"{}\",port=\"{}\"}} {}",
            escape_prom_label(&iface.id),
            iface.listen_port,
            if iface.enabled { 1 } else { 0 }
        );
    }

    let _ = writeln!(out, "# HELP wireguard_interface_peers_total Total configured peers per interface.");
    let _ = writeln!(out, "# TYPE wireguard_interface_peers_total gauge");
    for iface in interfaces {
        let count = peers.iter().filter(|p| p.interface_id == iface.id).count();
        let _ = writeln!(
            out,
            "wireguard_interface_peers_total{{interface=\"{}\"}} {}",
            escape_prom_label(&iface.id),
            count
        );
    }

    let _ = writeln!(out, "# HELP wireguard_peer_enabled Whether peer is enabled in database (1=enabled, 0=disabled).");
    let _ = writeln!(out, "# TYPE wireguard_peer_enabled gauge");
    let _ = writeln!(out, "# HELP wireguard_peer_online Whether peer has an active handshake (<180s).");
    let _ = writeln!(out, "# TYPE wireguard_peer_online gauge");
    let _ = writeln!(out, "# HELP wireguard_peer_last_handshake_seconds Unix timestamp of latest WireGuard handshake.");
    let _ = writeln!(out, "# TYPE wireguard_peer_last_handshake_seconds gauge");
    let _ = writeln!(out, "# HELP wireguard_peer_receive_bytes_total Total received bytes from peer.");
    let _ = writeln!(out, "# TYPE wireguard_peer_receive_bytes_total counter");
    let _ = writeln!(out, "# HELP wireguard_peer_transmit_bytes_total Total transmitted bytes to peer.");
    let _ = writeln!(out, "# TYPE wireguard_peer_transmit_bytes_total counter");
    let _ = writeln!(out, "# HELP wireguard_peer_receive_bytes_per_second Current inbound rate in bytes/sec.");
    let _ = writeln!(out, "# TYPE wireguard_peer_receive_bytes_per_second gauge");
    let _ = writeln!(out, "# HELP wireguard_peer_transmit_bytes_per_second Current outbound rate in bytes/sec.");
    let _ = writeln!(out, "# TYPE wireguard_peer_transmit_bytes_per_second gauge");
    let _ = writeln!(out, "# HELP wireguard_peer_ping_latency_ms Latest measured ICMP RTT in milliseconds.");
    let _ = writeln!(out, "# TYPE wireguard_peer_ping_latency_ms gauge");

    for peer in peers {
        let stat = live_stats.get(&peer.public_key);
        let iface_lbl = escape_prom_label(&peer.interface_id);
        let peer_lbl = escape_prom_label(&peer.name);
        let pk_lbl = escape_prom_label(&peer.public_key);
        let type_lbl = escape_prom_label(&peer.peer_type.to_string());
        let labels = format!(
            "interface=\"{}\",peer=\"{}\",public_key=\"{}\",type=\"{}\"",
            iface_lbl, peer_lbl, pk_lbl, type_lbl
        );

        let hs = stat.and_then(|s| s.last_handshake).or(peer.last_handshake).unwrap_or(0);
        let is_online = peer.enabled && hs > 0 && (now_sec - hs) < HANDSHAKE_ONLINE_TTL_SECS;
        let rx_bytes = stat.map(|s| s.bytes_rcvd).unwrap_or(peer.bytes_rcvd);
        let tx_bytes = stat.map(|s| s.bytes_sent).unwrap_or(peer.bytes_sent);
        let rx_bps = stat.map(|s| s.rx_speed_bps).unwrap_or(peer.rx_speed_bps);
        let tx_bps = stat.map(|s| s.tx_speed_bps).unwrap_or(peer.tx_speed_bps);

        let _ = writeln!(out, "wireguard_peer_enabled{{{}}} {}", labels, if peer.enabled { 1 } else { 0 });
        let _ = writeln!(out, "wireguard_peer_online{{{}}} {}", labels, if is_online { 1 } else { 0 });
        let _ = writeln!(out, "wireguard_peer_last_handshake_seconds{{{}}} {}", labels, hs);
        let _ = writeln!(out, "wireguard_peer_receive_bytes_total{{{}}} {}", labels, rx_bytes);
        let _ = writeln!(out, "wireguard_peer_transmit_bytes_total{{{}}} {}", labels, tx_bytes);
        let _ = writeln!(out, "wireguard_peer_receive_bytes_per_second{{{}}} {}", labels, rx_bps);
        let _ = writeln!(out, "wireguard_peer_transmit_bytes_per_second{{{}}} {}", labels, tx_bps);
        if let Some(ms) = stat.and_then(|s| s.ping_latency_ms).or(peer.ping_latency_ms) {
            let _ = writeln!(out, "wireguard_peer_ping_latency_ms{{{}}} {}", labels, ms);
        }
    }

    out
}

pub fn render_prometheus_metrics(store: &crate::store::DbStore) -> String {
    let live_stats = {
        let guard = lock_or_recover(&LIVE_STATS_CACHE);
        guard.clone().unwrap_or_default()
    };
    let interfaces = store.get_interfaces().unwrap_or_default();
    let peers = store.get_peers().unwrap_or_default();
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    render_prometheus_metrics_from_data(&interfaces, &peers, &live_stats, now_sec)
}

static PORT_TEST_RESULTS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, crate::models::PortTestStatus>>,
> = std::sync::OnceLock::new();

fn port_test_store(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, crate::models::PortTestStatus>> {
    PORT_TEST_RESULTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub fn extract_source_ip_from_tcpdump_line(line: &str) -> Option<String> {
    // Example: "12:27:29.843356 enp0s6 In  IP 139.185.47.188.41997 > 192.168.1.101.51840: UDP, length 19"
    let (_, after_ip) = line.split_once(" IP ")?;
    let src_with_port = after_ip.split_whitespace().next()?;
    let (ip_part, _) = src_with_port.rsplit_once('.')?;
    if ip_part.parse::<std::net::IpAddr>().is_ok() {
        Some(ip_part.to_string())
    } else {
        None
    }
}

pub fn detect_public_ip_for_port_test() -> Option<String> {
    let script = "curl -s --connect-timeout 3 https://api.ipify.org || curl -s --connect-timeout 3 https://ifconfig.me";
    let output = if is_ssh_sync_enabled() {
        Command::new("ssh")
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                &get_ssh_target(),
                script,
            ])
            .output()
            .ok()?
    } else {
        Command::new("sh").args(["-c", script]).output().ok()?
    };
    if !output.status.success() {
        return None;
    }
    let ip = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if ip.parse::<std::net::IpAddr>().is_ok() {
        Some(ip)
    } else {
        None
    }
}

static HUB_PUBLIC_IP_CACHE: std::sync::OnceLock<
    std::sync::Mutex<Option<(std::time::Instant, String)>>,
> = std::sync::OnceLock::new();

pub fn get_cached_hub_public_ip(force_refresh: bool) -> Option<String> {
    let cache = HUB_PUBLIC_IP_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if !force_refresh {
        let guard = lock_or_recover(cache);
        if let Some((ts, ref ip)) = *guard {
            if ts.elapsed() < std::time::Duration::from_secs(300) {
                return Some(ip.clone());
            }
        }
    }
    let fresh = detect_public_ip_for_port_test()?;
    let mut guard = lock_or_recover(cache);
    *guard = Some((std::time::Instant::now(), fresh.clone()));
    Some(fresh)
}

pub fn restart_wireguard_service(interface_id: &str) -> Result<String, String> {
    let safe_id = crate::validation::validate_interface_id(interface_id)?;
    let cmd = format!("systemctl restart wg-quick@{}", safe_id);
    let output = if is_ssh_sync_enabled() {
        Command::new("ssh")
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                &get_ssh_target(),
                &cmd,
            ])
            .output()
            .map_err(|e| format!("Failed to execute SSH restart: {}", e))?
    } else {
        Command::new("sh")
            .args(["-c", &cmd])
            .output()
            .map_err(|e| format!("Failed to execute local restart: {}", e))?
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        return Err(if msg.is_empty() {
            format!("{} exited with non-zero status", cmd)
        } else {
            msg
        });
    }
    Ok(format!("Restarted wg-quick@{}", safe_id))
}

fn run_tcpdump_probe_listener(port: u16, magic: &str, timeout_secs: u64) -> Result<Option<String>, String> {
    use std::io::{BufRead, BufReader};

    let tcpdump_cmd = format!(
        "timeout {} tcpdump -l -nn -A -i any 'udp dst port {}' 2>/dev/null || true",
        timeout_secs, port
    );
    let mut child = if is_ssh_sync_enabled() {
        Command::new("ssh")
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                &get_ssh_target(),
                &tcpdump_cmd,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start SSH tcpdump: {}", e))?
    } else {
        Command::new("sh")
            .args(["-c", &tcpdump_cmd])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start tcpdump: {}", e))?
    };

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture tcpdump stdout".to_string())?;
    let reader = BufReader::new(stdout);
    let mut last_src_ip: Option<String> = None;
    let mut matched_src: Option<String> = None;

    for line in reader.lines().map_while(Result::ok) {
        if line.contains(" IP ") && line.contains(" > ") {
            if let Some(ip) = extract_source_ip_from_tcpdump_line(&line) {
                last_src_ip = Some(ip);
            }
        }
        if line.contains(magic) {
            matched_src = Some(last_src_ip.unwrap_or_else(|| "unknown".to_string()));
            break;
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    Ok(matched_src)
}

pub fn get_inbound_port_test(test_id: &str) -> Option<crate::models::PortTestStatus> {
    let guard = lock_or_recover(port_test_store());
    guard.get(test_id).cloned()
}

pub fn start_inbound_port_test(
    interface_id: &str,
    port: u16,
    target_host: String,
    probe_ssh_host: Option<String>,
) -> crate::models::PortTestStatus {
    let mut raw_nonce = [0u8; 4];
    safe_fill_random_bytes(&mut raw_nonce);
    let nonce: String = raw_nonce.iter().map(|b| format!("{:02x}", b)).collect();
    let test_id = format!("pt-{}", nonce);
    let magic = format!("WGUI_PROBE_{}", nonce);

    let manual_cmd = format!(
        "python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b\"{}\",(\"{}\",{}))'",
        magic, target_host, port
    );

    if let Some(ssh_target) = probe_ssh_host {
        let timeout_secs = 8;
        let magic_listener = magic.clone();
        let listener_handle =
            std::thread::spawn(move || run_tcpdump_probe_listener(port, &magic_listener, timeout_secs));

        // Give tcpdump a moment to attach before firing the remote UDP probe
        std::thread::sleep(std::time::Duration::from_millis(800));

        let remote_send_cmd = format!(
            "command -v python3 >/dev/null 2>&1 && {} || bash -c 'printf %s \"{}\" > /dev/udp/{}/{}'",
            manual_cmd, magic, target_host, port
        );
        let send_res = Command::new("ssh")
            .args([
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                &ssh_target,
                &remote_send_cmd,
            ])
            .output();

        let listener_res = listener_handle
            .join()
            .unwrap_or_else(|_| Err("Port listener thread panicked".to_string()));

        let status = match (send_res, listener_res) {
            (Err(e), _) => crate::models::PortTestStatus {
                test_id,
                interface_id: interface_id.to_string(),
                port,
                target_host,
                mode: "auto_ssh".to_string(),
                status: "error".to_string(),
                reachable: false,
                source_ip: None,
                manual_cmd,
                detail: format!("Failed to SSH to probe host {}: {}", ssh_target, e),
                timeout_secs,
            },
            (Ok(out), _) if !out.status.success() => {
                let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                crate::models::PortTestStatus {
                    test_id,
                    interface_id: interface_id.to_string(),
                    port,
                    target_host,
                    mode: "auto_ssh".to_string(),
                    status: "error".to_string(),
                    reachable: false,
                    source_ip: None,
                    manual_cmd,
                    detail: format!(
                        "Remote probe SSH ({}) failed: {}",
                        ssh_target,
                        if err_txt.is_empty() { "exit non-zero".to_string() } else { err_txt }
                    ),
                    timeout_secs,
                }
            }
            (Ok(_), Err(e)) => crate::models::PortTestStatus {
                test_id,
                interface_id: interface_id.to_string(),
                port,
                target_host,
                mode: "auto_ssh".to_string(),
                status: "error".to_string(),
                reachable: false,
                source_ip: None,
                manual_cmd,
                detail: e,
                timeout_secs,
            },
            (Ok(_), Ok(Some(src_ip))) => crate::models::PortTestStatus {
                test_id,
                interface_id: interface_id.to_string(),
                port,
                target_host,
                mode: "auto_ssh".to_string(),
                status: "reachable".to_string(),
                reachable: true,
                source_ip: Some(src_ip.clone()),
                manual_cmd,
                detail: format!(
                    "Inbound UDP port {} is open and reachable (probe received from {})",
                    port, src_ip
                ),
                timeout_secs,
            },
            (Ok(_), Ok(None)) => crate::models::PortTestStatus {
                test_id,
                interface_id: interface_id.to_string(),
                port,
                target_host,
                mode: "auto_ssh".to_string(),
                status: "blocked".to_string(),
                reachable: false,
                source_ip: None,
                manual_cmd,
                detail: format!(
                    "0 probe packets arrived on UDP port {} from {} (likely ISP block or missing router port-forward)",
                    port, ssh_target
                ),
                timeout_secs,
            },
        };
        return status;
    }

    // Manual mode: start 15s background listener and return command immediately
    let timeout_secs = 15;
    let initial = crate::models::PortTestStatus {
        test_id: test_id.clone(),
        interface_id: interface_id.to_string(),
        port,
        target_host: target_host.clone(),
        mode: "manual".to_string(),
        status: "listening".to_string(),
        reachable: false,
        source_ip: None,
        manual_cmd: manual_cmd.clone(),
        detail: format!("Listening for probe packet on UDP port {} for {}s...", port, timeout_secs),
        timeout_secs,
    };

    {
        let mut guard = lock_or_recover(port_test_store());
        if guard.len() > 32 {
            guard.clear();
        }
        guard.insert(test_id.clone(), initial.clone());
    }

    let tid = test_id.clone();
    std::thread::spawn(move || {
        let res = run_tcpdump_probe_listener(port, &magic, timeout_secs);
        let mut guard = lock_or_recover(port_test_store());
        if let Some(entry) = guard.get_mut(&tid) {
            match res {
                Ok(Some(src_ip)) => {
                    entry.status = "reachable".to_string();
                    entry.reachable = true;
                    entry.source_ip = Some(src_ip.clone());
                    entry.detail = format!(
                        "Inbound UDP port {} is open and reachable (probe received from {})",
                        port, src_ip
                    );
                }
                Ok(None) => {
                    entry.status = "blocked".to_string();
                    entry.reachable = false;
                    entry.detail = format!(
                        "Timed out after {}s with 0 probe packets on UDP port {} (likely ISP block or missing port-forward)",
                        timeout_secs, port
                    );
                }
                Err(e) => {
                    entry.status = "error".to_string();
                    entry.reachable = false;
                    entry.detail = e;
                }
            }
        }
    });

    initial
}

pub fn build_mtu_candidates(pmtu_ceiling: Option<u16>) -> Vec<u16> {
    let mut candidates = Vec::new();
    match pmtu_ceiling {
        Some(raw_cap) => {
            let cap = raw_cap.clamp(1280, 1460);
            candidates.push(cap);
            for std_mtu in [1420u16, 1400, 1380, 1360, 1280] {
                if std_mtu <= cap && !candidates.contains(&std_mtu) {
                    candidates.push(std_mtu);
                }
            }
            candidates.truncate(5);
        }
        None => {
            candidates.extend_from_slice(&[1420, 1380, 1360, 1280]);
        }
    }
    candidates
}

pub async fn discover_pmtu_ceiling(target_ip: &str) -> Option<u16> {
    let raw_clean_ip = target_ip.split('/').next().unwrap_or(target_ip).trim();
    let clean_ip = crate::validation::validate_ip_or_host(raw_clean_ip).ok()?;
    let script = format!(
        "lo=1252; hi=1472; best=0; \
         if ! ping -c 1 -W 1 {ip} >/dev/null 2>&1; then exit 0; fi; \
         while [ $lo -le $hi ]; do \
           mid=$(( (lo + hi) / 2 )); \
           if ping -M do -c 1 -W 1 -s $mid {ip} >/dev/null 2>&1; then \
             best=$mid; lo=$((mid + 1)); \
           else \
             hi=$((mid - 1)); \
           fi; \
         done; \
         if [ $best -gt 0 ]; then echo $((best + 28)); fi",
        ip = clean_ip
    );

    let out = if is_ssh_sync_enabled() {
        let target = get_ssh_target();
        tokio::time::timeout(
            std::time::Duration::from_secs(12),
            tokio::process::Command::new("ssh")
                .args(ssh_cmd_args(&target, &script))
                .output(),
        )
        .await
        .ok()?
        .ok()?
    } else {
        tokio::time::timeout(
            std::time::Duration::from_secs(12),
            tokio::process::Command::new("sh")
                .args(["-c", &script])
                .output(),
        )
        .await
        .ok()?
        .ok()?
    };

    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    text.parse::<u16>().ok()
}

pub async fn optimize_mtu_for_peer(
    target_ip: &str,
    port: u16,
    duration: u32,
    reverse: bool,
    iface_id: &str,
) -> crate::models::MtuOptimizeResult {
    let clean_ip = target_ip.split('/').next().unwrap_or(target_ip).trim().to_string();
    let dur = duration.clamp(1, 10);
    let pmtu_ceiling = discover_pmtu_ceiling(&clean_ip).await;
    let candidates = build_mtu_candidates(pmtu_ceiling);

    let mut results = Vec::new();
    let mut first_diag: Option<crate::models::IperfTestDiagnostics> = None;

    for (idx, mtu) in candidates.iter().enumerate() {
        let mss = mtu.saturating_sub(40).max(536);
        let res = run_iperf3_client_with_mss(&clean_ip, port, dur, reverse, 1, iface_id, Some(mss)).await;
        let success = res.success && res.bits_per_second > 0.0;
        if idx == 0 && !res.success {
            first_diag = res.diagnostics.clone();
        }
        results.push(crate::models::MtuSweepEntry {
            mtu: *mtu,
            mss,
            success,
            bits_per_second: res.bits_per_second,
            formatted_speed: res.formatted_speed,
            retransmits: res.retransmits,
            error: res.error.clone(),
        });

        // If iperf3 server is unreachable on the first candidate, stop immediately rather than waiting 4 more times.
        if idx == 0 && !res.success {
            break;
        }
    }

    let iperf_available = results.iter().any(|r| r.success);
    if iperf_available {
        let best = results
            .iter()
            .filter(|r| r.success)
            .max_by(|a, b| {
                a.bits_per_second
                    .partial_cmp(&b.bits_per_second)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.retransmits.unwrap_or(0).cmp(&a.retransmits.unwrap_or(0)))
                    .then_with(|| a.mtu.cmp(&b.mtu))
            })
            .unwrap();

        let pmtu_note = pmtu_ceiling
            .map(|c| format!("PMTU ceiling is {}. ", c))
            .unwrap_or_default();
        let reason = format!(
            "{}MTU {} (MSS {}) achieved the highest throughput at {}{}.",
            pmtu_note,
            best.mtu,
            best.mss,
            best.formatted_speed,
            best.retransmits
                .map(|r| format!(" ({} retransmits)", r))
                .unwrap_or_default()
        );

        crate::models::MtuOptimizeResult {
            success: true,
            interface_id: iface_id.to_string(),
            target_ip: clean_ip,
            pmtu_ceiling,
            recommended_mtu: best.mtu,
            reason,
            results,
            iperf_available: true,
            diagnostics: None,
        }
    } else {
        let fallback_mtu = pmtu_ceiling.map(|c| c.clamp(1280, 1420)).unwrap_or(1420);
        let reason = match pmtu_ceiling {
            Some(c) => format!(
                "iperf3 server unreachable on port {} — PMTU discovery measured max unfragmented MTU = {} (recommended: {}). Start iperf3 -s -D on the peer for speed-based ranking.",
                port, c, fallback_mtu
            ),
            None => format!(
                "iperf3 server unreachable on port {} and ICMP echo did not respond — keeping standard WireGuard MTU 1420.",
                port
            ),
        };
        crate::models::MtuOptimizeResult {
            success: false,
            interface_id: iface_id.to_string(),
            target_ip: clean_ip,
            pmtu_ceiling,
            recommended_mtu: fallback_mtu,
            reason,
            results,
            iperf_available: false,
            diagnostics: first_diag,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        compute_config_drift_from_stats, evaluate_peer_transition, render_prometheus_metrics_from_data,
        LivePeerStat, PeerAlertEvent, OFFLINE_CONFIRM_POLLS,
    };
    use crate::models::{PeerType, WgInterface, WgPeer};
    use std::collections::HashMap;

    fn test_iface(id: &str) -> WgInterface {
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
            created_at: 0,
        }
    }

    fn test_peer(id: &str, iface: &str, name: &str, pk: &str, enabled: bool) -> WgPeer {
        WgPeer {
            id: id.to_string(),
            interface_id: iface.to_string(),
            name: name.to_string(),
            peer_type: PeerType::Client,
            public_key: pk.to_string(),
            private_key: None,
            preshared_key: None,
            has_preshared_key: false,
            notifications_muted: false,
            allowed_ips: "10.8.0.2/32".to_string(),
            endpoint: None,
            persistent_keepalive: 25,
            enabled,
            notes: None,
            created_at: 0,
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
    fn initializes_without_alerting() {
        let mut streak = 3;
        assert_eq!(
            evaluate_peer_transition(None, &mut streak, true, true),
            PeerAlertEvent::Initialized(true)
        );
        assert_eq!(streak, 0);

        streak = 2;
        assert_eq!(
            evaluate_peer_transition(None, &mut streak, false, false),
            PeerAlertEvent::Initialized(false)
        );
        assert_eq!(streak, 0);
    }

    #[test]
    fn offline_requires_confirm_polls_and_resets_on_flap() {
        let mut streak = 0;
        for _ in 0..(OFFLINE_CONFIRM_POLLS - 1) {
            assert_eq!(
                evaluate_peer_transition(Some(true), &mut streak, false, true),
                PeerAlertEvent::None
            );
        }
        assert_eq!(streak, OFFLINE_CONFIRM_POLLS - 1);

        // Brief flap back online resets the offline streak with no alert.
        assert_eq!(
            evaluate_peer_transition(Some(true), &mut streak, true, true),
            PeerAlertEvent::None
        );
        assert_eq!(streak, 0);

        // Full OFFLINE_CONFIRM_POLLS consecutive offline polls fires WentOffline.
        for _ in 0..(OFFLINE_CONFIRM_POLLS - 1) {
            assert_eq!(
                evaluate_peer_transition(Some(true), &mut streak, false, true),
                PeerAlertEvent::None
            );
        }
        assert_eq!(
            evaluate_peer_transition(Some(true), &mut streak, false, true),
            PeerAlertEvent::WentOffline
        );
        assert_eq!(streak, 0);
    }

    #[test]
    fn startup_grace_suppresses_offline_alerts_without_accumulating_streak() {
        let mut streak = 0;
        for _ in 0..10 {
            assert_eq!(
                evaluate_peer_transition(Some(true), &mut streak, false, false),
                PeerAlertEvent::None
            );
            assert_eq!(streak, 0);
        }
    }

    #[test]
    fn persisted_offline_fires_came_online_immediately_even_during_startup_grace() {
        let mut streak = 2;
        assert_eq!(
            evaluate_peer_transition(Some(false), &mut streak, true, false),
            PeerAlertEvent::CameOnline
        );
        assert_eq!(streak, 0);
    }

    #[test]
    fn config_drift_detects_missing_and_unmanaged_peers() {
        let ifaces = vec![test_iface("wg0")];
        let peers = vec![
            test_peer("p1", "wg0", "SyncedPeer", "pk1", true),
            test_peer("p2", "wg0", "MissingPeer", "pk2", true),
        ];
        let mut live = HashMap::new();
        live.insert(
            "pk1".to_string(),
            LivePeerStat {
                interface_id: "wg0".to_string(),
                public_key: "pk1".to_string(),
                endpoint: None,
                last_handshake: Some(1000),
                bytes_rcvd: 10,
                bytes_sent: 20,
                rx_speed_bps: 1,
                tx_speed_bps: 2,
                ping_latency_ms: Some(5),
            },
        );
        live.insert(
            "pk_rogue".to_string(),
            LivePeerStat {
                interface_id: "wg0".to_string(),
                public_key: "pk_rogue".to_string(),
                endpoint: None,
                last_handshake: None,
                bytes_rcvd: 0,
                bytes_sent: 0,
                rx_speed_bps: 0,
                tx_speed_bps: 0,
                ping_latency_ms: None,
            },
        );

        let drift = compute_config_drift_from_stats(&ifaces, &peers, Some(&live));
        assert!(drift.telemetry_ready);
        assert!(!drift.in_sync);
        assert_eq!(drift.interfaces[0].missing_in_kernel.len(), 1);
        assert_eq!(drift.interfaces[0].missing_in_kernel[0].public_key, "pk2");
        assert_eq!(drift.interfaces[0].unmanaged_in_kernel.len(), 1);
        assert_eq!(drift.interfaces[0].unmanaged_in_kernel[0].public_key, "pk_rogue");
    }

    #[test]
    fn prometheus_metrics_escapes_labels_and_formats_values() {
        let ifaces = vec![test_iface("wg0")];
        let peers = vec![test_peer("p1", "wg0", "My \"Laptop\"\\1", "pk1", true)];
        let mut live = HashMap::new();
        live.insert(
            "pk1".to_string(),
            LivePeerStat {
                interface_id: "wg0".to_string(),
                public_key: "pk1".to_string(),
                endpoint: None,
                last_handshake: Some(1000),
                bytes_rcvd: 1234,
                bytes_sent: 5678,
                rx_speed_bps: 100,
                tx_speed_bps: 200,
                ping_latency_ms: Some(12),
            },
        );

        let text = render_prometheus_metrics_from_data(&ifaces, &peers, &live, 1050);
        assert!(text.contains("peer=\"My \\\"Laptop\\\"\\\\1\""));
        assert!(text.contains("wireguard_peer_online{interface=\"wg0\",peer=\"My \\\"Laptop\\\"\\\\1\",public_key=\"pk1\",type=\"client\"} 1"));
        assert!(text.contains("wireguard_peer_ping_latency_ms{interface=\"wg0\",peer=\"My \\\"Laptop\\\"\\\\1\",public_key=\"pk1\",type=\"client\"} 12"));
    }

    #[test]
    fn remote_probe_command_installs_wg_and_guards_empty_key() {
        let cmd = super::get_remote_probe_command("10.100.90.13/32");
        assert!(cmd.contains("command -v wg >/dev/null 2>&1"));
        assert!(cmd.contains("wireguard-tools"));
        assert!(cmd.contains("[ -s /etc/wireguard/private.key ]"));
        assert!(cmd.contains("10.100.90.13/32"));
    }

    #[test]
    fn build_site_config_normalizes_network_cidr_and_includes_psk() {
        let mut iface = test_iface("wg0");
        iface.address_pool = "10.100.90.2/24".to_string();
        iface.hub_subnets = Some("192.168.1.0/24".to_string());
        let mut peer = test_peer("s1", "wg0", "Branch", "pk1", true);
        peer.preshared_key = Some("my_psk_value".to_string());

        let conf = super::build_site_config(&peer, &iface);
        assert!(conf.contains("AllowedIPs = 10.100.90.0/24, 192.168.1.0/24"));
        assert!(!conf.contains("10.100.90.2/24"));
        assert!(conf.contains("PresharedKey = my_psk_value"));
    }

    #[test]
    fn extracts_source_ip_from_tcpdump_line() {
        let line = "12:27:29.843356 enp0s6 In  IP 139.185.47.188.41997 > 192.168.1.101.51840: UDP, length 19";
        assert_eq!(
            super::extract_source_ip_from_tcpdump_line(line),
            Some("139.185.47.188".to_string())
        );
        assert_eq!(super::extract_source_ip_from_tcpdump_line("unrelated"), None);
    }

    #[test]
    fn builds_mtu_candidates_within_pmtu_ceiling() {
        let c1 = super::build_mtu_candidates(Some(1408));
        assert_eq!(c1, vec![1408, 1400, 1380, 1360, 1280]);

        let c2 = super::build_mtu_candidates(None);
        assert_eq!(c2, vec![1420, 1380, 1360, 1280]);
    }

    #[test]
    fn generates_distinct_fwmark_and_scoped_nat_rules() {
        assert_eq!(super::interface_fwmark("wg0"), "0x90");
        assert_eq!(super::interface_fwmark("wg1"), "0x91");
        assert_ne!(
            super::interface_fwmark("wg_prod"),
            super::interface_fwmark("wg0")
        );

        let up = super::default_post_up("wg1", "vmbr0", "0x91", true);
        assert!(up.contains("iptables -t mangle -A PREROUTING -i wg1 -j MARK --set-mark 0x91"));
        assert!(up.contains("iptables -t nat -A POSTROUTING -m mark --mark 0x91 -o vmbr0 -j MASQUERADE"));
        assert!(!up.contains("POSTROUTING -o vmbr0 -j MASQUERADE"));

        let down = super::default_post_down("wg1", "vmbr0", "0x91", true);
        assert!(down.contains("iptables -t mangle -D PREROUTING -i wg1 -j MARK --set-mark 0x91"));
        assert!(down.contains("iptables -t nat -D POSTROUTING -m mark --mark 0x91 -o vmbr0 -j MASQUERADE"));
    }
}
