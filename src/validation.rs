use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::net::IpAddr;

/// Validate a WireGuard interface identifier (1-15 ASCII chars, alphanumeric start, [A-Za-z0-9_-]).
pub fn validate_interface_id(id: &str) -> Result<String, String> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 15 {
        return Err("Interface ID must be between 1 and 15 characters".to_string());
    }
    let mut chars = trimmed.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err("Interface ID must start with an ASCII letter or digit".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("Interface ID may only contain letters, digits, '_' and '-'".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validate a WireGuard Curve25519 key (44-char standard Base64 decoding to 32 bytes).
pub fn validate_wg_key(key: &str) -> Result<String, String> {
    let trimmed = key.trim();
    if trimmed.len() != 44 {
        return Err("WireGuard key must be a 44-character Base64 string".to_string());
    }
    let decoded = STANDARD
        .decode(trimmed)
        .map_err(|_| "WireGuard key is not valid Base64".to_string())?;
    if decoded.len() != 32 {
        return Err("WireGuard key must decode to exactly 32 bytes".to_string());
    }
    Ok(trimmed.to_string())
}

/// Validate a single CIDR (IPv4/IPv6 with optional prefix) or bare IP address.
pub fn validate_single_cidr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("CIDR entry cannot be empty".to_string());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid IP address in CIDR '{}'", trimmed))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("Invalid prefix length in CIDR '{}'", trimmed))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(format!("CIDR prefix /{} out of range for '{}'", prefix, trimmed));
        }
        Ok(format!("{}/{}", ip, prefix))
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("Invalid IP/CIDR '{}'", trimmed))?;
        Ok(ip.to_string())
    }
}

/// Validate a non-empty comma-separated list of IPv4/IPv6 CIDRs or bare IPs.
pub fn validate_cidr_list(raw: &str) -> Result<String, String> {
    let mut normalized = Vec::new();
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        normalized.push(validate_single_cidr(t)?);
    }
    if normalized.is_empty() {
        return Err("At least one valid IP or CIDR is required".to_string());
    }
    Ok(normalized.join(", "))
}

/// Validate an IP address or RFC-safe hostname (no whitespace or shell metacharacters).
pub fn validate_ip_or_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Host/IP must be between 1 and 253 characters".to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if trimmed.starts_with('-') || trimmed.starts_with('.') || trimmed.ends_with('.') {
        return Err(format!("Invalid hostname '{}'", trimmed));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!(
            "Hostname '{}' contains invalid characters (allowed: letters, digits, '.', '-')",
            trimmed
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a WireGuard endpoint (`host:port`, `ipv4:port`, or `[ipv6]:port`).
pub fn validate_endpoint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Endpoint cannot be empty".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_part, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("Invalid IPv6 endpoint '{}'", trimmed))?;
        let ip: std::net::Ipv6Addr = ip_part
            .parse()
            .map_err(|_| format!("Invalid IPv6 address in endpoint '{}'", trimmed))?;
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("Invalid port in endpoint '{}'", trimmed))?;
        if port == 0 {
            return Err("Endpoint port must be >= 1".to_string());
        }
        return Ok(format!("[{}]:{}", ip, port));
    }

    let (host_part, port_part) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("Endpoint '{}' must include :port", trimmed))?;
    let host = validate_ip_or_host(host_part)?;
    let port: u16 = port_part
        .parse()
        .map_err(|_| format!("Invalid port in endpoint '{}'", trimmed))?;
    if port == 0 {
        return Err("Endpoint port must be >= 1".to_string());
    }
    Ok(format!("{}:{}", host, port))
}

/// Validate a comma-separated list of DNS server IP addresses (empty is allowed).
pub fn validate_dns_list(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut normalized = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let ip: IpAddr = item
            .parse()
            .map_err(|_| format!("Invalid DNS IP address '{}'", item))?;
        normalized.push(ip.to_string());
    }
    Ok(normalized.join(", "))
}

/// Validate an optional SSH target (`user@host` or `host`) for remote probe execution.
pub fn validate_ssh_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("SSH target cannot be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("SSH target cannot start with '-'".to_string());
    }
    if let Some((user, host)) = trimmed.split_once('@') {
        if user.is_empty()
            || !user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
            || user.starts_with('-')
        {
            return Err(format!("Invalid SSH username in '{}'", trimmed));
        }
        let valid_host = validate_ip_or_host(host)?;
        Ok(format!("{}@{}", user, valid_host))
    } else {
        let valid_host = validate_ip_or_host(trimmed)?;
        Ok(format!("root@{}", valid_host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_interface_ids() {
        assert_eq!(validate_interface_id("wg0").unwrap(), "wg0");
        assert_eq!(validate_interface_id("wg_prod-1").unwrap(), "wg_prod-1");
        assert!(validate_interface_id("").is_err());
        assert!(validate_interface_id("-wg0").is_err());
        assert!(validate_interface_id("wg0;rm -rf").is_err());
        assert!(validate_interface_id("abcdefghijklmnop").is_err());
    }

    #[test]
    fn validates_wg_keys() {
        let valid = "6AiEvLpD9Z4ZNo2wnrSzG7NxoE4BTts7MJDAq3AYdUg=";
        assert_eq!(validate_wg_key(valid).unwrap(), valid);
        assert!(validate_wg_key("short").is_err());
        assert!(validate_wg_key("6AiEvLpD9Z4ZNo2wnrSzG7NxoE4BTts7MJDAq3AYdU!").is_err());
    }

    #[test]
    fn validates_cidr_lists() {
        assert_eq!(
            validate_cidr_list("10.100.90.2/32, fd00:90::2/128").unwrap(),
            "10.100.90.2/32, fd00:90::2/128"
        );
        assert_eq!(validate_cidr_list("192.168.1.0/24").unwrap(), "192.168.1.0/24");
        assert!(validate_cidr_list("10.0.0.1/33").is_err());
        assert!(validate_cidr_list("10.0.0.1/24; whoami").is_err());
        assert!(validate_cidr_list(" , ").is_err());
    }

    #[test]
    fn validates_hosts_and_endpoints() {
        assert_eq!(validate_ip_or_host("10.100.90.5").unwrap(), "10.100.90.5");
        assert_eq!(validate_ip_or_host("vpn.example.com").unwrap(), "vpn.example.com");
        assert!(validate_ip_or_host("10.0.0.1 && id").is_err());
        assert!(validate_ip_or_host("-badhost").is_err());

        assert_eq!(validate_endpoint("vpn.example.com:51820").unwrap(), "vpn.example.com:51820");
        assert_eq!(validate_endpoint("[fd00::1]:51820").unwrap(), "[fd00::1]:51820");
        assert!(validate_endpoint("vpn.example.com").is_err());
        assert!(validate_endpoint("vpn.example.com:0").is_err());
    }

    #[test]
    fn validates_dns_lists() {
        assert_eq!(validate_dns_list("").unwrap(), "");
        assert_eq!(validate_dns_list("1.1.1.1, 8.8.8.8").unwrap(), "1.1.1.1, 8.8.8.8");
        assert!(validate_dns_list("1.1.1.1, evil.sh;id").is_err());
    }
}
