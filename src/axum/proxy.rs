//! Trusted reverse-proxy IP resolution and IPv6 `/64` masking.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use http::HeaderMap;
use ipnet::IpNet;
use thiserror::Error;
use tokio::time::Instant;

/// Errors returned while parsing trusted proxy networks.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Entry in the trusted proxy list is neither a valid CIDR nor an IP address.
    #[error("invalid proxy IP or CIDR `{entry}`")]
    InvalidNetwork {
        /// Offending configuration string.
        entry: String,
    },
}

/// Allowlist of reverse proxies authorized to supply `X-Real-IP`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    networks: Vec<IpNet>,
}

impl TrustedProxies {
    /// Parse a comma-separated list of IP addresses or CIDR ranges, plus an optional gateway IP.
    pub fn parse(list: &str, gateway: Option<&str>) -> Result<Self, ProxyError> {
        let mut networks = Vec::new();
        for entry in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let net = entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| ProxyError::InvalidNetwork {
                    entry: entry.to_owned(),
                })?;
            networks.push(net);
        }
        if let Some(ip) = gateway.map(str::trim).filter(|s| !s.is_empty()) {
            let addr = ip
                .parse::<IpAddr>()
                .map_err(|_| ProxyError::InvalidNetwork {
                    entry: ip.to_owned(),
                })?;
            networks.push(IpNet::from(addr));
        }
        Ok(Self { networks })
    }

    /// Construct from pre-parsed networks.
    #[must_use]
    pub const fn from_networks(networks: Vec<IpNet>) -> Self {
        Self { networks }
    }

    /// When running over plain HTTP (`secure == false`) with no configured proxies,
    /// explicitly opt into trusting loopback (`127.0.0.1` and `::1`).
    #[must_use]
    pub fn with_dev_loopback(mut self, secure: bool) -> Self {
        if self.networks.is_empty() && !secure {
            self.networks.extend([
                IpNet::from(IpAddr::from([127, 0, 0, 1])),
                IpNet::from(IpAddr::from(Ipv6Addr::LOCALHOST)),
            ]);
        }
        self
    }

    /// Return `true` if `ip` belongs to any configured trusted proxy network.
    #[must_use]
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|net| net.contains(&ip))
    }

    /// Underlying trusted networks.
    #[must_use]
    pub fn as_slice(&self) -> &[IpNet] {
        &self.networks
    }
}

const RESERVED: &str = concat!(
    "0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,",
    "192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,",
    "198.51.100.0/24,203.0.113.0/24,224.0.0.0/3,2001:db8::/32,2001:2::/48,3fff::/20"
);

const CLOUDFLARE: &str = concat!(
    "173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,",
    "108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,",
    "162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,",
    "2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,",
    "2a06:98c0::/29,2c0f:f248::/32"
);

static NON_CLIENT: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    TrustedProxies::parse(&format!("{RESERVED},{CLOUDFLARE}"), None)
        .expect("valid non-client networks")
        .networks
});

/// Return the header value if and only if `name` appears exactly once and is valid UTF-8.
#[must_use]
pub fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

static LAST_IP_WARNING: Mutex<Option<Instant>> = Mutex::new(None);

fn warning_due(last: &Mutex<Option<Instant>>) -> bool {
    let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(300)) {
        return false;
    }
    *last = Some(now);
    true
}

/// Resolve the client IP address for rate limiting.
///
/// Reads a single `X-Real-IP` header only when `peer` matches `trusted`. In
/// `secure` mode, rejects proxy, RFC-reserved, Cloudflare edge, and non-global
/// unicast IPv6 addresses (logging a throttled warning). IPv6 client addresses
/// are masked to `/64`.
#[must_use]
pub fn resolve_client_ip(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted: &TrustedProxies,
    secure: bool,
) -> Option<IpAddr> {
    let peer = peer.to_canonical();
    let ip = if trusted.is_trusted(peer) {
        single_header(headers, "x-real-ip")
            .and_then(|s| s.parse::<IpAddr>().ok())
            .unwrap_or(peer)
            .to_canonical()
    } else {
        peer
    };
    if secure
        && (trusted.is_trusted(ip)
            || NON_CLIENT.iter().any(|net| net.contains(&ip))
            || matches!(ip, IpAddr::V6(v6) if !(0x2000..=0x3fff).contains(&v6.segments()[0])))
    {
        if warning_due(&LAST_IP_WARNING) {
            tracing::warn!(
                %peer,
                %ip,
                "skipping IP rate limits: check trusted proxy configuration and X-Real-IP forwarding"
            );
        }
        return None;
    }
    Some(match ip {
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() & (u128::MAX << 64)).into()),
        v4 => v4,
    })
}

/// Resolved client IP attached as an Axum request extension by [`crate::axum::protect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub Option<IpAddr>);

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn only_configured_gateways_supply_real_ip() {
        let trusted =
            TrustedProxies::parse("10.1.0.1, 192.168.1.0/28", Some("172.17.0.1")).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        for peer in ["10.1.0.1", "192.168.1.5", "172.17.0.1"] {
            assert_eq!(
                resolve_client_ip(ip(peer), &headers, &trusted, true),
                Some(ip("8.8.8.8"))
            );
        }
        assert_eq!(
            resolve_client_ip(ip("9.9.9.9"), &headers, &trusted, true),
            Some(ip("9.9.9.9"))
        );
        for peer in [
            "172.17.0.2",
            "192.168.1.16",
            "10.1.0.2",
            "100.64.0.1",
            "169.254.2.2",
            "127.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.1.1.1",
            "104.16.1.2",
            "2606:4700::1",
        ] {
            assert_eq!(
                resolve_client_ip(ip(peer), &headers, &trusted, true),
                None,
                "{peer}"
            );
        }

        let empty = HeaderMap::new();
        assert_eq!(
            resolve_client_ip(
                ip("8.8.8.8"),
                &empty,
                &TrustedProxies::parse("8.8.8.0/24", None).unwrap(),
                true
            ),
            None
        );
        assert_eq!(
            resolve_client_ip(
                ip("2001:4860:1:2:3:4:5:6"),
                &empty,
                &TrustedProxies::default(),
                true
            ),
            Some(ip("2001:4860:1:2::"))
        );
        assert_eq!(
            resolve_client_ip(
                ip("127.0.0.1"),
                &headers,
                &TrustedProxies::default().with_dev_loopback(false),
                false
            ),
            Some(ip("8.8.8.8"))
        );
        assert!(TrustedProxies::parse("10.0.0.1/33", None).is_err());
    }

    #[test]
    fn duplicate_x_real_ip_is_ignored() {
        let trusted = TrustedProxies::parse("10.1.0.1", None).unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-real-ip", "8.8.8.8".parse().unwrap());
        headers.append("x-real-ip", "1.1.1.1".parse().unwrap());
        assert_eq!(
            resolve_client_ip(ip("10.1.0.1"), &headers, &trusted, true),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn missing_ip_warning_is_throttled_across_requests() {
        let last = Mutex::new(None);
        assert!(warning_due(&last));
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(!warning_due(&last));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(warning_due(&last));
        assert!(!warning_due(&last));
    }
}
