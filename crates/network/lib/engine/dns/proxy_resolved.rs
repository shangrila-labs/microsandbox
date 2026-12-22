//! Opt-in local prototype for proxy-resolved synthetic-IP DNS (`#1773`).
//!
//! When `MSB_PROXY_RESOLVED_DNS=1` (or `true`) is set, public DNS `A` queries
//! allocate monotonic, never-reused IPv4 addresses from a configured synthetic
//! range (default `198.18.0.0/15`). Outbound TCP dials translate known synthetic
//! IPs into HTTP `CONNECT <hostname>:<port>` requests; unknown IPs inside the
//! synthetic range fail closed.
//!
//! Optional `MSB_PROXY_RESOLVED_BYPASS` (comma-separated exact names or
//! suffixes such as `corp.local` / `.corp.local` / `*.corp.local`) routes
//! matching domains through host DNS and direct dials without falling back
//! across the proxy boundary.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};

use ipnetwork::Ipv4Network;
use parking_lot::Mutex;

use crate::addr::normalize_ip_addr;
use crate::netstack::shared::normalize_hostname;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Environment flag enabling proxy-resolved synthetic-IP DNS in this prototype.
pub(crate) const ENV_PROXY_RESOLVED_DNS: &str = "MSB_PROXY_RESOLVED_DNS";

/// Environment variable overriding the default RFC 2544 synthetic IPv4 CIDR.
pub(crate) const ENV_PROXY_RESOLVED_RANGE: &str = "MSB_PROXY_RESOLVED_RANGE";

/// Environment variable listing comma-separated hostnames/suffixes resolved by host DNS.
pub(crate) const ENV_PROXY_RESOLVED_BYPASS: &str = "MSB_PROXY_RESOLVED_BYPASS";

/// Default RFC 2544 benchmark range reserved for synthetic proxy-resolved IPv4s.
pub(crate) const DEFAULT_SYNTHETIC_RANGE: &str = "198.18.0.0/15";

/// TTL returned on synthesized `A` records for proxy-resolved names.
pub(crate) const SYNTHETIC_DNS_TTL_SECS: u32 = 60;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Parsed configuration for proxy-resolved DNS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProxyResolvedConfig {
    /// Synthetic IPv4 CIDR from which non-bypassed `A` answers are allocated.
    pub(crate) range: Ipv4Network,
    /// Normalized bypass rules (exact names or domain suffixes).
    bypass: Vec<BypassRule>,
}

/// One bypass rule parsed from `MSB_PROXY_RESOLVED_BYPASS`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BypassRule {
    Exact(String),
    Suffix(String),
}

/// Outcome of resolving a guest destination IP against the synthetic pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProxyTargetResolution {
    /// Known synthetic IP mapped back to the hostname originally queried.
    Hostname { host: String, port: u16 },
    /// Unmapped IP inside the synthetic range; must fail closed.
    UnknownSynthetic(IpAddr),
}

/// Monotonic synthetic-IP registry shared by DNS, TCP dial, policy, and secrets.
#[derive(Debug)]
pub(crate) enum ProxyResolvedState {
    Active {
        config: ProxyResolvedConfig,
        inner: Mutex<RegistryInner>,
    },
    /// Set when `MSB_PROXY_RESOLVED_DNS` is enabled with invalid config or missing HTTP CONNECT.
    Misconfigured(String),
}

#[derive(Debug)]
pub(crate) struct RegistryInner {
    next_offset: u32,
    host_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_host: HashMap<Ipv4Addr, String>,
    bypass_ips: HashSet<IpAddr>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ProxyResolvedConfig {
    /// Read prototype configuration from process environment.
    ///
    /// Returns `Ok(None)` when `MSB_PROXY_RESOLVED_DNS` is unset or false.
    pub(crate) fn from_env() -> Result<Option<Self>, String> {
        let Some(raw_flag) = std::env::var(ENV_PROXY_RESOLVED_DNS).ok() else {
            return Ok(None);
        };
        let flag = raw_flag.trim();
        if flag.is_empty() || flag == "0" || flag.eq_ignore_ascii_case("false") {
            return Ok(None);
        }
        if flag != "1" && !flag.eq_ignore_ascii_case("true") {
            return Err(format!(
                "invalid {ENV_PROXY_RESOLVED_DNS} value {raw_flag:?}: expected 1, true, 0, or false"
            ));
        }

        let range_str = std::env::var(ENV_PROXY_RESOLVED_RANGE)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_SYNTHETIC_RANGE.to_string());
        let range: Ipv4Network = range_str.trim().parse().map_err(|err| {
            format!("invalid {ENV_PROXY_RESOLVED_RANGE} value {range_str:?}: {err}")
        })?;
        let bypass_raw = std::env::var(ENV_PROXY_RESOLVED_BYPASS).unwrap_or_default();
        Ok(Some(Self::new(range, &bypass_raw)?))
    }

    /// Build and validate a configuration without reading environment variables.
    pub(crate) fn new(range: Ipv4Network, bypass_raw: &str) -> Result<Self, String> {
        if range.prefix() > 30 {
            return Err(format!(
                "synthetic range {range} is too small (prefix must be <= 30)"
            ));
        }
        for (label, reserved) in [
            ("unspecified", "0.0.0.0/8"),
            ("loopback", "127.0.0.0/8"),
            ("link-local", "169.254.0.0/16"),
            ("multicast", "224.0.0.0/4"),
        ] {
            let reserved: Ipv4Network = reserved.parse().expect("valid reserved CIDR");
            if range.overlaps(reserved) {
                return Err(format!(
                    "synthetic range {range} overlaps {label} range {reserved}"
                ));
            }
        }

        let mut bypass = Vec::new();
        for token in bypass_raw.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(suffix) = trimmed
                .strip_prefix("*.")
                .or_else(|| trimmed.strip_prefix('.'))
            {
                let normalized = normalize_hostname(suffix);
                if normalized.is_empty() {
                    return Err(format!("invalid bypass rule {trimmed:?}"));
                }
                bypass.push(BypassRule::Suffix(normalized));
            } else {
                let normalized = normalize_hostname(trimmed);
                if normalized.is_empty() {
                    return Err(format!("invalid bypass rule {trimmed:?}"));
                }
                bypass.push(BypassRule::Exact(normalized));
            }
        }

        Ok(Self { range, bypass })
    }

    /// Reject conflicts between the synthetic range and active sandbox/proxy addresses.
    pub(crate) fn validate_no_conflict(
        &self,
        gateway_ipv4: Option<Ipv4Addr>,
        guest_ipv4: Option<Ipv4Addr>,
        proxy_ip: Option<IpAddr>,
    ) -> Result<(), String> {
        for (label, ip) in [
            ("gateway", gateway_ipv4),
            ("guest", guest_ipv4),
            (
                "outbound proxy",
                proxy_ip.and_then(|ip| match normalize_ip_addr(ip) {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                }),
            ),
        ] {
            if let Some(ip) = ip
                && self.range.contains(ip)
            {
                return Err(format!(
                    "synthetic range {} conflicts with {label} address {ip}",
                    self.range
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` when `hostname` matches `MSB_PROXY_RESOLVED_BYPASS`.
    pub(crate) fn is_bypassed(&self, hostname: &str) -> bool {
        let normalized = normalize_hostname(hostname);
        self.bypass.iter().any(|rule| match rule {
            BypassRule::Exact(exact) => normalized == *exact,
            BypassRule::Suffix(suffix) => {
                normalized == *suffix
                    || normalized
                        .strip_suffix(suffix.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        })
    }
}

impl ProxyResolvedState {
    /// Construct an active registry after checking address conflicts.
    pub(crate) fn active(
        config: ProxyResolvedConfig,
        gateway_ipv4: Option<Ipv4Addr>,
        guest_ipv4: Option<Ipv4Addr>,
        proxy_ip: Option<IpAddr>,
        is_http_connect: bool,
    ) -> Self {
        if !is_http_connect {
            return Self::Misconfigured(format!(
                "{ENV_PROXY_RESOLVED_DNS} requires an HTTP CONNECT outbound proxy"
            ));
        }
        if let Err(reason) = config.validate_no_conflict(gateway_ipv4, guest_ipv4, proxy_ip) {
            return Self::Misconfigured(reason);
        }
        Self::Active {
            config,
            inner: Mutex::new(RegistryInner {
                next_offset: 1,
                host_to_ip: HashMap::new(),
                ip_to_host: HashMap::new(),
                bypass_ips: HashSet::new(),
            }),
        }
    }

    /// Returns `true` when this state failed validation and must fail closed.
    pub(crate) fn misconfiguration(&self) -> Option<&str> {
        match self {
            Self::Misconfigured(reason) => Some(reason),
            Self::Active { .. } => None,
        }
    }

    /// Returns `true` when `hostname` should use host DNS and direct dialing.
    pub(crate) fn is_bypassed(&self, hostname: &str) -> bool {
        match self {
            Self::Active { config, .. } => config.is_bypassed(hostname),
            Self::Misconfigured(_) => false,
        }
    }

    /// Allocate (or return the existing) synthetic IPv4 for `hostname`.
    ///
    /// Returns `Err` on invalid hostname, misconfiguration, or pool exhaustion.
    pub(crate) fn allocate(&self, hostname: &str) -> Result<Ipv4Addr, io::Error> {
        let Self::Active { config, inner } = self else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                self.misconfiguration().unwrap_or("misconfigured"),
            ));
        };
        let normalized = normalize_hostname(hostname);
        if !is_valid_connect_hostname(&normalized) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hostname {hostname:?} is not valid for CONNECT"),
            ));
        }

        let mut guard = inner.lock();
        if let Some(existing) = guard.host_to_ip.get(&normalized).copied() {
            return Ok(existing);
        }

        let network_u32 = u32::from(config.range.network());
        let broadcast_u32 = u32::from(config.range.broadcast());
        let candidate_u32 = network_u32
            .checked_add(guard.next_offset)
            .filter(|addr| *addr < broadcast_u32)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("synthetic range {} exhausted", config.range),
                )
            })?;

        let ip = Ipv4Addr::from(candidate_u32);
        guard.next_offset = guard.next_offset.saturating_add(1);
        guard.host_to_ip.insert(normalized.clone(), ip);
        guard.ip_to_host.insert(ip, normalized);
        Ok(ip)
    }

    /// Returns `true` when `ip` lies inside the synthetic IPv4 CIDR.
    pub(crate) fn contains_ip(&self, ip: IpAddr) -> bool {
        match (self, normalize_ip_addr(ip)) {
            (Self::Active { config, .. }, IpAddr::V4(v4)) => config.range.contains(v4),
            _ => false,
        }
    }

    /// Look up the hostname originally bound to synthetic IP `ip`.
    pub(crate) fn lookup_host(&self, ip: IpAddr) -> Option<String> {
        let Self::Active { config, inner } = self else {
            return None;
        };
        let IpAddr::V4(v4) = normalize_ip_addr(ip) else {
            return None;
        };
        if !config.range.contains(v4) {
            return None;
        }
        inner.lock().ip_to_host.get(&v4).cloned()
    }

    /// Resolve a guest TCP destination when it falls in the synthetic CIDR.
    ///
    /// Returns `None` for non-synthetic destinations so normal dialing applies.
    pub(crate) fn resolve_target(
        &self,
        dst: std::net::SocketAddr,
    ) -> Option<ProxyTargetResolution> {
        let Self::Active { config, inner } = self else {
            return Some(ProxyTargetResolution::UnknownSynthetic(dst.ip()));
        };
        let IpAddr::V4(v4) = normalize_ip_addr(dst.ip()) else {
            return None;
        };
        if !config.range.contains(v4) {
            return None;
        }
        match inner.lock().ip_to_host.get(&v4).cloned() {
            Some(host) => Some(ProxyTargetResolution::Hostname {
                host,
                port: dst.port(),
            }),
            None => Some(ProxyTargetResolution::UnknownSynthetic(dst.ip())),
        }
    }

    /// Record host-DNS answers for bypassed domains so TCP dials bypass the proxy.
    ///
    /// Returns `false` if any answer falls inside the synthetic range.
    pub(crate) fn record_bypass_ips(&self, addrs: &[IpAddr]) -> bool {
        let Self::Active { config, inner } = self else {
            return false;
        };
        if addrs.iter().any(|ip| match normalize_ip_addr(*ip) {
            IpAddr::V4(v4) => config.range.contains(v4),
            IpAddr::V6(_) => false,
        }) {
            return false;
        }
        let mut guard = inner.lock();
        for addr in addrs {
            guard.bypass_ips.insert(normalize_ip_addr(*addr));
        }
        true
    }

    /// Returns `true` if `ip` was resolved via host DNS for a bypassed domain
    /// and does not fall inside the synthetic range.
    pub(crate) fn is_bypass_ip(&self, ip: IpAddr) -> bool {
        let Self::Active { config, inner } = self else {
            return false;
        };
        let normalized = normalize_ip_addr(ip);
        if let IpAddr::V4(v4) = normalized
            && config.range.contains(v4)
        {
            return false;
        }
        inner.lock().bypass_ips.contains(&normalized)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate that a hostname is safe to interpolate into `CONNECT <host>:<port>`.
pub(crate) fn is_valid_connect_hostname(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > 253 || hostname.parse::<IpAddr>().is_ok() {
        return false;
    }
    hostname.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(cidr: &str, bypass: &str) -> ProxyResolvedState {
        let config = ProxyResolvedConfig::new(cidr.parse().unwrap(), bypass).unwrap();
        ProxyResolvedState::active(
            config,
            Some("10.0.0.1".parse().unwrap()),
            Some("10.0.0.2".parse().unwrap()),
            Some("127.0.0.1".parse().unwrap()),
            true,
        )
    }

    #[test]
    fn allocates_monotonically_dedupes_and_fails_on_exhaustion() {
        // /30 has 4 addresses: .0 network, .1 and .2 usable, .3 broadcast.
        let state = test_state("198.18.0.0/30", "");
        let a1 = state.allocate("Example.COM.").unwrap();
        let a2 = state.allocate("example.com").unwrap();
        let b = state.allocate("albert.api.etalab.gouv.fr").unwrap();
        assert_eq!(a1, "198.18.0.1".parse::<Ipv4Addr>().unwrap());
        assert_eq!(a1, a2);
        assert_eq!(b, "198.18.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(state.lookup_host(a1.into()).as_deref(), Some("example.com"));
        assert_eq!(
            state.lookup_host(b.into()).as_deref(),
            Some("albert.api.etalab.gouv.fr")
        );

        let err = state.allocate("third.example").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[test]
    fn rejects_overlapping_and_conflicting_ranges() {
        assert!(ProxyResolvedConfig::new("127.0.0.0/24".parse().unwrap(), "").is_err());
        assert!(ProxyResolvedConfig::new("198.18.0.0/31".parse().unwrap(), "").is_err());

        let config = ProxyResolvedConfig::new("198.18.0.0/24".parse().unwrap(), "").unwrap();
        let gateway_conflict = ProxyResolvedState::active(
            config.clone(),
            Some("198.18.0.1".parse().unwrap()),
            None,
            None,
            true,
        );
        assert!(gateway_conflict.misconfiguration().is_some());

        let proxy_conflict = ProxyResolvedState::active(
            config.clone(),
            None,
            None,
            Some("198.18.0.10".parse().unwrap()),
            true,
        );
        assert!(proxy_conflict.misconfiguration().is_some());

        let no_proxy = ProxyResolvedState::active(config, None, None, None, false);
        assert!(no_proxy.misconfiguration().is_some());
    }

    #[test]
    fn unknown_synthetic_ip_fails_closed() {
        let state = test_state("198.18.0.0/15", "");
        let allocated = state.allocate("albert.api.etalab.gouv.fr").unwrap();
        assert_eq!(
            state.resolve_target(std::net::SocketAddr::new(allocated.into(), 443)),
            Some(ProxyTargetResolution::Hostname {
                host: "albert.api.etalab.gouv.fr".to_string(),
                port: 443,
            })
        );
        let unknown: IpAddr = "198.18.99.99".parse().unwrap();
        assert_eq!(
            state.resolve_target(std::net::SocketAddr::new(unknown, 443)),
            Some(ProxyTargetResolution::UnknownSynthetic(unknown))
        );
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(
            state.resolve_target(std::net::SocketAddr::new(public, 443)),
            None
        );
    }

    #[test]
    fn bypass_matches_exact_and_suffix_and_blocks_synthetic_hijack() {
        let state = test_state("198.18.0.0/15", "exact.corp, .internal.fr, *.gouv.lan");
        assert!(state.is_bypassed("exact.corp"));
        assert!(!state.is_bypassed("sub.exact.corp"));
        assert!(state.is_bypassed("internal.fr"));
        assert!(state.is_bypassed("ldap.internal.fr"));
        assert!(!state.is_bypassed("evilinternal.fr"));
        assert!(state.is_bypassed("api.gouv.lan"));

        let internal_ip: IpAddr = "10.20.30.40".parse().unwrap();
        assert!(state.record_bypass_ips(&[internal_ip]));
        assert!(state.is_bypass_ip(internal_ip));

        let synthetic_ip: IpAddr = "198.18.0.5".parse().unwrap();
        assert!(!state.record_bypass_ips(&[synthetic_ip]));
        assert!(!state.is_bypass_ip(synthetic_ip));
    }

    #[tokio::test]
    async fn hostname_connect_sends_hostname_authority_and_user_agent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::proxy::ResolvedOutboundProxy;
        use crate::tcp::upstream::UpstreamTcpTarget;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                assert!(stream.read(&mut byte).await.unwrap() > 0);
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        });

        let state = std::sync::Arc::new(test_state("198.18.0.0/15", "corp.local"));
        let synthetic_ip = state.allocate("albert.api.etalab.gouv.fr").unwrap();
        let shared = crate::netstack::shared::SharedState::new(4);
        shared.set_proxy_resolved(state);
        let proxy = ResolvedOutboundProxy::HttpConnect {
            address: proxy_addr,
            credentials: None,
            user_agent: Some("curl/8.14.1".to_string()),
        };

        let _stream =
            UpstreamTcpTarget::direct(std::net::SocketAddr::new(synthetic_ip.into(), 443))
                .open_with_shared(Some(&proxy), Some(&shared))
                .await
                .expect("hostname CONNECT tunnel should succeed");
        let request = server.await.unwrap();
        assert_eq!(
            request,
            "CONNECT albert.api.etalab.gouv.fr:443 HTTP/1.1\r\n\
             Host: albert.api.etalab.gouv.fr:443\r\n\
             User-Agent: curl/8.14.1\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn unknown_synthetic_ip_fails_closed_without_dialing() {
        use tokio::net::TcpListener;

        use crate::proxy::ResolvedOutboundProxy;
        use crate::tcp::upstream::UpstreamTcpTarget;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy = ResolvedOutboundProxy::HttpConnect {
            address: proxy_addr,
            credentials: None,
            user_agent: None,
        };
        let state = std::sync::Arc::new(test_state("198.18.0.0/15", ""));
        let shared = crate::netstack::shared::SharedState::new(4);
        shared.set_proxy_resolved(state);

        let unknown = std::net::SocketAddr::new("198.18.99.99".parse().unwrap(), 443);
        let err = UpstreamTcpTarget::direct(unknown)
            .open_with_shared(Some(&proxy), Some(&shared))
            .await
            .expect_err("unknown synthetic IP must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let direct_err = UpstreamTcpTarget::direct(unknown)
            .open_with_shared(None, Some(&shared))
            .await
            .expect_err("unknown synthetic IP must also fail closed without proxy");
        assert_eq!(direct_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn bypass_routing_skips_proxy_only_for_non_synthetic_bypass_ips() {
        use crate::proxy::ResolvedOutboundProxy;

        let state = std::sync::Arc::new(test_state("198.18.0.0/15", "corp.local"));
        let internal_ip: IpAddr = "10.20.30.40".parse().unwrap();
        assert!(state.record_bypass_ips(&[internal_ip]));
        let synthetic_ip = IpAddr::V4(state.allocate("albert.api.etalab.gouv.fr").unwrap());
        let shared = crate::netstack::shared::SharedState::new(4);
        shared.set_proxy_resolved(state);
        let configured = Some(std::sync::Arc::new(ResolvedOutboundProxy::HttpConnect {
            address: "127.0.0.1:3128".parse().unwrap(),
            credentials: None,
            user_agent: None,
        }));

        let internal_dst = std::net::SocketAddr::new(internal_ip, 443);
        assert!(
            ResolvedOutboundProxy::select_for_destination_with_shared(
                &configured,
                internal_dst,
                internal_dst,
                &shared
            )
            .is_none()
        );
        let synthetic_dst = std::net::SocketAddr::new(synthetic_ip, 443);
        assert!(
            ResolvedOutboundProxy::select_for_destination_with_shared(
                &configured,
                synthetic_dst,
                synthetic_dst,
                &shared
            )
            .is_some()
        );
    }
}
