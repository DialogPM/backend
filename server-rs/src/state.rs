//! Shared server state handed to every handler.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::HeaderMap;
use sqlx::MySqlPool;

use crate::config::Config;
use crate::error::{rate_limited, ApiError};
use crate::push::Dispatcher;
use crate::ratelimit::{Limiter, Rule, Rules};
use crate::sealed::Issuer;
use crate::sms::SmsSender;
use crate::storage::Store;
use crate::ws::Hub;

pub struct Inner {
    pub cfg: Config,
    pub db: MySqlPool,
    pub store: Arc<dyn Store>,
    /// None disables phone verification.
    pub sms: Option<Arc<dyn SmsSender>>,
    pub limits: Rules,
    pub limiter: Limiter,
    pub prov: crate::api::provisioning::ProvisioningStore,
    /// Passkey challenges that already added a device (api/passkeys.rs).
    pub passkey_challenges: crate::api::passkeys::UsedChallenges,
    pub hub: Arc<Hub>,
    pub push: Arc<Dispatcher>,
    pub sealed: Issuer,
    /// zkgroup server parameters.
    pub zk: Arc<crate::zk::ZkParams>,
    /// Key transparency log (keytrans.rs).
    pub kt: Arc<crate::keytrans::KtLog>,
    /// Settings an admin can change at runtime (registration, limits); read with
    /// `settings.get()` instead of the corresponding `cfg` fields.
    pub settings: crate::settings::Runtime,
    /// Admin API (None: disabled).
    pub admin: Option<crate::admin::Admin>,
    /// Notifications of the admin app (admin/push.rs).
    pub admin_push: crate::admin::push::Handle,
    /// Attachment uploads in progress per account.
    pub uploads: crate::api::attachments::UploadSlots,
    /// Resumable uploads being put together (api/attachment_uploads.rs).
    pub assembling: crate::api::attachment_uploads::Assembling,
    /// Countries of addresses, for daily totals only (geoip.rs).
    pub geoip: crate::geoip::Shared,
    /// Network operators of addresses, for the reports of bad calls only (geoip.rs).
    pub geoip_asn: crate::geoip::Shared<crate::geoip::Asn>,
    /// Map tiles through this server (tiles.rs); None when off.
    pub tiles: Option<Arc<crate::tiles::Tiles>>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl Inner {
    /// Consumes a token for `key` under `rule`; 429 when exhausted.
    pub fn rate_limit(&self, key: &str, rule: Rule) -> Result<(), ApiError> {
        self.limiter.allow(key, rule).map_err(|wait| {
            crate::metrics::rate_limited(key);
            rate_limited(wait)
        })
    }

    /// Consumes `n` tokens for `key` under `rule` (fan-outs); 429 when exhausted.
    pub fn rate_limit_n(&self, key: &str, rule: Rule, n: u32) -> Result<(), ApiError> {
        self.limiter.allow_n(key, rule, n).map_err(|wait| {
            crate::metrics::rate_limited(key);
            rate_limited(wait)
        })
    }

    /// Country of the client, for the daily totals (None without a GeoIP database).
    pub fn client_country(&self, headers: &HeaderMap, peer: SocketAddr) -> Option<crate::geoip::Country> {
        if !self.geoip.enabled() {
            return None;
        }
        // The whole address: the /64 form the rate limits use is not an address to look up.
        let ip = client_addr_from(&self.cfg.trusted_proxy_header, &self.cfg.trusted_proxies, headers, peer);
        self.geoip.country(ip)
    }

    /// Country and network operator of the client, for a report of a bad call (api/calls.rs):
    /// each None without its database. The address is found the same way as for the country
    /// totals, looked up in memory and dropped here; it is not returned, stored or logged.
    pub fn client_network(&self, headers: &HeaderMap, peer: SocketAddr) -> (Option<crate::geoip::Country>, Option<crate::geoip::Operator>) {
        if !self.geoip.enabled() && !self.geoip_asn.enabled() {
            return (None, None);
        }
        let ip = client_addr_from(&self.cfg.trusted_proxy_header, &self.cfg.trusted_proxies, headers, peer);
        let country = self.geoip.country(ip).filter(|c| *c != crate::geoip::UNKNOWN);
        (country, self.geoip_asn.operator(ip))
    }

    /// Client address for rate limits and statistics, honouring the configured trusted proxy
    /// header when the connection comes from a trusted proxy (see [`client_ip_from`]).
    pub fn client_ip(&self, headers: &HeaderMap, peer: SocketAddr) -> String {
        client_ip_from(&self.cfg.trusted_proxy_header, &self.cfg.trusted_proxies, headers, peer)
    }
}

/// A server for tests that go through the router: in-memory storage, no provider of anything.
#[cfg(test)]
pub fn test_state(cfg: Config, db: MySqlPool, admin_push: crate::admin::push::Handle) -> AppState {
    AppState(Arc::new(Inner {
        store: Arc::new(crate::storage::Memory::default()),
        sms: None,
        limits: Rules::default(),
        limiter: Limiter::new(),
        prov: Default::default(),
        passkey_challenges: Default::default(),
        hub: Hub::new(db.clone()),
        push: Dispatcher::new(None, None, db.clone()),
        sealed: Issuer::new(&cfg.server_secret).unwrap(),
        zk: Arc::new(crate::zk::ZkParams::new(&cfg.server_secret)),
        kt: Arc::new(crate::keytrans::KtLog::new(&cfg.server_secret)),
        settings: crate::settings::Runtime::new(crate::settings::Settings::from_config(&cfg)),
        admin: crate::admin::Admin::new(&cfg),
        admin_push,
        uploads: Default::default(),
        assembling: Default::default(),
        geoip: crate::geoip::Shared::new(""),
        geoip_asn: crate::geoip::Shared::new(""),
        tiles: None,
        cfg,
        db,
    }))
}

/// An address block (`10.0.0.0/8`, `2001:db8::/32`; a bare address is a block of one).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cidr {
    addr: std::net::IpAddr,
    bits: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (addr, bits) = match s.trim().split_once('/') {
            Some((a, b)) => (a.parse::<std::net::IpAddr>().ok()?.to_canonical(), b.parse::<u8>().ok()?),
            None => {
                let a = s.trim().parse::<std::net::IpAddr>().ok()?.to_canonical();
                (a, if a.is_ipv4() { 32 } else { 128 })
            }
        };
        (bits <= if addr.is_ipv4() { 32 } else { 128 }).then_some(Cidr { addr, bits })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        use std::net::IpAddr::{V4, V6};
        match (self.addr, ip.to_canonical()) {
            (V4(a), V4(b)) => self.bits == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - self.bits as u32) == 0,
            (V6(a), V6(b)) => self.bits == 0 || (u128::from(a) ^ u128::from(b)) >> (128 - self.bits as u32) == 0,
            _ => false,
        }
    }
}

/// Addresses a reverse proxy of the same deployment connects from when nothing is configured:
/// loopback, the private IPv4 ranges (a container network's gateway), link-local and IPv6
/// unique local addresses. Nobody on the internet connects from these.
fn is_local_peer(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local(),
        std::net::IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// One customer of an IPv6 provider has a whole /64 (often more): counting every address of
/// it on its own would give it 2^64 separate budgets. Rate limits and statistics use the /64.
fn rate_key(ip: std::net::IpAddr) -> String {
    match ip.to_canonical() {
        std::net::IpAddr::V6(a) => {
            let s = a.segments();
            format!("{}/64", std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4.to_string(),
    }
}

/// The address of a client as rate limits see it.
///
/// Without a trusted header it is the peer of the connection. With one, the header is only
/// believed when the connection itself comes from a trusted proxy: one of `trusted_proxies`
/// (CHATAPP_TRUSTED_PROXIES), or, when that list is empty, a local address (loopback, private,
/// link-local). Anyone else could write whatever they like in it, so their peer address is
/// used. Within the header the entries are read from the right (each proxy appends the address
/// it saw; a line the client sent itself comes first): the first one that is not a trusted
/// proxy is the client. IPv6 addresses are reduced to their /64.
pub fn client_ip_from(trusted_header: &str, trusted_proxies: &[Cidr], headers: &HeaderMap, peer: SocketAddr) -> String {
    rate_key(client_addr_from(trusted_header, trusted_proxies, headers, peer))
}

/// The client's whole address, found as [`client_ip_from`] describes (for the country lookup).
pub fn client_addr_from(trusted_header: &str, trusted_proxies: &[Cidr], headers: &HeaderMap, peer: SocketAddr) -> std::net::IpAddr {
    let peer_ip = peer.ip().to_canonical();
    // Without a configured list the proxies are the local addresses, for the peer and for
    // the hops named in the header alike (two local proxies in a row).
    let trusted = |ip: std::net::IpAddr| {
        if trusted_proxies.is_empty() {
            is_local_peer(ip)
        } else {
            trusted_proxies.iter().any(|c| c.contains(ip))
        }
    };
    if trusted_header.is_empty() || !trusted(peer_ip) {
        return peer_ip;
    }
    let lines: Vec<&str> = headers.get_all(trusted_header).iter().filter_map(|v| v.to_str().ok()).collect();
    for entry in lines.iter().rev().flat_map(|l| l.rsplit(',')) {
        match entry.trim().parse::<std::net::IpAddr>() {
            // Another of our own proxies (a CDN in front of the reverse proxy): look further left.
            Ok(ip) if trusted(ip.to_canonical()) => continue,
            Ok(ip) => return ip.to_canonical(),
            // Not an address: nothing left of it can be trusted either.
            Err(_) => break,
        }
    }
    peer_ip
}

/// [`client_ip_from`] with no configured proxy list.
#[cfg(test)]
fn client_ip(trusted_header: &str, headers: &HeaderMap, peer: SocketAddr) -> String {
    client_ip_from(trusted_header, &[], headers, peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn client_ip_uses_the_proxys_entry() {
        let peer: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let mut h = HeaderMap::new();
        // No trusted header configured: the peer, whatever the client sends.
        h.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        assert_eq!(client_ip("", &h, peer), "10.0.0.2");
        // One line: its right-most entry (the one our proxy appended).
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 203.0.113.7"));
        assert_eq!(client_ip("X-Forwarded-For", &h, peer), "203.0.113.7");
        // The client's own line first, the proxy's line after it: the proxy's counts.
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        h.append("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
        assert_eq!(client_ip("X-Forwarded-For", &h, peer), "198.51.100.9");
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        h.append("x-forwarded-for", HeaderValue::from_static("5.6.7.8, 198.51.100.9"));
        assert_eq!(client_ip("X-Forwarded-For", &h, peer), "198.51.100.9");
        // IPv4-mapped IPv6 is shown as IPv4; garbage falls back to the peer.
        let mut h = HeaderMap::new();
        h.append("x-real-ip", HeaderValue::from_static("::ffff:192.0.2.1"));
        assert_eq!(client_ip("X-Real-IP", &h, peer), "192.0.2.1");
        let mut h = HeaderMap::new();
        h.append("x-real-ip", HeaderValue::from_static("not an address"));
        assert_eq!(client_ip("X-Real-IP", &h, peer), "10.0.0.2");
    }

    fn xff(lines: &[&'static str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append("x-forwarded-for", HeaderValue::from_static(l));
        }
        h
    }

    #[test]
    fn the_header_is_believed_only_from_a_proxy() {
        let h = xff(&["203.0.113.7"]);
        // A connection from the internet with the header written by the client itself.
        let outside: SocketAddr = "198.51.100.20:4000".parse().unwrap();
        assert_eq!(client_ip("X-Forwarded-For", &h, outside), "198.51.100.20");
        // Local peers (our reverse proxy on the same host or container network) are believed.
        for local in ["127.0.0.1:1", "172.18.0.1:1", "192.168.1.5:1", "[::1]:1", "[fd00::1]:1"] {
            assert_eq!(client_ip("X-Forwarded-For", &h, local.parse().unwrap()), "203.0.113.7", "{local}");
        }
        // With a configured list only its members are, local or not.
        let proxies = [Cidr::parse("198.51.100.0/24").unwrap()];
        assert_eq!(client_ip_from("X-Forwarded-For", &proxies, &h, outside), "203.0.113.7");
        assert_eq!(client_ip_from("X-Forwarded-For", &proxies, &h, "172.18.0.1:1".parse().unwrap()), "172.18.0.1");
    }

    #[test]
    fn trusted_hops_are_skipped_from_the_right() {
        // client -> CDN (203.0.113.0/24) -> reverse proxy (10.0.0.2) -> server
        let proxies = [Cidr::parse("203.0.113.0/24").unwrap(), Cidr::parse("10.0.0.2").unwrap()];
        let peer: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let h = xff(&["6.6.6.6, 192.0.2.44, 203.0.113.9"]);
        assert_eq!(client_ip_from("X-Forwarded-For", &proxies, &h, peer), "192.0.2.44");
        // Every entry is one of ours: the peer.
        let h = xff(&["203.0.113.9"]);
        assert_eq!(client_ip_from("X-Forwarded-For", &proxies, &h, peer), "10.0.0.2");
        // Something that is not an address stops the walk: what is left of it is not believed.
        let h = xff(&["192.0.2.44, junk, 203.0.113.9"]);
        assert_eq!(client_ip_from("X-Forwarded-For", &proxies, &h, peer), "10.0.0.2");
    }

    #[test]
    fn ipv6_clients_are_counted_by_their_64() {
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let a = client_ip("X-Forwarded-For", &xff(&["2001:db8:1:2:aaaa:bbbb:cccc:dddd"]), peer);
        let b = client_ip("X-Forwarded-For", &xff(&["2001:db8:1:2::1"]), peer);
        let other = client_ip("X-Forwarded-For", &xff(&["2001:db8:1:3::1"]), peer);
        assert_eq!(a, "2001:db8:1:2::/64");
        assert_eq!(a, b);
        assert_ne!(a, other);
        // Without a proxy: the peer's own /64.
        assert_eq!(client_ip("", &HeaderMap::new(), "[2001:db8:9:9:1:2:3:4]:443".parse().unwrap()), "2001:db8:9:9::/64");
        // An IPv4 address mapped into IPv6 stays an IPv4 address.
        assert_eq!(client_ip("", &HeaderMap::new(), "[::ffff:192.0.2.1]:443".parse().unwrap()), "192.0.2.1");
    }

    /// The country lookup needs the address itself, not the /64 the limits count by.
    #[test]
    fn the_country_lookup_gets_the_whole_address() {
        let peer: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let ip = client_addr_from("X-Forwarded-For", &[], &xff(&["2001:db8:1:2:aaaa:bbbb:cccc:dddd"]), peer);
        assert_eq!(ip, "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse::<std::net::IpAddr>().unwrap());
        let ip = client_addr_from("", &[], &HeaderMap::new(), "[2001:db8:9:9:1:2:3:4]:443".parse().unwrap());
        assert_eq!(ip.to_string(), "2001:db8:9:9:1:2:3:4");
    }

    /// Two proxies of the deployment in a row, nothing configured: the inner one is local too.
    #[test]
    fn local_hops_in_the_header_are_skipped_without_a_configured_list() {
        let peer: SocketAddr = "172.18.0.1:1".parse().unwrap();
        assert_eq!(client_ip("X-Forwarded-For", &xff(&["203.0.113.7, 10.0.0.5"]), peer), "203.0.113.7");
        // A local address the client wrote itself is still not believed over what a proxy saw.
        assert_eq!(client_ip("X-Forwarded-For", &xff(&["10.9.9.9, 203.0.113.7"]), peer), "203.0.113.7");
        // Only local addresses: the peer.
        assert_eq!(client_ip("X-Forwarded-For", &xff(&["10.0.0.5"]), peer), "172.18.0.1");
    }

    #[test]
    fn cidr_blocks() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains("10.1.200.3".parse().unwrap()));
        assert!(!c.contains("10.2.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.1.0.9".parse().unwrap()));
        assert!(Cidr::parse("2001:db8::/32").unwrap().contains("2001:db8:ffff::1".parse().unwrap()));
        assert!(!Cidr::parse("2001:db8::/32").unwrap().contains("10.1.0.1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        for bad in ["", "10.0.0.0/33", "nope/8", "::/129", "10.0.0.0/x"] {
            assert!(Cidr::parse(bad).is_none(), "{bad}");
        }
    }
}
