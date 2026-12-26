//! Strict parsing of security-sensitive HTTP headers and client addresses.

use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, request::Parts},
};
use secrecy::SecretString;

use crate::{config::TrustedProxies, error::AppError};

const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
const FORWARDED_FOR_HEADER: &str = "x-forwarded-for";
const MAX_BEARER_TOKEN_BYTES: usize = 4_096;
const MAX_AUTHORIZATION_HEADER_BYTES: usize = "Bearer ".len() + MAX_BEARER_TOKEN_BYTES;
const MAX_FORWARDED_FOR_BYTES: usize = 1_024;

/// TCP peer address when the listener was started with connection info.
#[derive(Clone, Copy, Debug)]
pub(super) struct PeerAddress(pub(super) Option<SocketAddr>);

impl<S> FromRequestParts<S> for PeerAddress
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        )))
    }
}

/// Who sent a request, as far as Hook can believe it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Sender {
    pub(super) ip: IpAddr,
    /// `ip` belongs to one of Hook's own proxies: nobody credible said who is
    /// behind it.
    pub(super) is_trusted_proxy: bool,
}

/// Resolves who sent a request that may have come through trusted proxies.
pub(super) fn sender(
    headers: &HeaderMap,
    peer: PeerAddress,
    proxies: &TrustedProxies,
) -> Result<Sender, AppError> {
    let networks = match proxies {
        TrustedProxies::Counted(hops) => {
            return counted_sender(headers, peer, *hops).map(|ip| Sender {
                ip,
                is_trusted_proxy: false,
            });
        }
        TrustedProxies::Networks(networks) => networks,
    };
    let is_proxy = |ip: IpAddr| networks.iter().any(|network| network.contains(&ip));
    let peer = peer
        .0
        .map(|address| address.ip().to_canonical())
        .ok_or_else(no_peer_address)?;
    // Only a proxy may name somebody else. From anybody else the header is a claim.
    let named = if is_proxy(peer) {
        last_outside(headers, is_proxy)
    } else {
        None
    };
    Ok(Sender {
        ip: named.unwrap_or(peer),
        is_trusted_proxy: named.is_none() && is_proxy(peer),
    })
}

/// The last address in `X-Forwarded-For` that is not one of our proxies. Every
/// proxy appends the address it saw, so nothing left of that one is certain, and
/// nothing left of an entry that is no address either.
fn last_outside(headers: &HeaderMap, is_proxy: impl Fn(IpAddr) -> bool) -> Option<IpAddr> {
    let lines = headers
        .get_all(FORWARDED_FOR_HEADER)
        .iter()
        .collect::<Vec<_>>();
    // Split as bytes: a sender can put anything in front of what a proxy appends.
    for entry in lines
        .into_iter()
        .rev()
        .flat_map(|line| line.as_bytes().rsplit(|byte| *byte == b','))
    {
        let entry = std::str::from_utf8(entry).ok()?.trim();
        if entry.is_empty() {
            continue;
        }
        let ip = parse_forwarded_ip(entry).ok()?.to_canonical();
        if !is_proxy(ip) {
            return Some(ip);
        }
    }
    None
}

fn no_peer_address() -> AppError {
    AppError::internal(anyhow::anyhow!("listener did not provide peer addresses"))
}

/// Resolves the client address behind a known number of trusted proxies.
///
/// With zero trusted hops the TCP peer is the client and `X-Forwarded-For`
/// is ignored, so a direct client cannot spoof its address. With `n` hops the
/// client is the `n`-th address from the right of the header; a header with
/// fewer entries did not traverse every trusted proxy and falls back to the
/// peer address.
fn counted_sender(
    headers: &HeaderMap,
    peer: PeerAddress,
    trusted_proxy_hops: u8,
) -> Result<IpAddr, AppError> {
    let peer_ip = peer.0.map(|address| address.ip());
    if trusted_proxy_hops == 0 {
        return peer_ip.ok_or_else(no_peer_address);
    }
    let forwarded = headers
        .get_all(FORWARDED_FOR_HEADER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect::<Vec<_>>();
    let total_bytes = forwarded.iter().map(|entry| entry.len()).sum::<usize>();
    if total_bytes > MAX_FORWARDED_FOR_BYTES {
        return Err(AppError::bad_request("header_too_large"));
    }
    let hops = usize::from(trusted_proxy_hops);
    if forwarded.len() >= hops
        && let Some(entry) = forwarded.get(forwarded.len() - hops)
        && let Ok(ip) = parse_forwarded_ip(entry)
    {
        return Ok(ip);
    }
    peer_ip.ok_or_else(no_peer_address)
}

fn parse_forwarded_ip(entry: &str) -> Result<IpAddr, std::net::AddrParseError> {
    let entry = entry.trim_matches(|character| character == '"' || character == '\'');
    if let Ok(socket) = entry.parse::<SocketAddr>() {
        return Ok(socket.ip());
    }
    entry
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
}

/// Extracts the bearer token every authenticated route requires: a Silicon
/// Accounts access token issued to Hook. Hook accepts no proofs: the bearer
/// token is the only credential a Carbon or Silicon presents.
pub(super) fn bearer_token(headers: &HeaderMap) -> Result<SecretString, AppError> {
    optional_bearer(headers)?.ok_or(AppError::Unauthenticated)
}

pub(super) fn idempotency_key(headers: &HeaderMap) -> Result<String, AppError> {
    let value = required_header_bounded(headers, IDEMPOTENCY_KEY_HEADER, 255)?;
    let valid =
        (8..=255).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_graphic());
    if !valid {
        return Err(AppError::validation("invalid_idempotency_key"));
    }
    Ok(value)
}

pub(super) fn require_json(headers: &HeaderMap) -> Result<(), AppError> {
    if header_count(headers, http::header::CONTENT_TYPE.as_str()) != 1 {
        return Err(AppError::UnsupportedMediaType);
    }
    let media_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if !media_type.is_some_and(|value| value.eq_ignore_ascii_case("application/json")) {
        return Err(AppError::UnsupportedMediaType);
    }
    Ok(())
}

/// Collects header fields in wire order for exact capture.
///
/// Values that are not UTF-8 are replaced lossily; HTTP header values are
/// opaque bytes, but every provider signing scheme works in ASCII.
pub(super) fn capture_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn optional_bearer(headers: &HeaderMap) -> Result<Option<SecretString>, AppError> {
    let Some(value) = optional_header_bounded(
        headers,
        http::header::AUTHORIZATION.as_str(),
        MAX_AUTHORIZATION_HEADER_BYTES,
    )?
    else {
        return Ok(None);
    };
    let (scheme, token) = value.split_once(' ').ok_or(AppError::Unauthenticated)?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || token.is_empty()
        || token.len() > MAX_BEARER_TOKEN_BYTES
        || token.contains(char::is_whitespace)
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(AppError::Unauthenticated);
    }
    Ok(Some(SecretString::from(token.to_owned())))
}

fn required_header_bounded(
    headers: &HeaderMap,
    name: &str,
    maximum_bytes: usize,
) -> Result<String, AppError> {
    optional_header_bounded(headers, name, maximum_bytes)?
        .ok_or_else(|| AppError::bad_request("missing_required_header"))
}

fn optional_header_bounded(
    headers: &HeaderMap,
    name: &str,
    maximum_bytes: usize,
) -> Result<Option<String>, AppError> {
    if header_count(headers, name) > 1 {
        return Err(AppError::bad_request("duplicate_header"));
    }
    let Some(value) = headers.get(name) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| AppError::bad_request("invalid_header_encoding"))?;
    if value.is_empty() {
        return Err(AppError::bad_request("empty_header"));
    }
    if value.len() > maximum_bytes {
        return Err(AppError::bad_request("header_too_large"));
    }
    Ok(Some(value.to_owned()))
}

fn header_count(headers: &HeaderMap, name: &str) -> usize {
    headers.get_all(name).iter().count()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use axum::http::{HeaderMap, HeaderValue};
    use secrecy::ExposeSecret as _;

    use super::{
        PeerAddress, Sender, bearer_token, counted_sender, idempotency_key, require_json, sender,
    };
    use crate::config::TrustedProxies;

    fn peer() -> PeerAddress {
        PeerAddress(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            443,
        )))
    }

    #[test]
    fn parses_an_unambiguous_bearer() -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer token_123"),
        );

        assert_eq!(bearer_token(&headers)?.expose_secret(), "token_123");
        Ok(())
    }

    #[test]
    fn rejects_missing_or_malformed_bearers() {
        assert!(bearer_token(&HeaderMap::new()).is_err());
        for value in [
            "Basic dXNlcjpwYXNz",
            "Bearer",
            "Bearer ",
            "Bearer two words",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", HeaderValue::from_static(value));
            assert!(bearer_token(&headers).is_err(), "{value:?} is not a bearer");
        }
    }

    #[test]
    fn idempotency_key_excludes_spaces() {
        let mut headers = HeaderMap::new();
        headers.insert("idempotency-key", HeaderValue::from_static("has space"));
        assert!(idempotency_key(&headers).is_err());
    }

    #[test]
    fn rejects_duplicate_security_headers() {
        let mut headers = HeaderMap::new();
        headers.append("authorization", HeaderValue::from_static("Bearer first"));
        headers.append("authorization", HeaderValue::from_static("Bearer second"));

        assert!(bearer_token(&headers).is_err());
    }

    #[test]
    fn accepts_case_insensitive_json_media_type_with_parameters() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; charset=utf-8"),
        );

        assert!(require_json(&headers).is_ok());
    }

    #[test]
    fn client_ip_ignores_forwarding_without_trusted_proxies()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(
            counted_sender(&headers, peer(), 0)?,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert!(counted_sender(&headers, PeerAddress(None), 0).is_err());
        Ok(())
    }

    #[test]
    fn client_ip_walks_back_through_trusted_proxies() -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.9, 10.0.0.1"),
        );
        assert_eq!(
            counted_sender(&headers, peer(), 1)?,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            counted_sender(&headers, peer(), 2)?,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        );
        assert_eq!(
            counted_sender(&headers, peer(), 4)?,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            "too few entries falls back to the peer"
        );

        let mut ipv6 = HeaderMap::new();
        ipv6.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::7]:4433"),
        );
        assert_eq!(
            counted_sender(&ipv6, peer(), 1)?,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7))
        );
        Ok(())
    }
    fn trusted(networks: &[&str]) -> Result<TrustedProxies, Box<dyn std::error::Error>> {
        let networks = networks
            .iter()
            .map(|network| network.parse())
            .collect::<Result<_, _>>()?;
        Ok(TrustedProxies::Networks(networks))
    }

    fn from(address: &str) -> Result<PeerAddress, Box<dyn std::error::Error>> {
        Ok(PeerAddress(Some(address.parse()?)))
    }

    /// The sender of a request from `peer` with these `X-Forwarded-For` lines.
    fn seen(peer: &str, lines: &[&[u8]]) -> Result<(String, bool), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append("x-forwarded-for", HeaderValue::from_bytes(line)?);
        }
        let proxies = trusted(&["10.0.0.0/16", "2001:db8:1::/48"])?;
        let Sender {
            ip,
            is_trusted_proxy,
        } = sender(&headers, from(peer)?, &proxies)?;
        Ok((ip.to_string(), is_trusted_proxy))
    }

    #[test]
    fn only_a_proxy_in_a_trusted_network_names_the_sender() -> Result<(), Box<dyn std::error::Error>>
    {
        let named = |ip: &str| (ip.to_owned(), false);
        let proxy = |ip: &str| (ip.to_owned(), true);
        let balancer = "10.0.3.7:40100";
        assert_eq!(seen(balancer, &[b"203.0.113.9"])?, named("203.0.113.9"));
        // What the sender wrote itself stands left of what the balancer added.
        assert_eq!(
            seen(balancer, &[b"198.51.100.1, 203.0.113.9"])?,
            named("203.0.113.9")
        );
        assert_eq!(
            seen(balancer, &[b"10.0.9.9, 203.0.113.9"])?,
            named("203.0.113.9")
        );
        assert_eq!(
            seen(balancer, &[b"\xff\xfe, 203.0.113.9"])?,
            named("203.0.113.9")
        );
        assert_eq!(
            seen(balancer, &[b"198.51.100.1", b"203.0.113.9:4433"])?,
            named("203.0.113.9")
        );
        // Several of our own proxies in a row.
        assert_eq!(
            seen(balancer, &[b"203.0.113.9, 10.0.8.8, 2001:db8:1::5"])?,
            named("203.0.113.9")
        );
        assert_eq!(
            seen("[::ffff:10.0.3.7]:40100", &[b"::ffff:203.0.113.9"])?,
            named("203.0.113.9")
        );
        // Nobody credible named the sender, so it is the proxy, and marked as one.
        let nobody: [&[&[u8]]; 6] = [
            &[],
            &[b""],
            &[b"10.0.9.9"],
            &[b"unknown"],
            &[b"203.0.113.9, unknown"],
            &[b"203.0.113.9, \xff"],
        ];
        for lines in nobody {
            assert_eq!(seen(balancer, lines)?, proxy("10.0.3.7"), "{lines:?}");
        }
        // From outside, the header is only a claim, also about our own network.
        let claims: [&[u8]; 3] = [b"198.51.100.1", b"10.0.3.7", b"unknown"];
        for claim in claims {
            assert_eq!(seen("192.0.2.4:1234", &[claim])?, named("192.0.2.4"));
        }
        assert!(
            sender(
                &HeaderMap::new(),
                PeerAddress(None),
                &trusted(&["10.0.0.0/16"])?
            )
            .is_err()
        );
        Ok(())
    }
}
