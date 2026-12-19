use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use url::{Host, Url};
use warpgate_common::FORBIDDEN_WILDCARD_SUFFIXES;

use crate::error::EgressProxyError;

/// Supported proxy origin schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginScheme {
    Http,
    Https,
}

impl OriginScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

impl fmt::Display for OriginScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical `(scheme, host, port)` tuple with default ports (80/443) normalized.
///
/// IPv6 hosts are stored without surrounding brackets (e.g. `2001:db8::1`),
/// while [`Display`] and [`Self::authority`] format them with brackets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedOrigin {
    pub scheme: OriginScheme,
    pub host: String,
    pub port: u16,
}

impl NormalizedOrigin {
    /// Parses a strict origin string (`scheme://host[:port]`, optional trailing `/`).
    ///
    /// Rejects userinfo, non-root paths, query strings, fragments, wildcards, and schemes other
    /// than `http` and `https`.
    pub fn parse_origin(input: &str) -> Result<Self, EgressProxyError> {
        let (url, trimmed) = parse_strict_origin_url(input)?;
        Self::from_url(&url, trimmed)
    }

    /// Extracts the normalized origin from a full HTTP(S) URL, ignoring path, query,
    /// fragment, and userinfo.
    pub fn parse_from_url(input: &str) -> Result<Self, EgressProxyError> {
        let trimmed = input.trim();
        let url = Url::parse(trimmed).map_err(|e| EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(trimmed),
            reason: e.to_string(),
        })?;
        Self::from_url(&url, trimmed)
    }

    /// Extracts the normalized origin from an already-parsed [`Url`].
    pub fn from_url(url: &Url, raw_label: &str) -> Result<Self, EgressProxyError> {
        let (scheme, port) = parse_scheme_and_port(url, raw_label)?;

        let host = match url.host() {
            Some(Host::Domain(domain)) => {
                let normalized = domain.to_ascii_lowercase();
                if normalized.is_empty() {
                    return Err(EgressProxyError::InvalidOrigin {
                        origin: sanitize_for_error(raw_label),
                        reason: "empty host".to_owned(),
                    });
                }
                if normalized.contains('*') {
                    return Err(EgressProxyError::InvalidOrigin {
                        origin: sanitize_for_error(raw_label),
                        reason: "wildcard '*' is not allowed in exact origin host".to_owned(),
                    });
                }
                normalized
            }
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => {
                return Err(EgressProxyError::InvalidOrigin {
                    origin: sanitize_for_error(raw_label),
                    reason: "missing host".to_owned(),
                });
            }
        };

        Ok(Self { scheme, host, port })
    }

    /// Parses a `CONNECT` authority (`host:port` or `[ipv6]:port`) as an HTTPS origin.
    pub fn from_connect_authority(authority: &str) -> Result<Self, EgressProxyError> {
        let trimmed = authority.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
            || trimmed.contains("://")
        {
            return Err(EgressProxyError::InvalidRequest(
                "invalid CONNECT authority".to_owned(),
            ));
        }

        // CONNECT requires an explicit numeric port per RFC 9110 §9.3.6.
        let (host_part, port_part) = split_authority_host_port(trimmed, true)?;
        let port = parse_explicit_port(port_part)?;
        let synthetic = format!("https://{host_part}:{port}");
        Self::parse_origin(&synthetic)
    }

    /// Parses a `Host` header value (`host` or `host:port` or `[ipv6]:port`) under `scheme`,
    /// defaulting bare hosts to `scheme.default_port()` (`80` for HTTP, `443` for HTTPS).
    pub fn from_host_header_for_scheme(
        host_header: &str,
        scheme: OriginScheme,
    ) -> Result<Self, EgressProxyError> {
        let trimmed = host_header.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('@')
            || trimmed.contains("://")
        {
            return Err(EgressProxyError::InvalidRequest(
                "invalid Host header".to_owned(),
            ));
        }

        let (host_part, port_part) = split_authority_host_port(trimmed, false)?;
        let scheme_str = scheme.as_str();
        let synthetic = if port_part.is_empty() {
            format!("{scheme_str}://{host_part}")
        } else {
            let port = parse_explicit_port(port_part)?;
            format!("{scheme_str}://{host_part}:{port}")
        };
        Self::parse_origin(&synthetic)
    }

    /// Parses an HTTP `Host` header value (`host` or `host:port` or `[ipv6]:port`)
    /// as an HTTP origin (defaulting port to 80).
    pub fn from_http_host_header(host_header: &str) -> Result<Self, EgressProxyError> {
        Self::from_host_header_for_scheme(host_header, OriginScheme::Http)
    }

    /// Parses an HTTPS `Host` header value (`host` or `host:port` or `[ipv6]:port`)
    /// as an HTTPS origin (defaulting port to 443).
    pub fn from_https_host_header(host_header: &str) -> Result<Self, EgressProxyError> {
        Self::from_host_header_for_scheme(host_header, OriginScheme::Https)
    }

    /// Formats `host` or `[ipv6]` with `:port` only when non-default.
    pub fn host_header_value(&self) -> String {
        let formatted_host = self.formatted_host();
        if self.port == self.scheme.default_port() {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Formats `host:port` (or `[ipv6]:port`) unconditionally.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.formatted_host(), self.port)
    }

    /// Formats the host with brackets if it is an IPv6 literal.
    pub fn formatted_host(&self) -> String {
        if self.host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// Returns the host as an [`IpAddr`] if it is an IP literal.
    pub fn host_ip(&self) -> Option<IpAddr> {
        self.host.parse::<IpAddr>().ok()
    }
}

impl fmt::Display for NormalizedOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme, self.authority())
    }
}

/// Canonical `(scheme, suffix, port)` tuple for an explicit wildcard subdomain origin
/// (`http://*.<domain>[:port]` or `https://*.<domain>[:port]`), with default ports (80/443)
/// normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WildcardOrigin {
    pub scheme: OriginScheme,
    pub suffix: String,
    pub port: u16,
}

impl WildcardOrigin {
    /// Parses a strict wildcard origin string (`scheme://*.<domain>[:port]`, optional trailing `/`).
    pub fn parse_origin(input: &str) -> Result<Self, EgressProxyError> {
        let (url, trimmed) = parse_strict_origin_url(input)?;
        Self::from_url(&url, trimmed)
    }

    /// Extracts and validates a wildcard origin from an already-parsed [`Url`].
    pub fn from_url(url: &Url, raw_label: &str) -> Result<Self, EgressProxyError> {
        let (scheme, port) = parse_scheme_and_port(url, raw_label)?;
        let host = match url.host() {
            Some(Host::Domain(domain)) => domain.to_ascii_lowercase(),
            Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
                return Err(EgressProxyError::InvalidOrigin {
                    origin: sanitize_for_error(raw_label),
                    reason: "wildcard origin must not target an IP literal".to_owned(),
                });
            }
            None => {
                return Err(EgressProxyError::InvalidOrigin {
                    origin: sanitize_for_error(raw_label),
                    reason: "missing host".to_owned(),
                });
            }
        };

        let suffix = validate_wildcard_host(&host, raw_label)?;
        Ok(Self {
            scheme,
            suffix,
            port,
        })
    }

    /// Returns `true` if `origin` is a strict subdomain match for this wildcard:
    /// matching scheme and port, non-IP host, and `origin.host` ending with `.<suffix>`
    /// with at least one non-empty leading label.
    pub fn matches(&self, origin: &NormalizedOrigin) -> bool {
        if self.scheme != origin.scheme || self.port != origin.port || origin.host_ip().is_some() {
            return false;
        }
        origin
            .host
            .strip_suffix(self.suffix.as_str())
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|prefix| {
                !prefix.is_empty() && prefix.split('.').all(|label| !label.is_empty())
            })
    }
}

impl fmt::Display for WildcardOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://*.{}:{}", self.scheme, self.suffix, self.port)
    }
}

/// Set of normalized allowed origins (exact and explicit wildcard subdomain entries) for an RBI
/// session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OriginAllowlist {
    origins: HashSet<NormalizedOrigin>,
    wildcards: HashSet<WildcardOrigin>,
}

impl OriginAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_strings<'a>(
        origins: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, EgressProxyError> {
        let mut exact = HashSet::new();
        let mut wildcards = HashSet::new();
        for raw in origins {
            match parse_allowlist_entry(raw)? {
                AllowlistEntry::Exact(origin) => {
                    exact.insert(origin);
                }
                AllowlistEntry::Wildcard(wildcard) => {
                    wildcards.insert(wildcard);
                }
            }
        }
        Ok(Self {
            origins: exact,
            wildcards,
        })
    }

    pub fn insert(&mut self, origin: NormalizedOrigin) {
        self.origins.insert(origin);
    }

    pub fn insert_wildcard(&mut self, wildcard: WildcardOrigin) {
        self.wildcards.insert(wildcard);
    }

    pub fn is_allowed(&self, origin: &NormalizedOrigin) -> bool {
        if self.origins.contains(origin) {
            return true;
        }
        if origin.host_ip().is_some() {
            return false;
        }
        self.wildcards.iter().any(|w| w.matches(origin))
    }

    pub fn len(&self) -> usize {
        self.origins.len() + self.wildcards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.origins.is_empty() && self.wildcards.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &NormalizedOrigin> {
        self.origins.iter()
    }

    pub fn wildcards(&self) -> impl Iterator<Item = &WildcardOrigin> {
        self.wildcards.iter()
    }
}

enum AllowlistEntry {
    Exact(NormalizedOrigin),
    Wildcard(WildcardOrigin),
}

fn parse_allowlist_entry(input: &str) -> Result<AllowlistEntry, EgressProxyError> {
    let (url, trimmed) = parse_strict_origin_url(input)?;
    if matches!(url.host(), Some(Host::Domain(domain)) if domain.contains('*')) {
        Ok(AllowlistEntry::Wildcard(WildcardOrigin::from_url(
            &url, trimmed,
        )?))
    } else {
        Ok(AllowlistEntry::Exact(NormalizedOrigin::from_url(
            &url, trimmed,
        )?))
    }
}

fn parse_strict_origin_url(input: &str) -> Result<(Url, &str), EgressProxyError> {
    let trimmed = input.trim();
    let url = Url::parse(trimmed).map_err(|e| EgressProxyError::InvalidOrigin {
        origin: sanitize_for_error(trimmed),
        reason: e.to_string(),
    })?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(trimmed),
            reason: "origin must not contain credentials".to_owned(),
        });
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(trimmed),
            reason: "origin must not contain query or fragment".to_owned(),
        });
    }
    if !url.path().is_empty() && url.path() != "/" {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(trimmed),
            reason: "origin must not contain a non-root path".to_owned(),
        });
    }

    Ok((url, trimmed))
}

fn parse_scheme_and_port(
    url: &Url,
    raw_label: &str,
) -> Result<(OriginScheme, u16), EgressProxyError> {
    let scheme = match url.scheme() {
        "http" => OriginScheme::Http,
        "https" => OriginScheme::Https,
        other => {
            return Err(EgressProxyError::InvalidOrigin {
                origin: sanitize_for_error(raw_label),
                reason: format!("unsupported scheme '{other}'"),
            });
        }
    };

    let port = url
        .port_or_known_default()
        .ok_or_else(|| EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "missing port".to_owned(),
        })?;

    if port == 0 {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "port must be non-zero".to_owned(),
        });
    }

    Ok((scheme, port))
}

fn validate_wildcard_host(host: &str, raw_label: &str) -> Result<String, EgressProxyError> {
    let Some(suffix) = host.strip_prefix("*.") else {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "wildcard '*' is only allowed as a single leading '*.' label".to_owned(),
        });
    };

    if suffix.contains('*') {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "wildcard '*' is only allowed as a single leading '*.' label".to_owned(),
        });
    }

    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || !suffix.contains('.')
        || suffix.split('.').any(str::is_empty)
    {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "wildcard domain suffix must have at least two non-empty labels".to_owned(),
        });
    }

    if suffix.parse::<IpAddr>().is_ok()
        || suffix.contains(':')
        || suffix.contains('[')
        || suffix.contains(']')
    {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "wildcard origin must not target an IP literal".to_owned(),
        });
    }

    let parsed_suffix = Url::parse(&format!("https://{suffix}")).map_err(|_| {
        EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "wildcard domain suffix is invalid".to_owned(),
        }
    })?;

    let canonical_suffix = match parsed_suffix.host() {
        Some(Host::Domain(domain)) => domain.to_ascii_lowercase(),
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
            return Err(EgressProxyError::InvalidOrigin {
                origin: sanitize_for_error(raw_label),
                reason: "wildcard origin must not target an IP literal".to_owned(),
            });
        }
        None => {
            return Err(EgressProxyError::InvalidOrigin {
                origin: sanitize_for_error(raw_label),
                reason: "wildcard domain suffix is invalid".to_owned(),
            });
        }
    };

    if canonical_suffix.contains('*')
        || canonical_suffix.starts_with('.')
        || canonical_suffix.ends_with('.')
        || !canonical_suffix.contains('.')
        || canonical_suffix.split('.').any(str::is_empty)
    {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: "wildcard domain suffix must have at least two non-empty labels".to_owned(),
        });
    }

    if FORBIDDEN_WILDCARD_SUFFIXES.contains(&canonical_suffix.as_str()) {
        return Err(EgressProxyError::InvalidOrigin {
            origin: sanitize_for_error(raw_label),
            reason: format!(
                "wildcard origin is not allowed for public-suffix or multi-tenant domain '{canonical_suffix}'"
            ),
        });
    }

    Ok(canonical_suffix)
}

fn split_authority_host_port(
    authority: &str,
    require_port: bool,
) -> Result<(&str, &str), EgressProxyError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(EgressProxyError::InvalidRequest(
                "unclosed IPv6 bracket in authority".to_owned(),
            ));
        };
        let host_with_brackets = authority
            .get(..=close_idx + 1)
            .ok_or_else(|| EgressProxyError::InvalidRequest("invalid IPv6 authority".to_owned()))?;
        let after_bracket = rest.get(close_idx + 1..).unwrap_or_default();
        if after_bracket.is_empty() {
            if require_port {
                return Err(EgressProxyError::InvalidRequest(
                    "CONNECT authority missing explicit port".to_owned(),
                ));
            }
            return Ok((host_with_brackets, ""));
        }
        let Some(port_str) = after_bracket.strip_prefix(':') else {
            return Err(EgressProxyError::InvalidRequest(
                "unexpected characters after IPv6 literal".to_owned(),
            ));
        };
        if port_str.is_empty() {
            return Err(EgressProxyError::InvalidRequest(
                "empty port in authority".to_owned(),
            ));
        }
        return Ok((host_with_brackets, port_str));
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(EgressProxyError::InvalidRequest(
                "unbracketed IPv6 literal in authority".to_owned(),
            ));
        }
        if host.is_empty() || port.is_empty() {
            return Err(EgressProxyError::InvalidRequest(
                "empty host or port in authority".to_owned(),
            ));
        }
        Ok((host, port))
    } else if require_port {
        Err(EgressProxyError::InvalidRequest(
            "CONNECT authority missing explicit port".to_owned(),
        ))
    } else {
        Ok((authority, ""))
    }
}

fn parse_explicit_port(port_str: &str) -> Result<u16, EgressProxyError> {
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EgressProxyError::InvalidRequest(
            "port contains non-digit characters".to_owned(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| EgressProxyError::InvalidRequest("invalid port number".to_owned()))?;
    if port == 0 {
        return Err(EgressProxyError::InvalidRequest(
            "port 0 is not allowed".to_owned(),
        ));
    }
    Ok(port)
}

fn sanitize_for_error(raw: &str) -> String {
    // Strip credentials, query, and fragment so errors never leak secrets.
    let without_query = raw.split(['?', '#']).next().unwrap_or_default();
    if let Some((scheme, rest)) = without_query.split_once("://") {
        let host_part = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
        let host_only = host_part.split('/').next().unwrap_or_default();
        format!("{scheme}://{host_only}")
    } else {
        "<invalid>".to_owned()
    }
}
