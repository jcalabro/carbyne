//! Pure caller-buffer parsers for `/etc/hosts` and `/etc/resolv.conf`.
//!
//! Zero syscalls, zero heap allocations, deterministic across Linux and `carbyne-sim`.

use carbyne_bytes::InlineStr;
use carbyne_collections::InlineVec;

use crate::dns::MAX_DNS_TEXT_NAME_LEN;
use crate::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Default DNS server port (RFC 1035).
pub const DNS_PORT: u16 = 53;

/// Maximum nameservers retained from `/etc/resolv.conf`.
pub const MAX_RESOLV_NAMESERVERS: usize = 8;

/// Maximum search domains retained from `/etc/resolv.conf`.
pub const MAX_RESOLV_SEARCH_DOMAINS: usize = 6;

/// One parsed entry from `/etc/hosts` (`ip` + whitespace-separated hostnames).
#[derive(Debug, Clone, Copy)]
pub struct HostsLine<'a> {
    pub ip: IpAddr,
    rest: &'a str,
}

impl<'a> HostsLine<'a> {
    /// Iterates over all canonical names and aliases on this `/etc/hosts` line.
    #[must_use]
    #[inline]
    pub const fn names(&self) -> HostsNameIter<'a> {
        HostsNameIter { rem: self.rest }
    }
}

/// Iterator over hostnames on a single `/etc/hosts` line.
#[derive(Debug, Clone)]
pub struct HostsNameIter<'a> {
    rem: &'a str,
}

impl<'a> Iterator for HostsNameIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let s = self.rem.trim_start_matches([' ', '\t']);
        if s.is_empty() {
            self.rem = "";
            return None;
        }

        let end = s.find([' ', '\t']).unwrap_or(s.len());
        let (tok, tail) = s.split_at(end);
        self.rem = tail;
        Some(tok)
    }
}

/// Zero-allocation streaming iterator over valid entries in `/etc/hosts` text.
#[derive(Debug, Clone)]
pub struct HostsIter<'a> {
    rem: &'a [u8],
}

impl<'a> HostsIter<'a> {
    #[must_use]
    #[inline]
    pub const fn new(content: &'a [u8]) -> Self {
        Self { rem: content }
    }
}

impl<'a> Iterator for HostsIter<'a> {
    type Item = HostsLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.rem.is_empty() {
            let line = next_line(&mut self.rem);
            let stripped = strip_comment(line, b'#');
            let Ok(text) = core::str::from_utf8(stripped) else {
                continue;
            };

            let trimmed = text.trim_matches([' ', '\t', '\r']);
            if trimmed.is_empty() {
                continue;
            }

            let Some(ws) = trimmed.find([' ', '\t']) else {
                continue;
            };

            let (ip_tok, rest) = trimmed.split_at(ws);
            let ip = if let Some((ip_part, zone_part)) = ip_tok.split_once('%') {
                if zone_part.is_empty() {
                    continue;
                }

                let Ok(v6) = Ipv6Addr::parse_str(ip_part) else {
                    continue;
                };

                IpAddr::V6(v6)
            } else {
                let Ok(parsed) = IpAddr::parse_str(ip_tok) else {
                    continue;
                };

                parsed
            };

            let rest_trimmed = rest.trim_matches([' ', '\t']);
            if rest_trimmed.is_empty() {
                continue;
            }

            return Some(HostsLine {
                ip,
                rest: rest_trimmed,
            });
        }

        None
    }
}

/// Looks up `hostname` (ASCII case-insensitive, trailing `.` normalized) in `/etc/hosts` bytes,
/// appending unique matching IPs in file order into `out` and returning the number added.
pub fn lookup_hosts<const N: usize>(
    content: &[u8],
    hostname: &str,
    out: &mut InlineVec<IpAddr, N>,
) -> usize {
    let needle = hostname.strip_suffix('.').unwrap_or(hostname);
    if needle.is_empty() {
        return 0;
    }

    let start_len = out.len();
    for entry in HostsIter::new(content) {
        let matched = entry.names().any(|alias| {
            let norm = alias.strip_suffix('.').unwrap_or(alias);
            norm.eq_ignore_ascii_case(needle)
        });

        if matched && !out.as_slice().contains(&entry.ip) && out.try_push(entry.ip).is_err() {
            break;
        }
    }

    out.len().saturating_sub(start_len)
}

/// [`lookup_hosts`] over a file of any size, read through `buf`.
///
/// `read` fills a prefix of the slice it is given and returns its length, or 0 at the end of the
/// file. Lines longer than `buf` are skipped.
pub fn lookup_hosts_with<const N: usize>(
    mut read: impl FnMut(&mut [u8]) -> usize,
    buf: &mut [u8],
    hostname: &str,
    out: &mut InlineVec<IpAddr, N>,
) -> usize {
    let mut added = 0usize;
    // Bytes of an unfinished line at the front of `buf`.
    let mut held = 0usize;
    let mut skipping = false;

    loop {
        let free = buf.get_mut(held..).unwrap_or(&mut []);
        let n = read(free).min(free.len());
        let filled = held + n;
        let at_end = n == 0;

        let text = buf.get(..filled).unwrap_or(&[]);
        let last_newline = text.iter().rposition(|&b| b == b'\n');
        let complete = if at_end {
            filled
        } else {
            last_newline.map_or(0, |pos| pos + 1)
        };

        let mut lines = text.get(..complete).unwrap_or(&[]);
        if skipping && complete > 0 {
            let _ = next_line(&mut lines);
            skipping = false;
        }

        added += lookup_hosts(lines, hostname, out);
        if at_end {
            return added;
        }

        buf.copy_within(complete..filled, 0);
        held = filled - complete;
        if skipping || held == buf.len() {
            skipping = true;
            held = 0;
        }
    }
}

/// Parsed `/etc/resolv.conf` stub resolver configuration (zero heap allocation).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ResolvConfig {
    pub nameservers: InlineVec<SocketAddr, MAX_RESOLV_NAMESERVERS>,
    pub search: InlineVec<InlineStr<MAX_DNS_TEXT_NAME_LEN>, MAX_RESOLV_SEARCH_DOMAINS>,
    pub ndots: u8,
    pub timeout_secs: u8,
    pub attempts: u8,
    pub rotate: bool,
    pub use_vc: bool,
    pub edns0: bool,
    /// Ask for A and AAAA records one after the other instead of at once, for servers and firewalls
    /// that mishandle two queries at a time.
    pub single_request: bool,
}

impl Default for ResolvConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ResolvConfig {
    /// Creates an empty config with standard `resolv.conf(5)` defaults (`ndots:1`, `timeout:5`, `attempts:2`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nameservers: InlineVec::new(),
            search: InlineVec::new(),
            ndots: 1,
            timeout_secs: 5,
            attempts: 2,
            rotate: false,
            use_vc: false,
            edns0: false,
            single_request: false,
        }
    }

    /// Parses `/etc/resolv.conf` content from caller-supplied bytes with zero syscalls.
    ///
    /// A named zone, as in `fe80::1%eth0`, gets scope 0. [`Self::parse_with_zones`] resolves it.
    #[must_use]
    pub fn parse(content: &[u8]) -> Self {
        Self::parse_with_zones(content, |_| None)
    }

    /// [`Self::parse`], with `zone_index` giving the index of a named network interface.
    #[must_use]
    pub fn parse_with_zones(content: &[u8], zone_index: impl Fn(&str) -> Option<u32>) -> Self {
        let mut cfg = Self::new();
        let mut rem = content;
        while !rem.is_empty() {
            let line = next_line(&mut rem);
            let no_hash = strip_comment(line, b'#');
            let no_semi = strip_comment(no_hash, b';');
            let Ok(text) = core::str::from_utf8(no_semi) else {
                continue;
            };

            let trimmed = text.trim_matches([' ', '\t', '\r']);
            if trimmed.is_empty() {
                continue;
            }

            let Some(ws) = trimmed.find([' ', '\t']) else {
                continue;
            };

            let (directive, rest) = trimmed.split_at(ws);
            let args = rest.trim_matches([' ', '\t']);
            if args.is_empty() {
                continue;
            }

            match directive {
                "nameserver" => {
                    let tok = args.split([' ', '\t']).next().unwrap_or("");
                    if let Some(addr) = parse_nameserver_token(tok, &zone_index) {
                        let _ = cfg.nameservers.try_push(addr);
                    }
                }
                "domain" => {
                    let tok = args.split([' ', '\t']).next().unwrap_or("");
                    let norm = tok.strip_suffix('.').unwrap_or(tok);
                    if !norm.is_empty() {
                        cfg.search.clear();
                        let mut s = InlineStr::<MAX_DNS_TEXT_NAME_LEN>::new();
                        if s.try_push_str(norm).is_ok() {
                            let _ = cfg.search.try_push(s);
                        }
                    }
                }
                "search" => {
                    cfg.search.clear();
                    for tok in args.split([' ', '\t']).filter(|t| !t.is_empty()) {
                        let norm = tok.strip_suffix('.').unwrap_or(tok);
                        if norm.is_empty() {
                            continue;
                        }

                        let mut s = InlineStr::<MAX_DNS_TEXT_NAME_LEN>::new();
                        if s.try_push_str(norm).is_ok() && cfg.search.try_push(s).is_err() {
                            break;
                        }
                    }
                }
                "options" => {
                    for opt in args.split([' ', '\t']).filter(|t| !t.is_empty()) {
                        if opt == "rotate" {
                            cfg.rotate = true;
                        } else if opt == "use-vc" || opt == "tcp" {
                            cfg.use_vc = true;
                        } else if opt == "edns0" {
                            cfg.edns0 = true;
                        } else if opt == "single-request" {
                            cfg.single_request = true;
                        } else if let Some(val) = opt.strip_prefix("ndots:") {
                            if let Some(n) = parse_u8_ascii(val) {
                                cfg.ndots = n.min(15);
                            }
                        } else if let Some(val) = opt.strip_prefix("timeout:") {
                            if let Some(n) = parse_u8_ascii(val) {
                                cfg.timeout_secs = n.clamp(1, 30);
                            }
                        } else if let Some(val) = opt.strip_prefix("attempts:")
                            && let Some(n) = parse_u8_ascii(val)
                        {
                            cfg.attempts = n.clamp(1, 5);
                        }
                    }
                }
                _ => {}
            }
        }

        cfg
    }

    /// Ensures at least one nameserver is configured by falling back to `127.0.0.1:53` if empty.
    #[must_use]
    pub fn with_default_nameserver(mut self) -> Self {
        if self.nameservers.is_empty() {
            let _ = self.nameservers.try_push(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                DNS_PORT,
            )));
        }

        self
    }
}

fn parse_nameserver_token(
    tok: &str,
    zone_index: impl Fn(&str) -> Option<u32>,
) -> Option<SocketAddr> {
    if tok.is_empty() {
        return None;
    }

    if let Ok(sa) = SocketAddr::parse_str(tok) {
        return Some(sa);
    }

    if let Some((ip_part, zone_part)) = tok.split_once('%') {
        if zone_part.is_empty() {
            return None;
        }

        let v6 = Ipv6Addr::parse_str(ip_part).ok()?;
        let scope_id = parse_u32_ascii(zone_part)
            .or_else(|| zone_index(zone_part))
            .unwrap_or(0);
        return Some(SocketAddr::V6(SocketAddrV6::new(v6, DNS_PORT, 0, scope_id)));
    }

    IpAddr::parse_str(tok)
        .ok()
        .map(|ip| SocketAddr::new(ip, DNS_PORT))
}

fn parse_u32_ascii(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }

    let mut acc = 0u64;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }

        acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        if acc > u64::from(u32::MAX) {
            return None;
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    Some(acc as u32)
}

fn parse_u8_ascii(s: &str) -> Option<u8> {
    if s.is_empty() {
        return None;
    }

    let mut acc = 0u32;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }

        acc = acc.saturating_mul(10).saturating_add(u32::from(b - b'0'));
    }

    #[allow(clippy::cast_possible_truncation)]
    Some(acc.min(u32::from(u8::MAX)) as u8)
}

#[inline]
fn next_line<'a>(rem: &mut &'a [u8]) -> &'a [u8] {
    if let Some(pos) = rem.iter().position(|&b| b == b'\n') {
        let (line, rest) = rem.split_at(pos);
        *rem = rest.get(1..).unwrap_or(&[]);
        line
    } else {
        let line = *rem;
        *rem = &[];
        line
    }
}

#[inline]
fn strip_comment(line: &[u8], marker: u8) -> &[u8] {
    line.iter()
        .position(|&b| b == marker)
        .map_or(line, |pos| line.get(..pos).unwrap_or(line))
}
