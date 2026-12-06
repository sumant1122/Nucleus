//! Minimal pure-Rust UDP DNS filtering proxy for domain-based network policies.
//!
//! Each container with domain rules gets a dedicated UDP socket bound on the
//! bridge gateway IP (`10.0.0.1:<ephemeral>`), with `NUCLEUS-PREROUTING` DNAT
//! redirecting port 53 from that container's IP to the proxy. Allowed queries
//! are forwarded upstream and their resolved IPv4 `A` records are installed into
//! the container's `NUCLEUS-DN-<hash>` chain before the response is returned.
//! Denied queries receive `RCODE=5 (REFUSED)` and are logged for event streaming.

use crate::net::{RuleTarget, allow_dns_resolved_ip, parse_network_rule};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

/// Domain-level policy evaluated by the DNS proxy.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsPolicy {
    pub is_allowlist: bool,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,
}

/// Optional port-range + protocol restriction attached to an allowed domain rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedPortSpec {
    pub port_range: Option<(u16, u16)>,
    pub protocol: Option<String>,
}

/// Decision for a queried domain name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainDecision {
    Allow(Vec<AllowedPortSpec>),
    Deny,
}

/// Returns the path where a running container's live DNS policy is stored.
pub fn dns_policy_path(runtime_dir: &Path, name: &str) -> PathBuf {
    runtime_dir
        .join("containers")
        .join(name)
        .join("dns_policy.json")
}

/// Returns the path where denied DNS/network attempts are appended as JSONL.
pub fn denied_events_path(runtime_dir: &Path, name: &str) -> PathBuf {
    runtime_dir
        .join("containers")
        .join(name)
        .join("denied_events.jsonl")
}

/// Atomically writes `policy` to disk so a running DNS proxy picks up updates.
pub fn save_dns_policy(path: &Path, policy: &DnsPolicy) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create DNS policy dir {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string(policy).context("Failed to serialize DNS policy")?;
    fs::write(&tmp, json).with_context(|| format!("Failed to write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("Failed to commit {}", path.display()))?;
    Ok(())
}

/// Builds a [`DnsPolicy`] from raw allow/deny rule strings.
pub fn build_dns_policy(is_allowlist: bool, allow: &[String], deny: &[String]) -> DnsPolicy {
    let filter_domains = |rules: &[String]| -> Vec<String> {
        rules
            .iter()
            .filter_map(|r| {
                let parsed = parse_network_rule(r).ok()?;
                match parsed.target {
                    RuleTarget::Domain(_) => Some(parsed.to_string()),
                    RuleTarget::Cidr(_) => None,
                }
            })
            .collect()
    };

    DnsPolicy {
        is_allowlist,
        allow_domains: filter_domains(allow),
        deny_domains: filter_domains(deny),
    }
}

/// Returns true if any rule in `allow` or `deny` targets a domain name.
pub fn has_domain_rules(allow: &[String], deny: &[String]) -> bool {
    allow.iter().chain(deny.iter()).any(|r| {
        parse_network_rule(r)
            .map(|p| matches!(p.target, RuleTarget::Domain(_)))
            .unwrap_or(false)
    })
}

/// Matches a queried FQDN against an exact or `*.wildcard` domain pattern.
pub fn domain_matches(query: &str, pattern: &str) -> bool {
    let q = query.trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = p.strip_prefix("*.") {
        q.len() > suffix.len() + 1
            && q.ends_with(suffix)
            && q.as_bytes()[q.len() - suffix.len() - 1] == b'.'
    } else {
        q == p
    }
}

/// Evaluates whether `query` is allowed under `policy`.
pub fn evaluate_domain(query: &str, policy: &DnsPolicy) -> DomainDecision {
    for raw in &policy.deny_domains {
        if let Ok(rule) = parse_network_rule(raw)
            && let RuleTarget::Domain(pat) = &rule.target
            && domain_matches(query, pat)
        {
            return DomainDecision::Deny;
        }
    }

    if !policy.is_allowlist {
        return DomainDecision::Allow(vec![AllowedPortSpec {
            port_range: None,
            protocol: None,
        }]);
    }

    let mut matched = Vec::new();
    for raw in &policy.allow_domains {
        if let Ok(rule) = parse_network_rule(raw)
            && let RuleTarget::Domain(pat) = &rule.target
            && domain_matches(query, pat)
        {
            matched.push(AllowedPortSpec {
                port_range: rule.port_range,
                protocol: rule.protocol,
            });
        }
    }

    if matched.is_empty() {
        DomainDecision::Deny
    } else {
        DomainDecision::Allow(matched)
    }
}

/// Parses the first QNAME from a DNS query packet, returning `(domain, question_end_offset)`.
pub fn parse_query_domain(packet: &[u8]) -> Option<(String, usize)> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Reject compression pointers or oversized labels in question section.
        if len >= 64 || pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }

    // Need 4 more bytes for QTYPE + QCLASS.
    if pos + 4 > packet.len() || labels.is_empty() {
        return None;
    }
    Some((labels.join("."), pos + 4))
}

/// Builds a `REFUSED` (RCODE=5) DNS response for `query`.
pub fn build_refused_response(query: &[u8]) -> Option<Vec<u8>> {
    let (_, q_end) = parse_query_domain(query)?;
    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&query[..q_end]);
    // QR=1, keep OPCODE & RD, set RA=1 and RCODE=5 (REFUSED).
    resp[2] = (query[2] & 0x79) | 0x80;
    resp[3] = 0x80 | 0x05;
    // Only 1 question, 0 answers/authority/additional.
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..12].fill(0);
    Some(resp)
}

/// Advances `pos` past a possibly-compressed DNS name.
fn skip_dns_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut hops = 0usize;
    loop {
        let len = *packet.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // 2-byte pointer ends the name at the current offset.
            return (pos + 2 <= packet.len()).then_some(pos + 2);
        }
        if len >= 64 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        if pos > packet.len() {
            return None;
        }
        hops += 1;
        if hops > 128 {
            return None;
        }
    }
}

/// Extracts IPv4 `A` record addresses from a DNS response packet.
pub fn extract_ipv4_answers(response: &[u8]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    if response.len() < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(response, pos) else {
            return ips;
        };
        if next + 4 > response.len() {
            return ips;
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let Some(next) = skip_dns_name(response, pos) else {
            break;
        };
        if next + 10 > response.len() {
            break;
        }
        let rtype = u16::from_be_bytes([response[next], response[next + 1]]);
        let rclass = u16::from_be_bytes([response[next + 2], response[next + 3]]);
        let rdlen = u16::from_be_bytes([response[next + 8], response[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > response.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                response[rdata_start],
                response[rdata_start + 1],
                response[rdata_start + 2],
                response[rdata_start + 3],
            );
            ips.push(ip);
        }
        pos = rdata_end;
    }

    ips
}

/// Reads non-loopback IPv4 upstream DNS resolvers from the host.
fn upstream_resolvers() -> Vec<SocketAddr> {
    let mut resolvers = Vec::new();
    if let Ok(content) = fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("nameserver")
                && let Ok(ip) = rest.trim().parse::<Ipv4Addr>()
                && !ip.is_loopback()
            {
                let addr = SocketAddr::from((ip, 53));
                if !resolvers.contains(&addr) {
                    resolvers.push(addr);
                }
            }
        }
    }
    if resolvers.is_empty() {
        resolvers.push(SocketAddr::from(([1, 1, 1, 1], 53)));
        resolvers.push(SocketAddr::from(([8, 8, 8, 8], 53)));
    }
    resolvers
}

/// Binds a UDP socket on `<gateway_ip>:0` with a short read timeout for shutdown polling.
pub fn bind_proxy_socket(gateway_ip: &str) -> Result<(UdpSocket, u16)> {
    let ip: Ipv4Addr = gateway_ip
        .parse()
        .with_context(|| format!("Invalid gateway IP '{gateway_ip}' for DNS proxy"))?;
    let socket = UdpSocket::bind(SocketAddr::from((ip, 0)))
        .with_context(|| format!("Failed to bind DNS proxy on {gateway_ip}:0"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .context("Failed to set DNS proxy read timeout")?;
    let port = socket.local_addr()?.port();
    Ok((socket, port))
}

fn forward_upstream(query: &[u8], resolvers: &[SocketAddr]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = [0u8; 4096];
    for resolver in resolvers {
        if sock.send_to(query, resolver).is_err() {
            continue;
        }
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

fn record_denied_event(path: &Path, domain: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let line = serde_json::json!({ "destination": domain }).to_string();
        let _ = writeln!(file, "{line}");
    }
}

fn load_policy_if_modified(
    policy_path: &Path,
    last_mtime: &mut Option<SystemTime>,
    policy: &mut DnsPolicy,
) {
    let Ok(meta) = fs::metadata(policy_path) else {
        return;
    };
    let Ok(mtime) = meta.modified() else {
        return;
    };
    if last_mtime.as_ref() == Some(&mtime) {
        return;
    }
    if let Ok(content) = fs::read_to_string(policy_path)
        && let Ok(updated) = serde_json::from_str::<DnsPolicy>(&content)
    {
        *policy = updated;
        *last_mtime = Some(mtime);
    }
}

/// Runs the DNS policy proxy loop until `stop` becomes `true`.
pub fn run_dns_proxy_loop(
    container_name: String,
    socket: UdpSocket,
    mut policy: DnsPolicy,
    policy_path: PathBuf,
    denied_log_path: PathBuf,
    stop: Arc<AtomicBool>,
) {
    let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
    let resolvers = upstream_resolvers();
    let mut last_mtime = fs::metadata(&policy_path)
        .ok()
        .and_then(|m| m.modified().ok());
    let mut buf = [0u8; 2048];

    while !stop.load(Ordering::Relaxed) {
        let Ok((n, peer)) = socket.recv_from(&mut buf) else {
            continue;
        };
        load_policy_if_modified(&policy_path, &mut last_mtime, &mut policy);

        let query = &buf[..n];
        let Some((domain, _)) = parse_query_domain(query) else {
            continue;
        };

        match evaluate_domain(&domain, &policy) {
            DomainDecision::Deny => {
                record_denied_event(&denied_log_path, &domain);
                if let Some(refused) = build_refused_response(query) {
                    let _ = socket.send_to(&refused, peer);
                }
            }
            DomainDecision::Allow(port_specs) => {
                let Some(resp) = forward_upstream(query, &resolvers) else {
                    continue;
                };
                if policy.is_allowlist {
                    for ip in extract_ipv4_answers(&resp) {
                        // Never install loopback or link-local metadata IPs from DNS responses.
                        if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
                            continue;
                        }
                        let ip_str = ip.to_string();
                        for spec in &port_specs {
                            let _ = allow_dns_resolved_ip(
                                &container_name,
                                &ip_str,
                                spec.port_range,
                                spec.protocol.as_deref(),
                            );
                        }
                    }
                }
                let _ = socket.send_to(&resp, peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_dns_query(domain: &str) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0x00);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        pkt
    }

    #[test]
    fn test_parse_query_and_refused_response() {
        let query = sample_dns_query("API.GitHub.COM");
        let (domain, end) = parse_query_domain(&query).unwrap();
        assert_eq!(domain, "api.github.com");
        assert_eq!(end, query.len());

        let refused = build_refused_response(&query).unwrap();
        assert_eq!(refused[0..2], [0x12, 0x34]);
        assert_eq!(refused[2] & 0x80, 0x80); // QR=1
        assert_eq!(refused[3] & 0x0F, 5); // RCODE=REFUSED
    }

    #[test]
    fn test_extract_ipv4_answers_parses_a_records() {
        let mut resp = sample_dns_query("example.com");
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        // Answer: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, IP=93.184.216.34
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        let ips = extract_ipv4_answers(&resp);
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    #[test]
    fn test_domain_matches_exact_and_wildcard() {
        assert!(domain_matches("api.github.com", "api.github.com"));
        assert!(domain_matches("API.GITHUB.COM.", "api.github.com"));
        assert!(domain_matches("files.pypi.org", "*.pypi.org"));
        assert!(domain_matches("a.b.pypi.org", "*.pypi.org"));
        assert!(!domain_matches("pypi.org", "*.pypi.org"));
        assert!(!domain_matches("evilpypi.org", "*.pypi.org"));
    }

    #[test]
    fn test_evaluate_domain_denylist_overrides_allowlist() {
        let policy = build_dns_policy(
            true,
            &["*.github.com:443/tcp".to_string(), "pypi.org".to_string()],
            &["gist.github.com".to_string()],
        );
        assert_eq!(
            evaluate_domain("api.github.com", &policy),
            DomainDecision::Allow(vec![AllowedPortSpec {
                port_range: Some((443, 443)),
                protocol: Some("tcp".to_string()),
            }])
        );
        assert_eq!(
            evaluate_domain("gist.github.com", &policy),
            DomainDecision::Deny
        );
        assert_eq!(evaluate_domain("evil.com", &policy), DomainDecision::Deny);
    }

    #[test]
    fn test_evaluate_domain_open_mode_respects_denylist() {
        let policy = build_dns_policy(false, &[], &["evil.com".to_string()]);
        assert_eq!(evaluate_domain("evil.com", &policy), DomainDecision::Deny);
        assert_eq!(
            evaluate_domain("good.com", &policy),
            DomainDecision::Allow(vec![AllowedPortSpec {
                port_range: None,
                protocol: None,
            }])
        );
    }
}
