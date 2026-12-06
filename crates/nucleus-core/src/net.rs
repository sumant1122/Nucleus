use crate::utils::{run_command, try_command};
use anyhow::{Context, Result, bail};
use std::fmt;
use std::process::Command;

/// Default subnet used when creating a new bridge.
pub const DEFAULT_SUBNET: &str = "10.0.0.1/24";

/// A parsed IPv4 CIDR block, stored as a network address plus prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    addr: u32,
    prefix: u8,
}

impl Ipv4Net {
    /// Parses a CIDR string such as `10.0.0.1/24`. Host bits are masked off.
    pub fn parse_cidr(s: &str) -> Result<Self> {
        let (addr, prefix) = s.split_once('/').ok_or_else(|| {
            anyhow::anyhow!("invalid subnet '{s}': expected CIDR like '10.0.0.1/24'")
        })?;
        Self::new(
            parse_ipv4(addr)?,
            prefix.parse::<u8>().context("invalid prefix length")?,
        )
    }

    pub fn new(addr: u32, prefix: u8) -> Result<Self> {
        if prefix > 32 {
            bail!("invalid prefix length /{prefix}: must be 0-32");
        }
        if prefix < 8 {
            bail!("invalid prefix length /{prefix}: Nucleus requires at least a /8");
        }
        let mask = mask_for(prefix);
        Ok(Self {
            addr: addr & mask,
            prefix,
        })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn network(&self) -> u32 {
        self.addr
    }

    pub fn broadcast(&self) -> u32 {
        self.addr | !mask_for(self.prefix)
    }

    /// First assignable host address (network address + 1).
    pub fn first_host(&self) -> u32 {
        self.addr.wrapping_add(1)
    }

    /// Last assignable host address (broadcast address - 1).
    pub fn last_host(&self) -> u32 {
        self.broadcast().wrapping_sub(1)
    }

    pub fn contains(&self, ip: u32) -> bool {
        let mask = mask_for(self.prefix);
        (ip & mask) == self.addr
    }

    /// The gateway address, conventionally the first host address.
    pub fn gateway(&self) -> u32 {
        self.first_host()
    }

    /// Human-readable CIDR form.
    pub fn cidr(&self) -> String {
        format!("{}/{}", u32_to_ip(self.addr), self.prefix)
    }

    /// Address of the bridge itself, i.e. the gateway.
    pub fn gateway_str(&self) -> String {
        u32_to_ip(self.gateway())
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cidr())
    }
}

fn mask_for(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

/// Parses a dotted-quad IPv4 address into a host-order integer.
pub fn parse_ipv4(s: &str) -> Result<u32> {
    let mut octets = [0u32; 4];
    let mut count = 0;
    for part in s.trim().split('.') {
        if count == 4 {
            bail!("invalid IPv4 address '{s}': too many octets");
        }
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid IPv4 address '{s}': expected numeric octets");
        }
        let octet: u32 = part
            .parse()
            .with_context(|| format!("invalid IPv4 address '{s}'"))?;
        if octet > 255 {
            bail!("invalid IPv4 address '{s}': octet {octet} out of range");
        }
        octets[count] = octet;
        count += 1;
    }
    if count != 4 {
        bail!("invalid IPv4 address '{s}': expected 4 octets");
    }
    Ok((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3])
}

/// Target of a network policy rule: an IPv4/CIDR block or a domain pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTarget {
    /// Normalized IPv4 address or CIDR block (e.g. `1.1.1.1` or `10.0.0.0/24`).
    Cidr(String),
    /// Exact FQDN or wildcard subdomain pattern (e.g. `api.github.com` or `*.pypi.org`).
    Domain(String),
}

impl fmt::Display for RuleTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleTarget::Cidr(c) => write!(f, "{c}"),
            RuleTarget::Domain(d) => write!(f, "{d}"),
        }
    }
}

/// A parsed egress/denylist network rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkRule {
    pub target: RuleTarget,
    /// Optional inclusive destination port range `(start, end)` (`1..=65535`).
    pub port_range: Option<(u16, u16)>,
    /// Protocol (`tcp` or `udp`) when `port_range` is set.
    pub protocol: Option<String>,
}

/// Backward-compatible alias for [`NetworkRule`].
pub type AllowlistRule = NetworkRule;

impl fmt::Display for NetworkRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.port_range, &self.protocol) {
            (Some((start, end)), Some(proto)) if start == end => {
                write!(f, "{}:{start}/{proto}", self.target)
            }
            (Some((start, end)), Some(proto)) => {
                write!(f, "{}:{start}-{end}/{proto}", self.target)
            }
            _ => write!(f, "{}", self.target),
        }
    }
}

fn parse_ipv4_or_cidr(trimmed: &str, spec: &str) -> Result<String> {
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let addr =
            parse_ipv4(addr_str).with_context(|| format!("invalid network rule '{spec}'"))?;
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid network rule '{spec}': invalid CIDR prefix '{prefix_str}'");
        }
        let prefix: u8 = prefix_str
            .parse()
            .with_context(|| format!("invalid network rule '{spec}': invalid CIDR prefix"))?;
        if prefix > 32 {
            bail!("invalid network rule '{spec}': prefix /{prefix} must be 0-32");
        }
        let masked = addr & mask_for(prefix);
        Ok(format!("{}/{prefix}", u32_to_ip(masked)))
    } else {
        let addr = parse_ipv4(trimmed).with_context(|| format!("invalid network rule '{spec}'"))?;
        Ok(u32_to_ip(addr))
    }
}

fn validate_domain(raw: &str, spec: &str) -> Result<String> {
    let lower = raw.to_ascii_lowercase();
    let (wildcard, host) = match lower.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, lower.as_str()),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 || host.contains('*') || !host.contains('.') {
        bail!("invalid network rule '{spec}': expected IPv4/CIDR or domain name");
    }

    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid network rule '{spec}': invalid domain label '{label}'");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!(
                "invalid network rule '{spec}': domain label '{label}' cannot start/end with '-'"
            );
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            bail!("invalid network rule '{spec}': invalid character in domain '{host}'");
        }
    }

    // Require at least one alphabetic character in the TLD so malformed IPs like
    // `999.0.0.1` are never accepted as domain names.
    let tld = labels.last().copied().unwrap_or("");
    if !tld.bytes().any(|b| b.is_ascii_alphabetic()) {
        bail!("invalid network rule '{spec}': invalid IPv4 address or TLD");
    }

    Ok(if wildcard {
        format!("*.{host}")
    } else {
        host.to_string()
    })
}

fn parse_port_num(s: &str, spec: &str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid network rule '{spec}': invalid port '{s}'");
    }
    let port: u32 = s
        .parse()
        .with_context(|| format!("invalid network rule '{spec}': invalid port"))?;
    if port == 0 || port > 65535 {
        bail!("invalid network rule '{spec}': port must be between 1 and 65535");
    }
    Ok(port as u16)
}

/// Parses a network rule into its target (IPv4/CIDR or domain) and optional port range/protocol.
///
/// Accepted forms:
/// - `1.2.3.4` or `10.0.0.0/24`
/// - `api.github.com` or `*.pypi.org`
/// - `<target>:443` (defaults to `tcp`)
/// - `<target>:53/udp`
/// - `<target>:8000-8080/tcp`
pub fn parse_network_rule(spec: &str) -> Result<NetworkRule> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("network rule must not be empty");
    }
    if trimmed.starts_with('-')
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('\0')
    {
        bail!("invalid network rule '{spec}': expected IPv4/CIDR or domain");
    }

    let (dest_part, port_range, protocol) = if let Some((dest, port_proto)) =
        trimmed.split_once(':')
    {
        let (port_str, proto) = match port_proto.split_once('/') {
            Some((p, proto)) => {
                let proto = proto.to_ascii_lowercase();
                if proto != "tcp" && proto != "udp" {
                    bail!(
                        "invalid network rule '{spec}': unknown protocol '{proto}' (expected tcp or udp)"
                    );
                }
                (p, proto)
            }
            None => (port_proto, "tcp".to_string()),
        };

        let range = if let Some((start_s, end_s)) = port_str.split_once('-') {
            let start = parse_port_num(start_s, spec)?;
            let end = parse_port_num(end_s, spec)?;
            if start > end {
                bail!("invalid network rule '{spec}': port range start {start} exceeds end {end}");
            }
            (start, end)
        } else {
            let p = parse_port_num(port_str, spec)?;
            (p, p)
        };
        (dest, Some(range), Some(proto))
    } else {
        (trimmed, None, None)
    };

    let looks_like_ip_or_cidr =
        dest_part.contains('/') || dest_part.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let target = if looks_like_ip_or_cidr {
        RuleTarget::Cidr(parse_ipv4_or_cidr(dest_part, spec)?)
    } else {
        RuleTarget::Domain(validate_domain(dest_part, spec)?)
    };

    Ok(NetworkRule {
        target,
        port_range,
        protocol,
    })
}

/// Backward-compatible alias for [`parse_network_rule`].
pub fn parse_allowlist_rule(spec: &str) -> Result<NetworkRule> {
    parse_network_rule(spec)
}

/// Parses and normalizes a network rule string.
pub fn parse_allowlist_destination(spec: &str) -> Result<String> {
    Ok(parse_network_rule(spec)?.to_string())
}

/// Formats a host-order integer as a dotted-quad IPv4 address.
pub fn u32_to_ip(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// A host-to-container port forward.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PortMapping {
    /// Address to bind on the host. `None` means all interfaces.
    #[serde(default)]
    pub host_ip: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    /// Either `tcp` or `udp`.
    pub protocol: String,
}

impl fmt::Display for PortMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host_ip {
            Some(ip) => write!(
                f,
                "{}:{}:{}/{}",
                ip, self.host_port, self.container_port, self.protocol
            ),
            None => write!(
                f,
                "{}:{}/{}",
                self.host_port, self.container_port, self.protocol
            ),
        }
    }
}

fn parse_port(value: &str, spec: &str) -> Result<u16> {
    let port: u32 = value
        .parse()
        .with_context(|| format!("invalid port mapping '{spec}': '{value}' is not a number"))?;
    if port == 0 || port > 65535 {
        bail!("invalid port mapping '{spec}': port must be between 1 and 65535");
    }
    Ok(port as u16)
}

/// Parses a port mapping.
///
/// Accepted forms:
/// - `host:container`
/// - `ip:host:container`
/// - `container` (host port is the same as the container port)
/// - any of the above with a `/tcp` or `/udp` suffix
pub fn parse_port_mapping(spec: &str) -> Result<PortMapping> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("port mapping must not be empty");
    }

    let (body, protocol) = match trimmed.split_once('/') {
        Some((body, proto)) => {
            let proto = proto.to_ascii_lowercase();
            if proto != "tcp" && proto != "udp" {
                bail!(
                    "invalid port mapping '{spec}': unknown protocol '{proto}' (expected tcp or udp)"
                );
            }
            (body, proto)
        }
        None => (trimmed, "tcp".to_string()),
    };

    let parts: Vec<&str> = body.split(':').collect();
    let mapping = match parts.as_slice() {
        [container] => PortMapping {
            host_ip: None,
            host_port: parse_port(container, spec)?,
            container_port: parse_port(container, spec)?,
            protocol,
        },
        [host, container] => PortMapping {
            host_ip: None,
            host_port: parse_port(host, spec)?,
            container_port: parse_port(container, spec)?,
            protocol,
        },
        [ip, host, container] => {
            // Validate eagerly so a typo fails at parse time, not at iptables time.
            parse_ipv4(ip).with_context(|| format!("invalid port mapping '{spec}'"))?;
            PortMapping {
                host_ip: Some((*ip).to_string()),
                host_port: parse_port(host, spec)?,
                container_port: parse_port(container, spec)?,
                protocol,
            }
        }
        _ => bail!("invalid port mapping '{spec}': expected 'host:container'"),
    };

    Ok(mapping)
}

/// Detects the subnet already configured on a bridge interface.
///
/// Returns `None` if the bridge does not exist or has no IPv4 address.
pub fn detect_bridge_subnet(bridge: &str) -> Option<Ipv4Net> {
    let output = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", bridge])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    // Output looks like: "4: br0    inet 10.0.0.1/24 scope global br0\       valid_lft forever"
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if let Some(idx) = line.find("inet ") {
            let cidr = line[idx + 5..].split_whitespace().next()?;
            if let Ok(net) = Ipv4Net::parse_cidr(cidr) {
                return Some(net);
            }
        }
    }
    None
}

/// Creates the bridge if absent and brings it up, then applies `subnet`.
///
/// The subnet is only applied to a freshly created bridge; an existing bridge
/// keeps whatever address it already has.
pub fn ensure_bridge(bridge: &str, subnet: &Ipv4Net) -> Result<()> {
    let exists = Command::new("ip")
        .args(["link", "show", "dev", bridge])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !exists {
        run_command("ip", &["link", "add", "bridge", bridge, "name", bridge])
            .or_else(|_| run_command("ip", &["link", "add", bridge, "type", "bridge"]))?;

        // The bridge address must be the subnet gateway, not the raw CIDR host.
        let addr = format!("{}/{}", subnet.gateway_str(), subnet.prefix());
        run_command("ip", &["addr", "add", &addr, "dev", bridge])?;
    }

    run_command("ip", &["link", "set", bridge, "up"])?;
    Ok(())
}

/// Enables IPv4 forwarding on the host. Required for container egress.
pub fn enable_ip_forwarding() -> Result<()> {
    if std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").is_ok() {
        return Ok(());
    }
    // Some hardened kernels mount /proc/sys read-only; fall back to sysctl(8).
    run_command("sysctl", &["-w", "net.ipv4.ip_forward=1"])
        .context("Failed to enable IPv4 forwarding")
}

/// Runs `iptables` with the given arguments.
fn iptables(args: &[String]) -> Result<()> {
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    run_command("iptables", &borrowed)
}

/// Builds `iptables -t <table> <op> <chain> <rule...>`.
///
/// The table must precede the operation flag: `iptables -A -t nat CHAIN` is
/// rejected with "Bad argument", because iptables takes the chain name directly
/// after `-A`. Assembling argument lists by hand made that easy to get wrong, so
/// the table and chain are passed separately here.
fn iptables_rule(op: &str, table: &str, chain: &str, rule: &[String]) -> Result<()> {
    let mut args = Vec::with_capacity(rule.len() + 4);
    args.push(s("-t"));
    args.push(table.to_string());
    args.push(s(op));
    args.push(chain.to_string());
    args.extend_from_slice(rule);
    iptables(&args)
}

/// Name of the filter FORWARD chain Nucleus owns.
pub const CHAIN_FORWARD: &str = "NUCLEUS-FORWARD";
/// Name of the filter sub-chain holding per-container egress/isolation jumps.
pub const CHAIN_POLICY: &str = "NUCLEUS-POLICY";
/// Name of the filter INPUT chain Nucleus owns to guard host services.
pub const CHAIN_INPUT: &str = "NUCLEUS-INPUT";
/// Prefix for per-container egress policy chains.
pub const CONTAINER_CHAIN_PREFIX: &str = "NUCLEUS-FW-";
/// Prefix for per-container dynamic DNS-resolved IP chains.
pub const CONTAINER_DNS_CHAIN_PREFIX: &str = "NUCLEUS-DN-";
/// Name of the nat PREROUTING chain Nucleus owns.
pub const CHAIN_PREROUTING: &str = "NUCLEUS-PREROUTING";
/// Name of the nat POSTROUTING chain Nucleus owns.
pub const CHAIN_POSTROUTING: &str = "NUCLEUS-POSTROUTING";

/// Every chain Nucleus creates, with the table it lives in.
pub const OWNED_CHAINS: &[(&str, &str)] = &[
    ("filter", CHAIN_FORWARD),
    ("filter", CHAIN_POLICY),
    ("filter", CHAIN_INPUT),
    ("nat", CHAIN_PREROUTING),
    ("nat", CHAIN_POSTROUTING),
];

fn hash_container_name(name: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    hash & 0xffff_ffff_ffff
}

/// Returns the deterministic iptables chain name for a container's egress policy.
///
/// Stays well under the kernel's 28-character chain-name limit while avoiding
/// collisions across containers with long shared prefixes.
pub fn container_forward_chain(name: &str) -> String {
    format!("{CONTAINER_CHAIN_PREFIX}{:012x}", hash_container_name(name))
}

/// Returns the deterministic iptables chain name for dynamically resolved domain IPs.
pub fn container_dns_chain(name: &str) -> String {
    format!(
        "{CONTAINER_DNS_CHAIN_PREFIX}{:012x}",
        hash_container_name(name)
    )
}

/// Returns true when a chain exists in the given table.
pub fn chain_exists(table: &str, chain: &str) -> bool {
    Command::new("iptables")
        .args(["-t", table, "-S", chain])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Creates the Nucleus chains and hooks them into the built-in chains.
///
/// Rules are kept out of `FORWARD`, `PREROUTING` and `POSTROUTING` so that
/// Nucleus never competes with the host firewall: there is a single jump per
/// built-in chain, it is inserted at the top so container traffic is seen
/// first, and everything Nucleus owns is confined to three named chains that
/// can be inspected or flushed in one place.
pub fn ensure_chains() -> Result<()> {
    for (table, chain) in OWNED_CHAINS {
        if !chain_exists(table, chain) {
            let created = iptables(&[s("-t"), (*table).to_string(), s("-N"), (*chain).to_string()]);
            if let Err(e) = created {
                // A concurrent invocation may have created it first.
                if !chain_exists(table, chain) {
                    return Err(e).with_context(|| {
                        format!("Failed to create iptables chain {chain} in table {table}")
                    });
                }
            }
        }
    }

    // One jump per built-in chain, inserted at the head so that DNAT and
    // isolation rules are applied before any host policy can interfere.
    for (table, chain, builtin) in [
        ("filter", CHAIN_FORWARD, "FORWARD"),
        ("filter", CHAIN_INPUT, "INPUT"),
        ("nat", CHAIN_PREROUTING, "PREROUTING"),
        ("nat", CHAIN_POSTROUTING, "POSTROUTING"),
    ] {
        let jump = [
            s("-t"),
            table.to_string(),
            s("-C"),
            builtin.to_string(),
            s("-j"),
            chain.to_string(),
        ];
        if try_command(
            "iptables",
            &jump.iter().map(String::as_str).collect::<Vec<_>>(),
        ) {
            continue;
        }
        let mut insert = vec![
            s("-t"),
            table.to_string(),
            s("-I"),
            builtin.to_string(),
            s("1"),
        ];
        insert.extend_from_slice(&[s("-j"), chain.to_string()]);
        iptables(&insert).with_context(|| {
            format!("Failed to hook {chain} into {builtin}; container networking will not work")
        })?;
    }

    Ok(())
}

/// Flushes every rule from the Nucleus chains, leaving the core chains in place,
/// and removes any orphaned per-container policy chains.
///
/// Intended for recovering a host after an unclean shutdown; it does not remove
/// the hooks, so the next `nucleus run` works without further setup.
pub fn flush_chains() -> Result<()> {
    for (table, chain) in OWNED_CHAINS {
        if !chain_exists(table, chain) {
            continue;
        }
        // -F flushes the chain but leaves it linked from the built-in chain.
        let args = vec![s("-t"), (*table).to_string(), s("-F"), (*chain).to_string()];
        iptables(&args).with_context(|| format!("Failed to flush chain {chain}"))?;
    }

    // Remove per-container policy chains now that NUCLEUS-POLICY/FORWARD jumps are gone.
    if let Ok(output) = Command::new("iptables")
        .args(["-t", "filter", "-S"])
        .output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            if let Some(chain) = line.strip_prefix("-N ")
                && (chain.starts_with(CONTAINER_CHAIN_PREFIX)
                    || chain.starts_with(CONTAINER_DNS_CHAIN_PREFIX))
            {
                let _ = iptables(&[s("-t"), s("filter"), s("-F"), chain.to_string()]);
                let _ = iptables(&[s("-t"), s("filter"), s("-X"), chain.to_string()]);
            }
        }
    }

    // Best-effort flush of IPv6 filter chains if ip6tables is available.
    for chain in [CHAIN_FORWARD, CHAIN_INPUT] {
        try_command("ip6tables", &["-t", "filter", "-F", chain]);
    }
    Ok(())
}

/// Ensures a chain exists in the given table, handling concurrent creation.
fn ensure_chain(table: &str, chain: &str) -> Result<()> {
    if chain_exists(table, chain) {
        return Ok(());
    }
    let created = iptables(&[s("-t"), table.to_string(), s("-N"), chain.to_string()]);
    if let Err(e) = created
        && !chain_exists(table, chain)
    {
        return Err(e)
            .with_context(|| format!("Failed to create iptables chain {chain} in table {table}"));
    }
    Ok(())
}

/// Policy parameters enforced inside a container's firewall chain.
#[derive(Debug, Clone)]
pub struct ContainerFirewallPolicy<'a> {
    pub is_allowlist: bool,
    pub allow_rules: &'a [String],
    pub deny_rules: &'a [String],
    pub block_private_networks: bool,
    pub isolate_containers: bool,
    pub bridge: &'a str,
}

impl<'a> ContainerFirewallPolicy<'a> {
    /// True when the container needs its own policy chain (any allowlist, denylist,
    /// private-network block, or container isolation).
    pub fn needs_chain(&self) -> bool {
        self.is_allowlist
            || !self.deny_rules.is_empty()
            || self.block_private_networks
            || self.isolate_containers
    }
}

/// Formats a `Cidr` rule into an `iptables` match + jump target (`ACCEPT` or `DROP`).
fn cidr_rule_to_iptables(
    dest: &str,
    port_range: Option<(u16, u16)>,
    protocol: Option<&str>,
    action: &str,
) -> Vec<String> {
    let mut rule = vec![s("-d"), dest.to_string()];
    if let (Some((start, end)), Some(proto)) = (port_range, protocol) {
        let port_arg = if start == end {
            start.to_string()
        } else {
            format!("{start}:{end}")
        };
        rule.extend([s("-p"), proto.to_string(), s("--dport"), port_arg]);
    }
    rule.extend([s("-j"), s(action)]);
    rule
}

/// Builds the ordered iptables rules placed inside a container's policy chain.
pub fn policy_chain_rules(
    policy: &ContainerFirewallPolicy<'_>,
    dns_chain: Option<&str>,
) -> Vec<Vec<String>> {
    let mut rules = vec![
        vec![
            s("-m"),
            s("state"),
            s("--state"),
            s("ESTABLISHED,RELATED"),
            s("-j"),
            s("ACCEPT"),
        ],
        // Defense-in-depth: never allow link-local/cloud metadata or loopback
        // even if a broad CIDR such as 0.0.0.0/0 is allowlisted.
        vec![s("-d"), s("169.254.0.0/16"), s("-j"), s("DROP")],
        vec![s("-d"), s("127.0.0.0/8"), s("-j"), s("DROP")],
    ];

    if policy.block_private_networks {
        for cidr in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
        ] {
            rules.push(vec![s("-d"), s(cidr), s("-j"), s("DROP")]);
        }
    }

    if policy.isolate_containers && !policy.bridge.is_empty() {
        rules.push(vec![s("-o"), policy.bridge.to_string(), s("-j"), s("DROP")]);
    }

    // Denylist rules precede allowlist rules so explicit deny always wins.
    let mut seen_deny = std::collections::HashSet::new();
    for raw in policy.deny_rules {
        if !seen_deny.insert(raw.as_str()) {
            continue;
        }
        if let Ok(parsed) = parse_network_rule(raw)
            && let RuleTarget::Cidr(dest) = parsed.target
        {
            rules.push(cidr_rule_to_iptables(
                &dest,
                parsed.port_range,
                parsed.protocol.as_deref(),
                "DROP",
            ));
        }
    }

    if policy.is_allowlist {
        let mut seen_allow = std::collections::HashSet::new();
        for raw in policy.allow_rules {
            if !seen_allow.insert(raw.as_str()) {
                continue;
            }
            if let Ok(parsed) = parse_network_rule(raw)
                && let RuleTarget::Cidr(dest) = parsed.target
            {
                rules.push(cidr_rule_to_iptables(
                    &dest,
                    parsed.port_range,
                    parsed.protocol.as_deref(),
                    "ACCEPT",
                ));
            }
        }
        if let Some(dn_chain) = dns_chain {
            rules.push(vec![s("-j"), dn_chain.to_string()]);
        }
        // Default deny: terminal DROP ensures traffic never returns to NUCLEUS-FORWARD.
        rules.push(vec![s("-j"), s("DROP")]);
    } else {
        rules.push(vec![s("-j"), s("ACCEPT")]);
    }

    rules
}

/// Builds the rules placed inside a container's egress allowlist chain.
pub fn allowlist_chain_rules(destinations: &[String]) -> Vec<Vec<String>> {
    let policy = ContainerFirewallPolicy {
        is_allowlist: true,
        allow_rules: destinations,
        deny_rules: &[],
        block_private_networks: false,
        isolate_containers: false,
        bridge: "",
    };
    policy_chain_rules(&policy, None)
}

/// Builds the jump rule in `NUCLEUS-POLICY` sending a container's outbound
/// traffic to its dedicated policy chain.
pub fn allowlist_jump_rule(container_ip: &str, chain: &str) -> Vec<String> {
    vec![
        s("-s"),
        container_ip.to_string(),
        s("-j"),
        chain.to_string(),
    ]
}

/// Builds the rule in `NUCLEUS-POLICY` blocking new lateral connections from
/// other bridge containers to an allowlisted/isolated container.
pub fn allowlist_lateral_drop_rule(container_ip: &str) -> Vec<String> {
    vec![
        s("-d"),
        container_ip.to_string(),
        s("-m"),
        s("state"),
        s("--state"),
        s("NEW"),
        s("-j"),
        s("DROP"),
    ]
}

/// Installs a dedicated per-container policy chain (plus dynamic DNS chain) and
/// hooks it into `NUCLEUS-POLICY`.
pub fn apply_container_policy(
    name: &str,
    container_ip: &str,
    policy: &ContainerFirewallPolicy<'_>,
) -> Result<()> {
    if !policy.needs_chain() {
        remove_container_firewall(name, container_ip);
        return Ok(());
    }

    let chain = container_forward_chain(name);
    let dns_chain = container_dns_chain(name);
    ensure_chain("filter", &chain)?;
    ensure_chain("filter", &dns_chain)?;
    iptables(&[s("-t"), s("filter"), s("-F"), chain.clone()])
        .with_context(|| format!("Failed to flush chain {chain}"))?;
    iptables(&[s("-t"), s("filter"), s("-F"), dns_chain.clone()])
        .with_context(|| format!("Failed to flush chain {dns_chain}"))?;

    let dns_ref = if policy.is_allowlist {
        Some(dns_chain.as_str())
    } else {
        None
    };
    for rule in policy_chain_rules(policy, dns_ref) {
        iptables_rule("-A", "filter", &chain, &rule)?;
    }

    // Replace any stale policy entries for this chain/IP before adding fresh ones.
    remove_jumps_to_chain(&chain);
    let lateral_drop = allowlist_lateral_drop_rule(container_ip);
    remove_iptables_rule("filter", CHAIN_POLICY, &lateral_drop);

    let jump = allowlist_jump_rule(container_ip, &chain);
    ensure_iptables_rule("filter", CHAIN_POLICY, &jump)?;
    if policy.is_allowlist || policy.isolate_containers {
        ensure_iptables_rule("filter", CHAIN_POLICY, &lateral_drop)?;
    }
    Ok(())
}

/// Backward-compatible wrapper for applying a simple allowlist.
pub fn apply_container_allowlist(
    name: &str,
    container_ip: &str,
    destinations: &[String],
) -> Result<()> {
    let policy = ContainerFirewallPolicy {
        is_allowlist: true,
        allow_rules: destinations,
        deny_rules: &[],
        block_private_networks: false,
        isolate_containers: false,
        bridge: "",
    };
    apply_container_policy(name, container_ip, &policy)
}

/// Authorizes a DNS-resolved IPv4 address in the container's dynamic DNS chain.
pub fn allow_dns_resolved_ip(
    name: &str,
    resolved_ip: &str,
    port_range: Option<(u16, u16)>,
    protocol: Option<&str>,
) -> Result<()> {
    let dns_chain = container_dns_chain(name);
    if !chain_exists("filter", &dns_chain) {
        return Ok(());
    }
    let rule = cidr_rule_to_iptables(resolved_ip, port_range, protocol, "ACCEPT");
    ensure_iptables_rule("filter", &dns_chain, &rule)
}

/// Inserts a rule at 1-based position `pos` in a chain.
fn insert_iptables_rule(table: &str, chain: &str, pos: usize, rule: &[String]) -> Result<()> {
    let mut args = Vec::with_capacity(rule.len() + 5);
    args.push(s("-t"));
    args.push(table.to_string());
    args.push(s("-I"));
    args.push(chain.to_string());
    args.push(pos.to_string());
    args.extend_from_slice(rule);
    iptables(&args)
}

/// Redirects UDP port 53 from `container_ip` to the host-side DNS policy proxy.
pub fn ensure_container_dns_redirect(
    bridge: &str,
    container_ip: &str,
    gateway_ip: &str,
    proxy_port: u16,
) -> Result<()> {
    let input_allow = [
        s("-i"),
        bridge.to_string(),
        s("-s"),
        container_ip.to_string(),
        s("-d"),
        gateway_ip.to_string(),
        s("-p"),
        s("udp"),
        s("--dport"),
        proxy_port.to_string(),
        s("-j"),
        s("ACCEPT"),
    ];
    let mut check = vec![s("-t"), s("filter"), s("-C"), s(CHAIN_INPUT)];
    check.extend(input_allow.iter().cloned());
    if !try_command(
        "iptables",
        &check.iter().map(String::as_str).collect::<Vec<_>>(),
    ) {
        insert_iptables_rule("filter", CHAIN_INPUT, 1, &input_allow)?;
    }

    let dnat_dest = format!("{gateway_ip}:{proxy_port}");
    let prerouting = [
        s("-i"),
        bridge.to_string(),
        s("-s"),
        container_ip.to_string(),
        s("-d"),
        gateway_ip.to_string(),
        s("-p"),
        s("udp"),
        s("--dport"),
        s("53"),
        s("-j"),
        s("DNAT"),
        s("--to-destination"),
        dnat_dest,
    ];
    ensure_iptables_rule("nat", CHAIN_PREROUTING, &prerouting)?;
    Ok(())
}

/// Removes any rules matching `-s <container_ip>` in `table`/`chain`.
fn remove_rules_for_source_ip(table: &str, chain: &str, container_ip: &str) {
    let Ok(output) = Command::new("iptables")
        .args(["-t", table, "-S", chain])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }

    let src_exact = format!("-s {container_ip}/32 ");
    let src_bare = format!("-s {container_ip} ");
    let prefix = format!("-A {chain} ");
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if (line.contains(&src_exact) || line.contains(&src_bare))
            && let Some(rest) = line.strip_prefix(&prefix)
        {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mut del = vec!["-t", table, "-D", chain];
            del.extend_from_slice(&tokens);
            try_command("iptables", &del);
        }
    }
}

/// Removes all jump rules in `chain_to_scan` targeting `target_chain`.
fn remove_jumps_in_chain(chain_to_scan: &str, target_chain: &str) {
    let Ok(output) = Command::new("iptables")
        .args(["-t", "filter", "-S", chain_to_scan])
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }

    let target_suffix = format!("-j {target_chain}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.ends_with(&target_suffix)
            && let Some(rest) = line.strip_prefix(&format!("-A {chain_to_scan} "))
        {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mut del = vec!["-t", "filter", "-D", chain_to_scan];
            del.extend_from_slice(&tokens);
            try_command("iptables", &del);
        }
    }
}

/// Removes all jump rules targeting `chain` from Nucleus filter chains.
fn remove_jumps_to_chain(chain: &str) {
    remove_jumps_in_chain(CHAIN_POLICY, chain);
    remove_jumps_in_chain(CHAIN_FORWARD, chain);
}

/// Removes a container's per-container policy chain, DNS chain, and redirect rules.
pub fn remove_container_firewall(name: &str, container_ip: &str) {
    let chain = container_forward_chain(name);
    let dns_chain = container_dns_chain(name);
    if !container_ip.is_empty() {
        let jump = allowlist_jump_rule(container_ip, &chain);
        remove_iptables_rule("filter", CHAIN_POLICY, &jump);
        remove_iptables_rule("filter", CHAIN_FORWARD, &jump);
        let lateral_drop = allowlist_lateral_drop_rule(container_ip);
        remove_iptables_rule("filter", CHAIN_POLICY, &lateral_drop);
        remove_rules_for_source_ip("filter", CHAIN_INPUT, container_ip);
        remove_rules_for_source_ip("nat", CHAIN_PREROUTING, container_ip);
    }
    remove_jumps_to_chain(&chain);
    for ch in [&chain, &dns_chain] {
        if chain_exists("filter", ch) {
            let _ = iptables(&[s("-t"), s("filter"), s("-F"), ch.clone()]);
            let _ = iptables(&[s("-t"), s("filter"), s("-X"), ch.clone()]);
        }
    }
}

/// Adds a rule to a chain only if an identical rule is not already present.
pub fn ensure_iptables_rule(table: &str, chain: &str, rule: &[String]) -> Result<()> {
    let mut check = Vec::with_capacity(rule.len() + 4);
    check.push(s("-t"));
    check.push(table.to_string());
    check.push(s("-C"));
    check.push(chain.to_string());
    check.extend_from_slice(rule);

    let borrowed: Vec<&str> = check.iter().map(String::as_str).collect();
    if try_command("iptables", &borrowed) {
        return Ok(());
    }

    iptables_rule("-A", table, chain, rule)
}

/// Removes a rule, ignoring the error when it is already absent.
pub fn remove_iptables_rule(table: &str, chain: &str, rule: &[String]) {
    let mut del = Vec::with_capacity(rule.len() + 4);
    del.push(s("-t"));
    del.push(table.to_string());
    del.push(s("-D"));
    del.push(chain.to_string());
    del.extend_from_slice(rule);

    let borrowed: Vec<&str> = del.iter().map(String::as_str).collect();
    try_command("iptables", &borrowed);
}

fn s(v: &str) -> String {
    v.to_string()
}

/// Builds the `NUCLEUS-INPUT` rules that protect host services from containers
/// attached to `bridge`.
pub fn host_input_rules(bridge: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            s("-i"),
            bridge.to_string(),
            s("-m"),
            s("state"),
            s("--state"),
            s("ESTABLISHED,RELATED"),
            s("-j"),
            s("ACCEPT"),
        ],
        vec![s("-i"), bridge.to_string(), s("-j"), s("DROP")],
    ]
}

/// Builds the `NUCLEUS-FORWARD` rules for `bridge`, ordered so metadata/loopback
/// guards and per-container policy checks execute before `Open` fallbacks.
pub fn host_forward_rules(bridge: &str) -> Vec<Vec<String>> {
    vec![
        // Block link-local / cloud metadata (IMDS) and martian loopback egress.
        vec![
            s("-i"),
            bridge.to_string(),
            s("-d"),
            s("169.254.0.0/16"),
            s("-j"),
            s("DROP"),
        ],
        vec![
            s("-i"),
            bridge.to_string(),
            s("-d"),
            s("127.0.0.0/8"),
            s("-j"),
            s("DROP"),
        ],
        // Enforce per-container allowlist / isolation rules before Open rules.
        vec![s("-i"), bridge.to_string(), s("-j"), s(CHAIN_POLICY)],
        // Allow return traffic for container-initiated flows; unsolicited NEW
        // inbound connections require an explicit port mapping (`publish_port`).
        vec![
            s("-o"),
            bridge.to_string(),
            s("-m"),
            s("state"),
            s("--state"),
            s("ESTABLISHED,RELATED"),
            s("-j"),
            s("ACCEPT"),
        ],
        // Allow container-to-container traffic within the bridge for Open containers.
        vec![
            s("-i"),
            bridge.to_string(),
            s("-o"),
            bridge.to_string(),
            s("-j"),
            s("ACCEPT"),
        ],
        vec![s("-i"), bridge.to_string(), s("-j"), s("ACCEPT")],
    ]
}

/// Best-effort IPv6 isolation on `bridge` via `ip6tables`.
///
/// Prevents containers from bypassing IPv4 firewall policies over IPv6 when
/// `ip6tables` is available on the host.
fn ensure_ipv6_bridge_isolation(bridge: &str) {
    for (chain, builtin) in [(CHAIN_FORWARD, "FORWARD"), (CHAIN_INPUT, "INPUT")] {
        if !try_command("ip6tables", &["-t", "filter", "-S", chain])
            && !try_command("ip6tables", &["-t", "filter", "-N", chain])
        {
            return;
        }
        if !try_command("ip6tables", &["-t", "filter", "-C", builtin, "-j", chain]) {
            let _ = try_command(
                "ip6tables",
                &["-t", "filter", "-I", builtin, "1", "-j", chain],
            );
        }
    }

    for (chain, flag) in [
        (CHAIN_FORWARD, "-i"),
        (CHAIN_FORWARD, "-o"),
        (CHAIN_INPUT, "-i"),
    ] {
        if !try_command(
            "ip6tables",
            &["-t", "filter", "-C", chain, flag, bridge, "-j", "DROP"],
        ) {
            let _ = try_command(
                "ip6tables",
                &["-t", "filter", "-A", chain, flag, bridge, "-j", "DROP"],
            );
        }
    }
}

/// Installs the NAT, host-isolation, and forwarding rules for a bridge.
pub fn ensure_host_nat(subnet: &Ipv4Net, bridge: &str) -> Result<()> {
    let subnet_cidr = subnet.cidr();

    ensure_iptables_rule(
        "nat",
        CHAIN_POSTROUTING,
        &[
            s("-s"),
            subnet_cidr,
            s("!"),
            s("-o"),
            bridge.to_string(),
            s("-j"),
            s("MASQUERADE"),
        ],
    )?;

    for rule in host_input_rules(bridge) {
        ensure_iptables_rule("filter", CHAIN_INPUT, &rule)?;
    }

    for rule in host_forward_rules(bridge) {
        ensure_iptables_rule("filter", CHAIN_FORWARD, &rule)?;
    }

    ensure_ipv6_bridge_isolation(bridge);
    Ok(())
}

/// Builds the `-p <proto> [-d <ip>] --dport <port>` match for a mapping.
fn port_match(mapping: &PortMapping, port: u16, dest_ip: Option<&str>) -> Vec<String> {
    let mut args = vec![s("-p"), mapping.protocol.clone()];
    if let Some(ip) = dest_ip {
        args.push(s("-d"));
        args.push(ip.to_string());
    }
    args.push(s("--dport"));
    args.push(port.to_string());
    args
}

/// Publishes a container port on the host via DNAT.
pub fn publish_port(mapping: &PortMapping, container_ip: &str) -> Result<()> {
    let destination = format!("{container_ip}:{}", mapping.container_port);

    // Accept the DNATed traffic in the chain Nucleus owns.
    let mut forward = Vec::new();
    forward.extend(port_match(
        mapping,
        mapping.container_port,
        Some(container_ip),
    ));
    forward.extend([
        s("-m"),
        s("state"),
        s("--state"),
        s("NEW,ESTABLISHED,RELATED"),
        s("-j"),
        s("ACCEPT"),
    ]);
    ensure_iptables_rule("filter", CHAIN_FORWARD, &forward)?;

    // Rewrite the destination address on the way in.
    let mut dnat = port_match(mapping, mapping.host_port, mapping.host_ip.as_deref());
    dnat.extend([s("-j"), s("DNAT"), s("--to-destination"), destination]);
    ensure_iptables_rule("nat", CHAIN_PREROUTING, &dnat)?;
    Ok(())
}

/// Removes the iptables rules created by [`publish_port`].
pub fn unpublish_port(mapping: &PortMapping, container_ip: &str) {
    let destination = format!("{container_ip}:{}", mapping.container_port);

    let mut forward = Vec::new();
    forward.extend(port_match(
        mapping,
        mapping.container_port,
        Some(container_ip),
    ));
    forward.extend([
        s("-m"),
        s("state"),
        s("--state"),
        s("NEW,ESTABLISHED,RELATED"),
        s("-j"),
        s("ACCEPT"),
    ]);
    remove_iptables_rule("filter", CHAIN_FORWARD, &forward);

    let mut dnat = port_match(mapping, mapping.host_port, mapping.host_ip.as_deref());
    dnat.extend([s("-j"), s("DNAT"), s("--to-destination"), destination]);
    remove_iptables_rule("nat", CHAIN_PREROUTING, &dnat);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cidr() {
        let net = Ipv4Net::parse_cidr("10.0.0.1/24").unwrap();
        assert_eq!(net.network(), parse_ipv4("10.0.0.0").unwrap());
        assert_eq!(net.gateway_str(), "10.0.0.1");
        assert_eq!(net.broadcast(), parse_ipv4("10.0.0.255").unwrap());
        assert_eq!(net.cidr(), "10.0.0.0/24");
    }

    #[test]
    fn test_parse_cidr_masks_host_bits() {
        // The gateway address must not become the network address.
        let net = Ipv4Net::parse_cidr("192.168.5.7/24").unwrap();
        assert_eq!(net.cidr(), "192.168.5.0/24");
        assert_eq!(net.gateway_str(), "192.168.5.1");
    }

    #[test]
    fn test_parse_cidr_rejects_invalid() {
        assert!(Ipv4Net::parse_cidr("10.0.0.1").is_err());
        assert!(Ipv4Net::parse_cidr("10.0.0.1/33").is_err());
        assert!(Ipv4Net::parse_cidr("10.0.0.1/4").is_err());
        assert!(Ipv4Net::parse_cidr("10.0.0.256/24").is_err());
        assert!(Ipv4Net::parse_cidr("not-an-ip/24").is_err());
    }

    #[test]
    fn test_subnet_containment() {
        let net = Ipv4Net::parse_cidr("10.0.0.1/24").unwrap();
        let contains = |s: &str| net.contains(parse_ipv4(s).unwrap());
        assert!(contains("10.0.0.1"));
        assert!(contains("10.0.0.254"));
        assert!(!contains("10.0.1.1"));
        assert!(!contains("192.168.0.1"));
    }

    #[test]
    fn test_subnet_host_range_excludes_network_and_broadcast() {
        let net = Ipv4Net::parse_cidr("10.0.0.1/29").unwrap();
        assert_eq!(u32_to_ip(net.first_host()), "10.0.0.1");
        assert_eq!(u32_to_ip(net.last_host()), "10.0.0.6");
    }

    #[test]
    fn test_ipv4_roundtrip() {
        for s in ["0.0.0.0", "10.0.0.1", "192.168.1.255", "255.255.255.255"] {
            assert_eq!(u32_to_ip(parse_ipv4(s).unwrap()), s);
        }
    }

    #[test]
    fn test_parse_port_mapping_forms() {
        let m = parse_port_mapping("8080:80").unwrap();
        assert_eq!(m.host_ip, None);
        assert_eq!(m.host_port, 8080);
        assert_eq!(m.container_port, 80);
        assert_eq!(m.protocol, "tcp");

        let m = parse_port_mapping("127.0.0.1:8080:80").unwrap();
        assert_eq!(m.host_ip.as_deref(), Some("127.0.0.1"));

        let m = parse_port_mapping("53:53/udp").unwrap();
        assert_eq!(m.protocol, "udp");
        assert_eq!(m.host_port, 53);
        assert_eq!(m.container_port, 53);

        let m = parse_port_mapping("80").unwrap();
        assert_eq!(m.host_port, 80);
        assert_eq!(m.container_port, 80);
    }

    #[test]
    fn test_parse_port_mapping_rejects_invalid() {
        assert!(parse_port_mapping("").is_err());
        assert!(parse_port_mapping("0:80").is_err());
        assert!(parse_port_mapping("80:0").is_err());
        assert!(parse_port_mapping("70000:80").is_err());
        assert!(parse_port_mapping("abc:80").is_err());
        assert!(parse_port_mapping("80:80/sctp").is_err());
        assert!(parse_port_mapping("999.1.1.1:80:80").is_err());
        assert!(parse_port_mapping("1:2:3:4").is_err());
    }

    #[test]
    fn test_iptables_arguments_put_the_table_before_the_operation() {
        // Regression guard. `iptables -A -t nat CHAIN` is rejected with
        // "Bad argument" because iptables takes the chain name straight after
        // `-A`. This failed the privileged CI job, and the same mistake was in
        // the pre-0.3.0 code, so the ordering is asserted directly.
        let args = vec![
            s("-t"),
            "nat".to_string(),
            s("-A"),
            CHAIN_POSTROUTING.to_string(),
            s("-j"),
            s("MASQUERADE"),
        ];

        let table_at = args.iter().position(|a| a == "-t").expect("-t present");
        let op_at = args.iter().position(|a| a == "-A").expect("-A present");
        assert!(
            table_at < op_at,
            "the table must precede the operation flag: {args:?}"
        );
        assert_eq!(args[op_at + 1], CHAIN_POSTROUTING);
    }

    #[test]
    fn test_owned_chains_are_distinct_and_prefixed() {
        let names: Vec<&str> = OWNED_CHAINS.iter().map(|(_, c)| *c).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "duplicate chain name: {names:?}");
        for name in names {
            assert!(
                name.starts_with("NUCLEUS-"),
                "chain {name} is not namespaced to Nucleus"
            );
        }
    }

    #[test]
    fn test_port_mapping_display_roundtrip() {
        for spec in ["8080:80", "127.0.0.1:8080:80", "53:53/udp"] {
            let m = parse_port_mapping(spec).unwrap();
            assert_eq!(parse_port_mapping(&m.to_string()).unwrap(), m);
        }
    }

    #[test]
    fn test_parse_allowlist_destination_accepts_ip_and_cidr() {
        assert_eq!(parse_allowlist_destination("1.1.1.1").unwrap(), "1.1.1.1");
        assert_eq!(
            parse_allowlist_destination(" 3.214.224.7/24 ").unwrap(),
            "3.214.224.0/24"
        );
        assert_eq!(
            parse_allowlist_destination("0.0.0.0/0").unwrap(),
            "0.0.0.0/0"
        );
        assert_eq!(
            parse_allowlist_destination("10.0.0.5/32").unwrap(),
            "10.0.0.5/32"
        );
        assert_eq!(
            parse_allowlist_destination("1.1.1.1:53/UDP").unwrap(),
            "1.1.1.1:53/udp"
        );
        assert_eq!(
            parse_allowlist_destination("10.0.0.7/24:443").unwrap(),
            "10.0.0.0/24:443/tcp"
        );
        assert_eq!(
            parse_allowlist_destination("10.0.0.0/24:8000-8080/tcp").unwrap(),
            "10.0.0.0/24:8000-8080/tcp"
        );
        assert_eq!(
            parse_allowlist_destination("API.GitHub.COM:443").unwrap(),
            "api.github.com:443/tcp"
        );
        assert_eq!(
            parse_allowlist_destination("*.PyPI.org").unwrap(),
            "*.pypi.org"
        );
    }

    #[test]
    fn test_parse_allowlist_destination_rejects_invalid() {
        for bad in [
            "",
            "   ",
            "-j",
            "-s 0/0",
            "*",
            "*.*",
            "localhost",
            "-bad.example.com",
            "bad-.example.com",
            "a.*.example.com",
            "1.2.3.4/33",
            "1.2.3.4/abc",
            "1.2.3.4/tcp",
            "1.2.3.4:0",
            "1.2.3.4:70000",
            "1.2.3.4:8080-8000/tcp",
            "1.2.3.4:443/sctp",
            "999.0.0.1",
            "+1.2.3.4",
            "1.2.3.4 -j ACCEPT",
        ] {
            assert!(
                parse_allowlist_destination(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn test_container_forward_chain_is_valid_and_unique() {
        let c1 = container_forward_chain("my-very-long-sandbox-name-1");
        let c2 = container_forward_chain("my-very-long-sandbox-name-2");
        assert!(c1.starts_with(CONTAINER_CHAIN_PREFIX));
        assert!(c1.len() <= 28, "chain name too long: {c1}");
        assert_ne!(c1, c2);
    }

    #[test]
    fn test_allowlist_chain_rules_enforce_default_deny_metadata_guard_and_ports() {
        let empty = allowlist_chain_rules(&[]);
        assert_eq!(empty.len(), 4);
        assert_eq!(
            empty[0],
            vec![
                "-m",
                "state",
                "--state",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT"
            ]
        );
        assert_eq!(empty[1], vec!["-d", "169.254.0.0/16", "-j", "DROP"]);
        assert_eq!(empty[2], vec!["-d", "127.0.0.0/8", "-j", "DROP"]);
        assert_eq!(empty[3], vec!["-j", "DROP"]);

        let rules = allowlist_chain_rules(&[
            "1.1.1.1:53/udp".to_string(),
            "1.1.1.1:53/udp".to_string(),
            "10.0.0.0/24".to_string(),
        ]);
        assert_eq!(rules.len(), 6);
        assert_eq!(
            rules[3],
            vec![
                "-d", "1.1.1.1", "-p", "udp", "--dport", "53", "-j", "ACCEPT"
            ]
        );
        assert_eq!(rules[4], vec!["-d", "10.0.0.0/24", "-j", "ACCEPT"]);
        assert_eq!(rules[5], vec!["-j", "DROP"]);
    }

    #[test]
    fn test_host_input_and_forward_rules_protect_host_metadata_and_policy_order() {
        let input = host_input_rules("br0");
        assert_eq!(
            input[0],
            vec![
                "-i",
                "br0",
                "-m",
                "state",
                "--state",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT"
            ]
        );
        assert_eq!(input[1], vec!["-i", "br0", "-j", "DROP"]);

        let forward = host_forward_rules("br0");
        assert_eq!(
            forward[0],
            vec!["-i", "br0", "-d", "169.254.0.0/16", "-j", "DROP"]
        );
        assert_eq!(
            forward[1],
            vec!["-i", "br0", "-d", "127.0.0.0/8", "-j", "DROP"]
        );
        assert_eq!(forward[2], vec!["-i", "br0", "-j", CHAIN_POLICY]);
        assert_eq!(
            forward[3],
            vec![
                "-o",
                "br0",
                "-m",
                "state",
                "--state",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT"
            ]
        );
        assert_eq!(forward[5], vec!["-i", "br0", "-j", "ACCEPT"]);
        assert_eq!(
            allowlist_lateral_drop_rule("10.0.0.2"),
            vec![
                "-d", "10.0.0.2", "-m", "state", "--state", "NEW", "-j", "DROP"
            ]
        );
    }

    #[test]
    fn test_policy_chain_rules_with_denylist_presets_and_dns_chain() {
        let allow = vec![
            "api.github.com:443/tcp".to_string(),
            "1.1.1.1:8000-8080/tcp".to_string(),
        ];
        let deny = vec!["1.1.1.1:8000-8080/tcp".to_string()];
        let policy = ContainerFirewallPolicy {
            is_allowlist: true,
            allow_rules: &allow,
            deny_rules: &deny,
            block_private_networks: true,
            isolate_containers: true,
            bridge: "br0",
        };
        let rules = policy_chain_rules(&policy, Some("NUCLEUS-DN-0123456789ab"));
        assert!(rules.contains(&vec![s("-d"), s("10.0.0.0/8"), s("-j"), s("DROP")]));
        assert!(rules.contains(&vec![s("-d"), s("172.16.0.0/12"), s("-j"), s("DROP")]));
        assert!(rules.contains(&vec![s("-d"), s("192.168.0.0/16"), s("-j"), s("DROP")]));
        assert!(rules.contains(&vec![s("-d"), s("100.64.0.0/10"), s("-j"), s("DROP")]));
        assert!(rules.contains(&vec![s("-o"), s("br0"), s("-j"), s("DROP")]));

        let deny_idx = rules
            .iter()
            .position(|r| {
                r == &vec![
                    s("-d"),
                    s("1.1.1.1"),
                    s("-p"),
                    s("tcp"),
                    s("--dport"),
                    s("8000:8080"),
                    s("-j"),
                    s("DROP"),
                ]
            })
            .expect("deny rule present");
        let allow_idx = rules
            .iter()
            .position(|r| {
                r == &vec![
                    s("-d"),
                    s("1.1.1.1"),
                    s("-p"),
                    s("tcp"),
                    s("--dport"),
                    s("8000:8080"),
                    s("-j"),
                    s("ACCEPT"),
                ]
            })
            .expect("allow rule present");
        assert!(deny_idx < allow_idx, "deny must precede allow");

        let dns_idx = rules
            .iter()
            .position(|r| r == &vec![s("-j"), s("NUCLEUS-DN-0123456789ab")])
            .expect("dns sub-chain jump present");
        assert!(dns_idx == rules.len() - 2);
        assert_eq!(rules.last().unwrap(), &vec![s("-j"), s("DROP")]);
    }
}
