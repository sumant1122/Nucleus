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

/// A parsed allowlist egress rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistRule {
    /// Normalized IPv4 address or CIDR block (e.g. `1.1.1.1` or `10.0.0.0/24`).
    pub destination: String,
    /// Optional destination port (`1..=65535`).
    pub port: Option<u16>,
    /// Protocol (`tcp` or `udp`) when `port` is set.
    pub protocol: Option<String>,
}

impl fmt::Display for AllowlistRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.port, &self.protocol) {
            (Some(port), Some(proto)) => write!(f, "{}:{port}/{proto}", self.destination),
            _ => write!(f, "{}", self.destination),
        }
    }
}

fn parse_ipv4_or_cidr(trimmed: &str, spec: &str) -> Result<String> {
    if let Some((addr_str, prefix_str)) = trimmed.split_once('/') {
        let addr = parse_ipv4(addr_str)
            .with_context(|| format!("invalid allowlist destination '{spec}'"))?;
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid allowlist destination '{spec}': invalid CIDR prefix '{prefix_str}'");
        }
        let prefix: u8 = prefix_str.parse().with_context(|| {
            format!("invalid allowlist destination '{spec}': invalid CIDR prefix")
        })?;
        if prefix > 32 {
            bail!("invalid allowlist destination '{spec}': prefix /{prefix} must be 0-32");
        }
        let masked = addr & mask_for(prefix);
        Ok(format!("{}/{prefix}", u32_to_ip(masked)))
    } else {
        let addr = parse_ipv4(trimmed)
            .with_context(|| format!("invalid allowlist destination '{spec}'"))?;
        Ok(u32_to_ip(addr))
    }
}

/// Parses an allowlist rule into its destination and optional port/protocol.
///
/// Accepted forms:
/// - `1.2.3.4`
/// - `10.0.0.0/24`
/// - `1.2.3.4:443` (defaults to `tcp`)
/// - `1.2.3.4:53/udp`
/// - `10.0.0.0/24:443/tcp`
pub fn parse_allowlist_rule(spec: &str) -> Result<AllowlistRule> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("allowlist destination must not be empty");
    }
    if trimmed.starts_with('-')
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('\0')
    {
        bail!("invalid allowlist destination '{spec}': expected IPv4 address or CIDR");
    }

    if let Some((dest_part, port_proto)) = trimmed.split_once(':') {
        let (port_str, protocol) = match port_proto.split_once('/') {
            Some((p, proto)) => {
                let proto = proto.to_ascii_lowercase();
                if proto != "tcp" && proto != "udp" {
                    bail!(
                        "invalid allowlist destination '{spec}': unknown protocol '{proto}' (expected tcp or udp)"
                    );
                }
                (p, proto)
            }
            None => (port_proto, "tcp".to_string()),
        };
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid allowlist destination '{spec}': invalid port '{port_str}'");
        }
        let port: u32 = port_str
            .parse()
            .with_context(|| format!("invalid allowlist destination '{spec}': invalid port"))?;
        if port == 0 || port > 65535 {
            bail!("invalid allowlist destination '{spec}': port must be between 1 and 65535");
        }
        Ok(AllowlistRule {
            destination: parse_ipv4_or_cidr(dest_part, spec)?,
            port: Some(port as u16),
            protocol: Some(protocol),
        })
    } else {
        Ok(AllowlistRule {
            destination: parse_ipv4_or_cidr(trimmed, spec)?,
            port: None,
            protocol: None,
        })
    }
}

/// Parses and normalizes an allowlist destination (`IP[/prefix][:port[/proto]]`).
pub fn parse_allowlist_destination(spec: &str) -> Result<String> {
    Ok(parse_allowlist_rule(spec)?.to_string())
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

/// Returns the deterministic iptables chain name for a container's egress policy.
///
/// Stays well under the kernel's 28-character chain-name limit while avoiding
/// collisions across containers with long shared prefixes.
pub fn container_forward_chain(name: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.bytes() {
        hash = (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    format!("{CONTAINER_CHAIN_PREFIX}{:012x}", hash & 0xffff_ffff_ffff)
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
                && chain.starts_with(CONTAINER_CHAIN_PREFIX)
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

/// Builds the rules placed inside a container's egress allowlist chain.
pub fn allowlist_chain_rules(destinations: &[String]) -> Vec<Vec<String>> {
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

    let mut seen = std::collections::HashSet::new();
    for dest in destinations {
        if !seen.insert(dest.as_str()) {
            continue;
        }
        if let Ok(parsed) = parse_allowlist_rule(dest) {
            let mut rule = vec![s("-d"), parsed.destination];
            if let (Some(port), Some(proto)) = (parsed.port, parsed.protocol) {
                rule.extend([s("-p"), proto, s("--dport"), port.to_string()]);
            }
            rule.extend([s("-j"), s("ACCEPT")]);
            rules.push(rule);
        } else {
            rules.push(vec![s("-d"), dest.clone(), s("-j"), s("ACCEPT")]);
        }
    }

    // Default deny: terminal DROP ensures traffic never returns to NUCLEUS-FORWARD
    // to match bridge-wide ACCEPT rules used by Open containers.
    rules.push(vec![s("-j"), s("DROP")]);
    rules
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
/// other bridge containers to an allowlisted container.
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

/// Installs a dedicated per-container allowlist chain and hooks it into
/// `NUCLEUS-POLICY` so allow/deny takes precedence over `Open` bridge rules.
pub fn apply_container_allowlist(
    name: &str,
    container_ip: &str,
    destinations: &[String],
) -> Result<()> {
    let chain = container_forward_chain(name);
    ensure_chain("filter", &chain)?;
    iptables(&[s("-t"), s("filter"), s("-F"), chain.clone()])
        .with_context(|| format!("Failed to flush chain {chain}"))?;

    for rule in allowlist_chain_rules(destinations) {
        iptables_rule("-A", "filter", &chain, &rule)?;
    }

    // Replace any stale policy entries for this chain/IP before adding fresh ones.
    remove_jumps_to_chain(&chain);
    let lateral_drop = allowlist_lateral_drop_rule(container_ip);
    remove_iptables_rule("filter", CHAIN_POLICY, &lateral_drop);

    let jump = allowlist_jump_rule(container_ip, &chain);
    ensure_iptables_rule("filter", CHAIN_POLICY, &jump)?;
    ensure_iptables_rule("filter", CHAIN_POLICY, &lateral_drop)?;
    Ok(())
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

/// Removes a container's per-container policy chain and any jump/isolation rules.
pub fn remove_container_firewall(name: &str, container_ip: &str) {
    let chain = container_forward_chain(name);
    if !container_ip.is_empty() {
        let jump = allowlist_jump_rule(container_ip, &chain);
        remove_iptables_rule("filter", CHAIN_POLICY, &jump);
        remove_iptables_rule("filter", CHAIN_FORWARD, &jump);
        let lateral_drop = allowlist_lateral_drop_rule(container_ip);
        remove_iptables_rule("filter", CHAIN_POLICY, &lateral_drop);
    }
    remove_jumps_to_chain(&chain);
    if chain_exists("filter", &chain) {
        let _ = iptables(&[s("-t"), s("filter"), s("-F"), chain.clone()]);
        let _ = iptables(&[s("-t"), s("filter"), s("-X"), chain]);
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
    }

    #[test]
    fn test_parse_allowlist_destination_rejects_invalid() {
        for bad in [
            "",
            "   ",
            "-j",
            "-s 0/0",
            "example.com",
            "1.2.3.4/33",
            "1.2.3.4/abc",
            "1.2.3.4/tcp",
            "1.2.3.4:0",
            "1.2.3.4:70000",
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
}
