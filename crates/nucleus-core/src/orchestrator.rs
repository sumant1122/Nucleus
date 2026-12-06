use crate::args::RunArgs;
use crate::cli::require_running_container;
use crate::net::{
    self, Ipv4Net, PortMapping, detect_bridge_subnet, parse_port_mapping, publish_port, u32_to_ip,
    unpublish_port,
};
use crate::state::{self, ContainerState, cgroup_dir_for, get_container_state};
use crate::utils::{
    MemoryLimit, Volume, generate_veth_names, get_nucleus_log_dir, get_nucleus_runtime_dir,
    normalize_container_path, parse_env_assignment, parse_volume, validate_container_name,
};
use anyhow::{Context, Result, bail};
use nix::sys::signal::{self, SigSet, Signal};
use nix::unistd::{Pid, pipe, write};
use std::collections::HashSet;
use std::fs;
use std::os::fd::RawFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wait_timeout::ChildExt;
/// Everything needed to reclaim a container's host resources.
///
/// Held by [`CleanupGuard`] so that any early return - including error paths -
/// tears the container down.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TeardownSpec {
    pub name: String,
    pub veth_host: String,
    pub container_ip: String,
    pub ports: Vec<PortMapping>,
    pub cgroup_path: String,
    pub rootless: bool,
}

impl TeardownSpec {
    /// Reconstructs a teardown spec from persisted state, so `nucleus stop` and
    /// `nucleus rm` can clean up exactly what `nucleus run` created.
    pub fn from_state(state: &ContainerState) -> Self {
        Self {
            name: state.name.clone(),
            veth_host: state.veth_host.clone(),
            container_ip: state.ip.clone(),
            ports: state.ports.clone(),
            cgroup_path: state.cgroup_dir(),
            rootless: state.rootless,
        }
    }
}

/// Runs [`teardown_container`] on drop unless disarmed.
///
/// This is what guarantees that a failure during networking or cgroup setup does
/// not leave a half-built container behind.
#[derive(Debug)]
pub struct CleanupGuard {
    spec: Option<TeardownSpec>,
}

impl CleanupGuard {
    pub fn new(spec: TeardownSpec) -> Self {
        Self { spec: Some(spec) }
    }

    /// Prevents the guard from tearing down, e.g. when ownership is transferred
    /// to a reaper process.
    pub fn disarm(&mut self) {
        self.spec = None;
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if let Some(spec) = self.spec.take() {
            // Teardown must never panic or block during unwinding.
            let _ = teardown_container(&spec, true);
        }
    }
}

/// Fully parsed and validated run specification.
///
/// Validation is separated from execution so that every malformed flag is
/// rejected before any privilege check, namespace, or host resource is touched.
#[derive(Debug, Clone)]
pub struct ParsedRun {
    pub memory: MemoryLimit,
    pub ports: Vec<PortMapping>,
    pub volumes: Vec<Volume>,
    pub cpus: Option<f64>,
    pub pids_limit: Option<u32>,
    pub subnet: Ipv4Net,
    pub network_policy: state::NetworkPolicy,
    pub network_options: state::NetworkOptions,
}

/// Resolves and validates the effective network policy from CLI/config flags.
fn resolve_network_policy(args: &RunArgs, allowlist: &[String]) -> Result<state::NetworkPolicy> {
    let network_disabled_by_name =
        args.network.trim().is_empty() || args.network.eq_ignore_ascii_case("none");

    match args.network_policy.as_deref().map(str::trim) {
        None => {
            if args.rootless {
                if !allowlist.is_empty() {
                    bail!(
                        "Network allowlist is not supported in rootless mode: no network namespace is attached"
                    );
                }
                return Ok(state::NetworkPolicy::None);
            }
            if network_disabled_by_name {
                if !allowlist.is_empty() {
                    bail!("--network-allowlist cannot be used when --network is disabled");
                }
                return Ok(state::NetworkPolicy::None);
            }
            if allowlist.is_empty() {
                Ok(state::NetworkPolicy::Open)
            } else {
                Ok(state::NetworkPolicy::Allowlist {
                    destinations: allowlist.to_vec(),
                })
            }
        }
        Some(mode) => match mode.to_ascii_lowercase().as_str() {
            "none" => {
                if !allowlist.is_empty() {
                    bail!("--network-allowlist cannot be used with --network-policy none");
                }
                Ok(state::NetworkPolicy::None)
            }
            "allowlist" => {
                if args.rootless {
                    bail!(
                        "Network policy 'allowlist' is not supported in rootless mode: no network namespace is attached"
                    );
                }
                if network_disabled_by_name {
                    bail!("--network-policy allowlist cannot be used when --network is disabled");
                }
                Ok(state::NetworkPolicy::Allowlist {
                    destinations: allowlist.to_vec(),
                })
            }
            "open" => {
                if args.rootless {
                    bail!(
                        "Network policy 'open' is not supported in rootless mode: no network namespace is attached"
                    );
                }
                if network_disabled_by_name {
                    bail!("--network-policy open cannot be used when --network is disabled");
                }
                if !allowlist.is_empty() {
                    bail!("--network-allowlist cannot be used with --network-policy open");
                }
                Ok(state::NetworkPolicy::Open)
            }
            other => {
                bail!("Invalid --network-policy '{other}': expected 'none', 'allowlist', or 'open'")
            }
        },
    }
}

/// Parses and validates every user-supplied specification in `args`.
pub fn validate_run_args(args: &RunArgs) -> Result<ParsedRun> {
    validate_container_name(&args.name).context("Invalid container name")?;

    let memory = MemoryLimit::parse(&args.memory)
        .with_context(|| format!("Invalid memory limit '{}'", args.memory))?;

    if let Some(cpus) = args.cpus
        && (!cpus.is_finite() || cpus <= 0.0 || cpus > 1024.0)
    {
        bail!("--cpus must be a positive number of CPUs (got {cpus})");
    }
    if args.pids_limit == Some(0) {
        bail!("--pids-limit must be at least 1");
    }

    let ports: Vec<PortMapping> = args
        .ports
        .iter()
        .map(|p| parse_port_mapping(p))
        .collect::<Result<Vec<_>>>()
        .context("Invalid port mapping")?;

    // Reject duplicate host ports, which would silently shadow each other.
    let mut seen_ports: HashSet<(Option<String>, u16, String)> = HashSet::new();
    for mapping in &ports {
        let key = (
            mapping.host_ip.clone(),
            mapping.host_port,
            mapping.protocol.clone(),
        );
        if !seen_ports.insert(key) {
            bail!("duplicate port mapping '{}'", mapping);
        }
    }

    if !ports.is_empty() && args.rootless {
        bail!("Port mapping is not supported in rootless mode: no network namespace is attached");
    }

    let volumes = args
        .volumes
        .iter()
        .map(|v| parse_volume(v))
        .collect::<Result<Vec<_>>>()
        .context("Invalid volume specification")?;

    if let Some(workdir) = &args.workdir {
        normalize_container_path(workdir)
            .with_context(|| format!("Invalid working directory '{workdir}'"))?;
    }

    for assignment in &args.env {
        parse_env_assignment(assignment)
            .with_context(|| format!("Invalid environment variable '{assignment}'"))?;
    }

    let subnet = Ipv4Net::parse_cidr(&args.subnet)
        .with_context(|| format!("Invalid subnet '{}'", args.subnet))?;

    let allowlist: Vec<String> = args
        .network_allowlist
        .iter()
        .map(|d| net::parse_allowlist_destination(d))
        .collect::<Result<Vec<_>>>()
        .context("Invalid network allowlist destination")?;

    let denylist: Vec<String> = args
        .network_denylist
        .iter()
        .map(|d| net::parse_allowlist_destination(d))
        .collect::<Result<Vec<_>>>()
        .context("Invalid network denylist destination")?;

    let network_policy = resolve_network_policy(args, &allowlist)?;

    if !ports.is_empty() && !args.rootless && matches!(network_policy, state::NetworkPolicy::None) {
        bail!("Port mapping is not supported when network policy is 'none'");
    }
    if args.ip.is_some() && !args.rootless && matches!(network_policy, state::NetworkPolicy::None) {
        bail!("--ip cannot be used when network policy is 'none'");
    }
    if (args.rootless || matches!(network_policy, state::NetworkPolicy::None))
        && (!denylist.is_empty() || args.block_private_networks || args.isolate_containers)
    {
        bail!(
            "Network denylist, --block-private-networks, and --isolate-containers require an active bridge network"
        );
    }

    Ok(ParsedRun {
        memory,
        ports,
        volumes,
        cpus: args.cpus,
        pids_limit: args.pids_limit,
        subnet,
        network_policy,
        network_options: state::NetworkOptions {
            denylist,
            block_private_networks: args.block_private_networks,
            isolate_containers: args.isolate_containers,
        },
    })
}

/// Parent Orchestrator: Sets up host networking, resource limits, and manages the child process.
pub fn run_parent_orchestrator(args: RunArgs, parsed: ParsedRun) -> Result<()> {
    let ParsedRun {
        memory,
        ports,
        volumes,
        cpus,
        pids_limit,
        subnet: requested_subnet,
        network_policy,
        network_options,
    } = parsed;

    if state::get_container_state(&args.name)?.is_some() {
        bail!(
            "container '{}' is already running; stop it first or choose another name",
            args.name
        );
    }

    println!(
        "[Nucleus] Initializing orchestration for '{}'...",
        args.name
    );

    let has_bridge_network =
        !args.rootless && !matches!(network_policy, state::NetworkPolicy::None);

    // 1. Host networking: resolve the bridge and its subnet before IPAM so
    // allocation and routing agree on the same network.
    let mut subnet = requested_subnet;

    if has_bridge_network {
        net::ensure_bridge(&args.network, &subnet)
            .with_context(|| format!("Failed to set up bridge '{}'", args.network))?;
        // An existing bridge keeps its own address, which is authoritative.
        if let Some(detected) = detect_bridge_subnet(&args.network) {
            subnet = detected;
        }
    }

    // 2. IPAM: Determine IP
    let container_ip = if has_bridge_network {
        let ip = match &args.ip {
            Some(ip) => {
                let requested = ip.trim();
                let parsed_ip = net::parse_ipv4(requested)
                    .with_context(|| format!("Invalid --ip '{requested}'"))?;
                if !subnet.contains(parsed_ip) {
                    bail!(
                        "--ip '{requested}' is outside the container subnet {}",
                        subnet.cidr()
                    );
                }
                if parsed_ip == subnet.network() || parsed_ip == subnet.broadcast() {
                    bail!("--ip '{requested}' is not a valid host address");
                }
                if parsed_ip == subnet.gateway() {
                    bail!("--ip '{requested}' conflicts with the bridge gateway address");
                }
                if is_ip_in_use(requested)? {
                    bail!("--ip '{requested}' is already assigned to a running container");
                }
                requested.to_string()
            }
            None => allocate_ip(&subnet).context("Failed to auto-allocate IP")?,
        };
        println!("[Nucleus] Assigned IP: {} on {}", ip, subnet.cidr());
        ip
    } else if args.rootless {
        args.ip.clone().unwrap_or_default()
    } else {
        String::new()
    };

    // 3. Sync pipes: one to release the child, one to receive its startup
    // status. They are separate because both ends are inherited across the
    // fork, so sharing one pipe would race the two readers for the same bytes.
    let (reader, writer) = pipe().context("Failed to create sync pipe")?;
    let (status_reader, status_writer) = pipe().context("Failed to create startup status pipe")?;

    let (v_host, v_child) = if has_bridge_network {
        generate_veth_names(&args.name)
    } else {
        (String::new(), String::new())
    };
    let cgroup_path = cgroup_dir_for(&args.name);

    // From here on, any failure tears down whatever was created.
    let spec = TeardownSpec {
        name: args.name.clone(),
        veth_host: v_host.clone(),
        container_ip: container_ip.clone(),
        ports: ports.clone(),
        cgroup_path: cgroup_path.clone(),
        rootless: args.rootless,
    };
    let mut guard = CleanupGuard::new(spec.clone());

    let allow_rules_slice: &[String] = match &network_policy {
        state::NetworkPolicy::Allowlist { destinations } => destinations.as_slice(),
        _ => &[],
    };
    let needs_dns_proxy = has_bridge_network
        && crate::dns::has_domain_rules(allow_rules_slice, &network_options.denylist);
    let runtime_dir = get_nucleus_runtime_dir();
    let dns_policy_file = crate::dns::dns_policy_path(&runtime_dir, &args.name);
    let denied_log_file = crate::dns::denied_events_path(&runtime_dir, &args.name);
    let dns_policy = crate::dns::build_dns_policy(
        matches!(network_policy, state::NetworkPolicy::Allowlist { .. }),
        allow_rules_slice,
        &network_options.denylist,
    );
    let dns_proxy_binding = if needs_dns_proxy {
        crate::dns::save_dns_policy(&dns_policy_file, &dns_policy)?;
        Some(crate::dns::bind_proxy_socket(&subnet.gateway_str())?)
    } else {
        None
    };

    // 4. Spawn Child
    let mut child_cmd = Command::new("/proc/self/exe");
    child_cmd
        .arg("internal-child")
        .arg("--image")
        .arg(&args.image)
        .arg("--name")
        .arg(&args.name)
        .arg("--ip")
        .arg(&container_ip)
        .arg("--pipe-fd")
        .arg(reader.to_string())
        .arg("--status-fd")
        .arg(status_writer.to_string())
        .arg("--memory")
        .arg(&args.memory)
        .arg("--network")
        .arg(if has_bridge_network {
            args.network.as_str()
        } else {
            "none"
        });

    if let Some(policy) = &args.network_policy {
        child_cmd.arg("--network-policy").arg(policy);
    }
    if dns_proxy_binding.is_some() {
        child_cmd.arg("--dns-server").arg(subnet.gateway_str());
    }

    if args.rootless {
        child_cmd.arg("--rootless");
    }
    if args.readonly {
        child_cmd.arg("--readonly");
    }
    if args.tty {
        child_cmd.arg("--tty");
    }
    for vol in &volumes {
        // Pass canonical, already-validated specs to the child.
        let mode = if vol.read_only { ":ro" } else { "" };
        child_cmd
            .arg("--volumes")
            .arg(format!("{}:{}{}", vol.source, vol.destination, mode));
    }
    for env in &args.env {
        child_cmd.arg("--env").arg(env);
    }
    if let Some(wd) = &args.workdir {
        child_cmd.arg("--workdir").arg(wd);
    }
    for port in &ports {
        child_cmd.arg("--ports").arg(port.to_string());
    }
    child_cmd.args(&args.command);

    let (stdout, stderr) = if args.detach {
        let log_dir = get_nucleus_log_dir();
        fs::create_dir_all(&log_dir).context("Failed to create log directory")?;
        let log_path = log_dir.join(format!("{}.log", args.name));
        let log_file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .context("Failed to open log file")?;
        let err_file = log_file
            .try_clone()
            .context("Failed to clone log file handle")?;
        (Stdio::from(log_file), Stdio::from(err_file))
    } else {
        (Stdio::inherit(), Stdio::inherit())
    };

    let mut child = child_cmd
        .stdin(if args.interactive || !args.detach {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .context("Failed to spawn child process")?;

    // The child now owns its own copy of the status pipe. Close ours so the
    // read below sees EOF once the child is gone, rather than blocking until the
    // timeout on every failed start. `pipe()` hands back raw descriptors, so
    // this has to be an explicit close rather than a drop.
    let _ = nix::unistd::close(status_writer);

    let pid = child.id() as i32;

    // 5. Networking: attach the container end of the veth pair, or bring up
    // loopback only when network policy is `none`.
    if has_bridge_network {
        let pid_str = pid.to_string();
        crate::utils::run_command(
            "ip",
            &[
                "link", "add", &v_host, "type", "veth", "peer", "name", &v_child,
            ],
        )?;
        crate::utils::run_command("ip", &["link", "set", &v_child, "netns", &pid_str])?;
        crate::utils::run_command("ip", &["link", "set", &v_host, "master", &args.network])?;
        crate::utils::run_command("ip", &["link", "set", &v_host, "up"])?;

        configure_container_network(&pid_str, &v_child, &container_ip, &subnet)?;
    } else if !args.rootless {
        configure_loopback_only(&pid.to_string())?;
    }

    // 6. Resource limits (Cgroups v2)
    if !args.rootless {
        apply_resource_limits(&cgroup_path, pid, memory, cpus, pids_limit)?;
    }

    // 7. Port publishing and egress policy
    if has_bridge_network {
        net::enable_ip_forwarding()?;
        // Claim our own chains before adding any rules, so nothing is ever
        // written directly into the host's FORWARD/PREROUTING/POSTROUTING.
        net::ensure_chains()?;
        net::ensure_host_nat(&subnet, &args.network)?;
        for mapping in &ports {
            publish_port(mapping, &container_ip)
                .with_context(|| format!("Failed to publish port mapping '{mapping}'"))?;
        }

        let fw_policy = net::ContainerFirewallPolicy {
            is_allowlist: matches!(network_policy, state::NetworkPolicy::Allowlist { .. }),
            allow_rules: allow_rules_slice,
            deny_rules: &network_options.denylist,
            block_private_networks: network_options.block_private_networks,
            isolate_containers: network_options.isolate_containers,
            bridge: &args.network,
        };
        net::apply_container_policy(&args.name, &container_ip, &fw_policy)?;

        if let Some((_, dns_port)) = &dns_proxy_binding {
            net::ensure_container_dns_redirect(
                &args.network,
                &container_ip,
                &subnet.gateway_str(),
                *dns_port,
            )?;
        }
    }

    // 8. Release the child, which has been waiting on the sync pipe.
    write(writer, b"done").context("Failed to signal container readiness")?;

    // Wait for the child to confirm that it finished setting itself up. Without
    // this, `run --detach` returns success for a container that died during
    // startup and the real error is only visible in the log file.
    match await_startup_status(status_reader, Duration::from_secs(10)) {
        StartupStatus::Ready => {}
        StartupStatus::Failed(reason) => {
            let detail = if reason.is_empty() {
                "the container process exited during setup".to_string()
            } else {
                reason
            };
            // The guard tears the half-built container down on this early return.
            bail!("Container '{}' failed to start: {detail}", args.name);
        }
        StartupStatus::Died => {
            // The guard tears the half-built container down on this early return.
            bail!(
                "Container '{}' exited during startup before reporting a result.",
                args.name
            );
        }
        // A slow host, or a child that could not use the pipe. Proceeding keeps
        // the previous behaviour rather than failing a container that may work.
        StartupStatus::Unknown => {
            eprintln!(
                "[Nucleus] Warning: no startup confirmation from container '{}'; continuing.",
                args.name
            );
        }
    }

    println!("[Nucleus] Network links established. Handing over control.");

    // Record state only once the host side is fully wired up, so a listed
    // container is always a container that works.
    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    state::save_state(&ContainerState {
        name: args.name.clone(),
        pid,
        ip: container_ip.clone(),
        gateway: if has_bridge_network {
            subnet.gateway_str()
        } else {
            String::new()
        },
        subnet: if has_bridge_network {
            subnet.cidr()
        } else {
            String::new()
        },
        network: if has_bridge_network {
            args.network.clone()
        } else if args.rootless {
            String::new()
        } else {
            "none".to_string()
        },
        veth_host: v_host.clone(),
        status: "Running".to_string(),
        ports: ports.clone(),
        image: args.image.clone(),
        command: args.command.clone(),
        volumes: args.volumes.clone(),
        memory: memory.cgroup_value(),
        cpus: args.cpus,
        pids_limit: args.pids_limit,
        rootless: args.rootless,
        readonly: args.readonly,
        init_pid: discover_init_pid(pid),
        cgroup_path: cgroup_path.clone(),
        started_at,
        network_policy: Some(network_policy),
        network_options,
    })?;

    if args.detach {
        // Hand ownership to a reaper so resources are reclaimed when the
        // container exits, even though this process is about to return.
        let dns_fd = dns_proxy_binding.map(|(sock, _)| {
            use std::os::unix::io::IntoRawFd;
            let raw = sock.into_raw_fd();
            // Clear FD_CLOEXEC so `internal-reaper` inherits the bound UDP socket.
            unsafe {
                libc::fcntl(raw, libc::F_SETFD, 0);
            }
            raw
        });
        let res = spawn_reaper(&args.name, pid, &spec, dns_fd);
        if let Some(fd) = dns_fd {
            let _ = nix::unistd::close(fd);
        }
        res?;
        guard.disarm();

        println!(
            "[Nucleus] Container '{}' started in detached mode (PID: {}).",
            args.name, pid
        );
        println!(
            "[Nucleus] Logs: {}",
            get_nucleus_log_dir()
                .join(format!("{}.log", args.name))
                .display()
        );
        return Ok(());
    }

    let dns_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dns_handle = dns_proxy_binding.map(|(sock, _)| {
        let name = args.name.clone();
        let stop = dns_stop.clone();
        let p_path = dns_policy_file.clone();
        let d_path = denied_log_file.clone();
        let pol = dns_policy.clone();
        std::thread::spawn(move || {
            crate::dns::run_dns_proxy_loop(name, sock, pol, p_path, d_path, stop);
        })
    });

    // Foreground: forward termination signals to the container.
    let init_pid = state::get_container_state(&args.name)
        .ok()
        .flatten()
        .and_then(|s| s.init_pid);
    forward_signals(pid, init_pid);

    let status = child.wait().context("Container process failed")?;
    dns_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(handle) = dns_handle {
        let _ = handle.join();
    }
    guard.disarm();
    teardown_container(&spec, true)?;

    println!(
        "[Nucleus] Container '{}' terminated (Status: {}).",
        args.name, status
    );
    Ok(())
}

/// Converts a [`ContainerConfig`] into [`RunArgs`] for the orchestrator.
/// Sandboxes always run detached so the caller can continue after start.
fn config_to_run_args(config: &state::ContainerConfig) -> crate::args::RunArgs {
    let (network, network_policy, network_allowlist) = match &config.network {
        state::NetworkPolicy::None => ("none".to_string(), Some("none".to_string()), vec![]),
        state::NetworkPolicy::Allowlist { destinations } => (
            "br0".to_string(),
            Some("allowlist".to_string()),
            destinations.clone(),
        ),
        state::NetworkPolicy::Open => ("br0".to_string(), Some("open".to_string()), vec![]),
    };

    crate::args::RunArgs {
        image: config.image.clone(),
        name: config.name.clone(),
        ip: config.ip.clone(),
        network,
        network_policy,
        subnet: crate::net::DEFAULT_SUBNET.to_string(),
        memory: config.memory.clone(),
        cpus: config.cpus,
        pids_limit: config.pids_limit,
        volumes: config.volumes.clone(),
        ports: config.ports.iter().map(|p| p.to_string()).collect(),
        env: config.env.clone(),
        workdir: config.workdir.clone(),
        interactive: false,
        tty: false,
        command: config.command.clone(),
        pipe_fd: None,
        status_fd: None,
        rootless: config.rootless,
        detach: true,
        readonly: config.readonly,
        network_allowlist,
        network_denylist: config.network_options.denylist.clone(),
        block_private_networks: config.network_options.block_private_networks,
        isolate_containers: config.network_options.isolate_containers,
        dns_server: None,
    }
}

/// Updates a sandbox's network policy, persisting the new config and updating
/// live firewall / DNS proxy rules if the sandbox is currently running.
pub fn update_network_policy(
    name: &str,
    req: &nucleus_api::UpdateNetworkPolicyRequest,
) -> Result<state::ContainerConfig> {
    validate_container_name(name)?;
    let mut config = state::get_container_config(name)?
        .ok_or_else(|| anyhow::anyhow!("container '{}' not found", name))?;

    if !req.network_allowlist.is_empty() && req.network != nucleus_api::NetworkPolicy::Allowlist {
        bail!("network_allowlist requires network policy 'allowlist'");
    }

    config.network = match req.network {
        nucleus_api::NetworkPolicy::None => state::NetworkPolicy::None,
        nucleus_api::NetworkPolicy::Allowlist => state::NetworkPolicy::Allowlist {
            destinations: req.network_allowlist.clone(),
        },
        nucleus_api::NetworkPolicy::Open => state::NetworkPolicy::Open,
    };
    config.network_options = state::NetworkOptions {
        denylist: req.network_denylist.clone(),
        block_private_networks: req.block_private_networks,
        isolate_containers: req.isolate_containers,
    };

    let run_args = config_to_run_args(&config);
    let parsed = validate_run_args(&run_args)?;

    // Store normalized rules in the persisted config.
    config.network = parsed.network_policy.clone();
    config.network_options = parsed.network_options.clone();

    if let Some(mut running_state) = state::get_container_state(name)? {
        let was_none = running_state.network.is_empty() || running_state.network == "none";
        let now_none = matches!(config.network, state::NetworkPolicy::None);
        if was_none != now_none {
            bail!(
                "cannot switch between network 'none' and bridge networking on running sandbox '{name}'; stop and start it instead"
            );
        }

        if !now_none && !running_state.rootless {
            let allow_slice: &[String] = match &config.network {
                state::NetworkPolicy::Allowlist { destinations } => destinations.as_slice(),
                _ => &[],
            };
            let runtime_dir = get_nucleus_runtime_dir();
            let dns_path = crate::dns::dns_policy_path(&runtime_dir, name);
            let needs_dns =
                crate::dns::has_domain_rules(allow_slice, &config.network_options.denylist);
            if needs_dns && !dns_path.exists() {
                bail!(
                    "cannot add domain-based rules to running sandbox '{name}' that started without DNS policy proxy; restart it instead"
                );
            }
            if dns_path.exists() {
                let dns_pol = crate::dns::build_dns_policy(
                    matches!(config.network, state::NetworkPolicy::Allowlist { .. }),
                    allow_slice,
                    &config.network_options.denylist,
                );
                crate::dns::save_dns_policy(&dns_path, &dns_pol)?;
            }

            let fw_policy = net::ContainerFirewallPolicy {
                is_allowlist: matches!(config.network, state::NetworkPolicy::Allowlist { .. }),
                allow_rules: allow_slice,
                deny_rules: &config.network_options.denylist,
                block_private_networks: config.network_options.block_private_networks,
                isolate_containers: config.network_options.isolate_containers,
                bridge: &running_state.network,
            };
            net::apply_container_policy(name, &running_state.ip, &fw_policy)?;
        }

        running_state.network_policy = Some(config.network.clone());
        running_state.network_options = config.network_options.clone();
        state::save_state(&running_state)?;
    }

    state::save_config(&config)?;
    Ok(config)
}

/// Creates a persistent sandbox config without allocating any host resources.
/// Host networking, cgroups, and the child process are allocated on
/// [`start_container`].
pub fn create_container(config: &state::ContainerConfig) -> Result<()> {
    if state::get_container_config(&config.name)?.is_some() {
        bail!("container '{}' already exists", config.name);
    }

    // Validate the spec before persisting.
    let run_args = config_to_run_args(config);
    validate_run_args(&run_args)?;

    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut config = config.clone();
    config.created_at = started_at;

    state::save_config(&config)?;
    println!(
        "[Nucleus] Created container '{}' (image: {})",
        config.name, config.image
    );
    Ok(())
}

/// Starts a previously created container. Allocates networking, cgroups, and
/// spawns the child process. The container runs detached.
pub fn start_container(name: &str) -> Result<state::ContainerState> {
    let config = state::get_container_config(name)?
        .ok_or_else(|| anyhow::anyhow!("container '{}' not found", name))?;

    if state::get_container_state(name)?.is_some() {
        bail!("container '{}' is already running", name);
    }

    let mut run_args = config_to_run_args(&config);
    run_args.detach = true;
    let parsed = validate_run_args(&run_args)?;
    run_parent_orchestrator(run_args, parsed)?;

    state::get_container_state(name)?
        .ok_or_else(|| anyhow::anyhow!("container '{}' state not found after start", name))
}

/// Stops and fully removes a container: runtime state, config, overlay, and
/// any leftover host resources.
pub fn destroy_container(name: &str) -> Result<()> {
    // Stop if running.
    if let Some(state) = state::get_container_state(name)? {
        stop_container(&state, 10)?;
    }

    // Remove persisted config.
    state::remove_config(name)?;

    // Remove runtime state file.
    state::remove_state(name)?;

    // Remove overlay and container directory.
    let runtime_dir = crate::utils::get_nucleus_runtime_dir();
    let container_dir = runtime_dir.join("containers").join(name);
    if let Err(e) = crate::utils::force_remove_dir_all(&container_dir) {
        eprintln!(
            "[Nucleus] Warning: could not remove {}: {e}",
            container_dir.display()
        );
    }

    println!("[Nucleus] Destroyed container '{}'.", name);
    Ok(())
}

/// Executes a command inside a running container and returns structured output.
///
/// Unlike the CLI `exec` path, this does not call `std::process::exit` on
/// failure — it returns the exit code, stdout, and stderr so callers (such as
/// `sandboxd`) can handle the result programmatically.
pub fn exec_command(
    name: &str,
    command: &[String],
    env: &[String],
    workdir: Option<&str>,
    timeout_seconds: Option<u64>,
    output_cap_bytes: Option<usize>,
) -> Result<nucleus_api::ExecResult> {
    use std::time::Instant;

    validate_container_name(name)?;
    let state = require_running_container(name)?;

    // Build nsenter arguments to enter the container's namespaces.
    let mut nsenter_args: Vec<String> = vec![
        "-t".to_string(),
        state.pid.to_string(),
        "--mount".to_string(),
        "--uts".to_string(),
        "--ipc".to_string(),
        "--net".to_string(),
        "--pid".to_string(),
        "--fork".to_string(),
    ];

    if let Some(dir) = workdir {
        let normalized = crate::utils::normalize_container_path(dir)
            .with_context(|| format!("Invalid working directory '{dir}'"))?;
        nsenter_args.push(format!("--wd=/{normalized}"));
    }
    nsenter_args.push("--".to_string());
    nsenter_args.extend_from_slice(command);

    let start = Instant::now();

    let mut cmd = Command::new("nsenter");
    cmd.args(&nsenter_args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    // Apply environment variables.
    for assignment in env {
        let (key, value) = crate::utils::parse_env_assignment(assignment)
            .with_context(|| format!("Invalid environment variable '{assignment}'"))?;
        cmd.env(key, value);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn nsenter for container '{name}'"))?;

    // Wait with optional timeout, capturing the exit status.
    let exit_status = if let Some(secs) = timeout_seconds {
        match child
            .wait_timeout(std::time::Duration::from_secs(secs))
            .with_context(|| format!("Failed to wait for command in container '{name}'"))?
        {
            Some(status) => status,
            None => {
                // Timeout expired — kill the process.
                let _ = child.kill();
                let _ = child.wait();
                bail!("Command timed out after {}s in container '{name}'", secs);
            }
        }
    } else {
        child
            .wait()
            .with_context(|| format!("Failed to wait for command in container '{name}'"))?
    };

    let exit_code = exit_status.code().unwrap_or(1);

    // Capture output.
    let stdout = child
        .stdout
        .take()
        .map(|mut s| {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
        .unwrap_or_default();

    let stderr = child
        .stderr
        .take()
        .map(|mut s| {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
        .unwrap_or_default();

    let mut stdout_str = String::from_utf8_lossy(&stdout).to_string();
    let mut stderr_str = String::from_utf8_lossy(&stderr).to_string();

    // Apply output cap.
    let mut truncated = false;
    if let Some(cap) = output_cap_bytes {
        if stdout_str.len() > cap {
            stdout_str.truncate(cap);
            truncated = true;
        }
        if stderr_str.len() > cap {
            stderr_str.truncate(cap);
            truncated = true;
        }
    }

    Ok(nucleus_api::ExecResult {
        exit_code,
        stdout: stdout_str,
        stderr: stderr_str,
        duration_ms: start.elapsed().as_millis() as u64,
        truncated,
    })
}

/// Streams command execution inside a running container, sending events via `tx`.
///
/// Each chunk of stdout/stderr is sent as an [`ExecEvent::Stdout`] /
/// [`ExecEvent::Stderr`], followed by [`ExecEvent::Exit`] when the command
/// finishes. Output is capped at `output_cap_bytes` total across both streams.
pub fn exec_command_stream(
    name: &str,
    command: &[String],
    env: &[String],
    workdir: Option<&str>,
    timeout_seconds: Option<u64>,
    output_cap_bytes: Option<usize>,
    tx: std::sync::mpsc::Sender<nucleus_api::ExecEvent>,
) -> Result<()> {
    validate_container_name(name)?;
    let state = require_running_container(name)?;

    // Build nsenter arguments to enter the container's namespaces.
    let mut nsenter_args: Vec<String> = vec![
        "-t".to_string(),
        state.pid.to_string(),
        "--mount".to_string(),
        "--uts".to_string(),
        "--ipc".to_string(),
        "--net".to_string(),
        "--pid".to_string(),
        "--fork".to_string(),
    ];

    if let Some(dir) = workdir {
        let normalized = crate::utils::normalize_container_path(dir)
            .with_context(|| format!("Invalid working directory '{dir}'"))?;
        nsenter_args.push(format!("--wd=/{normalized}"));
    }
    nsenter_args.push("--".to_string());
    nsenter_args.extend_from_slice(command);

    let mut cmd = Command::new("nsenter");
    cmd.args(&nsenter_args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    for assignment in env {
        let (key, value) = crate::utils::parse_env_assignment(assignment)
            .with_context(|| format!("Invalid environment variable '{assignment}'"))?;
        cmd.env(key, value);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn nsenter for container '{name}'"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed to capture stdout for '{name}'"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed to capture stderr for '{name}'"))?;

    let tx_stdout = tx.clone();
    let tx_stderr = tx.clone();
    let cap = output_cap_bytes.unwrap_or(usize::MAX);

    // Read stdout in a background thread.
    let stdout_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut reader = stdout;
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = cap.saturating_sub(total);
                    let take = n.min(remaining);
                    if take > 0 {
                        let chunk = String::from_utf8_lossy(&buf[..take]).to_string();
                        let _ = tx_stdout.send(nucleus_api::ExecEvent::Stdout(chunk));
                        total += take;
                    }
                    if total >= cap {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Read stderr in a background thread.
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut reader = stderr;
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = cap.saturating_sub(total);
                    let take = n.min(remaining);
                    if take > 0 {
                        let chunk = String::from_utf8_lossy(&buf[..take]).to_string();
                        let _ = tx_stderr.send(nucleus_api::ExecEvent::Stderr(chunk));
                        total += take;
                    }
                    if total >= cap {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Wait for the process with optional timeout.
    let exit_code = if let Some(secs) = timeout_seconds {
        match child
            .wait_timeout(std::time::Duration::from_secs(secs))
            .with_context(|| format!("Failed to wait for command in container '{name}'"))?
        {
            Some(status) => status.code().unwrap_or(1),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = tx.send(nucleus_api::ExecEvent::Exit { code: 124 });
                bail!("Command timed out after {}s in container '{name}'", secs);
            }
        }
    } else {
        child
            .wait()
            .with_context(|| format!("Failed to wait for command in container '{name}'"))?
            .code()
            .unwrap_or(1)
    };

    // Wait for reader threads to finish.
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();

    let _ = tx.send(nucleus_api::ExecEvent::Exit { code: exit_code });
    Ok(())
}

/// Reads a file from a sandbox's overlay filesystem.
///
/// Reads directly from the merged overlay directory on the host, which
/// reflects the container's current filesystem view.
pub fn read_file(name: &str, path: &str) -> Result<nucleus_api::ReadFileResponse> {
    validate_container_name(name)?;

    let merged_dir = crate::utils::get_nucleus_runtime_dir()
        .join("containers")
        .join(name)
        .join("merged");

    let file_path = merged_dir.join(path);
    let content = fs::read(&file_path)
        .with_context(|| format!("Failed to read file '{path}' in sandbox '{name}'"))?;
    let size = content.len() as u64;

    Ok(nucleus_api::ReadFileResponse {
        path: path.to_string(),
        content,
        size,
    })
}

/// Writes a file to a sandbox's overlay filesystem.
///
/// Writes directly to the merged overlay directory, which triggers overlay
/// copy-up automatically. The container must exist (overlay must be present).
pub fn write_file(name: &str, path: &str, content: &[u8], mode: Option<u32>) -> Result<()> {
    validate_container_name(name)?;

    let merged_dir = crate::utils::get_nucleus_runtime_dir()
        .join("containers")
        .join(name)
        .join("merged");

    let file_path = merged_dir.join(path);

    // Create parent directories if needed.
    if let Some(parent) = file_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent dirs for '{path}'"))?;
    }

    fs::write(&file_path, content)
        .with_context(|| format!("Failed to write file '{path}' in sandbox '{name}'"))?;

    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(mode);
        fs::set_permissions(&file_path, perms)
            .with_context(|| format!("Failed to set mode on '{path}'"))?;
    }

    Ok(())
}

/// Lists a directory inside a sandbox's overlay filesystem.
pub fn list_dir(name: &str, path: &str) -> Result<nucleus_api::ListFilesResponse> {
    validate_container_name(name)?;

    let merged_dir = crate::utils::get_nucleus_runtime_dir()
        .join("containers")
        .join(name)
        .join("merged");

    let dir_path = merged_dir.join(path);
    let entries = fs::read_dir(&dir_path)
        .with_context(|| format!("Failed to list directory '{path}' in sandbox '{name}'"))?;

    let mut result = Vec::new();
    for entry in entries {
        let entry = entry?;
        let metadata = entry.metadata()?;
        let name = entry.file_name().to_string_lossy().to_string();
        let full_path = entry.path();
        let rel_path = full_path
            .strip_prefix(&merged_dir)
            .unwrap_or(&full_path)
            .to_string_lossy()
            .to_string();

        result.push(nucleus_api::FileEntry {
            name,
            path: rel_path,
            is_dir: metadata.is_dir(),
            size: metadata.len(),
        });
    }

    result.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(nucleus_api::ListFilesResponse {
        path: path.to_string(),
        entries: result,
    })
}

/// Creates a snapshot of a sandbox's overlay filesystem.
///
/// Copies the container's upper layer to a snapshot directory. The container
/// can be running or stopped — the upper layer reflects all changes made so
/// far.
pub fn snapshot_container(
    name: &str,
    snapshot_name: Option<&str>,
) -> Result<nucleus_api::SnapshotResponse> {
    validate_container_name(name)?;

    let runtime_dir = crate::utils::get_nucleus_runtime_dir();
    let container_dir = runtime_dir.join("containers").join(name);
    let upper_dir = container_dir.join("upper");

    if !upper_dir.exists() {
        bail!("sandbox '{}' has no overlay upper layer to snapshot", name);
    }

    let snapshot_id = nucleus_api::new_sandbox_id();
    let snap_name = snapshot_name.unwrap_or(&snapshot_id).to_string();
    let snapshots_dir = container_dir.join("snapshots");
    fs::create_dir_all(&snapshots_dir)
        .with_context(|| format!("Failed to create snapshots dir for '{name}'"))?;

    let snapshot_dir = snapshots_dir.join(&snap_name);
    if snapshot_dir.exists() {
        bail!("snapshot '{snap_name}' already exists for sandbox '{name}'");
    }

    // Copy the upper layer recursively.
    copy_dir_all(&upper_dir, &snapshot_dir)?;

    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default();

    Ok(nucleus_api::SnapshotResponse {
        snapshot_id,
        name: snap_name,
        created_at,
    })
}

/// Restores a sandbox's overlay filesystem from a snapshot.
///
/// Stops the container if running, replaces the upper layer with the snapshot,
/// and restarts it if it was running.
pub fn reset_container(name: &str, snapshot_name: &str) -> Result<nucleus_api::SnapshotResponse> {
    validate_container_name(name)?;

    let runtime_dir = crate::utils::get_nucleus_runtime_dir();
    let container_dir = runtime_dir.join("containers").join(name);
    let snapshots_dir = container_dir.join("snapshots");
    let snapshot_dir = snapshots_dir.join(snapshot_name);

    if !snapshot_dir.exists() {
        bail!("snapshot '{snapshot_name}' not found for sandbox '{name}'");
    }

    let was_running = get_container_state(name)?.is_some();

    // Stop if running.
    if was_running {
        let state = get_container_state(name)?
            .ok_or_else(|| anyhow::anyhow!("sandbox '{name}' state not found"))?;
        stop_container(&state, 10)?;
    }

    // Remove current upper and work directories.
    let upper_dir = container_dir.join("upper");
    let work_dir = container_dir.join("work");
    let _ = fs::remove_dir_all(&upper_dir);
    let _ = fs::remove_dir_all(&work_dir);

    // Copy snapshot back as the new upper layer.
    fs::create_dir_all(&upper_dir)
        .with_context(|| format!("Failed to recreate upper dir for '{name}'"))?;
    copy_dir_all(&snapshot_dir, &upper_dir)?;

    // Restart if it was running.
    if was_running {
        start_container(name)?;
    }

    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default();
    Ok(nucleus_api::SnapshotResponse {
        snapshot_id: snapshot_name.to_string(),
        name: snapshot_name.to_string(),
        created_at,
    })
}

/// Recursively copies a directory tree.
fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("Failed to create directory {:?}", dst))?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if src_path.is_dir() {
            copy_dir_all(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)
                .with_context(|| format!("Failed to copy {:?} to {:?}", src_path, dst_path))?;
        }
    }
    Ok(())
}

/// Brings up only the loopback interface inside the container's netns.
fn configure_loopback_only(pid: &str) -> Result<()> {
    crate::utils::run_command(
        "nsenter",
        &["-t", pid, "-n", "ip", "link", "set", "lo", "up"],
    )
    .context("Failed to bring up loopback interface in container")?;
    // Best-effort: prevent IPv6 autoconfig inside isolated namespaces.
    crate::utils::try_command(
        "nsenter",
        &[
            "-t",
            pid,
            "-n",
            "sysctl",
            "-q",
            "-w",
            "net.ipv6.conf.default.disable_ipv6=1",
        ],
    );
    Ok(())
}

/// Configures the loopback and veth interface inside the container's netns.
fn configure_container_network(
    pid: &str,
    v_child: &str,
    container_ip: &str,
    subnet: &Ipv4Net,
) -> Result<()> {
    // Rename the peer to eth0 and assign the address.
    let addr = format!("{container_ip}/{}", subnet.prefix());
    let gateway = subnet.gateway_str();

    for args in [
        vec!["link", "set", v_child, "name", "eth0"],
        vec!["addr", "add", &addr, "dev", "eth0"],
        vec!["link", "set", "eth0", "up"],
        vec!["link", "set", "lo", "up"],
        vec!["route", "add", "default", "via", &gateway],
    ] {
        let mut full = vec!["-t", pid, "-n", "ip"];
        full.extend_from_slice(&args);
        crate::utils::run_command("nsenter", &full).with_context(|| {
            format!(
                "Failed to configure container network: ip {}",
                args.join(" ")
            )
        })?;
    }
    // Best-effort: disable IPv6 on the bridge-facing interface so IPv4
    // firewall policies cannot be bypassed over IPv6.
    crate::utils::try_command(
        "nsenter",
        &[
            "-t",
            pid,
            "-n",
            "sysctl",
            "-q",
            "-w",
            "net.ipv6.conf.eth0.disable_ipv6=1",
        ],
    );
    Ok(())
}

/// Creates the Nucleus cgroup subtree and applies the requested limits.
fn apply_resource_limits(
    cgroup_path: &str,
    pid: i32,
    memory: MemoryLimit,
    cpus: Option<f64>,
    pids_limit: Option<u32>,
) -> Result<()> {
    use std::io::Write;

    // Delegate the controllers we manage from the root cgroup down to our
    // subtree, then onward to each container.
    for controller in ["+memory", "+cpu", "+pids"] {
        let _ = fs::OpenOptions::new()
            .write(true)
            .open("/sys/fs/cgroup/cgroup.subtree_control")
            .and_then(|mut f| f.write_all(controller.as_bytes()));
    }

    fs::create_dir_all(state::CGROUP_ROOT).context("Failed to create Nucleus cgroup subtree")?;
    for controller in ["+memory", "+cpu", "+pids"] {
        let path = format!("{}/cgroup.subtree_control", state::CGROUP_ROOT);
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|mut f| f.write_all(controller.as_bytes()));
    }

    fs::create_dir_all(cgroup_path).context("Failed to create cgroup dir")?;

    let write_limit = |file: &str, value: &str| -> Result<()> {
        let path = format!("{cgroup_path}/{file}");
        fs::write(&path, value).with_context(|| format!("Failed to write {file} = '{value}'"))
    };

    write_limit("memory.max", &memory.cgroup_value())?;
    // Without a swap cap the memory limit is trivially bypassable.
    write_limit("memory.swap.max", &memory.cgroup_value())?;

    // cpu.max is "<quota> <period>" in microseconds. Honour --cpus; without it
    // fall back to a single CPU rather than the old hardcoded value.
    let (quota, period) = match cpus {
        Some(c) => {
            let quota = (c * period_usecs() as f64).round() as u64;
            (quota.max(1000).to_string(), period_usecs().to_string())
        }
        None => (period_usecs().to_string(), period_usecs().to_string()),
    };
    write_limit("cpu.max", &format!("{quota} {period}"))?;

    match pids_limit {
        Some(limit) => write_limit("pids.max", &limit.to_string())?,
        None => write_limit("pids.max", "max")?,
    }

    fs::write(format!("{cgroup_path}/cgroup.procs"), pid.to_string())
        .context("Failed to move container process into its cgroup")?;
    Ok(())
}

fn period_usecs() -> u64 {
    100_000
}

/// Forwards SIGINT/SIGTERM from the host to the container.
///
/// Both the supervisor and the container's init are signalled: the supervisor
/// so it can relay the exit status, and the init because a PID namespace's init
/// is what the user actually wants to talk to.
fn forward_signals(supervisor_pid: i32, init_pid: Option<i32>) {
    let mut sigset = SigSet::empty();
    sigset.add(Signal::SIGINT);
    sigset.add(Signal::SIGTERM);
    // Blocking happens on this thread; a spawned thread inherits the mask, so
    // sigwait() in that thread receives the signals.
    if sigset.thread_block().is_err() {
        eprintln!("[Nucleus] Warning: could not block signals for forwarding");
        return;
    }

    let supervisor = Pid::from_raw(supervisor_pid);
    std::thread::spawn(move || {
        while let Ok(sig) = sigset.wait() {
            if let Some(init) = init_pid.filter(|pid| *pid > 1) {
                let _ = signal_container_init(init, sig);
            }
            let _ = signal::kill(supervisor, sig);
            if matches!(sig, Signal::SIGTERM | Signal::SIGINT) {
                break;
            }
        }
    });
}

/// Starts a detached reaper that tears the container down when it exits.
///
/// The teardown spec is serialised into the command line rather than read back
/// from the state file: `nucleus list` prunes state for containers that have
/// already exited, so a reaper that depended on it would silently skip cleanup
/// and leak the container's runtime directory.
fn spawn_reaper(name: &str, pid: i32, spec: &TeardownSpec, dns_fd: Option<i32>) -> Result<()> {
    let spec_json = serde_json::to_string(spec).context("Failed to serialise the teardown spec")?;

    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("internal-reaper")
        .arg("--name")
        .arg(name)
        .arg("--pid")
        .arg(pid.to_string())
        .arg("--spec")
        .arg(spec_json);
    if let Some(fd) = dns_fd {
        cmd.arg("--dns-fd").arg(fd.to_string());
    }
    let status = cmd
        // Detach from the caller's stdio so the reaper outlives this process.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to spawn container reaper")?;
    // Dropping the handle leaves the reaper running; it is reparented to init
    // when this process exits.
    drop(status);
    Ok(())
}

/// Reaps a detached container and reclaims its host resources.
pub fn run_reaper(name: &str, pid: i32, spec_json: &str, dns_fd: Option<i32>) -> Result<()> {
    let dns_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dns_handle = dns_fd.map(|fd| {
        use std::os::unix::io::FromRawFd;
        // SAFETY: `fd` was inherited from the orchestrator exclusively for this reaper.
        let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        let runtime_dir = get_nucleus_runtime_dir();
        let policy_path = crate::dns::dns_policy_path(&runtime_dir, name);
        let denied_path = crate::dns::denied_events_path(&runtime_dir, name);
        let initial = fs::read_to_string(&policy_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let stop = dns_stop.clone();
        let cname = name.to_string();
        std::thread::spawn(move || {
            crate::dns::run_dns_proxy_loop(cname, socket, initial, policy_path, denied_path, stop);
        })
    });

    let deadline = Instant::now() + Duration::from_secs(24 * 60 * 60);

    // Poll for the container supervisor to finish. `process_alive` is used
    // rather than a bare `kill(pid, 0)` because a zombie still answers that
    // call, which would leave the reaper running long after the exit.
    while Instant::now() < deadline {
        if !process_alive(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    dns_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(handle) = dns_handle {
        let _ = handle.join();
    }

    // Prefer the spec captured at spawn time. Fall back to state only if it
    // cannot be parsed, so an older reaper invocation still cleans up.
    let spec = serde_json::from_str::<TeardownSpec>(spec_json).or_else(|e| {
        eprintln!(
            "[Nucleus] Reaper for '{name}' could not read its teardown spec ({e}); \
             falling back to saved state."
        );
        state::get_container_state(name)?
            .map(|s| TeardownSpec::from_state(&s))
            .ok_or_else(|| anyhow::anyhow!("no saved state for '{name}'"))
    })?;

    teardown_container(&spec, true)
}

/// Releases every host resource associated with a container.
///
/// `quiet` suppresses progress output, which is desirable when running from a
/// drop guard.
pub fn teardown_container(spec: &TeardownSpec, quiet: bool) -> Result<()> {
    if !quiet {
        println!("[Nucleus] Cleaning up resources for '{}'...", spec.name);
    }

    // State first, so a partially completed teardown is never re-listed.
    let _ = state::remove_state(&spec.name);

    if !spec.rootless {
        // Kill anything still running in the cgroup, then remove the directory.
        // cgroupfs entries cannot be unlinked, so rmdir (not remove_dir_all) is
        // the only way to remove one.
        remove_cgroup(&spec.cgroup_path);

        if !spec.veth_host.is_empty() {
            crate::utils::try_command("ip", &["link", "delete", &spec.veth_host]);
        }

        for mapping in &spec.ports {
            unpublish_port(mapping, &spec.container_ip);
        }

        net::remove_container_firewall(&spec.name, &spec.container_ip);
    }

    // OverlayFS upper/work/merged and any legacy temp directory. The helper is
    // used rather than fs::remove_dir_all because OverlayFS leaves an internal
    // work directory with mode 000, which the standard call cannot enumerate.
    let runtime_dir = get_nucleus_runtime_dir();
    let container_dir = runtime_dir.join("containers").join(&spec.name);
    if let Err(e) = crate::utils::force_remove_dir_all(&container_dir) {
        eprintln!(
            "[Nucleus] Warning: could not remove {}: {e}",
            container_dir.display()
        );
    }
    let _ = crate::utils::force_remove_dir_all(
        std::path::Path::new("./temp").join(&spec.name).as_path(),
    );

    if !quiet {
        println!("[Nucleus] Cleanup complete for '{}'.", spec.name);
    }
    Ok(())
}

/// Removes a cgroup directory, killing its processes first.
///
/// cgroup v2 forbids rmdir while tasks remain, and unlike a normal directory
/// its pseudo-files cannot be unlinked, so this must use rmdir on an empty
/// cgroup rather than `remove_dir_all`.
pub fn remove_cgroup(path: &str) {
    if !std::path::Path::new(path).exists() {
        return;
    }

    // cgroup.kill terminates every task recursively (kernel 5.14+). When it is
    // unavailable, fall back to migrating the processes to the parent cgroup.
    if fs::write(format!("{path}/cgroup.kill"), "1").is_err() {
        let parent_procs = std::path::Path::new(path)
            .parent()
            .map(|p| p.join("cgroup.procs"));
        if let (Ok(procs), Some(parent)) = (
            fs::read_to_string(format!("{path}/cgroup.procs")),
            parent_procs,
        ) {
            for pid in procs.lines().filter(|l| !l.trim().is_empty()) {
                let _ = fs::write(&parent, pid.trim());
            }
        }
    }

    let mut delay = Duration::from_millis(10);
    for _ in 0..12 {
        match fs::remove_dir(path) {
            Ok(()) => return,
            Err(_) => std::thread::sleep(delay),
        }
        delay = (delay * 2).min(Duration::from_millis(250));
    }
}

/// Outcome of the container's startup handshake.
#[derive(Debug, PartialEq, Eq)]
enum StartupStatus {
    /// The child reported that setup finished and it is about to exec.
    Ready,
    /// The child reported that setup failed, with the reason it gave.
    Failed(String),
    /// The child exited without reporting anything.
    Died,
    /// No answer within the timeout.
    Unknown,
}

/// Waits for the child's one-byte startup status.
///
/// The descriptor is switched to non-blocking so the wait can be bounded
/// without `poll(2)`, which would need an extra `nix` feature.
fn await_startup_status(fd: RawFd, timeout: Duration) -> StartupStatus {
    // SAFETY: fcntl on an owned, open descriptor. Failure only costs us the
    // handshake, which is treated as "unknown".
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return StartupStatus::Unknown;
    }

    let deadline = Instant::now() + timeout;
    let mut seen_marker = false;
    let mut detail = Vec::new();

    loop {
        let mut chunk = [0u8; 512];
        // SAFETY: reading into a buffer no larger than the slice, from an owned fd.
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };

        if n > 0 {
            let bytes = &chunk[..n as usize];
            if seen_marker {
                detail.extend_from_slice(bytes);
            } else {
                seen_marker = true;
                if bytes[0] == crate::container::STARTUP_OK {
                    return StartupStatus::Ready;
                }
                // Failure: the rest of the payload is the reason.
                detail.extend_from_slice(&bytes[1..]);
            }
            continue;
        }

        if n == 0 {
            // EOF: every writer closed. Without a marker the child died before
            // it could report anything.
            if !seen_marker {
                return StartupStatus::Died;
            }
            let reason = String::from_utf8_lossy(&detail).trim().to_string();
            return StartupStatus::Failed(reason);
        }

        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return StartupStatus::Unknown;
        }
        if Instant::now() >= deadline {
            return if seen_marker {
                let reason = String::from_utf8_lossy(&detail).trim().to_string();
                StartupStatus::Failed(reason)
            } else {
                StartupStatus::Unknown
            };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Delivers a signal to the container's PID 1 from outside its namespace.
///
/// The kernel ignores signals sent to a PID namespace's init from *within* that
/// namespace unless init has installed a handler for them (see
/// `man 7 pid_namespaces`). Signalling by host-visible PID works because we
/// are in an ancestor namespace, where SIGKILL is forcibly delivered even to an
/// init that ignores it.
///
/// `init_pid` is deliberately not usable for any PID other than the container's
/// init, and the value is validated to be neither 0, 1, nor this process.
fn signal_container_init(init_pid: i32, sig: Signal) -> bool {
    if init_pid <= 1 || init_pid == std::process::id() as i32 {
        return false;
    }
    signal::kill(Pid::from_raw(init_pid), sig).is_ok()
}

/// Discovers the host-visible PID of the container's PID 1.
///
/// The supervisor calls `unshare(CLONE_NEWPID)` and then forks, so the new
/// namespace's init is the supervisor's only child. The kernel exposes it via
/// `/proc/<pid>/task/<tid>/children`.
fn discover_init_pid(supervisor_pid: i32) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(tasks) = fs::read_dir(format!("/proc/{supervisor_pid}/task")) {
            for task in tasks.flatten() {
                let Ok(children) = fs::read_to_string(task.path().join("children")) else {
                    continue;
                };
                for token in children.split_whitespace() {
                    if let Ok(pid) = token.parse::<i32>()
                        && pid > 1
                        && pid != supervisor_pid
                    {
                        return Some(pid);
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Returns true when `pid` is still running.
///
/// A zombie still answers `kill(pid, 0)`, so the process state is inspected to
/// avoid treating an already-exited container as alive.
fn process_alive(pid: i32) -> bool {
    signal::kill(Pid::from_raw(pid), None).is_ok() && !is_zombie(pid)
}

/// Reads the single-letter process state from `/proc/<pid>/stat`.
fn is_zombie(pid: i32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        // The process is gone entirely.
        return true;
    };
    // The comm field may contain spaces and parentheses, so parse after the
    // final ')'.
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .is_some_and(|state| state == "Z")
}

/// Polls until `pid` is gone or `timeout` seconds elapse.
fn wait_for_exit(pid: i32, timeout: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout);
    loop {
        if !process_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Stops a running container: SIGTERM, wait up to `timeout`, then SIGKILL.
///
/// Host resources are always reclaimed, whether the container exits gracefully
/// or has to be killed.
pub fn stop_container(state: &ContainerState, timeout: u64) -> Result<()> {
    let supervisor = Pid::from_raw(state.pid);
    let init_pid = state.init_pid.filter(|pid| *pid > 1);

    println!(
        "[Nucleus] Stopping container '{}' (PID {})...",
        state.name, state.pid
    );

    // The container's own init defines whether the container is still running;
    // the supervisor only relays its exit status. Signalling the supervisor is
    // never sufficient, because that orphans the container.
    let target = init_pid.unwrap_or(state.pid);

    if !process_alive(target) && !process_alive(state.pid) {
        let spec = TeardownSpec::from_state(state);
        teardown_container(&spec, false)?;
        println!("[Nucleus] Container process already exited.");
        return Ok(());
    }

    // A container whose init has already gone counts as having stopped.
    let mut graceful = !process_alive(target);

    if !graceful {
        let _ = signal_container_init(target, Signal::SIGTERM);
        graceful = wait_for_exit(target, timeout);

        if !graceful {
            println!(
                "[Nucleus] Container '{}' did not exit within {}s; sending SIGKILL.",
                state.name, timeout
            );
            let _ = signal_container_init(target, Signal::SIGKILL);
            // Let the kernel tear the process down before the cgroup and network
            // namespace are removed.
            let _ = wait_for_exit(target, 5);
        }
    }

    // The supervisor should follow its child out; give it a moment, then insist
    // so it cannot linger as a zombie.
    if process_alive(state.pid) {
        let _ = wait_for_exit(state.pid, 2);
        if process_alive(state.pid) {
            let _ = signal::kill(supervisor, Signal::SIGKILL);
            let _ = wait_for_exit(state.pid, 5);
        }
    }

    // Final safety net: an init that outlived the supervisor would keep the
    // container's namespaces alive.
    if let Some(init) = init_pid
        && process_alive(init)
    {
        let _ = signal_container_init(init, Signal::SIGKILL);
        let _ = wait_for_exit(init, 5);
    }

    let spec = TeardownSpec::from_state(state);
    teardown_container(&spec, false)?;

    if graceful {
        println!("[Nucleus] Container '{}' stopped.", state.name);
    } else {
        println!("[Nucleus] Container '{}' killed.", state.name);
    }
    Ok(())
}

/// Returns true when the given IP belongs to a running container.
fn is_ip_in_use(ip: &str) -> Result<bool> {
    Ok(state::list_containers()?.iter().any(|c| c.ip == ip))
}

/// Allocates the lowest free host address in the subnet.
fn allocate_ip(subnet: &Ipv4Net) -> Result<String> {
    let used: HashSet<String> = state::list_containers()?
        .into_iter()
        .map(|c| c.ip)
        .collect();

    let gateway = subnet.gateway();
    for candidate in subnet.first_host()..=subnet.last_host() {
        if candidate == gateway {
            continue;
        }
        let ip = u32_to_ip(candidate);
        if !used.contains(&ip) {
            return Ok(ip);
        }
    }
    bail!("No available IP addresses in subnet {}", subnet.cidr())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> RunArgs {
        RunArgs {
            image: "alpine".to_string(),
            name: "test-box".to_string(),
            ip: None,
            network: "br0".to_string(),
            network_policy: None,
            network_allowlist: vec![],
            network_denylist: vec![],
            block_private_networks: false,
            isolate_containers: false,
            dns_server: None,
            subnet: crate::net::DEFAULT_SUBNET.to_string(),
            memory: "512M".to_string(),
            cpus: None,
            pids_limit: None,
            volumes: vec![],
            ports: vec![],
            env: vec![],
            workdir: None,
            interactive: false,
            tty: false,
            command: vec!["/bin/sh".to_string()],
            pipe_fd: None,
            status_fd: None,
            rootless: false,
            detach: false,
            readonly: false,
        }
    }

    #[test]
    fn test_validate_run_args_resolves_network_policies() {
        let open = validate_run_args(&base_args()).unwrap();
        assert_eq!(open.network_policy, state::NetworkPolicy::Open);

        let mut allow_args = base_args();
        allow_args.network_allowlist = vec!["1.1.1.1".to_string(), "10.2.3.4/24".to_string()];
        let allow = validate_run_args(&allow_args).unwrap();
        assert_eq!(
            allow.network_policy,
            state::NetworkPolicy::Allowlist {
                destinations: vec!["1.1.1.1".to_string(), "10.2.3.0/24".to_string()],
            }
        );

        let mut empty_allow = base_args();
        empty_allow.network_policy = Some("allowlist".to_string());
        let deny_all = validate_run_args(&empty_allow).unwrap();
        assert_eq!(
            deny_all.network_policy,
            state::NetworkPolicy::Allowlist {
                destinations: vec![],
            }
        );

        let mut none_net = base_args();
        none_net.network = "none".to_string();
        assert_eq!(
            validate_run_args(&none_net).unwrap().network_policy,
            state::NetworkPolicy::None
        );

        let mut none_policy = base_args();
        none_policy.network_policy = Some("none".to_string());
        assert_eq!(
            validate_run_args(&none_policy).unwrap().network_policy,
            state::NetworkPolicy::None
        );
    }

    #[test]
    fn test_validate_run_args_rejects_contradictory_or_invalid_network_policies() {
        let mut bad_dest = base_args();
        bad_dest.network_allowlist = vec!["-j ACCEPT".to_string()];
        assert!(validate_run_args(&bad_dest).is_err());

        let mut bad_policy = base_args();
        bad_policy.network_policy = Some("bogus".to_string());
        assert!(validate_run_args(&bad_policy).is_err());

        let mut none_with_allow = base_args();
        none_with_allow.network_policy = Some("none".to_string());
        none_with_allow.network_allowlist = vec!["1.1.1.1".to_string()];
        assert!(validate_run_args(&none_with_allow).is_err());

        let mut open_with_allow = base_args();
        open_with_allow.network_policy = Some("open".to_string());
        open_with_allow.network_allowlist = vec!["1.1.1.1".to_string()];
        assert!(validate_run_args(&open_with_allow).is_err());

        let mut none_with_port = base_args();
        none_with_port.network = "none".to_string();
        none_with_port.ports = vec!["8080:80".to_string()];
        assert!(validate_run_args(&none_with_port).is_err());

        let mut none_with_ip = base_args();
        none_with_ip.network_policy = Some("none".to_string());
        none_with_ip.ip = Some("10.0.0.5".to_string());
        assert!(validate_run_args(&none_with_ip).is_err());

        let mut rootless_allow = base_args();
        rootless_allow.rootless = true;
        rootless_allow.network_allowlist = vec!["1.1.1.1".to_string()];
        assert!(validate_run_args(&rootless_allow).is_err());

        let mut none_with_deny = base_args();
        none_with_deny.network = "none".to_string();
        none_with_deny.network_denylist = vec!["10.0.0.0/8".to_string()];
        assert!(validate_run_args(&none_with_deny).is_err());

        let mut none_with_isolate = base_args();
        none_with_isolate.network = "none".to_string();
        none_with_isolate.isolate_containers = true;
        assert!(validate_run_args(&none_with_isolate).is_err());

        let mut open_with_options = base_args();
        open_with_options.network_denylist =
            vec!["evil.com".to_string(), "192.168.0.0/16".to_string()];
        open_with_options.block_private_networks = true;
        open_with_options.isolate_containers = true;
        let parsed_open = validate_run_args(&open_with_options).unwrap();
        assert_eq!(parsed_open.network_policy, state::NetworkPolicy::Open);
        assert!(parsed_open.network_options.block_private_networks);
        assert!(parsed_open.network_options.isolate_containers);
        assert_eq!(
            parsed_open.network_options.denylist,
            vec!["evil.com", "192.168.0.0/16"]
        );
    }

    #[test]
    fn test_config_to_run_args_preserves_empty_allowlist_policy() {
        let cfg = state::ContainerConfig {
            name: "sbx".to_string(),
            image: "alpine".to_string(),
            command: vec!["/bin/sh".to_string()],
            env: vec![],
            workdir: None,
            memory: "512M".to_string(),
            cpus: None,
            pids_limit: None,
            rootless: false,
            readonly: false,
            network: state::NetworkPolicy::Allowlist {
                destinations: vec![],
            },
            network_options: state::NetworkOptions::default(),
            ip: None,
            ports: vec![],
            volumes: vec![],
            created_at: 0,
        };
        let args = config_to_run_args(&cfg);
        let parsed = validate_run_args(&args).unwrap();
        assert_eq!(
            parsed.network_policy,
            state::NetworkPolicy::Allowlist {
                destinations: vec![],
            }
        );
    }
}
