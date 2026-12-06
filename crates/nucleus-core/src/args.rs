use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug, Clone)]
#[command(
    author,
    version,
    about = "Nucleus: High-performance Rust Container Engine"
)]
pub struct NucleusArgs {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Run a command in a new container
    Run(RunArgs),
    /// Internal subcommand used for child process orchestration
    #[command(name = "internal-child", hide = true)]
    InternalChild(RunArgs),
    /// Internal subcommand that reaps a detached container and cleans up
    #[command(name = "internal-reaper", hide = true)]
    InternalReaper {
        /// Name of the container to reap
        #[arg(long)]
        name: String,
        /// PID of the container supervisor process
        #[arg(long)]
        pid: i32,
        /// JSON-encoded teardown spec, captured when the container started
        #[arg(long)]
        spec: String,
        /// Optional pre-bound UDP socket fd for the DNS filtering proxy
        #[arg(long)]
        dns_fd: Option<i32>,
    },
    /// Execute a command in a running container
    Exec {
        /// Name of the container
        name: String,
        /// Keep STDIN open even if not attached
        #[arg(short = 'i', long)]
        interactive: bool,
        /// Allocate a pseudo-TTY
        #[arg(short = 't', long)]
        tty: bool,
        /// Set environment variables (KEY=VALUE)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Working directory inside the container
        #[arg(short = 'w', long = "workdir")]
        workdir: Option<String>,
        /// Command and arguments to execute
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Display detailed information on a container
    Inspect {
        /// Name of the container
        name: String,
    },
    /// List running containers
    List,
    /// List running containers (alias for list)
    Ps,
    /// List local images
    Images,
    /// Report the host capabilities Nucleus depends on
    Info {
        /// Emit the report as JSON for scripting
        #[arg(long)]
        json: bool,
    },
    /// Remove all rules from the Nucleus iptables chains
    FlushFirewall,
    /// Remove a local image
    Rmi {
        /// Name of the image to remove
        image: String,
    },
    /// Remove a container
    Rm {
        /// Name of the container
        name: String,
        /// Stop the container first if it is running
        #[arg(short, long)]
        force: bool,
    },
    /// Fetch logs for a container
    Logs {
        /// Name of the container
        name: String,
        /// Follow log output
        #[arg(short, long)]
        follow: bool,
    },
    /// Stop a running container
    Stop {
        /// Name of the container to stop
        name: String,
        /// Seconds to wait for a graceful exit before sending SIGKILL
        #[arg(short, long, default_value = "10")]
        timeout: u64,
    },
    /// Show resource usage statistics for a container
    Stats {
        /// Name of the container
        name: String,
        /// Stream statistics (continuous update)
        #[arg(short, long)]
        stream: bool,
    },
    /// Pull a rootfs image
    Pull {
        /// Distribution name (e.g., alpine, ubuntu, debian)
        #[arg(default_value = "alpine")]
        distro: String,
        /// Re-download and re-extract even if cached
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args, Debug, Clone)]
pub struct RunArgs {
    /// Name of the image to use (e.g., alpine, ubuntu)
    #[arg(long, default_value = "alpine")]
    pub image: String,

    /// Unique name for the container instance
    #[arg(short, long)]
    pub name: String,

    /// Static IP address for the container (e.g., 10.0.0.10). Auto-assigned if omitted.
    #[arg(long)]
    pub ip: Option<String>,

    /// Bridge network to use (use "none" to disable bridge networking)
    #[arg(long, default_value = "br0")]
    pub network: String,

    /// Network egress policy: none, allowlist, or open
    #[arg(long)]
    pub network_policy: Option<String>,

    /// Allowed outbound destinations (IPv4/CIDR or domain, optional :port[-end][/proto])
    #[arg(long)]
    pub network_allowlist: Vec<String>,

    /// Denied outbound destinations (IPv4/CIDR or domain, optional :port[-end][/proto])
    #[arg(long)]
    pub network_denylist: Vec<String>,

    /// Block outbound access to RFC1918 private networks and CGNAT (100.64.0.0/10)
    #[arg(long)]
    pub block_private_networks: bool,

    /// Block container-to-container lateral traffic on the bridge
    #[arg(long)]
    pub isolate_containers: bool,

    /// Internal flag overriding container /etc/resolv.conf nameserver
    #[arg(long, hide = true)]
    pub dns_server: Option<String>,

    /// Subnet used when creating the bridge (CIDR, e.g. 10.0.0.1/24).
    /// Ignored if the bridge already exists.
    #[arg(long, default_value = crate::net::DEFAULT_SUBNET)]
    pub subnet: String,

    /// Memory limit for the container (e.g., 512M, 1G, or "max")
    #[arg(short, long, default_value = "1G")]
    pub memory: String,

    /// Number of CPUs (e.g. 0.5, 1.5, 2.0)
    #[arg(long)]
    pub cpus: Option<f64>,

    /// Maximum number of PIDs in the container
    #[arg(long)]
    pub pids_limit: Option<u32>,

    /// Bind volumes in source:destination[:ro] format
    #[arg(short = 'v', long)]
    pub volumes: Vec<String>,

    /// Map host ports to container ports ([host_ip:]host:container[/proto])
    #[arg(short = 'p', long)]
    pub ports: Vec<String>,

    /// Set environment variables in KEY=VALUE format
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,

    /// Initial working directory inside the container
    #[arg(short = 'w', long = "workdir")]
    pub workdir: Option<String>,

    /// Keep STDIN open even if not attached
    #[arg(short = 'i', long)]
    pub interactive: bool,

    /// Require an inherited pseudo-terminal (Nucleus does not allocate a pty yet)
    #[arg(short = 't', long)]
    pub tty: bool,

    /// The command and its arguments to run inside the container
    #[arg(trailing_var_arg = true, default_value = "/bin/sh")]
    pub command: Vec<String>,

    /// Internal flag for sync pipe handle
    #[arg(long, hide = true)]
    pub pipe_fd: Option<i32>,

    /// Internal flag for the startup-status pipe handle
    #[arg(long, hide = true)]
    pub status_fd: Option<i32>,

    /// Run in rootless mode using User Namespaces
    #[arg(long)]
    pub rootless: bool,

    /// Run container in background and redirect output to logs
    #[arg(short, long)]
    pub detach: bool,

    /// Mount the root filesystem as read-only
    #[arg(long)]
    pub readonly: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_args_network_allowlist_defaults_to_empty() {
        let parsed = NucleusArgs::try_parse_from(["Nucleus", "run", "--name", "box", "true"])
            .expect("valid run args");
        let Some(Commands::Run(run)) = parsed.command else {
            panic!("expected Run subcommand");
        };
        assert!(
            run.network_allowlist.is_empty(),
            "omitted --network-allowlist must default to empty, got {:?}",
            run.network_allowlist
        );
        assert_eq!(run.network, "br0");
        assert_eq!(run.network_policy, None);
    }

    #[test]
    fn test_run_args_parses_network_policy_and_multiple_allowlist_flags() {
        let parsed = NucleusArgs::try_parse_from([
            "Nucleus",
            "run",
            "--name",
            "box",
            "--network-policy",
            "allowlist",
            "--network-allowlist",
            "1.1.1.1",
            "--network-allowlist",
            "10.0.0.0/24",
            "true",
        ])
        .expect("valid run args");
        let Some(Commands::Run(run)) = parsed.command else {
            panic!("expected Run subcommand");
        };
        assert_eq!(run.network_policy.as_deref(), Some("allowlist"));
        assert_eq!(run.network_allowlist, vec!["1.1.1.1", "10.0.0.0/24"]);
    }
}
