# Nucleus v0.5.0 Release Notes ⚛️

Nucleus **v0.5.0** overhauls container and sandbox network isolation, fixing critical bypasses and wiring gaps from `0.4.0` and introducing expressive, policy-driven network reachability controls across the engine, daemon, CLI, SDKs, and MCP server.

## 🚀 Key Highlights

### 1. Expressive Egress & Denylist Policies
- **IP, CIDR, port-range, and protocol rules**: `network_allowlist` and `network_denylist` accept IPv4 addresses, CIDR blocks, exact or wildcard domains (`api.github.com`, `*.pypi.org`), and optional port/port-range + protocol filters (e.g. `1.1.1.1:53/udp`, `10.0.0.0/24:8000-8080/tcp`).
- **Denylist & safety presets**: `network_denylist` (`--network-denylist`) is evaluated before allow rules in both `allowlist` and `open` modes. New presets `block_private_networks` (`--block-private-networks`, blocking RFC1918 + `100.64.0.0/10`) and `isolate_containers` (`--isolate-containers`, blocking lateral bridge traffic) harden `open` and `allowlist` sandboxes alike.
- **Explicit CLI mode**: Added `--network-policy none|allowlist|open` to `nucleus run`.

### 2. Domain-Based Filtering via Built-In DNS Proxy
- Added a pure-Rust UDP DNS filtering proxy (`nucleus-core::dns`) bound to the bridge gateway IP when domain rules are configured.
- Allowed domains are resolved upstream and have their non-loopback/non-link-local IPv4 `A` records dynamically installed into per-container `NUCLEUS-DN-<hash>` chains before the DNS reply reaches the container.
- Denied queries receive `REFUSED` (`RCODE=5`) and emit `SandboxEvent::NetworkDenied` on `sandboxd`'s `/sandboxes/:id/events` SSE stream.

### 3. Live Policy Updates
- Added `PUT /sandboxes/:id/network` in `sandboxd` (backed by `nucleus_core::update_network_policy`) to update firewall and live DNS proxy rules without restarting running sandboxes.
- Exposed `update_network_policy` / `updateNetworkPolicy` / `sandbox_update_network_policy` in the Python SDK, TypeScript SDK, and MCP server.

### 4. Network Isolation & Security Hardening
- **Host & metadata protection**: `NUCLEUS-INPUT` drops `NEW` connections from containers to host services, while `NUCLEUS-FORWARD` drops `169.254.0.0/16` (cloud metadata/link-local) and `127.0.0.0/8` for all containers and tightens `-o <bridge>` return traffic to `ESTABLISHED,RELATED`.
- **Per-container firewall chains**: Dedicated `NUCLEUS-FW-<hash>` chains are invoked from `NUCLEUS-POLICY` ahead of `Open` rules and removed cleanly on teardown and `flush-firewall`, preventing stale rules on IP reuse.
- **IPv6 & `none` hardening**: Best-effort `ip6tables` bridge drop rules and netns `sysctl` IPv6 disabling prevent IPv4 policy bypass over IPv6; `NetworkPolicy::None` skips bridge/veth allocation, brings up `lo` only, and omits external DNS resolvers from `/etc/resolv.conf`.

### 5. Bug Fixes & CI Reliability
- Fixed `nucleus-api` `SandboxSpec`/`NetworkPolicy` serde defaults and snake-case enum mapping, and wired `network_allowlist` through `sandboxd`.
- Fixed `NetworkPolicy::Allowlist` with an empty list falling back to open egress, and removed the clap `default_value = ""` hazard on `--network-allowlist`.
- Re-enabled `properties.rs` property tests (fixing `MemoryLimit::parse("0")` rejection), wired `tests/integration_tests.rs` into `crates/nucleus-cli/Cargo.toml`, removed `sudo -E` for `sudo-rs` CI compatibility, and fixed `execvp` unreachable-code handling under `-D warnings`.

---

## 📦 Upgrade Instructions

Build from source or download prebuilt binaries from the GitHub Releases page:

```bash
cargo build --release
```
