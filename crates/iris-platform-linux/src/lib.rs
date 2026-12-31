//! the Linux engine backend for iris. it mirrors the public surface of
//! `iris-platform-win` so the service depends on whichever platform crate fits
//! the target and calls the same names: sock_diag connection enumeration and
//! per-socket byte accounting, DNS name capture off the wire, nftables + a
//! NFQUEUE verdict thread for allow/block rules, per-uid egress pinning for
//! sandboxed plugins, adapter classification from sysfs, and a restricted
//! restricted spawn. everything here is `cfg(target_os = "linux")`; the crate is
//! empty on other targets so the service can depend on it unconditionally.

#[cfg(target_os = "linux")]
mod adapters;
#[cfg(target_os = "linux")]
mod bpf;
#[cfg(target_os = "linux")]
mod conn;
#[cfg(target_os = "linux")]
mod ct;
#[cfg(target_os = "linux")]
mod dns;
#[cfg(target_os = "linux")]
mod egress;
#[cfg(target_os = "linux")]
mod fw;
#[cfg(target_os = "linux")]
mod monitor;
#[cfg(target_os = "linux")]
mod netlink;
// procfs parsing only, so its tests run on any host
#[cfg(any(target_os = "linux", test))]
mod network;
#[cfg(target_os = "linux")]
mod proc;
// tc and nft text only, so its tests run on any host
#[cfg(any(target_os = "linux", test))]
mod shape;
#[cfg(target_os = "linux")]
mod sockets;
#[cfg(target_os = "linux")]
mod spawn;
#[cfg(target_os = "linux")]
mod svc;
#[cfg(target_os = "linux")]
mod trace;

/// remove the firewall tables and the cap tree, which outlive an engine that
/// was killed rather than stopped
#[cfg(target_os = "linux")]
pub fn clear_network() {
    fw::remove_table();
    egress::remove_table();
    shape::remove_leftover();
}

#[cfg(target_os = "linux")]
pub use adapters::AdapterMap;
#[cfg(target_os = "linux")]
pub use conn::{kill_connection, ConnCounter};
#[cfg(target_os = "linux")]
pub use dns::{addresses_of, new_map, DnsMap};
#[cfg(target_os = "linux")]
pub use egress::{AppPin, PluginNet};
#[cfg(target_os = "linux")]
pub use fw::{PendingConnection, Wfp};
#[cfg(target_os = "linux")]
pub use monitor::{Monitor, RecentFlow};
#[cfg(target_os = "linux")]
pub use network::{current_network, default_device};
#[cfg(target_os = "linux")]
pub use proc::runs_program;
#[cfg(target_os = "linux")]
pub use shape::{mark_for, Shaper};
#[cfg(target_os = "linux")]
pub use spawn::{random_token, spawn_restricted, RestrictedChild};
#[cfg(target_os = "linux")]
pub use svc::ServiceMap;
