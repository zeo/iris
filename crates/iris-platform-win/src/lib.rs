//! the Windows engine backend for iris: ETW per-app network monitoring, DNS
//! name capture, and connection enumeration today, WFP allow/block rules in a
//! later slice. everything here is `cfg(windows)`; the crate is empty on other
//! targets so the service can depend on it unconditionally.

#[cfg(windows)]
mod adapters;
#[cfg(windows)]
mod conn;
#[cfg(windows)]
pub mod divert;
#[cfg(windows)]
mod dns;
#[cfg(windows)]
mod egress;
#[cfg(windows)]
mod essential;
#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod netevent;
#[cfg(windows)]
mod network;
#[cfg(windows)]
mod proc;
#[cfg(windows)]
mod sign;
#[cfg(windows)]
mod spawn;
#[cfg(windows)]
mod svc;
#[cfg(windows)]
mod wfp;
#[cfg(windows)]
mod winfw;

#[cfg(windows)]
pub use adapters::AdapterMap;
#[cfg(windows)]
pub use conn::{kill_connection, ConnCounter};
#[cfg(windows)]
pub use dns::{addresses_of, new_map, DnsMap};
#[cfg(windows)]
pub use egress::{AppPin, PluginNet};
#[cfg(windows)]
pub use essential::is_essential;
#[cfg(windows)]
pub use etw::Monitor;
#[cfg(windows)]
pub use netevent::DeniedConnection as PendingConnection;
#[cfg(windows)]
pub use network::current_network;
#[cfg(windows)]
pub use proc::runs_program;
#[cfg(windows)]
pub use sign::{original_name, signer};
#[cfg(windows)]
pub use spawn::{random_token, spawn_restricted, RestrictedChild};
#[cfg(windows)]
pub use svc::ServiceMap;
#[cfg(windows)]
pub use wfp::Wfp;
#[cfg(windows)]
pub use winfw::{outbound_blocks, OutboundBlock};
