//! platform-neutral domain models and engine traits for iris.
//!
//! this crate holds the vocabulary the rest of the app is built on: the data
//! shapes that cross the IPC boundary ([`model`]), the firewall [`rule`] and
//! [`alert`] types, the platform [`engine`] traits (`NetworkMonitor`,
//! `FirewallController`) that a per-OS backend implements, and the [`aggregate`]
//! logic that turns raw network events into sample ticks. nothing here touches
//! the OS, so it compiles and tests on any target.

pub mod aggregate;
pub mod alert;
pub mod engine;
pub mod enrich;
pub mod error;
pub mod model;
pub mod panel;
pub mod rule;
pub mod usage;

pub use aggregate::{Aggregator, Flushed, PidSample, RemoteBytes};
pub use alert::{Alert, AlertKind, BlockedConnection, WatchReason};
pub use engine::{FirewallController, MonitorSink, NetworkMonitor};
pub use enrich::{
    Annotation, AnnotationValue, EnrichTarget, Enricher, IpSet, Observer, Severity, TargetKind,
};
pub use error::{EngineError, EngineResult};
pub use model::{
    is_network_path,
    AdapterKind, AdapterSample, AppId, AppSample, ByteCounts, Conn, ConnState, Direction, Endpoint,
    KnownApp, LiveConnection, ProcSample, Protocol, StatsTick,
};
pub use panel::{Panel, Widget};
pub use rule::{
    active_profile, effective_mode, parse_backup, BackupRule, Cidr, FirewallMode, NetworkIdentity,
    PortRange, Profile, ProfileState, ProposalState, Quota, QuotaAction, QuotaLimit, QuotaPeriod, RateCap, Rule, RuleAction, RuleLifetime, RuleProposal,
    RuleScope, StoredRule,
    BACKUP_MAX_BYTES,
};
pub use usage::{Granularity, HostUsage, UsageBucket, UsageQuery};
