//! the UI's client to the engine's telemetry pipe. a background task keeps a
//! connection open, negotiates the protocol, subscribes to the live stream, and
//! forwards pushes to the pages as ceri events. it also carries the
//! unprivileged request/response commands (reads, kills, enrichment) correlated
//! by id. privileged rule mutations do not go here; they run elevated over the
//! admin pipe (see `rulectl`). it reconnects on its own.

use iris_core::{
    AdapterKind, Alert, Annotation, BlockedConnection, ByteCounts, EnrichTarget, Granularity, KnownApp, Panel,
    RuleAction, RuleProposal, StatsTick, StoredRule, UsageBucket, UsageQuery,
};
use iris_ipc::message::{ClientMessage, PluginInfo, Reply, ServerMessage, PROTOCOL_VERSION};
use iris_ipc::transport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;
use ceri::AppHandle;
use tokio::sync::{mpsc, oneshot};

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Status {
    pub online: bool,
    pub version: Option<String>,
    /// the engine answered on another protocol version, so it needs updating
    pub mismatch: bool,
}

/// forwarded to the webview when the engine resolves annotations for a target
#[derive(Serialize, Clone)]
pub struct EnrichmentEvent {
    pub target: EnrichTarget,
    pub annotations: Vec<Annotation>,
}

#[derive(Default)]
pub struct StatusState(pub Mutex<Status>);

static STATUS: LazyLock<StatusState> = LazyLock::new(StatusState::default);

pub struct TickDetailState {
    detailed: AtomicBool,
    cadence_ms: AtomicU64,
}

impl Default for TickDetailState {
    fn default() -> Self {
        Self {
            detailed: AtomicBool::new(false),
            cadence_ms: AtomicU64::new(4_000),
        }
    }
}

static TICK_DETAILS: LazyLock<TickDetailState> = LazyLock::new(TickDetailState::default);
static LAST_TICK: LazyLock<Mutex<Option<StatsTick>>> = LazyLock::new(|| Mutex::new(None));

/// The compact desktop event is a borrowed projection, not the service
/// protocol. Only Protect consumes the host rollup: it displays and searches
/// the first two names and a count. Keep the full tick for Activity replay.
#[derive(Serialize)]
struct CompactTick<'a> {
    at_ms: u64,
    total_rate_sent: u64,
    total_rate_recv: u64,
    #[serde(serialize_with = "compact_apps")]
    apps: &'a [iris_core::AppSample],
    adapters: &'a [iris_core::AdapterSample],
    mode: iris_core::FirewallMode,
}

fn compact_apps<S: serde::Serializer>(apps: &[iris_core::AppSample], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Summary<'a> {
        app: &'a iris_core::AppId,
        name: &'a Option<String>,
        rate_sent: u64,
        rate_recv: u64,
        total: ByteCounts,
        connections: u32,
        online: bool,
        hosts: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        hidden_hosts: Option<usize>,
        processes: &'a [iris_core::ProcSample],
    }

    serializer.collect_seq(apps.iter().map(|sample| {
        let iris_core::AppSample {
            app, name, rate_sent, rate_recv, total, connections, online, hosts, processes: _,
        } = sample;
        let shown = hosts.len().min(2);
        Summary {
            app,
            name,
            rate_sent: *rate_sent,
            rate_recv: *rate_recv,
            total: *total,
            connections: *connections,
            online: *online,
            hosts: &hosts[..shown],
            hidden_hosts: (hosts.len() > shown).then_some(hosts.len() - shown),
            processes: &[],
        }
    }))
}

/// Ceri serializes synchronously. Hold the replay slot until the summary
/// is queued so an expansion can't overtake it. The callback must not re-enter.
fn emit_compact(tick: StatsTick, emit: impl FnOnce(CompactTick<'_>)) {
    let slot = LAST_TICK.lock();
    let StatsTick { at_ms, total_rate_sent, total_rate_recv, apps, adapters, mode } = &tick;
    emit(CompactTick {
        at_ms: *at_ms,
        total_rate_sent: *total_rate_sent,
        total_rate_recv: *total_rate_recv,
        apps,
        adapters,
        mode: *mode,
    });
    if let Ok(mut slot) = slot {
        *slot = Some(tick);
    }
}

fn take_last_tick() -> Option<StatsTick> {
    LAST_TICK.lock().ok().and_then(|mut slot| slot.take())
}

fn clear_last_tick() {
    if let Ok(mut slot) = LAST_TICK.lock() {
        *slot = None;
    }
}

/// what the UI asks the engine to do; the session task assigns the wire id
pub enum EngineCmd {
    ListRules,
    ListApps,
    ForgetApp(String),
    ForgetApps(Vec<String>),
    AddRule(iris_core::Rule),
    RemoveRule(i64),
    SetRuleEnabled(i64, bool),
    GetRuleGrant,
    GetFirewallMode,
    GetTrustSigned,
    SetTrustSigned(bool),
    GetProfiles,
    ListCaps,
    ListQuotas,
    GetHealth,
    SetCap(String, Option<u64>, Option<u64>),
    SetQuota(Option<String>, Option<iris_core::QuotaLimit>),
    SetProfiles(Vec<iris_core::Profile>, Option<String>),
    SetFirewallMode(iris_core::FirewallMode),
    GetUsage(UsageQuery),
    GetAdapterUsage(u64, u64),
    GetHostUsage(Option<String>, u64, u64),
    HostAddresses(String),
    ListAlerts(bool),
    ListBlocked(u32),
    ListPromptAlerts,
    AckAlert(i64),
    DecideAlert(i64, RuleAction, iris_core::RuleScope, iris_core::RuleLifetime),
    KillConnection(u16, String, u16),
    GetEnrichment(Vec<EnrichTarget>),
    ListPlugins,
    GrantPlugin(String, Vec<String>, Vec<String>),
    SetPluginEnabled(String, bool),
    ListProposals,
    // rejecting is unprivileged; accepting enforces a rule, so it needs the
    // delegated grant or an elevated run (see rulectl)
    RejectProposal(i64),
    ResolveProposal(i64, bool),
    GetPluginPanel(String),
}
pub struct Command {
    cmd: EngineCmd,
    resp: oneshot::Sender<Reply>,
}

/// the handle the commands use to reach the session task
pub struct Commander(pub mpsc::Sender<Command>);

pub(crate) static COMMANDER: OnceLock<Commander> = OnceLock::new();

pub fn engine_status() -> Status {
    STATUS
        .0
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

pub fn set_tick_details(app: AppHandle, enabled: bool, cadence_ms: u64) {
    let state = &*TICK_DETAILS;
    let was_detailed = state.detailed.swap(enabled, Ordering::AcqRel);
    state
        .cadence_ms
        .store(cadence_ms.max(1_000), Ordering::Release);
    if enabled && !was_detailed {
        if let Some(tick) = take_last_tick() {
            app.emit_to("main", "engine-tick", tick);
        }
    }
}

async fn dispatch(cmd: EngineCmd) -> Result<Reply, String> {
    // fail fast when the engine is known to be offline, so a UI action during an
    // outage returns at once instead of buffering on a queue nobody is draining
    if !STATUS.0.lock().map(|s| s.online).unwrap_or(false) {
        return Err("engine offline".into());
    }
    let tx = COMMANDER.get().ok_or("ipc not ready")?.0.clone();
    let (resp, rx) = oneshot::channel();
    tx.send(Command { cmd, resp })
        .await
        .map_err(|_| "engine offline".to_string())?;
    // backstop the wait: if the engine drops mid-request the reconnect can take a
    // moment, but the UI promise must never hang forever
    match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(_)) => Err("engine offline".into()),
        Err(_) => Err("engine timed out".into()),
    }
}

pub async fn list_rules() -> Result<Vec<StoredRule>, String> {
    match dispatch(EngineCmd::ListRules).await? {
        Reply::Rules(r) => Ok(r),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_apps() -> Result<Vec<KnownApp>, String> {
    match dispatch(EngineCmd::ListApps).await? {
        Reply::Apps(apps) => Ok(apps),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn forget_app(path: String) -> Result<(), String> {
    match dispatch(EngineCmd::ForgetApp(path)).await? {
        Reply::Ok => Ok(()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn forget_apps(paths: Vec<String>) -> Result<usize, String> {
    match dispatch(EngineCmd::ForgetApps(paths)).await? {
        Reply::Forgotten(count) => Ok(count),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// whether this account may change rules without an elevation prompt
pub async fn rule_grant() -> Result<bool, String> {
    match dispatch(EngineCmd::GetRuleGrant).await? {
        Reply::RuleGrant(granted) => Ok(granted),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_caps() -> Result<Vec<iris_core::RateCap>, String> {
    match dispatch(EngineCmd::ListCaps).await? {
        Reply::Caps(caps) => Ok(caps),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_quotas() -> Result<Vec<iris_core::Quota>, String> {
    match dispatch(EngineCmd::ListQuotas).await? {
        Reply::Quotas(quotas) => Ok(quotas),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn engine_health() -> Result<iris_ipc::message::Health, String> {
    match dispatch(EngineCmd::GetHealth).await? {
        Reply::Health(health) => Ok(health),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_profiles() -> Result<iris_core::ProfileState, String> {
    match dispatch(EngineCmd::GetProfiles).await? {
        Reply::Profiles(state) => Ok(state),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn trust_signed() -> Result<bool, String> {
    match dispatch(EngineCmd::GetTrustSigned).await? {
        Reply::TrustSigned(trust) => Ok(trust),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub(crate) async fn firewall_mode() -> Result<iris_core::FirewallMode, String> {
    match dispatch(EngineCmd::GetFirewallMode).await? {
        Reply::FirewallMode(mode) => Ok(mode),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// try a rule mutation over the telemetry channel, which the engine accepts only
/// when the one-time grant is in force. `Ok(false)` means the engine wants
/// elevation, so the caller falls back to the elevated one-shot.
pub(crate) async fn try_unelevated(cmd: EngineCmd) -> Result<bool, String> {
    match dispatch(cmd).await {
        Ok(Reply::Ok) | Ok(Reply::RuleAdded(_)) | Ok(Reply::Profiles(_)) => Ok(true),
        Ok(Reply::Error(error)) if error == NEEDS_ELEVATION => Ok(false),
        Ok(Reply::Error(error)) => Err(error),
        Ok(_) => Err("unexpected reply".into()),
        // the engine being unreachable is not a reason to raise a UAC prompt
        Err(error) => Err(error),
    }
}

/// mirrors the engine's own wording for a rule change that needs elevation
const NEEDS_ELEVATION: &str = "rule changes require elevation";

pub async fn get_host_usage(
    path: Option<String>,
    from_ms: u64,
    to_ms: u64,
) -> Result<Vec<iris_core::HostUsage>, String> {
    match dispatch(EngineCmd::GetHostUsage(path, from_ms, to_ms)).await? {
        Reply::HostUsage(rows) => Ok(rows),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

/// The Usage drill-down only shows the first twelve hosts of one app.
#[derive(Serialize)]
pub struct HostSummary {
    rows: Vec<HostRow>,
    hidden: usize,
    peak: f64,
}

#[derive(Serialize)]
struct HostRow {
    host: String,
    bytes: ByteCounts,
}

fn host_summary(rows: Vec<iris_core::HostUsage>) -> HostSummary {
    const SHOWN: usize = 12;
    // Meter scale includes the hidden rows. Round each count like JS Number
    // before adding, even for values beyond the exact integer range.
    let peak = rows
        .iter()
        .map(|r| r.bytes.sent as f64 + r.bytes.recv as f64)
        .fold(1.0, f64::max);
    let hidden = rows.len().saturating_sub(SHOWN);
    // Collecting in place can keep the full input allocation for twelve rows.
    let mut visible = Vec::with_capacity(rows.len().min(SHOWN));
    for r in rows.into_iter().take(SHOWN) {
        visible.push(HostRow { host: r.host, bytes: r.bytes });
    }
    HostSummary { rows: visible, hidden, peak }
}

pub async fn get_host_summary(path: String, from_ms: u64, to_ms: u64) -> Result<HostSummary, String> {
    get_host_usage(Some(path), from_ms, to_ms).await.map(host_summary)
}

pub async fn host_addresses(host: String) -> Result<Vec<String>, String> {
    match dispatch(EngineCmd::HostAddresses(host)).await? {
        Reply::HostAddresses(addresses) => Ok(addresses.iter().map(ToString::to_string).collect()),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_alerts(unacked_only: bool) -> Result<Vec<Alert>, String> {
    match dispatch(EngineCmd::ListAlerts(unacked_only)).await? {
        Reply::Alerts(a) => Ok(a),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_blocked(limit: u32) -> Result<Vec<BlockedConnection>, String> {
    match dispatch(EngineCmd::ListBlocked(limit)).await? {
        Reply::Blocked(rows) => Ok(rows),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_prompt_alerts() -> Result<Vec<Alert>, String> {
    match dispatch(EngineCmd::ListPromptAlerts).await? {
        Reply::Alerts(alerts) => Ok(alerts),
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn ack_alert(app: AppHandle, id: i64) -> Result<(), String> {
    match dispatch(EngineCmd::AckAlert(id)).await? {
        Reply::Ok => {
            app.emit("connection-prompts-refresh", ());
            Ok(())
        }
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn decide_alert(
    app: AppHandle,
    id: i64,
    action: String,
    options: Option<crate::rulectl::RuleOptions>,
) -> Result<(), String> {
    let action = if action == "allow" {
        RuleAction::Allow
    } else {
        RuleAction::Block
    };
    let options = options.unwrap_or_default();
    let cmd = EngineCmd::DecideAlert(id, action, options.scope()?, options.lifetime());
    match dispatch(cmd).await? {
        Reply::Ok => {
            app.emit("connection-prompts-refresh", ());
            Ok(())
        }
        Reply::Error(error) => Err(error),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn kill_connection(
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
) -> Result<(), String> {
    match dispatch(
        EngineCmd::KillConnection(local_port, remote_addr, remote_port),
    )
    .await?
    {
        Reply::Ok => Ok(()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_usage(
    from_ms: f64,
    to_ms: f64,
    granularity: String,
) -> Result<Vec<UsageBucket>, String> {
    let query = UsageQuery {
        app: None,
        from_ms: from_ms as u64,
        to_ms: to_ms as u64,
        granularity: match granularity.as_str() {
            "hour" => Granularity::Hour,
            "day" => Granularity::Day,
            _ => Granularity::Minute,
        },
    };
    match dispatch(EngineCmd::GetUsage(query)).await? {
        Reply::Usage(u) => Ok(u),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

/// The graph needs only [sent, received] for each occupied bucket, oldest
/// first. Keep app paths and per-app rows out of its webview response.
fn graph_buckets(rows: Vec<UsageBucket>) -> Vec<[f64; 2]> {
    let mut buckets = BTreeMap::<u64, [f64; 2]>::new();
    for row in rows {
        // Match the old JS Map's Number keys and per-row addition, even
        // above the safe integer range. The second cast gives an Ord key.
        let key = row.bucket_start_ms as f64 as u64;
        let [sent, recv] = buckets.entry(key).or_default();
        *sent += row.bytes.sent as f64;
        *recv += row.bytes.recv as f64;
    }
    buckets.into_values().collect()
}

pub async fn get_graph_usage(
    from_ms: f64,
    to_ms: f64,
    granularity: String,
) -> Result<Vec<[f64; 2]>, String> {
    get_usage(from_ms, to_ms, granularity).await.map(graph_buckets)
}

/// One row per app for the Usage view and its CSV export.
#[derive(Default, Serialize)]
pub struct AppUsageTotal {
    app: String,
    sent: f64,
    recv: f64,
}

fn usage_totals(rows: Vec<UsageBucket>) -> Vec<AppUsageTotal> {
    // A single UTC day normally arrives in strict path order. If so,
    // every app is unique and no index or extra copy of the paths is needed.
    if rows.windows(2).all(|pair| pair[0].app.as_str() < pair[1].app.as_str()) {
        return rows
            .into_iter()
            .map(|row| AppUsageTotal {
                app: row.app.0,
                sent: row.bytes.sent as f64,
                recv: row.bytes.recv as f64,
            })
            .collect();
    }
    // Keep first-seen order for ties in the view's stable sort. Move each
    // distinct path into its slot after summing instead of cloning it.
    let mut slots = HashMap::new();
    let mut totals = Vec::new();
    for row in rows {
        let slot = *slots.entry(row.app).or_insert_with(|| {
            totals.push(AppUsageTotal::default());
            totals.len() - 1
        });
        // Preserve the per-row Number rounding of the old JS accumulator.
        totals[slot].sent += row.bytes.sent as f64;
        totals[slot].recv += row.bytes.recv as f64;
    }
    for (app, slot) in slots {
        totals[slot].app = app.0;
    }
    totals
}

pub async fn get_usage_totals(from_ms: f64, to_ms: f64) -> Result<Vec<AppUsageTotal>, String> {
    get_usage(from_ms, to_ms, "day".into()).await.map(usage_totals)
}

/// one row of the per-adapter breakdown handed to the webview
#[derive(Serialize, Clone)]
pub struct AdapterUsageRow {
    pub kind: AdapterKind,
    pub bytes: ByteCounts,
}

pub async fn get_adapter_usage(
    from_ms: f64,
    to_ms: f64,
) -> Result<Vec<AdapterUsageRow>, String> {
    match dispatch(
        EngineCmd::GetAdapterUsage(from_ms as u64, to_ms as u64),
    )
    .await?
    {
        Reply::AdapterUsage(rows) => Ok(rows
            .into_iter()
            .map(|(kind, bytes)| AdapterUsageRow { kind, bytes })
            .collect()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn list_plugins() -> Result<Vec<PluginInfo>, String> {
    match dispatch(EngineCmd::ListPlugins).await? {
        Reply::Plugins(p) => Ok(p),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn grant_plugin(
    id: String,
    caps: Vec<String>,
    egress: Vec<String>,
) -> Result<(), String> {
    let args = vec!["--plugin-grant".into(), id.clone(), caps.join(","), egress.join(",")];
    crate::rulectl::mutate(EngineCmd::GrantPlugin(id, caps, egress), args).await
}

pub async fn set_plugin_enabled(id: String, enabled: bool) -> Result<(), String> {
    let args = vec!["--plugin-enable".into(), id.clone(), enabled.to_string()];
    crate::rulectl::mutate(EngineCmd::SetPluginEnabled(id, enabled), args).await
}

pub async fn list_proposals() -> Result<Vec<RuleProposal>, String> {
    match dispatch(EngineCmd::ListProposals).await? {
        Reply::Proposals(p) => Ok(p),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn reject_proposal(id: i64) -> Result<(), String> {
    match dispatch(EngineCmd::RejectProposal(id)).await? {
        Reply::Ok => Ok(()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_plugin_panel(id: String) -> Result<Panel, String> {
    match dispatch(EngineCmd::GetPluginPanel(id)).await? {
        Reply::Panel(p) => Ok(p),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

pub async fn get_enrichment(
    ips: Vec<String>,
) -> Result<Vec<EnrichmentEvent>, String> {
    let targets: Vec<EnrichTarget> = ips
        .iter()
        .filter_map(|s| {
            s.parse::<std::net::IpAddr>()
                .ok()
                .map(EnrichTarget::Endpoint)
        })
        .collect();
    match dispatch(EngineCmd::GetEnrichment(targets)).await? {
        Reply::Enrichment(list) => Ok(list
            .into_iter()
            .map(|(target, annotations)| EnrichmentEvent {
                target,
                annotations,
            })
            .collect()),
        Reply::Error(e) => Err(e),
        _ => Err("unexpected reply".into()),
    }
}

/// start the reconnecting client loop. `rx` carries UI commands across the loop's
/// lifetime; each connection drains it.
pub fn spawn(app: AppHandle, mut rx: mpsc::Receiver<Command>) {
    crate::runtime().spawn(async move {
        loop {
            let mismatch = match session(&app, &mut rx).await {
                Ok(()) => false,
                Err(e) => {
                    tracing::debug!("engine session ended: {e}");
                    e.is::<ProtocolMismatch>()
                }
            };
            set_status(&app, false, None, mismatch);
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
    });
}

/// the engine answered on another protocol version
#[derive(Debug)]
struct ProtocolMismatch(u32);

impl std::fmt::Display for ProtocolMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "protocol mismatch: engine {}, ui {PROTOCOL_VERSION}", self.0)
    }
}

impl std::error::Error for ProtocolMismatch {}

// Timestamps use wall time. If it steps backwards after sleep, let the
// first corrected sample through and measure the next interval from it.
fn accept_tick(last: &mut u64, at_ms: u64, cadence_ms: u64) -> bool {
    if at_ms.checked_sub(*last).is_some_and(|elapsed| elapsed < cadence_ms) {
        return false;
    }
    *last = at_ms;
    true
}

async fn session(app: &AppHandle, rx: &mut mpsc::Receiver<Command>) -> anyhow::Result<()> {
    let stream = transport::connect().await?;
    let (mut recv, mut send) = transport::split(stream);

    transport::write_frame(
        &mut send,
        &ClientMessage::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await?;
    match transport::read_frame::<_, ServerMessage>(&mut recv).await? {
        Some(ServerMessage::Welcome {
            protocol,
            engine_version,
        }) => {
            if protocol != PROTOCOL_VERSION {
                return Err(ProtocolMismatch(protocol).into());
            }
            reconcile_alerts(app, &mut recv, &mut send).await?;
            set_status(app, true, Some(engine_version), false);
        }
        other => anyhow::bail!("expected Welcome, got {other:?}"),
    }

    let mut next_id: u64 = 1;
    let mut last_tick_emit = 0;
    let mut tray_mode = None;
    let mut full_feed = true;
    // the engine sends at least one tick per second, so a silent connection is
    // detectable; a hung transport would otherwise read as online forever
    let mut last_inbound = tokio::time::Instant::now();
    let mut pending: HashMap<u64, oneshot::Sender<Reply>> = HashMap::new();
    let mut incoming_rx = transport::incoming::<_, ServerMessage>(recv);

    loop {
        tokio::select! {
            incoming = incoming_rx.recv() => {
                let Some(incoming) = incoming else { break };
                last_inbound = tokio::time::Instant::now();
                let msg = incoming?;
                if let ServerMessage::Tick(StatsTick { total_rate_recv, total_rate_sent, mode, .. })
                | ServerMessage::Totals { total_rate_recv, total_rate_sent, mode, .. } = &msg
                {
                    crate::traygraph::push(app, *total_rate_recv, *total_rate_sent);
                    if tray_mode != Some(*mode) {
                        crate::refresh_mode_menu(app, *mode);
                        tray_mode = Some(*mode);
                    }
                    // full ticks only while the main window exists to draw them; the
                    // switch lands within a frame or two of the window opening or closing
                    let want_full = crate::main_open(app);
                    if want_full != full_feed {
                        full_feed = want_full;
                        if !want_full {
                            clear_last_tick();
                        }
                        let level = if want_full { ClientMessage::Subscribe } else { ClientMessage::SubscribeTotals };
                        transport::write_frame(&mut send, &level).await?;
                    }
                }
                match msg {
                    ServerMessage::Tick(tick) => {
                        // only the main window draws ticks; skip the json and the
                        // page round trip while it is closed
                        if !crate::main_open(app) {
                            clear_last_tick();
                            continue;
                        }
                        let state = &*TICK_DETAILS;
                        let cadence_ms = state.cadence_ms.load(Ordering::Acquire);
                        if !accept_tick(&mut last_tick_emit, tick.at_ms, cadence_ms) {
                            continue;
                        }
                        let detailed = state.detailed.load(Ordering::Acquire);
                        if detailed {
                            clear_last_tick();
                            app.emit_to("main", "engine-tick", tick);
                        } else {
                            emit_compact(tick, |summary| app.emit_to("main", "engine-tick", summary));
                        }
                    }
                    ServerMessage::Alert(alert) => {
                        crate::prompt::show(app, &alert);
                        crate::notify::alert_toast(app, &alert);
                        app.emit("engine-alert", alert);
                    }
                    ServerMessage::Enrichment { target, annotations } => {
                        app.emit_to("main", "engine-enrichment", EnrichmentEvent { target, annotations });
                    }
                    ServerMessage::Proposal(proposal) => {
                        app.emit_to("main", "engine-proposal", proposal);
                    }
                    ServerMessage::CaptureDegraded { degraded } => {
                        app.emit_to("main", "engine-capture-degraded", degraded);
                    }
                    ServerMessage::Reply { req, result } => {
                        if let Some(resp) = pending.remove(&req) {
                            let _ = resp.send(result);
                        }
                    }
                    ServerMessage::Totals { .. } => {}
                    ServerMessage::Welcome { .. } => {}
                }
            }
            command = rx.recv() => {
                let Some(command) = command else { break };
                let req = next_id;
                next_id += 1;
                let msg = match command.cmd {
                    EngineCmd::ListRules => ClientMessage::ListRules { req },
                    EngineCmd::ListApps => ClientMessage::ListApps { req },
                    EngineCmd::ForgetApp(path) => ClientMessage::ForgetApp { req, path },
                    EngineCmd::ForgetApps(paths) => ClientMessage::ForgetApps { req, paths },
                    EngineCmd::AddRule(rule) => ClientMessage::AddRule { req, rule },
                    EngineCmd::RemoveRule(id) => ClientMessage::RemoveRule { req, id },
                    EngineCmd::SetRuleEnabled(id, enabled) =>
                        ClientMessage::SetRuleEnabled { req, id, enabled },
                    EngineCmd::GetRuleGrant => ClientMessage::GetRuleGrant { req },
                    EngineCmd::GetFirewallMode => ClientMessage::GetFirewallMode { req },
                    EngineCmd::GetTrustSigned => ClientMessage::GetTrustSigned { req },
                    EngineCmd::SetTrustSigned(trust) => ClientMessage::SetTrustSigned { req, trust },
                    EngineCmd::GetProfiles => ClientMessage::GetProfiles { req },
                    EngineCmd::ListCaps => ClientMessage::ListCaps { req },
                    EngineCmd::ListQuotas => ClientMessage::ListQuotas { req },
                    EngineCmd::SetQuota(path, limit) => ClientMessage::SetQuota {
                        req,
                        app: path.as_deref().map(iris_core::AppId::from_path),
                        limit,
                    },
                    EngineCmd::GetHealth => ClientMessage::GetHealth { req },
                    EngineCmd::SetCap(path, up_bytes_per_sec, down_bytes_per_sec) => ClientMessage::SetCap {
                        req,
                        app: iris_core::AppId::from_path(&path),
                        up_bytes_per_sec,
                        down_bytes_per_sec,
                    },
                    EngineCmd::SetProfiles(profiles, manual) =>
                        ClientMessage::SetProfiles { req, profiles, manual },
                    EngineCmd::SetFirewallMode(mode) => ClientMessage::SetFirewallMode { req, mode },
                    EngineCmd::GetUsage(query) => ClientMessage::GetUsage { req, query },
                    EngineCmd::GetHostUsage(app, from_ms, to_ms) => ClientMessage::GetHostUsage {
                        req,
                        app: app.map(|path| iris_core::AppId::from_path(&path)),
                        from_ms,
                        to_ms,
                    },
                    EngineCmd::HostAddresses(host) => ClientMessage::HostAddresses { req, host },
                    EngineCmd::GetAdapterUsage(from_ms, to_ms) =>
                        ClientMessage::GetAdapterUsage { req, from_ms, to_ms },
                    EngineCmd::ListAlerts(unacked_only) => ClientMessage::ListAlerts { req, unacked_only },
                    EngineCmd::ListBlocked(limit) => ClientMessage::ListBlocked { req, limit },
                    EngineCmd::ListPromptAlerts => ClientMessage::ListPromptAlerts { req },
                    EngineCmd::AckAlert(id) => ClientMessage::AckAlert { req, id },
                    EngineCmd::DecideAlert(id, action, scope, lifetime) =>
                        ClientMessage::DecideAlert { req, id, action, scope, lifetime },
                    EngineCmd::KillConnection(local_port, remote_addr, remote_port) =>
                        ClientMessage::KillConnection { req, local_port, remote_addr, remote_port },
                    EngineCmd::GetEnrichment(targets) => ClientMessage::GetEnrichment { req, targets },
                    EngineCmd::ListPlugins => ClientMessage::ListPlugins { req },
                    EngineCmd::GrantPlugin(id, caps, egress) =>
                        ClientMessage::GrantPlugin { req, id, caps, egress },
                    EngineCmd::SetPluginEnabled(id, enabled) =>
                        ClientMessage::SetPluginEnabled { req, id, enabled },
                    EngineCmd::ListProposals => ClientMessage::ListProposals { req },
                    EngineCmd::RejectProposal(id) =>
                        ClientMessage::ResolveProposal { req, id, accept: false },
                    EngineCmd::ResolveProposal(id, accept) =>
                        ClientMessage::ResolveProposal { req, id, accept },
                    EngineCmd::GetPluginPanel(id) => ClientMessage::GetPluginPanel { req, id },
                };
                pending.insert(req, command.resp);
                if let Err(e) = transport::write_frame(&mut send, &msg).await {
                    // drop the connection; the pending oneshot resolves as offline
                    return Err(e.into());
                }
            }
            _ = tokio::time::sleep_until(last_inbound + Duration::from_secs(15)) => {
                anyhow::bail!("engine went quiet (no frames for 15s)");
            }
        }
    }
    Ok(())
}

async fn reconcile_alerts(
    app: &AppHandle,
    recv: &mut transport::RecvHalf,
    send: &mut transport::SendHalf,
) -> anyhow::Result<()> {
    const BACKLOG_REQ: u64 = 0;
    const PROMPT_REQ: u64 = 1;
    transport::write_frame(send, &ClientMessage::Subscribe).await?;
    transport::write_frame(
        send,
        &ClientMessage::ListAlerts {
            req: BACKLOG_REQ,
            unacked_only: true,
        },
    )
    .await?;
    transport::write_frame(send, &ClientMessage::ListPromptAlerts { req: PROMPT_REQ }).await?;

    let mut backlog: Option<Vec<Alert>> = None;
    let mut prompts: Option<Vec<Alert>> = None;

    loop {
        let frame = tokio::time::timeout(
            Duration::from_secs(10),
            transport::read_frame::<_, ServerMessage>(recv),
        )
        .await
        .map_err(|_| anyhow::anyhow!("engine timed out during alert restore"))??;
        match frame {
            Some(ServerMessage::Reply {
                req: BACKLOG_REQ,
                result: Reply::Alerts(alerts),
            }) => {
                backlog = Some(alerts);
                if let (Some(backlog), Some(prompts)) = (&backlog, &prompts) {
                    finish_alert_reconcile(app, backlog, prompts);
                    return Ok(());
                }
            }
            Some(ServerMessage::Reply {
                req: PROMPT_REQ,
                result: Reply::Alerts(alerts),
            }) => {
                prompts = Some(alerts);
                if let (Some(backlog), Some(prompts)) = (&backlog, &prompts) {
                    finish_alert_reconcile(app, backlog, prompts);
                    return Ok(());
                }
            }
            Some(ServerMessage::Alert(alert)) => {
                crate::prompt::show(app, &alert);
                crate::notify::alert_toast(app, &alert);
                app.emit("engine-alert", alert);
            }
            Some(ServerMessage::Enrichment {
                target,
                annotations,
            }) => {
                app.emit(
                    "engine-enrichment",
                    EnrichmentEvent {
                        target,
                        annotations,
                    },
                );
            }
            Some(ServerMessage::Proposal(proposal)) => {
                app.emit("engine-proposal", proposal);
            }
            Some(ServerMessage::CaptureDegraded { .. }) => {}
            Some(ServerMessage::Tick(_) | ServerMessage::Totals { .. } | ServerMessage::Welcome { .. }) => {}
            Some(ServerMessage::Reply { req, .. }) => {
                anyhow::bail!("unexpected reply (req {req}) during alert restore")
            }
            None => anyhow::bail!("engine disconnected during alert restore"),
        }
    }
}

fn finish_alert_reconcile(app: &AppHandle, backlog: &[Alert], prompts: &[Alert]) {
    crate::notify::announce_backlog(app, backlog);
    crate::prompt::restore(app, prompts);
}

fn set_status(app: &AppHandle, online: bool, version: Option<String>, mismatch: bool) {
    let status = Status { online, version, mismatch };
    if let Ok(mut s) = STATUS.0.lock() {
        *s = status.clone();
    }
    if !online {
        clear_last_tick();
        crate::traygraph::disconnected(app);
    }
    app.emit_to("main", "engine-status", status);
}

#[cfg(test)]
mod tests {
    use super::{clear_last_tick, emit_compact, graph_buckets, host_summary, take_last_tick, usage_totals};
    use iris_core::{AppId, AppSample, ByteCounts, FirewallMode, ProcSample, StatsTick};

    #[test]
    fn a_clock_correction_restarts_the_desktop_refresh_interval() {
        let start = 1_800_000_000_000u64;
        let corrected = start - 300_000;
        for cadence in [1_000, 4_000] {
            let mut last = start;
            assert!(!super::accept_tick(&mut last, start + cadence - 1, cadence));
            assert!(super::accept_tick(&mut last, corrected, cadence));
            assert!(!super::accept_tick(&mut last, corrected, cadence));
            assert!(!super::accept_tick(&mut last, corrected + cadence - 1, cadence));
            assert!(super::accept_tick(&mut last, corrected + cadence, cadence));
        }
    }

    #[test]
    fn graph_sums_only_occupied_buckets_in_time_order_with_js_precision() {
        let row = |app: &str, bucket_start_ms, sent, recv| iris_core::UsageBucket {
            app: AppId(app.into()),
            bucket_start_ms,
            bytes: ByteCounts { sent, recv },
        };
        let large = 1u64 << 53;
        assert!(graph_buckets(Vec::new()).is_empty());
        let points = graph_buckets(vec![
            row("a", 180_000, 17, 7),
            row("a", 0, large, 0),
            row("b", 0, 1, 0),
            row("b", 180_000, 2, 11),
            row("c", 0, 1, 3),
            row("a", large, 0, u64::MAX),
            row("b", large + 1, 9, u64::MAX),
        ]);
        assert_eq!(points, [[large as f64, 3.0], [19.0, 18.0], [9.0, 2.0 * u64::MAX as f64]]);
    }

    #[test]
    fn host_summary_keeps_service_order_but_scales_by_all_rows() {
        let row = |index: usize, sent, recv| iris_core::HostUsage {
            app: AppId("c:/app.exe".into()),
            host: format!("host-{index}.test"),
            bytes: ByteCounts { sent, recv },
        };
        let empty = host_summary(Vec::new());
        assert!(empty.rows.is_empty());
        assert_eq!((empty.hidden, empty.peak), (0, 1.0));

        let mut rows: Vec<_> = (0..12).rev().map(|i| row(i, 2, 4)).collect();
        let exact = host_summary(rows.clone());
        assert_eq!((exact.hidden, exact.peak), (0, 6.0));
        let large = 1u64 << 53;
        rows.push(row(12, large + 1, 1));
        let summary = host_summary(rows);
        assert_eq!((summary.hidden, summary.peak), (1, large as f64));
        assert_eq!(summary.rows.len(), 12);
        for (i, visible) in summary.rows.iter().enumerate() {
            assert_eq!(visible.host, format!("host-{}.test", 11 - i));
            assert_eq!(visible.bytes, ByteCounts { sent: 2, recv: 4 });
        }
    }

    #[test]
    fn usage_totals_preserve_exact_paths_first_seen_order_and_number_rounding() {
        let row = |app: &str, bucket_start_ms, sent, recv| iris_core::UsageBucket {
            app: AppId(app.into()),
            bucket_start_ms,
            bytes: ByteCounts { sent, recv },
        };
        let large = 1u64 << 53;
        assert!(usage_totals(Vec::new()).is_empty());
        let day = usage_totals(vec![row("a", 0, 8, 2), row("b", 0, 4, 17)]);
        assert_eq!((day.len(), day[1].app.as_str(), day[1].sent, day[1].recv), (2, "b", 4.0, 17.0));
        let totals = usage_totals(vec![
            row("z", 0, 3, 5),
            row("a", 0, 8, 2),
            row("A", 0, large, u64::MAX),
            row("z", 86_400_000, 2, 0),
            row("A", 86_400_000, 1, u64::MAX),
            row("A", 172_800_000, 1, 0),
        ]);
        let rows: Vec<_> = totals.iter().map(|t| (t.app.as_str(), t.sent, t.recv)).collect();
        assert_eq!(
            rows,
            [("z", 5.0, 5.0), ("a", 8.0, 2.0), ("A", large as f64, 2.0 * u64::MAX as f64)]
        );
    }

    #[test]
    fn cached_tick_keeps_processes_without_copying_them_into_the_summary() {
        clear_last_tick();
        let mut tick = StatsTick {
            at_ms: 42,
            total_rate_sent: 10,
            total_rate_recv: 20,
            apps: vec![AppSample {
                app: AppId::from_path("example.exe"),
                name: Some("example".into()),
                rate_sent: 10,
                rate_recv: 20,
                total: ByteCounts { sent: 30, recv: 40 },
                connections: 0,
                online: true,
                hosts: vec!["example.test".into()],
                processes: vec![ProcSample {
                    pid: 7,
                    service: Some("example".into()),
                    rate_sent: 10,
                    rate_recv: 20,
                    total: ByteCounts { sent: 30, recv: 40 },
                    online: true,
                    conns: Vec::new(),
                }],
            }],
            adapters: Vec::new(),
            mode: FirewallMode::Ask,
        };
        let mut other = tick.apps[0].clone();
        other.app = AppId::from_path("other.exe");
        other.processes[0].pid = 8;
        other.hosts = ["A.test", "b.test", "c.test", "d.test"].map(String::from).to_vec();
        tick.apps.push(other);
        let expected = tick.clone();
        let mut summary = tick.clone();
        for app in &mut summary.apps {
            app.processes.clear();
        }
        let mut summary = serde_json::to_value(&summary).unwrap();
        summary["apps"][1]["hosts"] = serde_json::json!(["A.test", "b.test"]);
        summary["apps"][1]["hidden_hosts"] = serde_json::json!(2);
        let processes = tick.apps[0].processes.as_ptr();
        let hosts = tick.apps[0].hosts.as_ptr();
        let mut emitted = false;
        emit_compact(tick, |compact| {
            assert_eq!(compact.apps[0].hosts.as_ptr(), hosts);
            assert_eq!(compact.apps[0].processes.as_ptr(), processes);
            assert_eq!(serde_json::to_value(compact).unwrap(), summary);
            emitted = true;
        });
        assert!(emitted);
        let full = take_last_tick().unwrap();
        assert_eq!(full, expected);
        assert_eq!(full.apps[0].processes.as_ptr(), processes);
        assert_eq!(full.apps[0].hosts.as_ptr(), hosts);
        assert!(take_last_tick().is_none());
        emit_compact(full, |_| {});
        clear_last_tick();
        assert!(take_last_tick().is_none());
    }
}
