//! per-app allow/block enforcement on Linux. nftables has no match for "this
//! executable" the way the Windows Filtering Platform keys on an app id, so iris
//! decides per connection in userspace, the model OpenSnitch established: a small
//! nftables table queues the first packet of every new flow to NFQUEUE, and a
//! verdict thread resolves that packet to the owning process, matches it against
//! the rule set, and returns accept or drop.
//!
//! queues are fail-closed, and worker loss terminates the engine so systemd can
//! restart it. known applications pass immediately; a new application's first
//! packet stays queued until the user allows or blocks it.
//! this type is named `Wfp` to match the Windows firewall seam the service calls.

use crate::bpf::{SocketUser, SocketUsers};
use crate::proc::PidCache;
use crate::sockets;
use crate::trace::{reopen, Connect, ConnectListener, Resumed};
use iris_core::{
    AppId, Direction, Endpoint, EngineError, EngineResult, FirewallMode, Protocol, RuleAction,
    RuleScope,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

const TABLE: &str = "iris";
const QUEUE_OUT: u16 = 17410;
const QUEUE_IN: u16 = 17411;
const WORKER_COUNT: u8 = 2;

#[derive(Default)]
struct AttributionSnapshot {
    generation: u64,
    published_at: Option<std::time::Instant>,
    by_local: HashMap<(IpAddr, u16), u32>,
    owners: HashMap<u64, u32>,
}

fn attribution() -> &'static RwLock<AttributionSnapshot> {
    static ATTRIBUTION: OnceLock<RwLock<AttributionSnapshot>> = OnceLock::new();
    ATTRIBUTION.get_or_init(|| RwLock::new(AttributionSnapshot::default()))
}

pub(crate) fn publish_attribution(owners: &HashMap<u64, u32>, sockets: &[sockets::SockInfo]) {
    let mut snapshot = attribution()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    snapshot.generation = snapshot.generation.wrapping_add(1).max(1);
    snapshot.published_at = Some(std::time::Instant::now());
    snapshot.owners.clone_from(owners);
    snapshot.by_local = index_by_local(sockets);
}

/// index sockets by local endpoint. a dual-stack socket reports ipv4 peers as
/// ::ffff:a.b.c.d, so keys are canonical to match the plain address in a packet
fn index_by_local<'a>(sockets: impl IntoIterator<Item = &'a sockets::SockInfo>) -> HashMap<(IpAddr, u16), u32> {
    let mut by_local = HashMap::new();
    for socket in sockets {
        by_local.entry((socket.local.0.to_canonical(), socket.local.1)).or_insert(socket.inode);
    }
    by_local
}

/// the exact local address first, then a wildcard-bound socket on the port
fn inode_at(by_local: &HashMap<(IpAddr, u16), u32>, local: (IpAddr, u16)) -> Option<u32> {
    let addr = local.0.to_canonical();
    let any_v4 = IpAddr::from([0u8; 4]);
    let any_v6 = IpAddr::from([0u8; 16]);
    // a socket bound to [::] without v6only also receives ipv4
    let candidates: &[IpAddr] = if addr.is_ipv4() { &[addr, any_v4, any_v6] } else { &[addr, any_v6] };
    candidates.iter().find_map(|candidate| by_local.get(&(*candidate, local.1)).copied())
}

#[derive(Clone)]
struct VerdictShared {
    rules: Arc<Mutex<RuleMap>>,
    resolver: Arc<Mutex<Resolver>>,
    revision: Arc<AtomicU64>,
    stop: Arc<Stop>,
    ready_workers: Arc<AtomicU8>,
}

/// tells the verdict threads to finish. an idle thread sleeps in poll on its
/// queue with no timeout, so stopping also signals an eventfd it polls beside
/// the queue, instead of every thread waking 40 times a second to check a flag.
struct Stop {
    requested: AtomicBool,
    wake: std::os::fd::OwnedFd,
}

impl Stop {
    fn new() -> std::io::Result<Stop> {
        use std::os::fd::FromRawFd;
        // SAFETY: eventfd takes no pointers; a valid fd is owned from here on
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Stop {
            requested: AtomicBool::new(false),
            // SAFETY: fd was just returned by eventfd and nothing else owns it
            wake: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
        })
    }

    fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    fn request(&self) {
        use std::os::fd::AsRawFd;
        self.requested.store(true, Ordering::Release);
        let one = 1u64;
        // SAFETY: writes 8 bytes from a live u64 to an fd this struct owns. the
        // counter stays readable once set, so every thread polling it wakes
        unsafe { libc::write(self.wake.as_raw_fd(), (&one as *const u64).cast(), 8) };
    }

    /// wait until the queue or one of `rings` is readable, a stop is requested,
    /// or `timeout` passes. None waits for one of the others. false once a ring
    /// has failed, as it would end every later wait at once
    fn wait_readable(
        &self,
        queue: &impl std::os::fd::AsRawFd,
        rings: impl Iterator<Item = RawFd>,
        timeout: Option<std::time::Duration>,
    ) -> bool {
        use std::os::fd::AsRawFd;
        let mut fds: Vec<libc::pollfd> = [queue.as_raw_fd(), self.wake.as_raw_fd()]
            .into_iter()
            .chain(rings)
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let timeout = timeout.map_or(-1, |timeout| {
            i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX)
        });
        // SAFETY: fds is a live array of pollfd and its length is passed
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        fds[2..]
            .iter()
            .all(|fd| fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) == 0)
    }
}

/// one enforced rule: which action applies to an app in a direction
#[derive(Clone, Copy, Debug, PartialEq)]
enum Enforce {
    Block,
    Allow,
}

/// the shared rule set the verdict threads consult. the forward maps (per
/// direction, app id -> action) are what the hot verdict path reads; the id index
/// lets removal by synthetic id map back to the app+direction it enforced, so the
/// store's remove(ids) works exactly as it does against Windows filter ids.
#[derive(Default)]
struct RuleMap {
    out: HashMap<String, Enforce>,
    inbound: HashMap<String, Enforce>,
    by_id: HashMap<u64, (String, Direction)>,
    /// rules limited to some hosts, ports, or a protocol, keyed by synthetic id.
    /// they are consulted before the whole-app maps, the same precedence the
    /// heavier WFP weight gives them on Windows
    scoped: HashMap<u64, ScopedRule>,
    trusted: HashSet<String>,
    mode: FirewallMode,
    /// upload cap marks by app key; an accepted first packet carries its mark
    marks: HashMap<String, u32>,
}

struct ScopedRule {
    key: String,
    dir: Direction,
    scope: RuleScope,
    action: Enforce,
}

/// what the verdict path does with one new flow
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    Enforce(Enforce),
    /// no decision on file: hold for the prompt (ask) or let it through and
    /// report it (notify)
    Undecided,
}

impl RuleMap {
    fn lookup(&self, dir: Direction, key: &str, remote: &Endpoint) -> Outcome {
        if self.mode == FirewallMode::Lockdown && !remote.addr.is_loopback() {
            return Outcome::Enforce(Enforce::Block);
        }
        // among overlapping scoped rules a block wins, matching WFP arbitration
        let mut scoped = self
            .scoped
            .values()
            .filter(|rule| rule.dir == dir && rule.key == key && rule.scope.matches(remote))
            .map(|rule| rule.action);
        let scoped = scoped
            .clone()
            .find(|action| *action == Enforce::Block)
            .or_else(|| scoped.next());
        let explicit = scoped.or_else(|| match dir {
            Direction::Outbound => self.out.get(key).copied(),
            Direction::Inbound => self.inbound.get(key).copied(),
        });
        explicit
            .or_else(|| self.trusted.contains(key).then_some(Enforce::Allow))
            .map_or(Outcome::Undecided, Outcome::Enforce)
    }

    fn insert(&mut self, id: u64, key: String, dir: Direction, scope: RuleScope, action: Enforce) {
        if !scope.is_whole_app() {
            self.scoped.insert(id, ScopedRule { key, dir, scope, action });
            return;
        }
        match dir {
            Direction::Outbound => self.out.insert(key.clone(), action),
            Direction::Inbound => self.inbound.insert(key.clone(), action),
        };
        self.by_id.insert(id, (key, dir));
    }

    fn remove_id(&mut self, id: u64) {
        if self.scoped.remove(&id).is_some() {
            return;
        }
        if let Some((key, dir)) = self.by_id.remove(&id) {
            if self
                .by_id
                .values()
                .any(|(other_key, other_dir)| other_key == &key && *other_dir == dir)
            {
                return;
            }
            match dir {
                Direction::Outbound => self.out.remove(&key),
                Direction::Inbound => self.inbound.remove(&key),
            };
        }
    }

    /// an app of this name that the rules stop from connecting to `remote`. the
    /// kernel names a thread after the file it runs, cut to 15 bytes
    fn blocked_by_name(&self, name: &[u8; 16], remote: &Endpoint) -> Option<&String> {
        let len = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());
        let called = |key: &str| {
            let file = key.rsplit('/').next().unwrap_or(key).as_bytes();
            file[..file.len().min(15)] == name[..len]
        };
        let mut apps = self.out.keys().chain(self.scoped.values().map(|rule| &rule.key));
        apps.find(|key| called(key) && self.lookup(Direction::Outbound, key, remote) == Outcome::Enforce(Enforce::Block))
    }

    /// the cap mark an outbound flow of this app is let through with, None if it
    /// is stopped or asks first
    fn passes(&self, key: &str, remote: &Endpoint) -> Option<u32> {
        let outcome = self.lookup(Direction::Outbound, key, remote);
        let passes = match outcome {
            Outcome::Enforce(action) => action == Enforce::Allow,
            Outcome::Undecided => self.mode == FirewallMode::Notify,
        };
        passes.then(|| self.mark(key))
    }

    /// the cap mark for an app's accepted flows, or 0 for none
    fn mark(&self, key: &str) -> u32 {
        self.marks.get(key).copied().unwrap_or(0)
    }

    fn trust(&mut self, paths: &[String]) {
        self.trusted
            .extend(paths.iter().map(|path| AppId::from_path(path).0));
    }

    fn forget(&mut self, path: &str) {
        self.trusted.remove(&AppId::from_path(path).0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConnection {
    pub app: AppId,
    pub remote: Endpoint,
    pub direction: Direction,
}

pub struct Wfp {
    rules: Arc<Mutex<RuleMap>>,
    revision: Arc<AtomicU64>,
    stop: Arc<Stop>,
    ready_workers: Arc<AtomicU8>,
    threads: Vec<std::thread::JoinHandle<()>>,
    next_id: AtomicU64,
    pending: Option<std::sync::mpsc::Receiver<PendingConnection>>,
    /// whether the nftables queue hook is currently installed
    hooked: bool,
}

// the verdict threads own their netlink queues; access to the shared rule map is
// behind a mutex, so a Send assertion for the handle is sound
unsafe impl Send for Wfp {}

impl Wfp {
    /// start the verdict threads and provision empty enforcement state
    pub fn open() -> EngineResult<Wfp> {
        ensure_modules();
        let rules = Arc::new(Mutex::new(RuleMap::default()));
        let resolver = Arc::new(Mutex::new(Resolver::new()));
        let revision = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(Stop::new().map_err(|e| {
            EngineError::Os(format!("cannot create verdict wake event: {e}"))
        })?);
        let ready_workers = Arc::new(AtomicU8::new(0));
        let mut threads = Vec::new();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (pending_tx, pending) = std::sync::mpsc::channel();
        for (queue, dir) in [
            (QUEUE_OUT, Direction::Outbound),
            (QUEUE_IN, Direction::Inbound),
        ] {
            let rules = rules.clone();
            let resolver = resolver.clone();
            let revision = revision.clone();
            let stop = stop.clone();
            let ready_workers = ready_workers.clone();
            let ready_tx = ready_tx.clone();
            let pending_tx = pending_tx.clone();
            let handle = std::thread::Builder::new()
                .name(format!("iris-verdict-{queue}"))
                .spawn(move || {
                    verdict_loop(
                        queue,
                        dir,
                        VerdictShared {
                            rules,
                            resolver,
                            revision,
                            stop,
                            ready_workers,
                        },
                        ready_tx,
                        pending_tx,
                    )
                })
                .map_err(|e| EngineError::Os(format!("cannot start verdict thread: {e}")))?;
            threads.push(handle);
        }
        drop(ready_tx);
        for _ in 0..WORKER_COUNT {
            match ready_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    stop.request();
                    return Err(EngineError::Os(e));
                }
                Err(e) => {
                    stop.request();
                    return Err(EngineError::Os(format!(
                        "verdict worker stopped during startup: {e}"
                    )));
                }
            }
        }
        Ok(Wfp {
            rules,
            revision,
            stop,
            ready_workers,
            threads,
            next_id: AtomicU64::new(1),
            pending: Some(pending),
            hooked: false,
        })
    }

    /// wipe every iris rule and remove the nftables hook, leaving a clean slate.
    /// called on startup before rules re-apply, so a previous run's table never
    /// keeps enforcing.
    pub fn reset(&mut self) -> EngineResult<()> {
        {
            let mut map = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            let mode = map.mode;
            let marks = std::mem::take(&mut map.marks);
            *map = RuleMap { mode, marks, ..RuleMap::default() };
        }
        self.revision.fetch_add(1, Ordering::Release);
        install_table()?;
        self.hooked = true;
        Ok(())
    }

    /// enforce a rule for one app+direction; returns a synthetic id the store
    /// keeps so it can remove the rule later. the actual matching lives in the
    /// verdict thread, so this just updates the shared map and (re)installs the
    /// hook when the rule set becomes non-empty.
    pub fn apply(
        &mut self,
        path: &str,
        direction: Direction,
        action: RuleAction,
        scope: &RuleScope,
    ) -> EngineResult<Vec<u64>> {
        self.ensure_healthy()?;
        let key = AppId::from_path(path).0;
        let enforce = match action {
            RuleAction::Block => Enforce::Block,
            RuleAction::Allow => Enforce::Allow,
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(id, key, direction, *scope, enforce);
        }
        if let Err(e) = self.sync_hook() {
            self.rules
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove_id(id);
            return Err(e);
        }
        self.revision.fetch_add(1, Ordering::Release);
        Ok(vec![id])
    }

    /// remove the rules backing the given ids, mapping each id back to the
    /// app+direction it enforced, then re-sync the hook
    pub fn remove(&mut self, filter_ids: &[u64]) -> EngineResult<()> {
        self.ensure_healthy()?;
        {
            let mut map = self.rules.lock().unwrap_or_else(|e| e.into_inner());
            for id in filter_ids {
                map.remove_id(*id);
            }
        }
        self.sync_hook()?;
        self.revision.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// keep the queue hook installed so an undecided application cannot send its
    /// first packet before the user answers the connection prompt
    fn sync_hook(&mut self) -> EngineResult<()> {
        self.ensure_healthy()?;
        if !self.hooked {
            install_table()?;
            self.hooked = true;
        }
        Ok(())
    }

    fn ensure_healthy(&self) -> EngineResult<()> {
        if self.ready_workers.load(Ordering::Acquire) != WORKER_COUNT {
            return Err(EngineError::Os(
                "firewall verdict worker is unavailable".into(),
            ));
        }
        Ok(())
    }

    pub fn is_healthy(&self) -> bool {
        self.ready_workers.load(Ordering::Acquire) == WORKER_COUNT
    }

    pub fn take_pending_receiver(
        &mut self,
    ) -> Option<std::sync::mpsc::Receiver<PendingConnection>> {
        self.pending.take()
    }

    /// how undecided flows are treated; lockdown also overrides every rule
    pub fn set_mode(&self, mode: FirewallMode) {
        self.rules
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .mode = mode;
        self.revision.fetch_add(1, Ordering::Release);
    }

    /// tag new flows of `path` with a cap mark, or stop tagging them
    pub fn set_cap_mark(&self, path: &str, mark: Option<u32>) {
        let key = AppId::from_path(path).0;
        let mut map = self.rules.lock().unwrap_or_else(|error| error.into_inner());
        match mark {
            Some(mark) => map.marks.insert(key, mark),
            None => map.marks.remove(&key),
        };
    }

    pub fn mode(&self) -> FirewallMode {
        self.rules
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .mode
    }

    pub fn trust_apps(&self, paths: &[String]) {
        self.rules
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .trust(paths);
        // a prompt nobody read yet may be for one of these. the connections still
        // held ask again on the new revision
        if let Some(pending) = &self.pending {
            pending.try_iter().for_each(drop);
        }
        self.revision.fetch_add(1, Ordering::Release);
    }

    pub fn forget_app(&self, path: &str) {
        self.rules
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .forget(path);
        self.revision.fetch_add(1, Ordering::Release);
    }
}

impl Drop for Wfp {
    fn drop(&mut self) {
        self.stop.request();
        remove_table();
        // the stop wakes the verdict threads out of their poll and they exit;
        // detach so drop never waits
        self.threads.clear();
    }
}

/// make sure the netfilter modules the hook and verdict path need are loaded;
/// best-effort, since a monolithic kernel has them built in
fn ensure_modules() {
    for module in ["nfnetlink_queue", "nf_conntrack", "nf_tables"] {
        let _ = Command::new("modprobe").arg(module).status();
    }
}

/// queue the first packet of every new flow to userspace in each direction. a
/// priority just before the standard filter hook lets iris decide before a
/// distro firewall.
fn install_table() -> EngineResult<()> {
    run_nft(&table_script())
}

/// declare, delete, and define the table in one nft run: nft applies a script as
/// a single transaction, so the old table is never gone while the new one is
/// missing, and the declaration lets the delete succeed when no table exists yet
fn table_script() -> String {
    format!("table inet {TABLE}\ndelete table inet {TABLE}\n{}", ruleset())
}

fn ruleset() -> String {
    let marks = crate::shape::mark_chains();
    format!(
        "table inet {TABLE} {{
    chain output {{
        type filter hook output priority -10; policy accept;
        oifname \"lo\" accept
        ct state new queue num {QUEUE_OUT}
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname \"lo\" accept
        ct state new queue num {QUEUE_IN}
    }}
{marks}}}
"
    )
}

pub(crate) fn remove_table() {
    // ignore failure: the table may not exist, which is the desired end state
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", TABLE])
        .output();
}

fn run_nft(ruleset: &str) -> EngineResult<()> {
    use std::io::Write;
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| EngineError::Os(format!("cannot run nft: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|e| EngineError::Os(format!("cannot write nft ruleset: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| EngineError::Os(format!("nft did not complete: {e}")))?;
    if !out.status.success() {
        return Err(EngineError::Os(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// the NFQUEUE verdict loop for one direction. resolves each queued packet to the
/// owning executable and accepts or drops per the rule map; an unresolved owner
/// gets a short attribution window before the packet fails closed.
fn verdict_loop(
    queue: u16,
    dir: Direction,
    shared: VerdictShared,
    ready: std::sync::mpsc::Sender<Result<(), String>>,
    pending_tx: std::sync::mpsc::Sender<PendingConnection>,
) {
    let VerdictShared {
        rules,
        resolver,
        revision,
        stop,
        ready_workers,
    } = shared;
    let mut nfq = match nfq::Queue::open() {
        Ok(q) => q,
        Err(e) => {
            let _ = ready.send(Err(format!("cannot open NFQUEUE {queue}: {e}")));
            return;
        }
    };
    if let Err(e) = nfq.bind(queue) {
        let _ = ready.send(Err(format!("cannot bind NFQUEUE {queue}: {e}")));
        return;
    }
    // the loop checks held packets, timeouts, and stop between reads, so a read
    // must never wait for the next packet
    nfq.set_nonblocking(true);
    ready_workers.fetch_add(1, Ordering::Release);
    let _ = ready.send(Ok(()));
    let mut held: Vec<HeldPacket> = Vec::new();
    let mut held_flows = HashSet::new();
    let mut unresolved: Vec<UnresolvedPacket> = Vec::new();
    let mut decisions = Vec::new();
    let mut next_resolve = std::time::Instant::now();
    // a pass over the waiting packets dumps every socket, so passes keep apart
    // however many packets come in
    let mut resolve_floor = next_resolve;
    let mut next_look = next_resolve;
    let mut notified: HashSet<String> = HashSet::new();
    let mut seen_revision = revision.load(Ordering::Acquire);
    let mut next_held_scan = std::time::Instant::now();
    let mut connects = Connects::default();
    if dir == Direction::Outbound {
        connects.users = SocketUsers::open()
            .inspect_err(|error| tracing::info!("cannot tell who sends on a shared UDP socket: {error}"))
            .ok();
        connects.listener = ConnectListener::open()
            .inspect_err(|error| tracing::warn!("cannot tell who connects a shared socket: {error}"))
            .ok();
    }
    let resumed = connects.listener.as_ref().and_then(|_| Resumed::open().ok());
    tracing::info!("firewall verdict thread on queue {queue} ready");
    while !stop.requested() {
        // a connect is reported before its packet is sent, so this has those of
        // every packet read so far
        connects.drain();
        let now = std::time::Instant::now();
        // a new connection's socket nearly always exists by the time its packet is
        // here, and asking for that one takes a fraction of a pass
        if now >= next_look && !unresolved.iter().all(|packet| packet.looked_up) {
            let (known, new) = std::mem::take(&mut unresolved).into_iter().partition(|packet| packet.looked_up);
            unresolved = known;
            let flows: Vec<PacketFlow> = new.iter().map(|packet: &UnresolvedPacket| packet.flow).collect();
            let mut resolver = resolver.lock().unwrap_or_else(|error| error.into_inner());
            let owners = resolver.look_up(&flows, connects.users.as_ref(), &rules);
            let missed = owners.iter().any(Option::is_none);
            for (packet, owner) in new.into_iter().zip(owners) {
                match owner {
                    Some(owner) => {
                        let decision = decide_for(packet.flow, dir, &rules, &owner.exe);
                        let remote = Some((packet.flow.2, packet.flow.3));
                        let socket = (owner.inode, owner.pid);
                        let decision = match owner.user {
                            Some(user) => connects.recheck_user(decision, packet.flow, socket, user, &rules),
                            None => connects.recheck(decision, packet.flow, socket, remote, &rules, &mut resolver.cache),
                        };
                        decisions.push((packet.message, decision));
                    }
                    None => unresolved.push(UnresolvedPacket { looked_up: true, ..packet }),
                }
            }
            // packets that come in meanwhile share the next search, and one that
            // found nobody has to leave more of the thread's time to the rest
            next_look = std::time::Instant::now() + now.elapsed() * if missed { 3 } else { 1 };
        }
        let looked_up = unresolved.iter().all(|packet| packet.looked_up);
        if looked_up && !unresolved.is_empty() && now >= next_resolve {
            let mut resolver = resolver.lock().unwrap_or_else(|error| error.into_inner());
            resolver.refresh_if_stale(std::time::Duration::from_secs(1));
            // the published snapshot lags new sockets by up to a second, so a
            // packet it can't attribute gets one live sock_diag dump before we
            // give up on it. without this the socket of an app that connects the
            // instant it opens (games, short-lived requests) is missed and the
            // packet is dropped at the timeout with no prompt ever raised. one
            // live dump per tick covers every packet still waiting this pass.
            let mut tried_live = false;
            let mut fresh = false;
            let mut waiting = Vec::with_capacity(unresolved.len());
            for packet in unresolved.drain(..) {
                let mut decision = decide(packet.flow, dir, &rules, |local| resolver.cached_exe(local));
                if decision.is_none() && !tried_live {
                    tried_live = true;
                    resolver.refresh_live();
                    decision = decide(packet.flow, dir, &rules, |local| resolver.cached_exe(local));
                }
                let waited = now.duration_since(packet.since);
                let local = match dir {
                    Direction::Outbound => (packet.flow.0, packet.flow.1),
                    Direction::Inbound => (packet.flow.2, packet.flow.3),
                };
                // the dump just taken shows nothing on this port, and a socket that
                // is not there yet has no use for the packet: a scan of closed
                // ports must not fill the queue that real connections wait in
                let closed_port = dir == Direction::Inbound && resolver.inode_for(local).is_none();
                if let Some(mut decision) = decision {
                    if let (Direction::Outbound, (Some(inode), Some(pid))) = (dir, resolver.attribution_owner(local)) {
                        let sockets = connects.users.as_ref().map(|users| (users, sockets::dump_for_attribution()));
                        let user = sockets.and_then(|(users, sockets)| {
                            let socket = sockets.iter().find(|socket| socket.inode == inode)?;
                            resolver.user_of(users, socket.cookie)
                        });
                        let socket = (inode.into(), pid);
                        decision = match user {
                            Some(user) => connects.recheck_user(decision, packet.flow, socket, user, &rules),
                            None => connects.recheck(decision, packet.flow, socket, None, &rules, &mut resolver.cache),
                        };
                    }
                    decisions.push((packet.message, decision));
                } else if closed_port || waited >= std::time::Duration::from_millis(1500) {
                    if !closed_port {
                        let (inode, pid) = resolver.attribution_owner(local);
                        tracing::warn!(?dir, ?local, ?inode, ?pid, "unable to attribute queued connection");
                    }
                    decisions.push((
                        packet.message,
                        PacketDecision::Verdict(attribution_timeout_verdict(
                            rules.lock().unwrap_or_else(|error| error.into_inner()).mode,
                        )),
                    ));
                } else {
                    // ownership can lag a new socket's first packet by a few
                    // milliseconds, so a packet that just came in is looked at again soon
                    fresh |= waited < std::time::Duration::from_millis(150);
                    waiting.push(packet);
                }
            }
            unresolved = waiting;
            let done = std::time::Instant::now();
            resolve_floor = done + pass_gap(done.duration_since(now));
            next_resolve = match fresh {
                true => resolve_floor,
                false => resolve_floor.max(now + std::time::Duration::from_millis(250)),
            };
        }
        let current_revision = revision.load(Ordering::Acquire);
        if !held.is_empty() && (current_revision != seen_revision || now >= next_held_scan) {
            let outcomes: Vec<(Outcome, u32)> = {
                let map = rules.lock().unwrap_or_else(|error| error.into_inner());
                held.iter()
                    .map(|packet| {
                        let outcome = map.lookup(dir, &packet.app, &remote_of(packet.flow, dir));
                        // switching to notify releases what ask was holding
                        let outcome = match (outcome, map.mode) {
                            (Outcome::Undecided, FirewallMode::Notify) => {
                                Outcome::Enforce(Enforce::Allow)
                            }
                            _ => outcome,
                        };
                        (outcome, map.mark(&packet.app))
                    })
                    .collect()
            };
            let mut waiting = Vec::with_capacity(held.len());
            for (mut packet, (outcome, mark)) in held.drain(..).zip(outcomes) {
                if outcome == Outcome::Enforce(Enforce::Allow) && mark != 0 {
                    packet.message.set_nfmark(mark);
                }
                let verdict = match outcome {
                    Outcome::Enforce(Enforce::Allow) => Some(nfq::Verdict::Accept),
                    Outcome::Enforce(Enforce::Block) => Some(nfq::Verdict::Drop),
                    Outcome::Undecided
                        if now.duration_since(packet.since)
                            >= std::time::Duration::from_secs(120) =>
                    {
                        Some(nfq::Verdict::Drop)
                    }
                    Outcome::Undecided => None,
                };
                if let Some(verdict) = verdict {
                    packet.message.set_verdict(verdict);
                    if let Err(error) = nfq.verdict(packet.message) {
                        tracing::debug!("NFQUEUE {queue} delayed verdict failed: {error}");
                    }
                } else {
                    waiting.push(packet);
                }
            }
            held = waiting;
            held_flows.clear();
            held_flows.extend(held.iter().map(|packet| packet.flow));
            notified.clear();
            for packet in &held {
                // a rule for one host settles the prompt but leaves the app's other
                // hosts held, so those ask again rather than waiting out the hold
                if notified.insert(packet.app.clone()) && current_revision != seen_revision {
                    let _ = pending_tx.send(PendingConnection {
                        app: AppId(packet.app.clone()),
                        remote: remote_of(packet.flow, dir),
                        direction: dir,
                    });
                }
            }
            seen_revision = current_revision;
            next_held_scan = now + std::time::Duration::from_millis(100);
        }

        let mut worker_failed = false;
        match nfq.recv() {
            Ok(mut message) => {
                if let Some(flow) = parse_tuple(message.get_payload()) {
                    if held_flows.contains(&flow) {
                        message.set_verdict(nfq::Verdict::Drop);
                        if nfq.verdict(message).is_err() {
                            worker_failed = true;
                        }
                    } else if let Some(decision) = decide(flow, dir, &rules, |local| {
                        // a new connection has a socket of its own, on a port that may
                        // have been another app's until just now. a listener stays, so
                        // the one the last snapshot listed will do
                        if (dir, flow.4) == (Direction::Outbound, Protocol::Tcp) {
                            return None;
                        }
                        let mut resolver = resolver.lock().unwrap_or_else(|error| error.into_inner());
                        resolver.refresh_if_stale(std::time::Duration::from_secs(1));
                        if dir == Direction::Outbound && !connects.sent_by_owner(flow, resolver.attribution_owner(local)) {
                            return None;
                        }
                        resolver.cached_exe(local)
                    }) {
                        decisions.push((message, decision));
                    } else {
                        unresolved.push(UnresolvedPacket {
                            message,
                            flow,
                            since: now,
                            looked_up: dir == Direction::Inbound,
                        });
                        next_resolve = resolve_floor;
                    }
                } else {
                    let mode = rules.lock().unwrap_or_else(|error| error.into_inner()).mode;
                    message.set_verdict(portless_verdict(mode, message.get_payload()));
                    if nfq.verdict(message).is_err() {
                        worker_failed = true;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                // the queue is drained
                let turn = unresolved
                    .iter()
                    .any(|packet| !packet.looked_up)
                    .then(|| next_look.saturating_duration_since(std::time::Instant::now()));
                let waiting = !held.is_empty() || !unresolved.is_empty();
                let recheck = drained_wait(!decisions.is_empty(), turn, waiting);
                let rings = connects.listener.iter().flat_map(ConnectListener::fds).chain(resumed.iter().map(Resumed::fd));
                if !stop.wait_readable(&nfq, rings, recheck) {
                    tracing::warn!("cannot tell who connects a shared socket: the tracepoint failed");
                    connects.listener = None;
                }
                if resumed.as_ref().is_some_and(Resumed::take) {
                    connects.drain();
                    reopen(&mut connects.listener, ConnectListener::open);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            // the answer to a verdict on a packet that is gone: the kernel drops
            // every waiting one when any program takes out a netfilter chain
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::debug!("NFQUEUE {queue} recv ended: {error}");
                worker_failed = true;
            }
        }
        for (mut message, decision) in decisions.drain(..) {
            match decision {
                PacketDecision::Verdict(verdict) => {
                    message.set_verdict(verdict);
                    if let Err(error) = nfq.verdict(message) {
                        tracing::debug!("NFQUEUE {queue} verdict failed: {error}");
                        worker_failed = true;
                        break;
                    }
                }
                PacketDecision::Accept { mark } => {
                    message.set_nfmark(mark);
                    message.set_verdict(nfq::Verdict::Accept);
                    if let Err(error) = nfq.verdict(message) {
                        tracing::debug!("NFQUEUE {queue} verdict failed: {error}");
                        worker_failed = true;
                        break;
                    }
                }
                PacketDecision::Report { connection, mark } => {
                    if notified.insert(connection.app.0.clone()) {
                        let _ = pending_tx.send(connection);
                    }
                    if mark != 0 {
                        message.set_nfmark(mark);
                    }
                    message.set_verdict(nfq::Verdict::Accept);
                    if let Err(error) = nfq.verdict(message) {
                        tracing::debug!("NFQUEUE {queue} verdict failed: {error}");
                        worker_failed = true;
                        break;
                    }
                }
                PacketDecision::Pending { connection, flow } => {
                    let app = connection.app.0.clone();
                    if notified.insert(app.clone()) {
                        let _ = pending_tx.send(connection);
                    }
                    if held.len() < 512 && held_flows.insert(flow) {
                        held.push(HeldPacket {
                            message,
                            app,
                            flow,
                            since: now,
                        });
                    } else {
                        message.set_verdict(nfq::Verdict::Drop);
                        if nfq.verdict(message).is_err() {
                            worker_failed = true;
                            break;
                        }
                    }
                }
            }
        }
        if worker_failed {
            break;
        }
    }
    for mut packet in held {
        packet.message.set_verdict(nfq::Verdict::Drop);
        let _ = nfq.verdict(packet.message);
    }
    for mut packet in unresolved {
        packet.message.set_verdict(nfq::Verdict::Drop);
        let _ = nfq.verdict(packet.message);
    }
    ready_workers.fetch_sub(1, Ordering::Release);
}

struct HeldPacket {
    message: nfq::Message,
    app: String,
    flow: PacketFlow,
    since: std::time::Instant,
}

struct UnresolvedPacket {
    message: nfq::Message,
    flow: PacketFlow,
    since: std::time::Instant,
    /// the socket that sent it was asked for, or it is inbound and nobody here
    /// did, so only a pass can still name the app
    looked_up: bool,
}

/// source address and port, destination address and port, protocol
pub(crate) type PacketFlow = (IpAddr, u16, IpAddr, u16, Protocol);

enum PacketDecision {
    Verdict(nfq::Verdict),
    /// accepted with an upload cap mark on the flow's first packet
    Accept { mark: u32 },
    /// accepted, but the app has no decision yet, so the user hears about it
    Report { connection: PendingConnection, mark: u32 },
    Pending {
        connection: PendingConnection,
        flow: PacketFlow,
    },
}

fn attribution_timeout_verdict(mode: FirewallMode) -> nfq::Verdict {
    // notify lets every connection through, so one it cannot name passes too
    match mode {
        FirewallMode::Notify => nfq::Verdict::Accept,
        FirewallMode::Ask | FirewallMode::Lockdown => nfq::Verdict::Drop,
    }
}

/// how long to wait for the next packet, none for as long as it takes. verdicts
/// reached since the last read go out first, a packet nobody looked at yet gets
/// its turn, and those waiting on an owner or a prompt answer are looked at again
/// every 25 ms
fn drained_wait(
    settled: bool,
    turn: Option<std::time::Duration>,
    waiting: bool,
) -> Option<std::time::Duration> {
    let recheck = std::time::Duration::from_millis(25);
    if settled {
        return Some(std::time::Duration::ZERO);
    }
    // poll counts whole milliseconds, and one too few would spin
    let turn = turn.map(|turn| (turn + std::time::Duration::from_millis(1)).min(recheck));
    turn.or(waiting.then_some(recheck))
}

/// how long to leave between two passes over the waiting packets: enough that
/// they take at most a quarter of the verdict thread's time
fn pass_gap(took: std::time::Duration) -> std::time::Duration {
    (took * 3).max(std::time::Duration::from_millis(25))
}

/// what to do with a packet that has no TCP or UDP ports, so no app to ask
/// about. lockdown lets nothing off the machine, apart from the IPv6 messages
/// that keep a link up. ask mode drops what an app can open a socket for or a
/// packet it cannot read, and lets ping, IGMP and tunnels through, as they
/// belong to the system rather than to a program
fn portless_verdict(mode: FirewallMode, packet: &[u8]) -> nfq::Verdict {
    const DCCP: u8 = 33;
    const ICMPV6: u8 = 58;
    const SCTP: u8 = 132;
    const UDP_LITE: u8 = 136;
    let transport = match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 && u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff == 0 => {
            Some((packet[9], packet.get(((packet[0] & 0x0f) as usize) * 4..).unwrap_or_default()))
        }
        Some(6) if packet.len() >= 40 => ipv6_transport(packet, packet[6], 40)
            .map(|(next, offset)| (next, packet.get(offset..).unwrap_or_default())),
        _ => None,
    };
    let accept = match (mode, transport) {
        (FirewallMode::Notify, _) => true,
        // multicast listener reports, router and neighbor discovery
        (FirewallMode::Lockdown, Some((ICMPV6, body))) => {
            matches!(body.first(), Some(130..=137 | 143))
        }
        (FirewallMode::Lockdown, _) | (FirewallMode::Ask, None) => false,
        (FirewallMode::Ask, Some((next, _))) => {
            !is_l4(next) && !matches!(next, DCCP | SCTP | UDP_LITE)
        }
    };
    if accept { nfq::Verdict::Accept } else { nfq::Verdict::Drop }
}

fn decide(
    flow: PacketFlow,
    dir: Direction,
    rules: &Arc<Mutex<RuleMap>>,
    app_at: impl FnOnce((IpAddr, u16)) -> Option<String>,
) -> Option<PacketDecision> {
    let (source, source_port, destination, destination_port, _) = flow;
    let local = match dir {
        Direction::Outbound => (source, source_port),
        Direction::Inbound => (destination, destination_port),
    };
    let remote = remote_of(flow, dir);
    // lockdown needs no owner, so an unattributable flow is not held for it
    if rules.lock().unwrap_or_else(|e| e.into_inner()).mode == FirewallMode::Lockdown
        && !remote.addr.is_loopback()
    {
        return Some(PacketDecision::Verdict(nfq::Verdict::Drop));
    }
    let exe = app_at(local)?;
    Some(decide_for(flow, dir, rules, &exe))
}

/// what the rules say about one flow of the app at `exe`
fn decide_for(
    flow: PacketFlow,
    dir: Direction,
    rules: &Arc<Mutex<RuleMap>>,
    exe: &str,
) -> PacketDecision {
    let remote = remote_of(flow, dir);
    let key = AppId::from_path(exe).0;
    let map = rules.lock().unwrap_or_else(|e| e.into_inner());
    match map.lookup(dir, &key, &remote) {
        Outcome::Enforce(Enforce::Block) => PacketDecision::Verdict(nfq::Verdict::Drop),
        Outcome::Enforce(Enforce::Allow) => match map.mark(&key) {
            0 => PacketDecision::Verdict(nfq::Verdict::Accept),
            mark => PacketDecision::Accept { mark },
        },
        Outcome::Undecided => {
            let connection = PendingConnection {
                app: AppId(key),
                remote,
                direction: dir,
            };
            if map.mode == FirewallMode::Notify {
                let mark = map.mark(&connection.app.0);
                PacketDecision::Report { connection, mark }
            } else {
                PacketDecision::Pending { connection, flow }
            }
        }
    }
}

/// the far end of a flow as seen from this host
fn remote_of(flow: PacketFlow, dir: Direction) -> Endpoint {
    let (source, source_port, destination, destination_port, protocol) = flow;
    match dir {
        Direction::Outbound => Endpoint { addr: destination, port: destination_port, protocol },
        Direction::Inbound => Endpoint { addr: source, port: source_port, protocol },
    }
}

/// parse an IPv4 or IPv6 packet enough to get the addresses and ports
fn parse_tuple(pkt: &[u8]) -> Option<PacketFlow> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff != 0 {
                return None;
            }
            let proto = pkt[9];
            if !is_l4(proto) || pkt.len() < ihl + 4 {
                return None;
            }
            let src = IpAddr::from([pkt[12], pkt[13], pkt[14], pkt[15]]);
            let dst = IpAddr::from([pkt[16], pkt[17], pkt[18], pkt[19]]);
            let l4 = &pkt[ihl..];
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            Some((src, sport, dst, dport, protocol(proto)?))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let (next, offset) = ipv6_transport(pkt, pkt[6], 40)?;
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            let l4 = pkt.get(offset..offset + 4)?;
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            Some((
                IpAddr::from(s),
                sport,
                IpAddr::from(d),
                dport,
                protocol(next)?,
            ))
        }
        _ => None,
    }
}

fn protocol(value: u8) -> Option<Protocol> {
    match value {
        value if value == libc::IPPROTO_TCP as u8 => Some(Protocol::Tcp),
        value if value == libc::IPPROTO_UDP as u8 => Some(Protocol::Udp),
        _ => None,
    }
}

/// the first header that is not an IPv6 extension, and where it starts
fn ipv6_transport(pkt: &[u8], mut next: u8, mut offset: usize) -> Option<(u8, usize)> {
    loop {
        match next {
            0 | 43 | 60 => {
                let header = pkt.get(offset..offset + 2)?;
                next = header[0];
                offset = offset.checked_add((header[1] as usize + 1) * 8)?;
            }
            44 => {
                let header = pkt.get(offset..offset + 8)?;
                let fragment = u16::from_be_bytes([header[2], header[3]]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                next = header[0];
                offset = offset.checked_add(8)?;
            }
            51 => {
                let header = pkt.get(offset..offset + 2)?;
                next = header[0];
                offset = offset.checked_add((header[1] as usize + 2) * 4)?;
            }
            _ => return Some((next, offset)),
        }
        if offset > pkt.len() {
            return None;
        }
    }
}

fn is_l4(proto: u8) -> bool {
    proto == libc::IPPROTO_TCP as u8 || proto == libc::IPPROTO_UDP as u8
}

/// the TCP connects the kernel reported lately, for a socket that several
/// programs hold. /proc shows who has it open but not who connects it, so a
/// blocked program could connect one that an allowed program handed it
#[derive(Default)]
struct Connects {
    /// tells it for each socket, UDP ones too
    users: Option<SocketUsers>,
    /// tells it for a TCP address, where the kernel has no note of the socket
    listener: Option<ConnectListener>,
    /// the last connect of each socket, oldest first
    recent: VecDeque<(std::time::Instant, Connect)>,
    /// flows dropped for the app that used the socket, by its inode. the kernel
    /// sends their first packet again for minutes, when that app may be gone
    refused: HashMap<(PacketFlow, u64), (std::time::Instant, String)>,
}

impl Connects {
    fn drain(&mut self) {
        let Some(listener) = &mut self.listener else {
            return;
        };
        let now = std::time::Instant::now();
        let recent = &mut self.recent;
        listener.drain(|connect| {
            // connects read together may be out of order across CPUs, so none of
            // them replaces another
            recent.retain(|(seen, earlier)| earlier.socket != connect.socket || *seen == now);
            recent.push_back((now, connect));
        });
        while recent.len() > 512
            || recent.front().is_some_and(|(seen, _)| now.duration_since(*seen) > std::time::Duration::from_secs(10))
        {
            recent.pop_front();
        }
    }

    /// whether a datagram is from the very socket the last snapshot has on its port,
    /// as far as known last used by the process the snapshot names for it
    fn sent_by_owner(&self, flow: PacketFlow, owner: (Option<u32>, Option<u32>)) -> bool {
        let (Some(inode), Some(pid)) = owner else {
            return false;
        };
        let socket = sockets::udp_socket_at((flow.0, flow.1), (flow.2, flow.3));
        let Some(socket) = socket.filter(|socket| socket.inode == inode) else {
            return false;
        };
        match self.users.as_ref().and_then(|users| users.last(socket.cookie)) {
            Some(user) => user.pid == pid,
            None => !self.refused.contains_key(&(flow, inode.into())),
        }
    }

    /// turn a decision to let a flow through, or to ask about it, into a drop when
    /// `user`, the last to use its socket, is another process than the one it is
    /// attributed to, and one the rules block from there. never loosens a decision
    fn recheck_user(
        &mut self,
        decision: PacketDecision,
        flow: PacketFlow,
        (inode, owner): (u64, u32),
        (user, exe): (SocketUser, Option<String>),
        rules: &Mutex<RuleMap>,
    ) -> PacketDecision {
        if user.pid == owner || matches!(decision, PacketDecision::Verdict(nfq::Verdict::Drop)) {
            return decision;
        }
        // its thread can be called anything, but what it ran was seen the first time
        if exe.is_none() && self.refused_before(flow, inode, rules) {
            return PacketDecision::Verdict(nfq::Verdict::Drop);
        }
        let remote = remote_of(flow, Direction::Outbound);
        let map = rules.lock().unwrap_or_else(|error| error.into_inner());
        let app = match exe {
            Some(exe) => Some(AppId::from_path(&exe).0)
                .filter(|key| map.lookup(Direction::Outbound, key, &remote) == Outcome::Enforce(Enforce::Block)),
            // it was gone before anyone could see what it runs
            None => map.blocked_by_name(&user.name, &remote).cloned(),
        };
        app.map_or(decision, |app| self.refuse(flow, inode, app))
    }

    /// the same where the last to use the socket is not known: from what was
    /// refused before, and the TCP connects reported lately. `remote` is where the
    /// socket itself connects to, None if NAT may have changed it
    fn recheck(
        &mut self,
        decision: PacketDecision,
        flow: PacketFlow,
        (inode, owner): (u64, u32),
        remote: Option<(IpAddr, u16)>,
        rules: &Mutex<RuleMap>,
        cache: &mut PidCache,
    ) -> PacketDecision {
        if matches!(decision, PacketDecision::Verdict(nfq::Verdict::Drop)) {
            return decision;
        }
        if self.refused_before(flow, inode, rules) {
            return PacketDecision::Verdict(nfq::Verdict::Drop);
        }
        if flow.4 != Protocol::Tcp {
            return decision;
        }
        let plain = |(addr, port): (IpAddr, u16)| (addr.to_canonical(), port);
        let mut remote = remote.map(plain);
        let mut others: Vec<(u32, (IpAddr, u16))> = self
            .recent
            .iter()
            .map(|(_, connect)| connect)
            .filter(|connect| connect.pid != owner && (connect.local_port == 0 || connect.local_port == flow.1))
            .filter(|connect| remote.is_none_or(|remote| connect.remote == remote))
            .map(|connect| (connect.pid, connect.remote))
            .collect();
        others.sort_unstable();
        others.dedup();
        for (pid, connected) in others {
            let Some(exe) = cache.resolve(pid) else {
                // it is gone, and its sockets with it
                self.recent.retain(|(_, connect)| connect.pid != pid);
                continue;
            };
            let key = AppId::from_path(&exe).0;
            if !blocks(rules, &key, flow) || !crate::proc::holds_socket(pid, inode) {
                continue;
            }
            remote = remote.or_else(|| {
                let sockets = sockets::dump_for_attribution();
                sockets.iter().find(|socket| u64::from(socket.inode) == inode).map(|socket| plain(socket.remote))
            });
            if remote == Some(connected) {
                return self.refuse(flow, inode, key);
            }
        }
        decision
    }

    /// whether this flow was dropped for an app that the rules still block from there
    fn refused_before(&mut self, flow: PacketFlow, inode: u64, rules: &Mutex<RuleMap>) -> bool {
        match self.refused.get_mut(&(flow, inode)) {
            Some((seen, app)) if blocks(rules, app, flow) => {
                *seen = std::time::Instant::now();
                true
            }
            _ => false,
        }
    }

    fn refuse(&mut self, flow: PacketFlow, inode: u64, app: String) -> PacketDecision {
        let now = std::time::Instant::now();
        self.refused.retain(|_, (seen, _)| now.duration_since(*seen) < std::time::Duration::from_secs(130));
        if self.refused.len() < 512 {
            self.refused.insert((flow, inode), (now, app));
        }
        PacketDecision::Verdict(nfq::Verdict::Drop)
    }
}

fn blocks(rules: &Mutex<RuleMap>, app: &str, flow: PacketFlow) -> bool {
    let map = rules.lock().unwrap_or_else(|error| error.into_inner());
    map.lookup(Direction::Outbound, app, &remote_of(flow, Direction::Outbound)) == Outcome::Enforce(Enforce::Block)
}

/// the process a socket was attributed to
struct SocketOwner {
    exe: String,
    pid: u32,
    inode: u64,
    /// who last used the socket, and the program it runs unless it is gone
    user: Option<(SocketUser, Option<String>)>,
}

/// resolves a packet's local endpoint to the owning executable
struct Resolver {
    cache: PidCache,
    socket_owners: crate::proc::SocketOwners,
    by_local: HashMap<(IpAddr, u16), u32>,
    owners: HashMap<u64, u32>,
    /// the last processes [`Resolver::look_up`] found, newest first: likely to
    /// connect again, and often done with a connection before a snapshot lists it
    connecting: VecDeque<u32>,
    refreshed_at: std::time::Instant,
    cache_cleared_at: std::time::Instant,
    generation: u64,
}

impl Resolver {
    fn new() -> Self {
        let stale = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .unwrap_or_else(std::time::Instant::now);
        Resolver {
            cache: PidCache::new(),
            socket_owners: crate::proc::SocketOwners::new(),
            by_local: HashMap::new(),
            owners: HashMap::new(),
            connecting: VecDeque::new(),
            refreshed_at: stale,
            cache_cleared_at: stale,
            generation: 0,
        }
    }

    fn refresh_if_stale(&mut self, max_age: std::time::Duration) {
        let snapshot = attribution()
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot_fresh = snapshot
            .published_at
            .is_some_and(|published| published.elapsed() < std::time::Duration::from_secs(3));
        if snapshot_fresh && snapshot.generation != self.generation {
            self.by_local.clone_from(&snapshot.by_local);
            self.owners.clone_from(&snapshot.owners);
            self.generation = snapshot.generation;
            self.refreshed_at = std::time::Instant::now();
        }
        drop(snapshot);
        // a pid can be another program by now, whether or not the snapshots go on
        if self.cache_cleared_at.elapsed() >= std::time::Duration::from_secs(30) {
            self.cache.clear();
            self.cache_cleared_at = std::time::Instant::now();
        }
        if snapshot_fresh || self.refreshed_at.elapsed() < max_age {
            return;
        }
        self.read_sockets();
    }

    // force a live sock_diag + inode-owner enumeration, bypassing the published
    // snapshot. a new connection's socket can be younger than the last published
    // snapshot (an app opens a socket and sends on it in the same instant), so
    // attributing a held packet has to be able to look at the sockets that exist
    // right now, not only the ones the monitor saw up to a second ago.
    fn refresh_live(&mut self) {
        self.read_sockets();
    }

    /// the processes behind outbound flows, from the sockets that sent them. an
    /// answer is for its own flow alone and never names the app of another packet
    fn look_up(
        &mut self,
        flows: &[PacketFlow],
        users: Option<&SocketUsers>,
        rules: &Mutex<RuleMap>,
    ) -> Vec<Option<SocketOwner>> {
        self.refresh_if_stale(std::time::Duration::from_secs(1));
        let sockets = sockets::dump_for_flows(flows);
        let (tcp, udp): (Vec<_>, Vec<_>) = sockets.iter().partition(|socket| socket.is_tcp());
        let udp = index_by_local(udp);
        let inodes: Vec<_> = flows
            .iter()
            .map(|&(source, source_port, destination, destination_port, protocol)| {
                let (local, remote) = ((source, source_port), (destination, destination_port));
                match protocol {
                    Protocol::Tcp => tcp.iter().find(|socket| socket.connects(local, remote)).map(|socket| socket.inode),
                    Protocol::Udp => inode_at(&udp, local),
                }
            })
            .map(|inode| inode.map(u64::from))
            .collect();
        // the search below takes milliseconds, and a program may be gone by then
        let users: Vec<_> = inodes
            .iter()
            .map(|inode| {
                let socket = sockets.iter().find(|socket| Some(u64::from(socket.inode)) == *inode)?;
                self.user_of(users?, socket.cookie)
            })
            .collect();
        let mut unowned: HashSet<u64> =
            inodes.iter().flatten().filter(|inode| !self.owners.contains_key(inode)).copied().collect();
        let mut hints: Vec<u32> = self.owners.values().chain(&self.connecting).copied().collect();
        hints.sort_unstable();
        hints.dedup();
        let used = flows.iter().zip(&inodes).zip(&users).filter_map(|((flow, inode), user)| {
            let pid = user.as_ref().map(|(user, _)| user.pid);
            Some((*flow, (*inode).filter(|inode| unowned.contains(inode))?, pid))
        });
        let (sought, holders) = self.likely_holders(used.collect(), &hints, rules);
        // an answer for these remotes alone, so it is not kept for other flows
        let mut passing = crate::proc::find_among(sought.keys().copied().collect(), holders);
        // another program holds it too, and the whole search says which one counts
        passing.retain(|inode, pid| sought[inode] == *pid);
        unowned.retain(|inode| !passing.contains_key(inode));
        let found = crate::proc::find_owners(unowned, hints);
        for &pid in passing.values().chain(found.values()) {
            if !self.connecting.contains(&pid) {
                self.connecting.truncate(31);
                self.connecting.push_front(pid);
            }
        }
        self.owners.extend(found);
        inodes
            .into_iter()
            .zip(users)
            .map(|(inode, user)| {
                let inode = inode?;
                let pid = *passing.get(&inode).or_else(|| self.owners.get(&inode))?;
                Some(SocketOwner { exe: self.cache.resolve(pid)?, pid, inode, user })
            })
            .collect()
    }

    /// the sockets in `used` whose last user is let through, with that user, and the
    /// processes to look for them in: those users, and each one a search of all
    /// `hints` would come to sooner, unless the rules let it through the same way.
    /// naming such a process for the packet or naming the user makes no difference
    fn likely_holders(
        &mut self,
        used: Vec<(PacketFlow, u64, Option<u32>)>,
        hints: &[u32],
        rules: &Mutex<RuleMap>,
    ) -> (HashMap<u64, u32>, Vec<u32>) {
        let apps: Vec<(u32, Option<String>)> =
            hints.iter().map(|&pid| (pid, self.cache.resolve(pid).map(|exe| AppId::from_path(&exe).0))).collect();
        let map = rules.lock().unwrap_or_else(|error| error.into_inner());
        let (mut sought, mut other) = (HashMap::new(), HashSet::new());
        let mut holders = HashSet::new();
        for (flow, inode, user) in used {
            let remote = remote_of(flow, Direction::Outbound);
            let passes = |app: &Option<String>| map.passes(app.as_ref()?, &remote);
            let user = user.and_then(|pid| hints.binary_search(&pid).ok());
            let Some((user, mark)) = user.and_then(|user| Some((user, passes(&apps[user].1)?))) else {
                other.insert(inode);
                continue;
            };
            sought.insert(inode, apps[user].0);
            holders.insert(apps[user].0);
            holders.extend(apps[..user].iter().filter(|(_, app)| passes(app) != Some(mark)).map(|(pid, _)| *pid));
        }
        sought.retain(|inode, _| !other.contains(inode));
        (sought, holders.into_iter().collect())
    }

    fn user_of(&mut self, users: &SocketUsers, cookie: u64) -> Option<(SocketUser, Option<String>)> {
        let user = users.last(cookie)?;
        Some((user, self.cache.resolve(user.pid)))
    }

    /// dump the sockets and look up the owner of each. a packet waits on this,
    /// so an inode no holder was found for before is searched for again too:
    /// it may be the very socket the packet came from. the owners the last
    /// snapshot named are checked first, as they are the likeliest holders.
    fn read_sockets(&mut self) {
        let sockets = sockets::dump_for_attribution();
        let owners = self.socket_owners.refresh(
            sockets.iter().map(|socket| socket.inode as u64),
            std::time::Duration::ZERO,
            self.owners.values().copied(),
        );
        self.owners.clone_from(owners);
        self.by_local = index_by_local(&sockets);
        self.refreshed_at = std::time::Instant::now();
    }

    fn inode_for(&self, local: (IpAddr, u16)) -> Option<u32> {
        inode_at(&self.by_local, local)
    }

    fn cached_exe(&mut self, local: (IpAddr, u16)) -> Option<String> {
        let inode = self.inode_for(local)?;
        let pid = *self.owners.get(&(inode as u64))?;
        self.cache.resolve(pid)
    }

    fn attribution_owner(&self, local: (IpAddr, u16)) -> (Option<u32>, Option<u32>) {
        let inode = self.inode_for(local);
        let pid = inode.and_then(|inode| self.owners.get(&(inode as u64)).copied());
        (inode, pid)
    }
}

#[cfg(test)]
mod packet_tests {
    use super::{
        attribution_timeout_verdict, drained_wait, index_by_local, parse_tuple, pass_gap,
        portless_verdict, publish_attribution, ruleset, table_script, Connects, Enforce, Outcome,
        PacketDecision, PendingConnection, Resolver, RuleMap, Stop, Wfp, QUEUE_IN, QUEUE_OUT,
    };
    use crate::bpf::SocketUser;
    use crate::proc::PidCache;
    use crate::sockets::SockInfo;
    use crate::trace::Connect;
    use iris_core::{AppId, Direction, Endpoint, FirewallMode, PortRange, Protocol, RuleScope};
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    fn endpoint(addr: &str, port: u16, protocol: Protocol) -> Endpoint {
        Endpoint { addr: addr.parse().unwrap(), port, protocol }
    }

    #[test]
    fn scoped_rules_outrank_whole_app_rules_and_lockdown_outranks_both() {
        let mut map = RuleMap::default();
        let key = AppId::from_path("/usr/bin/game").0;
        map.insert(1, key.clone(), Direction::Outbound, RuleScope::default(), Enforce::Allow);
        let telemetry = RuleScope {
            remote: iris_core::Cidr::parse("203.0.113.0/24"),
            ..RuleScope::default()
        };
        map.insert(2, key.clone(), Direction::Outbound, telemetry, Enforce::Block);
        let blocked = endpoint("203.0.113.9", 443, Protocol::Tcp);
        let open = endpoint("198.51.100.1", 443, Protocol::Tcp);
        assert_eq!(map.lookup(Direction::Outbound, &key, &blocked), Outcome::Enforce(Enforce::Block));
        assert_eq!(map.lookup(Direction::Outbound, &key, &open), Outcome::Enforce(Enforce::Allow));
        assert_eq!(map.lookup(Direction::Inbound, &key, &open), Outcome::Undecided);

        map.mode = FirewallMode::Lockdown;
        assert_eq!(map.lookup(Direction::Outbound, &key, &open), Outcome::Enforce(Enforce::Block));
        let local = endpoint("127.0.0.1", 80, Protocol::Tcp);
        assert_eq!(map.lookup(Direction::Outbound, &key, &local), Outcome::Enforce(Enforce::Allow));

        map.mode = FirewallMode::Ask;
        map.remove_id(2);
        assert_eq!(map.lookup(Direction::Outbound, &key, &blocked), Outcome::Enforce(Enforce::Allow));
    }

    #[test]
    fn an_unattributed_flow_fails_closed_unless_notify() {
        assert!(matches!(attribution_timeout_verdict(FirewallMode::Ask), nfq::Verdict::Drop));
        assert!(matches!(attribution_timeout_verdict(FirewallMode::Lockdown), nfq::Verdict::Drop));
        assert!(matches!(attribution_timeout_verdict(FirewallMode::Notify), nfq::Verdict::Accept));
    }

    #[test]
    fn table_script_replaces_the_table_in_one_run() {
        let script = table_script();
        assert!(script.starts_with("table inet iris\ndelete table inet iris\ntable inet iris {"));
        assert!(script.contains(&ruleset()));
    }

    #[test]
    fn trusting_apps_takes_back_the_prompts_nobody_read() {
        let (ask, pending) = mpsc::channel();
        // dropping it would take out the table of an engine running here
        let firewall = std::mem::ManuallyDrop::new(Wfp {
            rules: Arc::default(),
            revision: Arc::default(),
            stop: Arc::new(Stop::new().unwrap()),
            ready_workers: Arc::default(),
            threads: Vec::new(),
            next_id: 1.into(),
            pending: Some(pending),
            hooked: false,
        });
        let remote = endpoint("198.51.100.1", 443, Protocol::Tcp);
        let app = AppId::from_path("/usr/bin/game");
        ask.send(PendingConnection { app: app.clone(), remote: remote.clone(), direction: Direction::Outbound }).unwrap();
        firewall.trust_apps(&["/usr/bin/game".into()]);
        assert!(firewall.pending.as_ref().unwrap().try_recv().is_err());
        assert_eq!(
            firewall.rules.lock().unwrap().lookup(Direction::Outbound, &app.0, &remote),
            Outcome::Enforce(Enforce::Allow)
        );
        // those still held ask again once the revision changes
        assert_eq!(firewall.revision.load(std::sync::atomic::Ordering::Acquire), 1);
    }

    #[test]
    fn loopback_bypasses_both_verdict_queues() {
        let rules = ruleset();
        let output_bypass = rules.find("oifname \"lo\" accept").unwrap();
        let output_queue = rules.find(&format!("queue num {QUEUE_OUT}")).unwrap();
        let input_bypass = rules.find("iifname \"lo\" accept").unwrap();
        let input_queue = rules.find(&format!("queue num {QUEUE_IN}")).unwrap();

        assert!(output_bypass < output_queue);
        assert!(input_bypass < input_queue);
    }

    #[test]
    fn parses_ports_after_an_ipv6_extension_header() {
        let mut packet = vec![0u8; 52];
        packet[0] = 0x60;
        packet[6] = 0;
        packet[40] = libc::IPPROTO_TCP as u8;
        packet[41] = 0;
        packet[48..50].copy_from_slice(&1234u16.to_be_bytes());
        packet[50..52].copy_from_slice(&443u16.to_be_bytes());
        let (_, source, _, destination, protocol) = parse_tuple(&packet).unwrap();
        assert_eq!((source, destination), (1234, 443));
        assert_eq!(protocol, Protocol::Tcp);
    }

    #[test]
    fn packets_without_ports_follow_the_mode() {
        use FirewallMode::{Ask, Lockdown, Notify};
        let v4 = |protocol: u8| {
            let mut packet = [0u8; 28];
            packet[0] = 0x45;
            packet[9] = protocol;
            packet
        };
        let v6 = |kind: u8| {
            // behind a hop-by-hop header, as multicast listener reports are sent
            let mut packet = [0u8; 56];
            packet[0] = 0x60;
            packet[40] = 58;
            packet[48] = kind;
            packet
        };
        let accepts = |mode, packet: &[u8]| {
            assert!(parse_tuple(packet).is_none());
            portless_verdict(mode, packet) == nfq::Verdict::Accept
        };
        for protocol in [1, 2, 33, 47, 50, 132, 136] {
            assert!(accepts(Notify, &v4(protocol)));
            assert!(!accepts(Lockdown, &v4(protocol)), "{protocol}");
        }
        for (protocol, asks_no_one) in [(1, true), (2, true), (47, true), (50, true), (33, false), (132, false), (136, false)] {
            assert_eq!(accepts(Ask, &v4(protocol)), asks_no_one, "{protocol}");
        }
        assert!(accepts(Lockdown, &v6(135)), "neighbor discovery");
        assert!(!accepts(Lockdown, &v6(128)), "ping");
        assert!(accepts(Ask, &v6(128)));
        // cut short, or a later fragment
        assert!(!accepts(Ask, &[0x45; 4]));
        assert!(!accepts(Ask, &[]));
        let mut fragment = v4(17);
        fragment[7] = 1;
        assert!(!accepts(Ask, &fragment));
    }

    #[test]
    fn passes_over_waiting_packets_leave_time_for_verdicts() {
        use std::time::Duration;
        assert_eq!(pass_gap(Duration::from_millis(1)), Duration::from_millis(25));
        assert_eq!(pass_gap(Duration::from_millis(40)), Duration::from_millis(120));
    }

    #[test]
    fn a_settled_packet_is_answered_before_the_queue_is_waited_on() {
        use std::time::Duration;
        let recheck = Some(Duration::from_millis(25));
        assert_eq!(drained_wait(true, None, false), Some(Duration::ZERO));
        assert_eq!(drained_wait(true, Some(Duration::from_millis(9)), true), Some(Duration::ZERO));
        assert_eq!(drained_wait(false, Some(Duration::ZERO), true), Some(Duration::from_millis(1)));
        assert_eq!(drained_wait(false, Some(Duration::from_secs(1)), true), recheck);
        assert_eq!(drained_wait(false, None, true), recheck);
        assert_eq!(drained_wait(false, None, false), None);
    }

    #[test]
    fn rejects_noninitial_ipv4_fragments() {
        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet[9] = libc::IPPROTO_TCP as u8;
        assert!(parse_tuple(&packet).is_none());
    }

    #[test]
    fn resolver_consumes_the_accounting_snapshot() {
        let local = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41_337);
        let inode = 987_654;
        let pid = std::process::id();
        let owners = HashMap::from([(inode as u64, pid)]);
        publish_attribution(
            &owners,
            &[SockInfo {
                protocol: Protocol::Tcp,
                state: 1,
                local,
                remote: (IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                uid: 0,
                inode,
                interface: 0,
                cookie: 1,
                bytes: None,
            }],
        );

        let mut resolver = Resolver::new();
        resolver.refresh_if_stale(Duration::from_secs(1));
        let expected = std::fs::read_link(format!("/proc/{pid}/exe"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            resolver.cached_exe(local).as_deref(),
            Some(expected.as_str())
        );

        // a process that became another program loses the old name, though the
        // snapshots are still fresh
        let mut child = std::process::Command::new("sh")
            .args(["-c", "read _; exec sleep 60"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        resolver.owners.insert(inode as u64, child.id());
        let shell = resolver.cached_exe(local);
        drop(child.stdin.take());
        let started = std::time::Instant::now();
        while crate::proc::image_path_of(child.id()) == shell && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let program = crate::proc::image_path_of(child.id());
        resolver.cache_cleared_at -= Duration::from_secs(30);
        resolver.refresh_if_stale(Duration::from_secs(1));
        let named = resolver.cached_exe(local);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(shell.is_some() && program.is_some() && program != shell);
        assert_eq!(named, program);
    }

    #[test]
    fn resolver_attributes_a_live_socket_before_the_next_monitor_tick() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let (ready, local) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let client = thread::spawn(move || {
            let socket = std::net::TcpStream::connect(endpoint).unwrap();
            ready.send(socket.local_addr().unwrap()).unwrap();
            wait.recv().unwrap();
        });
        let _server = listener.accept().unwrap().0;
        let local = local.recv().unwrap();

        let mut resolver = Resolver::new();
        resolver.refresh_live();
        let expected = std::fs::read_link(format!("/proc/{}/exe", std::process::id()))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            resolver.cached_exe((local.ip(), local.port())).as_deref(),
            Some(expected.as_str())
        );

        release.send(()).unwrap();
        client.join().unwrap();
    }

    #[test]
    fn a_new_flow_is_named_by_the_socket_that_sent_it() {
        let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let listener = std::net::TcpListener::bind((v4, 0)).unwrap();
        let remote = listener.local_addr().unwrap();
        let plain = std::net::TcpStream::connect(remote).unwrap();
        let udp = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let udp_flow = |port: u16| (v4, port, v4, 53, Protocol::Udp);
        let (tcp_port, udp_port) = (plain.local_addr().unwrap().port(), udp.local_addr().unwrap().port());

        let mut resolver = Resolver::new();
        let apps = resolver.look_up(&[
            (v4, tcp_port, v4, remote.port(), Protocol::Tcp),
            udp_flow(udp_port),
            // the listener is on this port, but it opened no connection
            (v4, remote.port(), v4, 9, Protocol::Tcp),
            // the port of a connection to somewhere else, as a NAT rule leaves it
            (v4, tcp_port, v4, 9, Protocol::Tcp),
            // the ports are taken, by sockets of the other protocol
            udp_flow(remote.port()),
            (v4, udp_port, v4, remote.port(), Protocol::Tcp),
        ], None, &Mutex::default());
        let this = std::fs::read_link("/proc/self/exe").unwrap().to_string_lossy().into_owned();
        let named: Vec<bool> = apps.iter().map(|app| app.as_ref().is_some_and(|app| app.exe == this)).collect();
        assert_eq!(named, [true, true, false, false, false, false]);
        assert_eq!(apps.iter().flatten().count(), 2);
    }

    #[test]
    fn a_process_is_only_left_out_of_a_search_when_it_would_change_nothing() {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::fs::MetadataExt;
        use std::process::{Command, Stdio};
        let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let socket = std::net::UdpSocket::bind((v4, 0)).unwrap();
        let inode = std::fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd())).unwrap().ino();
        let shared = || Stdio::from(OwnedFd::from(socket.try_clone().unwrap()));
        let mut children = [
            Command::new("sleep").arg("60").stdin(shared()).spawn().unwrap(),
            Command::new("tail").args(["-f", "/dev/null"]).stdin(shared()).spawn().unwrap(),
        ];
        let program = |pid| AppId::from_path(&crate::proc::image_path_of(pid).unwrap()).0;
        let this = program(std::process::id());
        let started = std::time::Instant::now();
        while children.iter().any(|child| program(child.id()) == this) {
            assert!(started.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(5));
        }
        let mut hints = children.each_ref().map(|child| child.id());
        hints.sort_unstable();
        let [(before, before_app), (user, user_app)] = hints.map(|pid| (pid, program(pid)));
        let flow = (v4, 40000, v4, 443, Protocol::Udp);
        let holders = |user: u32, set: &dyn Fn(&mut RuleMap)| {
            let rules = Mutex::new(RuleMap::default());
            set(&mut rules.lock().unwrap());
            let (sought, mut holders) = Resolver::new().likely_holders(vec![(flow, inode, Some(user))], &hints, &rules);
            holders.sort_unstable();
            let found = crate::proc::find_among(sought.into_keys().collect(), holders.clone()).get(&inode).copied();
            (holders, found)
        };
        let rule = |map: &mut RuleMap, id, app: &String, action| {
            map.insert(id, app.clone(), Direction::Outbound, RuleScope::default(), action);
        };
        let allow_both = |map: &mut RuleMap| {
            rule(map, 1, &before_app, Enforce::Allow);
            rule(map, 2, &user_app, Enforce::Allow);
        };
        let both = (vec![before, user], Some(before));

        assert_eq!(holders(user, &allow_both), (vec![user], Some(user)));
        assert_eq!(holders(user, &|map| map.mode = FirewallMode::Notify), (vec![user], Some(user)));
        assert_eq!(holders(user, &|map| rule(map, 2, &user_app, Enforce::Allow)), both, "the first one asks");
        assert_eq!(
            holders(user, &|map| {
                allow_both(map);
                let scope = RuleScope { protocol: Some(Protocol::Udp), ..RuleScope::default() };
                map.insert(3, before_app.clone(), Direction::Outbound, scope, Enforce::Block);
            }),
            both,
            "the first one is blocked from there"
        );
        assert_eq!(
            holders(user, &|map| {
                allow_both(map);
                map.marks.insert(before_app.clone(), 7);
            }),
            both,
            "the first one has a speed limit"
        );
        // the whole search is for a user that is stopped or asks, or that is not among the first
        let none = (vec![], None);
        assert_eq!(holders(user, &|_| ()), none);
        assert_eq!(holders(user, &|map| rule(map, 2, &user_app, Enforce::Block)), none);
        assert_eq!(holders(std::process::id(), &|map| rule(map, 3, &this, Enforce::Allow)), none);
        for child in &mut children {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn a_socket_a_blocked_program_connects_is_refused_whoever_it_is_attributed_to() {
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::fs::MetadataExt;
        use std::process::{Command, Stdio};
        let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let listener = std::net::TcpListener::bind((v4, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = std::net::TcpStream::connect((v4, port)).unwrap();
        let inode = std::fs::metadata(format!("/proc/self/fd/{}", shared.as_raw_fd())).unwrap().ino();
        let flow = |to: u16| (v4, shared.local_addr().unwrap().port(), v4, to, Protocol::Tcp);
        let sleep = |stdin: Stdio| Command::new("sleep").arg("60").stdin(stdin).spawn().unwrap();
        let mut holder = sleep(OwnedFd::from(shared.try_clone().unwrap()).into());
        let mut bystander = sleep(Stdio::null());
        let program = |pid| AppId::from_path(&crate::proc::image_path_of(pid).unwrap()).0;
        let this = program(std::process::id());
        let started = std::time::Instant::now();
        while [holder.id(), bystander.id()].iter().any(|&pid| program(pid) == this) {
            assert!(started.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(5));
        }
        let (rules, key) = (Mutex::new(RuleMap::default()), program(holder.id()));
        let block = |block: bool| match block {
            true => rules.lock().unwrap().insert(1, key.clone(), Direction::Outbound, RuleScope::default(), Enforce::Block),
            false => rules.lock().unwrap().remove_id(1),
        };
        let connect = |pid, local_port, to| Connect { socket: 1, pid, local_port, remote: (v4, to) };
        let (accept, drop) = (|| PacketDecision::Verdict(nfq::Verdict::Accept), nfq::Verdict::Drop);
        let recheck = |connects: &mut Connects, to, remote| {
            let decision = connects.recheck(accept(), flow(to), (inode, std::process::id()), remote, &rules, &mut PidCache::new());
            matches!(decision, PacketDecision::Verdict(verdict) if verdict == drop)
        };
        let refused = |connect, to, remote| {
            let recent = [(std::time::Instant::now(), connect)].into();
            recheck(&mut Connects { recent, ..Connects::default() }, to, remote)
        };
        let direct = Some((v4, port));

        assert!(!refused(connect(holder.id(), 0, port), port, direct), "no rule for it");
        block(true);
        assert!(refused(connect(holder.id(), 0, port), port, direct));
        assert!(refused(connect(holder.id(), flow(port).1, port), port, direct), "bound before it connected");
        assert!(refused(connect(holder.id(), 0, port), 9, None), "a NAT rule changed the packet's address");
        assert!(!refused(connect(holder.id(), 0, 9), port, direct), "connected another socket");
        assert!(!refused(connect(holder.id(), 0, 9), 9, None), "connected another socket");
        assert!(!refused(connect(holder.id(), 9, port), port, direct), "bound another socket");
        assert!(!refused(connect(bystander.id(), 0, port), port, direct), "does not have the socket");
        assert!(!refused(connect(std::process::id(), 0, port), port, direct), "its owner connected it");
        assert!(!recheck(&mut Connects::default(), port, direct), "holding it is not connecting it");

        // the packet comes again after the program that connected is gone
        let recent = [(std::time::Instant::now(), connect(holder.id(), 0, port))].into();
        let mut connects = Connects { recent, ..Connects::default() };
        assert!(recheck(&mut connects, port, direct));
        for child in [&mut holder, &mut bystander] {
            child.kill().unwrap();
            child.wait().unwrap();
        }
        assert!(recheck(&mut connects, port, direct));
        assert!(!recheck(&mut connects, 9, Some((v4, 9))));
        block(false);
        assert!(!recheck(&mut connects, port, direct));
    }

    #[test]
    fn a_socket_a_blocked_program_used_is_refused_also_once_that_is_gone() {
        let rules = Mutex::new(RuleMap::default());
        for (id, app, action) in [(1, "/usr/bin/a-blocked-program", Enforce::Block), (2, "/usr/bin/allowed", Enforce::Allow)] {
            rules.lock().unwrap().insert(id, app.into(), Direction::Outbound, RuleScope::default(), action);
        }
        let scope = RuleScope { ports: Some(PortRange { start: 443, end: 443 }), ..RuleScope::default() };
        rules.lock().unwrap().insert(3, "/usr/bin/no-web".into(), Direction::Outbound, scope, Enforce::Block);
        let refused = |pid, exe: Option<&str>, called: &str, port| {
            let flow = (IpAddr::from([10, 0, 0, 1]), 40000, IpAddr::from([10, 0, 0, 2]), port, Protocol::Udp);
            let mut name = [0; 16];
            name[..called.len()].copy_from_slice(called.as_bytes());
            let user = (SocketUser { pid, name }, exe.map(str::to_owned));
            let mut connects = Connects::default();
            let accept = || PacketDecision::Verdict(nfq::Verdict::Accept);
            let first = connects.recheck_user(accept(), flow, (1, 7), user, &rules);
            let renamed = (SocketUser { pid, name: *b"a worker thread\0" }, None);
            let gone = connects.recheck_user(accept(), flow, (1, 7), renamed, &rules);
            let again = connects.recheck(accept(), flow, (1, 7), None, &rules, &mut PidCache::new());
            let refused = [first, gone, again].map(|decision| matches!(decision, PacketDecision::Verdict(nfq::Verdict::Drop)));
            assert_eq!(refused, [refused[0]; 3], "the same packet again, once its user is gone or nobody knows it");
            refused[0]
        };
        assert!(refused(8, Some("/usr/bin/a-blocked-program"), "a thread", 443));
        assert!(!refused(7, Some("/usr/bin/a-blocked-program"), "a-blocked-progr", 443), "its owner used it");
        assert!(!refused(8, Some("/usr/bin/allowed"), "a-blocked-progr", 443));
        assert!(refused(8, None, "a-blocked-progr", 443));
        assert!(refused(8, None, "no-web", 443));
        assert!(!refused(8, None, "no-web", 53));
        for called in ["allowed", "unknown", "a-blocked", ""] {
            assert!(!refused(8, None, called, 443), "{called}");
        }
    }

    #[test]
    fn a_listed_udp_socket_stands_for_its_owner_until_another_uses_it() {
        let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let peer = std::net::UdpSocket::bind((v4, 0)).unwrap();
        let to = peer.local_addr().unwrap();
        // a host without IPv6 still checks the IPv4 half
        let wildcards = [Ipv4Addr::UNSPECIFIED.into(), IpAddr::from([0u8; 16])];
        for udp in wildcards.into_iter().filter_map(|addr| std::net::UdpSocket::bind((addr, 0)).ok()) {
            let port = udp.local_addr().unwrap().port();
            let mapped = |to: std::net::SocketAddr| match udp.local_addr().unwrap() {
                std::net::SocketAddr::V4(_) => to,
                std::net::SocketAddr::V6(_) => (Ipv4Addr::LOCALHOST.to_ipv6_mapped(), to.port()).into(),
            };
            let mut resolver = Resolver::new();
            resolver.refresh_live();
            let owner = resolver.attribution_owner((v4, port));
            assert_eq!(owner.1, Some(std::process::id()));
            let flow = (v4, port, v4, to.port(), Protocol::Udp);
            let mut connects = Connects { users: crate::bpf::SocketUsers::open().ok(), ..Connects::default() };
            assert!(connects.sent_by_owner(flow, owner));
            let since = resolver.attribution_owner((v4, to.port()));
            assert!(!connects.sent_by_owner(flow, since), "another socket has the port by now");
            assert!(!connects.sent_by_owner(flow, (None, None)));

            udp.send_to(b"x", mapped(to)).unwrap();
            assert!(connects.sent_by_owner(flow, owner));
            // SAFETY: the child only makes system calls before it ends
            let child = unsafe { libc::fork() };
            if child == 0 {
                let sent = udp.send_to(b"x", mapped(to));
                unsafe { libc::_exit(sent.is_err().into()) };
            }
            let mut status = 0;
            assert_eq!((unsafe { libc::waitpid(child, &mut status, 0) }, status), (child, 0));
            // only root can have the kernel tell
            assert_eq!(connects.sent_by_owner(flow, owner), connects.users.is_none());

            connects.users = None;
            connects.refuse(flow, owner.0.unwrap().into(), "/usr/bin/blocked".into());
            assert!(!connects.sent_by_owner(flow, owner), "sent again after it was refused");
        }
    }

    #[test]
    fn mapped_and_wildcard_v6_sockets_attribute_ipv4_packets() {
        let socket = |local: (IpAddr, u16), inode: u32| SockInfo {
            protocol: Protocol::Tcp,
            state: 1,
            local,
            remote: (IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            uid: 0,
            inode,
            interface: 0,
            cookie: 1,
            bytes: None,
        };
        let sockets = [
            socket(("::ffff:192.0.2.10".parse().unwrap(), 5000), 11),
            socket((IpAddr::from([0u8; 16]), 6000), 12),
        ];
        assert!(sockets[0].connects(("192.0.2.10".parse().unwrap(), 5000), (Ipv4Addr::LOCALHOST.into(), 443)));
        assert!(!sockets[0].connects(("192.0.2.10".parse().unwrap(), 5000), (Ipv4Addr::LOCALHOST.into(), 80)));
        let mut resolver = Resolver::new();
        resolver.by_local = index_by_local(&sockets);
        assert_eq!(resolver.inode_for(("192.0.2.10".parse().unwrap(), 5000)), Some(11));
        assert_eq!(resolver.inode_for(("192.0.2.99".parse().unwrap(), 6000)), Some(12));
        assert_eq!(resolver.inode_for(("2001:db8::1".parse().unwrap(), 5000)), None);
    }

    #[test]
    fn an_idle_verdict_wait_ends_on_a_packet_or_a_stop() {
        use std::os::unix::net::UnixDatagram;
        use std::time::Instant;
        let stop = Arc::new(Stop::new().unwrap());
        let (queue, peer) = UnixDatagram::pair().unwrap();

        let started = Instant::now();
        stop.wait_readable(&queue, std::iter::empty(), Some(Duration::from_millis(20)));
        assert!(started.elapsed() >= Duration::from_millis(20));

        peer.send(b"packet").unwrap();
        let started = Instant::now();
        stop.wait_readable(&queue, std::iter::empty(), None);
        assert!(started.elapsed() < Duration::from_secs(5));
        queue.recv(&mut [0; 16]).unwrap();

        let waiter = {
            let stop = stop.clone();
            thread::spawn(move || {
                stop.wait_readable(&queue, std::iter::empty(), None);
                stop.requested()
            })
        };
        thread::sleep(Duration::from_millis(20));
        stop.request();
        assert!(waiter.join().unwrap());
        // a stop stays signalled for every later wait
        let (queue, _peer) = UnixDatagram::pair().unwrap();
        stop.wait_readable(&queue, std::iter::empty(), None);
    }
}
