//! the Linux byte monitor, the counterpart to the Windows ETW monitor. it fills
//! the shared aggregator with per-process throughput and captures the DNS names
//! processes resolve, from two background threads, accounting and a network
//! event thread that waits on the other sources in one poll:
//!
//! - accounting polls sock_diag once a second and diffs each TCP socket's
//!   tcp_info byte counters, attributing the delta to the owning pid. between
//!   full dumps it looks up only the sockets it knows and the flows the TCP
//!   state tracepoint queued since the last poll (see [`sockets::Sampler`]);
//!   UDP bytes come from conntrack where it is available. this feeds the
//!   identical [`Aggregator`], so the service is unchanged
//! - a sock_diag destroy subscription records the final counter delta when an
//!   observed TCP socket closes between accounting snapshots
//! - a perf tracepoint records the process and tuple for connections whose full
//!   lifetime falls between snapshots, so the destroy record remains attributable
//! - the DNS sniffer reads DNS responses off a packet socket and records each
//!   answered address under the host name that produced it.

use crate::adapters::AdapterMap;
use crate::ct;
use crate::dns::{self, DnsMap};
use crate::proc::{self, PidCache};
use crate::sockets::{self, SockInfo};
use crate::trace::{
    reopen, DatagramBytes, DatagramListener, FlowKey, FlowListener, FlowOwner, OwnerListener,
    Resumed,
};
use iris_core::{AdapterKind, Aggregator, Direction, Endpoint, Protocol};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct Monitor {
    stop: Arc<AtomicBool>,
    // wakes threads that block until an event arrives, so a stop never waits
    wake: Option<Arc<OwnedFd>>,
    threads: Vec<JoinHandle<()>>,
    cache: Arc<Mutex<PidCache>>,
    adapters: Arc<AdapterMap>,
    recent_flows: Arc<Mutex<Vec<RecentFlow>>>,
}

#[derive(Clone)]
pub struct RecentFlow {
    pub path: String,
    pub remote: Endpoint,
    pub direction: Direction,
}

#[derive(Clone)]
struct AccountingShared {
    cache: Arc<Mutex<PidCache>>,
    adapters: Arc<AdapterMap>,
    recent_flows: Arc<Mutex<Vec<RecentFlow>>>,
}

impl Monitor {
    pub fn start(agg: Arc<Mutex<Aggregator>>, dns_map: DnsMap) -> anyhow::Result<Monitor> {
        let stop = Arc::new(AtomicBool::new(false));
        let wake = stop_eventfd()
            .inspect_err(|error| tracing::warn!("network events fall back to polling: {error}"))
            .ok()
            .map(Arc::new);
        let cache = Arc::new(Mutex::new(PidCache::new()));
        let adapters = Arc::new(AdapterMap::new());
        let recent_flows = Arc::new(Mutex::new(Vec::new()));
        let shared = AccountingShared {
            cache: cache.clone(),
            adapters: adapters.clone(),
            recent_flows: recent_flows.clone(),
        };
        ct::enable_acct();

        let mut threads = Vec::new();
        let (tcp_tx, tcp_rx) = std::sync::mpsc::channel();

        let close_listener = sockets::DestroyListener::open()
            .inspect_err(|error| tracing::warn!("TCP close accounting unavailable: {error}"))
            .ok();
        let owner_listener = OwnerListener::open()
            .inspect_err(|error| tracing::warn!("short TCP attribution unavailable: {error}"))
            .ok();
        let flow_listener = FlowListener::open()
            .inspect_err(|error| tracing::warn!("TCP flow reports unavailable: {error}"))
            .ok();
        let datagram_listener = DatagramListener::open()
            .inspect_err(|error| tracing::warn!("event-backed UDP accounting unavailable: {error}"))
            .ok();
        // the DNS sniffer needs a packet socket (CAP_NET_RAW); if it cannot open
        // one the connection view still works on raw addresses, so this is a warn
        let dns = DnsSniffer::open(dns_map.clone())
            .inspect_err(|error| tracing::warn!("DNS name capture unavailable: {error}"))
            .ok();
        let udp_events_active = Arc::new(AtomicBool::new(datagram_listener.is_some()));
        let sources = EventSources {
            owners: owner_listener,
            closes: close_listener,
            datagrams: datagram_listener,
            dns,
        };
        if sources.dns.is_some() {
            tracing::info!("DNS name capture running");
        }
        if sources.any() {
            let stop = stop.clone();
            let wake = wake.clone();
            let udp_events_active = udp_events_active.clone();
            threads.push(
                std::thread::Builder::new()
                    .name("iris-net-events".into())
                    .spawn(move || {
                        network_event_loop(stop, wake, sources, udp_events_active, tcp_tx)
                    })?,
            );
        }

        let acct = {
            let stop = stop.clone();
            let snapshots = dns_map;
            let udp_events_active = udp_events_active.clone();
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("iris-acct".into())
                .spawn(move || {
                    accounting_loop(
                        stop,
                        agg,
                        shared,
                        snapshots,
                        tcp_rx,
                        udp_events_active,
                        flow_listener,
                    )
                })?
        };
        threads.push(acct);

        tracing::info!("byte monitor running");
        Ok(Monitor {
            stop,
            wake,
            threads,
            cache,
            adapters,
            recent_flows,
        })
    }

    /// clear the pid->path cache; called periodically to bound pid-reuse staleness
    pub fn clear_cache(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    /// rebuild the address-to-adapter table on a slow cadence
    pub fn refresh_adapters(&self) {
        self.adapters.refresh();
    }

    pub fn take_recent_flows(&self) -> Vec<RecentFlow> {
        self.recent_flows
            .lock()
            .map(|mut flows| std::mem::take(&mut *flows))
            .unwrap_or_default()
    }

    pub fn stop(mut self) {
        self.request_stop();
        for t in std::mem::take(&mut self.threads) {
            let _ = t.join();
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.request_stop();
    }
}

impl Monitor {
    fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(wake) = &self.wake {
            let one = 1u64;
            // SAFETY: writes 8 bytes from a live u64 to an eventfd this monitor
            // owns. the counter stays readable, so every waiting thread wakes
            unsafe { libc::write(wake.as_raw_fd(), (&one as *const u64).cast(), 8) };
        }
    }
}

fn stop_eventfd() -> std::io::Result<OwnedFd> {
    // SAFETY: eventfd takes no pointers; a valid fd is owned from here on
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by eventfd and nothing else owns it
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// per-socket byte baseline kept between polls, so a socket's cumulative
/// tcp_info counters become per-window deltas. keyed by the socket cookie.
#[derive(Default, Clone, Copy)]
struct Baseline {
    sent: u64,
    recv: u64,
    missed: u8,
}

fn accounting_loop(
    stop: Arc<AtomicBool>,
    agg: Arc<Mutex<Aggregator>>,
    shared: AccountingShared,
    snapshots: DnsMap,
    network_events: std::sync::mpsc::Receiver<NetworkEvent>,
    udp_events_active: Arc<AtomicBool>,
    mut flow_listener: Option<FlowListener>,
) {
    let AccountingShared {
        cache,
        adapters,
        recent_flows,
    } = shared;
    let mut tcp_seen: HashMap<u64, Baseline> = HashMap::new();
    let mut tcp_owners: HashMap<u64, TcpOwner> = HashMap::new();
    let mut flow_owners: HashMap<FlowKey, (TcpOwner, std::time::Instant)> = HashMap::new();
    let mut pending_closed: HashMap<FlowKey, (SockInfo, std::time::Instant)> = HashMap::new();
    let mut udp_seen: HashMap<UdpKey, Baseline> = HashMap::new();
    let mut primed = false;
    let mut udp_event_was_active = udp_events_active.load(Ordering::Relaxed);
    let mut socket_owners = proc::SocketOwners::new();
    let mut sampler = sockets::Sampler::new();
    let mut opened = HashSet::new();
    let mut flows = Vec::new();
    // a burst's leftovers go on being freed for a while after its tables
    // shrink, so one more trim follows a minute after the last
    const SETTLE: Duration = Duration::from_secs(60);
    let mut settle_trim = None;
    let resumed = Resumed::open().ok();

    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_secs(1));
        let events: Vec<NetworkEvent> = network_events.try_iter().collect();
        if flow_listener.as_ref().is_some_and(FlowListener::failed) {
            tracing::warn!("TCP flow reports stopped: their tracepoint failed");
            flow_listener = None;
        }
        let mut flows_complete = flow_listener
            .as_mut()
            .is_some_and(|listener| listener.drain(&mut flows));
        if resumed.as_ref().is_some_and(Resumed::take) {
            reopen(&mut flow_listener, FlowListener::open);
            flows_complete = false;
        }
        opened.clear();
        let mut connecting = Vec::new();
        for flow in flows.drain(..) {
            if flow.local.1 == 0 {
                connecting.push(flow.remote);
            } else {
                opened.insert((flow.local, flow.remote));
            }
        }
        // a connect is reported before its local port is chosen, so it can
        // only be looked up once a later change names the port. one still
        // waiting for that, such as a connection held for a prompt, takes a
        // full dump to find, as it would show in a full dump
        let unnamed_connect = connecting
            .iter()
            .any(|remote| !opened.iter().any(|(_, flow_remote)| flow_remote == remote));
        let full = unnamed_connect || !flows_complete;
        // sample first, so every socket listed already has its fd and the
        // owner lookup only has to find the ones it has not seen before
        let mut socks = sampler.sample(opened.iter().copied(), full);
        let owners = socket_owners.refresh(
            socks.iter().map(|socket| socket.inode as u64),
            proc::UNOWNED_RETRY,
            [],
        );
        crate::fw::publish_attribution(owners, &socks);
        socks.retain(|socket| !socket.is_listener());
        dns::record_sockets(&snapshots, &socks, owners);

        for event in events {
            match event {
                NetworkEvent::Owner(owner) => {
                    let path = resolve_path(&cache, owner.pid).unwrap_or(owner.path);
                    flow_owners.insert(
                        owner.key,
                        (
                            TcpOwner {
                                pid: owner.pid,
                                path,
                                kind: adapters.kind_for(owner.key.local.0, owner.key.remote.0),
                            },
                            std::time::Instant::now(),
                        ),
                    );
                }
                NetworkEvent::Closed(socket) => {
                    let owner = closed_owner(&socket, &tcp_seen, &tcp_owners, &flow_owners);
                    let remote = socket.remote;
                    if !account_closed_tcp(&socket, &tcp_seen, &tcp_owners, &flow_owners, &agg) {
                        pending_closed.insert(
                            FlowKey {
                                local: socket.local,
                                remote: socket.remote,
                            },
                            (socket, std::time::Instant::now()),
                        );
                    } else if let Some(owner) = owner {
                        record_recent_flow(&recent_flows, &owner.path, remote);
                    }
                }
                NetworkEvent::Datagram(bytes) => {
                    if bytes.sent != 0 || bytes.recv != 0 {
                        let path = resolve_path(&cache, bytes.pid).unwrap_or(bytes.path);
                        agg.lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .record(
                                bytes.pid,
                                &path,
                                None,
                                AdapterKind::Other,
                                bytes.sent,
                                bytes.recv,
                            );
                    }
                }
            }
        }
        pending_closed.retain(|_, (socket, queued)| {
            let owner = closed_owner(socket, &tcp_seen, &tcp_owners, &flow_owners);
            if account_closed_tcp(socket, &tcp_seen, &tcp_owners, &flow_owners, &agg) {
                if let Some(owner) = owner {
                    record_recent_flow(&recent_flows, &owner.path, socket.remote);
                }
                false
            } else {
                queued.elapsed() < Duration::from_secs(5)
            }
        });
        flow_owners.retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(30));
        account_tcp(
            &socks,
            owners,
            &mut tcp_seen,
            &agg,
            &cache,
            &adapters,
            primed,
        );
        tcp_owners.retain(|cookie, _| tcp_seen.contains_key(cookie));
        tcp_owners.extend(tcp_owner_map(&socks, owners, &cache, &adapters));
        let event_accounted_udp = udp_events_active.load(Ordering::Relaxed);
        if !event_accounted_udp {
            account_udp(
                &socks,
                owners,
                &mut udp_seen,
                &agg,
                &cache,
                &adapters,
                primed && !udp_event_was_active,
            );
        }
        udp_event_was_active = event_accounted_udp;
        primed = true;

        let shrunk = [
            release_spare(&mut flow_owners),
            release_spare(&mut tcp_owners),
            release_spare(&mut pending_closed),
            sampler.release_spare(),
            socket_owners.release_spare(),
        ];
        if shrunk.contains(&true) {
            return_free_heap();
            settle_trim = Some(std::time::Instant::now() + SETTLE);
        } else if settle_trim.is_some_and(|at| at <= std::time::Instant::now()) {
            settle_trim = None;
            return_free_heap();
        }
    }
}

/// a collection that keeps its high-water capacity until told otherwise
pub(crate) trait Spare {
    fn capacity(&self) -> usize;
    fn len(&self) -> usize;
    fn shrink_to(&mut self, capacity: usize);
}

impl<K: Eq + Hash, V> Spare for HashMap<K, V> {
    fn capacity(&self) -> usize {
        HashMap::capacity(self)
    }
    fn len(&self) -> usize {
        HashMap::len(self)
    }
    fn shrink_to(&mut self, capacity: usize) {
        HashMap::shrink_to(self, capacity);
    }
}

impl<T> Spare for Vec<T> {
    fn capacity(&self) -> usize {
        Vec::capacity(self)
    }
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn shrink_to(&mut self, capacity: usize) {
        Vec::shrink_to(self, capacity);
    }
}

/// shrinks a collection a burst of connections grew once it holds under a
/// quarter of its room, to twice what it holds, so a steady load keeps its
/// size and only the tail of a burst shrinks it, a few times at most. true
/// when it shrank
pub(crate) fn release_spare(collection: &mut impl Spare) -> bool {
    const KEEP: usize = 256;
    let (capacity, len) = (collection.capacity(), collection.len());
    if capacity <= KEEP || capacity / 4 <= len {
        return false;
    }
    collection.shrink_to(len * 2);
    true
}

/// hands the heap pages freed since the last call back to the kernel. glibc
/// returns only free memory at the top of the heap on its own, so after a
/// burst the pages under its last live block stay resident
fn return_free_heap() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim takes no pointers and only releases free pages
    // under the allocator's own lock
    unsafe {
        libc::malloc_trim(0);
    }
}

#[derive(Clone)]
struct TcpOwner {
    pid: u32,
    path: String,
    kind: iris_core::AdapterKind,
}

fn tcp_owner_map(
    socks: &[SockInfo],
    owners: &HashMap<u64, u32>,
    cache: &Mutex<PidCache>,
    adapters: &AdapterMap,
) -> HashMap<u64, TcpOwner> {
    let mut tracked = HashMap::new();
    for socket in socks.iter().filter(|socket| socket.is_tcp()) {
        let Some(&pid) = owners.get(&(socket.inode as u64)) else {
            continue;
        };
        let Some(path) = resolve_path(cache, pid) else {
            continue;
        };
        tracked.insert(
            socket.cookie,
            TcpOwner {
                pid,
                path,
                kind: adapters.kind_for(socket.local.0, socket.remote.0),
            },
        );
    }
    tracked
}

fn closed_owner(
    socket: &SockInfo,
    seen: &HashMap<u64, Baseline>,
    owners: &HashMap<u64, TcpOwner>,
    flow_owners: &HashMap<FlowKey, (TcpOwner, std::time::Instant)>,
) -> Option<TcpOwner> {
    if seen.contains_key(&socket.cookie) {
        return owners.get(&socket.cookie).cloned();
    }
    flow_owners
        .get(&FlowKey {
            local: socket.local,
            remote: socket.remote,
        })
        .map(|(owner, _)| owner.clone())
}

fn record_recent_flow(recent_flows: &Mutex<Vec<RecentFlow>>, path: &str, remote: (IpAddr, u16)) {
    let flow = RecentFlow {
        path: path.to_owned(),
        remote: Endpoint {
            addr: remote.0,
            port: remote.1,
            protocol: Protocol::Tcp,
        },
        direction: Direction::Outbound,
    };
    if let Ok(mut flows) = recent_flows.lock() {
        flows.push(flow);
        if flows.len() > 256 {
            flows.drain(..128);
        }
    }
}

fn account_closed_tcp(
    socket: &SockInfo,
    seen: &HashMap<u64, Baseline>,
    owners: &HashMap<u64, TcpOwner>,
    flow_owners: &HashMap<FlowKey, (TcpOwner, std::time::Instant)>,
    agg: &Mutex<Aggregator>,
) -> bool {
    let Some((sent, recv)) = socket.bytes else {
        return true;
    };
    let (sent, recv, owner) = match seen.get(&socket.cookie) {
        Some(base) => {
            let Some(owner) = owners.get(&socket.cookie) else {
                return false;
            };
            (
                sent.saturating_sub(base.sent),
                recv.saturating_sub(base.recv),
                owner,
            )
        }
        None => {
            let key = FlowKey {
                local: socket.local,
                remote: socket.remote,
            };
            let Some((owner, _)) = flow_owners.get(&key) else {
                return false;
            };
            (sent, recv, owner)
        }
    };
    if sent == 0 && recv == 0 {
        return true;
    }
    let mut agg = agg.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    agg.record(owner.pid, &owner.path, None, owner.kind, sent, recv);
    agg.record_remote(&owner.path, socket.remote.0, socket.local.1, sent, recv);
    true
}

enum NetworkEvent {
    Owner(FlowOwner),
    Closed(SockInfo),
    Datagram(DatagramBytes),
}

/// what the network event thread waits on; whichever failed to open is None
#[derive(Default)]
struct EventSources {
    owners: Option<OwnerListener>,
    closes: Option<sockets::DestroyListener>,
    datagrams: Option<DatagramListener>,
    dns: Option<DnsSniffer>,
}

impl EventSources {
    fn any(&self) -> bool {
        self.owners.is_some()
            || self.closes.is_some()
            || self.datagrams.is_some()
            || self.dns.is_some()
    }
}

fn network_event_loop(
    stop: Arc<AtomicBool>,
    wake: Option<Arc<OwnedFd>>,
    sources: EventSources,
    udp_events_active: Arc<AtomicBool>,
    sender: std::sync::mpsc::Sender<NetworkEvent>,
) {
    let mut found_owners = Vec::new();
    let mut closed = Vec::new();
    let mut bytes = Vec::new();
    let mut polls: Vec<libc::pollfd> = Vec::new();
    // while datagrams flow they are read in 100 ms batches, as before; once a
    // batch comes back empty the thread sleeps until the next one arrives, a
    // process changes a connection's state, a socket closes or the monitor
    // stops
    let mut datagrams_flowing = false;
    let resumed = Resumed::open().ok();
    let EventSources {
        mut owners,
        mut closes,
        mut datagrams,
        mut dns,
    } = sources;
    while !stop.load(Ordering::Relaxed) {
        if owners.is_none() && closes.is_none() && datagrams.is_none() && dns.is_none() {
            break;
        }
        polls.clear();
        let pollfd = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if let Some(wake) = &wake {
            polls.push(pollfd(wake.as_raw_fd()));
        }
        let first_listener = polls.len();
        if let Some(listener) = &owners {
            polls.extend(listener.fds().map(pollfd));
        }
        let owner_polls = first_listener..polls.len();
        if let Some(listener) = &closes {
            polls.push(pollfd(listener.fd()));
        }
        let close_polls = owner_polls.end..polls.len();
        if let Some(listener) = &datagrams {
            polls.extend(listener.exec_fds().map(pollfd));
            if !datagrams_flowing {
                polls.extend(listener.datagram_fds().map(pollfd));
            }
        }
        let datagram_polls = close_polls.end..polls.len();
        if let Some(sniffer) = &dns {
            polls.push(pollfd(sniffer.fd.as_raw_fd()));
        }
        let dns_polls = datagram_polls.end..polls.len();
        polls.extend(resumed.iter().map(|resumed| pollfd(resumed.fd())));
        let timeout = if datagrams_flowing || wake.is_none() {
            100
        } else {
            -1
        };
        // SAFETY: polls is a live array of pollfd and its length is passed
        let ready = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, timeout) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                tracing::warn!("network event wait failed: {error}");
                std::thread::sleep(Duration::from_millis(200));
            }
            continue;
        }
        // a listener whose fd reports an error would wake this loop forever
        let failed = |range: std::ops::Range<usize>| {
            polls[range]
                .iter()
                .any(|poll| poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
        };
        if failed(owner_polls) {
            tracing::warn!("short TCP attribution stopped: its tracepoint failed");
            owners = None;
        }
        if failed(close_polls) && closes.is_some() {
            tracing::warn!("TCP close accounting stopped: its subscription failed");
            closes = None;
        }
        if failed(datagram_polls) {
            tracing::warn!("event-backed UDP accounting stopped: its tracepoint failed");
            datagrams = None;
            udp_events_active.store(false, Ordering::Relaxed);
        }
        // a recv clears a pending socket error, so only a hangup ends the capture
        let dns_events = polls[dns_polls].first().map_or(0, |poll| poll.revents);
        if dns_events & (libc::POLLHUP | libc::POLLNVAL) != 0 {
            tracing::warn!("DNS name capture stopped: its socket hung up");
            dns = None;
        } else if let Some(sniffer) = dns.as_mut().filter(|_| dns_events != 0) {
            sniffer.drain();
        }

        if let Some(listener) = owners.as_mut() {
            listener.drain(&mut found_owners);
        }
        for owner in found_owners.drain(..) {
            if sender.send(NetworkEvent::Owner(owner)).is_err() {
                return;
            }
        }

        if let Some(listener) = datagrams.as_mut() {
            datagrams_flowing = listener.drain(&mut bytes);
        }
        for datagram in bytes.drain(..) {
            if sender.send(NetworkEvent::Datagram(datagram)).is_err() {
                return;
            }
        }

        if resumed.as_ref().is_some_and(Resumed::take) {
            reopen(&mut owners, OwnerListener::open);
            reopen(&mut datagrams, DatagramListener::open);
        }

        while let Some(listener) = closes.as_mut() {
            match listener.receive(&mut closed) {
                Ok(()) => {
                    for socket in closed.drain(..) {
                        if sender.send(NetworkEvent::Closed(socket)).is_err() {
                            return;
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    tracing::warn!("TCP close accounting stopped: {error}");
                    closes = None;
                    break;
                }
            }
        }
    }
    udp_events_active.store(false, Ordering::Relaxed);
}

fn resolve_path(cache: &Mutex<PidCache>, pid: u32) -> Option<String> {
    cache.lock().ok()?.resolve(pid)
}

fn account_tcp(
    socks: &[SockInfo],
    owners: &HashMap<u64, u32>,
    seen: &mut HashMap<u64, Baseline>,
    agg: &Mutex<Aggregator>,
    cache: &Mutex<PidCache>,
    adapters: &AdapterMap,
    count_new: bool,
) {
    // keep a vanished socket's baseline until the next full dump, so its
    // asynchronous destroy event can still match the last owner and baseline
    // if userspace scheduling lags, and a socket a lookup missed but the full
    // dump lists again is counted from where it was, not from zero
    let mut live: HashMap<u64, Baseline> = seen
        .iter()
        .filter_map(|(cookie, baseline)| {
            let missed = baseline.missed.saturating_add(1);
            (u32::from(missed) <= sockets::Sampler::FULL_DUMP_EVERY).then_some((
                *cookie,
                Baseline {
                    missed,
                    ..*baseline
                },
            ))
        })
        .collect();
    for s in socks {
        let Some((cur_sent, cur_recv)) = s.bytes else {
            continue;
        };
        if !s.is_tcp() {
            continue;
        }
        let (d_sent, d_recv) = byte_delta(cur_sent, cur_recv, seen.get(&s.cookie), count_new);
        live.insert(
            s.cookie,
            Baseline {
                sent: cur_sent,
                recv: cur_recv,
                missed: 0,
            },
        );
        if d_sent == 0 && d_recv == 0 {
            continue;
        }
        let Some(&pid) = owners.get(&(s.inode as u64)) else {
            continue;
        };
        let Some(path) = resolve_path(cache, pid) else {
            continue;
        };
        let kind = adapters.kind_for(s.local.0, s.remote.0);
        if let Ok(mut a) = agg.lock() {
            a.record(pid, &path, None, kind, d_sent, d_recv);
            a.record_remote(&path, s.remote.0, s.local.1, d_sent, d_recv);
        }
    }
    *seen = live;
}

fn byte_delta(sent: u64, recv: u64, base: Option<&Baseline>, count_new: bool) -> (u64, u64) {
    match base {
        Some(base) => (
            sent.saturating_sub(base.sent),
            recv.saturating_sub(base.recv),
        ),
        None if count_new => (sent, recv),
        None => (0, 0),
    }
}

/// key a udp conntrack flow by its original tuple so its counters diff across polls
#[derive(PartialEq, Eq, Hash, Clone)]
struct UdpKey {
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
}

fn account_udp(
    socks: &[SockInfo],
    owners: &HashMap<u64, u32>,
    seen: &mut HashMap<UdpKey, Baseline>,
    agg: &Mutex<Aggregator>,
    cache: &Mutex<PidCache>,
    adapters: &AdapterMap,
    count_new: bool,
) {
    // index udp sockets by local port so a conntrack flow can find its owner
    let mut by_local_port: HashMap<u16, u32> = HashMap::new();
    for s in socks {
        if s.is_tcp() {
            continue;
        }
        if let Some(&pid) = owners.get(&(s.inode as u64)) {
            by_local_port.entry(s.local.1).or_insert(pid);
        }
    }

    let mut live = HashMap::new();
    for flow in ct::dump() {
        if !matches!(flow.protocol, iris_core::Protocol::Udp) {
            continue;
        }
        let key = UdpKey {
            src: flow.orig_src,
            dst: flow.orig_dst,
            sport: flow.sport,
            dport: flow.dport,
        };
        let (d_orig, d_reply) =
            byte_delta(flow.orig_bytes, flow.reply_bytes, seen.get(&key), count_new);
        live.insert(
            key,
            Baseline {
                sent: flow.orig_bytes,
                recv: flow.reply_bytes,
                missed: 0,
            },
        );
        if d_orig == 0 && d_reply == 0 {
            continue;
        }
        // the initiator's source port is the local socket; that side sent the
        // orig bytes and received the reply bytes
        let Some(&pid) = by_local_port.get(&flow.sport) else {
            continue;
        };
        let Some(path) = resolve_path(cache, pid) else {
            continue;
        };
        let kind = adapters.kind_for(flow.orig_src, flow.orig_dst);
        if let Ok(mut a) = agg.lock() {
            a.record(pid, &path, None, kind, d_orig, d_reply);
            a.record_remote(&path, flow.orig_dst, flow.sport, d_orig, d_reply);
        }
    }
    *seen = live;
}

// ---- DNS response sniffer ----

/// a packet socket that reads DNS responses and records answered addresses under
/// the host that was queried. the network event thread polls it with its other
/// listeners, so it needs no thread of its own
struct DnsSniffer {
    fd: OwnedFd,
    map: DnsMap,
    asked: Lookups,
    buf: Vec<u8>,
}

/// the lookups this host sent and has no answer to yet. anyone who can reach
/// the host can send it a packet from port 53, so an answer names an address
/// only when it matches one of these
#[derive(Default)]
struct Lookups {
    waiting: HashMap<Lookup, (String, Instant)>,
}

/// who asked, from which port, which server, and the query's id
type Lookup = (IpAddr, u16, IpAddr, u16);

impl Lookups {
    const CAP: usize = 4096;
    const LIFETIME: Duration = Duration::from_secs(15);

    fn sent(&mut self, lookup: Lookup, name: String, now: Instant) {
        if self.waiting.len() >= Self::CAP {
            self.waiting.retain(|_, (_, at)| now.duration_since(*at) < Self::LIFETIME);
        }
        if self.waiting.len() < Self::CAP {
            self.waiting.insert(lookup, (name, now));
        }
    }

    fn answered(&mut self, lookup: &Lookup, name: &str, now: Instant) -> bool {
        let expected = self.waiting.get(lookup).is_some_and(|(asked, at)| {
            asked.eq_ignore_ascii_case(name) && now.duration_since(*at) < Self::LIFETIME
        });
        if expected {
            self.waiting.remove(lookup);
        }
        expected
    }
}

impl DnsSniffer {
    /// packets read per wake before the event loop's other listeners get a turn
    const BATCH: usize = 64;

    fn open(map: DnsMap) -> std::io::Result<DnsSniffer> {
        // SOCK_DGRAM strips the link header so the buffer starts at IPv4 or IPv6
        const ETH_P_ALL: u16 = 0x0003;
        let proto = i32::from(ETH_P_ALL.to_be());
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                proto,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // keep only dns in the kernel so recv wakes for that alone
        // instead of every packet on the host; best effort, the userspace parse
        // still guards the payload if the kernel ever refuses the program
        attach_dns_filter(&fd);
        Ok(DnsSniffer {
            fd,
            map,
            asked: Lookups::default(),
            buf: vec![0u8; 4096],
        })
    }

    /// read the packets waiting on the socket, up to [`Self::BATCH`]; poll
    /// reports the socket again if more are left
    fn drain(&mut self) {
        for _ in 0..Self::BATCH {
            // SAFETY: an all-zero sockaddr_ll is valid
            let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of_val(&from) as libc::socklen_t;
            // SAFETY: buf and from are live and writable for the lengths passed
            let n = unsafe {
                libc::recvfrom(
                    self.fd.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    0,
                    (&raw mut from).cast(),
                    &mut from_len,
                )
            };
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // empty, or a transient error the recv has now cleared
            if n <= 0 {
                return;
            }
            let outgoing = from.sll_pkttype == libc::PACKET_OUTGOING;
            parse_dns_packet(&self.buf[..n as usize], outgoing, &mut self.asked, &self.map);
        }
    }
}

/// attach a classic-BPF program that passes only UDP packets to or from port
/// 53 (IPv4 and IPv6), dropping everything else before it is copied to userspace.
///
/// the socket sees every link type at once (loopback, ethernet, wifi, tun), so
/// the program reads through the kernel's `SKF_NET_OFF` magic offset, which is
/// relative to the L3 header and therefore link-layer agnostic. the IPv4 source
/// port is reached with an IHL-indexed load; IPv6 uses the fixed 40-byte header.
/// only the first IPv4 fragment (offset 0) carries the L4 header, so later
/// fragments are dropped, matching the non-reassembling userspace parser.
///
/// failure is non-fatal: without the filter the socket still delivers dns, just
/// alongside all other traffic that the userspace parser then discards.
fn attach_dns_filter(fd: &std::os::fd::OwnedFd) {
    use std::os::fd::AsRawFd;
    // offsets into the kernel's synthetic areas: auxiliary data (skb->protocol)
    // and the start of the network-layer header
    const SKF_AD_OFF: i32 = -0x1000;
    const SKF_AD_PROTOCOL: i32 = 0;
    const SKF_NET_OFF: i32 = -0x10_0000;
    const fn i(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }
    // codes are the classic-BPF encoding; the program was validated on-kernel to
    // pass v4 and v6 dns and drop udp on other ports, tcp, and icmp
    let prog = [
        i(0x28, 0, 0, (SKF_AD_OFF + SKF_AD_PROTOCOL) as u32), // A = ethertype
        i(0x15, 1, 0, 0x0000_0800),                          // IPv4 -> ipv4 block
        i(0x15, 9, 16, 0x0000_86dd),                         // IPv6 -> ipv6 block else drop
        i(0x30, 0, 0, (SKF_NET_OFF + 9) as u32),             // A = ipv4 protocol
        i(0x15, 0, 14, 0x0000_0011),                         // UDP? else drop
        i(0x28, 0, 0, (SKF_NET_OFF + 6) as u32),             // A = flags+frag offset
        i(0x45, 12, 0, 0x0000_1fff),                         // fragment? drop
        i(0xb1, 0, 0, (SKF_NET_OFF) as u32),                 // X = IPv4 header length
        i(0x48, 0, 0, (SKF_NET_OFF) as u32),                 // A = udp source port
        i(0x15, 8, 0, 0x0000_0035),                          // port 53? accept
        i(0x48, 0, 0, (SKF_NET_OFF + 2) as u32),             // A = udp destination port
        i(0x15, 6, 7, 0x0000_0035),                          // port 53? accept else drop
        i(0x30, 0, 0, (SKF_NET_OFF + 6) as u32),             // A = ipv6 next header
        i(0x15, 0, 5, 0x0000_0011),                          // UDP? else drop
        i(0x28, 0, 0, (SKF_NET_OFF + 40) as u32),            // A = udp source port
        i(0x15, 2, 0, 0x0000_0035),                          // port 53? accept
        i(0x28, 0, 0, (SKF_NET_OFF + 42) as u32),            // A = udp destination port
        i(0x15, 0, 1, 0x0000_0035),                          // port 53? accept else drop
        i(0x06, 0, 0, 0x0004_0000),                          // accept (256k)
        i(0x06, 0, 0, 0x0000_0000),                          // drop
    ];
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut libc::sock_filter,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &fprog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as u32,
        )
    };
    if rc != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "could not attach the dns capture filter; falling back to userspace filtering"
        );
    }
}

/// note an IPv4 or IPv6 UDP DNS query this host sends, and learn from the
/// response to it
fn parse_dns_packet(pkt: &[u8], outgoing: bool, asked: &mut Lookups, dns_map: &DnsMap) {
    let (source, destination, udp) = match pkt.first().map(|byte| byte >> 4) {
        Some(4) if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if pkt[9] != libc::IPPROTO_UDP as u8 || pkt.len() < ihl + 8 {
                return;
            }
            (ipv4_at(pkt, 12), ipv4_at(pkt, 16), &pkt[ihl..])
        }
        Some(6) if pkt.len() >= 48 => {
            if pkt[6] != libc::IPPROTO_UDP as u8 {
                return;
            }
            (ipv6_at(pkt, 8), ipv6_at(pkt, 24), &pkt[40..])
        }
        _ => return,
    };
    let source_port = u16::from_be_bytes([udp[0], udp[1]]);
    let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
    let message = &udp[8..];
    if message.len() < 12 {
        return;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let response = message[2] & 0x80 != 0;
    let Some(name) = read_name(message, 12).0 else { return };
    let now = Instant::now();
    if outgoing && !response && destination_port == 53 {
        asked.sent((source, source_port, destination, id), name, now);
    } else if response
        && source_port == 53
        && asked.answered(&(destination, destination_port, source, id), &name, now)
    {
        parse_dns_message(message, dns_map);
    }
}

fn ipv4_at(pkt: &[u8], at: usize) -> IpAddr {
    IpAddr::from([pkt[at], pkt[at + 1], pkt[at + 2], pkt[at + 3]])
}

fn ipv6_at(pkt: &[u8], at: usize) -> IpAddr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&pkt[at..at + 16]);
    IpAddr::from(octets)
}

fn parse_dns_message(msg: &[u8], dns_map: &DnsMap) {
    if msg.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;

    // the first question's name is the host that was looked up
    let (qname, after_q) = read_name(msg, off);
    let Some(qname) = qname else { return };
    off = after_q;
    // skip the rest of the first question (qtype, qclass) and any further ones
    off += 4;
    for _ in 1..qd {
        let (_, next) = read_name(msg, off);
        off = next + 4;
        if off > msg.len() {
            return;
        }
    }

    for _ in 0..an {
        let (_, name_end) = read_name(msg, off);
        off = name_end;
        if off + 10 > msg.len() {
            return;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return;
        }
        let rdata = &msg[off..off + rdlen];
        match (rtype, rdlen) {
            (1, 4) => {
                let ip = IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]);
                dns::record(dns_map, &qname, ip);
            }
            (28, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                dns::record(dns_map, &qname, IpAddr::from(o));
            }
            _ => {}
        }
        off += rdlen;
    }
}

/// read a DNS name starting at `off`, following one level of compression
/// pointers. returns the dotted name and the offset just past the name in the
/// record stream (pointers do not advance the stream past the two pointer bytes).
fn read_name(msg: &[u8], mut off: usize) -> (Option<String>, usize) {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut stream_end = off;
    let mut guard = 0;
    loop {
        if off >= msg.len() || guard > 128 {
            return (None, stream_end.max(off));
        }
        guard += 1;
        let len = msg[off] as usize;
        if len == 0 {
            if !jumped {
                stream_end = off + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            // a compression pointer; record where the stream continues, then jump
            if off + 1 >= msg.len() {
                return (None, stream_end.max(off));
            }
            if !jumped {
                stream_end = off + 2;
            }
            let ptr = ((len & 0x3f) << 8) | msg[off + 1] as usize;
            off = ptr;
            jumped = true;
            continue;
        }
        off += 1;
        if off + len > msg.len() {
            return (None, stream_end.max(off));
        }
        labels.push(String::from_utf8_lossy(&msg[off..off + len]).into_owned());
        off += len;
    }
    if labels.is_empty() {
        return (None, stream_end);
    }
    (Some(labels.join(".")), stream_end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AdapterKind, Protocol};

    // needs the privilege to join the sock_diag destroy group, so it passes
    // trivially where that is refused (unprivileged CI). the loop blocks with
    // no timeout, so a close must wake it, and so must a stop
    #[test]
    fn event_loop_wakes_for_a_close_and_for_a_stop() {
        let Ok(closes) = sockets::DestroyListener::open() else {
            return;
        };
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(stop_eventfd().unwrap());
        let (sender, events) = std::sync::mpsc::channel();
        let thread = {
            let (stop, wake) = (stop.clone(), wake.clone());
            std::thread::spawn(move || {
                let udp = Arc::new(AtomicBool::new(false));
                let sources = EventSources {
                    closes: Some(closes),
                    ..EventSources::default()
                };
                network_event_loop(stop, Some(wake), sources, udp, sender)
            })
        };
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let local = client.local_addr().unwrap();
        let (accepted, _) = server.accept().unwrap();
        drop(client);
        drop(accepted);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let closed = loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match events.recv_timeout(left) {
                Ok(NetworkEvent::Closed(socket)) if socket.local.1 == local.port() => break true,
                Ok(_) => continue,
                Err(_) => break false,
            }
        };
        assert!(closed, "no close event for the test connection");

        let started = std::time::Instant::now();
        stop.store(true, Ordering::Relaxed);
        let one = 1u64;
        unsafe { libc::write(wake.as_raw_fd(), (&one as *const u64).cast(), 8) };
        thread.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn closed_socket_adds_bytes_after_the_last_poll() {
        let mut seen = HashMap::new();
        seen.insert(
            9,
            Baseline {
                sent: 100,
                recv: 200,
                missed: 0,
            },
        );
        let mut owners = HashMap::new();
        owners.insert(
            9,
            TcpOwner {
                pid: 42,
                path: "/usr/bin/browser".into(),
                kind: AdapterKind::Wifi,
            },
        );
        let socket = SockInfo {
            protocol: Protocol::Tcp,
            state: 7,
            local: (IpAddr::from([192, 0, 2, 2]), 40000),
            remote: (IpAddr::from([198, 51, 100, 4]), 443),
            uid: 1000,
            inode: 0,
            interface: 0,
            cookie: 9,
            bytes: Some((350, 600)),
        };
        let start = std::time::Instant::now();
        let aggregator = Mutex::new(Aggregator::new(start));

        account_closed_tcp(&socket, &seen, &owners, &HashMap::new(), &aggregator);
        let sample = aggregator.lock().unwrap().flush(start + std::time::Duration::from_secs(1)).procs.pop().unwrap();
        assert_eq!(sample.pid, 42);
        assert_eq!(sample.total.sent, 250);
        assert_eq!(sample.total.recv, 400);
    }

    #[test]
    fn short_socket_uses_tracepoint_owner_and_full_counters() {
        let socket = SockInfo {
            protocol: Protocol::Tcp,
            state: 7,
            local: (IpAddr::from([192, 0, 2, 2]), 40000),
            remote: (IpAddr::from([198, 51, 100, 4]), 443),
            uid: 1000,
            inode: 0,
            interface: 0,
            cookie: 9,
            bytes: Some((350, 600)),
        };
        let mut flow_owners = HashMap::new();
        flow_owners.insert(
            FlowKey {
                local: socket.local,
                remote: socket.remote,
            },
            (
                TcpOwner {
                    pid: 42,
                    path: "/usr/bin/browser".into(),
                    kind: AdapterKind::Wifi,
                },
                std::time::Instant::now(),
            ),
        );
        let start = std::time::Instant::now();
        let aggregator = Mutex::new(Aggregator::new(start));

        account_closed_tcp(
            &socket,
            &HashMap::new(),
            &HashMap::new(),
            &flow_owners,
            &aggregator,
        );
        let sample = aggregator.lock().unwrap().flush(start + std::time::Duration::from_secs(1)).procs.pop().unwrap();
        assert_eq!(sample.total.sent, 350);
        assert_eq!(sample.total.recv, 600);
    }

    #[test]
    fn new_socket_counts_from_zero_after_the_initial_baseline() {
        assert_eq!(byte_delta(400, 700, None, false), (0, 0));
        assert_eq!(byte_delta(400, 700, None, true), (400, 700));
        let base = Baseline {
            sent: 300,
            recv: 500,
            missed: 0,
        };
        assert_eq!(byte_delta(400, 700, Some(&base), true), (100, 200));
    }

    // a dns response for example.com whose single answer is an A record for the
    // given rdata, the answer name compressed back to the question at offset 12
    fn a_response(rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        m.push(7);
        m.extend_from_slice(b"example");
        m.push(3);
        m.extend_from_slice(b"com");
        m.push(0);
        m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        m.extend_from_slice(&[0xc0, 0x0c]);
        m.extend_from_slice(&rtype.to_be_bytes());
        m.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x01, 0x2c]);
        m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(rdata);
        m
    }

    /// the query [`a_response`] answers
    fn a_query() -> Vec<u8> {
        let mut query = a_response(1, &[]);
        query.truncate(12 + 17);
        query[2] = 0x01;
        query[3] = 0x00;
        query[7] = 0;
        query
    }

    /// `message` in an IPv4 UDP packet
    fn packet(from: ([u8; 4], u16), to: ([u8; 4], u16), message: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[9] = libc::IPPROTO_UDP as u8;
        packet[12..16].copy_from_slice(&from.0);
        packet[16..20].copy_from_slice(&to.0);
        packet.extend(from.1.to_be_bytes());
        packet.extend(to.1.to_be_bytes());
        packet.extend([0; 4]);
        packet.extend(message);
        packet
    }

    #[test]
    fn a_name_is_learned_only_from_the_answer_to_a_lookup_this_host_sent() {
        let (host, server, stranger) = (([10, 0, 0, 2], 40_000), ([10, 0, 0, 1], 53), ([10, 0, 0, 9], 53));
        let address = [192, 0, 2, 77];
        let answer = a_response(1, &address);
        let learned = |packets: &[(Vec<u8>, bool)]| {
            let (map, mut asked) = (dns::new_map(), Lookups::default());
            for (packet, outgoing) in packets {
                parse_dns_packet(packet, *outgoing, &mut asked, &map);
            }
            dns::lookup(&map, &IpAddr::from(address))
        };
        let query = (packet(host, server, &a_query()), true);
        let reply = (packet(server, host, &answer), false);
        assert_eq!(learned(&[query.clone(), reply.clone()]).as_deref(), Some("example.com"));
        assert_eq!(learned(std::slice::from_ref(&reply)), None, "nobody asked");
        assert_eq!(learned(&[query.clone(), (packet(stranger, host, &answer), false)]), None);
        assert_eq!(learned(&[query.clone(), (packet(server, (host.0, 40_001), &answer), false)]), None);
        let mut other_id = answer.clone();
        other_id[1] ^= 1;
        assert_eq!(learned(&[query.clone(), (packet(server, host, &other_id), false)]), None);
        let mut other_name = answer.clone();
        other_name[13] = b'x';
        assert_eq!(learned(&[query.clone(), (packet(server, host, &other_name), false)]), None);
        // a query that came in from the network is not one of ours
        assert_eq!(learned(&[(query.0, false), reply]), None);
    }

    // needs CAP_NET_RAW for the packet socket and the right to bind port 53,
    // so it passes trivially where either is refused (unprivileged CI). the
    // loop has only the sniffer to wait on, so a response must wake it
    #[test]
    fn event_loop_records_a_dns_response_and_stops() {
        let map = dns::new_map();
        let Ok(sniffer) = DnsSniffer::open(map.clone()) else {
            return;
        };
        let Ok(server) = std::net::UdpSocket::bind("127.0.0.1:53") else {
            return;
        };
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(stop_eventfd().unwrap());
        let (sender, _events) = std::sync::mpsc::channel();
        let thread = {
            let (stop, wake) = (stop.clone(), wake.clone());
            std::thread::spawn(move || {
                let udp = Arc::new(AtomicBool::new(false));
                let sources = EventSources {
                    dns: Some(sniffer),
                    ..EventSources::default()
                };
                network_event_loop(stop, Some(wake), sources, udp, sender)
            })
        };
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(&a_query(), server.local_addr().unwrap()).unwrap();
        let answer = IpAddr::from([192, 0, 2, 77]);
        server
            .send_to(
                &a_response(1, &[192, 0, 2, 77]),
                client.local_addr().unwrap(),
            )
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while dns::lookup(&map, &answer).is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(dns::lookup(&map, &answer).as_deref(), Some("example.com"));

        let started = std::time::Instant::now();
        stop.store(true, Ordering::Relaxed);
        let one = 1u64;
        unsafe { libc::write(wake.as_raw_fd(), (&one as *const u64).cast(), 8) };
        thread.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn records_a_and_aaaa_answers_under_the_queried_name() {
        let map = dns::new_map();
        parse_dns_message(&a_response(1, &[1, 2, 3, 4]), &map);
        parse_dns_message(&a_response(28, &[0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), &map);
        assert_eq!(dns::lookup(&map, &IpAddr::from([1, 2, 3, 4])).as_deref(), Some("example.com"));
        assert_eq!(
            dns::lookup(&map, &IpAddr::from([0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn malformed_dns_is_dropped_without_panicking() {
        let map = dns::new_map();
        // a compression pointer that jumps to itself must terminate, not hang
        let mut loopy = vec![0, 0, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        loopy.extend_from_slice(&[1, b'a', 0, 0x00, 0x01, 0x00, 0x01]);
        let here = loopy.len() as u8;
        loopy.extend_from_slice(&[0xc0, here]);
        parse_dns_message(&loopy, &map);

        // rdlen that runs past the buffer, both slightly and wildly
        let mut trunc = a_response(1, &[1, 2, 3, 4]);
        trunc.truncate(trunc.len() - 2);
        parse_dns_message(&trunc, &map);
        let mut over = a_response(1, &[1, 2, 3, 4]);
        let n = over.len();
        over[n - 6] = 0xff;
        over[n - 5] = 0xff;
        parse_dns_message(&over, &map);

        // headers too short to hold counts or a question
        parse_dns_message(&[], &map);
        parse_dns_message(&[0u8; 4], &map);

        // none of the malformed inputs should have recorded anything
        assert!(dns::lookup(&map, &IpAddr::from([1, 2, 3, 4])).is_none());
    }

    #[test]
    fn spare_room_goes_only_once_a_burst_has_drained() {
        let mut owners: HashMap<u32, u64> = (0..10_000).map(|pid| (pid, 0)).collect();
        let burst = owners.capacity();
        assert!(!release_spare(&mut owners));

        owners.retain(|pid, _| *pid < 5_000);
        assert!(!release_spare(&mut owners), "a third full is still in use");

        owners.retain(|pid, _| *pid < 100);
        assert!(release_spare(&mut owners));
        assert!(owners.capacity() >= 200 && owners.capacity() < burst / 16);
        assert_eq!(owners.len(), 100);
        assert!(!release_spare(&mut owners), "a second pass changes nothing");

        let mut few: Vec<u8> = Vec::with_capacity(200);
        assert!(!release_spare(&mut few));
    }
}
