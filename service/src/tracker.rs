//! turns the raw data sources into the per-app tree the UI renders. byte rates
//! come per-process from the ETW [`Aggregator`]; connections (with host names and
//! direction) come from the platform enumerator. processes are grouped under
//! their app, and each process carries its own online/offline lifecycle: one
//! that stops connecting enters a grace window (shown red) before it is dropped.

use iris_core::{
    Aggregator, AppId, AppSample, ByteCounts, Conn, FirewallMode, Flushed, HostUsage, ProcSample, StatsTick,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

/// how long a process lingers as "offline" after its last connection or byte
const GRACE_MS: u64 = 20_000;
/// how long a connection stays in the list after it drops from a snapshot, so
/// short-lived connections do not make the view churn every second
const CONN_GRACE_MS: u64 = 4_000;

type ConnKey = (std::net::IpAddr, u16, u16);
type Snapshot<P = String> = HashMap<u32, (P, Vec<Conn>)>;

#[derive(Default)]
struct PidHistory {
    // Graced sockets keep the last known image until the final socket expires.
    path: String,
    sockets: HashMap<ConnKey, (Conn, u64)>,
}

/// lock the shared aggregator, recovering the guard if the ETW callback thread
/// panicked while holding it. the accumulator is just byte counters, so a
/// poisoned lock must never crash the flush loop and stop monitoring. a free
/// function (not a `&self` method) so it borrows only the mutex, leaving the
/// tracker's other fields free to mutate alongside the guard.
fn lock_agg(agg: &Mutex<Aggregator>) -> MutexGuard<'_, Aggregator> {
    agg.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Tracker {
    agg: Arc<Mutex<Aggregator>>,
    #[cfg(has_platform)]
    conns: crate::platform::ConnCounter,
    #[cfg(has_platform)]
    svc: crate::platform::ServiceMap,
    /// tick counter, so the service map is re-enumerated on a slow cadence
    ticks: u64,
    /// when each idle process went offline; absent while active. keyed by PID.
    offline_since: HashMap<u32, u64>,
    /// recently-seen connections per PID, held briefly past their last sighting
    conn_history: HashMap<u32, PidHistory>,
    /// the last tick's traffic split by app and remote host, taken by the store
    host_usage: Vec<HostUsage>,
}

impl Tracker {
    #[cfg(has_platform)]
    pub fn new(agg: Arc<Mutex<Aggregator>>, dns: crate::platform::DnsMap) -> Self {
        Tracker {
            agg,
            conns: crate::platform::ConnCounter::new(dns),
            svc: crate::platform::ServiceMap::new(),
            ticks: 0,
            offline_since: HashMap::new(),
            conn_history: HashMap::new(),
            host_usage: Vec::new(),
        }
    }

    #[cfg(not(has_platform))]
    pub fn new(agg: Arc<Mutex<Aggregator>>) -> Self {
        Tracker {
            agg,
            ticks: 0,
            offline_since: HashMap::new(),
            conn_history: HashMap::new(),
            host_usage: Vec::new(),
        }
    }

    fn snapshot(&mut self) -> Snapshot {
        #[cfg(has_platform)]
        {
            self.conns.by_pid()
        }
        #[cfg(not(has_platform))]
        {
            HashMap::new()
        }
    }

    /// current connections per PID, each held for a short grace past its last
    /// sighting so the UI list stays stable instead of flickering every tick
    fn connections(
        history: &mut HashMap<u32, PidHistory>,
        now: u64,
        fresh: Snapshot,
    ) -> Snapshot<&str> {
        for (pid, (path, conns)) in fresh {
            let hist = history.entry(pid).or_default();
            hist.path = path;
            for c in conns {
                let key = (c.remote.addr, c.remote.port, c.local_port);
                hist.sockets.insert(key, (c, now));
            }
        }
        history.retain(|_, hist| {
            hist.sockets
                .retain(|_, (_, seen)| now.saturating_sub(*seen) <= CONN_GRACE_MS);
            !hist.sockets.is_empty()
        });

        // The aggregator only borrows the path for this tick. Keep incremental
        // insertion: reserving up front can change which name wins for an IP
        // that appears under multiple PIDs.
        let mut current = HashMap::new();
        for (&pid, hist) in history.iter() {
            let mut conns: Vec<Conn> = hist.sockets.values().map(|(c, _)| c.clone()).collect();
            conns.sort_by_key(|c| c.remote.port);
            current.insert(pid, (hist.path.as_str(), conns));
        }
        current
    }

    /// Apply rates to the tick's owned sockets before building the host and
    /// app summaries, so the rate index can be freed first.
    fn apply_rates(sockets: &mut Snapshot<&str>, remotes: &[iris_core::RemoteBytes]) {
        if remotes.is_empty() || sockets.is_empty() {
            return;
        }

        // For a few active rows, scan backwards instead of hashing every
        // open socket. Both paths use the last rate for an address and port.
        let rates = (remotes.len() > 4).then(|| {
            remotes
                .iter()
                .map(|r| ((r.remote, r.local_port), r.rate))
                .collect::<HashMap<_, _>>()
        });
        for conn in sockets.values_mut().flat_map(|(_, conns)| conns) {
            let rate = if let Some(index) = &rates {
                index.get(&(conn.remote.addr, conn.local_port)).copied()
            } else {
                remotes
                    .iter()
                    .rfind(|r| r.local_port == conn.local_port && r.remote == conn.remote.addr)
                    .map(|r| r.rate)
            };
            if let Some(rate) = rate {
                conn.rate_sent = rate.sent;
                conn.rate_recv = rate.recv;
            }
        }
    }

    pub fn tick(&mut self, now: u64) -> StatsTick {
        // service to pid bindings are stable, so re-enumerate them only every
        // tenth tick (~10s) rather than on every sample
        #[cfg(has_platform)]
        if self.ticks.is_multiple_of(10) {
            self.svc.refresh();
        }
        self.ticks = self.ticks.wrapping_add(1);

        let fresh = self.snapshot();
        self.tick_from_snapshot(now, fresh)
    }

    fn tick_from_snapshot(&mut self, now: u64, fresh: Snapshot) -> StatsTick {
        let mut conns_by_pid = Self::connections(&mut self.conn_history, now, fresh);

        {
            let mut a = lock_agg(&self.agg);
            for (pid, (path, _)) in &conns_by_pid {
                a.touch(*pid, path);
            }
        }
        let Flushed {
            procs: pid_samples,
            adapters,
            remotes,
        } = lock_agg(&self.agg).flush(std::time::Instant::now());

        Self::apply_rates(&mut conns_by_pid, &remotes);

        // Open sockets can linger for many ticks without transferring a byte.
        // Only a remote usage record needs the IP-to-host lookup.
        let names: HashMap<std::net::IpAddr, &str> = if remotes.is_empty() {
            HashMap::new()
        } else {
            let labels = conns_by_pid
                .values()
                .flat_map(|(_, conns)| conns)
                .filter_map(|conn| Some((conn.remote.addr, conn.host.as_deref()?)));
            // Avoid indexing all idle sockets for a handful of active rows.
            // Filter in place so the last named socket for each IP still wins.
            if remotes.len() <= 4 {
                labels
                    .filter(|(addr, _)| remotes.iter().any(|r| r.remote == *addr))
                    .collect()
            } else {
                labels.collect()
            }
        };
        let mut by_host: HashMap<(String, String), ByteCounts> = HashMap::new();
        for remote in remotes {
            let host = names
                .get(&remote.remote)
                .map_or_else(|| remote.remote.to_string(), |name| name.to_string());
            by_host
                .entry((AppId::from_owned_path(remote.path).0, host))
                .or_default()
                .add(remote.bytes);
        }
        // The name index can contain a row per socket. Release it before building app rows.
        drop(names);
        self.host_usage = by_host
            .into_iter()
            .map(|((app, host), bytes)| HostUsage { app: AppId(app), host, bytes })
            .collect();

        let mut apps: HashMap<String, AppAcc> = HashMap::new();
        let mut expired: Vec<u32> = Vec::new();

        for ps in pid_samples {
            // The aggregator emits each PID once. History has its own copy;
            // this tick can take its vector instead of cloning every hostname.
            let conns = conns_by_pid
                .remove(&ps.pid)
                .map(|(_, conns)| conns)
                .unwrap_or_default();
            let active = !conns.is_empty() || ps.rate_sent > 0 || ps.rate_recv > 0;

            if active {
                self.offline_since.remove(&ps.pid);
            } else {
                self.offline_since.entry(ps.pid).or_insert(now);
            }
            if let Some(&since) = self.offline_since.get(&ps.pid) {
                if now.saturating_sub(since) > GRACE_MS {
                    expired.push(ps.pid);
                    continue;
                }
            }

            #[cfg(has_platform)]
            let service = self.svc.get(ps.pid).map(|names| names.join(", "));
            #[cfg(not(has_platform))]
            let service: Option<String> = None;

            let proc = ProcSample {
                pid: ps.pid,
                service,
                rate_sent: ps.rate_sent,
                rate_recv: ps.rate_recv,
                total: ps.total,
                online: active,
                conns,
            };
            let acc = apps.entry(ps.path).or_default();
            if acc.name.is_none() {
                acc.name = ps.name;
            }
            acc.total.add(proc.total);
            acc.rate_sent = acc.rate_sent.saturating_add(proc.rate_sent);
            acc.rate_recv = acc.rate_recv.saturating_add(proc.rate_recv);
            acc.online |= proc.online;
            acc.connections += proc.conns.len() as u32;
            acc.procs.push(proc);
        }

        // The emptied PID map still owns its buckets.
        drop(conns_by_pid);
        if !expired.is_empty() {
            let mut a = lock_agg(&self.agg);
            for pid in &expired {
                a.forget(*pid);
                self.offline_since.remove(pid);
            }
        }

        let mut out: Vec<AppSample> = apps
            .into_iter()
            .map(|(path, acc)| {
                let mut procs = acc.procs;
                procs.sort_by_key(|p| std::cmp::Reverse(p.rate_sent + p.rate_recv));
                // Sort borrowed hostnames first. Only the distinct names in
                // the application summary need a second owned string.
                let mut names = Vec::with_capacity(acc.connections as usize);
                for conn in procs.iter().flat_map(|process| &process.conns) {
                    names.push(
                        conn.host
                            .as_deref()
                            .map_or_else(|| Cow::Owned(conn.remote.addr.to_string()), Cow::Borrowed),
                    );
                }
                names.sort_unstable();
                names.dedup();
                // Do not retain a slot per socket in the published snapshot.
                let mut hosts = Vec::with_capacity(names.len());
                hosts.extend(names.into_iter().map(Cow::into_owned));
                AppSample {
                    app: AppId::from_path(&path),
                    name: acc.name,
                    rate_sent: acc.rate_sent,
                    rate_recv: acc.rate_recv,
                    total: acc.total,
                    connections: acc.connections,
                    online: acc.online,
                    hosts,
                    processes: procs,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            (b.rate_sent + b.rate_recv)
                .cmp(&(a.rate_sent + a.rate_recv))
                .then_with(|| b.total.total().cmp(&a.total.total()))
        });

        let total_sent = out.iter().fold(0u64, |n, a| n.saturating_add(a.rate_sent));
        let total_recv = out.iter().fold(0u64, |n, a| n.saturating_add(a.rate_recv));
        StatsTick {
            at_ms: now,
            total_rate_sent: total_sent,
            total_rate_recv: total_recv,
            apps: out,
            adapters,
            // the monitor stamps the mode in force before publishing
            mode: FirewallMode::default(),
        }
    }

    pub fn take_host_usage(&mut self) -> Vec<HostUsage> {
        std::mem::take(&mut self.host_usage)
    }

    pub fn clear_cache(&mut self) {
        #[cfg(has_platform)]
        self.conns.clear_cache();
    }
}

#[derive(Default)]
struct AppAcc {
    name: Option<String>,
    total: ByteCounts,
    rate_sent: u64,
    rate_recv: u64,
    online: bool,
    connections: u32,
    procs: Vec<ProcSample>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{ConnState, Direction, Endpoint, Protocol};

    #[test]
    fn socket_rates_use_the_last_address_and_local_port_match() {
        let addr = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        let socket = |addr, local_port| Conn {
            remote: Endpoint { addr, port: 443, protocol: Protocol::Tcp },
            host: None,
            local_port,
            direction: Direction::Outbound,
            state: ConnState::Active,
            rate_sent: 11,
            rate_recv: 13,
        };
        // Exercise both the small scan and indexed lookup on the same keys.
        for count in [0, 1, 4, 5] {
            let conns = vec![socket(addr, 51000), socket(other, 51000), socket(addr, 51001)];
            let mut sockets = Snapshot::from([(7, ("fixture", conns))]);
            let rows: Vec<_> = (0..count)
                .map(|i| iris_core::RemoteBytes {
                    path: format!("app-{i}"),
                    remote: addr,
                    local_port: 51000,
                    bytes: ByteCounts::default(),
                    rate: ByteCounts { sent: i + 1, recv: i + 2 },
                })
                .collect();
            Tracker::apply_rates(&mut sockets, &rows);
            let actual: Vec<_> = sockets[&7].1.iter().map(|c| (c.rate_sent, c.rate_recv)).collect();
            let matched = if count == 0 { (11, 13) } else { (count, count + 1) };
            assert_eq!(actual, [matched, (11, 13), (11, 13)]);
        }
    }

    #[test]
    fn graced_sockets_borrow_the_last_image_and_expire_with_it() {
        let path = "C:/Program Files/Fixture.exe".to_owned();
        let image = path.as_ptr();
        let socket = |port, host: &str| Conn {
            remote: Endpoint {
                addr: "192.0.2.1".parse().unwrap(),
                port,
                protocol: Protocol::Tcp,
            },
            host: Some(host.to_owned()),
            local_port: 51000,
            direction: Direction::Outbound,
            state: ConnState::Active,
            rate_sent: 0,
            rate_recv: 0,
        };
        let sockets = vec![socket(443, "first"), socket(80, "other"), socket(443, "last")];
        let mut history = HashMap::new();
        let fresh = Snapshot::from([(7, (path, sockets))]);
        let current = Tracker::connections(&mut history, 0, fresh);
        assert_eq!(current[&7].0.as_ptr(), image);

        let retained = Tracker::connections(&mut history, CONN_GRACE_MS, Snapshot::new());
        let (path, conns) = &retained[&7];
        assert_eq!(path.as_ptr(), image);
        assert_eq!(conns.len(), 2);
        assert_eq!(conns[0].host.as_deref(), Some("other"));
        assert_eq!(conns[1].host.as_deref(), Some("last"));

        let gone = Tracker::connections(&mut history, CONN_GRACE_MS + 1, Snapshot::new());
        assert!(gone.is_empty());
        assert!(history.is_empty());
    }

    #[test]
    fn refreshing_and_expiring_connections_leave_previous_ticks_intact() {
        let agg = Arc::new(Mutex::new(Aggregator::new(std::time::Instant::now())));
        #[cfg(has_platform)]
        let mut tracker = Tracker::new(agg, crate::platform::new_map());
        #[cfg(not(has_platform))]
        let mut tracker = Tracker::new(agg);

        let snapshot = |host: &str| {
            let conn = Conn {
                remote: Endpoint {
                    addr: "192.0.2.1".parse().unwrap(),
                    port: 443,
                    protocol: Protocol::Tcp,
                },
                host: Some(host.to_owned()),
                local_port: 51000,
                direction: Direction::Outbound,
                state: ConnState::Active,
                rate_sent: 0,
                rate_recv: 0,
            };
            Snapshot::from([(7, ("fixture".to_owned(), vec![conn]))])
        };

        let first = tracker.tick_from_snapshot(0, snapshot("first.example"));
        let second = tracker.tick_from_snapshot(10, snapshot("second.example"));
        let retained = tracker.tick_from_snapshot(10 + CONN_GRACE_MS, Snapshot::new());
        let expired = tracker.tick_from_snapshot(11 + CONN_GRACE_MS, Snapshot::new());
        assert_eq!(first.apps[0].hosts, ["first.example"]);
        assert_eq!(second.apps[0].hosts, ["second.example"]);
        assert_eq!(retained.apps, second.apps);
        assert!(expired.apps[0].processes[0].conns.is_empty());
        assert!(!expired.apps[0].online);
        let gone = tracker.tick_from_snapshot(12 + CONN_GRACE_MS + GRACE_MS, Snapshot::new());
        assert!(gone.apps.is_empty());
    }

    #[test]
    fn host_summaries_deduplicate_across_processes_and_skip_idle_usage() {
        let agg = Arc::new(Mutex::new(Aggregator::new(std::time::Instant::now())));
        #[cfg(has_platform)]
        let mut tracker = Tracker::new(agg.clone(), crate::platform::new_map());
        #[cfg(not(has_platform))]
        let mut tracker = Tracker::new(agg.clone());

        let conn = |last: u8, host: Option<&str>| Conn {
            remote: Endpoint {
                addr: std::net::Ipv4Addr::new(192, 0, 2, last).into(),
                port: 443,
                protocol: Protocol::Tcp,
            },
            host: host.map(str::to_owned),
            local_port: 51000 + last as u16,
            direction: Direction::Outbound,
            state: ConnState::Active,
            rate_sent: 0,
            rate_recv: 0,
        };
        let mut sockets = vec![conn(1, None), conn(2, Some("192.0.2.1")), conn(3, Some("Z.example"))];
        sockets.extend((4..64).map(|i| conn(i, Some("a.example"))));
        let snapshot = Snapshot::from([
            (7, ("fixture".to_owned(), sockets)),
            (8, ("fixture".to_owned(), vec![conn(64, Some("a.example"))])),
        ]);
        let addr = snapshot[&8].1[0].remote.addr;
        lock_agg(&agg).record_remote("fixture", addr, 51064, 13, 17);
        let busy = tracker.tick_from_snapshot(0, snapshot);
        let usage = tracker.take_host_usage();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].host, "a.example");
        assert_eq!(usage[0].bytes, ByteCounts { sent: 13, recv: 17 });

        let idle = tracker.tick_from_snapshot(1_000, Snapshot::new());
        assert!(tracker.take_host_usage().is_empty());
        for tick in [busy, idle] {
            let app = &tick.apps[0];
            assert_eq!(app.connections, 64);
            assert_eq!(app.processes.len(), 2);
            assert_eq!(app.hosts, ["192.0.2.1", "Z.example", "a.example"]);
            assert_eq!(app.hosts.capacity(), app.hosts.len());
        }

        // A usage record can come from another local port. An IP match
        // still supplies its name; unmatched IPs fall back to their address.
        // Four active rows use the sparse lookup, five the full index.
        for n in [4usize, 5] {
            for (i, &id) in [3u8, 3, 5, 65, 66][..n].iter().enumerate() {
                let addr = std::net::Ipv4Addr::new(192, 0, 2, id).into();
                lock_agg(&agg).record_remote("fixture", addr, 52000 + i as u16, 1, 2);
            }
            tracker.tick_from_snapshot(2_000 + n as u64, Snapshot::new());
            let mut rows = tracker.take_host_usage();
            rows.sort_by(|a, b| a.host.cmp(&b.host));
            let actual: Vec<_> = rows.iter().map(|r| (r.host.as_str(), r.bytes.sent)).collect();
            let mut expected = vec![("192.0.2.65", 1), ("Z.example", 2), ("a.example", 1)];
            if n == 5 {
                expected.insert(1, ("192.0.2.66", 1));
            }
            assert_eq!(actual, expected);
        }

        // A consumer that skips a tick must not receive stale usage later.
        lock_agg(&agg).record_remote("fixture", addr, 51064, 13, 17);
        tracker.tick_from_snapshot(3_000, Snapshot::new());
        let expired = tracker.tick_from_snapshot(4_001, Snapshot::new());
        assert!(tracker.take_host_usage().is_empty());
        assert_eq!(expired.apps[0].connections, 0);
        assert!(expired.apps[0].hosts.is_empty());
    }
}
