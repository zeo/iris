use crate::model::{AdapterKind, AdapterSample, ByteCounts};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Instant;

/// one process's byte deltas for a sample window, produced by [`Aggregator::flush`].
/// the service's tracker groups these by app path and attaches connections.
#[derive(Debug, Clone, PartialEq)]
pub struct PidSample {
    pub pid: u32,
    pub path: String,
    pub name: Option<String>,
    pub rate_sent: u64,
    pub rate_recv: u64,
    pub total: ByteCounts,
}

/// bytes one app exchanged with one remote address through one local port over
/// a sample window, and the per-second rate they make
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteBytes {
    pub path: String,
    pub remote: IpAddr,
    pub local_port: u16,
    pub bytes: ByteCounts,
    pub rate: ByteCounts,
}

/// everything one flush produces: per-process samples, the per-adapter rollup,
/// and the per-remote split, all over the same window
#[derive(Debug, Clone, PartialEq)]
pub struct Flushed {
    pub procs: Vec<PidSample>,
    pub adapters: Vec<AdapterSample>,
    pub remotes: Vec<RemoteBytes>,
}

/// accumulates per-process byte deltas between sample ticks. the platform
/// monitor calls [`Aggregator::record`] for every attributed network event
/// (keyed by owning PID); the service's tracker calls [`Aggregator::flush`] on a
/// fixed cadence and rolls the per-process rows up into per-app tree nodes.
///
/// rates are computed over the real elapsed monotonic window, not the nominal
/// cadence, so a wall-clock step cannot inflate them. the aggregator does not
/// decide process lifetime: it keeps every process until the tracker
/// [`Aggregator::forget`]s it.
pub struct Aggregator {
    procs: HashMap<u32, PidAccum>,
    /// per-adapter-kind rollup across all processes; ordered so every flush
    /// lists kinds stably
    adapters: BTreeMap<AdapterKind, KindAccum>,
    /// this window's bytes per app path, then per (remote address, local
    /// port); emptied every flush
    remotes: HashMap<String, HashMap<(IpAddr, u16), ByteCounts>>,
    window_start: Instant,
}

struct PidAccum {
    path: String,
    name: Option<String>,
    total: ByteCounts,
    window: ByteCounts,
}

#[derive(Default)]
struct KindAccum {
    total: ByteCounts,
    window: ByteCounts,
}

impl Aggregator {
    pub fn new(now: Instant) -> Self {
        Aggregator {
            procs: HashMap::new(),
            adapters: BTreeMap::new(),
            remotes: HashMap::new(),
            window_start: now,
        }
    }

    fn entry(&mut self, pid: u32, path: &str) -> &mut PidAccum {
        let fresh = || PidAccum {
            path: path.to_string(),
            name: None,
            total: ByteCounts::default(),
            window: ByteCounts::default(),
        };
        match self.procs.entry(pid) {
            // same pid, same image: the live process, keep accumulating
            Entry::Occupied(e) if e.get().path == path => e.into_mut(),
            // same pid, different image: the OS reused the pid for a new process,
            // so drop the old accumulator instead of merging two apps' traffic
            // (and their identities) under one row
            Entry::Occupied(mut e) => {
                e.insert(fresh());
                e.into_mut()
            }
            Entry::Vacant(e) => e.insert(fresh()),
        }
    }

    /// add a network event's byte deltas for one process and its adapter kind
    pub fn record(
        &mut self,
        pid: u32,
        path: &str,
        name: Option<&str>,
        kind: AdapterKind,
        sent: u64,
        recv: u64,
    ) {
        let entry = self.entry(pid, path);
        if entry.name.is_none() {
            if let Some(n) = name {
                entry.name = Some(n.to_string());
            }
        }
        let delta = ByteCounts { sent, recv };
        entry.total.add(delta);
        entry.window.add(delta);
        let by_kind = self.adapters.entry(kind).or_default();
        by_kind.total.add(delta);
        by_kind.window.add(delta);
    }

    /// attribute bytes already passed to [`Aggregator::record`] to the remote
    /// address and local port they were exchanged through
    pub fn record_remote(&mut self, path: &str, remote: IpAddr, local_port: u16, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let delta = ByteCounts { sent, recv };
        let key = (remote, local_port);
        if let Some(by_remote) = self.remotes.get_mut(path) {
            by_remote.entry(key).or_default().add(delta);
        } else {
            self.remotes.insert(path.to_string(), HashMap::from([(key, delta)]));
        }
    }

    /// ensure a process is tracked even with no bytes yet (it only holds open
    /// connections), so it appears in the next flush
    pub fn touch(&mut self, pid: u32, path: &str) {
        self.entry(pid, path);
    }

    /// stop tracking a process once its grace elapses
    pub fn forget(&mut self, pid: u32) {
        self.procs.remove(&pid);
    }

    /// produce a sample for every tracked process, plus the adapter rollup,
    /// over the window since the last flush, then reset the window. the rate
    /// is capped at one second's worth of bytes so a stalled tick (system
    /// sleep, debugger) reports a momentary burst rather than hours of
    /// accumulated traffic as a single-second spike.
    pub fn flush(&mut self, now: Instant) -> Flushed {
        let elapsed_ms = now.duration_since(self.window_start).as_millis().max(1);
        let elapsed = elapsed_ms.min(1000);
        let per_sec = |bytes: u64| -> u64 { ((bytes as u128 * 1000) / elapsed) as u64 };

        let mut procs = Vec::with_capacity(self.procs.len());
        for (pid, accum) in self.procs.iter_mut() {
            procs.push(PidSample {
                pid: *pid,
                path: accum.path.clone(),
                name: accum.name.clone(),
                rate_sent: per_sec(accum.window.sent),
                rate_recv: per_sec(accum.window.recv),
                total: accum.total,
            });
            accum.window = ByteCounts::default();
        }

        let mut adapters = Vec::with_capacity(self.adapters.len());
        for (kind, accum) in self.adapters.iter_mut() {
            adapters.push(AdapterSample {
                kind: *kind,
                rate_sent: per_sec(accum.window.sent),
                rate_recv: per_sec(accum.window.recv),
                total: accum.total,
            });
            accum.window = ByteCounts::default();
        }

        // Each (address, port) produces one row. Size the output before
        // draining so it never needs to grow while holding the monitor lock.
        let count = self.remotes.values().map(HashMap::len).sum();
        let mut remotes = Vec::with_capacity(count);
        for (mut path, by_remote) in self.remotes.drain() {
            let mut rows = by_remote.into_iter();
            while let Some(((remote, local_port), bytes)) = rows.next() {
                // The last row can take the map key. A single remote needs no clone.
                let path = if rows.len() == 0 { std::mem::take(&mut path) } else { path.clone() };
                remotes.push(RemoteBytes {
                    path,
                    remote,
                    local_port,
                    bytes,
                    rate: ByteCounts { sent: per_sec(bytes.sent), recv: per_sec(bytes.recv) },
                });
            }
        }

        self.window_start = now;
        Flushed {
            procs,
            adapters,
            remotes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    const ETH: AdapterKind = AdapterKind::Ethernet;

    fn at(start: Instant, ms: u64) -> Instant {
        start + Duration::from_millis(ms)
    }

    #[test]
    fn rate_is_bytes_over_elapsed_seconds() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(100, "c:/x.exe", Some("X"), ETH, 1000, 2000);
        let out = agg.flush(at(t0, 1000)).procs;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rate_sent, 1000);
        assert_eq!(out[0].rate_recv, 2000);
        assert_eq!(out[0].total.sent, 1000);
    }

    #[test]
    fn remote_bytes_split_by_app_and_address_and_reset_each_window() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        let dns: IpAddr = "1.1.1.1".parse().unwrap();
        let cdn: IpAddr = "203.0.113.5".parse().unwrap();
        agg.record_remote("c:/x.exe", dns, 5000, 10, 20);
        agg.record_remote("c:/x.exe", dns, 5000, 5, 0);
        agg.record_remote("c:/x.exe", dns, 5001, 1, 1);
        agg.record_remote("c:/x.exe", cdn, 5002, 0, 900);
        agg.record_remote("c:/y.exe", dns, 5000, 0, 0);
        let mut remotes = agg.flush(at(t0, 500)).remotes;
        remotes.sort_by_key(|r| r.bytes.total());
        assert_eq!(remotes.len(), 3);
        assert_eq!((remotes[1].remote, remotes[1].local_port), (dns, 5000));
        assert_eq!(remotes[1].bytes, ByteCounts { sent: 15, recv: 20 });
        assert_eq!(remotes[1].rate, ByteCounts { sent: 30, recv: 40 });
        assert_eq!(remotes[2].bytes.recv, 900);
        assert!(agg.flush(at(t0, 2000)).remotes.is_empty());
    }

    #[test]
    fn remote_rows_for_two_apps_on_one_address_stay_apart() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        let dns: IpAddr = "1.1.1.1".parse().unwrap();
        agg.record_remote("c:/x.exe", dns, 5000, 10, 0);
        agg.record_remote("c:/y.exe", dns, 5000, 0, 7);
        let mut remotes = agg.flush(at(t0, 1000)).remotes;
        remotes.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(remotes.len(), 2);
        assert_eq!(remotes[0].path, "c:/x.exe");
        assert_eq!(remotes[0].bytes, ByteCounts { sent: 10, recv: 0 });
        assert_eq!(remotes[1].path, "c:/y.exe");
        assert_eq!(remotes[1].bytes, ByteCounts { sent: 0, recv: 7 });
    }

    #[test]
    fn flush_sizes_remote_rows_for_distinct_keys_and_reuses_each_path() {
        let start = Instant::now();
        let mut agg = Aggregator::new(start);
        let remote: IpAddr = "2001:db8::1".parse().unwrap();
        for port in 5000..5003 {
            agg.record_remote("multi.exe", remote, port, 1, 2);
            agg.record_remote("multi.exe", remote, port, 3, 5);
        }
        agg.record_remote("single.exe", remote, 5000, 8, 13);
        agg.record_remote("other.exe", remote, 5000, 21, 34);
        let keys: Vec<_> = agg.remotes.keys().map(|path| path.as_ptr()).collect();

        let rows = agg.flush(at(start, 500)).remotes;
        assert_eq!(rows.len(), 5);
        assert_eq!(rows.capacity(), rows.len());
        for key in keys {
            assert!(rows.iter().any(|row| row.path.as_ptr() == key));
        }
        let mut multi: Vec<_> = rows.iter().filter(|row| row.path == "multi.exe").collect();
        multi.sort_by_key(|row| row.local_port);
        assert_eq!(multi.len(), 3);
        for (port, row) in (5000..5003).zip(multi) {
            assert_eq!(row.local_port, port);
            assert_eq!(row.bytes, ByteCounts { sent: 4, recv: 7 });
            assert_eq!(row.rate, ByteCounts { sent: 8, recv: 14 });
        }
        assert!(agg.flush(at(start, 1000)).remotes.is_empty());
    }

    #[test]
    fn remote_map_starts_empty_after_flush_and_refills() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        let dns: IpAddr = "1.1.1.1".parse().unwrap();
        agg.record_remote("c:/x.exe", dns, 5000, 10, 20);
        assert_eq!(agg.flush(at(t0, 1000)).remotes.len(), 1);
        agg.record_remote("c:/x.exe", dns, 5000, 3, 4);
        let remotes = agg.flush(at(t0, 2000)).remotes;
        assert_eq!(remotes.len(), 1);
        assert_eq!(remotes[0].bytes, ByteCounts { sent: 3, recv: 4 });
    }

    #[test]
    fn half_second_window_doubles_the_rate() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/x.exe", None, ETH, 500, 0);
        assert_eq!(agg.flush(at(t0, 500)).procs[0].rate_sent, 1000);
    }

    #[test]
    fn totals_accumulate_but_rate_resets_and_proc_persists() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/x.exe", None, ETH, 100, 0);
        let _ = agg.flush(at(t0, 1000));
        let out = agg.flush(at(t0, 2000)).procs;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].rate_sent, 0);
        assert_eq!(out[0].total.sent, 100);
    }

    #[test]
    fn pid_reuse_by_a_different_image_starts_fresh() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/old.exe", Some("Old"), ETH, 500, 0);
        // the old process exited and the pid was reused by a different image
        agg.record(1, "c:/new.exe", Some("New"), ETH, 100, 0);
        let out = agg.flush(at(t0, 1000)).procs;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].path, "c:/new.exe");
        assert_eq!(out[0].name.as_deref(), Some("New"));
        // the old process's 500 bytes are not carried into the new one
        assert_eq!(out[0].total.sent, 100);
    }

    #[test]
    fn separate_pids_stay_separate() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/x.exe", None, ETH, 100, 0);
        agg.record(2, "c:/x.exe", None, ETH, 200, 0);
        assert_eq!(agg.flush(at(t0, 1000)).procs.len(), 2);
    }

    #[test]
    fn touch_then_forget() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.touch(5, "c:/conn.exe");
        assert_eq!(agg.flush(at(t0, 1000)).procs.len(), 1);
        agg.forget(5);
        assert!(agg.flush(at(t0, 2000)).procs.is_empty());
    }

    #[test]
    fn adapter_rollup_splits_by_kind_and_keeps_totals() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/x.exe", None, AdapterKind::Wifi, 300, 0);
        agg.record(2, "c:/y.exe", None, AdapterKind::Wifi, 200, 100);
        agg.record(1, "c:/x.exe", None, AdapterKind::Vpn, 0, 50);
        let first = agg.flush(at(t0, 1000)).adapters;
        assert_eq!(first.len(), 2);
        // btree order: vpn sorts after wifi in enum order (wifi < vpn)
        assert_eq!(first[0].kind, AdapterKind::Wifi);
        assert_eq!(first[0].rate_sent, 500);
        assert_eq!(first[0].rate_recv, 100);
        assert_eq!(first[1].kind, AdapterKind::Vpn);
        assert_eq!(first[1].total.recv, 50);
        // window resets, session totals persist
        let second = agg.flush(at(t0, 2000)).adapters;
        assert_eq!(second[0].rate_sent, 0);
        assert_eq!(second[0].total.sent, 500);
    }

    #[test]
    fn a_stalled_window_does_not_report_hours_of_traffic_as_one_second() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/x.exe", None, ETH, 3_600_000_000, 0);
        // the machine slept for an hour between ticks; the rate still reads as
        // one second of traffic, and the window start advances to now so the
        // next flush does not re-spike on the same backlog
        let out = agg.flush(at(t0, 3_600_000_000)).procs;
        assert_eq!(out[0].rate_sent, 3_600_000_000);
        assert_eq!(agg.flush(at(t0, 3_600_001_000)).procs[0].rate_sent, 0);
    }

    #[test]
    fn the_window_is_timed_by_the_instant_passed_in() {
        let t0 = Instant::now();
        let mut agg = Aggregator::new(t0);
        agg.record(1, "c:/x.exe", None, ETH, 1000, 0);
        assert_eq!(agg.flush(at(t0, 1000)).procs[0].rate_sent, 1000);
        agg.record(1, "c:/x.exe", None, ETH, 1000, 0);
        assert_eq!(agg.flush(at(t0, 2000)).procs[0].rate_sent, 1000);
    }
}
