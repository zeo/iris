//! iris's own watchers, run on the monitor thread once per tick: an app moving
//! far more data than usual, an established app reaching a new domain, a
//! watched app replaced on disk by a file its publisher did not sign, and a
//! gateway answering from a new hardware address. each one is rate limited,
//! since an alert nobody reads is noise.

use iris_core::{AlertKind, AppId, Granularity, HostUsage, NetworkIdentity, StatsTick, WatchReason};
use iris_store::{Fingerprint, Store};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};

/// a minute has to move at least this much before it can count as a spike
const SPIKE_FLOOR_BYTES: u64 = 250 * 1024 * 1024;
/// and this many times the app's usual busy minute
const SPIKE_FACTOR: u64 = 10;
/// busy minutes remembered per app to judge what usual is
const SPIKE_HISTORY: usize = 30;
const SPIKE_MIN_HISTORY: usize = 10;
const SPIKE_COOLDOWN_MS: u64 = 3_600_000;

/// an app has to be this old before a new domain is worth mentioning; before
/// that it is still showing what it normally talks to
const NEW_HOST_LEARNING_MS: u64 = 7 * 86_400_000;
const NEW_HOST_PER_APP_PER_DAY: u32 = 3;
/// and this many a day across every app
const NEW_HOST_PER_DAY: u32 = 5;
/// an app that has reached this many domains goes wherever its user does, as a
/// browser or a mail client does, so one more says nothing
const ROAMING_DOMAINS: usize = 100;
/// known domains held in memory across all apps before the cache is dropped
const KNOWN_DOMAINS_CAP: usize = 20_000;

const FINGERPRINT_EVERY_TICKS: u64 = 60;
/// new or changed files verified per round, since each one is read whole
const VERIFY_PER_ROUND: u32 = 4;
const DECISIONS_EVERY_TICKS: u64 = 300;
const GATEWAY_EVERY_TICKS: u64 = 30;

#[derive(Default)]
struct Spike {
    minute: u64,
    bytes: u64,
    history: VecDeque<u64>,
    last_alert_ms: Option<u64>,
}

#[derive(Default)]
pub struct Watcher {
    ticks: u64,
    spikes: HashMap<String, Spike>,
    domains: HashMap<String, HashSet<String>>,
    new_host_budget: HashMap<String, (u64, u32)>,
    new_hosts_today: (u64, u32),
    watched: HashSet<String>,
    #[cfg(has_platform)]
    signers: crate::recognize::Signers,
}

impl Watcher {
    /// probe the gateway when this tick's observation will check it. the probe
    /// can wait on an ARP resolve, so it runs before the store lock is taken
    pub fn probe_network(&self) -> Option<NetworkIdentity> {
        #[cfg(has_platform)]
        if self.ticks.is_multiple_of(GATEWAY_EVERY_TICKS) {
            return crate::platform::current_network();
        }
        None
    }

    /// fingerprint the watched apps' files when this tick's observation will
    /// compare them. reading a program takes a while, so it runs before the
    /// store lock is taken; what does not fit in this round waits for the next
    pub fn probe_files(&mut self, tick: &StatsTick) -> Vec<(AppId, Fingerprint)> {
        #[cfg(has_platform)]
        if self.ticks.is_multiple_of(FINGERPRINT_EVERY_TICKS) {
            let mut budget = VERIFY_PER_ROUND;
            return tick
                .apps
                .iter()
                .filter(|app| app.online && self.watched.contains(app.app.as_str()))
                .filter_map(|app| Some((app.app.clone(), self.signers.check(app.app.as_str(), &mut budget)?)))
                .collect();
        }
        let _ = tick;
        Vec::new()
    }

    /// look over one tick and its per-host split, before the split is stored.
    /// `network` and `files` are what [`Self::probe_network`] and
    /// [`Self::probe_files`] returned for this tick
    pub fn observe(
        &mut self,
        tick: &StatsTick,
        hosts: &[HostUsage],
        network: Option<NetworkIdentity>,
        files: &[(AppId, Fingerprint)],
        store: &Store,
    ) -> Vec<AlertKind> {
        let mut alerts = Vec::new();
        if self.ticks.is_multiple_of(DECISIONS_EVERY_TICKS) {
            self.watched = store.watched_apps().into_iter().collect();
            self.trim(tick.at_ms);
        }
        self.spikes(tick, &mut alerts);
        self.new_hosts(tick.at_ms, hosts, store, &mut alerts);
        for (app, current) in files {
            let previous = store.replace_fingerprint(app.as_str(), current);
            if let Some(message) = previous.and_then(|previous| judge_change(app, &previous, current)) {
                alerts.push(AlertKind::Watch {
                    reason: WatchReason::BinaryChanged,
                    app: Some(app.clone()),
                    message,
                });
            }
        }
        if let Some(network) = network {
            gateway(&network, store, &mut alerts);
        }
        self.ticks = self.ticks.wrapping_add(1);
        alerts
    }

    /// keep a months-long session flat: the domain sets are a cache of the
    /// store and reload per app on demand, and past days' budgets are spent
    fn trim(&mut self, now: u64) {
        if self.domains.values().map(HashSet::len).sum::<usize>() > KNOWN_DOMAINS_CAP {
            self.domains.clear();
        }
        let today = now / 86_400_000;
        self.new_host_budget.retain(|_, (day, _)| *day == today);
    }

    fn spikes(&mut self, tick: &StatsTick, alerts: &mut Vec<AlertKind>) {
        let minute = Granularity::Minute.bucket_start(tick.at_ms);
        for app in &tick.apps {
            let bytes = app.rate_sent.saturating_add(app.rate_recv);
            let state = match self.spikes.get_mut(app.app.as_str()) {
                Some(state) => state,
                None => self.spikes.entry(app.app.0.clone()).or_default(),
            };
            if state.minute != minute {
                if let Some(message) = judge_minute(state, tick.at_ms, &app.app) {
                    alerts.push(AlertKind::Watch {
                        reason: WatchReason::TrafficSpike,
                        app: Some(app.app.clone()),
                        message,
                    });
                }
                state.minute = minute;
                state.bytes = 0;
            }
            state.bytes = state.bytes.saturating_add(bytes);
        }
    }

    fn new_hosts(&mut self, now: u64, hosts: &[HostUsage], store: &Store, alerts: &mut Vec<AlertKind>) {
        for row in hosts {
            let Some(domain) = registrable(&row.host) else {
                continue;
            };
            let known = match self.domains.get_mut(row.app.as_str()) {
                Some(known) => known,
                None => self.domains.entry(row.app.0.clone()).or_insert_with(|| {
                    store.fold_hosts(&row.app, |domains: &mut HashSet<String>, host| {
                        let Some(domain) = registrable(host) else {
                            return;
                        };
                        if !domains.contains(domain.as_ref()) {
                            domains.insert(domain.into_owned());
                        }
                    })
                }),
            };
            if known.contains(domain.as_ref()) {
                continue;
            }
            known.insert(domain.as_ref().to_owned());
            if known.len() > ROAMING_DOMAINS {
                continue;
            }
            let established = store
                .first_seen(row.app.as_str())
                .is_some_and(|first| now.saturating_sub(first) >= NEW_HOST_LEARNING_MS);
            if !established {
                continue;
            }
            let day = now / 86_400_000;
            let budget = self.new_host_budget.entry(row.app.0.clone()).or_insert((day, 0));
            if budget.0 != day {
                *budget = (day, 0);
            }
            if self.new_hosts_today.0 != day {
                self.new_hosts_today = (day, 0);
            }
            if budget.1 >= NEW_HOST_PER_APP_PER_DAY || self.new_hosts_today.1 >= NEW_HOST_PER_DAY {
                continue;
            }
            budget.1 += 1;
            self.new_hosts_today.1 += 1;
            alerts.push(AlertKind::Watch {
                reason: WatchReason::NewHost,
                app: Some(row.app.clone()),
                message: format!("{} reached {domain} for the first time", row.app.file_name()),
            });
        }
    }
}

/// what to say about a watched file that changed, or nothing when its
/// publisher signed the new one too, as an update does
fn judge_change(app: &AppId, previous: &Fingerprint, current: &Fingerprint) -> Option<String> {
    if (previous.size, previous.modified_ms) == (current.size, current.modified_ms) {
        return None;
    }
    let name = app.file_name();
    match (&previous.signer, &current.signer) {
        (Some(before), Some(now)) if before == now => None,
        (Some(before), Some(now)) => {
            Some(format!("{name} changed on disk and is now signed by {now} instead of {before}"))
        }
        (Some(before), None) => Some(format!(
            "{name} changed on disk and no longer carries the signature of {before}; an update rarely does this, tampering does"
        )),
        (None, _) => Some(format!(
            "{name} changed on disk since you decided about it; an update does this, so does tampering"
        )),
    }
}

/// at a minute boundary, decide whether the minute that just ended was a spike
fn judge_minute(state: &mut Spike, now: u64, app: &AppId) -> Option<String> {
    if state.bytes == 0 {
        return None;
    }
    let finished = state.bytes;
    let mut sorted: Vec<u64> = state.history.iter().copied().collect();
    if state.history.len() == SPIKE_HISTORY {
        state.history.pop_front();
    }
    state.history.push_back(finished);
    if sorted.len() < SPIKE_MIN_HISTORY {
        return None;
    }
    sorted.sort_unstable();
    let usual = sorted[sorted.len() / 2].max(1);
    let spiked = finished >= SPIKE_FLOOR_BYTES && finished >= usual.saturating_mul(SPIKE_FACTOR);
    if !spiked || state.last_alert_ms.is_some_and(|last| now.saturating_sub(last) < SPIKE_COOLDOWN_MS) {
        return None;
    }
    state.last_alert_ms = Some(now);
    Some(format!(
        "{} moved {} MB in one minute, about {}x its usual busy minute",
        app.file_name(),
        finished / (1024 * 1024),
        finished / usual
    ))
}

/// the part of a hostname an owner registers, roughly: `cdn.example.com` is
/// `example.com`, `a.b.co.uk` is `b.co.uk`. addresses have none
fn registrable(host: &str) -> Option<Cow<'_, str>> {
    let host = host.trim_end_matches('.');
    let mut labels = host.rsplit('.');
    let last = labels.next()?;
    let second = labels.next()?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }

    // Only the last two or three labels matter. A slice preserves separators
    // and lets already-lowercase names hit the cache without allocating.
    let mut len = last.len() + 1 + second.len();
    if last.len() == 2 && second.len() <= 3 {
        if let Some(third) = labels.next() {
            len += third.len() + 1;
        }
    }
    let domain = &host[host.len() - len..];
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(domain.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(domain))
    }
}

fn gateway(network: &NetworkIdentity, store: &Store, alerts: &mut Vec<AlertKind>) {
    let Some(mac) = network.key.strip_prefix("mac:") else {
        return;
    };
    if let Some(previous) = store.replace_gateway_mac(&network.label, mac) {
        alerts.push(AlertKind::Watch {
            reason: WatchReason::GatewayChanged,
            app: None,
            message: format!(
                "{} now answers from {mac} instead of {previous}; a new router explains this, otherwise something on the network may be intercepting traffic",
                network.label
            ),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{AppSample, ByteCounts};

    fn tick(at_ms: u64, bytes_per_sec: u64) -> StatsTick {
        StatsTick {
            at_ms,
            total_rate_sent: 0,
            total_rate_recv: bytes_per_sec,
            apps: vec![AppSample {
                app: AppId::from_path("c:/apps/sync.exe"),
                name: None,
                rate_sent: 0,
                rate_recv: bytes_per_sec,
                total: ByteCounts::default(),
                connections: 1,
                online: true,
                hosts: Vec::new(),
                processes: Vec::new(),
            }],
            adapters: Vec::new(),
            mode: iris_core::FirewallMode::default(),
        }
    }

    #[test]
    fn a_minute_far_above_the_usual_raises_one_spike() {
        let store = Store::open_in_memory().unwrap();
        let mut watcher = Watcher::default();
        let minute = 60_000;
        let mut raised = Vec::new();
        for n in 1..=12 {
            raised.extend(watcher.observe(&tick(n * minute, 1024 * 1024), &[], None, &[], &store));
        }
        assert!(raised.is_empty(), "steady traffic is not a spike");
        raised.extend(watcher.observe(&tick(13 * minute, 600 * 1024 * 1024), &[], None, &[], &store));
        raised.extend(watcher.observe(&tick(14 * minute, 1024 * 1024), &[], None, &[], &store));
        let spikes: Vec<_> = raised
            .iter()
            .filter(|kind| matches!(kind, AlertKind::Watch { reason: WatchReason::TrafficSpike, .. }))
            .collect();
        assert_eq!(spikes.len(), 1);
    }

    #[test]
    fn new_domains_alert_only_for_established_apps_and_only_once() {
        let store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("c:/apps/old.exe");
        store.ensure_app(app.as_str(), None, 0);
        let row = |host: &str| HostUsage { app: app.clone(), host: host.into(), bytes: ByteCounts { sent: 1, recv: 1 } };
        let mut watcher = Watcher::default();
        let later = NEW_HOST_LEARNING_MS + 1;
        let first = watcher.observe(&tick(later, 0), &[row("api.example.com"), row("203.0.113.9")], None, &[], &store);
        assert_eq!(first.len(), 1);
        let again = watcher.observe(&tick(later + 1000, 0), &[row("cdn.example.com")], None, &[], &store);
        assert!(again.is_empty(), "same registrable domain");

        let young = AppId::from_path("c:/apps/new.exe");
        store.ensure_app(young.as_str(), None, later);
        let quiet = watcher.observe(
            &tick(later + 2000, 0),
            &[HostUsage { app: young, host: "other.example.org".into(), bytes: ByteCounts::default() }],
            None,
            &[],
            &store,
        );
        assert!(quiet.is_empty(), "still learning");
    }

    #[test]
    fn an_app_that_goes_everywhere_and_a_busy_day_stay_quiet() {
        let store = Store::open_in_memory().unwrap();
        let mut watcher = Watcher::default();
        let now = NEW_HOST_LEARNING_MS + 1;
        let row = |app: &str, host: String| HostUsage { app: AppId::from_path(app), host, bytes: ByteCounts::default() };
        let raised = |watcher: &mut Watcher, at: u64, hosts: &[HostUsage]| {
            watcher.observe(&tick(at, 0), hosts, None, &[], &store).len()
        };
        for n in 0..4 {
            store.ensure_app(AppId::from_path(&format!("c:/apps/{n}.exe")).as_str(), None, 0);
        }
        let busy: Vec<_> = (0..4)
            .flat_map(|app| (0..3).map(move |host| (app, host)))
            .map(|(app, host)| row(&format!("c:/apps/{app}.exe"), format!("{app}{host}.example")))
            .collect();
        assert_eq!(raised(&mut watcher, now, &busy), NEW_HOST_PER_DAY as usize);

        let browser = "c:/apps/browser.exe";
        store.ensure_app(AppId::from_path(browser).as_str(), None, 0);
        let visited: Vec<_> = (0..ROAMING_DOMAINS).map(|n| row(browser, format!("site{n}.example"))).collect();
        raised(&mut watcher, now + 1000, &visited);
        assert_eq!(raised(&mut watcher, now + 86_400_000, &[row(browser, "another.example".into())]), 0);
        assert_eq!(raised(&mut watcher, now + 86_401_000, &[row("c:/apps/1.exe", "another.example".into())]), 1);
    }

    #[test]
    fn a_change_is_worth_an_alert_only_without_the_same_signature() {
        let app = AppId::from_path("c:/apps/chat.exe");
        let file = |size, signer: Option<&str>| Fingerprint { size, modified_ms: 1, signer: signer.map(str::to_owned) };
        let judge = |before, now| judge_change(&app, &before, &now);
        assert_eq!(judge(file(1, None), file(1, Some("Example Ltd"))), None, "only the signer was learned");
        assert_eq!(judge(file(1, Some("Example Ltd")), file(2, Some("Example Ltd"))), None);
        assert!(judge(file(1, None), file(2, Some("Example Ltd"))).is_some());
        let swapped = judge(file(1, Some("Example Ltd")), file(2, Some("Someone Else"))).unwrap();
        assert!(swapped.contains("signed by Someone Else instead of Example Ltd"));
        assert!(judge(file(1, Some("Example Ltd")), file(2, None)).unwrap().contains("no longer carries"));
    }

    #[test]
    fn trim_drops_an_oversized_domain_cache_and_past_budgets() {
        let mut watcher = Watcher::default();
        let today = 20 * 86_400_000;
        watcher.domains.insert("a".into(), (0..KNOWN_DOMAINS_CAP + 1).map(|n| format!("d{n}.com")).collect());
        watcher.new_host_budget.insert("old".into(), (19, 3));
        watcher.new_host_budget.insert("now".into(), (20, 1));
        watcher.trim(today);
        assert!(watcher.domains.is_empty());
        assert_eq!(watcher.new_host_budget.keys().collect::<Vec<_>>(), ["now"]);
    }

    #[test]
    fn known_domains_survive_case_and_cache_reload_without_spending_the_budget() {
        let mut store = Store::open_in_memory().unwrap();
        let app = AppId::from_path("c:/apps/fixture.exe");
        store.ensure_app(app.as_str(), None, 0);
        let row = |host: &str| HostUsage {
            app: app.clone(),
            host: host.into(),
            bytes: ByteCounts { sent: 1, recv: 1 },
        };
        let now = NEW_HOST_LEARNING_MS + 1;
        store.record_host_usage(
            now - 1,
            &[row("cdn.Existing.Co.UK."), row("media.existing.co.uk"), row("api.service.test"), row("192.0.2.1")],
        );
        let mut watcher = Watcher::default();
        for n in 0..2 {
            watcher.domains.clear();
            let at = now + n * 1000;
            let known = [row("api.existing.co.uk"), row("assets.service.test"), row("::FFFF:192.0.2.1")];
            assert!(watcher
                .observe(&tick(at, 0), &known, None, &[], &store)
                .is_empty());
            assert_eq!(watcher.domains[app.as_str()].len(), 2);
        }
        let fresh = [
            row("one.example"),
            row("CDN.ONE.EXAMPLE."),
            row("two.example"),
            row("three.example"),
        ];
        assert_eq!(
            watcher
                .observe(&tick(now + 2_000, 0), &fresh, None, &[], &store)
                .len(),
            3
        );
        assert!(watcher
            .observe(&tick(now + 3_000, 0), &fresh, None, &[], &store)
            .is_empty());
    }

    #[test]
    fn registrable_domains() {
        assert!(matches!(
            registrable("CDN.example.com."),
            Some(Cow::Borrowed("example.com"))
        ));
        assert_eq!(registrable("a.Σ.CO.UK...").as_deref(), Some("Σ.co.uk"));
        assert_eq!(registrable("1.2.3.4..."), None);
        assert_eq!(registrable("cdn.Example.com.").as_deref(), Some("example.com"));
        assert_eq!(registrable("a.b.co.uk").as_deref(), Some("b.co.uk"));
        assert_eq!(registrable("example.com").as_deref(), Some("example.com"));
        assert_eq!(registrable("192.168.1.1"), None);
        assert_eq!(registrable("localhost"), None);
    }
}
