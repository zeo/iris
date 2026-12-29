//! SQLite-backed persistence for iris: the first-seen app registry (for "new
//! app" alerts), per-minute usage rollups (for the Usage tab), and the durable
//! alert log. one connection guarded by the service behind a mutex; the workload
//! is a usage write a minute, the odd inventory or alert write, and the
//! occasional query.

use iris_core::{
    AdapterKind, Alert, AlertKind, AppId, BlockedConnection, Direction, Endpoint, Granularity,
    HostUsage, KnownApp, ProposalState, Protocol, Rule, RuleAction, RuleProposal, StatsTick,
    UsageBucket, UsageQuery,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

/// what an app's file looked like when it was last checked
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub size: u64,
    pub modified_ms: u64,
    /// the publisher whose signature windows verified on it
    pub signer: Option<String>,
}

const LAST_SEEN_WRITE_INTERVAL_MS: u64 = 60_000;

/// SQLite's default page cache is 2 MB, which the integrity check at open fills
/// on any history over that size and keeps for the life of the engine. the tick
/// path touches a few dozen pages, and the usage scans of a long history read
/// far more than 2 MB, so at the default they already come from the OS file cache
const PAGE_CACHE_KIB: i64 = 256;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS apps (
    path TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    name TEXT
);
CREATE TABLE IF NOT EXISTS usage (
    path TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0,
    recv INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (path, bucket)
);
CREATE INDEX IF NOT EXISTS usage_bucket ON usage(bucket);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
";

/// v2: traffic split by adapter kind, alongside (not inside) the per-app usage
const SCHEMA_V2_ADAPTER_USAGE: &str = "
CREATE TABLE IF NOT EXISTS adapter_usage (
    kind TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0,
    recv INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (kind, bucket)
);
CREATE INDEX IF NOT EXISTS adapter_usage_bucket ON adapter_usage(bucket);
";

/// v3: per-plugin consent grants. `caps` and `egress` are JSON string arrays;
/// nothing runs out-of-process before a row here says the user allowed it.
const SCHEMA_V3_PLUGIN_GRANTS: &str = "
CREATE TABLE IF NOT EXISTS plugin_grants (
    id TEXT PRIMARY KEY,
    caps TEXT NOT NULL,
    egress TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    granted_at INTEGER NOT NULL
);
";

/// v4: rules plugins have proposed, awaiting the user's verdict. `rule` is the
/// JSON of the proposed [`iris_core::Rule`]; enforcement only ever happens when
/// an elevated caller accepts.
const SCHEMA_V4_RULE_PROPOSALS: &str = "
CREATE TABLE IF NOT EXISTS rule_proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    rule TEXT NOT NULL,
    reason TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending'
);
CREATE INDEX IF NOT EXISTS rule_proposals_state ON rule_proposals(state);
";

const SCHEMA_V5_APP_LAST_SEEN: &str = "
ALTER TABLE apps ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0;
UPDATE apps SET last_seen = first_seen WHERE last_seen = 0;
";

const SCHEMA_V6_APP_DECISION: &str = "
ALTER TABLE apps ADD COLUMN decision TEXT;
UPDATE apps SET decision = 'allow';
";

const SCHEMA_V7_ALERT_PROMPT_SUPPRESSION: &str = "
ALTER TABLE alerts ADD COLUMN prompt_suppressed INTEGER NOT NULL DEFAULT 0;
UPDATE alerts SET prompt_suppressed = 1 WHERE acknowledged = 0;
";

/// v8: traffic per app and remote host, in hour buckets so a chatty app that
/// talks to hundreds of hosts still costs one row per host per hour
const SCHEMA_V8_HOST_USAGE: &str = "
CREATE TABLE IF NOT EXISTS host_usage (
    path TEXT NOT NULL,
    host TEXT NOT NULL,
    bucket INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0,
    recv INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (path, host, bucket)
);
CREATE INDEX IF NOT EXISTS host_usage_bucket ON host_usage(bucket);
";

/// v9: what the watchers remember between runs: each decided app's file
/// fingerprint, and the hardware address each gateway answered from
const SCHEMA_V9_WATCH: &str = "
CREATE TABLE IF NOT EXISTS app_fingerprint (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    modified_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gateway_seen (
    label TEXT PRIMARY KEY,
    mac TEXT NOT NULL
);
";

/// v10: connections iris's own filters dropped, one row per app and remote so a
/// retry storm bumps a count instead of adding rows
const SCHEMA_V10_BLOCKED: &str = "
CREATE TABLE IF NOT EXISTS blocked (
    path TEXT NOT NULL,
    addr TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (path, addr, port, protocol, direction)
);
CREATE INDEX IF NOT EXISTS blocked_last ON blocked(last_ms);
";

/// most rows a host breakdown returns, biggest first
const HOST_USAGE_LIMIT: i64 = 500;

/// most blocked-connection rows kept, newest first
const BLOCKED_KEEP: i64 = 5000;

/// bump when the schema changes; drives the migration ladder in [`Store::migrate`]
/// v11: who signed each fingerprinted file, so an update by the same publisher
/// is told apart from a replaced file
const SCHEMA_V11_SIGNER: &str = "ALTER TABLE app_fingerprint ADD COLUMN signer TEXT;";

const SCHEMA_VERSION: i64 = 11;

const USAGE_UPSERT: &str = "INSERT INTO usage(path, bucket, sent, recv) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(path, bucket) DO UPDATE SET sent = sent + ?3, recv = recv + ?4";
const ADAPTER_USAGE_UPSERT: &str =
    "INSERT INTO adapter_usage(kind, bucket, sent, recv) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(kind, bucket) DO UPDATE SET sent = sent + ?3, recv = recv + ?4";
const HOST_USAGE_UPSERT: &str =
    "INSERT INTO host_usage(path, host, bucket, sent, recv) VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(path, host, bucket) DO UPDATE SET sent = sent + ?4, recv = recv + ?5";

pub struct Store {
    conn: Connection,
    unwritten: RefCell<Unwritten>,
}

/// bytes counted but not written yet. app and adapter counts go to SQLite in
/// one transaction once their minute ends, together with the hosts first seen
/// during it; a host's later counts wait until its hour ends. a read of the
/// usage tables (except usage_bytes, which adds the counts instead) and
/// closing the store write everything early
#[derive(Default)]
struct Unwritten {
    /// the minute bucket of the app and adapter rows below
    minute: i64,
    usage: HashMap<String, (i64, i64)>,
    adapters: HashMap<&'static str, (i64, i64)>,
    /// the hour bucket of the host rows below, by app then host
    hour: i64,
    hosts: HashMap<String, HashMap<String, HostCounts>>,
}

#[derive(Default)]
struct HostCounts {
    bytes: (i64, i64),
    /// this hour's row is in SQLite, so only `bytes` is missing from it
    stored: bool,
}

/// which of the held host rows a write takes
#[derive(Clone, Copy, PartialEq)]
enum HostRows {
    New,
    All,
}

impl HostCounts {
    fn due(&self, rows: HostRows) -> bool {
        self.bytes != (0, 0) && (rows == HostRows::All || !self.stored)
    }
}

fn add_bytes(counts: &mut (i64, i64), sent: u64, recv: u64) {
    counts.0 = counts.0.saturating_add(sent as i64);
    counts.1 = counts.1.saturating_add(recv as i64);
}

impl Unwritten {
    fn due_hosts(&self, rows: HostRows) -> impl Iterator<Item = (&String, &String, &HostCounts)> {
        self.hosts
            .iter()
            .flat_map(|(path, hosts)| hosts.iter().map(move |(host, counts)| (path, host, counts)))
            .filter(move |(_, _, counts)| counts.due(rows))
    }

    fn is_empty(&self, rows: HostRows) -> bool {
        self.usage.is_empty() && self.adapters.is_empty() && self.due_hosts(rows).next().is_none()
    }

    fn write(&self, conn: &Connection, rows: HostRows) -> rusqlite::Result<()> {
        if !self.usage.is_empty() {
            let mut statement = conn.prepare_cached(USAGE_UPSERT)?;
            for (path, (sent, recv)) in &self.usage {
                statement.execute(params![path, self.minute, sent, recv])?;
            }
        }
        if !self.adapters.is_empty() {
            let mut statement = conn.prepare_cached(ADAPTER_USAGE_UPSERT)?;
            for (kind, (sent, recv)) in &self.adapters {
                statement.execute(params![kind, self.minute, sent, recv])?;
            }
        }
        let mut hosts = self.due_hosts(rows).peekable();
        if hosts.peek().is_some() {
            let mut statement = conn.prepare_cached(HOST_USAGE_UPSERT)?;
            for (path, host, counts) in hosts {
                let (sent, recv) = counts.bytes;
                statement.execute(params![path, host, self.hour, sent, recv])?;
            }
        }
        Ok(())
    }

    /// what [`Self::write`] wrote is now in SQLite
    fn written(&mut self, rows: HostRows) {
        self.usage.clear();
        self.adapters.clear();
        for counts in self.hosts.values_mut().flat_map(HashMap::values_mut) {
            if counts.due(rows) {
                *counts = HostCounts {
                    bytes: (0, 0),
                    stored: true,
                };
            }
        }
    }
}

/// the user's persisted consent for one plugin: the capability and egress sets
/// approved on first enable, and whether it is currently switched on
#[derive(Debug, Clone, PartialEq)]
pub struct PluginGrant {
    pub id: String,
    pub caps: Vec<String>,
    pub egress: Vec<String>,
    pub enabled: bool,
    pub granted_at: u64,
}

fn grant_row(r: &rusqlite::Row) -> rusqlite::Result<PluginGrant> {
    let id: String = r.get(0)?;
    let caps: String = r.get(1)?;
    let egress: String = r.get(2)?;
    let enabled: i64 = r.get(3)?;
    let granted_at: i64 = r.get(4)?;
    Ok(PluginGrant {
        id,
        caps: serde_json::from_str(&caps).unwrap_or_default(),
        egress: serde_json::from_str(&egress).unwrap_or_default(),
        enabled: enabled != 0,
        granted_at: granted_at as u64,
    })
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    }
}

fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::Outbound => "outbound",
        Direction::Inbound => "inbound",
    }
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Store> {
        let conn = Self::open_checked(path)?;
        conn.pragma_update(None, "journal_mode", "WAL").ok();
        // under WAL this stays consistent through a crash or power loss and only
        // risks the last few commits, while dropping the fsync from every tick
        conn.pragma_update(None, "synchronous", "NORMAL").ok();
        let store = Store {
            conn,
            unwritten: RefCell::default(),
        };
        store.migrate()?;
        Ok(store)
    }

    /// true when history lives only in memory and goes with the process
    pub fn in_memory(&self) -> bool {
        self.conn.path().is_none_or(str::is_empty)
    }

    pub fn open_in_memory() -> rusqlite::Result<Store> {
        let store = Store {
            conn: Connection::open_in_memory()?,
            unwritten: RefCell::default(),
        };
        store.migrate()?;
        Ok(store)
    }

    /// open the db, and if it fails an integrity check (a torn write on power
    /// loss leaves SQLITE_CORRUPT) set the bad file aside and start fresh, so a
    /// corrupt history never degrades every read and write to a silent no-op.
    fn open_checked(path: &Path) -> rusqlite::Result<Connection> {
        // the check visits every page in tree order, which a disk that has not
        // cached the file answers far slower than one read from front to back.
        // closing a file drops this process's locks on it, so read before opening
        if let Ok(mut file) = std::fs::File::open(path) {
            std::io::copy(&mut file, &mut std::io::sink()).ok();
        }
        let conn = Self::open_file(path)?;
        let ok = conn
            .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .map(|s| s == "ok")
            .unwrap_or(false);
        if ok {
            return Ok(conn);
        }
        tracing::error!(
            "history db {} failed its integrity check, recreating it",
            path.display()
        );
        drop(conn);
        let corrupt = path.with_extension("db.corrupt");
        let _ = std::fs::remove_file(&corrupt);
        let _ = std::fs::rename(path, &corrupt);
        // clear the WAL/SHM siblings so the fresh db does not inherit them
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
        Self::open_file(path)
    }

    fn open_file(path: &Path) -> rusqlite::Result<Connection> {
        let conn = Connection::open(path)?;
        // a negative size is in KiB. a corrupt file can fail this too, and then
        // fails the integrity check and is replaced
        conn.pragma_update(None, "cache_size", -PAGE_CACHE_KIB).ok();
        Ok(conn)
    }

    /// apply schema migrations in order, stamping PRAGMA user_version so an
    /// upgraded install evolves the existing db in place rather than silently
    /// running against the old shape.
    fn migrate(&self) -> rusqlite::Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < 1 {
            self.conn.execute_batch(SCHEMA)?;
        }
        if version < 2 {
            self.conn.execute_batch(SCHEMA_V2_ADAPTER_USAGE)?;
        }
        if version < 3 {
            self.conn.execute_batch(SCHEMA_V3_PLUGIN_GRANTS)?;
        }
        if version < 4 {
            self.conn.execute_batch(SCHEMA_V4_RULE_PROPOSALS)?;
        }
        if version < 5 {
            self.conn.execute_batch(SCHEMA_V5_APP_LAST_SEEN)?;
        }
        if version < 6 {
            self.conn.execute_batch(SCHEMA_V6_APP_DECISION)?;
        }
        if version < 7 {
            self.conn
                .execute_batch(SCHEMA_V7_ALERT_PROMPT_SUPPRESSION)?;
        }
        if version < 8 {
            self.conn.execute_batch(SCHEMA_V8_HOST_USAGE)?;
        }
        if version < 9 {
            self.conn.execute_batch(SCHEMA_V9_WATCH)?;
        }
        if version < 10 {
            self.conn.execute_batch(SCHEMA_V10_BLOCKED)?;
        }
        if version < 11 {
            self.conn.execute_batch(SCHEMA_V11_SIGNER)?;
        }
        if version < SCHEMA_VERSION {
            self.conn
                .pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Ok(())
    }

    /// record an app in the first-seen registry; returns true the first time an
    /// app is ever seen, which drives the "new app connected" alert
    pub fn ensure_app(&self, path: &str, name: Option<&str>, at_ms: u64) -> bool {
        let inserted = match self.conn.execute(
            "INSERT OR IGNORE INTO apps(path, first_seen, name) VALUES (?1, ?2, ?3)",
            params![path, at_ms as i64, name],
        ) {
            Ok(rows) => rows > 0,
            Err(e) => {
                tracing::warn!("could not register app {path}: {e}");
                false
            }
        };
        let _ = self.conn.execute(
            "UPDATE apps SET last_seen = ?2, name = COALESCE(?3, name) WHERE path = ?1",
            params![path, at_ms as i64, name],
        );
        inserted
    }

    pub fn list_apps(&self) -> Vec<KnownApp> {
        let mut statement = match self
            .conn
            .prepare("SELECT path, name, last_seen FROM apps ORDER BY last_seen DESC")
        {
            Ok(statement) => statement,
            Err(_) => return Vec::new(),
        };
        statement
            .query_map([], |row| {
                let path: String = row.get(0)?;
                Ok(KnownApp {
                    installed: std::path::Path::new(&path).is_file(),
                    app: AppId::from_path(&path),
                    name: row.get(1)?,
                    last_seen: row.get::<_, i64>(2)? as u64,
                })
            })
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// drop every app in `paths` from the inventory, returning how many were
    /// removed. one transaction, so clearing a long inactive list is a single
    /// write rather than one round trip per app.
    pub fn forget_apps(&mut self, paths: &[String]) -> usize {
        let Ok(transaction) = self.conn.transaction() else {
            return 0;
        };
        let mut removed = 0;
        {
            let Ok(mut statement) = transaction.prepare_cached("DELETE FROM apps WHERE path = ?1")
            else {
                return 0;
            };
            for path in paths {
                removed += statement.execute([path]).unwrap_or(0);
            }
        }
        if transaction.commit().is_err() {
            return 0;
        }
        removed
    }

    pub fn forget_app(&self, path: &str) -> bool {
        self.conn
            .execute("DELETE FROM apps WHERE path = ?1", [path])
            .map(|count| count > 0)
            .unwrap_or(false)
    }

    pub fn trusted_apps(&self) -> Vec<String> {
        let mut statement = match self
            .conn
            .prepare("SELECT path FROM apps WHERE decision = 'allow'")
        {
            Ok(statement) => statement,
            Err(_) => return Vec::new(),
        };
        statement
            .query_map([], |row| row.get(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// every app whose file is worth watching for a swap: the ones the user
    /// allowed, and undecided ones a signature let through
    pub fn watched_apps(&self) -> Vec<String> {
        self.conn
            .prepare(
                "SELECT path FROM apps WHERE decision = 'allow'
                    OR (decision IS NULL AND path IN (SELECT path FROM app_fingerprint))",
            )
            .and_then(|mut statement| statement.query_map([], |row| row.get(0))?.collect())
            .unwrap_or_default()
    }

    pub fn set_app_decision(&self, path: &str, action: RuleAction) -> bool {
        let decision = match action {
            RuleAction::Allow => "allow",
            RuleAction::Block => "block",
        };
        self.conn
            .execute(
                "UPDATE apps SET decision = ?2 WHERE path = ?1",
                params![path, decision],
            )
            .map(|count| count > 0)
            .unwrap_or(false)
    }

    /// persist one monitor tick and return newly seen apps
    pub fn record_tick(&mut self, tick: &StatsTick) -> Vec<AppId> {
        let minute = Granularity::Minute.bucket_start(tick.at_ms) as i64;
        match self.record_tick_transaction(tick, minute) {
            Ok(apps) => apps,
            Err(error) => {
                tracing::warn!("could not record monitor tick: {error}");
                // a failed write of the last minute's counts must not block
                // every later tick, so they go with the failed transaction
                let unwritten = self.unwritten.get_mut();
                if unwritten.minute != minute {
                    *unwritten = Unwritten::default();
                }
                Vec::new()
            }
        }
    }

    fn record_tick_transaction(
        &mut self,
        tick: &StatsTick,
        minute: i64,
    ) -> rusqlite::Result<Vec<AppId>> {
        let unwritten = self.unwritten.get_mut();
        let ended = unwritten.minute != minute;
        let hour = Granularity::Hour.bucket_start(minute as u64) as i64;
        let hosts = if hour == unwritten.hour {
            HostRows::New
        } else {
            HostRows::All
        };
        let mut online = tick.apps.iter().filter(|a| a.online).peekable();
        let flush = ended && !unwritten.is_empty(hosts);

        let mut fresh = Vec::new();
        if flush || online.peek().is_some() {
            // A tick with only online apps may read before its first write.
            // Reserve the writer up front rather than upgrading a WAL snapshot.
            let transaction = self
                .conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if flush {
                unwritten.write(&transaction, hosts)?;
            }

            if online.peek().is_some() {
                let stale_before = tick.at_ms.saturating_sub(LAST_SEEN_WRITE_INTERVAL_MS) as i64;
                // Most online apps are unchanged for 59 of every 60 ticks. One
                // indexed read avoids trying two writes for each of those apps.
                let mut lookup = transaction.prepare_cached(
                    "SELECT last_seen, name IS ?2 FROM apps WHERE path = ?1",
                )?;
                let mut insert = transaction.prepare_cached(
                    "INSERT OR IGNORE INTO apps(path, first_seen, name, last_seen)
                     VALUES (?1, ?2, ?3, ?2)",
                )?;
                let mut refresh = transaction.prepare_cached(
                    "UPDATE apps SET last_seen = ?3, name = COALESCE(?2, name) WHERE path = ?1",
                )?;
                for app in online {
                    let path = app.app.as_str();
                    let name = app.name.as_deref();
                    let known = lookup
                        .query_row(params![path, name], |row| {
                            Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
                        })
                        .optional()?;
                    if let Some((last_seen, same_name)) = known {
                        // refresh every online app with the minute's own write,
                        // or each keeps to its own second and commits alone
                        let due = last_seen <= stale_before || (ended && last_seen < minute);
                        let seen = if due {
                            tick.at_ms as i64
                        } else if name.is_some() && !same_name {
                            last_seen
                        } else {
                            continue;
                        };
                        refresh.execute(params![path, name, seen])?;
                    } else if insert.execute(params![path, tick.at_ms as i64, name])? > 0 {
                        fresh.push(app.app.clone());
                    }
                }
            }

            transaction.commit()?;
        }

        if ended {
            unwritten.written(hosts);
            unwritten.minute = minute;
            if hosts == HostRows::All {
                unwritten.hour = hour;
                unwritten.hosts.clear();
            }
        }
        // a quiet tick can still contain idle adapters and offline processes
        // in their grace period, and none of those make a row
        for adapter in tick
            .adapters
            .iter()
            .filter(|a| a.rate_sent != 0 || a.rate_recv != 0)
        {
            let counts = unwritten.adapters.entry(adapter.kind.as_str()).or_default();
            add_bytes(counts, adapter.rate_sent, adapter.rate_recv);
        }
        for app in tick
            .apps
            .iter()
            .filter(|a| a.rate_sent != 0 || a.rate_recv != 0)
        {
            if let Some(counts) = unwritten.usage.get_mut(app.app.as_str()) {
                add_bytes(counts, app.rate_sent, app.rate_recv);
            } else {
                let counts = (app.rate_sent as i64, app.rate_recv as i64);
                unwritten.usage.insert(app.app.0.clone(), counts);
            }
        }
        Ok(fresh)
    }

    /// add one tick's per-host traffic to the current hour's buckets
    pub fn record_host_usage(&mut self, at_ms: u64, rows: &[HostUsage]) {
        let hour = Granularity::Hour.bucket_start(at_ms) as i64;
        if self.unwritten.get_mut().hour != hour {
            self.write_unwritten();
            let unwritten = self.unwritten.get_mut();
            unwritten.hour = hour;
            unwritten.hosts.clear();
        }
        let hosts = &mut self.unwritten.get_mut().hosts;
        for row in rows.iter().filter(|row| row.bytes.total() != 0) {
            let app = match hosts.get_mut(row.app.as_str()) {
                Some(app) => app,
                None => hosts.entry(row.app.0.clone()).or_default(),
            };
            let counts = match app.get_mut(&row.host) {
                Some(counts) => counts,
                None => app.entry(row.host.clone()).or_default(),
            };
            add_bytes(&mut counts.bytes, row.bytes.sent, row.bytes.recv);
        }
    }

    /// write the usage counts gathered since the last write. reads call this
    /// first, so they always see every byte recorded
    pub fn write_unwritten(&self) {
        let mut unwritten = self.unwritten.borrow_mut();
        if unwritten.is_empty(HostRows::All) {
            return;
        }
        let result = self.conn.unchecked_transaction().and_then(|transaction| {
            unwritten.write(&transaction, HostRows::All)?;
            transaction.commit()
        });
        match result {
            Ok(()) => unwritten.written(HostRows::All),
            Err(error) => {
                tracing::warn!("could not write usage: {error}");
                let (minute, hour) = (unwritten.minute, unwritten.hour);
                *unwritten = Unwritten {
                    minute,
                    hour,
                    ..Unwritten::default()
                };
            }
        }
    }

    /// bytes per app and host over a window, biggest first, for one app or all
    pub fn host_usage(&self, app: Option<&AppId>, from_ms: u64, to_ms: u64) -> Vec<HostUsage> {
        self.write_unwritten();
        let row = |r: &rusqlite::Row| {
            let path: String = r.get(0)?;
            let host: String = r.get(1)?;
            let sent: i64 = r.get(2)?;
            let recv: i64 = r.get(3)?;
            Ok(HostUsage {
                app: AppId(path),
                host,
                bytes: iris_core::ByteCounts {
                    sent: sent as u64,
                    recv: recv as u64,
                },
            })
        };
        // a window that starts mid-hour still counts that hour's bucket
        let from = Granularity::Hour.bucket_start(from_ms) as i64;
        let result = match app {
            Some(app) => self
                .conn
                .prepare_cached(
                    "SELECT path, host, SUM(sent), SUM(recv) FROM host_usage
                     WHERE bucket >= ?1 AND bucket < ?2 AND path = ?3
                     GROUP BY path, host ORDER BY SUM(sent) + SUM(recv) DESC LIMIT ?4",
                )
                .and_then(|mut statement| {
                    statement
                        .query_map(params![from, to_ms as i64, app.as_str(), HOST_USAGE_LIMIT], row)?
                        .collect()
                }),
            None => self
                .conn
                .prepare_cached(
                    "SELECT path, host, SUM(sent), SUM(recv) FROM host_usage
                     WHERE bucket >= ?1 AND bucket < ?2
                     GROUP BY path, host ORDER BY SUM(sent) + SUM(recv) DESC LIMIT ?3",
                )
                .and_then(|mut statement| {
                    statement
                        .query_map(params![from, to_ms as i64, HOST_USAGE_LIMIT], row)?
                        .collect()
                }),
        };
        result.unwrap_or_else(|error| {
            tracing::warn!("could not read host usage: {error}");
            Vec::new()
        })
    }

    /// every host an app has exchanged data with, as recorded so far
    pub fn hosts_for(&self, app: &AppId) -> Vec<String> {
        self.fold_hosts(app, |hosts: &mut Vec<_>, host| hosts.push(host.to_owned()))
    }

    /// accumulate one app's distinct hosts directly from SQLite. a failed read
    /// returns the default instead of a partial result, just like [`Self::hosts_for`].
    pub fn fold_hosts<T: Default>(&self, app: &AppId, mut add: impl FnMut(&mut T, &str)) -> T {
        self.write_unwritten();
        self.conn
            .prepare_cached("SELECT DISTINCT host FROM host_usage WHERE path = ?1")
            .and_then(|mut statement| {
                let mut rows = statement.query([app.as_str()])?;
                let mut result = T::default();
                while let Some(row) = rows.next()? {
                    add(&mut result, row.get_ref(0)?.as_str()?);
                }
                Ok(result)
            })
            .unwrap_or_default()
    }

    pub fn fingerprint(&self, path: &str) -> Option<Fingerprint> {
        self.conn
            .query_row(
                "SELECT size, modified_ms, signer FROM app_fingerprint WHERE path = ?1",
                [path],
                |row| {
                    Ok(Fingerprint {
                        size: row.get::<_, i64>(0)? as u64,
                        modified_ms: row.get::<_, i64>(1)? as u64,
                        signer: row.get(2)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    /// swap in an app's current file fingerprint, returning the one it replaces
    pub fn replace_fingerprint(&self, path: &str, current: &Fingerprint) -> Option<Fingerprint> {
        let previous = self.fingerprint(path);
        if previous.as_ref() == Some(current) {
            return previous;
        }
        if let Err(error) = self.conn.execute(
            "INSERT INTO app_fingerprint(path, size, modified_ms, signer) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(path) DO UPDATE SET size = ?2, modified_ms = ?3, signer = ?4",
            params![path, current.size as i64, current.modified_ms as i64, current.signer],
        ) {
            tracing::warn!("could not record fingerprint for {path}: {error}");
        }
        previous
    }

    /// remember the hardware address a gateway answered from, returning the
    /// address it answered from before when that differs
    pub fn replace_gateway_mac(&self, label: &str, mac: &str) -> Option<String> {
        let previous: Option<String> = self
            .conn
            .query_row("SELECT mac FROM gateway_seen WHERE label = ?1", [label], |row| row.get(0))
            .optional()
            .ok()
            .flatten();
        if let Err(error) = self.conn.execute(
            "INSERT INTO gateway_seen(label, mac) VALUES (?1, ?2)
             ON CONFLICT(label) DO UPDATE SET mac = ?2",
            params![label, mac],
        ) {
            tracing::warn!("could not record gateway address: {error}");
        }
        previous.filter(|previous| previous != mac)
    }

    /// add bytes to an app's current-minute usage bucket
    pub fn add_usage(&self, path: &str, at_ms: u64, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let bucket = Granularity::Minute.bucket_start(at_ms) as i64;
        if let Err(e) = self.conn.execute(
            USAGE_UPSERT,
            params![path, bucket, sent as i64, recv as i64],
        ) {
            tracing::warn!("could not record usage for {path}: {e}");
        }
    }

    /// add bytes to an adapter kind's current-minute usage bucket
    pub fn add_adapter_usage(&self, kind: AdapterKind, at_ms: u64, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let bucket = Granularity::Minute.bucket_start(at_ms) as i64;
        if let Err(e) = self.conn.execute(
            ADAPTER_USAGE_UPSERT,
            params![kind.as_str(), bucket, sent as i64, recv as i64],
        ) {
            tracing::warn!("could not record adapter usage: {e}");
        }
    }

    /// total bytes per adapter kind over a window, biggest first
    pub fn adapter_usage_totals(
        &self,
        from_ms: u64,
        to_ms: u64,
    ) -> Vec<(AdapterKind, iris_core::ByteCounts)> {
        self.write_unwritten();
        let mut stmt = match self.conn.prepare(
            "SELECT kind, SUM(sent), SUM(recv) FROM adapter_usage
             WHERE bucket >= ?1 AND bucket < ?2 GROUP BY kind
             ORDER BY SUM(sent) + SUM(recv) DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![from_ms as i64, to_ms as i64], |r| {
            let kind: String = r.get(0)?;
            let sent: i64 = r.get(1)?;
            let recv: i64 = r.get(2)?;
            Ok((kind, sent, recv))
        });
        match rows {
            Ok(rows) => rows
                .flatten()
                .filter_map(|(kind, sent, recv)| {
                    AdapterKind::parse(&kind).map(|k| {
                        (
                            k,
                            iris_core::ByteCounts {
                                sent: sent as u64,
                                recv: recv as u64,
                            },
                        )
                    })
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// per-app usage aggregated into the requested granularity over a window
    pub fn query_usage(&self, q: &UsageQuery) -> Vec<UsageBucket> {
        // Bound both the response and the in-progress rollup.
        const MAX_ROWS: usize = 200_000;
        self.read_usage(q, MAX_ROWS).unwrap_or_default()
    }

    fn read_usage(&self, q: &UsageQuery, limit: usize) -> Option<Vec<UsageBucket>> {
        use std::collections::BTreeMap;

        self.write_unwritten();
        // Walk usage_bucket (or the app's primary-key range) in time order.
        // Sorting every raw minute by path and derived interval in SQLite
        // otherwise spills weeks of history to a temporary file.
        let from = q.from_ms as i64;
        let to = q.to_ms as i64;
        let width = q.granularity.width_ms() as i64;
        let sql = if q.app.is_some() {
            "SELECT path, bucket, sent, recv FROM usage
             WHERE bucket >= ?1 AND bucket < ?2 AND path = ?3 ORDER BY bucket"
        } else {
            "SELECT path, bucket, sent, recv FROM usage
             WHERE bucket >= ?1 AND bucket < ?2 ORDER BY bucket"
        };
        let mut stmt = self.conn.prepare(sql).ok()?;
        let mut rows = match &q.app {
            Some(app) => stmt.query(params![from, to, app.as_str()]),
            None => stmt.query(params![from, to]),
        }
        .ok()?;

        let mut out = Vec::new();
        let mut sums = BTreeMap::<String, (i64, i64)>::new();
        let mut start = from / width * width;
        let mut first = from;
        let flush = |bucket: i64, sums: &mut BTreeMap<String, (i64, i64)>, out: &mut Vec<UsageBucket>| {
            out.extend(
                std::mem::take(sums).into_iter().map(|(path, (sent, recv))| UsageBucket {
                    app: AppId(path),
                    bucket_start_ms: bucket as u64,
                    bytes: iris_core::ByteCounts { sent: sent as u64, recv: recv as u64 },
                }),
            );
        };

        while let Some(row) = rows.next().ok()? {
            if out.len() + sums.len() == limit {
                // SQL still evaluates sums beyond LIMIT (including overflow)
                // and breaks ties within the cutoff bucket. Keep the original
                // grouped query for this case, on the same read snapshot.
                drop(sums);
                let remaining = (limit - out.len()) as i64;
                out.extend(self.query_usage_tail(q, first, remaining).ok()?);
                return Some(out);
            }
            let at: i64 = row.get(1).ok()?;
            let bucket = at / width * width;
            if bucket != start {
                flush(start, &mut sums, &mut out);
                start = bucket;
                first = at;
            }
            let path = row.get_ref(0).ok()?.as_str().ok()?;
            let sent: i64 = row.get(2).ok()?;
            let recv: i64 = row.get(3).ok()?;
            if let Some((up, down)) = sums.get_mut(path) {
                // SQL SUM on integer rows fails the entire query on overflow.
                *up = up.checked_add(sent)?;
                *down = down.checked_add(recv)?;
            } else {
                sums.insert(path.to_owned(), (sent, recv));
            }
        }
        flush(start, &mut sums, &mut out);
        Some(out)
    }

    fn query_usage_tail(
        &self,
        q: &UsageQuery,
        from: i64,
        limit: i64,
    ) -> rusqlite::Result<Vec<UsageBucket>> {
        let width = q.granularity.width_ms() as i64;
        let to = q.to_ms as i64;

        let run =
            |sql: &str, extra: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<Vec<UsageBucket>> {
                let mut stmt = self.conn.prepare(sql)?;
                let rows = stmt.query_map(extra, |r| {
                    let path: String = r.get(0)?;
                    let bucket: i64 = r.get(1)?;
                    let sent: i64 = r.get(2)?;
                    let recv: i64 = r.get(3)?;
                    Ok(UsageBucket {
                        app: AppId(path),
                        bucket_start_ms: bucket as u64,
                        bytes: iris_core::ByteCounts {
                            sent: sent as u64,
                            recv: recv as u64,
                        },
                    })
                })?;
                rows.collect()
            };

        if let Some(app) = &q.app {
            run(
                "SELECT path, (bucket / ?1) * ?1 AS b, SUM(sent), SUM(recv)
                 FROM usage WHERE bucket >= ?2 AND bucket < ?3 AND path = ?4
                 GROUP BY path, b ORDER BY b LIMIT ?5",
                params![width, from, to, app.as_str(), limit],
            )
        } else {
            run(
                "SELECT path, (bucket / ?1) * ?1 AS b, SUM(sent), SUM(recv)
                 FROM usage WHERE bucket >= ?2 AND bucket < ?3
                 GROUP BY path, b ORDER BY b LIMIT ?4",
                params![width, from, to, limit],
            )
        }
    }

    /// bytes sent and received over a window by one app, or by every app.
    /// the quota check asks every 10 s, so the counts not written yet are
    /// added here rather than written early
    pub fn usage_bytes(&self, app: Option<&AppId>, from_ms: u64, to_ms: u64) -> u64 {
        let (from, to) = (from_ms.min(i64::MAX as u64) as i64, to_ms.min(i64::MAX as u64) as i64);
        let unwritten = self.unwritten.borrow();
        let held = if (from..to).contains(&unwritten.minute) {
            let bytes = |(sent, recv): &(i64, i64)| sent.saturating_add(*recv);
            match app {
                Some(app) => unwritten.usage.get(app.as_str()).map_or(0, bytes),
                None => unwritten.usage.values().map(bytes).fold(0, i64::saturating_add),
            }
        } else {
            0
        };
        let stored = match app {
            Some(app) => self.conn.query_row(
                "SELECT COALESCE(SUM(sent + recv), 0) FROM usage WHERE path = ?1 AND bucket >= ?2 AND bucket < ?3",
                params![app.as_str(), from, to],
                |row| row.get::<_, i64>(0),
            ),
            None => self.conn.query_row(
                "SELECT COALESCE(SUM(sent + recv), 0) FROM usage WHERE bucket >= ?1 AND bucket < ?2",
                params![from, to],
                |row| row.get::<_, i64>(0),
            ),
        };
        stored.map_or(0, |stored| stored.saturating_add(held).max(0) as u64)
    }

    /// total bytes per app over a window, biggest first (for the Usage table)
    pub fn usage_totals(&self, from_ms: u64, to_ms: u64) -> Vec<(AppId, iris_core::ByteCounts)> {
        self.write_unwritten();
        let mut stmt = match self.conn.prepare(
            "SELECT path, SUM(sent), SUM(recv) FROM usage
             WHERE bucket >= ?1 AND bucket < ?2 GROUP BY path
             ORDER BY SUM(sent) + SUM(recv) DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(params![from_ms as i64, to_ms as i64], |r| {
            let path: String = r.get(0)?;
            let sent: i64 = r.get(1)?;
            let recv: i64 = r.get(2)?;
            Ok((
                AppId(path),
                iris_core::ByteCounts {
                    sent: sent as u64,
                    recv: recv as u64,
                },
            ))
        });
        rows.map(|r| r.flatten().collect()).unwrap_or_default()
    }

    pub fn insert_alert(&self, kind: &AlertKind, at_ms: u64) -> Alert {
        let kind_json = serde_json::to_string(kind).unwrap_or_default();
        // only trust last_insert_rowid when the insert actually wrote a row;
        // otherwise the returned Alert would carry a stale id for a row that was
        // never persisted
        let id = match self.conn.execute(
            "INSERT INTO alerts(at_ms, kind, acknowledged) VALUES (?1, ?2, 0)",
            params![at_ms as i64, kind_json],
        ) {
            Ok(rows) if rows > 0 => self.conn.last_insert_rowid(),
            Ok(_) => {
                tracing::warn!("alert insert wrote no rows");
                0
            }
            Err(e) => {
                tracing::warn!("could not persist alert: {e}");
                0
            }
        };
        if id > 0 {
            // Find the newest matching row past each retention limit. Its
            // unique id cuts off the older matches without building a set of
            // every id we keep. At or below the cap it returns NULL,
            // so the comparison deletes nothing.
            const KEEP_ACKED_ALERTS: i64 = 1000;
            let _ = self.conn.execute(
                "DELETE FROM alerts WHERE acknowledged = 1 AND id <= \
                 (SELECT id FROM alerts WHERE acknowledged = 1 ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                params![KEEP_ACKED_ALERTS],
            );
            if matches!(kind, AlertKind::Watch { .. }) {
                const KEEP_WATCH_ALERTS: i64 = 1000;
                let _ = self.conn.execute(
                    "DELETE FROM alerts WHERE kind LIKE '{\"kind\":\"watch\",%' AND id <= \
                     (SELECT id FROM alerts WHERE kind LIKE '{\"kind\":\"watch\",%' \
                      ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                    params![KEEP_WATCH_ALERTS],
                );
            }
            if matches!(kind, AlertKind::NewApp { .. }) {
                // notify mode never asks for an answer, so unanswered first-seen
                // alerts pile up for the life of the install without this
                const KEEP_NEW_APP_ALERTS: i64 = 500;
                let _ = self.conn.execute(
                    "DELETE FROM alerts WHERE acknowledged = 0 AND kind LIKE '{\"kind\":\"new_app\",%' \
                     AND id <= (SELECT id FROM alerts WHERE acknowledged = 0 \
                      AND kind LIKE '{\"kind\":\"new_app\",%' ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                    params![KEEP_NEW_APP_ALERTS],
                );
            }
            if matches!(kind, AlertKind::Plugin { .. }) {
                const KEEP_PLUGIN_ALERTS: i64 = 1000;
                let _ = self.conn.execute(
                    "DELETE FROM alerts WHERE kind LIKE '{\"kind\":\"plugin\",%' AND id <= \
                     (SELECT id FROM alerts WHERE kind LIKE '{\"kind\":\"plugin\",%' \
                      ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                    params![KEEP_PLUGIN_ALERTS],
                );
            }
        }
        Alert {
            id,
            at_ms,
            kind: kind.clone(),
            acknowledged: false,
        }
    }

    pub fn list_alerts(&self, unacked_only: bool) -> Vec<Alert> {
        let condition = if unacked_only {
            "acknowledged = 0"
        } else {
            "1 = 1"
        };
        self.list_alerts_where(condition, false)
    }

    /// pending connection decisions that may be shown in the prompt surface.
    /// the kind match runs in sql so the row limit never hides a prompt
    /// behind unread info alerts
    pub fn list_prompt_alerts(&self) -> Vec<Alert> {
        self.list_alerts_where(
            "acknowledged = 0 AND kind LIKE '{\"kind\":\"new_app\",%'",
            true,
        )
    }

    fn list_alerts_where(&self, condition: &str, promptable_only: bool) -> Vec<Alert> {
        let sql = format!(
            "SELECT id, at_ms, kind, acknowledged FROM alerts WHERE {condition} ORDER BY id DESC LIMIT 500"
        );
        let mut stmt = match self.conn.prepare(&sql) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let Ok(mut rows) = stmt.query([]) else {
            return Vec::new();
        };
        // Parse the JSON while SQLite still owns the text. A malformed row
        // is skipped without losing the other entries in this page.
        let read = |r: &rusqlite::Row<'_>| -> Option<Alert> {
            let id = r.get(0).ok()?;
            let at_ms: i64 = r.get(1).ok()?;
            let json = r.get_ref(2).ok()?.as_str().ok()?;
            let acknowledged: i64 = r.get(3).ok()?;
            let kind = serde_json::from_str::<AlertKind>(json).ok()?;
            if promptable_only
                && !matches!(
                    kind,
                    AlertKind::NewApp {
                        remote: Some(_),
                        direction: Some(_),
                        ..
                    }
                )
            {
                return None;
            }
            Some(Alert {
                id,
                at_ms: at_ms as u64,
                kind,
                acknowledged: acknowledged != 0,
            })
        };
        let mut out = Vec::new();
        while let Ok(Some(row)) = rows.next() {
            if let Some(alert) = read(row) {
                out.push(alert);
            }
        }
        out
    }

    pub fn ack_alert(&self, id: i64) {
        if let Err(e) = self.conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
            params![id],
        ) {
            tracing::warn!("could not ack alert {id}: {e}");
        }
    }

    /// drop usage buckets older than the cutoff to bound the file
    pub fn prune_usage(&self, older_than_ms: u64) {
        self.write_unwritten();
        if let Err(e) = self.conn.execute(
            "DELETE FROM usage WHERE bucket < ?1",
            params![older_than_ms as i64],
        ) {
            tracing::warn!("could not prune usage: {e}");
        }
        if let Err(e) = self.conn.execute(
            "DELETE FROM adapter_usage WHERE bucket < ?1",
            params![older_than_ms as i64],
        ) {
            tracing::warn!("could not prune adapter usage: {e}");
        }
        if let Err(e) = self.conn.execute(
            "DELETE FROM host_usage WHERE bucket < ?1",
            params![older_than_ms as i64],
        ) {
            tracing::warn!("could not prune host usage: {e}");
        }
    }

    /// fold already-coalesced drops into the blocked log, one upsert per row
    pub fn record_blocked(&mut self, rows: &[BlockedConnection]) {
        if rows.is_empty() {
            return;
        }
        let result = (|| -> rusqlite::Result<()> {
            let transaction = self.conn.transaction()?;
            {
                let mut statement = transaction.prepare_cached(
                    "INSERT INTO blocked(path, addr, port, protocol, direction, first_ms, last_ms, count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(path, addr, port, protocol, direction) DO UPDATE SET
                     first_ms = MIN(first_ms, ?6), last_ms = MAX(last_ms, ?7), count = count + ?8",
                )?;
                for row in rows {
                    statement.execute(params![
                        row.app.as_str(),
                        row.remote.addr.to_string(),
                        row.remote.port,
                        protocol_name(row.remote.protocol),
                        direction_name(row.direction),
                        row.first_ms as i64,
                        row.last_ms as i64,
                        row.count as i64
                    ])?;
                }
            }
            transaction.commit()
        })();
        if let Err(error) = result {
            tracing::warn!("could not record blocked connections: {error}");
        }
    }

    /// the most recently blocked connections, newest first
    pub fn list_blocked(&self, limit: u32) -> Vec<BlockedConnection> {
        let row = |r: &rusqlite::Row| {
            let path: String = r.get(0)?;
            let addr: String = r.get(1)?;
            let protocol: String = r.get(3)?;
            let direction: String = r.get(4)?;
            let first_ms: i64 = r.get(5)?;
            let last_ms: i64 = r.get(6)?;
            let count: i64 = r.get(7)?;
            Ok(BlockedConnection {
                app: AppId(path),
                remote: Endpoint {
                    addr: addr.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    port: r.get(2)?,
                    protocol: if protocol == "udp" { Protocol::Udp } else { Protocol::Tcp },
                },
                direction: if direction == "inbound" { Direction::Inbound } else { Direction::Outbound },
                first_ms: first_ms as u64,
                last_ms: last_ms as u64,
                count: count as u64,
            })
        };
        let result = self
            .conn
            .prepare_cached(
                "SELECT path, addr, port, protocol, direction, first_ms, last_ms, count FROM blocked
                 ORDER BY last_ms DESC LIMIT ?1",
            )
            .and_then(|mut statement| statement.query_map(params![limit], row)?.collect());
        result.unwrap_or_else(|error| {
            tracing::warn!("could not list blocked connections: {error}");
            Vec::new()
        })
    }

    /// drop blocked-log rows last seen before the cutoff, then all but the newest
    pub fn prune_blocked(&self, older_than_ms: u64) {
        if let Err(e) = self.conn.execute(
            "DELETE FROM blocked WHERE last_ms < ?1",
            params![older_than_ms as i64],
        ) {
            tracing::warn!("could not prune blocked connections: {e}");
        }
        if let Err(e) = self.conn.execute(
            "DELETE FROM blocked WHERE rowid NOT IN \
             (SELECT rowid FROM blocked ORDER BY last_ms DESC LIMIT ?1)",
            params![BLOCKED_KEEP],
        ) {
            tracing::warn!("could not bound blocked connections: {e}");
        }
    }

    /// record (or replace) the user's consent for a plugin
    pub fn set_plugin_grant(
        &self,
        id: &str,
        caps: &[String],
        egress: &[String],
        enabled: bool,
        at_ms: u64,
    ) {
        let caps_json = serde_json::to_string(caps).unwrap_or_else(|_| "[]".into());
        let egress_json = serde_json::to_string(egress).unwrap_or_else(|_| "[]".into());
        if let Err(e) = self.conn.execute(
            "INSERT INTO plugin_grants(id, caps, egress, enabled, granted_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               caps = ?2, egress = ?3, enabled = ?4, granted_at = ?5",
            params![id, caps_json, egress_json, enabled as i64, at_ms as i64],
        ) {
            tracing::warn!("could not record plugin grant for {id}: {e}");
        }
    }

    /// flip a granted plugin on or off; false when no grant exists
    pub fn set_plugin_enabled(&self, id: &str, enabled: bool) -> bool {
        match self.conn.execute(
            "UPDATE plugin_grants SET enabled = ?2 WHERE id = ?1",
            params![id, enabled as i64],
        ) {
            Ok(rows) => rows > 0,
            Err(e) => {
                tracing::warn!("could not update plugin grant for {id}: {e}");
                false
            }
        }
    }

    pub fn plugin_grant(&self, id: &str) -> Option<PluginGrant> {
        self.conn
            .query_row(
                "SELECT id, caps, egress, enabled, granted_at FROM plugin_grants WHERE id = ?1",
                params![id],
                grant_row,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_plugin_grants(&self) -> Vec<PluginGrant> {
        let mut stmt = match self
            .conn
            .prepare("SELECT id, caps, egress, enabled, granted_at FROM plugin_grants ORDER BY id")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], grant_row)
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// record a plugin's rule proposal. an identical pending proposal is
    /// returned rather than duplicated, and each source is capped to a bounded
    /// pending backlog, so a chatty plugin can neither flood the review UI nor
    /// grow the db without limit. None when the cap refused it.
    pub fn insert_proposal(
        &self,
        source: &str,
        rule: &Rule,
        reason: &str,
        at_ms: u64,
    ) -> Option<RuleProposal> {
        const MAX_PENDING_PER_SOURCE: i64 = 50;
        let rule_json = serde_json::to_string(rule).ok()?;
        let existing = self
            .conn
            .query_row(
                "SELECT id, reason, at_ms FROM rule_proposals
                 WHERE source = ?1 AND rule = ?2 AND state = 'pending'",
                params![source, rule_json],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        if let Some((id, reason, at_ms)) = existing {
            return Some(RuleProposal {
                id,
                source: source.to_string(),
                rule: rule.clone(),
                reason,
                at_ms: at_ms as u64,
                state: ProposalState::Pending,
            });
        }
        let pending: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM rule_proposals WHERE source = ?1 AND state = 'pending'",
                params![source],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if pending >= MAX_PENDING_PER_SOURCE {
            tracing::warn!("proposal backlog for {source} is full, refusing another");
            return None;
        }
        match self.conn.execute(
            "INSERT INTO rule_proposals(source, rule, reason, at_ms, state)
             VALUES (?1, ?2, ?3, ?4, 'pending')",
            params![source, rule_json, reason, at_ms as i64],
        ) {
            Ok(rows) if rows > 0 => Some(RuleProposal {
                id: self.conn.last_insert_rowid(),
                source: source.to_string(),
                rule: rule.clone(),
                reason: reason.to_string(),
                at_ms,
                state: ProposalState::Pending,
            }),
            Ok(_) => None,
            Err(e) => {
                tracing::warn!("could not persist proposal from {source}: {e}");
                None
            }
        }
    }

    /// recent proposals, newest first, pending and resolved alike so the review
    /// UI can show a short history
    pub fn list_proposals(&self) -> Vec<RuleProposal> {
        let mut stmt = match self.conn.prepare(
            "SELECT id, source, rule, reason, at_ms, state FROM rule_proposals
             ORDER BY id DESC LIMIT 200",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([], |r| {
            let id: i64 = r.get(0)?;
            let source: String = r.get(1)?;
            let rule_json: String = r.get(2)?;
            let reason: String = r.get(3)?;
            let at_ms: i64 = r.get(4)?;
            let state: String = r.get(5)?;
            Ok((id, source, rule_json, reason, at_ms, state))
        });
        let mut out = Vec::new();
        if let Ok(rows) = rows {
            for (id, source, rule_json, reason, at_ms, state) in rows.flatten() {
                let (Ok(rule), Some(state)) = (
                    serde_json::from_str::<Rule>(&rule_json),
                    ProposalState::parse(&state),
                ) else {
                    continue;
                };
                out.push(RuleProposal {
                    id,
                    source,
                    rule,
                    reason,
                    at_ms: at_ms as u64,
                    state,
                });
            }
        }
        out
    }

    /// settle a pending proposal; returns it (with the new state) so an
    /// accepting caller has the rule to apply. None when it does not exist or
    /// was already settled, so a race between two reviewers resolves once.
    pub fn resolve_proposal(&self, id: i64, accept: bool) -> Option<RuleProposal> {
        let state = if accept {
            ProposalState::Accepted
        } else {
            ProposalState::Rejected
        };
        let updated = self
            .conn
            .execute(
                "UPDATE rule_proposals SET state = ?2 WHERE id = ?1 AND state = 'pending'",
                params![id, state.as_str()],
            )
            .unwrap_or(0);
        if updated == 0 {
            return None;
        }
        self.conn
            .query_row(
                "SELECT source, rule, reason, at_ms FROM rule_proposals WHERE id = ?1",
                params![id],
                |r| {
                    let source: String = r.get(0)?;
                    let rule_json: String = r.get(1)?;
                    let reason: String = r.get(2)?;
                    let at_ms: i64 = r.get(3)?;
                    Ok((source, rule_json, reason, at_ms))
                },
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|(source, rule_json, reason, at_ms)| {
                serde_json::from_str::<Rule>(&rule_json)
                    .ok()
                    .map(|rule| RuleProposal {
                        id,
                        source,
                        rule,
                        reason,
                        at_ms: at_ms as u64,
                        state,
                    })
            })
    }

    pub fn first_seen(&self, path: &str) -> Option<u64> {
        self.conn
            .query_row(
                "SELECT first_seen FROM apps WHERE path = ?1",
                params![path],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|v| v as u64)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.write_unwritten();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_store_knows_whether_it_lives_on_disk() {
        assert!(Store::open_in_memory().unwrap().in_memory());
        let dir = std::env::temp_dir().join(format!("iris-store-disk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("iris.db")).unwrap();
        assert!(!store.in_memory());
        let cache: i64 = store
            .conn
            .query_row("PRAGMA cache_size", [], |row| row.get(0))
            .unwrap();
        assert_eq!(cache, -PAGE_CACHE_KIB);
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_database_is_set_aside_and_replaced() {
        let dir = std::env::temp_dir().join(format!("iris-store-garbage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iris.db");
        std::fs::write(&path, [0x5a; 8192]).unwrap();
        let store = Store::open(&path).unwrap();
        assert!(!store.in_memory());
        assert!(store.ensure_app("c:/x.exe", None, 1));
        assert_eq!(
            std::fs::read(path.with_extension("db.corrupt")).unwrap(),
            [0x5a; 8192]
        );
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watch_memory_reports_only_real_changes() {
        let store = super::Store::open_in_memory().expect("store");
        let old = super::Fingerprint { size: 10, modified_ms: 100, signer: None };
        let new = super::Fingerprint { size: 12, modified_ms: 200, signer: Some("Example Ltd".into()) };
        assert_eq!(store.replace_fingerprint("c:/a.exe", &old), None);
        assert_eq!(store.replace_fingerprint("c:/a.exe", &new), Some(old));
        assert_eq!(store.fingerprint("c:/a.exe"), Some(new));
        assert_eq!(store.replace_gateway_mac("Ethernet via 192.168.1.1", "aa"), None);
        assert_eq!(store.replace_gateway_mac("Ethernet via 192.168.1.1", "aa"), None);
        assert_eq!(
            store.replace_gateway_mac("Ethernet via 192.168.1.1", "bb").as_deref(),
            Some("aa")
        );
    }

    #[test]
    fn host_usage_accumulates_per_hour_and_ranks_biggest_first() {
        use iris_core::{ByteCounts, HostUsage};
        let mut store = super::Store::open_in_memory().expect("store");
        let app = super::AppId::from_path("c:\\apps\\game.exe");
        let row = |host: &str, recv| HostUsage {
            app: app.clone(),
            host: host.into(),
            bytes: ByteCounts { sent: 1, recv },
        };
        let hour = 3_600_000;
        store.record_host_usage(hour + 5, &[row("cdn.example", 100), row("api.example", 10)]);
        store.record_host_usage(hour + 900, &[row("cdn.example", 50)]);
        store.record_host_usage(2 * hour, &[row("api.example", 1000)]);

        let first_hour = store.host_usage(Some(&app), hour + 30_000, 2 * hour);
        assert_eq!(first_hour.len(), 2);
        assert_eq!(first_hour[0].host, "cdn.example");
        assert_eq!(first_hour[0].bytes, ByteCounts { sent: 2, recv: 150 });

        let all = store.host_usage(None, 0, 3 * hour);
        assert_eq!(all[0].host, "api.example");
        assert_eq!(all[0].bytes.recv, 1010);

        store.prune_usage(2 * hour);
        assert_eq!(store.host_usage(None, 0, 3 * hour).len(), 1);
    }

    #[test]
    fn host_history_folds_distinct_names_and_discards_partial_reads() {
        let s = Store::open_in_memory().unwrap();
        let app = AppId::from_path("app");
        s.conn
            .execute_batch(
                "INSERT INTO host_usage(path, host, bucket) VALUES
                 ('app', 'api.example', 0), ('app', 'api.example', 3600000),
                 ('app', 'cdn.example', 0), ('other', 'other.example', 0)",
            )
            .unwrap();
        let count = || s.fold_hosts(&app, |n: &mut usize, _| *n += 1);
        assert_eq!(count(), 2);
        let mut names = s.hosts_for(&app);
        names.sort();
        assert_eq!(names, ["api.example", "cdn.example"]);

        // SQLite allows a blob in a text column. Never return only the names
        // read before a conversion error.
        s.conn
            .execute("INSERT INTO host_usage(path, host, bucket) VALUES ('app', x'FF', 0)", [])
            .unwrap();
        assert_eq!(count(), 0);
        assert!(s.hosts_for(&app).is_empty());
    }

    #[test]
    fn blocked_drops_fold_into_one_row_per_remote_and_prune_by_age_and_count() {
        use iris_core::{BlockedConnection, Direction, Endpoint, Protocol};
        let mut store = super::Store::open_in_memory().expect("store");
        let row = |port, protocol, first_ms, last_ms, count| BlockedConnection {
            app: super::AppId::from_path("c:\\apps\\game.exe"),
            remote: Endpoint { addr: "203.0.113.7".parse().unwrap(), port, protocol },
            direction: Direction::Outbound,
            first_ms,
            last_ms,
            count,
        };
        store.record_blocked(&[row(443, Protocol::Tcp, 100, 200, 3), row(443, Protocol::Udp, 150, 150, 1)]);
        store.record_blocked(&[row(443, Protocol::Tcp, 50, 900, 2)]);

        let rows = store.list_blocked(10);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], row(443, Protocol::Tcp, 50, 900, 5));
        assert_eq!(rows[1], row(443, Protocol::Udp, 150, 150, 1));
        assert_eq!(store.list_blocked(1).len(), 1);

        store.prune_blocked(500);
        assert_eq!(store.list_blocked(10), vec![row(443, Protocol::Tcp, 50, 900, 5)]);

        let many: Vec<_> = (0..super::BLOCKED_KEEP as u64 + 3)
            .map(|n| row(n as u16 + 1000, Protocol::Tcp, 1000 + n, 1000 + n, 1))
            .collect();
        store.record_blocked(&many);
        store.prune_blocked(0);
        let kept = store.list_blocked(u32::MAX);
        assert_eq!(kept.len(), super::BLOCKED_KEEP as usize);
        assert!(kept.iter().all(|row| row.last_ms >= 1003));
    }

    use super::*;

    fn tick(
        at_ms: u64,
        apps: Vec<iris_core::AppSample>,
        adapters: Vec<iris_core::AdapterSample>,
    ) -> StatsTick {
        StatsTick {
            at_ms,
            total_rate_sent: apps.iter().map(|app| app.rate_sent).sum(),
            total_rate_recv: apps.iter().map(|app| app.rate_recv).sum(),
            apps,
            adapters,
            mode: iris_core::FirewallMode::default(),
        }
    }

    fn app(
        path: &str,
        name: Option<&str>,
        online: bool,
        sent: u64,
        recv: u64,
    ) -> iris_core::AppSample {
        iris_core::AppSample {
            app: AppId::from_path(path),
            name: name.map(str::to_owned),
            rate_sent: sent,
            rate_recv: recv,
            total: iris_core::ByteCounts { sent, recv },
            connections: 0,
            online,
            hosts: Vec::new(),
            processes: Vec::new(),
        }
    }

    fn adapter(kind: AdapterKind, sent: u64, recv: u64) -> iris_core::AdapterSample {
        iris_core::AdapterSample {
            kind,
            rate_sent: sent,
            rate_recv: recv,
            total: iris_core::ByteCounts { sent, recv },
        }
    }

    #[test]
    fn first_seen_fires_once() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.ensure_app("c:/x.exe", None, 100));
        assert!(!s.ensure_app("c:/x.exe", None, 200));
        assert_eq!(s.first_seen("c:/x.exe"), Some(100));
    }

    #[test]
    fn sweeping_inactive_apps_clears_only_the_named_ones() {
        let mut store = Store::open_in_memory().unwrap();
        for path in ["c:/keep.exe", "c:/gone-one.exe", "c:/gone-two.exe"] {
            store.ensure_app(path, None, 100);
        }
        assert_eq!(
            store.forget_apps(&["c:/gone-one.exe".into(), "c:/gone-two.exe".into()]),
            2
        );
        let left: Vec<String> = store.list_apps().into_iter().map(|app| app.app.0).collect();
        assert_eq!(left, vec!["c:/keep.exe".to_string()]);
    }

    #[test]
    fn sweeping_an_app_that_is_already_gone_reports_no_removal() {
        let mut store = Store::open_in_memory().unwrap();
        store.ensure_app("c:/keep.exe", None, 100);
        assert_eq!(store.forget_apps(&["c:/never-existed.exe".into()]), 0);
        assert_eq!(store.list_apps().len(), 1);
    }

    #[test]
    fn new_apps_are_pending_until_a_decision_is_saved() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.ensure_app("/usr/bin/new-app", None, 100));
        assert!(s.trusted_apps().is_empty());
        assert!(s.set_app_decision("/usr/bin/new-app", RuleAction::Allow));
        assert_eq!(s.trusted_apps(), vec!["/usr/bin/new-app".to_string()]);
        assert!(s.set_app_decision("/usr/bin/new-app", RuleAction::Block));
        assert!(s.trusted_apps().is_empty());
    }

    #[test]
    fn unanswered_first_seen_alerts_keep_only_the_newest() {
        let s = Store::open_in_memory().unwrap();
        let first = s.insert_alert(&AlertKind::NewApp { app: AppId::from_path("c:/0.exe"), remote: None, direction: None }, 0);
        for n in 1..=500 {
            let app = AppId::from_path(&format!("c:/{n}.exe"));
            s.insert_alert(&AlertKind::NewApp { app, remote: None, direction: None }, n);
        }
        let unanswered: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0", [], |r| r.get(0))
            .unwrap();
        assert_eq!(unanswered, 500);
        let oldest_left: i64 = s.conn.query_row("SELECT MIN(id) FROM alerts", [], |r| r.get(0)).unwrap();
        assert_eq!(oldest_left, first.id + 1);
    }

    #[test]
    fn history_rolls_up_partial_windows_in_time_then_path_order() {
        let s = Store::open_in_memory().unwrap();
        let minute = Granularity::Minute.width_ms();
        let hour = Granularity::Hour.width_ms();
        s.add_usage("earlier", 0, 100, 100);
        s.add_usage("z", minute, 2, 1);
        s.add_usage("a", minute * 2, 4, 3);
        s.add_usage("z", minute * 3, 5, 6);
        s.add_usage("a", hour, 7, 8);
        s.add_usage("later", hour + minute, 100, 100);
        let mut query = UsageQuery {
            app: None,
            from_ms: 1,
            to_ms: hour + minute,
            granularity: Granularity::Hour,
        };
        let row = |path: &str, bucket_start_ms, sent, recv| UsageBucket {
            app: AppId(path.into()),
            bucket_start_ms,
            bytes: iris_core::ByteCounts { sent, recv },
        };
        let expected = vec![row("a", 0, 4, 3), row("z", 0, 7, 7), row("a", hour, 7, 8)];
        assert_eq!(s.query_usage(&query), expected);
        for limit in 1..=expected.len() {
            assert_eq!(s.read_usage(&query, limit).unwrap(), expected[..limit]);
        }
        query.app = Some(AppId("a".into()));
        assert_eq!(s.query_usage(&query), [row("a", 0, 4, 3), row("a", hour, 7, 8)]);
    }

    #[test]
    fn history_overflow_still_fails_the_query_even_past_the_row_limit() {
        let s = Store::open_in_memory().unwrap();
        let hour = Granularity::Hour.width_ms();
        let query = UsageQuery {
            app: None,
            from_ms: 0,
            to_ms: hour * 3,
            granularity: Granularity::Hour,
        };
        s.add_usage("a", 0, 1, 0);
        s.add_usage("b", hour, 0, i64::MAX as u64);
        s.add_usage("b", hour + 60_000, 0, 1);
        assert!(s.query_usage(&query).is_empty());
        assert!(s.read_usage(&query, 1).is_none());
    }

    #[test]
    fn usage_bytes_sums_one_app_or_all_within_the_window() {
        let s = Store::open_in_memory().unwrap();
        s.add_usage("c:/x.exe", 1_000, 100, 200);
        s.add_usage("c:/y.exe", 61_000, 5, 5);
        s.add_usage("c:/x.exe", 121_000, 1, 1);
        assert_eq!(s.usage_bytes(Some(&AppId::from_path("c:/x.exe")), 0, 120_000), 300);
        assert_eq!(s.usage_bytes(None, 0, 120_000), 310);
        assert_eq!(s.usage_bytes(None, 60_000, u64::MAX), 12);
    }

    #[test]
    fn usage_accumulates_into_minute_buckets() {
        let s = Store::open_in_memory().unwrap();
        s.add_usage("c:/x.exe", 1_000, 100, 200);
        s.add_usage("c:/x.exe", 2_000, 50, 0); // same minute
        let totals = s.usage_totals(0, 120_000);
        assert_eq!(totals.len(), 1);
        assert_eq!(totals[0].1.sent, 150);
        assert_eq!(totals[0].1.recv, 200);
    }

    #[test]
    fn adapter_usage_accumulates_and_totals() {
        let s = Store::open_in_memory().unwrap();
        s.add_adapter_usage(AdapterKind::Wifi, 1_000, 100, 200);
        s.add_adapter_usage(AdapterKind::Wifi, 2_000, 50, 0); // same minute
        s.add_adapter_usage(AdapterKind::Vpn, 1_000, 10, 10);
        let totals = s.adapter_usage_totals(0, 120_000);
        assert_eq!(totals.len(), 2);
        assert_eq!(totals[0].0, AdapterKind::Wifi);
        assert_eq!(totals[0].1.sent, 150);
        assert_eq!(totals[0].1.recv, 200);
        assert_eq!(totals[1].0, AdapterKind::Vpn);
        // outside the window
        assert!(s.adapter_usage_totals(120_000, 240_000).is_empty());
    }

    #[test]
    fn record_tick_keeps_exact_totals_and_online_app_inventory() {
        let mut s = Store::open_in_memory().unwrap();
        let first = tick(
            1_000,
            vec![
                app("c:/online.exe", Some("Online"), true, 100, 200),
                app("c:/offline.exe", None, false, 10, 20),
            ],
            vec![
                adapter(AdapterKind::Wifi, 110, 220),
                adapter(AdapterKind::Vpn, 3, 4),
            ],
        );
        assert_eq!(
            s.record_tick(&first),
            vec![AppId::from_path("c:/online.exe")]
        );

        let second = tick(
            2_000,
            vec![
                app("c:/online.exe", Some("Online"), true, 5, 7),
                app("c:/offline.exe", Some("Now online"), true, 11, 13),
            ],
            vec![
                adapter(AdapterKind::Wifi, 16, 20),
                adapter(AdapterKind::Ethernet, 30, 40),
            ],
        );
        assert_eq!(
            s.record_tick(&second),
            vec![AppId::from_path("c:/offline.exe")]
        );

        assert_eq!(
            s.usage_totals(0, 60_000),
            vec![
                (
                    AppId::from_path("c:/online.exe"),
                    iris_core::ByteCounts {
                        sent: 105,
                        recv: 207
                    }
                ),
                (
                    AppId::from_path("c:/offline.exe"),
                    iris_core::ByteCounts { sent: 21, recv: 33 }
                )
            ]
        );
        assert_eq!(
            s.adapter_usage_totals(0, 60_000),
            vec![
                (
                    AdapterKind::Wifi,
                    iris_core::ByteCounts {
                        sent: 126,
                        recv: 240
                    }
                ),
                (
                    AdapterKind::Ethernet,
                    iris_core::ByteCounts { sent: 30, recv: 40 }
                ),
                (AdapterKind::Vpn, iris_core::ByteCounts { sent: 3, recv: 4 })
            ]
        );
        assert_eq!(
            s.list_apps(),
            vec![
                KnownApp {
                    app: AppId::from_path("c:/offline.exe"),
                    name: Some("Now online".to_string()),
                    last_seen: 2_000,
                    // these paths are fixtures, so nothing is on disk for them
                    installed: false
                },
                KnownApp {
                    app: AppId::from_path("c:/online.exe"),
                    name: Some("Online".to_string()),
                    last_seen: 1_000,
                    installed: false
                }
            ]
        );
    }

    #[test]
    fn record_tick_throttles_last_seen_without_delaying_name_changes() {
        let mut s = Store::open_in_memory().unwrap();
        s.record_tick(&tick(
            1_000,
            vec![app("c:/x.exe", Some("Old"), true, 0, 0)],
            Vec::new(),
        ));
        s.record_tick(&tick(
            2_000,
            vec![app("c:/x.exe", Some("Current"), true, 0, 0)],
            Vec::new(),
        ));
        let known = s.list_apps();
        assert_eq!(known[0].last_seen, 1_000);
        assert_eq!(known[0].name.as_deref(), Some("Current"));

        s.record_tick(&tick(
            61_000,
            vec![app("c:/x.exe", Some("Current"), true, 0, 0)],
            Vec::new(),
        ));
        assert_eq!(s.list_apps()[0].last_seen, 61_000);
    }

    #[test]
    fn last_seen_refreshes_share_the_first_tick_of_a_minute() {
        let mut s = Store::open_in_memory().unwrap();
        let online = |at, paths: &[&str]| {
            tick(
                at,
                paths
                    .iter()
                    .map(|path| app(path, None, true, 0, 0))
                    .collect(),
                Vec::new(),
            )
        };
        let changed = |s: &mut Store, at, paths: &[&str]| {
            let before = s.conn.total_changes();
            s.record_tick(&online(at, paths));
            s.conn.total_changes() - before
        };
        let both = ["c:/x.exe", "c:/y.exe"];
        s.record_tick(&online(1_000, &both[..1]));
        s.record_tick(&online(31_000, &both));
        assert_eq!(changed(&mut s, 60_500, &both), 2);
        assert_eq!(changed(&mut s, 61_500, &both), 0);
        assert_eq!(changed(&mut s, 91_500, &both), 0);
        assert_eq!(changed(&mut s, 120_200, &both), 2);
        assert!(s.list_apps().iter().all(|known| known.last_seen == 120_200));
    }

    #[test]
    fn idle_ticks_preserve_grace_rows_first_seen_and_inventory_changes() {
        let mut s = Store::open_in_memory().unwrap();
        let path = "c:/idle.exe";
        let online = |at, name| tick(at, vec![app(path, name, true, 0, 0)], vec![]);
        let quiet = tick(
            1_000,
            vec![app(path, None, false, 0, 0)],
            vec![adapter(AdapterKind::Wifi, 0, 0)],
        );
        assert!(s.record_tick(&quiet).is_empty());
        assert!(s.list_apps().is_empty());
        assert!(s.usage_totals(0, 60_000).is_empty());
        assert!(s.adapter_usage_totals(0, 60_000).is_empty());

        let first = online(2_000, Some("One"));
        assert_eq!(s.record_tick(&first), [AppId::from_path(path)]);
        assert!(s.record_tick(&first).is_empty());
        assert!(s.record_tick(&online(3_000, None)).is_empty());
        assert_eq!(s.list_apps()[0].name.as_deref(), Some("One"));
        assert!(s.forget_app(path));
        assert_eq!(s.record_tick(&online(4_000, None)), [AppId::from_path(path)]);
        assert!(s.record_tick(&online(5_000, Some("Two"))).is_empty());
        assert_eq!(s.list_apps()[0].name.as_deref(), Some("Two"));
        assert_eq!(s.list_apps()[0].last_seen, 4_000);
    }

    #[test]
    fn an_inventory_failure_rolls_back_traffic_and_first_seen_together() {
        let mut s = Store::open_in_memory().unwrap();
        s.conn
            .execute_batch(
                "CREATE TRIGGER reject_app BEFORE INSERT ON apps
                 WHEN NEW.path = 'c:/reject.exe'
                 BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
            )
            .unwrap();
        let data = tick(
            1_000,
            vec![
                app("c:/first.exe", None, true, 10, 20),
                app("c:/reject.exe", None, true, 0, 0),
            ],
            vec![adapter(AdapterKind::Wifi, 10, 20)],
        );
        assert!(s.record_tick(&data).is_empty());
        assert!(s.usage_totals(0, 60_000).is_empty());
        assert!(s.adapter_usage_totals(0, 60_000).is_empty());
        assert!(s.list_apps().is_empty());
    }

    #[test]
    fn record_tick_rolls_back_the_whole_batch_on_error() {
        let mut s = Store::open_in_memory().unwrap();
        s.conn
            .execute_batch(
                "CREATE TRIGGER reject_usage BEFORE INSERT ON usage
                 WHEN NEW.path = 'c:/reject.exe'
                 BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
            )
            .unwrap();

        s.record_tick(&tick(
            1_000,
            vec![
                app("c:/first.exe", None, false, 10, 20),
                app("c:/reject.exe", None, false, 30, 40),
            ],
            vec![adapter(AdapterKind::Wifi, 40, 60)],
        ));
        let next = tick(
            61_000,
            vec![app("c:/next.exe", None, true, 50, 60)],
            vec![adapter(AdapterKind::Wifi, 50, 60)],
        );

        assert!(s.record_tick(&next).is_empty());
        assert!(s.usage_totals(0, 120_000).is_empty());
        assert!(s.adapter_usage_totals(0, 120_000).is_empty());
        assert!(s.list_apps().is_empty());

        assert_eq!(s.record_tick(&next), [AppId::from_path("c:/next.exe")]);
        assert_eq!(s.usage_totals(0, 120_000)[0].1.recv, 60);
    }

    #[test]
    fn steady_traffic_reaches_sqlite_once_a_minute_and_reads_see_every_byte() {
        let mut s = Store::open_in_memory().unwrap();
        let written = |s: &Store, table: &str| -> Vec<(String, i64, i64, i64)> {
            let column = if table == "usage" { "path" } else { "kind" };
            s.conn
                .prepare(&format!(
                    "SELECT {column}, bucket, sent, recv FROM {table} ORDER BY bucket"
                ))
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let row = |name: &str, bucket, sent, recv| (name.to_owned(), bucket, sent, recv);
        let busy = |at| {
            tick(
                at,
                vec![app("c:/x.exe", None, false, 10, 20)],
                vec![adapter(AdapterKind::Wifi, 1, 2)],
            )
        };
        for at in [1_000, 2_000, 3_000] {
            assert!(s.record_tick(&busy(at)).is_empty());
        }
        assert!(written(&s, "usage").is_empty());
        assert!(written(&s, "adapter_usage").is_empty());

        assert_eq!(s.usage_bytes(None, 0, 60_000), 90);
        assert_eq!(s.usage_bytes(Some(&AppId::from_path("c:/x.exe")), 0, 60_000), 90);
        assert_eq!(s.usage_bytes(Some(&AppId::from_path("c:/y.exe")), 0, 60_000), 0);
        assert_eq!(s.usage_bytes(None, 60_000, 120_000), 0);
        assert!(written(&s, "usage").is_empty());

        assert_eq!(s.usage_totals(0, 60_000)[0].1.recv, 60);
        assert_eq!(written(&s, "usage"), [row("c:/x.exe", 0, 30, 60)]);
        assert_eq!(written(&s, "adapter_usage"), [row("wifi", 0, 3, 6)]);

        s.record_tick(&busy(4_000));
        s.record_tick(&busy(5_000));
        assert_eq!(written(&s, "usage"), [row("c:/x.exe", 0, 30, 60)]);
        s.record_tick(&tick(61_000, Vec::new(), Vec::new()));
        assert_eq!(written(&s, "usage"), [row("c:/x.exe", 0, 50, 100)]);
        assert_eq!(written(&s, "adapter_usage"), [row("wifi", 0, 5, 10)]);

        s.record_tick(&busy(62_000));
        s.record_tick(&busy(63_000));
        assert_eq!(written(&s, "usage"), [row("c:/x.exe", 0, 50, 100)]);
        assert_eq!(s.usage_bytes(None, 60_000, 120_000), 60);
        s.record_tick(&busy(121_000));
        assert_eq!(
            written(&s, "usage"),
            [row("c:/x.exe", 0, 50, 100), row("c:/x.exe", 60_000, 20, 40)]
        );
    }

    #[test]
    fn a_new_host_waits_for_its_minute_and_later_counts_for_a_read_or_the_hour() {
        use iris_core::{ByteCounts, HostUsage};
        let mut s = Store::open_in_memory().unwrap();
        let app = AppId::from_path("c:/x.exe");
        let row = |host: &str, recv| HostUsage {
            app: app.clone(),
            host: host.into(),
            bytes: ByteCounts { sent: 1, recv },
        };
        let written = |s: &Store| -> Vec<(String, i64, i64)> {
            s.conn
                .prepare("SELECT host, bucket, recv FROM host_usage ORDER BY bucket, host")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let hour = 3_600_000;
        let quiet = |at| tick(at, Vec::new(), Vec::new());
        s.record_host_usage(5, &[row("a.example", 10)]);
        s.record_host_usage(1_000, &[row("a.example", 20), row("b.example", 1)]);
        assert!(written(&s).is_empty());
        s.record_tick(&quiet(60_000));
        assert_eq!(
            written(&s),
            [("a.example".into(), 0, 30), ("b.example".into(), 0, 1)]
        );
        s.record_host_usage(61_000, &[row("a.example", 30)]);
        s.record_tick(&quiet(120_000));
        assert_eq!(written(&s)[0].2, 30);
        s.record_host_usage(hour, &[row("a.example", 5)]);
        assert_eq!(
            written(&s),
            [("a.example".into(), 0, 60), ("b.example".into(), 0, 1)]
        );
        s.record_host_usage(hour + 1_000, &[row("a.example", 7)]);
        assert_eq!(s.host_usage(Some(&app), hour, 2 * hour)[0].bytes.recv, 12);
        assert_eq!(written(&s)[2], ("a.example".into(), hour as i64, 12));
    }

    #[test]
    fn closing_the_store_writes_what_it_still_holds() {
        let dir = std::env::temp_dir().join(format!("iris-store-close-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("iris.db");
        let busy = |at| tick(at, vec![app("c:/x.exe", None, true, 10, 20)], Vec::new());
        {
            let mut s = Store::open(&path).unwrap();
            for at in [1_000, 2_000, 3_000] {
                s.record_tick(&busy(at));
            }
        }
        assert_eq!(Store::open(&path).unwrap().usage_bytes(None, 0, 60_000), 90);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn plugin_grants_roundtrip_and_toggle() {
        let s = Store::open_in_memory().unwrap();
        assert!(s.plugin_grant("com.example.rep").is_none());
        assert!(!s.set_plugin_enabled("com.example.rep", true));
        s.set_plugin_grant(
            "com.example.rep",
            &["observe:ticks".into(), "enrich:endpoint".into()],
            &["api.example.com:443".into()],
            true,
            1_000,
        );
        let g = s.plugin_grant("com.example.rep").unwrap();
        assert!(g.enabled);
        assert_eq!(g.caps.len(), 2);
        assert_eq!(g.egress, vec!["api.example.com:443".to_string()]);
        assert!(s.set_plugin_enabled("com.example.rep", false));
        assert!(!s.plugin_grant("com.example.rep").unwrap().enabled);
        assert_eq!(s.list_plugin_grants().len(), 1);
    }

    #[test]
    fn proposals_dedupe_cap_and_resolve_once() {
        let s = Store::open_in_memory().unwrap();
        let rule = iris_core::Rule::block_outbound(AppId("c:/evil.exe".into()));

        let p = s.insert_proposal("Rep", &rule, "known bad", 1_000).unwrap();
        assert_eq!(p.state, ProposalState::Pending);
        // the identical pending proposal comes back instead of stacking
        let again = s.insert_proposal("Rep", &rule, "still bad", 2_000).unwrap();
        assert_eq!(again.id, p.id);
        assert_eq!(s.list_proposals().len(), 1);

        // resolving settles it exactly once and hands back the rule to apply
        let accepted = s.resolve_proposal(p.id, true).unwrap();
        assert_eq!(accepted.state, ProposalState::Accepted);
        assert_eq!(accepted.rule, rule);
        assert!(s.resolve_proposal(p.id, false).is_none());

        // once settled, the same rule may be proposed afresh
        let fresh = s
            .insert_proposal("Rep", &rule, "back again", 3_000)
            .unwrap();
        assert_ne!(fresh.id, p.id);
        assert!(s.resolve_proposal(fresh.id, false).is_some());

        // a source's pending backlog is bounded
        for n in 0..60 {
            let r = iris_core::Rule::block_outbound(AppId(format!("c:/{n}.exe")));
            s.insert_proposal("Flood", &r, "x", 1);
        }
        let pending = s
            .list_proposals()
            .into_iter()
            .filter(|p| p.source == "Flood" && p.state == ProposalState::Pending)
            .count();
        assert_eq!(pending, 50);
    }

    #[test]
    fn alerts_roundtrip_and_ack() {
        let s = Store::open_in_memory().unwrap();
        let a = s.insert_alert(
            &AlertKind::NewApp {
                app: AppId("c:/x.exe".into()),
                remote: None,
                direction: None,
            },
            500,
        );
        assert_eq!(s.list_alerts(true).len(), 1);
        s.ack_alert(a.id);
        assert_eq!(s.list_alerts(true).len(), 0);
        assert_eq!(s.list_alerts(false).len(), 1);
    }

    #[test]
    fn alert_reads_skip_bad_rows_without_changing_order_or_prompt_selection() {
        let s = Store::open_in_memory().unwrap();
        let oldest = s.insert_alert(
            &AlertKind::Plugin {
                source: "fixture".into(),
                message: "first".into(),
            },
            1,
        );
        s.conn
            .execute_batch(
                r#"INSERT INTO alerts(at_ms, kind, acknowledged) VALUES
                    (2, '{"kind":"new_app",broken', 0),
                    (3, CAST('{"kind":"new_app","app":"blob"}' AS BLOB), 0),
                    (4, CAST(X'FFFE' AS TEXT), 0),
                    (5, '{"kind":"new_app","app":"legacy"}', 1);"#,
            )
            .unwrap();
        let newest = s.insert_alert(
            &AlertKind::NewApp {
                app: AppId("fixture".into()),
                remote: Some(iris_core::Endpoint {
                    addr: "192.0.2.1".parse().unwrap(),
                    port: 443,
                    protocol: iris_core::Protocol::Tcp,
                }),
                direction: Some(iris_core::Direction::Outbound),
            },
            6,
        );

        let all = s.list_alerts(false);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0], newest);
        assert_eq!(all[1].at_ms, 5);
        assert!(all[1].acknowledged);
        assert_eq!(all[2], oldest);
        assert_eq!(s.list_alerts(true), [newest.clone(), oldest]);
        assert_eq!(s.list_prompt_alerts(), [newest]);
    }

    #[test]
    fn prompt_alerts_stay_available_until_decided() {
        let s = Store::open_in_memory().unwrap();
        let prompt = s.insert_alert(
            &AlertKind::NewApp {
                app: AppId("c:/x.exe".into()),
                remote: Some(iris_core::Endpoint {
                    addr: "203.0.113.7".parse().unwrap(),
                    port: 443,
                    protocol: iris_core::Protocol::Tcp,
                }),
                direction: Some(iris_core::Direction::Outbound),
            },
            500,
        );
        s.insert_alert(
            &AlertKind::Plugin {
                source: "test".into(),
                message: "keep this history".into(),
            },
            501,
        );

        assert_eq!(s.list_prompt_alerts().len(), 1);
        assert_eq!(s.list_prompt_alerts()[0].id, prompt.id);
        s.ack_alert(prompt.id);
        assert!(s.list_prompt_alerts().is_empty());
        assert_eq!(s.list_alerts(false).len(), 2);
    }

    #[test]
    fn prompts_stay_listed_behind_many_unread_info_alerts() {
        let s = Store::open_in_memory().unwrap();
        let prompt = s.insert_alert(
            &AlertKind::NewApp {
                app: AppId("c:/x.exe".into()),
                remote: Some(iris_core::Endpoint {
                    addr: "203.0.113.7".parse().unwrap(),
                    port: 443,
                    protocol: iris_core::Protocol::Tcp,
                }),
                direction: Some(iris_core::Direction::Outbound),
            },
            500,
        );
        for index in 0..600 {
            s.insert_alert(
                &AlertKind::Plugin {
                    source: "plugin".into(),
                    message: index.to_string(),
                },
                501 + index,
            );
        }
        let prompts = s.list_prompt_alerts();
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].id, prompt.id);
    }

    #[test]
    fn alert_cutoffs_follow_matching_ids_across_gaps_and_other_kinds() {
        let s = Store::open_in_memory().unwrap();
        let other = AlertKind::Plugin { source: "fixture".into(), message: "other".into() };
        let watch = AlertKind::Watch {
            reason: iris_core::WatchReason::TrafficSpike,
            app: None,
            message: "watch".into(),
        };
        let oldest = s.insert_alert(&other, 100);
        let mut expected = vec![oldest.id];
        {
            let other = serde_json::to_string(&other).unwrap();
            let watch = serde_json::to_string(&watch).unwrap();
            let mut add = s.conn.prepare(
                "INSERT INTO alerts(id, at_ms, kind, acknowledged) VALUES (?1, 100, ?2, ?3)",
            ).unwrap();
            for n in 1..=1002i64 {
                add.execute(params![3 * n, other, 1]).unwrap();
                add.execute(params![3 * n + 1, watch, 0]).unwrap();
                // Keep 1,000 acknowledged rows and 999 prior watch rows.
                if n > 2 {
                    expected.push(3 * n);
                }
                if n > 3 {
                    expected.push(3 * n + 1);
                }
            }
        }
        expected.push(s.insert_alert(&watch, 1).id);
        let mut stmt = s.conn.prepare("SELECT id FROM alerts ORDER BY id").unwrap();
        let ids = stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap()
            .collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(ids, expected);
    }

    #[test]
    fn plugin_alert_history_is_bounded() {
        let s = Store::open_in_memory().unwrap();
        for index in 0..1001 {
            s.insert_alert(
                &AlertKind::Plugin {
                    source: "plugin".into(),
                    message: index.to_string(),
                },
                index,
            );
        }
        let count: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM alerts WHERE kind LIKE '{\"kind\":\"plugin\",%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1000);
    }
}
