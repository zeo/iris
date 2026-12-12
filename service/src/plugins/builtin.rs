//! compiled-in, first-party enrichers. these ship in the signed service binary,
//! so their trust boundary is the same as trusting the service itself; the
//! registry still asks each only about the target kinds it declares. anything
//! that needs the network or a secret is an out-of-process plugin instead, never
//! a built-in.

use iris_core::enrich::ip_scope;
use iris_core::{Annotation, AnnotationValue, EnrichTarget, Enricher, IpSet, Severity, TargetKind};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// labels each endpoint with its network scope (loopback, the LAN, the public
/// internet), so a connection row shows at a glance whether traffic is leaving
/// the machine. offline and instant, so it runs for every endpoint.
pub struct NetworkScope;

impl Enricher for NetworkScope {
    fn id(&self) -> &str {
        "iris.network-scope"
    }

    fn targets(&self) -> &[TargetKind] {
        &[TargetKind::Endpoint]
    }

    fn enrich(&self, target: &EnrichTarget) -> Vec<Annotation> {
        let EnrichTarget::Endpoint(ip) = target else {
            return Vec::new();
        };
        vec![Annotation::text(
            "net.scope",
            "Network",
            ip_scope(ip),
            Severity::Info,
        )]
    }
}

// Keep the Windows default in read-only image pages instead of copying the
// entire country database into private heap memory on every service start.
#[cfg(windows)]
const BUNDLED_COUNTRY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../app/src-ceri/resources/geo/dbip-country.mmdb"
));

/// labels public endpoints with their country from DB-IP Country Lite
/// (CC-BY-4.0). All lookups are offline.
pub struct Geo {
    reader: Option<maxminddb::Reader<Cow<'static, [u8]>>>,
}

impl Geo {
    pub fn new() -> Self {
        Self::from_path(Self::locate().as_deref())
    }

    fn from_path(path: Option<&Path>) -> Self {
        let reader = match path {
            Some(path) => Self::external(path)
                .map_err(maxminddb::MaxMindDbError::from)
                .and_then(maxminddb::Reader::from_source)
                .inspect(|_| tracing::info!("country database loaded from {}", path.display()))
                .inspect_err(|e| {
                    tracing::warn!("country database at {} unreadable: {e}", path.display())
                })
                .ok(),
            #[cfg(windows)]
            None => maxminddb::Reader::from_source(Cow::Borrowed(BUNDLED_COUNTRY))
                .inspect_err(|e| tracing::warn!("bundled country database unreadable: {e}"))
                .ok(),
            #[cfg(not(windows))]
            None => None,
        };
        if reader.is_none() {
            tracing::warn!("country database unavailable; endpoints stay without a country");
        }
        Geo { reader }
    }

    #[cfg(windows)]
    fn external(path: &Path) -> std::io::Result<Cow<'static, [u8]>> {
        use std::io::{Read, Seek};

        let mut file = std::fs::File::open(path)?;
        if file.metadata()?.len() == BUNDLED_COUNTRY.len() as u64 {
            if Self::matches_bundle(&mut file)? {
                return Ok(Cow::Borrowed(BUNDLED_COUNTRY));
            }
            file.rewind()?;
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Cow::Owned(bytes))
    }

    // Older installs may still have the identical sidecar. Compare in chunks
    // so an upgrade does not momentarily keep two full databases resident.
    #[cfg(windows)]
    fn matches_bundle(reader: &mut impl std::io::Read) -> std::io::Result<bool> {
        let mut buf = [0; 32 * 1024];
        for chunk in BUNDLED_COUNTRY.chunks(buf.len()) {
            let part = &mut buf[..chunk.len()];
            reader.read_exact(part)?;
            if part != chunk {
                return Ok(false);
            }
        }
        Ok(reader.read(&mut buf[..1])? == 0)
    }

    #[cfg(not(windows))]
    fn external(path: &Path) -> std::io::Result<Cow<'static, [u8]>> {
        std::fs::read(path).map(Cow::Owned)
    }

    /// Keep the existing override order, including sidecars from older installs.
    fn locate() -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(base) = std::env::var("ProgramData") {
            candidates.push(
                PathBuf::from(base)
                    .join("Iris")
                    .join("geo")
                    .join("dbip-country.mmdb"),
            );
        }
        #[cfg(target_os = "linux")]
        candidates.push(PathBuf::from("/usr/share/iris/geo/dbip-country.mmdb"));
        if let Some(dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        {
            candidates.push(dir.join("resources").join("geo").join("dbip-country.mmdb"));
            candidates.push(
                dir.join("..")
                    .join("resources")
                    .join("geo")
                    .join("dbip-country.mmdb"),
            );
        }
        candidates.into_iter().find(|p| p.is_file())
    }
}

impl Default for Geo {
    fn default() -> Self {
        Self::new()
    }
}

impl Enricher for Geo {
    fn id(&self) -> &str {
        "iris.geo"
    }

    fn targets(&self) -> &[TargetKind] {
        &[TargetKind::Endpoint]
    }

    fn enrich(&self, target: &EnrichTarget) -> Vec<Annotation> {
        let EnrichTarget::Endpoint(ip) = target else {
            return Vec::new();
        };
        let Some(reader) = &self.reader else {
            return Vec::new();
        };
        // only public addresses have a country; skip the doomed lookups
        if ip_scope(ip) != "Public internet" {
            return Vec::new();
        }
        let Ok(lookup) = reader.lookup(*ip) else {
            return Vec::new();
        };
        let Ok(Some(record)) = lookup.decode::<maxminddb::geoip2::Country>() else {
            return Vec::new();
        };
        let Some(name) = record.country.names.english.map(str::to_owned) else {
            return Vec::new();
        };
        vec![Annotation::text(
            "geo.country",
            "Country",
            name,
            Severity::Info,
        )]
    }
}

/// how often the watchlist file's mtime is re-checked at most
const WATCHLIST_RECHECK: Duration = Duration::from_secs(5);

/// flags endpoints on the user's watchlist under the Iris data directory,
/// one address or CIDR per line, `#` comments. offline by design; the file is
/// reloaded when its modification time changes. a hit is danger-severity, so
/// the monitor also raises an alert the first time such an endpoint is seen.
pub struct Watchlist {
    path: PathBuf,
    state: Mutex<WatchlistState>,
}

struct WatchlistState {
    set: IpSet,
    modified: Option<SystemTime>,
    checked: Option<Instant>,
}

impl Watchlist {
    pub fn new() -> Self {
        Watchlist {
            path: crate::paths::data_dir().join("watchlist.txt"),
            state: Mutex::new(WatchlistState {
                set: IpSet::default(),
                modified: None,
                checked: None,
            }),
        }
    }

    /// reload the list when the file changed, re-statting at most every few
    /// seconds so the per-endpoint path stays cheap
    fn refresh(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = state.checked {
            if at.elapsed() < WATCHLIST_RECHECK {
                return;
            }
        }
        state.checked = Some(Instant::now());
        let modified = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        if modified == state.modified {
            return;
        }
        state.modified = modified;
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let (set, rejected) = IpSet::parse(&text);
        for line in &rejected {
            tracing::warn!("watchlist entry not understood: {line}");
        }
        tracing::info!(entries = set.len(), "watchlist loaded");
        state.set = set;
    }

    fn hit(&self, ip: &std::net::IpAddr) -> bool {
        self.refresh();
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set
            .contains(ip)
    }
}

impl Default for Watchlist {
    fn default() -> Self {
        Self::new()
    }
}

impl Enricher for Watchlist {
    fn id(&self) -> &str {
        "iris.watchlist"
    }

    fn targets(&self) -> &[TargetKind] {
        &[TargetKind::Endpoint]
    }

    fn enrich(&self, target: &EnrichTarget) -> Vec<Annotation> {
        let EnrichTarget::Endpoint(ip) = target else {
            return Vec::new();
        };
        if !self.hit(ip) {
            return Vec::new();
        }
        vec![Annotation {
            key: "watchlist.hit".to_string(),
            label: "Watchlist".to_string(),
            value: AnnotationValue::Badge("Watched".to_string()),
            severity: Severity::Danger,
        }]
    }
}

#[cfg(all(test, windows))]
mod geo_tests {
    use super::*;

    #[test]
    fn embedded_country_is_readable_without_a_sidecar() {
        let geo = Geo::from_path(None);
        let sample = EnrichTarget::Endpoint("8.8.8.8".parse().unwrap());
        assert_eq!(geo.enrich(&sample)[0].key, "geo.country");
    }

    #[test]
    fn an_identical_legacy_sidecar_does_not_stay_on_the_heap() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../app/src-ceri/resources/geo/dbip-country.mmdb");
        assert!(matches!(Geo::external(&path).unwrap(), Cow::Borrowed(_)));
        let mut different = BUNDLED_COUNTRY.to_vec();
        *different.last_mut().unwrap() ^= 1;
        assert!(!Geo::matches_bundle(&mut different.as_slice()).unwrap());
    }

    #[test]
    fn a_bad_override_is_not_silently_replaced_by_the_default() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(Geo::from_path(Some(&path)).reader.is_none());
    }
}
