use crate::rule::FirewallMode;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// transport protocol for a flow or connection
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// direction of traffic relative to this host
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Inbound,
    Outbound,
}

/// the kind of network adapter a flow's local address is bound to, for the
/// per-adapter traffic breakdown
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    Vpn,
    Loopback,
    Other,
}

impl AdapterKind {
    /// the wire/storage name, matching the serde form
    pub fn as_str(self) -> &'static str {
        match self {
            AdapterKind::Ethernet => "ethernet",
            AdapterKind::Wifi => "wifi",
            AdapterKind::Vpn => "vpn",
            AdapterKind::Loopback => "loopback",
            AdapterKind::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<AdapterKind> {
        match s {
            "ethernet" => Some(AdapterKind::Ethernet),
            "wifi" => Some(AdapterKind::Wifi),
            "vpn" => Some(AdapterKind::Vpn),
            "loopback" => Some(AdapterKind::Loopback),
            "other" => Some(AdapterKind::Other),
            _ => None,
        }
    }
}

/// stable identity of an application image
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AppId(pub String);

impl AppId {
    /// normalize a raw image path according to the host filesystem
    pub fn from_path(path: &str) -> Self {
        let path = path.trim();
        #[cfg(windows)]
        return AppId(path.to_lowercase());
        #[cfg(not(windows))]
        return AppId(path.to_owned());
    }

    /// Normalize an owned image path without copying an already trimmed
    /// string. Keep full Unicode case mapping for non-ASCII Windows paths.
    pub fn from_owned_path(mut path: String) -> Self {
        if path.trim().len() != path.len() || (cfg!(windows) && !path.is_ascii()) {
            return Self::from_path(&path);
        }
        if cfg!(windows) {
            path.make_ascii_lowercase();
        }
        Self(path)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// the final path component, for display when no friendly name is known
    pub fn file_name(&self) -> &str {
        self.0
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.0)
    }
}

/// whether a Windows path names a file on another machine. merely looking at one
/// signs in to that machine as whoever looks, so a path someone else chose must
/// not be opened. a mapped drive is the user's own choice and does not count
pub fn is_network_path(path: &str) -> bool {
    let mut path = path.chars().map(|c| if c == '/' { '\\' } else { c });
    if !cfg!(windows) || path.next() != Some('\\') || path.next() != Some('\\') {
        return false;
    }
    // \\?\c:\ is a local file, while \\?\UNC\server\ is a remote one
    let rest: String = path.take(4).collect();
    !(rest.starts_with(r"?\") && rest.ends_with(':'))
}

/// an application retained in the durable Protect inventory
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownApp {
    pub app: AppId,
    pub name: Option<String>,
    pub last_seen: u64,
    /// whether the executable is still on disk. a rule cannot be enforced for an
    /// image that no longer exists, so the UI needs this to explain itself
    /// rather than show a block that enforces nothing.
    pub installed: bool,
}

/// a distinct remote endpoint a flow talks to
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub addr: IpAddr,
    pub port: u16,
    pub protocol: Protocol,
}

/// cumulative byte counters
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteCounts {
    pub sent: u64,
    pub recv: u64,
}

impl ByteCounts {
    pub fn add(&mut self, other: ByteCounts) {
        self.sent = self.sent.saturating_add(other.sent);
        self.recv = self.recv.saturating_add(other.recv);
    }

    pub fn total(&self) -> u64 {
        self.sent.saturating_add(self.recv)
    }
}

/// one open connection a process holds, for the activity drill-down
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conn {
    pub remote: Endpoint,
    /// the hostname the process resolved this endpoint from (captured from DNS),
    /// shown ahead of the raw address when known
    pub host: Option<String>,
    pub local_port: u16,
    pub direction: Direction,
    pub state: ConnState,
    pub rate_sent: u64,
    pub rate_recv: u64,
}

/// one running process under an app: its own throughput, totals, and connections
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcSample {
    pub pid: u32,
    /// the Windows service(s) hosted in this process, when it is a service host
    /// like svchost.exe, so the UI names the service instead of a bare pid
    pub service: Option<String>,
    pub rate_sent: u64,
    pub rate_recv: u64,
    pub total: ByteCounts,
    pub online: bool,
    pub conns: Vec<Conn>,
}

/// one app row for a sample tick: the aggregate across its processes, plus the
/// per-process breakdown for the tree. pushed to the UI ~1/sec.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSample {
    pub app: AppId,
    /// friendly display name if resolved, else None
    pub name: Option<String>,
    /// bytes/sec over the sample window, summed across processes
    pub rate_sent: u64,
    pub rate_recv: u64,
    /// cumulative counters for the session
    pub total: ByteCounts,
    /// open connection count across all processes
    pub connections: u32,
    /// whether any process is active now; false while the app lingers in the
    /// post-disconnect grace window
    pub online: bool,
    /// distinct remote hostnames or addresses for compact app-level views
    #[serde(default)]
    pub hosts: Vec<String>,
    /// the app's processes, each with its own rate, totals, and connections
    pub processes: Vec<ProcSample>,
}

/// one adapter kind's row in a sample tick: live rates plus session totals
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSample {
    pub kind: AdapterKind,
    pub rate_sent: u64,
    pub rate_recv: u64,
    pub total: ByteCounts,
}

/// one monitor sample tick: a wall-clock stamp plus every active app's sample
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatsTick {
    /// milliseconds since unix epoch, stamped by the monitor
    pub at_ms: u64,
    /// aggregate across all apps this tick
    pub total_rate_sent: u64,
    pub total_rate_recv: u64,
    pub apps: Vec<AppSample>,
    /// traffic split by adapter kind, for kinds seen this session
    pub adapters: Vec<AdapterSample>,
    /// the firewall mode in force when the tick was stamped
    pub mode: FirewallMode,
}

/// a live connection row for the activity table's drill-down
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveConnection {
    pub app: AppId,
    pub local_port: u16,
    pub remote: Endpoint,
    pub direction: Direction,
    pub state: ConnState,
}

/// TCP connection state, coarse-grained (UDP is always Active)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnState {
    Listen,
    Active,
    Closing,
}

#[cfg(test)]
mod app_id_tests {
    use super::AppId;

    #[test]
    fn owned_paths_match_borrowed_identity() {
        for path in [
            "",
            " \t\u{2003}",
            " C:/Program Files/Iris.exe  ",
            "C:/APP/ΣΙΣ.exe",
            "C:/İris/Å.exe",
            "\u{00a0}/opt/X/ß\u{2002}",
            "/opt/Iris/ß",
            "c:\\Program Files\\IRIS.exe",
        ] {
            assert_eq!(
                AppId::from_owned_path(path.to_owned()),
                AppId::from_path(path)
            );
        }
    }

    #[test]
    fn ordinary_owned_path_reuses_its_buffer() {
        let path = "C:/Program Files/Iris/IRIS.exe".to_owned();
        let data = path.as_ptr();
        let id = AppId::from_owned_path(path);
        assert_eq!(id.as_str().as_ptr(), data);
    }

    #[test]
    fn trims_image_paths() {
        assert_eq!(
            AppId::from_path("  /opt/Iris/app  ").as_str(),
            normalized("/opt/Iris/app")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn preserves_case_on_case_sensitive_hosts() {
        assert_ne!(
            AppId::from_path("/opt/Foo/app"),
            AppId::from_path("/opt/foo/app")
        );
    }

    fn normalized(_path: &str) -> &str {
        #[cfg(windows)]
        return "/opt/iris/app";
        #[cfg(not(windows))]
        return _path;
    }
}

#[cfg(all(test, windows))]
mod network_path_tests {
    use super::is_network_path;

    #[test]
    fn a_file_on_another_machine_is_told_from_a_local_one() {
        for path in [r"\\server\share\a.exe", "//server/share/a.exe", r"\\?\unc\server\share\a.exe", r"\\1.2.3.4\a"] {
            assert!(is_network_path(path), "{path}");
        }
        for path in [r"c:\apps\a.exe", r"\\?\c:\apps\a.exe", r"\apps\a.exe", "system", ""] {
            assert!(!is_network_path(path), "{path}");
        }
    }
}
