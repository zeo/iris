use crate::adapters::AdapterMap;
use crate::dns::{self, DnsMap};
use crate::proc::PidCache;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::UserTrace;
use ferrisetw::EventRecord;
use iris_core::{AdapterKind, Aggregator};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};

// Microsoft-Windows-Kernel-Network: per-app byte counts. manifest provider, so
// it enables in a normal user-mode trace given admin rights.
const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
// Microsoft-Windows-DNS-Client: the names processes resolve, for host labels.
const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
// DNS query-completed event that carries QueryName + resolved addresses
const DNS_QUERY_COMPLETE: u16 = 3008;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Copy)]
enum Dir {
    Sent,
    Recv,
}

// KERNEL_NETWORK_TASK send/recv ids: TCP v4 10/11, TCP v6 26/27, UDP v4 42/43,
// UDP v6 58/59.
fn direction(event_id: u16) -> Option<Dir> {
    match event_id {
        10 | 26 | 42 | 58 => Some(Dir::Sent),
        11 | 27 | 43 | 59 => Some(Dir::Recv),
        _ => None,
    }
}

/// a running ETW monitor: attributes network bytes to processes and records the
/// DNS names they resolve. the two providers run in separate sessions so a DNS
/// session that fails to start never takes byte capture down with it. dropping
/// (or `stop`) ends both.
pub struct Monitor {
    net_trace: Option<UserTrace>,
    dns_trace: Option<UserTrace>,
    cache: Arc<Mutex<PidCache>>,
    adapters: Arc<AdapterMap>,
    /// millisecond timestamp of the last byte event the network callback saw.
    /// the service samples this on a slow cadence; a silent ETW session death
    /// (controller stopped the trace out from under us) shows up as an old stamp
    /// while connections keep flowing, which is the one symptom we can act on.
    last_event_ms: Arc<AtomicU64>,
}

impl Monitor {
    pub fn start(agg: Arc<Mutex<Aggregator>>, dns_map: DnsMap) -> anyhow::Result<Monitor> {
        let cache = Arc::new(Mutex::new(PidCache::new()));
        let adapters = Arc::new(AdapterMap::new());
        let last_event_ms = Arc::new(AtomicU64::new(now_ms()));

        // byte counts, required
        let net_agg = agg;
        let net_cache = cache.clone();
        let net_adapters = adapters.clone();
        let net_stamp = last_event_ms.clone();
        let net_cb = move |record: &EventRecord, locator: &SchemaLocator| {
            net_stamp.store(now_ms(), Ordering::Relaxed);
            on_net_event(record, locator, &net_agg, &net_cache, &net_adapters);
        };
        let net_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
            .add_callback(net_cb)
            .build();
        // stop any leaked session from a previous ungraceful exit, else the
        // create fails with AlreadyExist and byte capture silently dies
        stop_stale_session("iris-net");
        stop_stale_session("iris-dns");

        let net_trace = UserTrace::new()
            .named("iris-net".to_string())
            .enable(net_provider)
            .start_and_process()
            .map_err(|e| {
                anyhow::anyhow!("failed to start ETW network trace (admin required): {e:?}")
            })?;
        tracing::info!("ETW network trace running");

        // DNS names, best effort; the connection view still works on raw ip
        let dns_cb = move |record: &EventRecord, locator: &SchemaLocator| {
            on_dns_event(record, locator, &dns_map);
        };
        let dns_provider = Provider::by_guid(DNS_CLIENT_GUID)
            .add_callback(dns_cb)
            .build();
        let dns_trace = UserTrace::new()
            .named("iris-dns".to_string())
            .enable(dns_provider)
            .start_and_process()
            .map_err(|e| tracing::warn!("DNS name capture unavailable: {e:?}"))
            .ok();

        Ok(Monitor {
            net_trace: Some(net_trace),
            dns_trace,
            cache,
            adapters,
            last_event_ms,
        })
    }

    /// milliseconds since the last captured byte event. large values mean the
    /// trace stopped delivering (or traffic genuinely went quiet); the caller
    /// compares against its own connection view to tell those apart.
    pub fn ms_since_last_event(&self) -> u64 {
        now_ms().saturating_sub(self.last_event_ms.load(Ordering::Relaxed))
    }

    /// stop leaked ETW sessions by name, for a caller restarting capture after
    /// a stalled session. same cleanup `start` runs before creating its traces.
    pub fn stop_leaked_sessions() {
        stop_stale_session("iris-net");
        stop_stale_session("iris-dns");
    }

    /// clear the PID->path cache; called periodically to bound PID-reuse staleness
    pub fn clear_cache(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    /// rebuild the address-to-adapter table; called on a slow cadence so an
    /// adapter change is picked up even without a lookup miss
    pub fn refresh_adapters(&self) {
        self.adapters.refresh();
    }

    pub fn stop(mut self) {
        if let Some(t) = self.net_trace.take() {
            let _ = t.stop();
        }
        if let Some(t) = self.dns_trace.take() {
            let _ = t.stop();
        }
    }
}

// stop a real-time ETW session by name if it leaked from an ungraceful exit,
// ignoring the "not found" case, so the fresh trace can be created
fn stop_stale_session(name: &str) {
    unsafe {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        const NAME_ROOM: usize = 1024;
        let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2 * NAME_ROOM;
        // EVENT_TRACE_PROPERTIES holds 64-bit fields and needs 8-byte alignment,
        // which a Vec<u8> does not guarantee; back the blob with u64 storage so
        // the cast pointer is properly aligned
        let mut buf = vec![0u64; size.div_ceil(std::mem::size_of::<u64>())];
        let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*props).Wnode.BufferSize = size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*props).LogFileNameOffset =
            (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + NAME_ROOM) as u32;
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_w.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

/// what the byte counts need from one send or receive
#[derive(Debug, PartialEq)]
struct NetEvent {
    pid: u32,
    size: u32,
    /// the end expected to be local for the event's direction, then the other
    ends: Option<(IpAddr, IpAddr)>,
    local_port: u16,
}

fn payload(record: &EventRecord) -> &[u8] {
    const _: () = assert!(size_of::<EventRecord>() == size_of::<EVENT_RECORD>());
    // ferrisetw keeps the buffer to itself, but its record is a transparent
    // wrapper over EVENT_RECORD
    unsafe {
        let raw = &*std::ptr::from_ref(record).cast::<EVENT_RECORD>();
        if raw.UserData.is_null() {
            return &[];
        }
        std::slice::from_raw_parts(raw.UserData.cast(), raw.UserDataLength.into())
    }
}

/// read the packed fields every version 0 send and receive starts with: PID,
/// size, daddr, saddr, dport, sport. the schema parser hashes, allocates and
/// copies a name per field, too much for something that runs per packet
fn decode(event_id: u16, dir: Dir, payload: &[u8]) -> Option<NetEvent> {
    fn addresses<const N: usize>(bytes: &[u8]) -> Option<(IpAddr, IpAddr, &[u8])>
    where
        IpAddr: From<[u8; N]>,
    {
        let (daddr, rest) = bytes.split_first_chunk::<N>()?;
        let (saddr, rest) = rest.split_first_chunk::<N>()?;
        Some((IpAddr::from(*daddr), IpAddr::from(*saddr), rest))
    }

    let (pid, rest) = payload.split_first_chunk()?;
    let (size, rest) = rest.split_first_chunk()?;
    let (daddr, saddr, rest) = match event_id {
        26 | 27 | 58 | 59 => addresses::<16>(rest)?,
        _ => addresses::<4>(rest)?,
    };
    let (dport, rest) = rest.split_first_chunk()?;
    let (sport, _) = rest.split_first_chunk()?;
    let (ends, local_port) = match dir {
        Dir::Sent => ((saddr, daddr), sport),
        Dir::Recv => ((daddr, saddr), dport),
    };
    Some(NetEvent {
        pid: u32::from_ne_bytes(*pid),
        size: u32::from_ne_bytes(*size),
        ends: Some(ends),
        // the kernel stamps ports in network byte order
        local_port: u16::from_be_bytes(*local_port),
    })
}

/// the same fields looked up by name, for a layout [`decode`] does not know
fn parse(record: &EventRecord, locator: &SchemaLocator, dir: Dir) -> Option<NetEvent> {
    let schema = locator.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let (local, other, port) = match dir {
        Dir::Sent => ("saddr", "daddr", "sport"),
        Dir::Recv => ("daddr", "saddr", "dport"),
    };
    Some(NetEvent {
        pid: parser.try_parse("PID").ok()?,
        size: parser.try_parse("size").ok()?,
        ends: parser
            .try_parse(local)
            .ok()
            .zip(parser.try_parse(other).ok()),
        local_port: parser.try_parse(port).map_or(0, u16::from_be),
    })
}

fn on_net_event(
    record: &EventRecord,
    locator: &SchemaLocator,
    agg: &Arc<Mutex<Aggregator>>,
    cache: &Arc<Mutex<PidCache>>,
    adapters: &Arc<AdapterMap>,
) {
    let Some(dir) = direction(record.event_id()) else {
        return;
    };
    let decoded = match record.version() {
        0 => decode(record.event_id(), dir, payload(record)),
        _ => None,
    };
    let Some(NetEvent {
        pid,
        size,
        ends,
        local_port,
    }) = decoded.or_else(|| parse(record, locator, dir))
    else {
        return;
    };
    if pid == 0 || size == 0 {
        return;
    }

    let path = cache.lock().ok().and_then(|mut c| c.resolve(pid));
    let Some(path) = path else {
        return;
    };

    // the map falls back to the other end when the local one misses
    let (kind, remote) = match ends {
        Some((local, remote)) => (adapters.kind_for(local, remote), Some(remote)),
        None => (AdapterKind::Other, None),
    };
    let (sent, recv) = match dir {
        Dir::Sent => (size as u64, 0),
        Dir::Recv => (0, size as u64),
    };

    if let Ok(mut a) = agg.lock() {
        a.record(pid, &path, None, kind, sent, recv);
        if let Some(remote) = remote.filter(|remote| !remote.is_loopback()) {
            a.record_remote(&path, remote, local_port, sent, recv);
        }
    }
}

fn on_dns_event(record: &EventRecord, locator: &SchemaLocator, map: &DnsMap) {
    if record.event_id() != DNS_QUERY_COMPLETE {
        return;
    }
    let Ok(schema) = locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let host: String = match parser.try_parse("QueryName") {
        Ok(h) => h,
        Err(_) => return,
    };
    let results: String = parser.try_parse("QueryResults").unwrap_or_default();
    dns::record_results(map, &host, &results);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use windows::core::GUID;

    fn with_record<T>(
        event_id: u16,
        payload: &mut [u8],
        read: impl FnOnce(&EventRecord) -> T,
    ) -> T {
        let mut raw = EVENT_RECORD::default();
        raw.EventHeader.ProviderId = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
        raw.EventHeader.EventDescriptor.Id = event_id;
        raw.UserData = payload.as_mut_ptr().cast();
        raw.UserDataLength = payload.len() as u16;
        read(unsafe { &*std::ptr::from_ref(&raw).cast::<EventRecord>() })
    }

    fn packet(daddr: &[u8], saddr: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(4321u32.to_ne_bytes());
        bytes.extend(1460u32.to_ne_bytes());
        bytes.extend(daddr);
        bytes.extend(saddr);
        bytes.extend(443u16.to_be_bytes());
        bytes.extend(50123u16.to_be_bytes());
        // startime, endtime, seqnum and connid, or a receive's shorter tail
        bytes.extend([7; 20]);
        bytes
    }

    // the schema comes from the provider's manifest on the machine running this
    #[test]
    fn packed_fields_match_the_provider_manifest() {
        let v6 = |last| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last).octets();
        let v4 = packet(&[203, 0, 113, 9], &[192, 0, 2, 5]);
        let v6 = packet(&v6(9), &v6(5));
        let locator = SchemaLocator::default();
        for (event_id, mut bytes) in [10, 11, 42, 43]
            .map(|id| (id, v4.clone()))
            .into_iter()
            .chain([26, 27, 58, 59].map(|id| (id, v6.clone())))
        {
            let dir = direction(event_id).unwrap();
            with_record(event_id, &mut bytes, |record| {
                let decoded = decode(event_id, dir, payload(record)).unwrap();
                assert_eq!((decoded.pid, decoded.size), (4321, 1460));
                let port = if matches!(dir, Dir::Sent) { 50123 } else { 443 };
                assert_eq!(decoded.local_port, port);
                let mut parsed = parse(record, &locator, dir).unwrap();
                // the parser refuses an address the manifest leaves untyped
                parsed.ends = parsed.ends.or(decoded.ends);
                assert_eq!(decoded, parsed, "event {event_id}");
            });
        }
    }

    #[test]
    fn a_short_payload_is_left_to_the_schema() {
        let mut bytes = packet(&[203, 0, 113, 9], &[192, 0, 2, 5]);
        assert!(decode(10, Dir::Sent, &bytes[..20]).is_some());
        assert!(decode(10, Dir::Sent, &bytes[..19]).is_none());
        assert!(decode(26, Dir::Sent, &bytes).is_none());
        with_record(10, &mut bytes[..0], |record| {
            assert!(payload(record).is_empty())
        });
    }
}
