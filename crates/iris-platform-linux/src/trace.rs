//! process ownership for short TCP flows from the kernel's
//! `sock:inet_sock_set_state` tracepoint

use crate::bpf::{DatagramCounter, DatagramFields};
use crate::proc;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{fence, Ordering};
use std::time::{Duration, Instant};

const PERF_TYPE_TRACEPOINT: u32 = 2;
const PERF_RECORD_LOST: u32 = 2;
const PERF_RECORD_SAMPLE: u32 = 9;
const PERF_SAMPLE_TID: u64 = 1 << 1;
const PERF_SAMPLE_RAW: u64 = 1 << 10;
const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
const DATA_PAGES: usize = 8;
// enough where only the first datagram of a process in a batch leaves a sample
const COUNTED_PAGES: usize = 1;
const STATE_PAGES: usize = 4;
const CONNECT_PAGES: usize = 2;
// perf_event_attr flag bit: wake readers by bytes written, not by sample count
const PERF_ATTR_WATERMARK: u64 = 1 << 14;
// _IOW('$', 6, char *) in the generic ioctl encoding (x86, arm, riscv, ...)
const PERF_EVENT_IOC_SET_FILTER: libc::c_ulong = (1 << 30)
    | ((std::mem::size_of::<*const libc::c_char>() as libc::c_ulong) << 16)
    | ((b'$' as libc::c_ulong) << 8)
    | 6;

// kernel-side filters, so the kernel drops samples the parsers below would
// drop anyway before it copies them into a ring or wakes this process. the
// send/recv tracepoints fire for every socket message on the machine (unix
// sockets, TCP, netlink), of which only UDP payload bytes are counted here.
// each list runs from the most to the least specific; the first the kernel
// accepts is kept, and userspace still applies every check itself.
const DATAGRAM_FILTERS: &[&str] = &[
    "protocol == 17 && (family == 2 || family == 10) && ret > 0 && !(flags & 2)",
    "protocol == 17 && (family == 2 || family == 10) && ret > 0",
];
// a state change made in hard irq, softirq or NMI context (common_flags 0x08,
// 0x10, 0x40) carries the pid of whatever task the interrupt landed on, so
// only changes a process makes itself, such as its connect or close, can name
// an owner; those wake the reader, the rest wait for the accounting tick
const OWNER_FILTERS: &[&str] = &[
    "protocol == 6 && sport != 0 && dport != 0 && !(common_flags & 0x58)",
    "protocol == 6",
];
const INTERRUPT_CONTEXT: u8 = 0x58;
const FLOW_FILTERS: &[&str] = &["protocol == 6"];
const CONNECT_FILTERS: &[&str] = &["protocol == 6 && newstate == 2 && dport != 0"];
const TCP_SYN_SENT: i32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
}

pub struct FlowOwner {
    pub key: FlowKey,
    pub pid: u32,
    pub path: String,
}

pub struct DatagramBytes {
    pub pid: u32,
    pub path: String,
    pub sent: u64,
    pub recv: u64,
}

pub struct OwnerListener {
    rings: Vec<PerfRing>,
    fields: Fields,
}

impl OwnerListener {
    pub fn open() -> io::Result<Self> {
        let (id, format) = state_event()?;
        let fields = Fields::parse(&format)?;
        let rings = open_event_rings(id, OWNER_FILTERS, Wakeup::EachSample, STATE_PAGES)?;
        Ok(Self { rings, fields })
    }

    /// the ring fds, readable once a sample arrives
    pub fn fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.rings.iter().map(|ring| ring.fd.as_raw_fd())
    }

    /// read every waiting sample without blocking
    pub fn drain(&mut self, owners: &mut Vec<FlowOwner>) {
        for ring in &mut self.rings {
            ring.drain(|sample| {
                let Some((pid, raw)) = parse_sample(sample) else {
                    return;
                };
                if self.fields.in_interrupt(raw) != Some(false) {
                    return;
                }
                let Some(key) = self.fields.flow(raw).filter(|key| key.local.1 != 0) else {
                    return;
                };
                let Some(path) = proc::image_path_of(pid) else {
                    return;
                };
                owners.push(FlowOwner { key, pid, path });
            });
        }
    }
}

/// every TCP state change, read on the accounting tick without waking anyone
pub struct FlowListener {
    rings: Vec<PerfRing>,
    fields: Fields,
}

impl FlowListener {
    pub fn open() -> io::Result<Self> {
        let (id, format) = state_event()?;
        let fields = Fields::parse(&format)?;
        let rings = open_event_rings(id, FLOW_FILTERS, Wakeup::HalfRing, STATE_PAGES)?;
        Ok(Self { rings, fields })
    }

    /// true once a ring's event has failed, so no more flows will arrive
    pub fn failed(&self) -> bool {
        let mut polls: Vec<libc::pollfd> = self
            .rings
            .iter()
            .map(|ring| libc::pollfd {
                fd: ring.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: polls is a live array of pollfd and its length is passed
        unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, 0) };
        polls
            .iter()
            .any(|poll| poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0)
    }

    /// read every waiting state change without blocking. `flows` gets the
    /// flow of each, including a connect whose local port is not yet chosen
    /// (port 0). false when a ring ran out of room and dropped changes, so
    /// some flows are missing
    pub fn drain(&mut self, flows: &mut Vec<FlowKey>) -> bool {
        let mut complete = true;
        for ring in &mut self.rings {
            ring.drain(|sample| {
                if let Some(key) = parse_record(sample).and_then(|(_, raw)| self.fields.flow(raw)) {
                    flows.push(key);
                }
            });
            complete &= !std::mem::take(&mut ring.lost);
        }
        complete
    }
}

/// a process putting a TCP socket on its way to `remote`
#[derive(Clone, Copy, Debug)]
pub struct Connect {
    /// where the kernel keeps the socket, the same until it is freed
    pub socket: usize,
    pub pid: u32,
    /// 0 unless the socket was bound first, as the port is chosen afterwards
    pub local_port: u16,
    pub remote: (IpAddr, u16),
}

/// each connect() to a TCP address, reported before its first packet is built
pub struct ConnectListener {
    rings: Vec<PerfRing>,
    fields: Fields,
    socket: Field,
    state: Field,
}

impl ConnectListener {
    pub fn open() -> io::Result<Self> {
        let (id, format) = state_event()?;
        let field = |name| find_field(&format, name);
        Ok(Self {
            fields: Fields::parse(&format)?,
            socket: field("skaddr")?,
            state: field("newstate")?,
            rings: open_event_rings(id, CONNECT_FILTERS, Wakeup::HalfRing, CONNECT_PAGES)?,
        })
    }

    /// the ring fds, readable once a ring is half full
    pub fn fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.rings.iter().map(|ring| ring.fd.as_raw_fd())
    }

    /// read every waiting connect without blocking
    pub fn drain(&mut self, mut visit: impl FnMut(Connect)) {
        for ring in &mut self.rings {
            ring.drain(|sample| {
                let Some((pid, raw)) = parse_sample(sample) else {
                    return;
                };
                if read_i32(raw, self.state) != Some(TCP_SYN_SENT) || self.fields.in_interrupt(raw) != Some(false) {
                    return;
                }
                let (Some(key), Some(socket)) = (self.fields.flow(raw), read_array(raw, self.socket)) else {
                    return;
                };
                visit(Connect {
                    socket: usize::from_ne_bytes(socket),
                    pid,
                    local_port: key.local.1,
                    remote: (key.remote.0.to_canonical(), key.remote.1),
                });
            });
        }
    }
}

fn state_event() -> io::Result<(u64, String)> {
    let root = trace_root().ok_or_else(|| io::Error::other("tracefs is unavailable"))?;
    let event = root.join("events/sock/inet_sock_set_state");
    Ok((read_event_id(&event)?, std::fs::read_to_string(event.join("format"))?))
}

pub struct DatagramListener {
    rings: Vec<DatagramRing>,
    /// adds up in the kernel what the rings would be too small for
    counter: Option<DatagramCounter>,
    exec_rings: Vec<PerfRing>,
    exec_fields: ExecFields,
    exec_paths: HashMap<u32, (String, Instant)>,
}

impl DatagramListener {
    pub fn open() -> io::Result<Self> {
        let counter = DatagramCounter::new()
            .inspect_err(|error| tracing::info!("fast UDP traffic is counted in part: {error}"))
            .ok();
        let mut rings = open_datagram_rings("sock_send_length", true, counter.as_ref())?;
        rings.extend(open_datagram_rings("sock_recv_length", false, counter.as_ref())?);
        let root = trace_root().ok_or_else(|| io::Error::other("tracefs is unavailable"))?;
        let exec = root.join("events/sched/sched_process_exec");
        let exec_id = read_event_id(&exec)?;
        let exec_fields = ExecFields::parse(&std::fs::read_to_string(exec.join("format"))?)?;
        // exec paths only matter once a datagram needs one, so their rings
        // wake the reader only when half full rather than on every exec
        let exec_rings = open_event_rings(exec_id, &[], Wakeup::HalfRing, DATA_PAGES)?;
        Ok(Self {
            rings,
            counter,
            exec_rings,
            exec_fields,
            exec_paths: HashMap::new(),
        })
    }

    /// the datagram ring fds, readable from their first waiting sample
    pub fn datagram_fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.rings.iter().map(|source| source.ring.fd.as_raw_fd())
    }

    /// the exec ring fds, readable once a ring is half full
    pub fn exec_fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        self.exec_rings.iter().map(|ring| ring.fd.as_raw_fd())
    }

    /// read every waiting sample without blocking; true when any datagram
    /// sample was waiting
    pub fn drain(&mut self, bytes: &mut Vec<DatagramBytes>) -> bool {
        for ring in &mut self.exec_rings {
            ring.drain(|sample| {
                if let Some((pid, path)) = self.exec_fields.path(sample) {
                    self.exec_paths.insert(pid, (path, Instant::now()));
                }
            });
        }
        self.exec_paths
            .retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(30));
        crate::monitor::release_spare(&mut self.exec_paths);

        // a batch can hold a sample per datagram, so each sender's path is
        // looked up once for the batch instead of once per datagram
        let mut totals: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut samples = 0;
        if let Some(counter) = &self.counter {
            counter.take(|pid, sent, recv| {
                totals.insert(pid, (sent, recv));
                samples += 1;
            });
        }
        for source in &mut self.rings {
            samples += source.ring.drain(|sample| {
                if source.counted {
                    return;
                }
                let Some((pid, raw)) = parse_sample(sample) else {
                    return;
                };
                let Some(count) = source.fields.bytes(raw) else {
                    return;
                };
                let total = totals.entry(pid).or_default();
                if source.sent {
                    total.0 = total.0.saturating_add(count);
                } else {
                    total.1 = total.1.saturating_add(count);
                }
            });
        }
        bytes.extend(totals.into_iter().filter_map(|(pid, (sent, recv))| {
            let path = proc::image_path_of(pid)
                .or_else(|| self.exec_paths.get(&pid).map(|(path, _)| path.to_owned()))?;
            Some(DatagramBytes {
                pid,
                path,
                sent,
                recv,
            })
        }));
        samples > 0
    }
}

struct DatagramRing {
    ring: PerfRing,
    fields: LengthFields,
    sent: bool,
    /// its bytes are in the counter, and a sample only says there are some
    counted: bool,
}

fn open_datagram_rings(name: &str, sent: bool, counter: Option<&DatagramCounter>) -> io::Result<Vec<DatagramRing>> {
    let root = trace_root().ok_or_else(|| io::Error::other("tracefs is unavailable"))?;
    let event = root.join("events/sock").join(name);
    let id = read_event_id(&event)?;
    let fields = LengthFields::parse(&std::fs::read_to_string(event.join("format"))?)?;
    let open = |pages| open_event_rings(id, DATAGRAM_FILTERS, Wakeup::EachSample, pages);
    let counted = counter.map(|counter| {
        let rings = open(COUNTED_PAGES)?;
        counter.count(&rings[0].fd, &fields.at(), sent).map(|()| rings)
    });
    let (rings, counted) = match counted {
        Some(Ok(rings)) => (rings, true),
        Some(Err(error)) => {
            tracing::info!("fast UDP traffic is counted in part: {error}");
            (open(DATA_PAGES)?, false)
        }
        None => (open(DATA_PAGES)?, false),
    };
    Ok(rings
        .into_iter()
        .map(|ring| DatagramRing { ring, fields, sent, counted })
        .collect())
}

fn read_event_id(event: &Path) -> io::Result<u64> {
    std::fs::read_to_string(event.join("id"))?
        .trim()
        .parse::<u64>()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn open_event_rings(
    id: u64,
    filters: &[&str],
    wakeup: Wakeup,
    pages: usize,
) -> io::Result<Vec<PerfRing>> {
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) }.max(1) as i32;
    let rings = (0..cpus)
        .filter_map(|cpu| PerfRing::open(id, cpu, filters, wakeup, pages).ok())
        .collect::<Vec<_>>();
    if rings.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot open tracepoint on any CPU",
        ));
    }
    Ok(rings)
}

fn trace_root() -> Option<&'static Path> {
    [
        Path::new("/sys/kernel/tracing"),
        Path::new("/sys/kernel/debug/tracing"),
    ]
    .into_iter()
    .find(|root| root.join("events/sock/inet_sock_set_state/id").is_file())
}

#[repr(C)]
#[derive(Default)]
struct PerfEventAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
}

/// when a ring's fd polls readable
#[derive(Clone, Copy)]
enum Wakeup {
    EachSample,
    HalfRing,
}

/// tells when the machine was suspended. the kernel takes the event of every CPU
/// that suspending turns off out of use and never puts it back, so the listeners
/// here have to be opened again. a clock that was set looks the same
pub struct Resumed {
    timer: std::fs::File,
}

impl Resumed {
    pub fn open() -> io::Result<Self> {
        // SAFETY: timerfd_create takes no pointers; a valid fd is owned from here on
        let fd = unsafe { libc::timerfd_create(libc::CLOCK_REALTIME, libc::TFD_CLOEXEC | libc::TFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by timerfd_create and nothing else owns it
        let timer = unsafe { OwnedFd::from_raw_fd(fd) };
        // never due, but a resume or a set clock ends the wait for it
        let mut due: libc::itimerspec = unsafe { std::mem::zeroed() };
        due.it_value.tv_sec = libc::time_t::MAX;
        let flags = libc::TFD_TIMER_ABSTIME | libc::TFD_TIMER_CANCEL_ON_SET;
        // SAFETY: due is a live itimerspec, and the old value is not asked for
        if unsafe { libc::timerfd_settime(fd, flags, &due, std::ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { timer: timer.into() })
    }

    /// readable once the machine is back
    pub fn fd(&self) -> RawFd {
        self.timer.as_raw_fd()
    }

    /// whether the machine was suspended since this was last asked
    pub fn take(&self) -> bool {
        use std::io::Read;
        let waited = (&self.timer).read(&mut [0; 8]);
        waited.is_err_and(|error| error.raw_os_error() == Some(libc::ECANCELED))
    }
}

/// replace a listener that is in use with a new one, or keep what is left of it
pub fn reopen<T>(listener: &mut Option<T>, open: impl FnOnce() -> io::Result<T>) {
    if listener.is_some() {
        match open() {
            Ok(opened) => *listener = Some(opened),
            Err(error) => tracing::warn!("kernel reports are incomplete after a suspend: {error}"),
        }
    }
}

struct PerfRing {
    fd: OwnedFd,
    mapping: *mut u8,
    mapping_len: usize,
    data_offset: usize,
    data_size: usize,
    scratch: Vec<u8>,
    // the kernel dropped samples for lack of room since this was last cleared
    lost: bool,
}

impl PerfRing {
    fn open(
        event_id: u64,
        cpu: i32,
        filters: &[&str],
        wakeup: Wakeup,
        pages: usize,
    ) -> io::Result<Self> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let (flags, wakeup_events) = match wakeup {
            Wakeup::EachSample => (0, 1),
            // wakeup_watermark shares wakeup_events' field: a byte count
            Wakeup::HalfRing => (PERF_ATTR_WATERMARK, (page * pages / 2) as u32),
        };
        let attr = PerfEventAttr {
            kind: PERF_TYPE_TRACEPOINT,
            size: 64,
            config: event_id,
            sample_period: 1,
            sample_type: PERF_SAMPLE_TID | PERF_SAMPLE_RAW,
            flags,
            wakeup_events,
            ..PerfEventAttr::default()
        };
        let raw = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &attr as *const PerfEventAttr,
                -1i32,
                cpu,
                -1i32,
                PERF_FLAG_FD_CLOEXEC,
            ) as i32
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_filter(&fd, filters);
        let mapping_len = page * (1 + pages);
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapping_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mapping = mapping.cast::<u8>();
        let data_offset = unsafe { read_u64(mapping.add(1040)) as usize };
        let data_size = unsafe { read_u64(mapping.add(1048)) as usize };
        if data_offset == 0
            || !data_size.is_power_of_two()
            || data_offset.saturating_add(data_size) > mapping_len
        {
            unsafe { libc::munmap(mapping.cast(), mapping_len) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid perf ring metadata",
            ));
        }
        Ok(Self {
            fd,
            mapping,
            mapping_len,
            data_offset,
            data_size,
            scratch: Vec::new(),
            lost: false,
        })
    }

    /// visit every waiting sample and return how many records were read
    fn drain(&mut self, mut visit: impl FnMut(&[u8])) -> usize {
        let head = unsafe { read_u64(self.mapping.add(1024)) };
        fence(Ordering::Acquire);
        let mut tail = unsafe { read_u64(self.mapping.add(1032)) };
        // a ring this close to full may have had no room for a sample, whose
        // loss record is only written once a later sample finds room
        if head.saturating_sub(tail) > self.data_size.saturating_sub(512) as u64 {
            self.lost = true;
        }
        let mut records = 0;
        while tail < head {
            let mut header = [0u8; 8];
            self.copy_from_ring(tail as usize, &mut header);
            let kind = u32::from_ne_bytes(header[0..4].try_into().unwrap());
            let size = u16::from_ne_bytes(header[6..8].try_into().unwrap()) as usize;
            if size < 8 || size > self.data_size || size as u64 > head - tail {
                tail = head;
                self.lost = true;
                break;
            }
            self.scratch.resize(size, 0);
            let mut record = std::mem::take(&mut self.scratch);
            self.copy_from_ring(tail as usize, &mut record);
            match kind {
                PERF_RECORD_SAMPLE => visit(&record[8..]),
                PERF_RECORD_LOST => self.lost = true,
                _ => {}
            }
            self.scratch = record;
            tail += size as u64;
            records += 1;
        }
        fence(Ordering::Release);
        unsafe { write_u64(self.mapping.add(1032), tail) };
        records
    }

    fn copy_from_ring(&self, absolute: usize, destination: &mut [u8]) {
        let offset = absolute & (self.data_size - 1);
        let first = destination.len().min(self.data_size - offset);
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.mapping.add(self.data_offset + offset),
                destination.as_mut_ptr(),
                first,
            );
            if first < destination.len() {
                std::ptr::copy_nonoverlapping(
                    self.mapping.add(self.data_offset),
                    destination.as_mut_ptr().add(first),
                    destination.len() - first,
                );
            }
        }
    }
}

/// install the first filter the kernel accepts. a kernel without event
/// filters, or with an older filter grammar, keeps the unfiltered event
fn set_filter(fd: &OwnedFd, filters: &[&str]) {
    if !cfg!(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x"
    )) {
        return;
    }
    for filter in filters {
        let Ok(filter) = std::ffi::CString::new(*filter) else {
            continue;
        };
        let rc = unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                PERF_EVENT_IOC_SET_FILTER as _,
                filter.as_ptr(),
            )
        };
        if rc == 0 {
            return;
        }
        tracing::debug!(
            "tracepoint filter {filter:?} rejected: {}",
            io::Error::last_os_error()
        );
    }
}

impl Drop for PerfRing {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.mapping.cast(), self.mapping_len) };
    }
}

// the mapping and fd move together into one listener thread and are never shared
unsafe impl Send for PerfRing {}

unsafe fn read_u64(pointer: *const u8) -> u64 {
    std::ptr::read_volatile(pointer.cast::<u64>())
}

unsafe fn write_u64(pointer: *mut u8, value: u64) {
    std::ptr::write_volatile(pointer.cast::<u64>(), value)
}

fn parse_sample(sample: &[u8]) -> Option<(u32, &[u8])> {
    parse_record(sample).filter(|(pid, _)| *pid != 0)
}

/// the pid and raw tracepoint data of a sample, pid 0 (an idle CPU) included
fn parse_record(sample: &[u8]) -> Option<(u32, &[u8])> {
    if sample.len() < 12 {
        return None;
    }
    let pid = u32::from_ne_bytes(sample[0..4].try_into().ok()?);
    let raw_len = u32::from_ne_bytes(sample[8..12].try_into().ok()?) as usize;
    let raw = sample.get(12..12 + raw_len)?;
    Some((pid, raw))
}

#[derive(Clone, Copy)]
struct Field {
    offset: usize,
    size: usize,
}

struct Fields {
    common_flags: Field,
    sport: Field,
    dport: Field,
    family: Field,
    protocol: Field,
    saddr: Field,
    daddr: Field,
    saddr_v6: Field,
    daddr_v6: Field,
}

#[derive(Clone, Copy)]
struct LengthFields {
    family: Field,
    protocol: Field,
    returned: Field,
    flags: Field,
}

#[derive(Clone, Copy)]
struct ExecFields {
    filename: Field,
    pid: Field,
}

impl ExecFields {
    fn parse(format: &str) -> io::Result<Self> {
        let find = |name| find_field(format, name);
        Ok(Self {
            filename: find("filename")?,
            pid: find("pid")?,
        })
    }

    fn path(self, sample: &[u8]) -> Option<(u32, String)> {
        let (_, raw) = parse_sample(sample)?;
        let pid = u32::try_from(read_i32(raw, self.pid)?).ok()?;
        let location = read_u32(raw, self.filename)?;
        let offset = (location & 0xffff) as usize;
        let length = (location >> 16) as usize;
        let filename = raw.get(offset..offset.checked_add(length)?)?;
        let filename = filename.strip_suffix(&[0]).unwrap_or(filename);
        let path = std::str::from_utf8(filename).ok()?.to_owned();
        (!path.is_empty()).then_some((pid, path))
    }
}

impl LengthFields {
    fn parse(format: &str) -> io::Result<Self> {
        let find = |name| find_field(format, name);
        Ok(Self {
            family: find("family")?,
            protocol: find("protocol")?,
            returned: find("ret")?,
            flags: find("flags")?,
        })
    }

    fn at(self) -> DatagramFields {
        let [family, protocol, returned, flags] =
            [self.family, self.protocol, self.returned, self.flags].map(|field| field.offset as i16);
        DatagramFields { family, protocol, returned, flags }
    }

    fn bytes(self, raw: &[u8]) -> Option<u64> {
        let family = read_u16(raw, self.family)? as i32;
        if !matches!(family, libc::AF_INET | libc::AF_INET6)
            || read_u16(raw, self.protocol)? as i32 != libc::IPPROTO_UDP
            || read_i32(raw, self.flags)? & libc::MSG_PEEK != 0
        {
            return None;
        }
        u64::try_from(read_i32(raw, self.returned)?).ok()
    }
}

impl Fields {
    fn parse(format: &str) -> io::Result<Self> {
        let find = |name| find_field(format, name);
        Ok(Self {
            common_flags: find("common_flags")?,
            sport: find("sport")?,
            dport: find("dport")?,
            family: find("family")?,
            protocol: find("protocol")?,
            saddr: find("saddr")?,
            daddr: find("daddr")?,
            saddr_v6: find("saddr_v6")?,
            daddr_v6: find("daddr_v6")?,
        })
    }

    fn in_interrupt(&self, raw: &[u8]) -> Option<bool> {
        Some(read_u8(raw, self.common_flags)? & INTERRUPT_CONTEXT != 0)
    }

    fn flow(&self, raw: &[u8]) -> Option<FlowKey> {
        if read_u16(raw, self.protocol)? != libc::IPPROTO_TCP as u16 {
            return None;
        }
        let sport = read_u16(raw, self.sport)?;
        let dport = read_u16(raw, self.dport)?;
        if dport == 0 {
            return None;
        }
        let (local, remote) = match read_u16(raw, self.family)? as i32 {
            libc::AF_INET => (
                IpAddr::V4(Ipv4Addr::from(read_array::<4>(raw, self.saddr)?)),
                IpAddr::V4(Ipv4Addr::from(read_array::<4>(raw, self.daddr)?)),
            ),
            libc::AF_INET6 => (
                IpAddr::V6(Ipv6Addr::from(read_array::<16>(raw, self.saddr_v6)?)),
                IpAddr::V6(Ipv6Addr::from(read_array::<16>(raw, self.daddr_v6)?)),
            ),
            _ => return None,
        };
        Some(FlowKey {
            local: (local, sport),
            remote: (remote, dport),
        })
    }
}

fn find_field(format: &str, name: &str) -> io::Result<Field> {
    format.lines().find_map(|line| parse_field(line, name)).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, format!("tracepoint field {name} is missing"))
    })
}

fn parse_field(line: &str, name: &str) -> Option<Field> {
    let declaration = line.trim().strip_prefix("field:")?.split(';').next()?;
    let field_name = declaration
        .split_whitespace()
        .last()?
        .trim_start_matches('*')
        .split('[')
        .next()?;
    if field_name != name {
        return None;
    }
    let number = |label: &str| {
        line.split(';')
            .find_map(|part| part.trim().strip_prefix(label))?
            .trim()
            .parse::<usize>()
            .ok()
    };
    Some(Field {
        offset: number("offset:")?,
        size: number("size:")?,
    })
}

fn read_u8(raw: &[u8], field: Field) -> Option<u8> {
    (field.size == 1).then(|| raw.get(field.offset).copied())?
}

fn read_u16(raw: &[u8], field: Field) -> Option<u16> {
    (field.size == 2).then_some(u16::from_ne_bytes(
        raw.get(field.offset..field.offset + 2)?.try_into().ok()?,
    ))
}

fn read_i32(raw: &[u8], field: Field) -> Option<i32> {
    (field.size == 4).then_some(i32::from_ne_bytes(
        raw.get(field.offset..field.offset + 4)?.try_into().ok()?,
    ))
}

fn read_u32(raw: &[u8], field: Field) -> Option<u32> {
    (field.size == 4).then_some(u32::from_ne_bytes(
        raw.get(field.offset..field.offset + 4)?.try_into().ok()?,
    ))
}

fn read_array<const N: usize>(raw: &[u8], field: Field) -> Option<[u8; N]> {
    (field.size == N).then_some(raw.get(field.offset..field.offset + N)?.try_into().ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn filter_ioctl_matches_the_kernel_header() {
        assert_eq!(PERF_EVENT_IOC_SET_FILTER, 0x4008_2406);
    }

    // needs root and tracefs, so it passes trivially where the listener
    // cannot open (unprivileged CI); there it checks the kernel filter keeps
    // every UDP byte this process moves and the unix messages beside them
    // never reach the totals
    #[test]
    fn datagram_listener_counts_udp_bytes_under_its_filter() {
        let _serial = DATAGRAMS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut listener) = DatagramListener::open() else {
            return;
        };
        let pid = std::process::id();
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (unix_a, unix_b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let mut buf = [0u8; 2048];
        for size in [100usize, 700, 1200] {
            sender
                .send_to(&vec![7u8; size], receiver.local_addr().unwrap())
                .unwrap();
            assert_eq!(receiver.recv(&mut buf).unwrap(), size);
            unix_a.send(&[1u8; 64]).unwrap();
            unix_b.recv(&mut buf).unwrap();
        }
        let (mut sent, mut recv) = (0, 0);
        for _ in 0..20 {
            let mut bytes = Vec::new();
            std::thread::sleep(std::time::Duration::from_millis(50));
            listener.drain(&mut bytes);
            for total in bytes.iter().filter(|total| total.pid == pid) {
                sent += total.sent;
                recv += total.recv;
            }
            if sent >= 2000 && recv >= 2000 {
                break;
            }
        }
        assert_eq!((sent, recv), (2000, 2000));
    }

    #[test]
    fn a_listener_is_opened_again_only_while_it_is_in_use() {
        let resumed = Resumed::open().unwrap();
        assert!(!resumed.take() && !resumed.take(), "nobody suspended the machine");

        let mut listener = Some(1);
        reopen(&mut listener, || Ok(2));
        assert_eq!(listener, Some(2));
        reopen(&mut listener, || Err(io::Error::other("no")));
        assert_eq!(listener, Some(2), "the CPU that stayed on still reports to it");
        let mut failed: Option<i32> = None;
        reopen(&mut failed, || Ok(3));
        assert_eq!(failed, None);
    }

    // the tests of the datagram listener count the bytes of the same process
    static DATAGRAMS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn datagram_listener_counts_more_than_its_rings_hold() {
        let _serial = DATAGRAMS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut listener) = DatagramListener::open() else {
            return;
        };
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(sender.local_addr().unwrap()).unwrap();
        let exchange = || {
            for _ in 0..5000 {
                sender.send(&[7u8; 100]).unwrap();
                sender.recv(&mut [0u8; 200]).unwrap();
            }
        };
        let mut bytes = Vec::new();
        exchange();
        listener.drain(&mut bytes);
        // and while more comes in
        std::thread::scope(|scope| {
            let more = scope.spawn(exchange);
            while !more.is_finished() {
                listener.drain(&mut bytes);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        listener.drain(&mut bytes);
        let mine = bytes.iter().filter(|total| total.pid == std::process::id());
        let (sent, recv) = mine.fold((0, 0), |(sent, recv), total| (sent + total.sent, recv + total.recv));
        // a report in the moment its total is taken can be lost
        assert!(sent > 990_000 && recv > 990_000, "{sent} {recv}");
    }

    // one test floods the TCP state tracepoint, which fills every listener's
    // ring for that CPU, so the tests that read it run one at a time
    static STATE_TRACEPOINT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn loopback_connection() -> (
        std::net::TcpListener,
        std::net::TcpStream,
        std::net::TcpStream,
        FlowKey,
    ) {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (accepted, _) = server.accept().unwrap();
        let endpoint = |address: std::net::SocketAddr| (address.ip(), address.port());
        let outbound = FlowKey {
            local: endpoint(client.local_addr().unwrap()),
            remote: endpoint(client.peer_addr().unwrap()),
        };
        (server, client, accepted, outbound)
    }

    fn reversed(flow: FlowKey) -> FlowKey {
        FlowKey {
            local: flow.remote,
            remote: flow.local,
        }
    }

    // needs root and tracefs like the test above. a connection's state
    // changes name both of its sockets, the accepted one included, whose
    // changes run in softirq context
    #[test]
    fn flow_listener_reports_the_flows_of_both_ends() {
        let _serial = STATE_TRACEPOINT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut listener) = FlowListener::open() else {
            return;
        };
        let (_server, _client, _accepted, outbound) = loopback_connection();
        let mut flows = Vec::new();
        for _ in 0..20 {
            listener.drain(&mut flows);
            if flows.contains(&outbound) && flows.contains(&reversed(outbound)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(flows.contains(&outbound));
        assert!(flows.contains(&reversed(outbound)));
        assert!(!listener.failed());
    }

    // needs root and tracefs like the test above. state changes made on one
    // CPU faster than a tick reads them overflow its ring, and a drain then
    // says some flows are missing, so the accounting falls back to a full dump
    #[test]
    fn flow_listener_reports_a_full_ring() {
        let _serial = STATE_TRACEPOINT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut listener) = FlowListener::open() else {
            return;
        };
        let pinned = std::thread::spawn(|| {
            // SAFETY: a zeroed cpu_set_t is a valid empty set, and the call
            // reads only the set it is given for the calling thread
            unsafe {
                let mut cpus: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(0, &mut cpus);
                libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpus);
            }
            for _ in 0..100 {
                drop(loopback_connection());
            }
        });
        pinned.join().unwrap();
        assert!(!listener.drain(&mut Vec::new()));
    }

    // needs root and tracefs like the test above. each end is closed by this
    // process, so both have an owner, and the changes the peer's packets and
    // the timers make in softirq context, on whatever task they interrupt,
    // never name one
    #[test]
    fn owner_listener_names_the_process_that_changed_the_state() {
        let _serial = STATE_TRACEPOINT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut listener) = OwnerListener::open() else {
            return;
        };
        let (_server, client, accepted, outbound) = loopback_connection();
        drop(client);
        std::thread::sleep(std::time::Duration::from_millis(20));
        drop(accepted);
        let inbound = reversed(outbound);
        let mut owners = Vec::new();
        for _ in 0..20 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            listener.drain(&mut owners);
            if [outbound, inbound]
                .iter()
                .all(|flow| owners.iter().any(|owner| owner.key == *flow))
            {
                break;
            }
        }
        let ours: Vec<_> = owners
            .iter()
            .filter(|owner| owner.key == outbound || owner.key == inbound)
            .collect();
        assert!(ours.iter().any(|owner| owner.key == outbound));
        assert!(ours.iter().any(|owner| owner.key == inbound));
        assert!(ours.iter().all(|owner| owner.pid == std::process::id()));
    }

    // needs root and tracefs like the test above
    #[test]
    fn connect_listener_names_who_connects_before_the_port_is_chosen() {
        let _serial = STATE_TRACEPOINT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut listener) = ConnectListener::open() else {
            return;
        };
        // make room for the report, whatever other tests connected meanwhile
        listener.drain(|_| ());
        let (_server, _client, _accepted, outbound) = loopback_connection();
        let mut connects = Vec::new();
        listener.drain(|connect| connects.push(connect));
        let ours: Vec<_> = connects.iter().filter(|connect| connect.remote == outbound.remote).collect();
        assert_eq!(ours.len(), 1);
        assert_eq!((ours[0].pid, ours[0].local_port), (std::process::id(), 0));
        assert_ne!(ours[0].socket, 0);
    }

    #[test]
    fn parses_tracepoint_fields_and_ipv4_flow() {
        let format = "\
field:unsigned char common_flags; offset:2; size:1; signed:0;\n\
field:__u16 sport; offset:24; size:2; signed:0;\n\
field:__u16 dport; offset:26; size:2; signed:0;\n\
field:__u16 family; offset:28; size:2; signed:0;\n\
field:__u16 protocol; offset:30; size:2; signed:0;\n\
field:__u8 saddr[4]; offset:32; size:4; signed:0;\n\
field:__u8 daddr[4]; offset:36; size:4; signed:0;\n\
field:__u8 saddr_v6[16]; offset:40; size:16; signed:0;\n\
field:__u8 daddr_v6[16]; offset:56; size:16; signed:0;";
        let fields = Fields::parse(format).unwrap();
        let mut raw = [0u8; 72];
        raw[24..26].copy_from_slice(&40000u16.to_ne_bytes());
        raw[26..28].copy_from_slice(&443u16.to_ne_bytes());
        raw[28..30].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        raw[30..32].copy_from_slice(&(libc::IPPROTO_TCP as u16).to_ne_bytes());
        raw[32..36].copy_from_slice(&[192, 0, 2, 3]);
        raw[36..40].copy_from_slice(&[198, 51, 100, 8]);

        let flow = fields.flow(&raw).unwrap();
        assert_eq!(flow.local, (IpAddr::from([192, 0, 2, 3]), 40000));
        assert_eq!(flow.remote, (IpAddr::from([198, 51, 100, 8]), 443));
        // interrupts disabled is still the process itself; softirq is not
        raw[2] = 0x01;
        assert_eq!(fields.in_interrupt(&raw), Some(false));
        raw[2] = 0x11;
        assert_eq!(fields.in_interrupt(&raw), Some(true));
    }

    #[test]
    fn filters_datagram_lengths_and_peeked_reads() {
        let format = "\
field:__u16 family; offset:16; size:2; signed:0;\n\
field:__u16 protocol; offset:18; size:2; signed:0;\n\
field:int ret; offset:20; size:4; signed:1;\n\
field:int flags; offset:24; size:4; signed:1;";
        let fields = LengthFields::parse(format).unwrap();
        let mut raw = [0u8; 28];
        raw[16..18].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        raw[18..20].copy_from_slice(&(libc::IPPROTO_UDP as u16).to_ne_bytes());
        raw[20..24].copy_from_slice(&512i32.to_ne_bytes());
        assert_eq!(fields.bytes(&raw), Some(512));
        raw[24..28].copy_from_slice(&libc::MSG_PEEK.to_ne_bytes());
        assert_eq!(fields.bytes(&raw), None);
        raw[24..28].fill(0);
        raw[18..20].copy_from_slice(&(libc::IPPROTO_TCP as u16).to_ne_bytes());
        assert_eq!(fields.bytes(&raw), None);
        raw[18..20].copy_from_slice(&(libc::IPPROTO_UDP as u16).to_ne_bytes());
        raw[20..24].copy_from_slice(&(-libc::EAGAIN).to_ne_bytes());
        assert_eq!(fields.bytes(&raw), None);
    }

    #[test]
    fn parses_executable_path_from_dynamic_trace_field() {
        let format = "\
field:__data_loc char[] filename; offset:8; size:4; signed:0;\n\
field:pid_t pid; offset:12; size:4; signed:1;";
        let fields = ExecFields::parse(format).unwrap();
        let path = b"/tmp/iris-udp-probe\0";
        let mut raw = vec![0u8; 20 + path.len()];
        let location = ((path.len() as u32) << 16) | 20;
        raw[8..12].copy_from_slice(&location.to_ne_bytes());
        raw[12..16].copy_from_slice(&4242i32.to_ne_bytes());
        raw[20..].copy_from_slice(path);

        let mut sample = vec![0u8; 12 + raw.len()];
        sample[0..4].copy_from_slice(&4242u32.to_ne_bytes());
        sample[8..12].copy_from_slice(&(raw.len() as u32).to_ne_bytes());
        sample[12..].copy_from_slice(&raw);
        assert_eq!(
            fields.path(&sample),
            Some((4242, "/tmp/iris-udp-probe".to_owned()))
        );
    }
}
