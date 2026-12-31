//! two small kernel programs, one that notes which process last used each socket
//! and one that adds up UDP bytes, and the bpf(2) calls they need

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

const MAP_CREATE: libc::c_int = 0;
const MAP_LOOKUP_ELEM: libc::c_int = 1;
const MAP_GET_NEXT_KEY: libc::c_int = 4;
const PROG_LOAD: libc::c_int = 5;
const MAP_LOOKUP_AND_DELETE_ELEM: libc::c_int = 21;
const LINK_CREATE: libc::c_int = 28;
const MAP_TYPE_HASH: u32 = 1;
const MAP_TYPE_ARRAY: u32 = 2;
const MAP_NO_PREALLOC: u32 = 1;
const PROG_TYPE_TRACEPOINT: u32 = 5;
const PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const INET4_CONNECT: u32 = 10;
const INET6_CONNECT: u32 = 11;
const UDP4_SENDMSG: u32 = 14;
const UDP6_SENDMSG: u32 = 15;
const HELPER_MAP_LOOKUP: i32 = 1;
const HELPER_MAP_UPDATE: i32 = 2;
const HELPER_PID_TGID: i32 = 14;
const HELPER_TASK_NAME: i32 = 16;
const HELPER_SOCKET_COOKIE: i32 = 46;

/// how many sockets are remembered, 32 bytes each. cookies count up on each CPU,
/// so a socket keeps its slot until about this many newer ones were used
const SLOTS: u32 = 2048;

/// the process that last connected a socket, or sent on it to an address of its
/// choice. a datagram on a socket that is already connected is not seen
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SocketUser {
    pub pid: u32,
    /// what the thread was called, zero after the end
    pub name: [u8; 16],
}

/// notes the user of every IP socket on the machine from inside the call, before
/// any packet exists. the programs always let the call go on, stand beside those
/// of other software, and leave the kernel together with this process
pub struct SocketUsers {
    slots: OwnedFd,
    _links: Vec<OwnedFd>,
}

impl SocketUsers {
    pub fn open() -> io::Result<Self> {
        let slots = bpf(MAP_CREATE, &MapCreate {
            kind: MAP_TYPE_ARRAY,
            key_size: 4,
            value_size: std::mem::size_of::<Slot>() as u32,
            max_entries: SLOTS,
            flags: 0,
        })?;
        // cgroup v2 is mounted alone, or beside v1
        let cgroup = ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"]
            .into_iter()
            .find(|root| Path::new(root).join("cgroup.controllers").exists())
            .ok_or_else(|| io::Error::other("cgroup v2 is not mounted"))?;
        let cgroup = std::fs::File::open(cgroup)?;
        let mut links = Vec::new();
        for attach_type in [INET4_CONNECT, INET6_CONNECT, UDP4_SENDMSG, UDP6_SENDMSG] {
            let program = load(PROG_TYPE_CGROUP_SOCK_ADDR, attach_type, &note_user(slots.as_raw_fd()))?;
            links.push(bpf(LINK_CREATE, &LinkCreate {
                program: program.as_raw_fd() as u32,
                target: cgroup.as_raw_fd() as u32,
                attach_type,
                flags: 0,
            })?);
        }
        let users = Self { slots, _links: links };
        // a pid from another pid namespace would name the wrong program
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let _ = socket.connect("127.0.0.1:9");
        match users.last(cookie_of(&socket)?) {
            Some(user) if user.pid == std::process::id() => Ok(users),
            seen => Err(io::Error::other(format!("this process was seen as {seen:?}"))),
        }
    }

    /// who last used the socket with this cookie, None if that was before the
    /// programs were in place or too many sockets ago
    pub fn last(&self, cookie: u64) -> Option<SocketUser> {
        let key = cookie as u32 & (SLOTS - 1);
        let mut slot = Slot::default();
        let request = MapLookup {
            map: self.slots.as_raw_fd() as u32,
            key: &key as *const u32 as u64,
            value: &mut slot as *mut Slot as u64,
            ..MapLookup::default()
        };
        // SAFETY: key and value point at live values of the sizes the map has
        let found = unsafe { bpf_raw(MAP_LOOKUP_ELEM, &request) } == 0;
        (found && slot.cookie == cookie && slot.pid != 0).then_some(SocketUser { pid: slot.pid, name: slot.name })
    }
}

#[repr(C)]
#[derive(Default)]
struct Slot {
    cookie: u64,
    pid: u32,
    _pad: u32,
    name: [u8; 16],
}

/// in C, with `slots` an array of [`Slot`]:
/// ```c
/// u64 cookie = bpf_get_socket_cookie(ctx);
/// u32 pid = bpf_get_current_pid_tgid() >> 32;
/// u32 key = cookie & (SLOTS - 1);
/// struct slot *slot = bpf_map_lookup_elem(&slots, &key);
/// if (slot) {
///     slot->cookie = cookie; slot->pid = pid;
///     bpf_get_current_comm(slot->name, 16);
/// }
/// return 1;
/// ```
fn note_user(slots: i32) -> [Insn; 22] {
    [
        call(HELPER_SOCKET_COOKIE),
        insn(MOV, 6, 0, 0, 0),
        call(HELPER_PID_TGID),
        insn(MOV, 7, 0, 0, 0),
        insn(SHIFT_RIGHT_NUMBER, 7, 0, 0, 32),
        insn(MOV, 1, 6, 0, 0),
        insn(AND_NUMBER, 1, 0, 0, SLOTS as i32 - 1),
        insn(STORE_U32, STACK, 1, -4, 0),
        insn(MOV, 2, STACK, 0, 0),
        insn(ADD_NUMBER, 2, 0, 0, -4),
        insn(LOAD_MAP, 1, 1, 0, slots),
        insn(0, 0, 0, 0, 0),
        call(HELPER_MAP_LOOKUP),
        insn(JUMP_IF_NUMBER, 0, 0, 6, 0),
        insn(STORE_U64, 0, 6, 0, 0),
        insn(STORE_U32, 0, 7, 8, 0),
        insn(MOV, 1, 0, 0, 0),
        insn(ADD_NUMBER, 1, 0, 0, 16),
        insn(MOV_NUMBER, 2, 0, 0, 16),
        call(HELPER_TASK_NAME),
        insn(MOV_NUMBER, 0, 0, 0, 1),
        insn(EXIT, 0, 0, 0, 0),
    ]
}

/// how many processes can have a total in the kernel at a time
const COUNTED_AT_ONCE: u32 = 1024;

/// adds up the UDP bytes of each process where the kernel reports them. it ends
/// each report there, but for the first of a process since the last
/// [`Self::take`], which goes on to wake whoever listens
pub struct DatagramCounter {
    totals: OwnedFd,
}

/// where a report of the kernel holds what was sent or received
pub struct DatagramFields {
    pub family: i16,
    pub protocol: i16,
    pub returned: i16,
    pub flags: i16,
}

impl DatagramCounter {
    pub fn new() -> io::Result<Self> {
        // the first pid namespace always has this number. in another one the pids
        // the program sees would name the wrong processes
        if std::fs::read_link("/proc/self/ns/pid")? != Path::new("pid:[4026531836]") {
            return Err(io::Error::other("not in the first pid namespace"));
        }
        let totals = MapCreate { kind: MAP_TYPE_HASH, key_size: 4, value_size: 16, max_entries: COUNTED_AT_ONCE, flags: MAP_NO_PREALLOC };
        Ok(Self { totals: bpf(MAP_CREATE, &totals)? })
    }

    /// count the bytes that this tracepoint event reports, as sent or received
    pub fn count(&self, event: &OwnedFd, fields: &DatagramFields, sent: bool) -> io::Result<()> {
        let program = load(PROG_TYPE_TRACEPOINT, 0, &add_bytes(self.totals.as_raw_fd(), fields, if sent { 0 } else { 8 }))?;
        // SAFETY: the ioctl takes the program's fd by value, and the event keeps
        // the program for as long as it is open
        let rc = unsafe { libc::ioctl(event.as_raw_fd(), PERF_EVENT_IOC_SET_BPF as _, program.as_raw_fd()) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// empty the counter: `visit(pid, sent, received)` for each process
    pub fn take(&self, mut visit: impl FnMut(u32, u64, u64)) {
        let map = self.totals.as_raw_fd() as u32;
        // a process that goes on sending is back as soon as it is taken out, so
        // list them all first
        let mut pids: Vec<u32> = Vec::new();
        loop {
            let mut next = 0u32;
            let request = MapLookup {
                map,
                key: pids.last().map_or(0, |last| last as *const u32 as u64),
                value: &mut next as *mut u32 as u64,
                ..MapLookup::default()
            };
            // SAFETY: both are null or live pids, the keys of the map
            if pids.len() == COUNTED_AT_ONCE as usize || unsafe { bpf_raw(MAP_GET_NEXT_KEY, &request) } != 0 {
                break;
            }
            pids.push(next);
        }
        for pid in pids {
            let mut total = [0u64; 2];
            let request = MapLookup {
                map,
                key: &pid as *const u32 as u64,
                value: &mut total as *mut [u64; 2] as u64,
                ..MapLookup::default()
            };
            // SAFETY: pid and total are live and have the sizes the map has
            unsafe { bpf_raw(MAP_LOOKUP_AND_DELETE_ELEM, &request) };
            visit(pid, total[0], total[1]);
        }
    }
}

// _IOW('$', 8, u32) in the generic ioctl encoding, as for the filter in trace.rs
const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

/// in C, with `totals` a hash of pid to u64[2]:
/// ```c
/// if (report->protocol != 17) return 1;
/// if (report->family != AF_INET && report->family != AF_INET6) return 1;
/// if (report->ret <= 0 || report->flags & MSG_PEEK) return 1;
/// u32 pid = bpf_get_current_pid_tgid() >> 32;
/// int first = 0;
/// u64 *total = bpf_map_lookup_elem(&totals, &pid);
/// if (!total) {
///     first = 1;
///     u64 none[2] = {};
///     bpf_map_update_elem(&totals, &pid, none, BPF_NOEXIST);
///     total = bpf_map_lookup_elem(&totals, &pid);
///     if (!total) return first;
/// }
/// __sync_fetch_and_add(&total[DIRECTION], report->ret);
/// return first;
/// ```
fn add_bytes(totals: i32, fields: &DatagramFields, direction: i16) -> [Insn; 44] {
    [
        insn(MOV, 6, 1, 0, 0),
        insn(LOAD_U16, 1, 6, fields.protocol, 0),
        insn(JUMP_UNLESS_NUMBER, 1, 0, 39, libc::IPPROTO_UDP),
        insn(LOAD_U16, 1, 6, fields.family, 0),
        insn(JUMP_IF_NUMBER, 1, 0, 1, libc::AF_INET),
        insn(JUMP_UNLESS_NUMBER, 1, 0, 36, libc::AF_INET6),
        insn(LOAD_U32, 7, 6, fields.returned, 0),
        insn(SHIFT_LEFT_NUMBER, 7, 0, 0, 32),
        insn(SHIFT_RIGHT_SIGNED_NUMBER, 7, 0, 0, 32),
        insn(JUMP_IF_LESS_SIGNED_NUMBER, 7, 0, 32, 1),
        insn(LOAD_U32, 1, 6, fields.flags, 0),
        insn(JUMP_IF_BIT_NUMBER, 1, 0, 30, libc::MSG_PEEK),
        call(HELPER_PID_TGID),
        insn(SHIFT_RIGHT_NUMBER, 0, 0, 0, 32),
        insn(STORE_U32, STACK, 0, -4, 0),
        insn(MOV_NUMBER, 8, 0, 0, 0),
        insn(MOV, 2, STACK, 0, 0),
        insn(ADD_NUMBER, 2, 0, 0, -4),
        insn(LOAD_MAP, 1, 1, 0, totals),
        insn(0, 0, 0, 0, 0),
        call(HELPER_MAP_LOOKUP),
        insn(JUMP_UNLESS_NUMBER, 0, 0, 17, 0),
        insn(MOV_NUMBER, 8, 0, 0, 1),
        insn(STORE_NUMBER_U64, STACK, 0, -24, 0),
        insn(STORE_NUMBER_U64, STACK, 0, -16, 0),
        insn(MOV, 2, STACK, 0, 0),
        insn(ADD_NUMBER, 2, 0, 0, -4),
        insn(MOV, 3, STACK, 0, 0),
        insn(ADD_NUMBER, 3, 0, 0, -24),
        insn(MOV_NUMBER, 4, 0, 0, NO_EXIST),
        insn(LOAD_MAP, 1, 1, 0, totals),
        insn(0, 0, 0, 0, 0),
        call(HELPER_MAP_UPDATE),
        insn(MOV, 2, STACK, 0, 0),
        insn(ADD_NUMBER, 2, 0, 0, -4),
        insn(LOAD_MAP, 1, 1, 0, totals),
        insn(0, 0, 0, 0, 0),
        call(HELPER_MAP_LOOKUP),
        insn(JUMP_IF_NUMBER, 0, 0, 1, 0),
        insn(ADD_ATOMIC_U64, 0, 7, direction, 0),
        insn(MOV, 0, 8, 0, 0),
        insn(EXIT, 0, 0, 0, 0),
        insn(MOV_NUMBER, 0, 0, 0, 1),
        insn(EXIT, 0, 0, 0, 0),
    ]
}

const NO_EXIST: i32 = 1;
const STACK: u8 = 10;
const MOV: u8 = 0xbf;
const MOV_NUMBER: u8 = 0xb7;
const ADD_NUMBER: u8 = 0x07;
const AND_NUMBER: u8 = 0x57;
const SHIFT_RIGHT_NUMBER: u8 = 0x77;
const SHIFT_LEFT_NUMBER: u8 = 0x67;
const SHIFT_RIGHT_SIGNED_NUMBER: u8 = 0xc7;
const LOAD_U16: u8 = 0x69;
const LOAD_U32: u8 = 0x61;
const STORE_NUMBER_U64: u8 = 0x7a;
const ADD_ATOMIC_U64: u8 = 0xdb;
const JUMP_UNLESS_NUMBER: u8 = 0x55;
const JUMP_IF_BIT_NUMBER: u8 = 0x45;
const JUMP_IF_LESS_SIGNED_NUMBER: u8 = 0xc5;
const STORE_U32: u8 = 0x63;
const STORE_U64: u8 = 0x7b;
const LOAD_MAP: u8 = 0x18;
const JUMP_IF_NUMBER: u8 = 0x15;
const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;

/// one kernel instruction, as `struct bpf_insn` lays it out
#[repr(C)]
struct Insn {
    code: u8,
    registers: u8,
    offset: i16,
    number: i32,
}

fn insn(code: u8, to: u8, from: u8, offset: i16, number: i32) -> Insn {
    Insn { code, registers: from << 4 | to, offset, number }
}

fn call(helper: i32) -> Insn {
    insn(CALL, 0, 0, 0, helper)
}

fn load(kind: u32, attach_type: u32, program: &[Insn]) -> io::Result<OwnedFd> {
    bpf(PROG_LOAD, &ProgramLoad {
        kind,
        count: program.len() as u32,
        instructions: program.as_ptr() as u64,
        license: c"".as_ptr() as u64,
        attach_type,
        ..ProgramLoad::default()
    })
}

// the parts of `union bpf_attr` each command reads; the kernel takes what is
// left off its end as zero

#[repr(C)]
struct MapCreate {
    kind: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Default)]
struct MapLookup {
    map: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct ProgramLoad {
    kind: u32,
    count: u32,
    instructions: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log: u64,
    kernel_version: u32,
    flags: u32,
    name: [u8; 16],
    interface: u32,
    attach_type: u32,
}

#[repr(C)]
struct LinkCreate {
    program: u32,
    target: u32,
    attach_type: u32,
    flags: u32,
}

/// a command that answers with a new fd, which the kernel makes close-on-exec
fn bpf<T>(command: libc::c_int, request: &T) -> io::Result<OwnedFd> {
    // SAFETY: the callers' requests point only at live data the kernel reads
    let fd = unsafe { bpf_raw(command, request) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd and nothing else owns it
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// # Safety
/// every address in `request` must be good for what the kernel does with it
unsafe fn bpf_raw<T>(command: libc::c_int, request: &T) -> libc::c_int {
    libc::syscall(libc::SYS_bpf, command, request as *const T, std::mem::size_of::<T>()) as libc::c_int
}

fn cookie_of(socket: &impl AsRawFd) -> io::Result<u64> {
    let mut cookie = 0u64;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: cookie is a live u64 and len its size
    let rc = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_COOKIE, (&mut cookie as *mut u64).cast(), &mut len)
    };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(cookie) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    // needs root and cgroup v2, so it passes trivially where the programs cannot
    // be loaded (unprivileged CI)
    #[test]
    fn the_last_to_connect_or_send_is_the_user_of_a_socket() {
        let Ok(users) = SocketUsers::open() else {
            return;
        };
        let this = std::process::id();
        let port = UdpSocket::bind("127.0.0.1:0").unwrap();
        let used_by = |user: Option<SocketUser>| user.map(|user| user.pid);

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let cookie = cookie_of(&udp).unwrap();
        assert_eq!(users.last(cookie), None, "nobody used it yet");
        udp.connect(port.local_addr().unwrap()).unwrap();
        assert_eq!(used_by(users.last(cookie)), Some(this));
        udp.send_to(b"x", port.local_addr().unwrap()).unwrap();
        assert_eq!(used_by(users.last(cookie)), Some(this));

        // SAFETY: the child only makes system calls before it ends
        let child = unsafe { libc::fork() };
        if child == 0 {
            let sent = udp.send_to(b"x", port.local_addr().unwrap());
            unsafe { libc::_exit(sent.is_err().into()) };
        }
        let mut status = 0;
        assert_eq!((unsafe { libc::waitpid(child, &mut status, 0) }, status), (child, 0));
        let user = users.last(cookie).unwrap();
        assert_eq!(user.pid, child as u32);
        let name = std::fs::read("/proc/thread-self/comm").unwrap();
        assert!(user.name.starts_with(name.trim_ascii_end()), "a fork is called like its parent");
        assert_eq!(users.last(cookie + u64::from(SLOTS)), None, "another socket with the same slot");
    }
}
