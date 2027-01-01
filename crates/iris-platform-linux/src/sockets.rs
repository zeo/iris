//! sock_diag (INET_DIAG) socket enumeration. one dump lists every TCP and UDP
//! socket with its four-tuple, owning uid, inode, and a stable cookie, plus the
//! per-socket byte counters from tcp_info for TCP. this is the Linux equivalent
//! of the Windows IP Helper tables: the connection view reads the tuples and the
//! inode (to find the owning pid), and the byte monitor diffs the counters.

use crate::fw::PacketFlow;
use crate::netlink::{self, NlSocket, NLM_F_DUMP, NLM_F_REQUEST};
use iris_core::Protocol;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NETLINK_INET_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
// the original inet_diag request, which dumps TCP sockets of both families
const TCPDIAG_GETSOCK: u16 = 18;
const SOCK_DESTROY: u16 = 21;

// the tcp_info extension carries the byte counters; extensions are 1-indexed in
// the request bitmask, so INET_DIAG_INFO (2) is bit 1
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_PROTOCOL: u16 = 10;
const EXT_INFO_BIT: u8 = 1 << (INET_DIAG_INFO - 1);

const TCP_ESTABLISHED: u32 = 1;
const TCP_TIME_WAIT: u32 = 6;
const TCP_LISTEN: u32 = 10;
// all-states mask for UDP, whose "state" is not meaningful
const STATES_ALL: u32 = 0xFFFF_FFFF;
// a TIME_WAIT socket is what the kernel keeps of a closed connection for a
// minute: no inode, no owner, no byte counters. under churn it outnumbers the
// live sockets many times over, and its inode of 0 could hide a live socket
// that reuses its local port from attribution
const TCP_STATES: u32 = STATES_ALL & !(1 << TCP_TIME_WAIT);

/// one socket as reported by sock_diag
#[derive(Clone)]
pub struct SockInfo {
    pub protocol: Protocol,
    pub state: u8,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub uid: u32,
    pub inode: u32,
    /// the device the socket is bound to, 0 for none; a lookup must name it
    pub interface: u32,
    /// stable across dumps for the life of the socket; the byte monitor keys its
    /// per-socket counter diff on it
    pub cookie: u64,
    /// cumulative bytes sent/received from tcp_info, present for TCP only
    pub bytes: Option<(u64, u64)>,
}

impl SockInfo {
    pub fn is_tcp(&self) -> bool {
        matches!(self.protocol, Protocol::Tcp)
    }

    pub fn is_listener(&self) -> bool {
        self.is_tcp() && self.state == TCP_LISTEN as u8
    }

    /// whether its two ends are these. an IPv6 socket that talks to an IPv4 host
    /// lists both as mapped addresses
    pub fn connects(&self, local: (IpAddr, u16), remote: (IpAddr, u16)) -> bool {
        let plain = |(addr, port): (IpAddr, u16)| (addr.to_canonical(), port);
        (plain(self.local), plain(self.remote)) == (plain(local), plain(remote))
    }
}

/// dump every TCP and UDP socket (v4 and v6). a family/proto whose dump fails is
/// logged and skipped so a partial result still drives the UI.
pub fn dump() -> Vec<SockInfo> {
    dump_with_tcp_states(tcp_states())
}

/// dump sockets used to attribute a queued packet, including TCP listeners
pub fn dump_for_attribution() -> Vec<SockInfo> {
    dump_with_tcp_states(TCP_STATES)
}

/// the sockets that may have sent these packets. a TCP socket is asked for by its
/// four-tuple, which a packet rewritten by NAT does not carry; a UDP socket need
/// not have a remote end, so all of them are listed
pub fn dump_for_flows(flows: &[PacketFlow]) -> Vec<SockInfo> {
    let mut out = Vec::new();
    let ids: Vec<TcpId> = flows
        .iter()
        .filter(|flow| flow.4 == Protocol::Tcp)
        .map(|flow| TcpId {
            local: (flow.0, flow.1),
            remote: (flow.2, flow.3),
            interface: 0,
            cookie: NO_COOKIE,
        })
        .collect();
    if let Err(e) = NlSocket::open(NETLINK_INET_DIAG).and_then(|sock| lookup_tcp(&sock, &ids, &mut out)) {
        tracing::debug!("TCP socket lookups failed: {e}");
    }
    if ids.len() < flows.len() {
        dump_udp(&mut out);
    }
    out
}

/// the UDP socket bound to this local end that an answer from `remote` would reach
pub fn udp_socket_at(local: (IpAddr, u16), remote: (IpAddr, u16)) -> Option<SockInfo> {
    // the kernel looks for who receives a packet, so the ends are swapped here
    let id = TcpId { local: remote, remote: local, interface: 0, cookie: NO_COOKIE };
    let mut request = build_lookup(&id, 1);
    request[17] = libc::IPPROTO_UDP as u8;
    let sock = NlSocket::open(NETLINK_INET_DIAG).ok()?;
    sock.send(&request).ok()?;
    let mut found = None;
    let mut reply = [0u8; 1024];
    sock.recv_queued(&mut reply, 1024, |msg_type, _, payload| {
        if msg_type == SOCK_DIAG_BY_FAMILY {
            found = payload.first().and_then(|&family| parse_msg(family, Protocol::Udp, payload));
        }
    })
    .ok()?;
    found
}

fn dump_with_tcp_states(tcp_state_mask: u32) -> Vec<SockInfo> {
    let mut out = Vec::new();
    // a TCP dump walks the kernel's whole established hash, however few
    // sockets it holds, so one walk for both families halves the dominant
    // cost of a sample. a kernel without the old request falls back to one
    // dump per family.
    if let Err(e) = dump_tcp_both_families(tcp_state_mask, &mut out) {
        tracing::debug!("combined TCP sock_diag dump failed: {e}");
        out.clear();
        for family in [libc::AF_INET, libc::AF_INET6] {
            let (family, proto) = (family as u8, libc::IPPROTO_TCP as u8);
            let result = dump_one(family, Protocol::Tcp, proto, tcp_state_mask, &mut out);
            if let Err(e) = result {
                tracing::debug!("sock_diag dump failed (family {family}): {e}");
            }
        }
    }
    dump_udp(&mut out);
    out
}

fn dump_udp(out: &mut Vec<SockInfo>) {
    for family in [libc::AF_INET, libc::AF_INET6] {
        let (family, proto) = (family as u8, libc::IPPROTO_UDP as u8);
        let result = dump_one(family, Protocol::Udp, proto, STATES_ALL, out);
        if let Err(e) = result {
            tracing::debug!("sock_diag dump failed (family {family}): {e}");
        }
    }
}

/// every TCP socket of both families in one walk, IPv4 first, then IPv6, in
/// the order the two per-family dumps list them
fn dump_tcp_both_families(states: u32, out: &mut Vec<SockInfo>) -> std::io::Result<()> {
    dump_tcp_on(&NlSocket::open(NETLINK_INET_DIAG)?, states, out)
}

fn dump_tcp_on(sock: &NlSocket, states: u32, out: &mut Vec<SockInfo>) -> std::io::Result<()> {
    let start = out.len();
    sock.send(&build_compat_request(states))?;
    sock.recv_dump(|msg_type, payload| {
        if msg_type == TCPDIAG_GETSOCK {
            if let Some(info) = payload
                .first()
                .and_then(|&family| parse_msg(family, Protocol::Tcp, payload))
            {
                out.push(info);
            }
        }
    })?;
    // one walk interleaves the families; a stable sort restores the order the
    // per-family dumps gave, which first-wins indexes downstream rely on
    out[start..].sort_by_key(|socket| socket.local.0.is_ipv6());
    Ok(())
}

// the states an active or closing connection passes through, never LISTEN,
// which is a bound server socket with no peer
fn tcp_states() -> u32 {
    TCP_STATES & !(1 << TCP_LISTEN)
}

fn dump_one(
    family: u8,
    proto: Protocol,
    ipproto: u8,
    states: u32,
    out: &mut Vec<SockInfo>,
) -> std::io::Result<()> {
    let sock = NlSocket::open(NETLINK_INET_DIAG)?;
    sock.send(&build_request(family, ipproto, states))?;
    sock.recv_dump(|msg_type, payload| {
        if msg_type == SOCK_DIAG_BY_FAMILY {
            if let Some(info) = parse_msg(family, proto, payload) {
                out.push(info);
            }
        }
    })?;
    Ok(())
}

/// one socket to look up: its four-tuple and bound device, and its cookie
/// once a dump or an earlier lookup has seen it
#[derive(Clone, Copy)]
struct TcpId {
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    interface: u32,
    cookie: u64,
}

// INET_DIAG_NOCOOKIE in both halves: match the four-tuple alone
const NO_COOKIE: u64 = u64::MAX;

/// the most sockets [`Sampler`] looks up one by one. a lookup costs 1.3 to
/// 3 us, so past about a thousand they take as long as a full dump
const LOOKUP_LIMIT: usize = 1024;

/// the sockets the byte monitor reads every second. a full TCP dump costs
/// about 1 ms however few sockets there are, as the kernel walks every
/// bucket of its established hash (131,072 on a 16 GB machine). so only
/// every [`Sampler::FULL_DUMP_EVERY`] samples does a full dump; the ones in
/// between look up the sockets the last sample listed and the flows the TCP
/// state tracepoint reported since, one hash lookup each, and dump the
/// listeners, which skips the established hash
pub struct Sampler {
    known: Vec<TcpId>,
    until_full: u32,
}

impl Sampler {
    /// also the longest a socket the tracepoint missed goes unseen
    pub const FULL_DUMP_EVERY: u32 = 10;

    pub fn new() -> Self {
        Self {
            known: Vec::new(),
            until_full: 0,
        }
    }

    /// the sockets a full attribution dump lists, IPv4 first and listeners
    /// first within a family, as a full dump orders them. `opened`
    /// holds the (local, remote) pairs of the flows that changed state since
    /// the last sample; `full` asks for a full dump, for when the tracepoint
    /// is not running or a socket may have changed state unseen
    pub fn sample(
        &mut self,
        opened: impl IntoIterator<Item = ((IpAddr, u16), (IpAddr, u16))>,
        full: bool,
    ) -> Vec<SockInfo> {
        if !full && self.until_full > 0 {
            self.until_full -= 1;
            match self.look_up(opened) {
                Ok(sockets) => return sockets,
                Err(error) => tracing::debug!("TCP socket lookups failed, dumping: {error}"),
            }
        }
        self.until_full = Self::FULL_DUMP_EVERY - 1;
        let sockets = dump_for_attribution();
        self.remember(&sockets);
        sockets
    }

    fn look_up(
        &mut self,
        opened: impl IntoIterator<Item = ((IpAddr, u16), (IpAddr, u16))>,
    ) -> std::io::Result<Vec<SockInfo>> {
        let known: std::collections::HashSet<_> =
            self.known.iter().map(|id| (id.local, id.remote)).collect();
        let mut ids = self.known.clone();
        for (local, remote) in opened {
            if !known.contains(&(local, remote)) {
                ids.push(TcpId {
                    local,
                    remote,
                    interface: 0,
                    cookie: NO_COOKIE,
                });
            }
        }
        if ids.len() > LOOKUP_LIMIT {
            return Err(std::io::Error::other("too many sockets to look up"));
        }
        let mut out = Vec::new();
        let sock = NlSocket::open(NETLINK_INET_DIAG)?;
        dump_tcp_on(&sock, 1 << TCP_LISTEN, &mut out)?;
        lookup_tcp(&sock, &ids, &mut out)?;
        // as in a full dump: IPv4 first, and listeners first in each family
        out.sort_by_key(|socket| socket.local.0.is_ipv6());
        self.remember(&out);
        dump_udp(&mut out);
        Ok(out)
    }

    /// see [`crate::monitor::release_spare`]
    pub fn release_spare(&mut self) -> bool {
        crate::monitor::release_spare(&mut self.known)
    }

    fn remember(&mut self, sockets: &[SockInfo]) {
        self.known.clear();
        self.known.extend(
            sockets
                .iter()
                .filter(|socket| socket.is_tcp() && !socket.is_listener())
                .map(|socket| TcpId {
                    local: socket.local,
                    remote: socket.remote,
                    interface: socket.interface,
                    cookie: socket.cookie,
                }),
        );
    }
}

/// look up each socket, 32 requests to a send. the kernel queues every
/// answer before the send returns, so one recvmmsg reads them all. a socket
/// that is gone is left out, and so is a listener that a bare four-tuple
/// lookup lands on
fn lookup_tcp(sock: &NlSocket, ids: &[TcpId], out: &mut Vec<SockInfo>) -> std::io::Result<()> {
    const PER_SEND: usize = 32;
    // an answer is under 500 bytes: the 72-byte inet_diag_msg, tcp_info and
    // a few small attributes
    const REPLY_SLOT: usize = 1024;
    if ids.is_empty() {
        return Ok(());
    }
    let mut requests = Vec::with_capacity(PER_SEND * LOOKUP_LEN);
    let mut replies = vec![0u8; PER_SEND * REPLY_SLOT];
    let mut cookies = std::collections::HashSet::new();
    for batch in ids.chunks(PER_SEND) {
        requests.clear();
        for (index, id) in batch.iter().enumerate() {
            requests.extend_from_slice(&build_lookup(id, index as u32 + 1));
        }
        sock.send(&requests)?;
        let mut answered = 0;
        let mut failure = None;
        while answered < batch.len() {
            let read = sock.recv_queued(&mut replies, REPLY_SLOT, |msg_type, seq, payload| {
                match lookup_answer(msg_type, seq, payload, batch) {
                    Ok(Some(socket)) if cookies.insert(socket.cookie) => out.push(socket),
                    Ok(_) => {}
                    Err(error) => failure = Some(error),
                }
            })?;
            if let Some(error) = failure {
                return Err(error);
            }
            if read == 0 {
                return Err(std::io::Error::other("a socket lookup went unanswered"));
            }
            answered += read;
        }
    }
    Ok(())
}

/// the socket one lookup answer lists, if it is the socket asked for: None
/// for a socket that is gone or in TIME_WAIT, which a full dump leaves out,
/// or a listener a bare four-tuple landed on
fn lookup_answer(
    msg_type: u16,
    seq: u32,
    payload: &[u8],
    asked: &[TcpId],
) -> std::io::Result<Option<SockInfo>> {
    match msg_type {
        SOCK_DIAG_BY_FAMILY => {
            let id = (seq as usize)
                .checked_sub(1)
                .and_then(|index| asked.get(index));
            let socket = payload
                .first()
                .and_then(|&family| parse_msg(family, Protocol::Tcp, payload));
            Ok(socket.filter(|socket| {
                id.is_some_and(|id| socket.connects(id.local, id.remote))
                    && !socket.is_listener()
                    && u32::from(socket.state) != TCP_TIME_WAIT
            }))
        }
        netlink::NLMSG_ERROR => {
            let code = payload
                .get(..4)
                .map_or(0, |code| i32::from_ne_bytes(code.try_into().unwrap()));
            match -code {
                0 | libc::ENOENT | libc::ESTALE => Ok(None),
                errno => Err(std::io::Error::from_raw_os_error(errno)),
            }
        }
        _ => Ok(None),
    }
}

const LOOKUP_LEN: usize = 16 + 56;

/// the nlmsghdr + inet_diag_req_v2 that asks for one TCP socket
fn build_lookup(id: &TcpId, seq: u32) -> [u8; LOOKUP_LEN] {
    let mut buf = [0u8; LOOKUP_LEN];
    buf[0..4].copy_from_slice(&(LOOKUP_LEN as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    buf[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());

    let body = 16;
    buf[body] = if id.local.0.is_ipv4() {
        libc::AF_INET as u8
    } else {
        libc::AF_INET6 as u8
    };
    buf[body + 1] = libc::IPPROTO_TCP as u8;
    buf[body + 2] = EXT_INFO_BIT;
    buf[body + 4..body + 8].copy_from_slice(&STATES_ALL.to_ne_bytes());

    let sockid = body + 8;
    buf[sockid..sockid + 2].copy_from_slice(&id.local.1.to_be_bytes());
    buf[sockid + 2..sockid + 4].copy_from_slice(&id.remote.1.to_be_bytes());
    write_addr(&mut buf[sockid + 4..sockid + 20], id.local.0);
    write_addr(&mut buf[sockid + 20..sockid + 36], id.remote.0);
    buf[sockid + 36..sockid + 40].copy_from_slice(&id.interface.to_ne_bytes());
    buf[sockid + 40..sockid + 44].copy_from_slice(&(id.cookie as u32).to_ne_bytes());
    buf[sockid + 44..sockid + 48].copy_from_slice(&((id.cookie >> 32) as u32).to_ne_bytes());
    buf
}

/// build the nlmsghdr + inet_diag_req_v2 that asks for a full dump
fn build_request(family: u8, ipproto: u8, states: u32) -> Vec<u8> {
    // inet_diag_req_v2 is 56 bytes: family, protocol, ext, pad, states(4), then
    // the 48-byte sockid (all zero for a dump)
    const REQ_LEN: usize = 56;
    const TOTAL: usize = 16 + REQ_LEN;
    let mut buf = vec![0u8; TOTAL];

    buf[0..4].copy_from_slice(&(TOTAL as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    // seq 1, pid 0 left as zero

    let body = 16;
    buf[body] = family;
    buf[body + 1] = ipproto;
    buf[body + 2] = EXT_INFO_BIT;
    // byte 3 is padding
    buf[body + 4..body + 8].copy_from_slice(&states.to_ne_bytes());
    buf
}

/// build the nlmsghdr + inet_diag_req that asks for a dump of TCP sockets of
/// every family. the kernel answers this original request with no family
/// filter, so both families come back from a single walk of its tables
fn build_compat_request(states: u32) -> Vec<u8> {
    // inet_diag_req is 60 bytes: family, src_len, dst_len, ext, the 48-byte
    // sockid (all zero for a dump), states(4), dbs(4)
    const REQ_LEN: usize = 60;
    const TOTAL: usize = 16 + REQ_LEN;
    let mut buf = vec![0u8; TOTAL];

    buf[0..4].copy_from_slice(&(TOTAL as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&TCPDIAG_GETSOCK.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());

    let body = 16;
    // family, src_len and dst_len stay zero: the kernel ignores them for a dump
    buf[body + 3] = EXT_INFO_BIT;
    buf[body + 52..body + 56].copy_from_slice(&states.to_ne_bytes());
    buf
}

/// parse one inet_diag_msg plus its attributes into a SockInfo
fn parse_msg(family: u8, proto: Protocol, payload: &[u8]) -> Option<SockInfo> {
    // inet_diag_msg: family(1) state(1) timer(1) retrans(1) then the 48-byte
    // sockid, then expires(4) rqueue(4) wqueue(4) uid(4) inode(4)
    if payload.len() < 72 {
        return None;
    }
    let state = payload[1];
    let sport = u16::from_be_bytes([payload[4], payload[5]]);
    let dport = u16::from_be_bytes([payload[6], payload[7]]);
    let src = read_addr(family, &payload[8..24]);
    let dst = read_addr(family, &payload[24..40]);
    let interface = u32::from_ne_bytes(payload[40..44].try_into().ok()?);
    let cookie_lo = u32::from_ne_bytes(payload[44..48].try_into().ok()?);
    let cookie_hi = u32::from_ne_bytes(payload[48..52].try_into().ok()?);
    let cookie = ((cookie_hi as u64) << 32) | cookie_lo as u64;
    let uid = u32::from_ne_bytes(payload[64..68].try_into().ok()?);
    let inode = u32::from_ne_bytes(payload[68..72].try_into().ok()?);

    let mut bytes = None;
    netlink::for_each_attr(&payload[72..], |nla_type, value| {
        if nla_type == INET_DIAG_INFO {
            bytes = tcp_info_bytes(value);
        }
    });

    Some(SockInfo {
        protocol: proto,
        state,
        local: (src, sport),
        remote: (dst, dport),
        uid,
        inode,
        interface,
        cookie,
        bytes,
    })
}

pub struct DestroyListener {
    socket: NlSocket,
    buffer: Vec<u8>,
}

impl DestroyListener {
    pub fn open() -> std::io::Result<Self> {
        // netlink multicast group numbers are one-based bits; subscribe only to
        // IPv4 and IPv6 TCP destruction because UDP has no tcp_info counters
        const INET_TCP_DESTROY: u32 = 1 << 0;
        const INET6_TCP_DESTROY: u32 = 1 << 2;
        let socket =
            NlSocket::open_groups(NETLINK_INET_DIAG, INET_TCP_DESTROY | INET6_TCP_DESTROY)?;
        socket.set_nonblocking()?;
        Ok(Self {
            socket,
            buffer: vec![0; 64 * 1024],
        })
    }

    /// the subscription's fd, readable once a close is waiting
    pub fn fd(&self) -> std::os::fd::RawFd {
        self.socket.raw()
    }

    pub fn receive(&mut self, out: &mut Vec<SockInfo>) -> std::io::Result<()> {
        self.socket
            .recv_messages(&mut self.buffer, |msg_type, payload| {
                if msg_type == SOCK_DIAG_BY_FAMILY {
                    if let Some(socket) = parse_destroy_msg(payload) {
                        out.push(socket)
                    }
                }
            })
    }
}

fn parse_destroy_msg(payload: &[u8]) -> Option<SockInfo> {
    let family = *payload.first()?;
    let mut protocol = None;
    netlink::for_each_attr(payload.get(72..)?, |kind, value| {
        if kind == INET_DIAG_PROTOCOL {
            protocol = value.first().copied();
        }
    });
    (protocol == Some(libc::IPPROTO_TCP as u8))
        .then(|| parse_msg(family, Protocol::Tcp, payload))?
}

fn read_addr(family: u8, raw: &[u8]) -> IpAddr {
    if family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    } else {
        let mut o = [0u8; 16];
        o.copy_from_slice(&raw[0..16]);
        IpAddr::V6(Ipv6Addr::from(o))
    }
}

// tcpi_bytes_acked and tcpi_bytes_received live at fixed offsets in tcp_info
// (120 and 128); the struct only ever grows by appending fields, so these are
// stable on every kernel since 4.6. guard on the attribute length in case a very
// old kernel returns a shorter struct.
const TCPI_BYTES_ACKED: usize = 120;
const TCPI_BYTES_RECEIVED: usize = 128;

fn tcp_info_bytes(info: &[u8]) -> Option<(u64, u64)> {
    if info.len() < TCPI_BYTES_RECEIVED + 8 {
        return None;
    }
    let sent = u64::from_ne_bytes(
        info[TCPI_BYTES_ACKED..TCPI_BYTES_ACKED + 8]
            .try_into()
            .ok()?,
    );
    let recv = u64::from_ne_bytes(
        info[TCPI_BYTES_RECEIVED..TCPI_BYTES_RECEIVED + 8]
            .try_into()
            .ok()?,
    );
    Some((sent, recv))
}

/// true once a TCP socket has a real peer (past LISTEN/SYN); UDP is always ready
pub fn is_established(state: u8) -> bool {
    state as u32 == TCP_ESTABLISHED
}

/// ask the kernel to close a socket via SOCK_DESTROY. needs
/// CONFIG_INET_DIAG_DESTROY; returns Ok(false) if the kernel lacks it so the
/// caller can fall back. `family`/`ipproto` and the tuple identify the socket.
pub fn destroy(
    family: u8,
    ipproto: u8,
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
) -> std::io::Result<bool> {
    let sock = NlSocket::open(NETLINK_INET_DIAG)?;
    sock.send(&build_destroy(family, ipproto, local, remote))?;
    match sock.recv_dump(|_, _| {}) {
        Ok(()) => Ok(true),
        Err(e) => {
            // the kernel reports the missing feature as EOPNOTSUPP; a socket the
            // kernel already closed reports ENOENT, which is a success for us
            match e.raw_os_error() {
                Some(libc::EOPNOTSUPP) => Ok(false),
                Some(libc::ENOENT) => Ok(true),
                _ => Err(e),
            }
        }
    }
}

fn build_destroy(family: u8, ipproto: u8, local: (IpAddr, u16), remote: (IpAddr, u16)) -> Vec<u8> {
    use crate::netlink::NLM_F_ACK;
    const REQ_LEN: usize = 56;
    const TOTAL: usize = 16 + REQ_LEN;
    let mut buf = vec![0u8; TOTAL];
    buf[0..4].copy_from_slice(&(TOTAL as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DESTROY.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());

    let body = 16;
    buf[body] = family;
    buf[body + 1] = ipproto;
    // states: target exactly the established socket
    buf[body + 4..body + 8].copy_from_slice(&(1u32 << TCP_ESTABLISHED).to_ne_bytes());

    // the 48-byte sockid begins at body+8: sport, dport (big-endian), src, dst
    let id = body + 8;
    buf[id..id + 2].copy_from_slice(&local.1.to_be_bytes());
    buf[id + 2..id + 4].copy_from_slice(&remote.1.to_be_bytes());
    write_addr(&mut buf[id + 4..id + 20], local.0);
    write_addr(&mut buf[id + 20..id + 36], remote.0);
    buf
}

fn write_addr(dst: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => dst[0..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => dst[0..16].copy_from_slice(&v6.octets()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // a dump of this many sockets spans many reply datagrams, each of which
    // must fit the 32 KB receive buffer whole for every socket to come back
    #[test]
    fn a_dump_spanning_many_replies_lists_every_socket() {
        let listeners: Vec<_> = (0..400)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let udp: Vec<_> = (0..200)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let dumped = dump_for_attribution();
        let listed = |protocol: Protocol, port: u16| {
            dumped
                .iter()
                .any(|socket| socket.protocol == protocol && socket.local.1 == port)
        };
        for listener in &listeners {
            assert!(listed(Protocol::Tcp, listener.local_addr().unwrap().port()));
        }
        for socket in &udp {
            assert!(listed(Protocol::Udp, socket.local_addr().unwrap().port()));
        }
    }

    #[test]
    fn lookups_list_the_sockets_a_full_dump_lists() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (accepted, _) = server.accept().unwrap();
        let endpoint = |address: std::net::SocketAddr| (address.ip(), address.port());
        let ours = [
            endpoint(server.local_addr().unwrap()),
            endpoint(client.local_addr().unwrap()),
        ];
        // other tests open and close sockets meanwhile, so compare ours only
        let key = |socket: &SockInfo| (socket.cookie, socket.inode, socket.local, socket.remote);
        let mine = |sockets: &[SockInfo]| -> Vec<_> {
            let mut mine: Vec<_> = sockets
                .iter()
                .filter(|socket| socket.is_tcp() && ours.contains(&socket.local))
                .map(key)
                .collect();
            mine.sort();
            mine
        };

        let mut sampler = Sampler::new();
        let dumped = sampler.sample([], false);
        assert_eq!(mine(&dumped).len(), 3);
        let looked_up = sampler.sample([], false);
        assert_eq!(sampler.until_full, Sampler::FULL_DUMP_EVERY - 2);
        assert_eq!(mine(&looked_up), mine(&dumped));
        let first_udp = looked_up.iter().position(|socket| !socket.is_tcp());
        let tcp = &looked_up[..first_udp.unwrap_or(looked_up.len())];
        assert!(tcp.iter().all(SockInfo::is_tcp));
        let first_v6 = tcp.iter().position(|socket| socket.local.0.is_ipv6());
        assert!(tcp[first_v6.unwrap_or(tcp.len())..]
            .iter()
            .all(|socket| socket.local.0.is_ipv6()));
        let client_socket = looked_up
            .iter()
            .find(|socket| socket.local == ours[1])
            .unwrap();
        assert!(client_socket.bytes.is_some());

        // a connection made since is listed once a state change names it
        let second = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (_second_accepted, _) = server.accept().unwrap();
        let flow = (
            endpoint(second.local_addr().unwrap()),
            endpoint(second.peer_addr().unwrap()),
        );
        let listed = |sockets: &[SockInfo]| sockets.iter().any(|socket| socket.local == flow.0);
        assert!(!listed(&sampler.sample([], false)));
        assert!(listed(&sampler.sample([flow], false)));
        assert!(listed(&sampler.sample([], false)));

        // a closed connection drops out once the kernel lets it go (a time
        // wait socket stays, with no counters), and a full dump is asked for
        drop(client);
        drop(accepted);
        let closed = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            !sampler
                .sample([], false)
                .iter()
                .any(|socket| socket.local == ours[1] && socket.bytes.is_some())
        });
        assert!(closed);
        sampler.sample([], true);
        assert_eq!(sampler.until_full, Sampler::FULL_DUMP_EVERY - 1);
    }

    #[test]
    fn a_bare_lookup_skips_gone_sockets_and_listeners() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = server.local_addr().unwrap();
        let bare = |local: (IpAddr, u16), remote: (IpAddr, u16)| TcpId {
            local,
            remote,
            interface: 0,
            cookie: NO_COOKIE,
        };
        let loopback = IpAddr::from([127, 0, 0, 1]);
        let mut found = Vec::new();
        let sock = NlSocket::open(NETLINK_INET_DIAG).unwrap();
        lookup_tcp(
            &sock,
            &[
                // lands on the listener of the port: not a connection
                bare((local.ip(), local.port()), (loopback, 9)),
                // nothing has this tuple
                bare((loopback, 9), (loopback, 9)),
            ],
            &mut found,
        )
        .unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn lookups_answer_more_sockets_than_one_send_carries() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let clients: Vec<_> = (0..70)
            .map(|_| std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap())
            .collect();
        let ids: Vec<_> = clients
            .iter()
            .map(|client| {
                let local = client.local_addr().unwrap();
                let remote = client.peer_addr().unwrap();
                TcpId {
                    local: (local.ip(), local.port()),
                    remote: (remote.ip(), remote.port()),
                    interface: 0,
                    cookie: NO_COOKIE,
                }
            })
            .collect();
        let sock = NlSocket::open(NETLINK_INET_DIAG).unwrap();
        let mut found = Vec::new();
        lookup_tcp(&sock, &ids, &mut found).unwrap();
        assert_eq!(found.len(), clients.len());
        assert!(found.iter().all(|socket| socket.bytes.is_some()));
        // a known cookie must match too
        let stale = TcpId {
            cookie: found[0].cookie ^ 1,
            ..ids[0]
        };
        let mut none = Vec::new();
        lookup_tcp(&sock, &[stale], &mut none).unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn activity_dump_excludes_listeners() {
        assert_eq!(tcp_states() & (1 << TCP_LISTEN), 0);
    }

    #[test]
    fn attribution_dump_requests_listeners() {
        assert_ne!(TCP_STATES & (1 << TCP_LISTEN), 0);
    }

    #[test]
    fn dumps_and_lookups_leave_out_time_wait_sockets() {
        use std::io::Read;
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
        let (mut accepted, _) = server.accept().unwrap();
        let local = client.local_addr().unwrap();
        let remote = client.peer_addr().unwrap();
        // the side that closes first keeps the TIME_WAIT socket
        drop(client);
        accepted.read_to_end(&mut Vec::new()).unwrap();
        drop(accepted);
        let ours = |socket: &SockInfo| {
            socket.local == (local.ip(), local.port())
                && socket.remote == (remote.ip(), remote.port())
        };
        let lingers = |sockets: &[SockInfo]| {
            sockets
                .iter()
                .any(|socket| ours(socket) && u32::from(socket.state) == TCP_TIME_WAIT)
        };
        let mut every = Vec::new();
        for _ in 0..100 {
            every.clear();
            dump_tcp_both_families(STATES_ALL, &mut every).unwrap();
            if lingers(&every) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(lingers(&every));
        assert!(!dump_for_attribution().iter().any(ours));
        assert!(!dump().iter().any(ours));
        let id = TcpId {
            local: (local.ip(), local.port()),
            remote: (remote.ip(), remote.port()),
            interface: 0,
            cookie: NO_COOKIE,
        };
        let mut found = Vec::new();
        let sock = NlSocket::open(NETLINK_INET_DIAG).unwrap();
        lookup_tcp(&sock, &[id], &mut found).unwrap();
        assert!(found.is_empty());
    }

    #[test]
    fn parses_tcp_destroy_counter_record() {
        let mut payload = vec![0u8; 72];
        payload[0] = libc::AF_INET as u8;
        payload[4..6].copy_from_slice(&1234u16.to_be_bytes());
        payload[6..8].copy_from_slice(&443u16.to_be_bytes());
        payload[8..12].copy_from_slice(&[192, 0, 2, 2]);
        payload[24..28].copy_from_slice(&[198, 51, 100, 4]);
        payload[44..48].copy_from_slice(&7u32.to_ne_bytes());

        let protocol_attr = [
            5,
            0,
            INET_DIAG_PROTOCOL as u8,
            0,
            libc::IPPROTO_TCP as u8,
            0,
            0,
            0,
        ];
        payload.extend_from_slice(&protocol_attr);
        let mut info = vec![0u8; TCPI_BYTES_RECEIVED + 8];
        info[TCPI_BYTES_ACKED..TCPI_BYTES_ACKED + 8].copy_from_slice(&900u64.to_ne_bytes());
        info[TCPI_BYTES_RECEIVED..TCPI_BYTES_RECEIVED + 8].copy_from_slice(&1200u64.to_ne_bytes());
        let attr_len = (info.len() + 4) as u16;
        payload.extend_from_slice(&attr_len.to_ne_bytes());
        payload.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
        payload.extend_from_slice(&info);

        let socket = parse_destroy_msg(&payload).unwrap();
        assert_eq!(socket.cookie, 7);
        assert_eq!(socket.local.1, 1234);
        assert_eq!(socket.remote.1, 443);
        assert_eq!(socket.bytes, Some((900, 1200)));
    }

    #[test]
    fn one_walk_lists_both_families_like_the_per_family_dumps() {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let v4_client = std::net::TcpStream::connect(v4.local_addr().unwrap()).unwrap();
        // a host without IPv6 still checks the IPv4 half
        let v6 = std::net::TcpListener::bind("[::1]:0").ok();
        let v6_client = v6
            .as_ref()
            .map(|listener| std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap());

        let key = |socket: &SockInfo| (socket.cookie, socket.inode, socket.local, socket.remote);
        let mut combined = Vec::new();
        dump_tcp_both_families(STATES_ALL, &mut combined).unwrap();
        let mut separate = Vec::new();
        for family in [libc::AF_INET, libc::AF_INET6] {
            let proto = libc::IPPROTO_TCP as u8;
            dump_one(family as u8, Protocol::Tcp, proto, STATES_ALL, &mut separate).unwrap();
        }
        // other tests open and close sockets meanwhile, so compare the sockets
        // this test owns, and check the families come in per-family order
        let ours = |sockets: &[SockInfo]| -> Vec<_> {
            let mut endpoints = vec![v4.local_addr().unwrap(), v4_client.local_addr().unwrap()];
            if let (Some(listener), Some(client)) = (&v6, &v6_client) {
                endpoints.extend([listener.local_addr().unwrap(), client.local_addr().unwrap()]);
            }
            sockets
                .iter()
                .filter(|socket| {
                    endpoints
                        .iter()
                        .any(|endpoint| (endpoint.ip(), endpoint.port()) == socket.local)
                })
                .map(key)
                .collect()
        };
        assert_eq!(ours(&combined), ours(&separate));
        assert!(ours(&combined).len() >= if v6.is_some() { 4 } else { 2 });
        let first_v6 = combined.iter().position(|socket| socket.local.0.is_ipv6());
        if let Some(first_v6) = first_v6 {
            assert!(combined[first_v6..].iter().all(|socket| socket.local.0.is_ipv6()));
        }
        // the tcp_info counters come back on the single walk too
        let [local, remote] =
            [v4_client.local_addr(), v4_client.peer_addr()].map(|end| end.map(|end| (end.ip(), end.port())).unwrap());
        // another test's connection can have the same port at this end
        let client = combined.iter().find(|socket| socket.connects(local, remote)).unwrap();
        assert!(client.bytes.is_some());
    }
}
