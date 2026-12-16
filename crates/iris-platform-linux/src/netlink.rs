//! a minimal raw netlink transport used by the sock_diag and conntrack layers.
//! it opens a netlink socket of a given protocol, sends one request, and reads
//! the multipart reply, handing each message header and payload to a visitor
//! until NLMSG_DONE. keeping this tiny and allocation-light matters: the byte
//! monitor runs it every second.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLM_F_REQUEST: u16 = 0x001;
pub const NLM_F_ACK: u16 = 0x004;
pub const NLM_F_DUMP: u16 = 0x300;

/// the receive buffer for a dump reply; see `recv_dump`
const DUMP_BUFFER: usize = 32 * 1024;

/// round a length up to the netlink 4-byte alignment
pub const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

pub struct NlSocket {
    fd: OwnedFd,
}

impl NlSocket {
    pub fn open(protocol: libc::c_int) -> io::Result<NlSocket> {
        Self::open_groups(protocol, 0)
    }

    pub fn open_groups(protocol: libc::c_int, groups: u32) -> io::Result<NlSocket> {
        let raw: RawFd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // own the fd immediately so an early return still closes it
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = groups;
        let rc = unsafe {
            libc::bind(
                raw,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(NlSocket { fd })
    }

    pub fn set_nonblocking(&self) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(self.raw(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(self.raw(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let n = unsafe {
                libc::send(
                    self.raw(),
                    buf[off..].as_ptr() as *const libc::c_void,
                    buf.len() - off,
                    0,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            off += n as usize;
        }
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe {
            libc::recv(
                self.raw(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    pub(crate) fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// read the multipart reply, calling `visit(msg_type, payload)` for each
    /// data message. stops at NLMSG_DONE; surfaces an NLMSG_ERROR as an Err.
    pub fn recv_dump<F: FnMut(u16, &[u8])>(&self, mut visit: F) -> io::Result<()> {
        // a dump reply never comes in a datagram over 32 KB: the kernel sizes
        // each one from the reader's last buffer, capped at 32 KB, for the
        // sock_diag and conntrack dumps read here (neither asks for more). so
        // a dump zeroes 32 KB rather than 256 KB, and the allocator of each
        // thread that dumps keeps 32 KB of it resident rather than 256 KB
        let mut buf = vec![0u8; DUMP_BUFFER];
        loop {
            let len = self.recv(&mut buf)?;
            if len == 0 {
                return Ok(());
            }
            let mut off = 0;
            while off + 16 <= len {
                let msg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                let msg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                if msg_len < 16 || off + msg_len > len {
                    break;
                }
                match msg_type {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_NOOP => {}
                    NLMSG_ERROR => {
                        // the error code is the first i32 of the payload; 0 is an
                        // ACK, anything else a real failure. a truncated error
                        // frame at the buffer tail has no code to read: treat it
                        // as an ack rather than decode stale bytes.
                        if off + 20 > len {
                            return Ok(());
                        }
                        let code = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        return Ok(());
                    }
                    _ => visit(msg_type, &buf[off + 16..off + msg_len]),
                }
                off += align4(msg_len);
            }
        }
    }

    /// read the replies already queued on the socket, up to one per
    /// `slot`-byte slice of `buf`, in one recvmmsg without blocking, calling
    /// `visit(msg_type, seq, payload)` for each message. returns how many
    /// messages it saw: 0 once the queue is empty. a reply cut short by its
    /// slot is an error, as its attributes would be read incomplete
    pub fn recv_queued<F: FnMut(u16, u32, &[u8])>(
        &self,
        buf: &mut [u8],
        slot: usize,
        mut visit: F,
    ) -> io::Result<usize> {
        const MAX_SLOTS: usize = 64;
        let slots = (buf.len() / slot).min(MAX_SLOTS);
        // SAFETY: iovec and mmsghdr are plain C structs for which all zeroes
        // is a valid value
        let mut iovecs: [libc::iovec; MAX_SLOTS] = unsafe { std::mem::zeroed() };
        let mut headers: [libc::mmsghdr; MAX_SLOTS] = unsafe { std::mem::zeroed() };
        for (index, chunk) in buf.chunks_exact_mut(slot).take(slots).enumerate() {
            iovecs[index] = libc::iovec {
                iov_base: chunk.as_mut_ptr().cast(),
                iov_len: slot,
            };
            headers[index].msg_hdr.msg_iov = &mut iovecs[index];
            headers[index].msg_hdr.msg_iovlen = 1;
        }
        // SAFETY: each of the first `slots` headers points at one iovec, and
        // each iovec at its own `slot` bytes of buf, all alive for the call
        let received = unsafe {
            libc::recvmmsg(
                self.raw(),
                headers.as_mut_ptr(),
                slots as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock => Ok(0),
                _ => Err(error),
            };
        }
        let mut messages = 0;
        for (header, datagram) in headers
            .iter()
            .zip(buf.chunks_exact(slot))
            .take(received as usize)
        {
            if header.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "netlink reply larger than its buffer",
                ));
            }
            let datagram = &datagram[..header.msg_len as usize];
            let mut off = 0;
            while off + 16 <= datagram.len() {
                let msg_len =
                    u32::from_ne_bytes(datagram[off..off + 4].try_into().unwrap()) as usize;
                if msg_len < 16 || off + msg_len > datagram.len() {
                    break;
                }
                let msg_type = u16::from_ne_bytes(datagram[off + 4..off + 6].try_into().unwrap());
                let seq = u32::from_ne_bytes(datagram[off + 8..off + 12].try_into().unwrap());
                visit(msg_type, seq, &datagram[off + 16..off + msg_len]);
                messages += 1;
                off += align4(msg_len);
            }
        }
        Ok(messages)
    }

    pub fn recv_messages<F: FnMut(u16, &[u8])>(
        &self,
        buf: &mut [u8],
        mut visit: F,
    ) -> io::Result<()> {
        let len = self.recv(buf)?;
        let mut off = 0;
        while off + 16 <= len {
            let msg_len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            if msg_len < 16 || off + msg_len > len {
                break;
            }
            let msg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if !matches!(msg_type, NLMSG_NOOP | NLMSG_DONE | NLMSG_ERROR) {
                visit(msg_type, &buf[off + 16..off + msg_len]);
            }
            off += align4(msg_len);
        }
        Ok(())
    }
}

/// iterate the rtattr TLVs in a netlink payload, calling `visit(nla_type, value)`
pub fn for_each_attr<F: FnMut(u16, &[u8])>(mut data: &[u8], mut visit: F) {
    while data.len() >= 4 {
        let nla_len = u16::from_ne_bytes(data[0..2].try_into().unwrap()) as usize;
        let nla_type = u16::from_ne_bytes(data[2..4].try_into().unwrap());
        if nla_len < 4 || nla_len > data.len() {
            break;
        }
        visit(nla_type, &data[4..nla_len]);
        let advance = align4(nla_len);
        if advance >= data.len() {
            break;
        }
        data = &data[advance..];
    }
}
