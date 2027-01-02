//! resolves pids to their executable image path and builds the socket-inode ->
//! pid index the connection enumerator and byte monitor use to attribute a
//! kernel socket to the process that owns it.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

/// resolves a pid to its executable image path, caching results so the hot
/// attribution path does not readlink per socket. the cache is cleared
/// periodically by the monitor to bound the window in which pid reuse could
/// misattribute traffic to the wrong app.
pub struct PidCache {
    map: HashMap<u32, String>,
}

impl PidCache {
    pub fn new() -> Self {
        PidCache {
            map: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, pid: u32) -> Option<String> {
        self.resolve_with(pid, image_path_of)
    }

    fn resolve_with<F>(&mut self, pid: u32, resolve: F) -> Option<String>
    where
        F: FnOnce(u32) -> Option<String>,
    {
        if let Some(hit) = self.map.get(&pid) {
            return Some(hit.clone());
        }
        let path = resolve(pid);
        if let Some(path) = &path {
            self.map.insert(pid, path.clone());
        }
        path
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }
}

impl Default for PidCache {
    fn default() -> Self {
        Self::new()
    }
}

/// the running process's executable, resolved from /proc/<pid>/exe. a kernel
/// thread or an exited process has no readable exe and returns None (which the
/// cache remembers only until the next clear, so a racing exit self-heals).
pub fn image_path_of(pid: u32) -> Option<String> {
    let target = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let mut s = target.to_string_lossy().into_owned();
    // the kernel appends " (deleted)" to the target of a running binary whose
    // file was replaced or removed; strip it so the app id stays stable across
    // an in-place update
    if let Some(stripped) = s.strip_suffix(" (deleted)") {
        s = stripped.to_string();
    }
    // a claim only holds for a binary under a .mount_ directory, so any other
    // process skips reading its whole environment
    let environ =
        appimage_mount(Path::new(&s)).and_then(|_| fs::read(format!("/proc/{pid}/environ")).ok());
    if let Some(environ) = environ {
        if let Some(claim) = appimage_from_environ(Path::new(&s), &environ) {
            if is_appimage_mount(pid, claim.appdir)
                && fs::metadata(claim.appimage).is_ok_and(|metadata| metadata.is_file())
            {
                return Some(claim.appimage.to_owned());
            }
        }
    }
    if let Some(appimage) = appimage_from_ancestors(pid, Path::new(&s)) {
        return Some(appimage);
    }
    if is_webkit_helper(Path::new(&s)) {
        if let Some(parent) = parent_pid(pid).and_then(image_path_of) {
            return Some(parent);
        }
    }
    Some(s)
}

/// whether `pid` runs the program at `program`, a path with no links in it
pub fn runs_program(pid: u32, program: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let running = format!("/proc/{pid}/exe");
    let same_file = match (fs::metadata(&running), fs::metadata(program)) {
        (Ok(running), Ok(program)) => (running.dev(), running.ino()) == (program.dev(), program.ino()),
        _ => false,
    };
    // an update replaces the file under a program that is still running
    same_file
        || fs::read_link(&running)
            .is_ok_and(|link| link.to_string_lossy().strip_suffix(" (deleted)").map(Path::new) == Some(program))
}

/// an AppImage identity claimed by a process's `APPDIR`/`APPIMAGE` environment.
/// the values are attacker-controllable, so the caller must still confirm
/// `appdir` is a real AppImage mount (`is_appimage_mount`) before trusting it.
struct AppImageClaim<'a> {
    appdir: &'a Path,
    appimage: &'a str,
}

fn appimage_from_environ<'e>(target: &Path, environ: &'e [u8]) -> Option<AppImageClaim<'e>> {
    let variable = |name: &[u8]| {
        environ
            .split(|byte| *byte == 0)
            .find_map(|entry| entry.strip_prefix(name))
            .and_then(|path| std::str::from_utf8(path).ok())
    };
    let appdir = Path::new(variable(b"APPDIR=")?);
    let appimage = variable(b"APPIMAGE=")?;
    let mounted = appdir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(".mount_"));
    (mounted && target.starts_with(appdir) && Path::new(appimage).is_absolute())
        .then_some(AppImageClaim { appdir, appimage })
}

/// whether `dir` is the mount point of an AppImage fuse mount in the target
/// process's namespace. a process can set `APPDIR`/`APPIMAGE` to borrow a trusted
/// AppImage's identity (and its firewall rules), so we only trust them when APPDIR
/// is a genuine fuse mount, not a plain directory any process can mkdir. reading
/// the target's own mountinfo keeps this correct regardless of the engine
/// service's mount namespace. forging a fuse mount is a much higher bar than a
/// bare directory, though not an absolute guarantee.
fn is_appimage_mount(pid: u32, dir: &Path) -> bool {
    fs::read_to_string(format!("/proc/{pid}/mountinfo"))
        .is_ok_and(|mountinfo| mountinfo_declares_fuse_mount(&mountinfo, dir))
}

fn mountinfo_declares_fuse_mount(mountinfo: &str, dir: &Path) -> bool {
    mountinfo.lines().any(|line| {
        // fields: id parent major:minor root MOUNTPOINT opts [optional...] - fstype ..
        let mount_point = line.split(' ').nth(4);
        let fstype = line.split(" - ").nth(1).and_then(|tail| tail.split(' ').next());
        mount_point.is_some_and(|point| Path::new(point) == dir)
            && fstype.is_some_and(|fstype| fstype.starts_with("fuse"))
    })
}

fn appimage_from_ancestors(pid: u32, target: &Path) -> Option<String> {
    let mount = appimage_mount(target)?;
    let mut ancestor = parent_pid(pid)?;
    for _ in 0..12 {
        if let Ok(environ) = fs::read(format!("/proc/{ancestor}/environ")) {
            if let Some(claim) = appimage_from_environ(target, &environ) {
                if is_appimage_mount(ancestor, claim.appdir)
                    && fs::metadata(claim.appimage).is_ok_and(|metadata| metadata.is_file())
                {
                    return Some(claim.appimage.to_owned());
                }
            }
        }
        let path = fs::read_link(format!("/proc/{ancestor}/exe")).ok()?;
        let appimage = path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("appimage"));
        if appimage
            && !path.starts_with(mount)
            && fs::metadata(&path).is_ok_and(|metadata| metadata.is_file())
        {
            return Some(path.to_string_lossy().into_owned());
        }
        ancestor = parent_pid(ancestor)?;
    }
    None
}

fn appimage_mount(target: &Path) -> Option<&Path> {
    target.ancestors().find(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(".mount_"))
    })
}

fn is_webkit_helper(target: &Path) -> bool {
    let webkit_dir = target
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("webkit2gtk-"));
    let helper = target
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            matches!(
                name,
                "WebKitWebProcess" | "WebKitNetworkProcess" | "WebKitGPUProcess"
            )
        });
    webkit_dir && helper
}

fn parent_pid(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("PPid:")?.trim().parse().ok())
        .filter(|parent| *parent != 0)
}

/// how long a socket inode that no process was found holding stays out of the
/// per-tick search. kernel-owned sockets (a WireGuard or VXLAN tunnel) and fds
/// in flight over a unix socket have no holder in /proc, and without this one
/// of them would force a walk of every fd on the machine every second.
pub const UNOWNED_RETRY: Duration = Duration::from_secs(10);

/// where a socket was last found open: a pid and the fd number it holds it on
#[derive(Clone, Copy, Debug, PartialEq)]
struct Holder {
    pid: u32,
    fd: u32,
}

/// the socket inode -> pid index for the sockets of one sock_diag dump, kept
/// across refreshes.
///
/// the old index walked /proc/<pid>/fd for every process and readlinked every
/// fd on every tick, which on a desktop (hundreds of processes, tens of
/// thousands of fds, almost none of them inet sockets) was nearly all of the
/// engine's idle CPU. this keeps the pid and fd each wanted socket was found
/// on and confirms it with a single readlink of that fd. only a socket not
/// seen before sends it to /proc, and then the walk starts with the processes
/// already known to own sockets and stops as soon as every new socket has been
/// found.
#[derive(Default)]
pub struct SocketOwners {
    holders: HashMap<u64, Holder>,
    /// inodes a walk could not find a holder for, and when it last looked
    unowned: HashMap<u64, Instant>,
    owners: HashMap<u64, u32>,
    #[cfg(test)]
    walks: u32,
}

impl SocketOwners {
    pub fn new() -> Self {
        Self::default()
    }

    /// the pid holding each of `inodes`, for the inodes a holder was found for.
    ///
    /// an inode that an earlier walk could not find a holder for is looked for
    /// again only once `retry_unowned` has passed since that walk; until then it
    /// is still picked up if a walk for another socket happens to reach it.
    /// `hints` are pids worth checking first, such as owners from a snapshot.
    pub fn refresh(
        &mut self,
        inodes: impl IntoIterator<Item = u64>,
        retry_unowned: Duration,
        hints: impl IntoIterator<Item = u32>,
    ) -> &HashMap<u64, u32> {
        let now = Instant::now();
        let mut holders = HashMap::with_capacity(self.holders.len());
        let mut unowned = HashMap::new();
        // inodes the walk must find before it may stop, and inodes it records
        // if it meets them but does not search for
        let mut wanted = HashSet::new();
        let mut incidental = HashSet::new();
        for inode in inodes {
            let seen = holders.contains_key(&inode)
                || wanted.contains(&inode)
                || incidental.contains(&inode);
            if inode == 0 || seen {
                continue;
            }
            if let Some(holder) = self.holders.get(&inode) {
                if fd_holds_socket(holder.pid, holder.fd, inode) {
                    holders.insert(inode, *holder);
                    continue;
                }
            }
            match self.unowned.get(&inode) {
                Some(&looked) if now.saturating_duration_since(looked) < retry_unowned => {
                    unowned.insert(inode, looked);
                    incidental.insert(inode);
                }
                _ => {
                    wanted.insert(inode);
                }
            }
        }

        if !wanted.is_empty() {
            #[cfg(test)]
            {
                self.walks += 1;
            }
            let first = hints
                .into_iter()
                .chain(self.holders.values().map(|holder| holder.pid));
            walk_socket_fds(first, |pid, fd, inode| {
                if wanted.remove(&inode) || incidental.remove(&inode) {
                    holders.insert(inode, Holder { pid, fd });
                    unowned.remove(&inode);
                }
                !wanted.is_empty()
            });
            unowned.extend(wanted.into_iter().map(|inode| (inode, now)));
        }

        self.holders = holders;
        self.unowned = unowned;
        self.owners.clear();
        self.owners
            .extend(self.holders.iter().map(|(inode, holder)| (*inode, holder.pid)));
        &self.owners
    }

    /// see [`crate::monitor::release_spare`]
    pub fn release_spare(&mut self) -> bool {
        crate::monitor::release_spare(&mut self.owners)
    }
}

/// the pid holding each of a few sockets, for those a holder was found for. it is
/// the one [`SocketOwners::refresh`] would name, without confirming every other
/// socket on the way
pub fn find_owners(
    mut wanted: HashSet<u64>,
    hints: impl IntoIterator<Item = u32>,
) -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    wanted.remove(&0);
    if !wanted.is_empty() {
        walk_socket_fds(hints, |pid, _, inode| {
            if wanted.remove(&inode) {
                owners.insert(inode, pid);
            }
            !wanted.is_empty()
        });
    }
    owners
}

/// the first of `pids`, from the lowest up, to hold each of a few sockets
pub fn find_among(mut wanted: HashSet<u64>, mut pids: Vec<u32>) -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    pids.sort_unstable();
    for pid in pids {
        if wanted.is_empty() {
            break;
        }
        for_each_socket_fd(pid, |_, inode| {
            if wanted.remove(&inode) {
                owners.insert(inode, pid);
            }
            !wanted.is_empty()
        });
    }
    owners
}

/// call `visit(pid, fd, inode)` for each socket fd of the processes in `first`,
/// then of all the others, until it returns false
fn walk_socket_fds(
    first: impl IntoIterator<Item = u32>,
    mut visit: impl FnMut(u32, u32, u64) -> bool,
) {
    let mut first: Vec<u32> = first.into_iter().collect();
    first.sort_unstable();
    first.dedup();
    let mut visit = |pid: u32| for_each_socket_fd(pid, |fd, inode| visit(pid, fd, inode));
    if first.iter().all(|&pid| visit(pid)) {
        for_each_number(c"/proc", |pid| first.binary_search(&pid).is_ok() || visit(pid));
    }
}

/// index every socket inode currently held open to the pid that owns it, by
/// walking /proc/<pid>/fd and reading the `socket:[inode]` symlinks. the byte
/// monitor and the verdict threads use [`SocketOwners`], which only looks up
/// the sockets they need; this full walk is the fallback for a one-off read.
pub fn socket_inode_owners() -> HashMap<u64, u32> {
    let mut out = HashMap::new();
    for_each_number(c"/proc", |pid| {
        for_each_socket_fd(pid, |_, inode| {
            // the first pid seen owns it; a socket shared across a fork shows
            // under whichever pid /proc enumerates first, which is good enough
            // for attribution and matches how ss picks a holder
            out.entry(inode).or_insert(pid);
            true
        });
        true
    });
    out
}

/// a NUL-terminated path built on the stack, so the per-fd work allocates nothing
struct ProcPath {
    buf: [u8; 64],
}

impl ProcPath {
    fn new(args: std::fmt::Arguments) -> Option<ProcPath> {
        use std::io::Write;
        let mut buf = [0u8; 64];
        let mut cursor = &mut buf[..63];
        cursor.write_fmt(args).ok()?;
        Some(ProcPath { buf })
    }

    fn as_ptr(&self) -> *const libc::c_char {
        self.buf.as_ptr().cast()
    }
}

/// whether `fd` of `pid` is still the socket `inode`: one readlink in place of
/// a walk of every process's fds
fn fd_holds_socket(pid: u32, fd: u32, inode: u64) -> bool {
    let Some(path) = ProcPath::new(format_args!("/proc/{pid}/fd/{fd}")) else {
        return false;
    };
    let mut link = [0u8; 64];
    // SAFETY: path is NUL-terminated and link is a writable buffer of the given length
    let len = unsafe { libc::readlink(path.as_ptr(), link.as_mut_ptr().cast(), link.len()) };
    len > 0 && parse_socket_inode(&link[..len as usize]) == Some(inode)
}

/// whether `pid` has the socket `inode` open
pub fn holds_socket(pid: u32, inode: u64) -> bool {
    !for_each_socket_fd(pid, |_, held| held != inode)
}

/// call `visit(fd, inode)` for each socket fd `pid` holds, until it returns
/// false. returns false if the visit stopped the walk early.
fn for_each_socket_fd(pid: u32, mut visit: impl FnMut(u32, u64) -> bool) -> bool {
    let Some(path) = ProcPath::new(format_args!("/proc/{pid}/fd")) else {
        return true;
    };
    let Some(dir) = Dir::open(path.as_ptr()) else {
        return true;
    };
    let mut link = [0u8; 64];
    while let Some(name) = dir.next_name() {
        let Some(fd) = parse_number(name.to_bytes()) else {
            continue;
        };
        // SAFETY: the directory stream is open, name is NUL-terminated and link
        // is a writable buffer of the given length
        let len = unsafe {
            libc::readlinkat(dir.fd(), name.as_ptr(), link.as_mut_ptr().cast(), link.len())
        };
        if len <= 0 {
            continue;
        }
        // fd symlinks that point at a socket read as "socket:[12345]"
        if let Some(inode) = parse_socket_inode(&link[..len as usize]) {
            if !visit(fd, inode) {
                return false;
            }
        }
    }
    true
}

/// call `visit` with each numeric entry of a directory, until it returns false
fn for_each_number(path: &std::ffi::CStr, mut visit: impl FnMut(u32) -> bool) {
    let Some(dir) = Dir::open(path.as_ptr()) else {
        return;
    };
    while let Some(name) = dir.next_name() {
        if let Some(number) = parse_number(name.to_bytes()) {
            if !visit(number) {
                return;
            }
        }
    }
}

/// an open directory stream, read without allocating per entry
struct Dir(*mut libc::DIR);

impl Dir {
    fn open(path: *const libc::c_char) -> Option<Dir> {
        // SAFETY: the caller passes a NUL-terminated path
        let dir = unsafe { libc::opendir(path) };
        (!dir.is_null()).then_some(Dir(dir))
    }

    fn fd(&self) -> libc::c_int {
        // SAFETY: the stream is open until drop
        unsafe { libc::dirfd(self.0) }
    }

    /// the next entry's name; it stays valid until the next call
    fn next_name(&self) -> Option<&std::ffi::CStr> {
        // SAFETY: the stream is open until drop, and the entry readdir returns
        // stays valid until the next readdir on the same stream, which needs
        // this borrow to end first
        unsafe {
            let entry = libc::readdir(self.0);
            (!entry.is_null()).then(|| std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()))
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: the stream was opened by opendir and is closed only here
        unsafe { libc::closedir(self.0) };
    }
}

/// a plain decimal number, as in a /proc pid or fd entry; "." and ".." are not
fn parse_number<T: std::str::FromStr>(digits: &[u8]) -> Option<T> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn parse_socket_inode(link: &[u8]) -> Option<u64> {
    let rest = link.strip_prefix(b"socket:[")?;
    let num = rest.strip_suffix(b"]")?;
    parse_number(num)
}

#[cfg(test)]
mod tests {
    use super::{
        appimage_from_environ, appimage_mount, is_webkit_helper, mountinfo_declares_fuse_mount,
        parse_number, parse_socket_inode, socket_inode_owners, PidCache, SocketOwners,
        UNOWNED_RETRY,
    };
    use std::os::fd::AsRawFd;
    use std::time::Duration;
    use std::cell::Cell;
    use std::path::Path;

    #[test]
    fn retries_an_executable_that_was_unavailable_during_a_proc_race() {
        let mut cache = PidCache::new();
        let calls = Cell::new(0);
        assert_eq!(
            cache.resolve_with(42, |_| {
                calls.set(calls.get() + 1);
                None
            }),
            None
        );
        assert_eq!(
            cache
                .resolve_with(42, |pid| {
                    calls.set(calls.get() + 1);
                    Some(format!("/proc/{pid}/exe"))
                })
                .as_deref(),
            Some("/proc/42/exe")
        );
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn maps_a_mounted_appimage_child_to_the_bundle() {
        let environ =
            b"HOME=/home/user\0APPDIR=/tmp/.mount_SampleAbC\0APPIMAGE=/opt/Sample.AppImage\0";
        let claim = appimage_from_environ(
            Path::new("/tmp/.mount_SampleAbC/usr/libexec/WebKitWebProcess"),
            environ,
        );
        assert_eq!(claim.map(|claim| claim.appimage), Some("/opt/Sample.AppImage"));
    }

    #[test]
    fn ignores_spoofed_or_unrelated_appimage_variables() {
        let outside = b"APPDIR=/tmp/.mount_SampleAbC\0APPIMAGE=/opt/Sample.AppImage\0";
        assert!(appimage_from_environ(Path::new("/usr/bin/browser"), outside).is_none());
        let ordinary_dir = b"APPDIR=/opt/sample\0APPIMAGE=/opt/Sample.AppImage\0";
        assert!(appimage_from_environ(Path::new("/opt/sample/browser"), ordinary_dir).is_none());
        let relative = b"APPDIR=/tmp/.mount_SampleAbC\0APPIMAGE=Sample.AppImage\0";
        assert!(
            appimage_from_environ(Path::new("/tmp/.mount_SampleAbC/usr/bin/browser"), relative)
                .is_none()
        );
    }

    #[test]
    fn trusts_only_a_fuse_mount_at_the_appdir() {
        let dir = Path::new("/tmp/.mount_SampleAbC");
        let mounts = "36 35 0:32 / /tmp/.mount_SampleAbC ro,nosuid shared:1 - fuse.iris iris ro\n\
                      22 21 0:21 / /tmp rw shared:2 - tmpfs tmpfs rw\n";
        assert!(mountinfo_declares_fuse_mount(mounts, dir));
        // a directory that is not a mount point at all is rejected
        assert!(!mountinfo_declares_fuse_mount(mounts, Path::new("/tmp/.mount_Fake")));
        // a non-fuse mount conjured at the path (e.g. a bind mount) is rejected
        let bind = "40 35 0:33 / /tmp/.mount_SampleAbC rw - ext4 /dev/sda1 rw\n";
        assert!(!mountinfo_declares_fuse_mount(bind, dir));
    }

    #[test]
    fn finds_the_temporary_appimage_mount_root() {
        assert_eq!(
            appimage_mount(Path::new("/tmp/.mount_ExamplefEMJGD/opt/example/example")),
            Some(Path::new("/tmp/.mount_ExamplefEMJGD"))
        );
        assert_eq!(appimage_mount(Path::new("/usr/bin/browser")), None);
    }

    #[test]
    fn recognizes_only_webkit_runtime_helpers() {
        assert!(is_webkit_helper(Path::new(
            "/usr/libexec/webkit2gtk-4.1/WebKitNetworkProcess"
        )));
        assert!(is_webkit_helper(Path::new(
            "/tmp/.mount_App/usr/libexec/webkit2gtk-4.1/WebKitWebProcess"
        )));
        assert!(!is_webkit_helper(Path::new(
            "/home/user/WebKitNetworkProcess"
        )));
        assert!(!is_webkit_helper(Path::new(
            "/usr/libexec/webkit2gtk-4.1/MiniBrowser"
        )));
    }

    fn inode_of(fd: &impl AsRawFd) -> u64 {
        let link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        parse_socket_inode(link.to_string_lossy().as_bytes()).unwrap()
    }

    #[test]
    fn parses_socket_links_and_proc_numbers() {
        assert_eq!(parse_socket_inode(b"socket:[12345]"), Some(12345));
        assert_eq!(parse_socket_inode(b"pipe:[12345]"), None);
        assert_eq!(parse_socket_inode(b"socket:[]"), None);
        assert_eq!(parse_socket_inode(b"socket:[+1]"), None);
        assert_eq!(parse_number::<u32>(b"4242"), Some(4242));
        assert_eq!(parse_number::<u32>(b"."), None);
        assert_eq!(parse_number::<u32>(b"self"), None);
    }

    #[test]
    fn finds_a_new_socket_then_confirms_it_without_walking_proc() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inode = inode_of(&socket);
        let pid = std::process::id();
        let mut owners = SocketOwners::new();

        assert_eq!(owners.refresh([inode], UNOWNED_RETRY, []).get(&inode), Some(&pid));
        assert_eq!(owners.walks, 1);
        assert_eq!(owners.refresh([inode], UNOWNED_RETRY, []).get(&inode), Some(&pid));
        assert_eq!(owners.walks, 1);
        // the full walk agrees on the holder
        assert_eq!(socket_inode_owners().get(&inode), Some(&pid));
    }

    #[test]
    fn follows_a_socket_to_its_new_fd() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inode = inode_of(&socket);
        let mut owners = SocketOwners::new();
        owners.refresh([inode], UNOWNED_RETRY, []);
        let moved = socket.try_clone().unwrap();
        drop(socket);

        assert_eq!(
            owners.refresh([inode], UNOWNED_RETRY, []).get(&inode),
            Some(&std::process::id())
        );
        assert_eq!(owners.walks, 2);
        assert_eq!(inode_of(&moved), inode);
    }

    #[test]
    fn waits_before_searching_again_for_a_socket_nobody_holds() {
        // no process holds an inode this large; a kernel-owned tunnel socket
        // looks the same to the walk
        let nobody = u64::from(u32::MAX) + 7;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inode = inode_of(&socket);
        let mut owners = SocketOwners::new();

        assert!(owners.refresh([nobody], UNOWNED_RETRY, []).is_empty());
        assert_eq!(owners.walks, 1);
        assert!(owners.refresh([nobody], UNOWNED_RETRY, []).is_empty());
        assert_eq!(owners.walks, 1);
        // a new socket still gets a walk, and the walk does not run to the end
        // of /proc for the unowned one
        assert_eq!(owners.refresh([nobody, inode], UNOWNED_RETRY, []).len(), 1);
        assert_eq!(owners.walks, 2);
        // a caller that cannot wait searches again every time
        assert_eq!(owners.refresh([nobody, inode], Duration::ZERO, []).len(), 1);
        assert_eq!(owners.walks, 3);
        // and a closed socket drops out of the index
        assert!(owners.refresh([nobody], Duration::ZERO, []).is_empty());
        assert!(owners.holders.is_empty());
        assert_eq!(owners.unowned.len(), 1);
    }
}
