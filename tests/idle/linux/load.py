# desktop-like load for tests/idle/linux/engine.sh: many processes holding many
# fds (files, pipes, unix sockets), a few long-lived TCP flows with light
# keepalive traffic, and periodic short-lived UDP/TCP sockets (DNS-like churn).
import os, socket, sys, time, signal, fcntl, struct
# bring loopback up in the fresh network namespace (no iproute2 on this VM)
_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
_flags = struct.unpack('16sH14s', fcntl.ioctl(_s, 0x8913, struct.pack('16sH14s', b'lo', 0, b'')))[1]
fcntl.ioctl(_s, 0x8914, struct.pack('16sH14s', b'lo', _flags | 1, b''))
_s.close()
NPROC = int(sys.argv[1]) if len(sys.argv) > 1 else 250
FDS = int(sys.argv[2]) if len(sys.argv) > 2 else 40
# optional desktop IPC chatter: unix socket messages per second each way, like a
# compositor, audio server or browser processes talk (0 = off, the default)
CHATTER = int(sys.argv[3]) if len(sys.argv) > 3 else 0
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 47000)); srv.listen(512)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 47053))
kids = []
def idle_child(i):
    held = []
    for j in range(FDS // 4):
        held.append(open("/dev/null"))
        r, w = os.pipe(); held += [r, w]
        held += list(socket.socketpair())
    if i < 20:
        c = socket.create_connection(("127.0.0.1", 47000))
        while True:
            c.send(b"x" * 100); time.sleep(1)
    while True:
        time.sleep(3600)
for i in range(NPROC):
    pid = os.fork()
    if pid == 0:
        try: idle_child(i)
        finally: os._exit(0)
    kids.append(pid)
# churn child: a fresh UDP socket every 3s and a short TCP connection every 5s
pid = os.fork()
if pid == 0:
    n = 0
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"q", ("127.0.0.1", 47053)); s.close()
        if n % 5 == 0:
            try:
                c = socket.create_connection(("127.0.0.1", 47000)); c.send(b"y"); c.close()
            except OSError: pass
        n += 3; time.sleep(3)
kids.append(pid)
if CHATTER > 0:
    pid = os.fork()
    if pid == 0:
        a, b = socket.socketpair()
        batch = max(1, CHATTER // 100)
        while True:
            for _ in range(batch):
                a.send(b"m"); b.recv(16); b.send(b"r"); a.recv(16)
            time.sleep(0.01)
    kids.append(pid)
# server: accept and drain
import selectors
sel = selectors.DefaultSelector(); sel.register(srv, selectors.EVENT_READ); sel.register(udp, selectors.EVENT_READ)
def stop(*a):
    for k in kids:
        try: os.kill(k, signal.SIGKILL)
        except OSError: pass
    os._exit(0)
signal.signal(signal.SIGTERM, stop)
while True:
    for key, _ in sel.select():
        s = key.fileobj
        if s is srv:
            c, _ = srv.accept(); sel.register(c, selectors.EVENT_READ)
        elif s is udp:
            udp.recv(64)
        else:
            try: d = s.recv(4096)
            except OSError: d = b""
            if not d: sel.unregister(s); s.close()
