"""Tests for libtoralize.so. Start them with `make test` (see run.sh)."""
import errno
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest

LIB, TMP = os.environ["LIB"], os.environ["TMP"]
ASAN = "asan" in LIB
WRAPPER = os.path.join(os.path.dirname(__file__), "../scripts/toralize")
V4, V6 = "203.0.113.7", "2001:db8::7"  # reachable directly, see run.sh
PORT = 7000
OK4 = b"\5\0\0\1" + bytes(6)


def recv_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


class Proxy:
    """A strict SOCKS5 server that answers as told and then echoes."""

    def __init__(self):
        self.requests, self.errors = [], []
        self.method, self.reply = b"\5\0", OK4
        self.dribble = self.hang = False
        self.extra = b""
        self.http = False
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=128)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def accept(self):
        while True:
            try:
                conn = self.sock.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def close(self):
        """Closing alone would leave the thread blocked in accept(). If the kernel
        restarted that call, it could take over the next test's proxy, whose
        socket reuses the descriptor number, and answer with this one's settings."""
        if self.sock.fileno() >= 0:
            self.sock.shutdown(socket.SHUT_RDWR)
            self.thread.join()
            self.sock.close()

    def send(self, conn, data):
        if not self.dribble:
            return conn.sendall(data)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for byte in data:
            conn.sendall(bytes([byte]))
            time.sleep(0.02)

    def serve(self, conn):
        with conn:
            try:
                self.talk(conn)
            except EOFError:
                pass
            except OSError as e:
                if e.errno not in (errno.EPIPE, errno.ECONNRESET, errno.EBADF):
                    self.errors.append(repr(e))
            except Exception as e:
                self.errors.append(repr(e))

    def talk(self, conn):
        greeting = recv_exact(conn, 3)
        assert greeting == b"\5\1\0", greeting
        if self.hang:
            conn.recv(1)
            return
        self.send(conn, self.method)
        if self.method != b"\5\0":
            return
        head = recv_exact(conn, 4)
        assert head[:3] == b"\5\1\0", head
        if head[3] == 3:
            addr = recv_exact(conn, recv_exact(conn, 1)[0]).decode()
        else:
            family, n = {1: (socket.AF_INET, 4), 4: (socket.AF_INET6, 16)}[head[3]]
            addr = socket.inet_ntop(family, recv_exact(conn, n))
        self.requests.append((addr, struct.unpack("!H", recv_exact(conn, 2))[0]))
        self.send(conn, self.reply + self.extra)
        if self.reply[1] != 0:
            return
        while data := conn.recv(4096):
            if self.http:
                body = b"via proxy\n"
                conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                return
            conn.sendall(data)


class Canary:
    """Listens on the "internet" side. Any hit means the proxy was bypassed."""

    def __init__(self):
        self.hits, self.socks = [], []
        for family, addr in ((socket.AF_INET, V4), (socket.AF_INET6, V6)):
            tcp = socket.create_server((addr, PORT), family=family)
            self.socks.append(tcp)
            for port in (PORT, 53):
                udp = socket.socket(family, socket.SOCK_DGRAM)
                udp.bind((addr, port))
                self.socks.append(udp)
        stub = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        stub.bind(("127.0.0.53", 53))
        self.socks.append(stub)

    def drain(self):
        """Kernel queues hold everything that arrived, so no thread is needed."""
        while ready := select.select(self.socks, [], [], 0.05)[0]:
            for s in ready:
                where = s.getsockname()[:2]
                if s.type == socket.SOCK_STREAM:
                    s.accept()[0].close()
                    self.hits.append(("tcp", *where))
                else:
                    s.recv(4096)
                    self.hits.append(("udp", *where))
        hits, self.hits = self.hits, []
        return hits


CLIENT = """
import ctypes, errno, os, select, signal, socket, sys, threading, time
from socket import *
V4, V6, PORT = %r, %r, %d
libc = ctypes.CDLL(None, use_errno=True)
def check(got, want):
    assert got == want, (got, want)
def code(call, *args):
    try:
        call(*args)
    except OSError as e:
        return errno.errorcode.get(e.errno, e.errno)
    return "OK"
def echo(s):
    s.setblocking(True)
    s.settimeout(5)
    s.sendall(b"ping")
    check(s.recv(4, MSG_WAITALL), b"ping")
""" % (V4, V6, PORT)

canary = Canary()


class Case(unittest.TestCase):
    def setUp(self):
        self.proxy = Proxy()
        canary.drain()
        self.expect_leak = False

    def tearDown(self):
        self.proxy.close()
        self.assertEqual(self.proxy.errors, [])
        hits = canary.drain()  # after every single test
        if self.expect_leak:
            self.assertNotEqual(hits, [])
        else:
            self.assertEqual(hits, [])

    def env(self, preload=True, **extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("TORALIZE_")}
        env.update({"TORALIZE_PORT": str(self.proxy.port), "TORALIZE_TIMEOUT": "5"} | extra)
        if preload:
            env["LD_PRELOAD"] = LIB
            if ASAN:
                runtime = subprocess.check_output(["gcc", "-print-file-name=libasan.so"], text=True)
                env["LD_PRELOAD"] = os.path.realpath(runtime.strip()) + ":" + LIB
                env["ASAN_OPTIONS"] = "detect_leaks=0"  # CPython's own leaks
                env["UBSAN_OPTIONS"] = "print_stacktrace=1"
        return env

    def client(self, code, **env):
        r = subprocess.run([sys.executable, "-c", CLIENT + code], env=self.env(**env),
                           capture_output=True, text=True, timeout=40)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("runtime error", r.stderr)
        self.assertNotIn("AddressSanitizer", r.stderr)
        return r


class Controls(Case):
    """Without the library the canary must fire, or the other tests prove nothing."""

    def test_canary_sees_direct_traffic(self):
        self.expect_leak = True
        self.client("""
socket(AF_INET, SOCK_STREAM).connect((V4, PORT))
socket(AF_INET6, SOCK_STREAM).connect((V6, PORT))
socket(AF_INET, SOCK_DGRAM).sendto(b"x", (V4, PORT))
""", preload=False)
        self.assertEqual(sorted(canary.drain()), sorted(
            [("tcp", V4, PORT), ("tcp", V6, PORT), ("udp", V4, PORT)]))
        self.client("""
libc.res_query(b"leak.test", 1, 1, ctypes.create_string_buffer(512), 512)
""", preload=False, RES_OPTIONS="timeout:1 attempts:1")


class Connecting(Case):
    def test_blocking_ipv4(self):
        self.client("""
s = socket(AF_INET, SOCK_STREAM); fd = s.fileno()
s.connect((V4, PORT)); check(s.fileno(), fd); echo(s)
check(code(s.connect, (V4, PORT)), "EISCONN"); echo(s)
""")
        self.assertEqual(self.proxy.requests, [(V4, PORT)])

    def test_ipv6(self):
        self.client("""
s = socket(AF_INET6, SOCK_STREAM); s.connect((V6, PORT)); echo(s)
s = socket(AF_INET6, SOCK_STREAM); s.setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 1)
s.connect((V6, PORT)); echo(s)
s = socket(AF_INET6, SOCK_STREAM); s.connect(("::ffff:" + V4, PORT)); echo(s)
""")
        self.assertEqual(self.proxy.requests, [(V6, PORT)] * 2 + [(V4, PORT)])

    def test_nonblocking_keeps_flags_and_epoll(self):
        self.client("""
for family, addr in ((AF_INET, V4), (AF_INET6, V6)):
    s = socket(family, SOCK_STREAM); s.setblocking(False)
    ep = select.epoll(); ep.register(s, select.EPOLLOUT | select.EPOLLET)
    check(s.connect_ex((addr, PORT)), 0)
    check(os.get_blocking(s.fileno()), False)
    check(ep.poll(2), [(s.fileno(), select.EPOLLOUT)])
    check(s.getsockopt(SOL_SOCKET, SO_ERROR), 0)
    echo(s)
""")
        self.assertEqual(self.proxy.requests, [(V4, PORT), (V6, PORT)])

    def test_split_replies(self):
        self.proxy.dribble = True
        for reply in (OK4, b"\5\0\0\4" + bytes(18), b"\5\0\0\3\4host" + bytes(2)):
            self.proxy.reply = reply
            self.client("""
for block in (True, False):
    s = socket(AF_INET, SOCK_STREAM); s.setblocking(block)
    check(s.connect_ex((V4, PORT)), 0); echo(s)
""")

    def test_early_server_data_is_kept(self):
        self.proxy.extra = b"SSH-2.0-banner"
        self.client("""
s = socket(AF_INET, SOCK_STREAM); s.connect((V4, PORT))
check(s.recv(14, MSG_WAITALL), b"SSH-2.0-banner")
""")

    def test_signals_do_not_abort_the_handshake(self):
        self.proxy.dribble = True
        self.client("""
n = 0
def tick(*_):
    global n; n += 1
signal.signal(signal.SIGALRM, tick); signal.siginterrupt(signal.SIGALRM, True)
signal.setitimer(signal.ITIMER_REAL, .003, .003)
# raw libc call: Python itself would retry on EINTR
s = socket(AF_INET, SOCK_STREAM)
sa = AF_INET.to_bytes(2, sys.byteorder) + PORT.to_bytes(2, "big") + inet_aton(V4) + bytes(8)
check(libc.connect(s.fileno(), sa, 16), 0)
signal.setitimer(signal.ITIMER_REAL, 0)
assert n >= 1; echo(s)
""")

    def test_threads(self):
        self.client("""
errors = []
def work(i):
    try:
        for j in range(4):
            s = create_connection((f"host{(i + j) % 9}.test", PORT)); echo(s); s.close()
    except BaseException as e:
        errors.append(repr(e))
ts = [threading.Thread(target=work, args=(i,)) for i in range(32)]
[t.start() for t in ts]; [t.join() for t in ts]
check(errors, [])
""")
        self.assertEqual(len(self.proxy.requests), 128)
        self.assertEqual({a for a, _ in self.proxy.requests}, {f"host{i}.test" for i in range(9)})


class Failing(Case):
    def test_refusals_map_to_errno_and_fd_is_reusable(self):
        names = ["ECONNREFUSED", "EACCES", "ENETUNREACH", "EHOSTUNREACH", "ECONNREFUSED",
                 "ETIMEDOUT", "ENOTSUP", "EAFNOSUPPORT", "ECONNREFUSED"]
        for rep, name in enumerate(names, 1):
            self.proxy.reply = bytes([5, rep, 0, 1]) + bytes(6)
            self.client(f"""
for family, addr in ((AF_INET, V4), (AF_INET6, V6)):
    for block in (True, False):
        s = socket(family, SOCK_STREAM); s.setblocking(block)
        for attempt in range(2):   # the same descriptor can be tried again
            check(code(s.connect, (addr, PORT)), {name!r})
            check(s.getsockopt(SOL_SOCKET, SO_ERROR), 0)
            check(code(s.getpeername), "ENOTCONN")
            check(code(s.send, b"secret"), "EPIPE")
    s = socket(family, SOCK_STREAM)
    check([code(s.connect, (addr, PORT)) for _ in range(3)], [{name!r}] * 3)
""")

    def test_proxy_down(self):
        self.proxy.close()
        self.client("""
for family, addr in ((AF_INET, V4), (AF_INET6, V6)):
    for block in (True, False):
        s = socket(family, SOCK_STREAM); s.setblocking(block)
        check(code(s.connect, (addr, PORT)), "ECONNREFUSED")
        check(code(s.send, b"secret"), "EPIPE")
check(code(create_connection, ("name.test", PORT)), "ECONNREFUSED")
""")

    def test_silent_proxy_times_out(self):
        self.proxy.hang = True
        self.client("""
for block in (True, False):
    s = socket(AF_INET, SOCK_STREAM); s.setblocking(block)
    t = time.monotonic(); check(code(s.connect, (V4, PORT)), "ETIMEDOUT")
    assert .9 < time.monotonic() - t < 2
""", TORALIZE_TIMEOUT="1")

    def test_broken_proxies(self):
        for method, reply, name in (
                (b"\5\xff", OK4, "EACCES"),                 # wants authentication
                (b"\4\0", OK4, "EPROTO"),
                (b"\5", OK4, "ECONNRESET"),                 # hangs up half-way
                (b"\5\0", b"HTTP/1.0 400", "EPROTO"),
                (b"\5\0", b"\5\0\0\x09" + bytes(6), "EPROTO")):
            self.proxy.method, self.proxy.reply = method, reply
            self.client(f"""
s = socket(AF_INET, SOCK_STREAM); check(code(s.connect, (V4, PORT)), {name!r})
check(code(s.send, b"secret"), "EPIPE")
""")

    def test_bad_configuration_refuses_everything(self):
        for extra in ({"TORALIZE_HOST": "proxy.example"}, {"TORALIZE_HOST": "::1"},
                      {"TORALIZE_PORT": "99999"}, {"TORALIZE_PORT": "9050x"}):
            r = self.client("""
check(code(socket(AF_INET, SOCK_STREAM).connect, (V4, PORT)), "EINVAL")
""", **extra)
            self.assertIn("bad TORALIZE_HOST", r.stderr)


class Policy(Case):
    def test_loopback_and_unix_are_direct(self):
        self.client("""
for family, addr in ((AF_INET, "127.0.0.1"), (AF_INET6, "::1")):
    srv = create_server((addr, 0), family=family)
    c = socket(family, SOCK_STREAM); c.connect(srv.getsockname())
    peer = srv.accept()[0]; peer.sendall(b"hi"); check(c.recv(2), b"hi")
    u = socket(family, SOCK_DGRAM); u.bind((addr, 0))
    socket(family, SOCK_DGRAM).sendto(b"hi", u.getsockname()); check(u.recv(2), b"hi")
srv = create_server(("127.0.0.1", 0)); create_connection(("localhost", srv.getsockname()[1]))
srv = socket(AF_UNIX, SOCK_STREAM); srv.bind("\\0toralize-test"); srv.listen()
socket(AF_UNIX, SOCK_STREAM).connect("\\0toralize-test"); srv.accept()
""")
        self.assertEqual(self.proxy.requests, [])

    def test_udp_is_refused(self):
        self.client("""
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_char_p), ("len", ctypes.c_size_t)]
class mmsghdr(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("namelen", ctypes.c_uint),
                ("iov", ctypes.POINTER(iovec)), ("iovlen", ctypes.c_size_t),
                ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t),
                ("flags", ctypes.c_size_t), ("sent", ctypes.c_size_t)]
for family, addr in ((AF_INET, V4), (AF_INET6, V6), (AF_INET6, "::ffff:" + V4)):
    u = socket(family, SOCK_DGRAM)
    check(code(u.connect, (addr, PORT)), "EPERM")
    check(code(u.sendto, b"x", (addr, PORT)), "EPERM")
    check(code(u.sendmsg, [b"x"], [], 0, (addr, PORT)), "EPERM")
u = socket(AF_INET, SOCK_DGRAM); me = socket(AF_INET, SOCK_DGRAM); me.bind(("127.0.0.1", 0))
def msg(ip, port):
    sa = AF_INET.to_bytes(2, sys.byteorder) + port.to_bytes(2, "big") + inet_aton(ip) + bytes(8)
    return mmsghdr(sa, 16, ctypes.pointer(iovec(b"x", 1)), 1)
good, bad = msg("127.0.0.1", me.getsockname()[1]), msg(V4, PORT)
check(libc.sendmmsg(u.fileno(), (mmsghdr * 2)(good, bad), 2, 0), 1)
check((libc.sendmmsg(u.fileno(), (mmsghdr * 2)(bad, good), 2, 0), ctypes.get_errno()),
      (-1, errno.EPERM))
""")

    def test_tcp_fast_open_cannot_bypass(self):
        self.client("""
s = socket(AF_INET, SOCK_STREAM)
check(code(s.sendto, b"x", MSG_FASTOPEN, (V4, PORT)), "ENOTSUP")
s = socket(AF_INET, SOCK_STREAM); s.setsockopt(IPPROTO_TCP, 30, 1)  # TCP_FASTOPEN_CONNECT
s.connect((V4, PORT)); echo(s)
""")
        self.assertEqual(self.proxy.requests, [(V4, PORT)])

    def test_io_uring_and_setuid_are_locked(self):
        probe = """
libc.syscall(425, 0, None)
print(errno.errorcode[ctypes.get_errno()], [l for l in open("/proc/self/status") if "NoNew" in l])
"""
        self.assertNotIn("ENOSYS", self.client(probe, preload=False).stdout)
        out = self.client(probe).stdout
        self.assertIn("ENOSYS", out)
        self.assertIn("NoNewPrivs:\\t1", out)


class Names(Case):
    def test_names_reach_the_proxy_unresolved(self):
        onion = "a" * 56 + ".onion"
        self.client(f"""
for name in ("example.test", {onion!r}, "example.test"):
    echo(create_connection((name, PORT)))
info = getaddrinfo("example.test", PORT, AF_INET6, SOCK_STREAM, 0, AI_CANONNAME)[0]
check(info[3], "example.test")
s = socket(AF_INET6, SOCK_STREAM); s.connect(info[4]); echo(s)
name, _, ips = gethostbyname_ex("old-api.test")
check(name, "old-api.test"); echo(create_connection((ips[0], PORT)))
libc.gethostbyname.restype = ctypes.c_void_p; assert libc.gethostbyname(b"old-api.test")
libc.gethostbyname2.restype = ctypes.c_void_p; assert libc.gethostbyname2(b"old-api.test", 10)
""")
        self.assertEqual([a for a, _ in self.proxy.requests],
                         ["example.test", onion, "example.test", "example.test", "old-api.test"])

    def test_numeric_and_invalid_names(self):
        self.client("""
check(getaddrinfo(V4, 80, 0, SOCK_STREAM)[0][4], (V4, 80))
check(getaddrinfo(V6, 80, 0, SOCK_STREAM)[0][4][0], V6)
check(getaddrinfo("localhost", 80, 0, SOCK_STREAM)[0][4], ("127.0.0.1", 80))
for bad in (b"", b"x" * 256, V6):
    try: getaddrinfo(bad, 80, AF_INET, SOCK_STREAM)
    except gaierror: pass
    else: assert 0, bad
# a placeholder this process never handed out
check(code(socket(AF_INET, SOCK_STREAM).connect, ("127.192.9.9", PORT)), "EHOSTUNREACH")
""")

    def test_other_resolver_paths_are_closed(self):
        self.client("""
buf = ctypes.create_string_buffer(512)
for f in (libc.res_query, libc.res_search, libc.__getattr__("__res_query")):
    check(f(b"leak.test", 1, 1, buf, 512), -1)
try: gethostbyaddr(V4)
except herror: pass
else: assert 0
check(getnameinfo((V4, 80), 0)[0], V4)
u = socket(AF_INET, SOCK_DGRAM)                      # the local stub resolver
check(code(u.sendto, b"x", ("127.0.0.53", 53)), "EPERM")
check(code(socket(AF_INET, SOCK_STREAM).connect, ("127.0.0.53", 53)), "EPERM")
""")


@unittest.skipIf(ASAN, "the wrapper runs the normal build")
class Wrapper(Case):
    def run_wrapper(self, *args, **extra):
        return subprocess.run([WRAPPER, *args], env=self.env(preload=False, **extra),
                              capture_output=True, text=True, timeout=20)

    def test_curl(self):
        self.proxy.http = True
        r = self.run_wrapper("curl", "-sS", "--noproxy", "*", "http://example.test/")
        self.assertEqual((r.stdout, r.returncode), ("via proxy\n", 0), r.stderr)
        self.assertEqual(self.proxy.requests, [("example.test", 80)])

    def test_curl_with_proxy_down(self):
        self.proxy.sock.shutdown(socket.SHUT_RDWR)
        self.proxy.sock.close()
        r = self.run_wrapper("curl", "-sS", "--noproxy", "*", f"http://{V4}:{PORT}/",
                             TORALIZE_VERBOSE="1")
        self.assertEqual(r.returncode, 7)
        self.assertIn(f"{V4} port {PORT}: Connection refused", r.stderr)

    def test_arguments_and_status(self):
        r = self.run_wrapper("sh", "-c", 'printf "%s|" "$@"; exit 3', "sh", "a b", "", "$x")
        self.assertEqual((r.stdout, r.returncode), ("a b||$x|", 3), r.stderr)

    def test_static_binary_is_refused(self):
        exe = os.path.join(TMP, "static")
        built = subprocess.run(["gcc", "-static", "-xc", "-", "-o", exe], text=True,
                               input='#include <stdio.h>\nint main(void){puts("ran");}\n',
                               capture_output=True)
        if built.returncode:
            self.skipTest("no static libc")
        r = self.run_wrapper(exe)
        self.assertEqual((r.stdout, r.returncode), ("", 127))
        self.assertIn("cannot load", r.stderr)

    def test_go_binary_is_refused(self):
        exe = os.path.join(TMP, "go")
        with open("/bin/echo", "rb") as src, open(exe, "wb") as dst:
            dst.write(src.read() + b"\xff Go buildinf:")  # the marker Go's linker leaves
        os.chmod(exe, 0o755)
        r = self.run_wrapper(exe, "ran")
        self.assertEqual((r.stdout, r.returncode), ("", 127))
        self.assertIn("Go programs", r.stderr)


if __name__ == "__main__":
    unittest.main()
