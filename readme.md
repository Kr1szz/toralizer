# toralize

[![tests](https://github.com/Kr1szz/toralizer/actions/workflows/test.yml/badge.svg)](https://github.com/Kr1szz/toralizer/actions/workflows/test.yml)

**Run an ordinary Linux program through Tor without changing the program.** If the
connection cannot go through the proxy, it fails; it is never made directly.

```console
$ curl https://check.torproject.org/api/ip
{"IsTor":false,"IP":"<your address>"}

$ toralize curl https://check.torproject.org/api/ip
{"IsTor":true,"IP":"<a Tor exit>"}
```

It is an `LD_PRELOAD` library in C plus a small wrapper script, in the same family as
torsocks. I wrote it to learn how library interposition, sockets and SOCKS5 fit
together. **If your safety depends on Tor, use Tor Browser, torsocks or oniux.**

```mermaid
flowchart LR
    app["Your program"] -->|"connect(), getaddrinfo()"| lib["libtoralize.so"]
    lib -->|"SOCKS5, host name included"| tor["Tor on 127.0.0.1:9050"]
    tor --> net["Destination"]
    lib -.->|"UDP, DNS, io_uring"| no["Refused"]
```

[Use](#build-and-use) · [How it works](#how-it-works) · [Limits](#limits) · [Test results](#tests)

## Build and use

Linux with glibc only. Needs a C compiler, make, and a SOCKS5 proxy such as Tor to
talk to.

```sh
make
./scripts/toralize curl http://example.com
make install                 # to ~/.local; PREFIX=/usr/local to change
make test                    # also: make test-asan, make test-tor
```

| Variable | Default | Meaning |
|---|---|---|
| `TORALIZE_HOST` | `127.0.0.1` | proxy address (IPv4 literal) |
| `TORALIZE_PORT` | `9050` | proxy port |
| `TORALIZE_TIMEOUT` | `60` | seconds allowed for each connection's handshake |
| `TORALIZE_VERBOSE` | off | `1` logs each proxied connection to stderr |

An invalid value makes every proxied connection fail.

## How it works

The dynamic linker loads the library ahead of libc, so the program's calls to
`connect()`, `getaddrinfo()` and friends reach it first.

1. **`connect()`** connects *the program's own socket* to the proxy, performs the
   SOCKS5 handshake (RFC 1928) on it, and returns 0. From then on the descriptor
   is a plain TCP stream to the destination. Opening a second socket and `dup2()`ing
   it over the first would lose socket options and epoll registrations. An IPv6
   socket reaches the IPv4 proxy through the mapped address `::ffff:127.0.0.1`.
2. **Non-blocking sockets** use the same code: every handshake read and write is
   `MSG_DONTWAIT` plus `poll()` against one deadline, so `O_NONBLOCK` is never
   changed. The price is that `connect()` waits for the handshake instead of
   returning `EINPROGRESS`, which stalls a single-threaded event loop meanwhile.
3. **Failure** maps the SOCKS reply to an errno, then disconnects the socket with
   `connect(AF_UNSPEC)`. The program can never write to a half-negotiated proxy
   connection, and may retry on the same descriptor. There is no direct fallback.
4. **Names** are not resolved locally. `getaddrinfo()` and `gethostbyname*()` return
   a placeholder in `127.192.0.0/16`; `connect()` swaps it back for the name and the
   proxy resolves it, so `.onion` names work too, except in programs that refuse them
   themselves, as recent versions of curl do. Placeholders are loopback addresses so that one used by a path the library misses goes nowhere.
5. **io_uring** can connect without calling libc at all. A small seccomp filter makes
   `io_uring_setup()` fail with `ENOSYS`, so programs fall back to normal calls. Its
   prerequisite, `NO_NEW_PRIVS`, stops setuid programs from gaining privileges, which
   is what would otherwise make them ignore `LD_PRELOAD`. So `sudo` will not work.

| Traffic | Result |
|---|---|
| TCP over IPv4 or IPv6 | proxied, or fails |
| Loopback, Unix sockets | untouched |
| Loopback port 53 | refused (`EPERM`): a local DNS stub would forward the query |
| UDP, ICMP and raw sockets to other hosts | refused (`EPERM`); SOCKS5 to Tor carries only TCP |
| TCP Fast Open via `sendto`/`sendmsg` | refused (`EOPNOTSUPP`) |
| `res_query()` family, reverse lookups | fail without sending anything |

## Limits

A preloaded library is a convenience, not a sandbox. **These bypass it and connect
directly:**

- **Static binaries**, which have no dynamic linker.
- **Raw system calls** other than `io_uring_setup`: `syscall(SYS_connect, ...)`,
  inline assembly, and all Go programs.
- Programs that **clear `LD_PRELOAD`** before starting others (`env -i`, for example).
- **musl or 32-bit programs**, for which the linker cannot load this library.
- **Another process** doing the work over a Unix socket, such as a D-Bus service or an
  already running browser.
- Sockets or io_uring instances that were already open when the program started.

The wrapper refuses to start a command that is static, Go, or cannot load the
library, but it only sees the command you type, not what that command starts later.
Stopping a program that does not cooperate needs the kernel: a network namespace
(as in oniux) or firewall rules.

Also worth knowing:

- Incoming connections are not touched; a server still listens on real interfaces.
- `/etc/hosts` is not consulted, except that `localhost` is loopback. LAN addresses
  go to the proxy too, and Tor will normally refuse them.
- A nonexistent name fails in `connect()`, not in `getaddrinfo()`.
- `getpeername()` reports the proxy.
- Placeholders are private to a process and its forks; one passed to another program
  fails with `EHOSTUNREACH`. A process can use 65,535 different names.
- No SOCKS authentication, and so no per-program Tor stream isolation.
- Hiding the IP address does not hide what the program itself sends.

## Tests

Every push runs all three suites on GitHub Actions
([latest results](https://github.com/Kr1szz/toralizer/actions/workflows/test.yml)).

| Suite | What it uses | Result |
|---|---|---|
| `make test` | mock SOCKS5 proxy, isolated network | 25 of 25 pass |
| `make test-asan` | the same under AddressSanitizer and UBSan | 20 pass, 5 wrapper tests skipped by design |
| `make test-tor` | the real Tor network | 6 of 6 pass |

**Real Tor.** Needs a running Tor daemon. It checks that plain curl is *not* using
Tor, that curl and Python are when run through toralize, that git can read a
repository, that a `.onion` page opens, and that nothing connects without a proxy.

**Mock proxy.** Needs Python 3, iproute2 and unprivileged user namespaces, but no root
or internet. The tests run in private network and mount namespaces where the
"internet" is a pair of documentation addresses with listeners on them. A connection
that bypassed the proxy would really arrive there, so after every test the suite
checks that nothing did. A control test without the library confirms that those
listeners do notice. Covered:

- blocking and non-blocking IPv4 and IPv6, threads, signals during the handshake
- replies split into single bytes, and data the server sends early
- each SOCKS error, and a dead, silent or malformed proxy
- UDP, DNS, TCP Fast Open and io_uring
- curl through the wrapper

Not tested: architectures other than x86-64.

## License

[MIT](LICENSE)
