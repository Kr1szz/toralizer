/*
 * toralize: an LD_PRELOAD library that sends a program's TCP connections
 * through a SOCKS5 proxy (by default Tor's, 127.0.0.1:9050).
 *
 * The rule everywhere is to fail closed: a connection we cannot proxy fails,
 * it is never made directly. README "Limits" lists what a preloaded library
 * cannot see.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif

/* ---- setup ------------------------------------------------------------ */

static typeof(connect) *real_connect;
static typeof(sendto) *real_sendto;
static typeof(sendmsg) *real_sendmsg;
static typeof(sendmmsg) *real_sendmmsg;
static typeof(getaddrinfo) *real_getaddrinfo;
static typeof(getnameinfo) *real_getnameinfo;

static struct sockaddr_in proxy; /* sin_port == 0: bad configuration */
static int timeout_ms;
static int verbose;

static void say(const char *fmt, ...)
{
    char line[512];
    int saved = errno, n = snprintf(line, sizeof line, "toralize: ");
    va_list ap;

    va_start(ap, fmt);
    n += vsnprintf(line + n, sizeof line - n - 1, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof line - 2)
        n = sizeof line - 2;
    line[n++] = '\n';
    if (write(STDERR_FILENO, line, n) < 0) { /* nowhere left to report it */ }
    errno = saved;
}

static long env_number(const char *name, long fallback, long max)
{
    const char *s = getenv(name);
    char *end;

    if (!s || !*s)
        return fallback;
    long v = strtol(s, &end, 10);
    return *end || v < 1 || v > max ? -1 : v;
}

/*
 * io_uring submits connects and sends from shared memory, so no libc wrapper
 * ever sees them. Make io_uring_setup() report ENOSYS, as on an old kernel, and
 * programs fall back to ordinary calls. Unlike LD_PRELOAD, a seccomp filter
 * also binds raw syscalls and survives exec.
 *
 * The NO_NEW_PRIVS flag that seccomp needs is useful by itself: setuid programs
 * would ignore LD_PRELOAD, but now they start unprivileged and honour it.
 */
static int lock_down(void)
{
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~0x40000000u), /* x32 ABI bit */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_io_uring_setup, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { sizeof code / sizeof *code, code };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        return -1;
    /* Filters stack on every exec; do not add one that is already there. */
    if (syscall(SYS_io_uring_setup, 0, NULL) < 0 && errno == ENOSYS)
        return 0;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static void setup(void)
{
    const char *host = getenv("TORALIZE_HOST"), *v = getenv("TORALIZE_VERBOSE");
    long port = env_number("TORALIZE_PORT", 9050, 65535);
    long seconds = env_number("TORALIZE_TIMEOUT", 60, 3600);

    real_connect = dlsym(RTLD_NEXT, "connect");
    real_sendto = dlsym(RTLD_NEXT, "sendto");
    real_sendmsg = dlsym(RTLD_NEXT, "sendmsg");
    real_sendmmsg = dlsym(RTLD_NEXT, "sendmmsg");
    real_getaddrinfo = dlsym(RTLD_NEXT, "getaddrinfo");
    real_getnameinfo = dlsym(RTLD_NEXT, "getnameinfo");

    verbose = v && *v && strcmp(v, "0");
    proxy.sin_family = AF_INET;
    if (inet_pton(AF_INET, host && *host ? host : "127.0.0.1", &proxy.sin_addr) == 1
        && port > 0 && seconds > 0) {
        proxy.sin_port = htons(port);
        timeout_ms = seconds * 1000;
    } else {
        say("bad TORALIZE_HOST (IPv4 address), _PORT or _TIMEOUT: "
            "all connections will be refused");
    }
    if (lock_down()) {
        say("cannot install the seccomp filter, refusing to run: %s", strerror(errno));
        _exit(127);
    }
}

/* Another library's constructor may call us before ours has run. */
__attribute__((constructor)) static void init(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    int saved = errno;

    pthread_once(&once, setup);
    errno = saved;
}

/* ---- names ------------------------------------------------------------ */

/*
 * Looking a name up locally would leak it, so getaddrinfo() hands out a
 * placeholder 127.192.x.y that stands for the name, and connect() turns it back
 * into the name for the proxy to resolve. Placeholders are loopback addresses
 * on purpose: one that reaches the kernel by a path we miss goes nowhere.
 *
 * The table only grows (reusing a slot could connect an old address to a new
 * name) and is lock-free, which keeps connect() async-signal-safe.
 */
static _Atomic(char *) names[65536];

static int placeholder(const char *name, char out[INET_ADDRSTRLEN])
{
    size_t len = strlen(name);

    if (len == 0 || len > 255 || strchr(name, ':'))
        return EAI_NONAME;
    if (!strcasecmp(name, "localhost")
        || (len > 10 && !strcasecmp(name + len - 10, ".localhost"))) {
        strcpy(out, "127.0.0.1");
        return 0;
    }

    char *copy = NULL;
    for (unsigned i = 1; i < 65536; i++) {
        char *cur = atomic_load(&names[i]);
        if (!cur) {
            if (!copy && !(copy = strdup(name)))
                return EAI_MEMORY;
            if (atomic_compare_exchange_strong(&names[i], &cur, copy))
                cur = copy;
        }
        if (!strcasecmp(cur, name)) {
            if (cur != copy)
                free(copy);
            snprintf(out, INET_ADDRSTRLEN, "127.192.%u.%u", i >> 8, i & 255);
            return 0;
        }
    }
    free(copy);
    return EAI_MEMORY;
}

/* ---- routing ---------------------------------------------------------- */

/* The destination in SOCKS5 form: address type, address, port. */
struct target {
    uint8_t wire[1 + 1 + 255 + 2];
    size_t len;
};

enum route { DIRECT, PROXY, REFUSE /* errno says why */ };

static enum route refuse(int err)
{
    errno = err;
    return REFUSE;
}

static enum route classify(const struct sockaddr *sa, socklen_t len, struct target *t)
{
    static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff };
    static const uint8_t zero[16];
    struct sockaddr_in v4 = { 0 };
    struct sockaddr_in6 v6 = { 0 };
    const uint8_t *ip;
    in_port_t port;
    size_t iplen;
    int local;

    if (len >= sizeof v4 && sa->sa_family == AF_INET) {
        memcpy(&v4, sa, sizeof v4);
        ip = (uint8_t *)&v4.sin_addr;
        iplen = 4;
        port = v4.sin_port;
    } else if (len >= offsetof(struct sockaddr_in6, sin6_scope_id)
               && sa->sa_family == AF_INET6) {
        memcpy(&v6, sa, len < sizeof v6 ? len : sizeof v6);
        ip = v6.sin6_addr.s6_addr;
        iplen = 16;
        port = v6.sin6_port;
        if (!memcmp(ip, mapped, 12)) { /* ::ffff:a.b.c.d is IPv4 */
            ip += 12;
            iplen = 4;
        }
    } else {
        return refuse(sa->sa_family == AF_INET || sa->sa_family == AF_INET6
                      ? EINVAL : EAFNOSUPPORT);
    }

    if (iplen == 4 && ip[0] == 127 && ip[1] == 192) {
        const char *name = atomic_load(&names[ip[2] << 8 | ip[3]]);
        if (!name) /* made by another process */
            return refuse(EHOSTUNREACH);
        t->wire[0] = 3;
        t->wire[1] = strlen(name);
        memcpy(t->wire + 2, name, t->wire[1]);
        t->len = 2 + t->wire[1];
    } else {
        /* 0.0.0.0 and :: also mean this host when used as a destination. */
        if (iplen == 4)
            local = ip[0] == 127 || !memcmp(ip, zero, 4);
        else
            local = !memcmp(ip, zero, 15) && ip[15] <= 1;
        if (local) /* a local DNS stub would forward the query in the clear */
            return ntohs(port) == 53 ? refuse(EPERM) : DIRECT;
        t->wire[0] = iplen == 4 ? 1 : 4;
        memcpy(t->wire + 1, ip, iplen);
        t->len = 1 + iplen;
    }
    memcpy(t->wire + t->len, &port, 2); /* already in network order */
    t->len += 2;
    return PROXY;
}

static int sockopt(int fd, int name)
{
    int v;
    socklen_t len = sizeof v;
    return getsockopt(fd, SOL_SOCKET, name, &v, &len) ? -1 : v;
}

static int is_inet(int family)
{
    return family == AF_INET || family == AF_INET6;
}

static int is_tcp(int fd)
{
    int proto = sockopt(fd, SO_PROTOCOL);
    return sockopt(fd, SO_TYPE) == SOCK_STREAM
           && (proto == IPPROTO_TCP || proto == IPPROTO_MPTCP);
}

/* ---- SOCKS5 (RFC 1928) ------------------------------------------------- */

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait for the socket, resuming after signals but never past the deadline. */
static int wait_for(int fd, short events, int64_t deadline)
{
    for (;;) {
        struct pollfd p = { .fd = fd, .events = events };
        int64_t left = deadline - now_ms();
        int r = poll(&p, 1, left > 0 ? left : 0);

        if (r > 0)
            return 0;
        if (r == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR)
            return -1;
    }
}

/*
 * Move exactly n bytes. MSG_DONTWAIT gives one code path for blocking and
 * non-blocking sockets without touching O_NONBLOCK, which dup()ed descriptors
 * and other processes would see change.
 */
static int transfer(int fd, void *buf, size_t n, short dir, int64_t deadline)
{
    char *p = buf;

    while (n) {
        ssize_t r = dir == POLLOUT ? send(fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL)
                                   : recv(fd, p, n, MSG_DONTWAIT);
        if (r > 0) {
            p += r;
            n -= r;
        } else if (r == 0) {
            errno = ECONNRESET; /* the proxy hung up mid-handshake */
            return -1;
        } else if (errno == EAGAIN) {
            if (wait_for(fd, dir, deadline))
                return -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static int reply_errno(uint8_t code)
{
    static const int map[] = {
        [1] = ECONNREFUSED, /* general failure */
        [2] = EACCES,       /* not allowed by ruleset */
        [3] = ENETUNREACH,
        [4] = EHOSTUNREACH,
        [5] = ECONNREFUSED,
        [6] = ETIMEDOUT,    /* TTL expired */
        [7] = EOPNOTSUPP,   /* command not supported */
        [8] = EAFNOSUPPORT, /* address type not supported */
    };
    return code < sizeof map / sizeof *map ? map[code] : ECONNREFUSED;
}

static int handshake(int fd, const struct target *t, int64_t deadline)
{
    uint8_t buf[3 + sizeof t->wire] = { 5, 1, 0 }; /* v5, one method: no auth */

    if (transfer(fd, buf, 3, POLLOUT, deadline) || transfer(fd, buf, 2, POLLIN, deadline))
        return -1;
    if (buf[0] != 5 || buf[1] != 0) {
        errno = buf[0] != 5 ? EPROTO : EACCES;
        return -1;
    }

    memcpy(buf, (uint8_t[]){ 5, 1, 0 }, 3); /* v5, CONNECT, reserved */
    memcpy(buf + 3, t->wire, t->len);
    if (transfer(fd, buf, 3 + t->len, POLLOUT, deadline)
        || transfer(fd, buf, 4, POLLIN, deadline))
        return -1;
    if (buf[0] != 5 || buf[1] != 0) {
        errno = buf[0] != 5 ? EPROTO : reply_errno(buf[1]);
        return -1;
    }

    /*
     * Skip the bound address, reading exactly its length: any byte after it
     * already belongs to the application (an SSH banner, for instance).
     */
    uint8_t type = buf[3], n = type == 1 ? 4 : 16;
    if (type == 3) {
        if (transfer(fd, &n, 1, POLLIN, deadline))
            return -1;
    } else if (type != 1 && type != 4) {
        errno = EPROTO;
        return -1;
    }
    return transfer(fd, buf, n + 2, POLLIN, deadline);
}

/*
 * Connect the application's own socket to the proxy. Swapping in another one
 * with dup2() would lose its options and any epoll registration.
 */
static int proxy_connect(int fd, int domain, const struct target *t)
{
    struct sockaddr_in6 mapped = { .sin6_family = AF_INET6, .sin6_port = proxy.sin_port };
    const void *addr = &proxy;
    socklen_t len = sizeof proxy;
    int64_t deadline = now_ms() + timeout_ms;
    int err, off = 0;

    if (!proxy.sin_port) {
        errno = EINVAL;
        return -1;
    }
    if (domain == AF_INET6) { /* reach the IPv4 proxy as ::ffff:a.b.c.d */
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
        mapped.sin6_addr.s6_addr[10] = mapped.sin6_addr.s6_addr[11] = 0xff;
        memcpy(mapped.sin6_addr.s6_addr + 12, &proxy.sin_addr, 4);
        addr = &mapped;
        len = sizeof mapped;
    }

    /* With this option connect() only pretends; the SYN waits for a write. */
    setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &off, sizeof off);

    if (real_connect(fd, addr, len)) {
        /* An interrupted connect carries on in the background, just like a
         * non-blocking one. Anything else (refused, EISCONN, EALREADY) is
         * the caller's answer. */
        if (errno != EINPROGRESS && errno != EINTR)
            return -1;
        if (wait_for(fd, POLLOUT, deadline))
            goto fail;
        if ((err = sockopt(fd, SO_ERROR))) {
            if (err > 0)
                errno = err;
            goto fail;
        }
    }
    if (!handshake(fd, t, deadline))
        return 0;

fail:
    /* Do not leave the application holding a half-negotiated proxy connection.
     * AF_UNSPEC returns a TCP socket to the unconnected state, so a retry on
     * the same descriptor works. */
    err = errno;
    if (real_connect(fd, &(struct sockaddr){ .sa_family = AF_UNSPEC }, sizeof(struct sockaddr)))
        shutdown(fd, SHUT_RDWR);
    sockopt(fd, SO_ERROR); /* disconnecting may leave ECONNRESET pending */
    errno = err;
    return -1;
}

/* ---- intercepted socket calls ------------------------------------------ */

int connect(int fd, __CONST_SOCKADDR_ARG arg, socklen_t len)
{
    const struct sockaddr *sa = arg.__sockaddr__;
    struct target t;
    int domain, result;

    init();
    if (!sa || len < sizeof sa->sa_family)
        return real_connect(fd, arg, len);
    if ((domain = sockopt(fd, SO_DOMAIN)) < 0)
        return -1;
    /* AF_UNSPEC only ever disconnects. */
    if ((!is_inet(domain) && !is_inet(sa->sa_family)) || sa->sa_family == AF_UNSPEC)
        return real_connect(fd, arg, len);

    switch (classify(sa, len, &t)) {
    case DIRECT:
        return real_connect(fd, arg, len);
    case REFUSE:
        return -1;
    case PROXY:
        break;
    }
    if (!is_tcp(fd)) {
        errno = EPERM; /* what connect(2) reports for a local firewall rule */
        return -1;
    }
    if (sa->sa_family != domain) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    result = proxy_connect(fd, domain, &t);
    if (verbose) {
        int port = t.wire[t.len - 2] << 8 | t.wire[t.len - 1];
        char ip[INET6_ADDRSTRLEN] = "";
        if (t.wire[0] != 3)
            inet_ntop(t.wire[0] == 1 ? AF_INET : AF_INET6, t.wire + 1, ip, sizeof ip);
        say("%.*s port %d: %s", t.wire[0] == 3 ? t.wire[1] : (int)strlen(ip),
            t.wire[0] == 3 ? (char *)t.wire + 2 : ip, port,
            result ? strerror(errno) : "connected through proxy");
    }
    return result;
}

/*
 * May this datagram (or TCP Fast Open) go to `sa`? Sends without an address
 * need no check: they use a connection that connect() already approved.
 */
static int may_send(int fd, const struct sockaddr *sa, socklen_t len, int flags)
{
    struct target t;
    int domain;

    init();
    if (!sa || len < sizeof sa->sa_family)
        return 1;
    domain = sockopt(fd, SO_DOMAIN);
    if (!is_inet(domain) && !is_inet(sa->sa_family))
        return 1;
    if (is_tcp(fd) && !(flags & MSG_FASTOPEN))
        return 1; /* TCP ignores the address */
    switch (classify(sa, len, &t)) {
    case DIRECT:
        return 1;
    case PROXY:
        errno = is_tcp(fd) ? EOPNOTSUPP : EPERM;
        break;
    case REFUSE:
        break;
    }
    return 0;
}

ssize_t sendto(int fd, const void *buf, size_t n, int flags, __CONST_SOCKADDR_ARG arg,
               socklen_t len)
{
    return may_send(fd, arg.__sockaddr__, len, flags)
           ? real_sendto(fd, buf, n, flags, arg, len) : -1;
}

ssize_t sendmsg(int fd, const struct msghdr *m, int flags)
{
    return may_send(fd, m ? m->msg_name : NULL, m ? m->msg_namelen : 0, flags)
           ? real_sendmsg(fd, m, flags) : -1;
}

int sendmmsg(int fd, struct mmsghdr *v, unsigned int n, int flags)
{
    unsigned int ok = 0;

    init();
    while (ok < n && may_send(fd, v[ok].msg_hdr.msg_name, v[ok].msg_hdr.msg_namelen, flags))
        ok++;
    /* Like the kernel, send what precedes the first failure. */
    return ok || !n ? real_sendmmsg(fd, v, ok, flags) : -1;
}

/* ---- intercepted resolver calls ---------------------------------------- */

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                struct addrinfo **res)
{
    struct addrinfo h = { .ai_flags = AI_V4MAPPED | AI_ADDRCONFIG };
    char ip[INET_ADDRSTRLEN], literal[INET6_ADDRSTRLEN];
    int flags, rc;

    init();
    if (hints)
        h = *hints;
    if (!node)
        return real_getaddrinfo(node, service, hints, res);

    /* AI_NUMERICHOST guarantees that libc does no lookup of its own. */
    flags = h.ai_flags;
    h.ai_flags |= AI_NUMERICHOST;
    rc = real_getaddrinfo(node, service, &h, res);
    if (rc != EAI_NONAME || (flags & AI_NUMERICHOST))
        return rc;

    if ((rc = placeholder(node, ip)))
        return rc;
    snprintf(literal, sizeof literal, "%s%s", h.ai_family == AF_INET6 ? "::ffff:" : "", ip);
    h.ai_flags &= ~AI_ADDRCONFIG;
    rc = real_getaddrinfo(literal, service, &h, res);
    if (!rc && (*res)->ai_canonname) { /* glibc frees it with free() */
        char *name = strdup(node);
        if (name) {
            free((*res)->ai_canonname);
            (*res)->ai_canonname = name;
        }
    }
    return rc;
}

int gethostbyname2_r(const char *name, int af, struct hostent *ret, char *buf, size_t size,
                     struct hostent **result, int *h_err)
{
    struct { char *addrs[2], *aliases[1]; char ip[16]; } *s;
    struct addrinfo hints = { .ai_family = af, .ai_socktype = SOCK_STREAM }, *ai;
    size_t pad = -(uintptr_t)buf % _Alignof(typeof(*s)), len = strlen(name) + 1;
    int rc;

    *result = NULL;
    if (size < pad + sizeof *s + len) {
        *h_err = NETDB_INTERNAL;
        return ERANGE;
    }
    if ((rc = getaddrinfo(name, NULL, &hints, &ai))) {
        *h_err = rc == EAI_MEMORY ? NO_RECOVERY : HOST_NOT_FOUND;
        return 0;
    }
    s = (void *)(buf + pad);
    memset(s, 0, sizeof *s);
    s->addrs[0] = s->ip;
    if (af == AF_INET6)
        memcpy(s->ip, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, 16);
    else
        memcpy(s->ip, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, 4);
    freeaddrinfo(ai);
    *ret = (struct hostent){
        .h_name = memcpy(s + 1, name, len),
        .h_aliases = s->aliases,
        .h_addrtype = af,
        .h_length = af == AF_INET6 ? 16 : 4,
        .h_addr_list = s->addrs,
    };
    *h_err = 0;
    *result = ret;
    return 0;
}

int gethostbyname_r(const char *name, struct hostent *ret, char *buf, size_t size,
                    struct hostent **result, int *h_err)
{
    return gethostbyname2_r(name, AF_INET, ret, buf, size, result, h_err);
}

struct hostent *gethostbyname2(const char *name, int af)
{
    static struct hostent ret; /* this interface is not thread-safe by design */
    static char buf[512];
    struct hostent *result;

    gethostbyname2_r(name, af, &ret, buf, sizeof buf, &result, &h_errno);
    return result;
}

struct hostent *gethostbyname(const char *name)
{
    return gethostbyname2(name, AF_INET);
}

/* Reverse lookups would leak the address, so they find nothing. */
int gethostbyaddr_r(const void *addr, socklen_t len, int type, struct hostent *ret, char *buf,
                    size_t size, struct hostent **result, int *h_err)
{
    (void)addr, (void)len, (void)type, (void)ret, (void)buf, (void)size;
    *result = NULL;
    *h_err = HOST_NOT_FOUND;
    return 0;
}

struct hostent *gethostbyaddr(const void *addr, socklen_t len, int type)
{
    (void)addr, (void)len, (void)type;
    h_errno = HOST_NOT_FOUND;
    return NULL;
}

int getnameinfo(const struct sockaddr *sa, socklen_t len, char *host, socklen_t hostlen,
                char *serv, socklen_t servlen, int flags)
{
    init();
    if (flags & NI_NAMEREQD)
        return EAI_NONAME;
    return real_getnameinfo(sa, len, host, hostlen, serv, servlen, flags | NI_NUMERICHOST);
}

int getaddrinfo_a(int mode, struct gaicb *list[], int n, struct sigevent *sev)
{
    (void)mode, (void)list, (void)n, (void)sev;
    return EAI_AGAIN;
}

/*
 * libresolv's raw query functions send DNS packets from inside libc, where
 * sendto() cannot be intercepted. They all return -1 on failure; the callers'
 * arguments are ignored, hence the empty prototypes. <resolv.h> is not included.
 */
#define NO_RESOLVER(f)                                     \
    int f(void) { h_errno = NO_RECOVERY; return -1; }      \
    int __##f(void) __attribute__((alias(#f)));
NO_RESOLVER(res_query)
NO_RESOLVER(res_search)
NO_RESOLVER(res_querydomain)
NO_RESOLVER(res_send)
NO_RESOLVER(res_nquery)
NO_RESOLVER(res_nsearch)
NO_RESOLVER(res_nquerydomain)
NO_RESOLVER(res_nsend)
