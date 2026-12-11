/*
 * Isolated QEMU user-mode proxy for the A200G vendor Netlink protocol 27.
 *
 * The firmware is left untouched. For protocol 27 only, this shim maps the
 * guest socket to a loopback UDP socket and translates sockaddr_nl/msghdr
 * at the process boundary. A host-side UDP responder on 127.0.0.1:49027
 * receives the original message bytes. It must implement the vendor service;
 * this shim does not fabricate successful WLAN/configuration results.
 *
 * Also handles the vendor SOL_NETLINK option 64 probe with an explicitly
 * synthetic 8-byte zero value so startup exploration can reach sendmsg.
 */
typedef signed int int32;
typedef unsigned int uint32;
typedef unsigned short uint16;
typedef unsigned char uint8;
typedef long slong;

extern int *__errno_location(void);

#define AF_INET_LAB 2
#define SOCK_DGRAM_LAB 1 /* MIPS Linux UAPI: SOCK_DGRAM=1, SOCK_STREAM=2 */
#define AF_NETLINK_LAB 16
#define SOL_NETLINK_LAB 270
#define VENDOR_OPTION_LAB 64
#define PROXY_PORT 49027
#define MAX_FD 1024

typedef struct {
    uint16 family;
    uint16 port;
    uint32 addr;
    uint8 zero[8];
} sockaddr_in32;

typedef struct {
    uint16 family;
    uint16 pad;
    uint32 pid;
    uint32 groups;
} sockaddr_nl32;

typedef struct { void *base; uint32 len; } iovec32;

typedef struct {
    void *name;
    uint32 namelen;
    void *iov;
    uint32 iovlen;
    void *control;
    uint32 controllen;
    uint32 flags;
} msghdr32;

static uint8 proxy_fd[MAX_FD];
static uint32 socket_proto[MAX_FD];
static uint32 socket_call_pc[MAX_FD];
static uint8 diag_tx[65535];

static uint16 bswap16(uint16 x)
{
    return (uint16)((x << 8) | (x >> 8));
}

static int is_proxy(int fd)
{
    return fd >= 0 && fd < MAX_FD && proxy_fd[fd] != 0;
}

static long raw3(long nr, long p0, long p1, long p2)
{
    register slong v0 __asm__("$2") = nr;
    register slong a0 __asm__("$4") = p0;
    register slong a1 __asm__("$5") = p1;
    register slong a2 __asm__("$6") = p2;
    register slong a3 __asm__("$7");
    __asm__ volatile("syscall"
        : "+r"(v0), "=r"(a3)
        : "r"(a0), "r"(a1), "r"(a2)
        : "memory");
    if (a3 != 0) {
        *__errno_location() = (int)v0;
        return -1;
    }
    return v0;
}

/* MIPS O32 __NR_socket=4183. */
int socket(int domain, int type, int protocol)
{
    int original_protocol = protocol;
    int proxy = (domain == AF_NETLINK_LAB && protocol == 27);
    if (proxy) {
        domain = AF_INET_LAB;
        type = SOCK_DGRAM_LAB;
        protocol = 0;
    }
    long fd = raw3(4183, domain, type, protocol);
    if (fd >= 0 && fd < MAX_FD) {
        proxy_fd[fd] = (uint8)proxy;
        socket_proto[fd] = (uint32)original_protocol;
        socket_call_pc[fd] = proxy ? (uint32)(unsigned long)__builtin_return_address(0) : 0;
    }
    return (int)fd;
}

/* MIPS O32 __NR_bind=4169. */
int bind(int fd, const void *addr, unsigned int addrlen)
{
    if (is_proxy(fd)) {
        if (addr == 0 || addrlen < 12) {
            *__errno_location() = 14;
            return -1;
        }
        const sockaddr_nl32 *nl = (const sockaddr_nl32 *)addr;
        if (nl->family != AF_NETLINK_LAB) {
            *__errno_location() = 97;
            return -1;
        }
        sockaddr_in32 in;
        in.family = AF_INET_LAB;
        in.port = 0;
        in.addr = 0x0100007f; /* 127.0.0.1 in network byte order */
        for (unsigned int i = 0; i < 8; ++i) in.zero[i] = 0;
        return (int)raw3(4169, fd, (slong)&in, sizeof(in));
    }
    return (int)raw3(4169, fd, (slong)addr, addrlen);
}

/* MIPS O32 __NR_getsockname=4172. */
int getsockname(int fd, void *addr, unsigned int *addrlen)
{
    if (is_proxy(fd)) {
        if (addr == 0 || addrlen == 0) {
            *__errno_location() = 14;
            return -1;
        }
        sockaddr_in32 in;
        unsigned int inlen = sizeof(in);
        long rc = raw3(4172, fd, (slong)&in, (slong)&inlen);
        if (rc < 0) return (int)rc;
        sockaddr_nl32 nl;
        nl.family = AF_NETLINK_LAB;
        nl.pad = 0;
        nl.pid = bswap16(in.port);
        nl.groups = 0;
        unsigned int n = *addrlen < sizeof(nl) ? *addrlen : sizeof(nl);
        uint8 *d = (uint8 *)addr;
        const uint8 *s = (const uint8 *)&nl;
        for (unsigned int i = 0; i < n; ++i) d[i] = s[i];
        *addrlen = sizeof(nl);
        return 0;
    }
    return (int)raw3(4172, fd, (slong)addr, (slong)addrlen);
}

/* MIPS O32 __NR_sendmsg=4179. */
int sendmsg(int fd, const msghdr32 *msg, unsigned int flags)
{
    if (is_proxy(fd)) {
        if (msg == 0) {
            *__errno_location() = 14;
            return -1;
        }
        sockaddr_in32 dst;
        dst.family = AF_INET_LAB;
        dst.port = bswap16((uint16)PROXY_PORT);
        dst.addr = 0x0100007f; /* 127.0.0.1 */
        for (unsigned int i = 0; i < 8; ++i) dst.zero[i] = 0;
        /*
         * Diagnostic envelope for the host-side capture tool:
         * "A2DG" + original Netlink protocol + socket() caller PC +
         * sendmsg() caller PC. Original iovec bytes follow unchanged.
         * The guest still sees the original sendmsg byte count.
         */
        if (msg->iovlen > 32 || (msg->iovlen && msg->iov == 0)) {
            *__errno_location() = 22;
            return -1;
        }
        uint32 total = 0;
        iovec32 *src_iov = (iovec32 *)msg->iov;
        for (uint32 i = 0; i < msg->iovlen; ++i) {
            if (src_iov[i].len > 65519U - total) {
                *__errno_location() = 90;
                return -1;
            }
            uint8 *src = (uint8 *)src_iov[i].base;
            for (uint32 j = 0; j < src_iov[i].len; ++j)
                diag_tx[16 + total + j] = src[j];
            total += src_iov[i].len;
        }
        diag_tx[0] = 'A'; diag_tx[1] = '2'; diag_tx[2] = 'D'; diag_tx[3] = 'G';
        uint32 proto = socket_proto[fd];
        uint32 sockpc = socket_call_pc[fd];
        uint32 sendpc = (uint32)(unsigned long)__builtin_return_address(0);
        for (unsigned int i = 0; i < 4; ++i) {
            diag_tx[4 + i] = (uint8)(proto >> (8 * i));
            diag_tx[8 + i] = (uint8)(sockpc >> (8 * i));
            diag_tx[12 + i] = (uint8)(sendpc >> (8 * i));
        }
        iovec32 diag_iov;
        diag_iov.base = diag_tx;
        diag_iov.len = total + 16;
        msghdr32 tmp = *msg;
        tmp.name = &dst;
        tmp.namelen = sizeof(dst);
        tmp.iov = &diag_iov;
        tmp.iovlen = 1;
        long sent = raw3(4179, fd, (slong)&tmp, flags);
        return sent < 0 ? (int)sent : (int)(sent - 16);
    }
    return (int)raw3(4179, fd, (slong)msg, flags);
}

/* MIPS O32 __NR_recvmsg=4177. */
int recvmsg(int fd, msghdr32 *msg, unsigned int flags)
{
    if (is_proxy(fd)) {
        if (msg == 0) {
            *__errno_location() = 14;
            return -1;
        }
        sockaddr_in32 src;
        msghdr32 tmp = *msg;
        tmp.name = &src;
        tmp.namelen = sizeof(src);
        long rc = raw3(4177, fd, (slong)&tmp, flags);
        if (rc < 0) return (int)rc;
        if (msg->name != 0) {
            sockaddr_nl32 nl;
            nl.family = AF_NETLINK_LAB;
            nl.pad = 0;
            nl.pid = 0;       /* host responder appears as kernel */
            nl.groups = 0;
            unsigned int n = msg->namelen < sizeof(nl) ? msg->namelen : sizeof(nl);
            uint8 *d = (uint8 *)msg->name;
            const uint8 *s = (const uint8 *)&nl;
            for (unsigned int i = 0; i < n; ++i) d[i] = s[i];
            msg->namelen = sizeof(nl);
        }
        msg->flags = tmp.flags;
        msg->controllen = tmp.controllen;
        return (int)rc;
    }
    return (int)raw3(4177, fd, (slong)msg, flags);
}

/* MIPS O32 __NR_getsockopt=4173; argument 5 is placed at sp+16. */
int getsockopt(int fd, int level, int optname, void *optval, unsigned int *optlen)
{
    if (level == SOL_NETLINK_LAB && optname == VENDOR_OPTION_LAB) {
        if (optval == 0 || optlen == 0) {
            *__errno_location() = 14;
            return -1;
        }
        if (*optlen < 8) {
            *__errno_location() = 22;
            return -1;
        }
        uint8 *p = (uint8 *)optval;
        for (unsigned int i = 0; i < 8; ++i) p[i] = 0;
        *optlen = 8;
        return 0;
    }
    register slong v0 __asm__("$2") = 4173;
    register slong a0 __asm__("$4") = fd;
    register slong a1 __asm__("$5") = level;
    register slong a2 __asm__("$6") = optname;
    register slong a3 __asm__("$7") = (slong)optval;
    register slong a4 __asm__("$8") = (slong)optlen;
    __asm__ volatile(
        "sw $8,16($sp)\n\t"
        "syscall"
        : "+r"(v0), "+r"(a3)
        : "r"(a0), "r"(a1), "r"(a2), "r"(a4)
        : "memory");
    if (a3 != 0) {
        *__errno_location() = (int)v0;
        return -1;
    }
    return (int)v0;
}

/* MIPS O32 __NR_close=4006. Clear proxy tracking before fd reuse. */
int close(int fd)
{
    if (fd >= 0 && fd < MAX_FD) { proxy_fd[fd] = 0; socket_proto[fd] = 0; socket_call_pc[fd] = 0; }
    return (int)raw3(4006, fd, 0, 0);
}


/*
 * Temporary libc-call tracing for the AP startup lab only.
 * This logs scanf inputs/results and substring tests around mtd_getinfo.
 */
typedef __builtin_va_list lab_va_list;
extern int vsscanf(const char *, const char *, lab_va_list);
extern int snprintf(char *, unsigned int, const char *, ...);
extern long write(int, const void *, unsigned int);

int sscanf(const char *input, const char *format, ...)
{
    lab_va_list ap;
    __builtin_va_start(ap, format);
    int rc = vsscanf(input, format, ap);
    __builtin_va_end(ap);
    char line[512];
    int n = snprintf(line, sizeof(line),
        "A2TRACE sscanf rc=%d fmt=[%s] line=[%.*s]\\n",
        rc, format ? format : "(null)", 180, input ? input : "(null)");
    if (n > 0) write(2, line, (unsigned int)n);
    return rc;
}

char *strstr(const char *haystack, const char *needle)
{
    if (!haystack || !needle) return 0;
    const char *found = 0;
    if (*needle == 0) found = haystack;
    else {
        for (const char *p = haystack; *p; ++p) {
            const char *a = p, *b = needle;
            while (*a && *b && *a == *b) { ++a; ++b; }
            if (*b == 0) { found = p; break; }
        }
    }
    char line[512];
    int n = snprintf(line, sizeof(line),
        "A2TRACE strstr found=%d needle=[%.*s] line=[%.*s]\\n",
        found != 0, 80, needle, 180, haystack);
    if (n > 0) write(2, line, (unsigned int)n);
    return (char *)found;
}
