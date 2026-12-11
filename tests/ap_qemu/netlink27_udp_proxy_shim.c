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
extern int snprintf(char *, unsigned int, const char *, ...);
extern long write(int, const void *, unsigned int);
extern void *memset(void *, int, unsigned int);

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
static uint32 lab_mwopenrpc_base;
static uint32 lab_cfg_got_hooked;
static uint32 lab_mp_cfg_got_hooked;
static uint32 lab_if_getsysstate_hooked;
int IF_GetSysState(unsigned int *);
int MP_CFG_Get(unsigned int, unsigned int, void *, unsigned int);
int MP_CFG_Set(unsigned int, unsigned int, const void *);
static void lab_install_mp_cfg_hooks(void);
static void lab_install_if_getsysstate_hook(void);
int CFG_Get(unsigned int, unsigned int, void *, unsigned int);
int CFG_Set_Commit(unsigned int, unsigned int, const void *);
static void lab_install_cfg_hooks(void);
static uint32 socket_proto[MAX_FD];
static uint32 socket_call_pc[MAX_FD];
static uint8 diag_tx[65535];
/* QEMU-only SysV shared-memory emulation. Each segment is backed by
 * MAP_SHARED|MAP_ANONYMOUS so forked WTP processes see the same bytes.
 * Never use this shim on physical AP hardware. */
static void *lab_shm_map[16];
static uint32 lab_shm_size[16];
static int lab_shm_key[16];
static uint32 lab_shm_count;


static uint16 bswap16(uint16 x)
{
    return (uint16)((x << 8) | (x >> 8));
}

static int is_proxy(int fd)
{
    return fd >= 0 && fd < MAX_FD && proxy_fd[fd] != 0;
}


static long raw3(long nr, long p0, long p1, long p2);
static uint32 lab_gettid(void);

/* Trace the exact caller that emits the firmware's generic fatal message. */
long write(int fd, const void *buffer, unsigned int count)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    static const char target[] = "Someone meets error.";
    if (fd == 1 && buffer && count >= sizeof(target)-1) {
        const uint8 *p = (const uint8 *)buffer;
        uint32 i = 0;
        for (; i < sizeof(target)-1 && p[i] == (uint8)target[i]; ++i) {}
        if (i == sizeof(target)-1) {
            char line[160];
            int n = snprintf(line, sizeof(line),
                "A2TRACE fatal_text caller=0x%08x tid=%u count=%u\n",
                caller, lab_gettid(), count);
            if (n > 0) raw3(4004, 2, (slong)line, (slong)n);
        }
    }
    return raw3(4004, fd, (slong)buffer, count);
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
    int proxy = (domain == AF_NETLINK_LAB && (protocol == 27 || protocol == 26 || protocol == 29));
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
        /* Only the original protocol-27 queue socket anchors libmwopenrpc. */
        if (proxy && original_protocol == 27 && socket_call_pc[fd] > 0x2304cU) {
            lab_mwopenrpc_base = socket_call_pc[fd] - 0x2304cU;
            lab_install_cfg_hooks();
            lab_install_mp_cfg_hooks();
            lab_install_if_getsysstate_hook();
        }
        char line[192];
        int n=snprintf(line,sizeof(line),
            "A2TRACE socket domain=%d original_proto=%d proxy=%d fd=%ld caller=0x%08x\\n",
            AF_NETLINK_LAB, original_protocol, proxy, fd, socket_call_pc[fd]);
        if(n>0)write(2,line,(unsigned int)n);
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
    uint32 caller_pc; __asm__ volatile("move %0,$31" : "=r"(caller_pc));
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
        uint32 sendpc = caller_pc;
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

static long raw6(long nr, long p0, long p1, long p2, long p3, long p4, long p5)
{
    register slong v0 __asm__("$2") = nr;
    register slong a0 __asm__("$4") = p0;
    register slong a1 __asm__("$5") = p1;
    register slong a2 __asm__("$6") = p2;
    register slong a3 __asm__("$7") = p3;
    register slong a4 __asm__("$8") = p4;
    register slong a5 __asm__("$9") = p5;
    __asm__ volatile(
        "sw $8,16($sp)\n\t"
        "sw $9,20($sp)\n\t"
        "syscall"
        : "+r"(v0), "+r"(a3)
        : "r"(a0), "r"(a1), "r"(a2), "r"(a4), "r"(a5)
        : "memory");
    if (a3 != 0) {
        *__errno_location() = (int)v0;
        return -1;
    }
    return v0;
}

/* SysV IPC compatibility for QEMU user-mode containers that deny host shmat().
 * MIPS O32 __NR_mmap2=4210; MIPS MAP_SHARED=0x01, MAP_ANONYMOUS=0x800. */
int shmget(int key, unsigned int size, int flags)
{
    for (uint32 i = 0; i < lab_shm_count; ++i)
        if (lab_shm_key[i] == key)
            return (int)i;
    if (lab_shm_count >= 16U) {
        *__errno_location() = 28;
        return -1;
    }
    if (size == 0U) size = 4096U;
    if (size > 16U * 1024U * 1024U) {
        *__errno_location() = 12;
        return -1;
    }
    uint32 rounded = (size + 4095U) & ~4095U;
    long mapped = raw6(4210, 0, rounded, 3, 0x801, -1, 0);
    if (mapped < 0) return -1;
    uint32 id = lab_shm_count++;
    lab_shm_map[id] = (void *)(unsigned long)mapped;
    lab_shm_size[id] = rounded;
    lab_shm_key[id] = key;
    char line[192];
    int n = snprintf(line, sizeof(line),
        "A2TRACE shmget key=%d size=%u rounded=%u id=%u map=%p flags=0x%x\n",
        key, size, rounded, id, lab_shm_map[id], flags);
    if (n > 0) write(2, line, (unsigned int)n);
    return (int)id;
}

void *shmat(int shmid, const void *shmaddr, int shmflg)
{
    (void)shmaddr;
    (void)shmflg;
    if (shmid < 0 || (uint32)shmid >= lab_shm_count || !lab_shm_map[shmid]) {
        *__errno_location() = 22;
        return (void *)-1;
    }
    char line[160];
    int n = snprintf(line, sizeof(line),
        "A2TRACE shmat id=%d map=%p size=%u\n",
        shmid, lab_shm_map[shmid], lab_shm_size[shmid]);
    if (n > 0) write(2, line, (unsigned int)n);
    return lab_shm_map[shmid];
}

int shmdt(const void *shmaddr)
{
    char line[128];
    int n = snprintf(line, sizeof(line), "A2TRACE shmdt addr=%p\n", shmaddr);
    if (n > 0) write(2, line, (unsigned int)n);
    return 0;
}

int shmctl(int shmid, int cmd, void *buf)
{
    (void)buf;
    char line[128];
    int n = snprintf(line, sizeof(line), "A2TRACE shmctl id=%d cmd=%d\n", shmid, cmd);
    if (n > 0) write(2, line, (unsigned int)n);
    return 0;
}

static uint32 lab_gettid(void)
{
    return (uint32)raw3(4222, 0, 0, 0); /* MIPS O32 __NR_gettid */
}

int sendto(int fd, const void *buf, unsigned int len, int flags,
           const void *dest_addr, unsigned int addrlen)
{
    uint32 caller_pc; __asm__ volatile("move %0,$31" : "=r"(caller_pc));
    if (!is_proxy(fd))
        return (int)raw6(4180, fd, (slong)buf, len, flags,
                        (slong)dest_addr, addrlen);
    if ((len && buf == 0) || len > 65519U) {
        *__errno_location() = 22;
        return -1;
    }
    sockaddr_in32 dst;
    dst.family = AF_INET_LAB;
    dst.port = bswap16((uint16)PROXY_PORT);
    dst.addr = 0x0100007f;
    for (unsigned int i = 0; i < 8; ++i) dst.zero[i] = 0;
    diag_tx[0]='A'; diag_tx[1]='2'; diag_tx[2]='D'; diag_tx[3]='G';
    uint32 proto=socket_proto[fd];
    uint32 sockpc=socket_call_pc[fd];
    uint32 sendpc=caller_pc;
    for (unsigned int i=0;i<4;++i) {
        diag_tx[4+i]=(uint8)(proto>>(8*i));
        diag_tx[8+i]=(uint8)(sockpc>>(8*i));
        diag_tx[12+i]=(uint8)(sendpc>>(8*i));
    }
    const uint8 *src=(const uint8 *)buf;
    for (unsigned int i=0;i<len;++i) diag_tx[16+i]=src[i];
    char line[256];
    int n=snprintf(line,sizeof(line),
       "A2TRACE sendto tid=%u fd=%d len=%u caller=0x%08x head=",
       lab_gettid(),fd,len,sendpc);
    if(n>0) write(2,line,(unsigned int)n);
    uint32 show=len<48?len:48;
    static const char hex_digits[]="0123456789abcdef";
    char hex[97];
    for(uint32 i=0;i<show;++i){hex[2*i]=hex_digits[src[i]>>4];hex[2*i+1]=hex_digits[src[i]&15];}
    hex[2*show]=0;
    n=snprintf(line,sizeof(line),"%s\n",hex);
    if(n>0) write(2,line,(unsigned int)n);
    long rc=raw6(4180,fd,(slong)diag_tx,len+16,flags,(slong)&dst,sizeof(dst));
    return rc<0?(int)rc:(int)(rc-16);
}

int recvfrom(int fd, void *buf, unsigned int len, int flags,
             void *src_addr, unsigned int *addrlen)
{
    if (!is_proxy(fd))
        return (int)raw6(4176,fd,(slong)buf,len,flags,(slong)src_addr,(slong)addrlen);
    sockaddr_in32 src;
    unsigned int srclen=sizeof(src);
    long rc=raw6(4176,fd,(slong)buf,len,flags,(slong)&src,(slong)&srclen);
    if(rc<0) return (int)rc;
    if(src_addr && addrlen) {
        sockaddr_nl32 nl;
        nl.family=AF_NETLINK_LAB; nl.pad=0; nl.pid=0; nl.groups=0;
        uint32 n=*addrlen<sizeof(nl)?*addrlen:sizeof(nl);
        uint8 *d=(uint8 *)src_addr; const uint8 *q=(const uint8 *)&nl;
        for(uint32 i=0;i<n;++i)d[i]=q[i];
        *addrlen=sizeof(nl);
    }
    char line[192];
    int n=snprintf(line,sizeof(line),
       "A2TRACE recvfrom tid=%u fd=%d bytes=%ld\n",lab_gettid(),fd,rc);
    if(n>0)write(2,line,(unsigned int)n);
    return (int)rc;
}

int recvmsg(int fd, msghdr32 *msg, unsigned int flags)
{
    uint32 caller_pc; __asm__ volatile("move %0,$31" : "=r"(caller_pc));
    if (is_proxy(fd)) {
        if (msg == 0) {
            *__errno_location() = 14;
            return -1;
        }
        sockaddr_in32 src;
        msghdr32 tmp = *msg;
        tmp.name = &src;
        tmp.namelen = sizeof(src);
        uint32 requested = 0;
        iovec32 *rq_iov = (iovec32 *)msg->iov;
        if (rq_iov != 0 && msg->iovlen <= 32) {
            for (uint32 i = 0; i < msg->iovlen; ++i)
                requested += rq_iov[i].len;
        }
        char trace[256];
        int trace_n = snprintf(trace, sizeof(trace),
            "A2TRACE recvmsg enter tid=%u fd=%d caller=0x%08x iovlen=%u requested=%u namelen=%u\\n",
            lab_gettid(), fd, caller_pc,
            msg->iovlen, requested, msg->namelen);
        if (trace_n > 0) write(2, trace, (unsigned int)trace_n);
        long rc = raw3(4177, fd, (slong)&tmp, flags);
        if (rc < 0) {
            trace_n = snprintf(trace, sizeof(trace),
                "A2TRACE recvmsg failed rc=%ld errno=%d\\n", rc, *__errno_location());
            if (trace_n > 0) write(2, trace, (unsigned int)trace_n);
            return (int)rc;
        }
        trace_n = snprintf(trace, sizeof(trace),
            "A2TRACE recvmsg returned bytes=%ld flags=0x%x\\n", rc, tmp.flags);
        if (trace_n > 0) write(2, trace, (unsigned int)trace_n);
        if (msg->iovlen && rq_iov && rq_iov[0].base) {
            uint8 *bytes = (uint8 *)rq_iov[0].base;
            uint32 show = rq_iov[0].len < 96 ? rq_iov[0].len : 96;
            char hex[193];
            static const char digits[] = "0123456789abcdef";
            for (uint32 i = 0; i < show; ++i) {
                hex[i * 2] = digits[bytes[i] >> 4];
                hex[i * 2 + 1] = digits[bytes[i] & 15];
            }
            hex[show * 2] = 0;
            trace_n = snprintf(trace, sizeof(trace), "A2TRACE recvmsg data=%s\\n", hex);
            if (trace_n > 0) write(2, trace, (unsigned int)trace_n);
        }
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


/* QEMU-only MTD stubs: never use on physical AP hardware. */
#define LAB_NR_OPEN 4005
#define LAB_NR_IOCTL 4054
#define LAB_NR_MOUNT 4021
#define LAB_MEMGETINFO 0x40204d01UL
#define LAB_MEMERASE 0x80084d02UL
#define LAB_VIRTUAL_MTD_SIZE 0x00100000U
#define LAB_VIRTUAL_MTD_ERASESIZE 0x00010000U
#define LAB_MTD_FD_MAX 1024
static uint8 lab_mtd_fd[LAB_MTD_FD_MAX];

static long raw5(long nr, long p0, long p1, long p2, long p3, long p4)
{
    register slong v0 __asm__("$2") = nr;
    register slong a0 __asm__("$4") = p0;
    register slong a1 __asm__("$5") = p1;
    register slong a2 __asm__("$6") = p2;
    register slong a3 __asm__("$7") = p3;
    register slong a4 __asm__("$8") = p4;
    __asm__ volatile(
        "sw $8,16($sp)\n\t"
        "syscall"
        : "+r"(v0), "+r"(a3)
        : "r"(a0), "r"(a1), "r"(a2), "r"(a4)
        : "memory");
    /* O32 uses a3 as the error flag; preserve the syscall convention. */
    if (a3 != 0) {
        *__errno_location() = (int)v0;
        return -1;
    }
    return v0;
}

int open(const char *path, int flags, ...)
{
    unsigned int mode = 0;
    if (flags & 0100 /* O_CREAT */) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    long fd = raw3(LAB_NR_OPEN, (slong)path, flags, mode);
    if (fd >= 0 && fd < LAB_MTD_FD_MAX && path &&
        path[0] == '/' && path[1] == 'd' && path[2] == 'e' &&
        path[3] == 'v' && path[4] == '/' && path[5] == 'm' &&
        path[6] == 't' && path[7] == 'd') {
        lab_mtd_fd[fd] = 1;
        char line[192];
        int n = snprintf(line, sizeof(line),
            "A2TRACE open MTD path=[%s] fd=%ld\\n", path, fd);
        if (n > 0) write(2, line, (unsigned int)n);
    }
    return (int)fd;
}

int ioctl(int fd, unsigned long request, ...)
{
    __builtin_va_list ap;
    __builtin_va_start(ap, request);
    void *arg = __builtin_va_arg(ap, void *);
    __builtin_va_end(ap);

    if (fd >= 0 && fd < LAB_MTD_FD_MAX && lab_mtd_fd[fd] &&
        request == LAB_MEMGETINFO && arg != 0) {
        /* struct mtd_info_user, 32-byte MIPS O32 layout. */
        uint8 *p = (uint8 *)arg;
        for (unsigned int i = 0; i < 32; ++i) p[i] = 0;
        p[0] = 4; /* MTD_NANDFLASH */
        p[4] = 0x00; p[5] = 0x04; /* MTD_WRITEABLE = 0x400 */
        p[8] = 0x00; p[9] = 0x00; p[10] = 0x10; p[11] = 0x00; /* 1 MiB */
        p[12] = 0x00; p[13] = 0x00; p[14] = 0x01; p[15] = 0x00; /* 64 KiB */
        p[16] = 0x00; p[17] = 0x08; /* 2048-byte page */
        p[20] = 0x40; /* 64-byte OOB */
        { const char msg[] = "A2TRACE synthetic MEMGETINFO for lab MTD fd\\n"; write(2, msg, sizeof(msg) - 1); }
        return 0;
    }
    if (fd >= 0 && fd < LAB_MTD_FD_MAX && lab_mtd_fd[fd] &&
        request == LAB_MEMERASE && arg != 0) {
        /* Synthetic no-op erase. Validate geometry, never touch host storage. */
        const uint32 *erase = (const uint32 *)arg;
        uint32 start = erase[0];
        uint32 length = erase[1];
        if (length == 0 || start > LAB_VIRTUAL_MTD_SIZE ||
            length > LAB_VIRTUAL_MTD_SIZE - start ||
            (start % LAB_VIRTUAL_MTD_ERASESIZE) != 0 ||
            (length % LAB_VIRTUAL_MTD_ERASESIZE) != 0) {
            *__errno_location() = 22; /* EINVAL */
            return -1;
        }
        char line[192];
        int n = snprintf(line, sizeof(line),
            "A2TRACE synthetic MEMERASE no-op start=0x%08x length=0x%08x (1MiB lab only)\\n",
            start, length);
        if (n > 0) write(2, line, (unsigned int)n);
        return 0;
    }
    return (int)raw3(LAB_NR_IOCTL, fd, (slong)request, (slong)arg);
}

int mount(const char *source, const char *target, const char *filesystem,
          unsigned long flags, const void *data)
{
    char line[384];
    int n = snprintf(line, sizeof(line),
        "A2TRACE mount source=[%s] target=[%s] type=[%s] flags=0x%lx\\n",
        source ? source : "(null)", target ? target : "(null)",
        filesystem ? filesystem : "(null)", flags);
    if (n > 0) write(2, line, (unsigned int)n);
    if (source && target && filesystem &&
        source[0]=='/' && source[1]=='d' && source[2]=='e' && source[3]=='v' &&
        source[4]=='/' && source[5]=='m' && source[6]=='t' && source[7]=='d' &&
        source[8]=='b' && source[9]=='l' && source[10]=='o' && source[11]=='c' &&
        source[12]=='k' && source[13]=='7' &&
        target[0]=='/' && target[1]=='m' && target[2]=='n' && target[3]=='t' &&
        target[4]==0 && filesystem[0]=='j' && filesystem[1]=='f' &&
        filesystem[2]=='f' && filesystem[3]=='s' && filesystem[4]=='2' &&
        filesystem[5]==0) {
        const char msg[] = "A2TRACE virtualized JFFS2 mount at /mnt (empty lab directory)\\n";
        write(2, msg, sizeof(msg) - 1);
        return 0;
    }
    return (int)raw5(LAB_NR_MOUNT, (slong)source, (slong)target,
                     (slong)filesystem, flags, (slong)data);
}

/* QEMU-only: treat unmount of the empty virtual /mnt as a no-op. */
int umount(const char *target)
{
    if (target && target[0]=='/' && target[1]=='m' && target[2]=='n' &&
        target[3]=='t' && target[4]==0) {
        const char msg[] = "A2TRACE virtualized umount /mnt\\n";
        write(2, msg, sizeof(msg) - 1);
        return 0;
    }
    return (int)raw3(4022, (slong)target, 0, 0);
}


/*
 * High-level call instrumentation without RTLD_NEXT (uClibc 0.9.33.2 has
 * an RTLD_NEXT limitation in this lab). The base is anchored from the
 * known MW_MsgCreateQueue -> socket callsite 0x2304c in libmwopenrpc.
 * These fixed offsets are for this exact archived A200G firmware image.
 */
typedef int (*lab_mw_send_fn)(int, void *);
typedef int (*lab_mw_rcv_fn)(int, void *, unsigned int, int);

int MW_MsgSend(int queue, void *message)
{
    uint32 caller_pc; __asm__ volatile("move %0,$31" : "=r"(caller_pc));
    char line[256];
    int n=snprintf(line,sizeof(line),
        "A2TRACE MW_MsgSend enter tid=%u queue=%d message=%p caller=0x%08x base=0x%08x\n",
        lab_gettid(),queue,message,caller_pc,lab_mwopenrpc_base);
    if(n>0)write(2,line,(unsigned int)n);
    if(message) {
        const uint8 *p=(const uint8 *)message;
        static const char hx[]="0123456789abcdef";
        char hex[129];
        for(unsigned int i=0;i<64;++i){hex[2*i]=hx[p[i]>>4];hex[2*i+1]=hx[p[i]&15];}
        hex[128]=0;
        n=snprintf(line,sizeof(line),"A2TRACE MW_MsgSend arg64=%s\n",hex);
        if(n>0)write(2,line,(unsigned int)n);
    }
    if(!lab_mwopenrpc_base){*__errno_location()=38;return -1;}
    lab_mw_send_fn real=(lab_mw_send_fn)(unsigned long)(lab_mwopenrpc_base+0x23434U);
    int rc=real(queue,message);
    n=snprintf(line,sizeof(line),"A2TRACE MW_MsgSend exit tid=%u rc=%d\n",lab_gettid(),rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}

int MW_MsgRcv(int queue, void *buffer, unsigned int capacity, int timeout)
{
    uint32 caller_pc; __asm__ volatile("move %0,$31" : "=r"(caller_pc));
    char line[256];
    int n=snprintf(line,sizeof(line),
        "A2TRACE MW_MsgRcv enter tid=%u queue=%d capacity=%u timeout=%d buffer=%p caller=0x%08x base=0x%08x\n",
        lab_gettid(),queue,capacity,timeout,buffer,caller_pc,lab_mwopenrpc_base);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base){*__errno_location()=38;return -1;}
    lab_mw_rcv_fn real=(lab_mw_rcv_fn)(unsigned long)(lab_mwopenrpc_base+0x231dcU);
    int rc=real(queue,buffer,capacity,timeout);
    n=snprintf(line,sizeof(line),"A2TRACE MW_MsgRcv exit tid=%u rc=%d\n",lab_gettid(),rc);
    if(n>0)write(2,line,(unsigned int)n);
    if (buffer && capacity) {
        static const char hx[] = "0123456789abcdef";
        char hex[129];
        uint32 show = capacity < 64 ? capacity : 64;
        const uint8 *p = (const uint8 *)buffer;
        for (uint32 i = 0; i < show; ++i) {
            hex[2*i] = hx[p[i] >> 4];
            hex[2*i+1] = hx[p[i] & 15];
        }
        hex[2*show] = 0;
        n = snprintf(line, sizeof(line), "A2TRACE MW_MsgRcv data64=%s\n", hex);
        if (n > 0) write(2, line, (unsigned int)n);
    }
    return rc;
}



/* High-level result tracing for interface creation/init and synchronous RPC. */
typedef int (*lab_twoarg_fn)(int, void *);
typedef int (*lab_onearg_fn)(unsigned int);

int MW_MsgSendWait(int queue, void *message)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[256];
    int n=snprintf(line,sizeof(line),
        "A2TRACE MW_MsgSendWait enter tid=%u queue=%d msg=%p caller=0x%08x base=0x%08x\n",
        lab_gettid(),queue,message,caller,lab_mwopenrpc_base);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base){*__errno_location()=38;return -1;}
    lab_twoarg_fn real=(lab_twoarg_fn)(unsigned long)(lab_mwopenrpc_base+0x235acU);
    int rc=real(queue,message);
    n=snprintf(line,sizeof(line),"A2TRACE MW_MsgSendWait exit tid=%u rc=%d\n",lab_gettid(),rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}

static void lab_install_if_getsysstate_hook(void)
{
    if (!lab_mwopenrpc_base || lab_if_getsysstate_hooked) return;
    volatile uint32 *got = (volatile uint32 *)(unsigned long)(lab_mwopenrpc_base + 0x0b4f48U);
    uint32 old = *got;
    uint32 real = lab_mwopenrpc_base + 0x61340U;
    char line[224];
    int n = snprintf(line, sizeof(line),
        "A2TRACE getsysstate_got slot=0x%08x old=0x%08x expected=0x%08x\n",
        (uint32)(unsigned long)got, old, real);
    if (n > 0) write(2, line, (unsigned int)n);
    if (old == real || old == (uint32)(unsigned long)&IF_GetSysState) {
        *got = (uint32)(unsigned long)&IF_GetSysState;
        lab_if_getsysstate_hooked = 1;
        n = snprintf(line, sizeof(line), "A2TRACE getsysstate_got_patched target=0x%08x\n", *got);
        if (n > 0) write(2, line, (unsigned int)n);
    } else {
        write(2, "A2TRACE getsysstate_got_not_patched unexpected_original\n", 55);
    }
}

int IF_GetSysState(unsigned int *out_state)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[256];
    uint32 before = out_state ? *out_state : 0xffffffffU;
    int n = snprintf(line, sizeof(line),
        "A2TRACE IF_GetSysState enter tid=%u out=%p before=0x%08x caller=0x%08x\n",
        lab_gettid(), out_state, before, caller);
    if (n > 0) write(2, line, (unsigned int)n);
    if (!lab_mwopenrpc_base) {
        if (out_state) *out_state = 1U;
        n = snprintf(line, sizeof(line), "A2TRACE IF_GetSysState stub rc=0 state=%u\n", out_state ? *out_state : 0xffffffffU);
        if (n > 0) write(2, line, (unsigned int)n);
        return 0;
    }
    typedef int (*fn_t)(unsigned int *);
    fn_t real = (fn_t)(unsigned long)(lab_mwopenrpc_base + 0x61340U);
    int rc = real(out_state);
    uint32 after = out_state ? *out_state : 0xffffffffU;
    n = snprintf(line, sizeof(line),
        "A2TRACE IF_GetSysState exit tid=%u rc=%d out=0x%08x\n",
        lab_gettid(), rc, after);
    if (n > 0) write(2, line, (unsigned int)n);
    return rc;
}

static void lab_install_mp_cfg_hooks(void)
{
    if (!lab_mwopenrpc_base || lab_mp_cfg_got_hooked) return;
    volatile uint32 *got_get = (volatile uint32 *)(unsigned long)(lab_mwopenrpc_base + 0x0b56f0U);
    volatile uint32 *got_set = (volatile uint32 *)(unsigned long)(lab_mwopenrpc_base + 0x0b4a88U);
    uint32 old_get = *got_get;
    uint32 old_set = *got_set;
    uint32 real_get = lab_mwopenrpc_base + 0x35a20U;
    uint32 real_set = lab_mwopenrpc_base + 0x349d0U;
    char line[320];
    int n = snprintf(line, sizeof(line),
        "A2TRACE mp_cfg_got base=0x%08x get_slot=0x%08x old_get=0x%08x expected_get=0x%08x set_slot=0x%08x old_set=0x%08x expected_set=0x%08x\n",
        lab_mwopenrpc_base, (uint32)(unsigned long)got_get, old_get, real_get,
        (uint32)(unsigned long)got_set, old_set, real_set);
    if (n > 0) write(2, line, (unsigned int)n);
    if ((old_get == real_get || old_get == (uint32)(unsigned long)&MP_CFG_Get) &&
        (old_set == real_set || old_set == (uint32)(unsigned long)&MP_CFG_Set)) {
        *got_get = (uint32)(unsigned long)&MP_CFG_Get;
        *got_set = (uint32)(unsigned long)&MP_CFG_Set;
        lab_mp_cfg_got_hooked = 1;
        n = snprintf(line, sizeof(line),
            "A2TRACE mp_cfg_got_patched get=0x%08x set=0x%08x\n", *got_get, *got_set);
        if (n > 0) write(2, line, (unsigned int)n);
    } else {
        write(2, "A2TRACE mp_cfg_got_not_patched unexpected_originals\n", 53);
    }
}

int MP_CFG_Get(unsigned int handle, unsigned int key, void *buffer, unsigned int capacity)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[320];
    int n = snprintf(line, sizeof(line),
        "A2TRACE MP_CFG_Get enter tid=%u handle=0x%08x key=0x%08x buffer=%p capacity=%u caller=0x%08x\n",
        lab_gettid(), handle, key, buffer, capacity, caller);
    if (n > 0) write(2, line, (unsigned int)n);
    if (!lab_mwopenrpc_base) {
        if (buffer && capacity) memset(buffer, 0, capacity);
        n = snprintf(line, sizeof(line), "A2TRACE MP_CFG_Get stub key=0x%08x capacity=%u rc=0\n", key, capacity);
        if (n > 0) write(2, line, (unsigned int)n);
        return 0;
    }
    typedef int (*fn_t)(unsigned int, unsigned int, void *, unsigned int);
    fn_t real = (fn_t)(unsigned long)(lab_mwopenrpc_base + 0x35a20U);
    int rc = real(handle, key, buffer, capacity);
    n = snprintf(line, sizeof(line),
        "A2TRACE MP_CFG_Get exit tid=%u key=0x%08x rc=%d data64=", lab_gettid(), key, rc);
    if (n > 0) write(2, line, (unsigned int)n);
    if (buffer && capacity) {
        static const char hx[] = "0123456789abcdef";
        char hex[129];
        uint32 show = capacity < 64 ? capacity : 64;
        const uint8 *p = (const uint8 *)buffer;
        for (uint32 i = 0; i < show; ++i) { hex[2*i] = hx[p[i] >> 4]; hex[2*i+1] = hx[p[i] & 15]; }
        hex[2*show] = 0;
        n = snprintf(line, sizeof(line), "%s\n", hex);
        if (n > 0) write(2, line, (unsigned int)n);
    } else {
        write(2, "(none)\n", 7);
    }
    return rc;
}

int MP_CFG_Set(unsigned int handle, unsigned int key, const void *value)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[320];
    int n = snprintf(line, sizeof(line),
        "A2TRACE MP_CFG_Set enter tid=%u handle=0x%08x key=0x%08x value=%p caller=0x%08x\n",
        lab_gettid(), handle, key, value, caller);
    if (n > 0) write(2, line, (unsigned int)n);
    if (value) {
        static const char hx[] = "0123456789abcdef";
        char hex[129];
        const uint8 *p = (const uint8 *)value;
        for (uint32 i = 0; i < 64; ++i) { hex[2*i] = hx[p[i] >> 4]; hex[2*i+1] = hx[p[i] & 15]; }
        hex[128] = 0;
        n = snprintf(line, sizeof(line), "A2TRACE MP_CFG_Set value64=%s\n", hex);
        if (n > 0) write(2, line, (unsigned int)n);
    }
    if (!lab_mwopenrpc_base) {
        n = snprintf(line, sizeof(line), "A2TRACE MP_CFG_Set stub key=0x%08x rc=0\n", key);
        if (n > 0) write(2, line, (unsigned int)n);
        return 0;
    }
    typedef int (*fn_t)(unsigned int, unsigned int, const void *);
    fn_t real = (fn_t)(unsigned long)(lab_mwopenrpc_base + 0x349d0U);
    int rc = real(handle, key, value);
    n = snprintf(line, sizeof(line),
        "A2TRACE MP_CFG_Set exit tid=%u key=0x%08x rc=%d\n", lab_gettid(), key, rc);
    if (n > 0) write(2, line, (unsigned int)n);
    return rc;
}

static void lab_log_vlan_got(void)
{
    if (!lab_mwopenrpc_base) return;
    uint32 gp = lab_mwopenrpc_base + 0x0bca10U;
    volatile uint32 *slot_flag = (volatile uint32 *)(unsigned long)(gp - 32676U);
    volatile uint32 *slot_get = (volatile uint32 *)(unsigned long)(gp - 32264U);
    volatile uint32 *slot_set = (volatile uint32 *)(unsigned long)(gp - 30080U);
    volatile uint32 *slot_query = (volatile uint32 *)(unsigned long)(gp - 29472U);
    volatile uint32 *slot_init = (volatile uint32 *)(unsigned long)(gp - 32648U);
    volatile uint32 *slot_validate = (volatile uint32 *)(unsigned long)(gp - 31432U);
    volatile uint32 *slot_name = (volatile uint32 *)(unsigned long)(gp - 31976U);
    volatile uint32 *slot_vlan_apply = (volatile uint32 *)(unsigned long)(gp - 30728U);
    uint32 global_ptr = *slot_flag;
    uint32 flag_value = 0xffffffffU;
    if (global_ptr >= lab_mwopenrpc_base && global_ptr < lab_mwopenrpc_base + 0x0c0000U)
        flag_value = *(volatile uint32 *)(unsigned long)global_ptr;
    char line[320];
    int n = snprintf(line, sizeof(line),
        "A2TRACE vlan_got gp=0x%08x flag_slot=0x%08x flag_ptr=0x%08x flag_val=0x%08x CFG_Get=0x%08x CFG_Set=0x%08x query=0x%08x init=0x%08x validate=0x%08x namefn=0x%08x vlanfn=0x%08x\n",
        gp, (uint32)(unsigned long)slot_flag, global_ptr, flag_value,
        *slot_get, *slot_set, *slot_query, *slot_init, *slot_validate,
        *slot_name, *slot_vlan_apply);
    if (n > 0) write(2, line, (unsigned int)n);
}

int IF_VlanInit(unsigned int handle)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    lab_log_vlan_got();
    char line[192];
    int n=snprintf(line,sizeof(line),"A2TRACE IF_VlanInit enter handle=0x%08x caller=0x%08x\n",handle,caller);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base){*__errno_location()=38;return -1;}
    lab_onearg_fn real=(lab_onearg_fn)(unsigned long)(lab_mwopenrpc_base+0x62170U);
    int rc=real(handle);
    n=snprintf(line,sizeof(line),"A2TRACE IF_VlanInit exit handle=0x%08x rc=%d\n",handle,rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}

int IF_InitInterface(unsigned int handle)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[192];
    int n=snprintf(line,sizeof(line),"A2TRACE IF_InitInterface enter handle=0x%08x caller=0x%08x\n",handle,caller);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base) {
        n=snprintf(line,sizeof(line),"A2TRACE IF_InitInterface stub handle=0x%08x rc=0\n",handle);
        if(n>0)write(2,line,(unsigned int)n);
        return 0;
    }
    lab_onearg_fn real=(lab_onearg_fn)(unsigned long)(lab_mwopenrpc_base+0x5a7c0U);
    int rc=real(handle);
    n=snprintf(line,sizeof(line),"A2TRACE IF_InitInterface exit handle=0x%08x rc=%d\n",handle,rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}

int IF_DeleteInterface(unsigned int handle)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[192];
    int n=snprintf(line,sizeof(line),"A2TRACE IF_DeleteInterface enter handle=0x%08x caller=0x%08x\n",handle,caller);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base) {
        n=snprintf(line,sizeof(line),"A2TRACE IF_DeleteInterface stub handle=0x%08x rc=0\n",handle);
        if(n>0)write(2,line,(unsigned int)n);
        return 0;
    }
    lab_onearg_fn real=(lab_onearg_fn)(unsigned long)(lab_mwopenrpc_base+0x5ff70U);
    int rc=real(handle);
    n=snprintf(line,sizeof(line),"A2TRACE IF_DeleteInterface exit handle=0x%08x rc=%d\n",handle,rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}



typedef int (*lab_cfg_get_fn)(unsigned int, unsigned int, void *, unsigned int);
typedef int (*lab_cfg_set_fn)(unsigned int, unsigned int, const void *);

static void lab_install_cfg_hooks(void)
{
    if (!lab_mwopenrpc_base || lab_cfg_got_hooked) return;
    /* IF_VlanInit entry builds gp = lib_base + 0xB2A10. */
    volatile uint32 *got_get = (volatile uint32 *)(unsigned long)(lab_mwopenrpc_base + 0x0aac08U);
    volatile uint32 *got_set = (volatile uint32 *)(unsigned long)(lab_mwopenrpc_base + 0x0ab490U);
    uint32 old_get = *got_get;
    uint32 old_set = *got_set;
    char line[256];
    int n = snprintf(line, sizeof(line),
        "A2TRACE cfg_got base=0x%08x get_slot=0x%08x old_get=0x%08x set_slot=0x%08x old_set=0x%08x expected_get=0x%08x expected_set=0x%08x\n",
        lab_mwopenrpc_base, (uint32)(unsigned long)got_get, old_get,
        (uint32)(unsigned long)got_set, old_set,
        lab_mwopenrpc_base + 0x26f40U, lab_mwopenrpc_base + 0x28214U);
    if (n > 0) write(2, line, (unsigned int)n);
    uint32 real_get = lab_mwopenrpc_base + 0x26f40U;
    uint32 real_set = lab_mwopenrpc_base + 0x28214U;
    if ((old_get == real_get || old_get == 0x26f40U) &&
        (old_set == real_set || old_set == 0x28214U)) {
        *got_get = (uint32)(unsigned long)&CFG_Get;
        *got_set = (uint32)(unsigned long)&CFG_Set_Commit;
        lab_cfg_got_hooked = 1;
        n = snprintf(line, sizeof(line),
            "A2TRACE cfg_got_patched get=0x%08x set=0x%08x\n",
            *got_get, *got_set);
        if (n > 0) write(2, line, (unsigned int)n);
    } else {
        write(2, "A2TRACE cfg_got_not_patched unexpected_originals\n", 49);
    }
}

int CFG_Get(unsigned int handle, unsigned int key, void *buffer, unsigned int capacity)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[256];
    int n=snprintf(line,sizeof(line),
        "A2TRACE CFG_Get enter handle=0x%08x key=0x%08x capacity=%u buffer=%p caller=0x%08x\n",
        handle,key,capacity,buffer,caller);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base){
        if(buffer && capacity) memset(buffer,0,capacity);
        n=snprintf(line,sizeof(line),"A2TRACE CFG_Get stub key=0x%08x capacity=%u rc=0\n",key,capacity);
        if(n>0)write(2,line,(unsigned int)n);
        return 0;
    }
    lab_cfg_get_fn real=(lab_cfg_get_fn)(unsigned long)(lab_mwopenrpc_base+0x26f40U);
    int rc=real(handle,key,buffer,capacity);
    n=snprintf(line,sizeof(line),"A2TRACE CFG_Get exit key=0x%08x rc=%d\n",key,rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}

int CFG_Set_Commit(unsigned int handle, unsigned int key, const void *value)
{
    uint32 caller; __asm__ volatile("move %0,$31" : "=r"(caller));
    char line[256];
    int n=snprintf(line,sizeof(line),
        "A2TRACE CFG_Set_Commit enter handle=0x%08x key=0x%08x value=%p caller=0x%08x\n",
        handle,key,value,caller);
    if(n>0)write(2,line,(unsigned int)n);
    if(!lab_mwopenrpc_base){
        n=snprintf(line,sizeof(line),"A2TRACE CFG_Set_Commit stub key=0x%08x rc=0\n",key);
        if(n>0)write(2,line,(unsigned int)n);
        return 0;
    }
    lab_cfg_set_fn real=(lab_cfg_set_fn)(unsigned long)(lab_mwopenrpc_base+0x28214U);
    int rc=real(handle,key,value);
    n=snprintf(line,sizeof(line),"A2TRACE CFG_Set_Commit exit key=0x%08x rc=%d\n",key,rc);
    if(n>0)write(2,line,(unsigned int)n);
    return rc;
}

