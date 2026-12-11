/*
 * QEMU-only compatibility interposer for the vendor-specific Netlink
 * protocol 27 used by the archived A200G firmware.
 *
 * It remaps AF_NETLINK/SOCK_RAW protocol 27 to NETLINK_ROUTE (0) as a
 * QEMU transport capability probe; this is NOT a semantic substitute.
 * The shim is intended for isolated, host-only firmware emulation.
 * This does NOT emulate the vendor kernel service: a separate userspace
 * responder is still required. Never install this on a physical AP.
 */
typedef long slong;

extern int *__errno_location(void);

int socket(int domain, int type, int protocol)
{
    register slong v0 __asm__("$2") = 4183; /* MIPS O32 __NR_socket */
    register slong a0 __asm__("$4") = domain;
    register slong a1 __asm__("$5") = type;
    register slong a2 __asm__("$6") = protocol;
    register slong a3 __asm__("$7");

    if (domain == 16 /* AF_NETLINK */ && protocol == 27)
        a2 = 0; /* NETLINK_ROUTE: probe only, not vendor protocol emulation */

    __asm__ volatile(
        "syscall"
        : "+r"(v0), "=r"(a3)
        : "r"(a0), "r"(a1), "r"(a2)
        : "memory");

    if (a3 != 0) {
        *__errno_location() = (int)v0;
        return -1;
    }
    return (int)v0;
}


/*
 * QEMU-only response for the firmware's private SOL_NETLINK option probe.
 * The vendor kernel implements optname 64; stock host kernels do not.
 * This synthetic 8-byte zero reply is for startup-path exploration only,
 * not evidence of an actual driver response or AP configuration.
 */
int getsockopt(int fd, int level, int optname, void *optval, unsigned int *optlen)
{
    if (level == 270 && optname == 64) {
        unsigned int n;
        unsigned char *p = (unsigned char *)optval;
        if (optval == 0 || optlen == 0) {
            *__errno_location() = 14; /* EFAULT */
            return -1;
        }
        n = *optlen;
        if (n < 8) {
            *__errno_location() = 22; /* EINVAL */
            return -1;
        }
        for (unsigned int i = 0; i < 8; ++i)
            p[i] = 0;
        *optlen = 8;
        return 0;
    }

    /* MIPS O32 __NR_getsockopt = 4173; argument 5 is passed at sp+16. */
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
