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
