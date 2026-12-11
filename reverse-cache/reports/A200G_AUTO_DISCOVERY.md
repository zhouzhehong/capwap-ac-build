# H3C A200G automatic CAPWAP discovery (no management-IP change)

## Target behavior

Keep the A200G management address (`192.168.122.1/24`) unchanged. At cold boot,
the WTP sends CAPWAP Discovery without knowing the AC's unicast address. The AC
receives that request, advertises the control address selected from the route to
the WTP source address (expected `192.168.122.2` on the CAPWAP segment), and the
WTP continues with Join / Configure / Change State / Run.

The AP's client traffic remains locally bridged; this is only the CAPWAP control
plane.

## Original-firmware findings

Static analysis of the supplied `A200GV100R005` firmware established:

- `CWWTPEnterDiscovery` calls `CAPWAP_getACinfo(&gCWACCount, &g_ipList)`.
- It copies the resulting list into the active Discovery candidate list and
  retries reading it when the returned count is zero.
- `CAPWAP_getACinfo` reads CMO OID `0x27052000` (`acinfo`), parses a semicolon
  separated count followed by up to eight address strings, and copies each
  address into a 16-byte slot. `1;255.255.255.255;` fits this parser.
- The factory `config.wtp` template explicitly documents the limited-broadcast
  address `255.255.255.255` as a supported AC Discovery address.
- The WTP's Discovery socket initialization sets `SOL_SOCKET / SO_BROADCAST`
  to integer `1` (MIPS Linux values: level `0xffff`, option `0x20`). Thus its
  UDP socket is explicitly allowed to send limited-broadcast Discovery.
- The A200G firmware keeps `192.168.122.1` as its local management address;
  the Discovery candidate list is separate from that interface address.

Static-analysis scope: the firmware binaries were disassembled; this is not a
claim that the modified CMO value has already been exercised on the physical AP.

## H100 original-AC comparison (static reverse engineering)

The supplied H100 `bin/AC` was inspected as an original reference, not copied
into this project. Its ELF is 32-bit big-endian MIPS32r2/O32 and it dynamically
requires `libssl.so.1.0.0`, `libcrypto.so.1.0.0`, `libmwopenrpc.so`, and the
matching uClibc runtime. The target MT7628 board runs little-endian MIPS, so the
H100 executable is not a drop-in binary for this AC.

The H100 AC's strings and imported socket functions show the expected server
model: it binds/listens, waits for a WTP Discovery Request, then sends the
Discovery Response. It does not actively scan the LAN to wake a silent WTP.
Its configuration also carries AC multicast-group settings, but the simpler
A200G path uses the WTP's own documented limited-broadcast candidate and does
not need multicast membership. We therefore port the protocol behavior—receive
Discovery, select a reachable control address, answer with Type 10—rather than
copying the H100 binary or its platform-specific libraries.

Reverse-engineering scope for H100: ELF metadata, dynamic dependencies,
imports, strings, and existing static audit notes. The original H100 AC was not
executed under its original runtime in this Linux environment; no claim of
runtime compatibility is made.

## AC-side requirements

The AC must:

1. Listen on UDP/5246 on a wildcard IPv4 socket (`0.0.0.0:5246`). The current
   `CWNetworkInitSocketServerMultiHomed()` creates this listener, in addition
   to per-interface and directed-broadcast listeners.
2. Receive Discovery from `255.255.255.255:5246`.
3. Determine the local address used to reach the AP's unicast source address.
   `CWACSelectIPv4ForPeer()` does this with UDP `connect()` + `getsockname()`;
   it must not advertise the unrelated management address.
4. Put that address in Discovery Type 10. The AP then uses it for unicast Join
   and later control messages.

`config.ac` therefore leaves `AC_CONTROL_IPV4` unset (automatic peer-route
selection) and uses the AC name `A200G-AC`. No multicast group is required for
the limited-broadcast method.

## One-time AP provisioning of the Discovery candidate

The AP's current persistent `acinfo` value points at the obsolete unicast
`172.21.69.88` or the AC unicast address. For address-independent Discovery,
set the existing persistent CMO to the limited-broadcast candidate:

```sh
cm set_val 0 acinfo "1;255.255.255.255;"
cm save
```

This does **not** change the AP management IP, netmask, bridge, DHCP gateway,
or client forwarding. It changes only the WTP's list of AC Discovery
candidates. The saved startup record should contain:

```text
acinfo=1;255.255.255.255;
```

The A200G's `cm get_val` may report a read error for this CMO even though
`cm set_val` works; verify the saved startup record/hash rather than treating
that read error as proof that the write failed.

This is a one-time bootstrap configuration. Once saved, the WTP's original
Discovery state machine reads it at startup; it should not need a manual WTP
restart or a changed management address.

## Host Linux broadcast-replay test

The host build must use the real multi-interface listener, not the isolated
loopback-only simulator. From the source directory:

```sh
make clean
make AC CC=gcc \
  CPPFLAGS='-DCW_AC_ONLY_BUILD -DCW_AC_NO_TAP' \
  CFLAGS='-g -O0 -fsanitize=address -fno-omit-frame-pointer' \
  LDFLAGS='-lssl -lcrypto -lpthread -ldl -D_REENTRANT -fsanitize=address' -j2
./AC "$PWD"
python3 tests/replay_a200g_pcap.py --broadcast-discovery --bind 0.0.0.0 \
  --expect-type10 <AC-host-interface-IPv4>
```

The replay sends the captured A200G Discovery payload to `255.255.255.255`,
checks that the AC receives it on its wildcard listener, verifies the Type 10
address, and then sends captured Join / Configure / Change State requests to
that selected unicast address. The Echo request is synthetic. This is an AC
host-network test; it is not a substitute for the target MIPS build or AP test.

## Current Linux verification result

The candidate was built with GCC and AddressSanitizer using the real
multi-homed AC listener (not `CW_AC_SIM_SINGLE_SOCKET`). An actual UDP limited
broadcast packet was sent to `255.255.255.255:5246`; the AC received the
captured A200G Discovery Request, returned a 99-byte Discovery Response, and
advertised the receiving host's CAPWAP interface address in Type 10. The
replayer then switched to that unicast address and completed Join (120-byte
response), Configure, five Change State Event request/response exchanges, and
an Echo exchange. The scripted result was 10/10 expected responses.

This is a Linux host network test with a simulated WTP UDP endpoint. It proves
the AC's broadcast receive and response path on the host; it does not exercise
the physical A200G firmware's persistent CMO loading or cold-boot Discovery.
The target MIPS cross-build and physical AP test remain mandatory.

## Verification sequence required on the real board

1. Keep production AC and its init script untouched. Start the candidate AC in
   an isolated staging directory and verify its process, UDP/5246 listener, and
   non-empty startup log.
2. On the AP, save the `acinfo` candidate above and verify the startup record.
3. Capture on both AP and AC interfaces. Confirm the AP sends an IPv4 limited
   broadcast UDP/5246 Discovery Request after `mainproc` starts.
4. Confirm the AC returns Discovery Response to the AP's source IP and that
   Type 10 advertises `192.168.122.2` (not `192.168.5.84`).
5. Confirm unicast Join, Configure, Change State Event, and Echo reach Run State.
6. Power-cycle AP and AC in both orders and confirm automatic recovery without
   changing `192.168.122.1`.

The Linux broadcast replay test verifies AC-side receive/respond behavior, not
A200G's cold-boot behavior. Only the physical AP power-cycle test can mark the
end-to-end feature complete.