# A200G Run136: F1 NeighborDead timer and F2 AP rediscovery backoff

## F1 — fixed in the Run136 patch

The Run135 field observation showed that a WTP session could enter `CW_ENTER_RUN` and then remain allocated indefinitely if the AP sent no further control request. The AC had cancelled the Configure/Change-State pending timer in `ACEnterDataCheck()`, while the code that should start `gCWNeighborDeadInterval` was commented out. `ACEnterRun()` only restarted the timer when a later AP-originated Run-state request arrived. A silent AP therefore had no live critical timer to expire.

Run136 arms `CWStartNeighborDeadTimer(WTPIndex)` after the Change State Event Response is sent successfully and before publishing `CW_ENTER_RUN`. This is the common Run transition used after both the initial Discovery path and same-MAC rediscovery; it does not special-case or mutate the L2 peer key. Subsequent valid AP control requests continue to restart the same timer.

Expected field evidence:

- `initial NeighborDead timer armed (70s) after Change State Event Response`
- A silent AP causes `critical timer expired` and worker-owned slot teardown.
- A later Discovery from the same MAC receives a Discovery Response and can Join a fresh slot without an AC process restart.

## F2 — measured, not silently claimed fixed

Run135 observed AP-originated Discovery retry intervals growing from seconds to minutes. Discovery is AP initiated; the AC cannot force an AP to transmit a Discovery Request over CAPWAP while that AP is silent.

The existing `A200GBootstrap` helper is not yet safe as a dual-same-IP recovery controller:

- Its target selector and active-Run guard are IPv4-address based, while the two A200G units share `192.168.122.1`.
- `A200GRunTelnetBootstrap()` deliberately skips `cm set_val 254 acinfo` when the runtime value already matches the configured AC. The field observation says rewriting that same runtime value can trigger a new Discovery attempt.
- Automatically forcing the write without MAC-specific L2 selection could operate on whichever AP currently owns the shared neighbor entry, rather than the intended AP.

Therefore Run136 does not add an unconditional same-value `acinfo` rewrite. That would risk touching the wrong AP and creating a reset/re-Join loop. A safe F2 implementation must first make the Telnet recovery target peer-specific using `(ifindex, VLAN_ID, AP_MAC)`, resolve the shared management IP to that MAC for the Telnet transaction, retain the existing active-session/Echo guards, use only runtime OID 254, and never call `cm save` or write OID 0. It must then verify readback and observe a fresh Discovery from the same MAC.

F2 field acceptance remains open: after a dropped session, each AP must autonomously return without manual `acinfo` writes, and the AC must not trigger the other AP when both share the management IP.
