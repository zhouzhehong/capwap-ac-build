# Run 51 build record

Date: 2026-12-09

This commit triggers the MIPS build after adding the Run 51 repair patch.

Baseline source archive: openCAPWAP-master-source.zip from Run 50
Baseline SHA-256: cc2b9b7947f956dd9aa57df508e2a4459d58a1f078dbae626ae37bd56074c62b

Run 51 patch transport:
- tools/a200g-run51-join-radioid-ownership.patch.gz.b64
- decoded patch SHA-256: 85660480b8e46e7ad9682de4a81ec9d78e620dca7f2834fb8ca4d55fa6072bed
- base64 transport SHA-256: b02dafca8b9d599d929d0e814cb52d9d90fe838fbcef89728841d9d27599667b

Repair scope:
- Accept zero-based A200G CAPWAP Radio IDs 0 through WTP_RADIO_MAX-1 consistently in Join and Configure.
- Transfer Join parser-owned strings and vendor-info allocations to the WTP manager so parser cleanup cannot free manager-owned pointers.
- Stage Join allocations before committing session state.
- Add source-derived Radio ID and ASan/UBSan Join ownership regression tests.

Safety/validation boundary:
- Run 50 remains a failed, rolled-back field candidate.
- This commit is only a source/build candidate. A successful MIPS CI run is not proof of successful real-AP Join, Configure, Change State, Run, WLAN retention, DHCP/Internet, cold-boot reconnect, or resolution of the historical allocator crash.
- Do not deploy the Type 65009 WLAN push to a physical AP until the Guest VAP slot behavior is reviewed and explicitly accepted.
- No AP firmware, management IP, bridge, gateway, persistent CMO OID 0, or cm save operation is part of this patch.
