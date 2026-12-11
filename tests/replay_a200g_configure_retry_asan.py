#!/usr/bin/env python3
"""ASan replay of genuine A200G control messages, Type 65009 retries and same-IP re-Join."""
from __future__ import annotations

import argparse
import hashlib
import json
import ipaddress
import pathlib
import socket
import struct
import subprocess
import time
import os
import signal
import sys

EXPECTED = {1: 2, 3: 4, 5: 6, 11: 12}


def _checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def write_type7_capture(outdir: pathlib.Path, initial: list[bytes], retry: list[bytes], ap_port: int):
    """Save exact AC UDP payload bytes plus a synthetic Ethernet/IP/UDP PCAP envelope."""
    outdir.mkdir(parents=True, exist_ok=True)
    pcap = bytearray(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    manifest = {
        "description": "Exact UDP payload bytes emitted by the AC; Ethernet/IP/UDP headers in PCAP are synthetic lab wrappers.",
        "direction": "AC-to-synthetic-AP",
        "source_ipv4": "192.0.2.1",
        "destination_ipv4": "192.0.2.2",
        "source_udp_port": 5246,
        "destination_udp_port": ap_port,
        "pcap_linktype": "Ethernet",
        "groups": [],
    }
    ordinal = 0
    for group_name, packets in (("initial", initial), ("retransmission", retry)):
        group = {"name": group_name, "datagrams": []}
        for packet in packets:
            ordinal += 1
            name = f"type65009_{group_name}_{len(group['datagrams']) + 1:02d}.bin"
            (outdir / name).write_bytes(packet)
            src = ipaddress.IPv4Address("192.0.2.1").packed
            dst = ipaddress.IPv4Address("192.0.2.2").packed
            udp = struct.pack("!HHHH", 5246, ap_port, 8 + len(packet), 0) + packet
            ip0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), ordinal, 0x4000, 64, 17, 0, src, dst)
            iphdr = ip0[:10] + struct.pack("!H", _checksum(ip0)) + ip0[12:]
            eth = bytes.fromhex("0200000000020200000000010800")
            frame = eth + iphdr + udp
            now = time.time()
            sec = int(now)
            usec = int((now - sec) * 1_000_000)
            pcap.extend(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            pcap.extend(frame)
            group["datagrams"].append({"file": name, "length": len(packet), "sha256": hashlib.sha256(packet).hexdigest(), "pcap_record": ordinal})
        manifest["groups"].append(group)
    (outdir / "type65009_ac_to_ap.pcap").write_bytes(pcap)
    manifest["pcap_sha256"] = hashlib.sha256(pcap).hexdigest()
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\\n")
    print(f"CAPTURE_SAVED: {outdir} datagrams={ordinal} pcap_bytes={len(pcap)} sha256={manifest['pcap_sha256']}", flush=True)


def read_requests(path: pathlib.Path):
    raw = path.read_bytes()
    if raw[:4] != bytes.fromhex("d4c3b2a1"):
        raise ValueError("fixture must be little-endian classic pcap")
    offset = 24
    first = {}
    while offset + 16 <= len(raw):
        _sec, _usec, caplen, _orig = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        frame = raw[offset:offset + caplen]
        offset += caplen
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        if len(ip) < ihl + 8 or ip[9] != 17:
            continue
        udp = ip[ihl:]
        sport, dport, ulen, _csum = struct.unpack_from("!HHHH", udp)
        payload = udp[8:ulen]
        if dport == 5246 and len(payload) >= 16:
            msg_type = payload[11]
            if msg_type in EXPECTED and msg_type not in first:
                first[msg_type] = (sport, payload)
    missing = set(EXPECTED) - set(first)
    if missing:
        raise ValueError(f"fixture missing required request types: {sorted(missing)}")
    return {t: first[t][1] for t in EXPECTED}


def message_type(packet: bytes):
    return packet[11] if len(packet) >= 12 else None


def wait_type(sock, expected_type, timeout, label, async_packets):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            packet, peer = sock.recvfrom(65535)
        except socket.timeout:
            break
        got = message_type(packet)
        if got == expected_type:
            print(f"PASS {label}: Type {got}, {len(packet)} bytes, peer={peer}", flush=True)
            return packet
        if got == 7:
            async_packets.append(packet)
            print(f"ASYNC Type 7: {len(packet)} bytes while waiting for Type {expected_type}", flush=True)
        else:
            print(f"IGNORED Type {got}: {len(packet)} bytes while waiting for Type {expected_type}", flush=True)
    raise TimeoutError(f"{label}: timed out waiting for CAPWAP Type {expected_type}")


def collect_type7(sock, duration, initial=None):
    # CAPWAP fragments after the first one carry a fragment header, not a
    # repeated Control Message Type field.  In this source tree those
    # continuation datagrams have byte[11] == 0.  Group them with the most
    # recently observed Type 7 first fragment while the burst is contiguous.
    packets = list(initial or [])
    burst_active = any(message_type(p) == 7 for p in packets)
    last_fragment_at = time.monotonic() if burst_active else 0.0
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            packet, peer = sock.recvfrom(65535)
        except socket.timeout:
            break
        got = message_type(packet)
        now = time.monotonic()
        if got == 7:
            packets.append(packet)
            burst_active = True
            last_fragment_at = now
            print(
                f"CAPTURE Type 7 first fragment len={len(packet)} "
                f"head={packet[:20].hex()} peer={peer}",
                flush=True,
            )
        elif (
            burst_active
            and got == 0
            and len(packet) >= 1024
            and now - last_fragment_at <= 0.5
        ):
            packets.append(packet)
            last_fragment_at = now
            print(
                f"CAPTURE Type 7 continuation fragment len={len(packet)} "
                f"header_type={got} head={packet[:20].hex()} peer={peer}",
                flush=True,
            )
        else:
            burst_active = False
            print(f"OTHER Type {got} len={len(packet)} while collecting Type 7", flush=True)
    return packets


def replay_session(sock, requests, session_name, async_packets):
    sock.settimeout(4)
    target = ("127.0.0.1", 5246)
    for request_type in (1, 3, 5, 11):
        payload = requests[request_type]
        sock.sendto(payload, target)
        wait_type(sock, EXPECTED[request_type], 5, f"{session_name} request {request_type}", async_packets)
        time.sleep(0.2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ac", required=True, type=pathlib.Path)
    ap.add_argument("--workdir", required=True, type=pathlib.Path)
    ap.add_argument("--pcap", required=True, type=pathlib.Path)
    ap.add_argument("--retry-wait", type=float, default=13.5)
    ap.add_argument("--capture-dir", type=pathlib.Path)
    args = ap.parse_args()

    requests = read_requests(args.pcap)
    proc = subprocess.Popen(
        [str(args.ac.resolve()), "--foreground", str(args.workdir.resolve())],
        cwd=str(args.workdir.resolve()),
        stdout=(args.workdir / "ac-stdout.log").open("wb"),
        stderr=subprocess.STDOUT,
        env={
            **os.environ,
            "CAPWAP_AC_LOCK_FILE": str(args.workdir / "ac.lock"),
            "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=0:strict_string_checks=1",
            "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
        },
    )
    sockets = []
    failure = None
    try:
        time.sleep(1.5)
        if proc.poll() is not None:
            raise RuntimeError(f"AC exited during startup with status {proc.returncode}")

        async_one = []
        first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        first.bind(("127.0.0.1", 0))
        sockets.append(first)
        print(f"FIRST synthetic WTP endpoint={first.getsockname()}", flush=True)
        replay_session(first, requests, "first", async_one)

        initial_type7 = collect_type7(first, 1.5, async_one)
        unique_initial = {hashlib.sha256(p).hexdigest(): p for p in initial_type7}
        initial_total = sum(len(p) for p in initial_type7)
        print(f"INITIAL Type7 fragment datagrams={len(initial_type7)} unique={len(unique_initial)} total_udp_bytes={initial_total}", flush=True)
        if len(unique_initial) < 4 or initial_total != 5303:
            raise RuntimeError("AC did not emit the expected four Type 7 Configure Update fragments")

        retry_packets = []
        print(f"WAITING {args.retry_wait:.1f}s for retained-fragment retransmission", flush=True)
        retry_packets = collect_type7(first, args.retry_wait)
        retry_total = sum(len(p) for p in retry_packets)
        print(f"RETRANSMISSION Type7 fragment datagrams={len(retry_packets)} total_udp_bytes={retry_total}", flush=True)
        if len(retry_packets) < 4 or retry_total != 5303:
            raise RuntimeError("Did not observe a complete Type 7 fragment retransmission within the test window")

        capture_dir = args.capture_dir or (args.workdir.parent / "type65009_capture")
        write_type7_capture(capture_dir, list(unique_initial.values()), retry_packets, first.getsockname()[1])

        # A second socket creates the same AP IPv4 with a different UDP port.
        second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        second.bind(("127.0.0.1", 0))
        sockets.append(second)
        if second.getsockname()[1] == first.getsockname()[1]:
            raise RuntimeError("synthetic WTP sockets unexpectedly reused a UDP source port")
        print(f"SECOND synthetic WTP endpoint={second.getsockname()}", flush=True)
        async_two = []
        replay_session(second, requests, "rejoin", async_two)

        second_type7 = collect_type7(second, 2.0, async_two)
        print(f"SECOND session Type7 datagrams={len(second_type7)}", flush=True)

        # The first session must close in its own worker after the new Join.
        # Log writes are asynchronous with respect to the UDP response, so wait
        # briefly for the owner-worker teardown markers before evaluating.
        log_path = args.workdir.parent / "ac.log"
        required_markers = (
            "closing superseded WTP",
            "Remove WTP on Interface",
            "Stop Retransmission",
        )
        deadline = time.monotonic() + 5.0
        log_text = ""
        while time.monotonic() < deadline:
            log_text = log_path.read_text(errors="replace") if log_path.exists() else ""
            if all(marker in log_text for marker in required_markers):
                break
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        missing = [marker for marker in required_markers if marker not in log_text]
        if missing:
            raise RuntimeError(
                "AC did not finish owner-worker superseded-session teardown; "
                f"missing log markers: {missing}"
            )
        if second_type7:
            raise RuntimeError(
                "same-AP re-Join incorrectly triggered a duplicate Type 65009 update"
            )
        print("PASS: same-IP/different-port Join signaled the old WTP owner worker", flush=True)
        print("PASS: old WTP teardown reached Remove WTP + Stop Retransmission while Type 65009 was pending", flush=True)
        print("PASS: process-wide peer gate suppressed a duplicate Type 65009 on re-Join", flush=True)
        if proc.poll() is not None:
            raise RuntimeError(f"AC exited unexpectedly during replay with status {proc.returncode}")

        print("PASS: genuine A200G Discovery/Join/Configure/Change-State replay completed twice", flush=True)
        print("PASS: Type 65009 first transmission emitted at least four fragments", flush=True)
        print("PASS: Type 65009 retransmission emitted at least four fragments without Type 8 ACK", flush=True)
        print("PASS: same-IP/different-port re-Join reached superseded-session cleanup", flush=True)
        print("SUMMARY: host ASan/UBSan replay scenario completed", flush=True)
        return 0
    except Exception as exc:
        failure = exc
        print(f"FAIL: {type(exc).__name__}: {exc}", flush=True)
        return 2
    finally:
        for s in sockets:
            s.close()
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        print(f"AC process exit status after cleanup: {proc.returncode}", flush=True)
        stdout_path = args.workdir / "ac-stdout.log"
        if stdout_path.exists():
            try:
                print("--- AC stdout/stderr tail ---", flush=True)
                print(stdout_path.read_text(errors="replace")[-12000:], flush=True)
            except Exception:
                pass
        if failure is not None:
            log_path = args.workdir.parent / "ac.log"
            if log_path.exists():
                print("--- AC application log tail ---", flush=True)
                print(log_path.read_text(errors="replace")[-20000:], flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
