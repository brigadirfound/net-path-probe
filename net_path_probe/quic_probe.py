"""Pure-stdlib RFC 9000 QUIC Version Negotiation UDP probe.

Sends a 1200-byte QUIC Long Header packet with a greased unknown version (0x1a2a3a4a).
Per RFC 9000 Section 6 & 14.1, any compliant QUIC/HTTP3/Hysteria2 endpoint MUST immediately
reply with a Version Negotiation packet (Version == 0x00000000) listing supported versions,
requiring zero cryptographic libraries and giving an exact UDP round-trip latency measurement.
"""
from __future__ import annotations

import os
import socket
import struct
import time
from typing import Any

GREASE_VERSION = 0x1A2A3A4A

KNOWN_QUIC_VERSIONS = {
    0x00000001: "QUICv1",
    0x6B3343CF: "QUICv2",
    0xFF00001D: "draft-29",
    0xFF000020: "draft-32",
    0x51303433: "Q043",
    0x51303436: "Q046",
    0x51303530: "Q050",
}


def build_quic_vn_probe(dcid: bytes | None = None, scid: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    d = dcid if dcid is not None else os.urandom(8)
    s = scid if scid is not None else os.urandom(8)
    header = (
        bytes([0xC3])  # Long Header (1), Fixed Bit (1), Initial type (00)
        + struct.pack("!I", GREASE_VERSION)
        + bytes([len(d)])
        + d
        + bytes([len(s)])
        + s
        + b"\x00\x00"  # token_len=0, payload_len placeholder
    )
    if len(header) < 1200:
        header += b"\x00" * (1200 - len(header))
    return header, d, s


def parse_quic_vn_response(data: bytes, expected_dcid: bytes, expected_scid: bytes) -> dict[str, Any]:
    if len(data) < 7:
        return {"quic_vn": False, "versions": [], "raw_len": len(data)}
    first = data[0]
    if (first & 0x80) == 0:
        return {"quic_vn": False, "versions": [], "raw_len": len(data)}
    version = struct.unpack("!I", data[1:5])[0]
    if version != 0:
        return {"quic_vn": False, "version_hex": f"0x{version:08x}", "versions": [], "raw_len": len(data)}

    off = 5
    dcid_len = data[off]
    off += 1
    if off + dcid_len >= len(data):
        return {"quic_vn": False, "versions": [], "raw_len": len(data)}
    resp_dcid = data[off : off + dcid_len]
    off += dcid_len

    scid_len = data[off]
    off += 1
    if off + scid_len > len(data):
        return {"quic_vn": False, "versions": [], "raw_len": len(data)}
    resp_scid = data[off : off + scid_len]
    off += scid_len

    versions: list[str] = []
    while off + 4 <= len(data):
        v = struct.unpack("!I", data[off : off + 4])[0]
        off += 4
        # Ignore greased versions (0x?a?a?a?a)
        if (v & 0x0F0F0F0F) == 0x0A0A0A0A:
            continue
        versions.append(KNOWN_QUIC_VERSIONS.get(v, f"0x{v:08x}"))

    # Per RFC 9000 §17.2.1, server reflects client's SCID into VN's DCID and client's DCID into VN's SCID
    cids_match = (resp_dcid == expected_scid and resp_scid == expected_dcid)
    return {
        "quic_vn": True,
        "cids_match": cids_match,
        "versions": versions,
        "raw_len": len(data),
    }


def probe_quic_udp(
    ip: str,
    port: int = 443,
    count: int = 3,
    timeout: float = 2.0,
    bind_ip: str | None = None,
) -> dict[str, Any]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    rtts: list[float] = []
    versions: list[str] = []
    quic_vn_count = 0
    errors: list[str] = []

    for _ in range(max(1, count)):
        pkt, dcid, scid = build_quic_vn_probe()
        started = time.perf_counter()
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            if bind_ip:
                sock.bind((bind_ip, 0))
            try:
                sock.sendto(pkt, (ip, port))
                data, _ = sock.recvfrom(4096)
                rtt_ms = round((time.perf_counter() - started) * 1000, 1)
                rtts.append(rtt_ms)
                parsed = parse_quic_vn_response(data, dcid, scid)
                if parsed["quic_vn"]:
                    quic_vn_count += 1
                    for v in parsed["versions"]:
                        if v not in versions:
                            versions.append(v)
            except OSError as exc:
                errors.append(exc.__class__.__name__)

    received = len(rtts)
    loss_pct = round((count - received) * 100.0 / count, 1) if count else 100.0
    return {
        "ok": received > 0,
        "port": port,
        "sent": count,
        "received": received,
        "loss_pct": loss_pct,
        "min_ms": min(rtts) if rtts else None,
        "avg_ms": round(sum(rtts) / received, 1) if rtts else None,
        "max_ms": max(rtts) if rtts else None,
        "quic_vn": quic_vn_count > 0,
        "versions": versions,
        "error": errors[-1] if received == 0 and errors else None,
    }
