"""Pure-stdlib RFC 1035 UDP DNS query client to inspect live A/AAAA records and exact TTL."""
from __future__ import annotations

import os
import socket
import struct
import time
from typing import Any

QTYPE_A = 1
QTYPE_AAAA = 28


def _encode_qname(name: str) -> bytes:
    parts = [p.encode("ascii") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _read_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_offset = offset
    seen: set[int] = set()
    while offset < len(buf):
        if offset in seen:
            break
        seen.add(offset)
        length = buf[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                end_offset = offset + 2
            jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(buf[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), end_offset


def build_dns_query(host: str, qtype: int = QTYPE_A, txid: int | None = None) -> tuple[int, bytes]:
    tid = txid if txid is not None else int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # RD=1, QDCOUNT=1
    question = _encode_qname(host) + struct.pack("!HH", qtype, 1)  # IN
    return tid, header + question


def parse_dns_response(buf: bytes, expected_txid: int) -> dict[str, Any]:
    if len(buf) < 12:
        return {"ok": False, "error": "short_packet", "records": []}
    tid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", buf[:12])
    if tid != expected_txid:
        return {"ok": False, "error": "txid_mismatch", "records": []}
    rcode = flags & 0x0F
    if rcode != 0:
        return {"ok": False, "error": f"rcode_{rcode}", "records": []}

    off = 12
    for _ in range(qdcount):
        _, off = _read_name(buf, off)
        off += 4

    records: list[dict[str, Any]] = []
    for _ in range(ancount):
        if off >= len(buf):
            break
        name, off = _read_name(buf, off)
        if off + 10 > len(buf):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[off : off + 10])
        off += 10
        rdata = buf[off : off + rdlen]
        off += rdlen
        if rclass != 1:
            continue
        if rtype == QTYPE_A and len(rdata) == 4:
            records.append({"type": "A", "name": name, "ip": socket.inet_ntop(socket.AF_INET, rdata), "ttl": ttl})
        elif rtype == QTYPE_AAAA and len(rdata) == 16:
            records.append({"type": "AAAA", "name": name, "ip": socket.inet_ntop(socket.AF_INET6, rdata), "ttl": ttl})
    return {"ok": True, "records": records}


def query_dns_ttl(
    host: str,
    resolver: str = "1.1.1.1",
    qtype: int = QTYPE_A,
    timeout: float = 2.5,
    bind_ip: str | None = None,
) -> dict[str, Any]:
    tid, pkt = build_dns_query(host, qtype=qtype)
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    started = time.perf_counter()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        if bind_ip:
            sock.bind((bind_ip, 0))
        try:
            sock.sendto(pkt, (resolver, 53))
            resp, _ = sock.recvfrom(4096)
        except OSError as exc:
            return {
                "ok": False,
                "resolver": resolver,
                "rtt_ms": round((time.perf_counter() - started) * 1000, 1),
                "error": exc.__class__.__name__,
                "records": [],
                "min_ttl": None,
            }
    rtt_ms = round((time.perf_counter() - started) * 1000, 1)
    parsed = parse_dns_response(resp, tid)
    ttls = [r["ttl"] for r in parsed["records"]]
    return {
        "ok": parsed["ok"] and len(parsed["records"]) > 0,
        "resolver": resolver,
        "rtt_ms": rtt_ms,
        "error": parsed.get("error") if not parsed["ok"] else (None if parsed["records"] else "no_records"),
        "records": parsed["records"],
        "min_ttl": min(ttls) if ttls else None,
    }


def is_ip_literal(value: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, value)
            return True
        except OSError:
            continue
    return False
