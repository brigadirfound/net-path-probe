"""ICMP ping, TCP+TLS inspection, Path MTU DF search, and deterministic path diagnosis."""
from __future__ import annotations

import datetime
import platform
import re
import socket
import ssl
import subprocess
import time
from typing import Any

from .dns_probe import QTYPE_A, is_ip_literal, query_dns_ttl
from .quic_probe import probe_quic_udp


def parse_ping_output(stdout: str, sent: int) -> dict[str, Any]:
    # Extract individual RTT samples across EN/RU Windows, Linux, and macOS ping formats:
    # EN/Linux/macOS: time=24.1 ms / time<1ms
    # RU Windows:     время=24мс / время<1мс
    samples: list[float] = []
    for m in re.finditer(r"(?:time|время)\s*([=<])\s*([0-9]+(?:[.,][0-9]+)?)\s*(?:ms|мс)", stdout, re.I):
        val = float(m.group(2).replace(",", "."))
        samples.append(0.5 if m.group(1) == "<" else val)

    received = len(samples)
    if received == 0:
        # Fallback to summary count if locale omits per-line time
        m_rec = re.search(r"(?:Received|Получено)\s*=\s*(\d+)|(\d+)\s+(?:packets\s+)?received", stdout, re.I)
        if m_rec:
            received = int(m_rec.group(1) or m_rec.group(2))

    loss_pct = round(max(0, sent - received) * 100.0 / sent, 1) if sent else 100.0
    return {
        "ok": received > 0,
        "sent": sent,
        "received": received,
        "loss_pct": loss_pct,
        "min_ms": round(min(samples), 1) if samples else None,
        "avg_ms": round(sum(samples) / len(samples), 1) if samples else None,
        "max_ms": round(max(samples), 1) if samples else None,
    }


def probe_icmp(
    ip: str,
    count: int = 3,
    timeout: float = 2.0,
    bind_ip: str | None = None,
) -> dict[str, Any]:
    is_win = platform.system().lower().startswith("win")
    is_mac = platform.system().lower() == "darwin"
    if is_win:
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000))]
        if bind_ip:
            cmd += ["-S", bind_ip]
        cmd.append(ip)
    elif is_mac:
        cmd = ["ping", "-c", str(count), "-W", str(int(timeout * 1000))]
        if bind_ip:
            cmd += ["-S", bind_ip]
        cmd.append(ip)
    else:
        cmd = ["ping", "-c", str(count), "-W", str(max(1, int(round(timeout))))]
        if bind_ip:
            cmd += ["-I", bind_ip]
        cmd.append(ip)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=max(5.0, count * (timeout + 1.5)),
        )
        res = parse_ping_output(proc.stdout + "\n" + proc.stderr, count)
        if not res["ok"]:
            res["error"] = "icmp_timeout"
        return res
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ok": False,
            "sent": count,
            "received": 0,
            "loss_pct": 100.0,
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "error": exc.__class__.__name__,
        }


def _cert_days_left(cert: dict[str, Any] | None) -> int | None:
    if not cert or not cert.get("notAfter"):
        return None
    try:
        ts = ssl.cert_time_to_seconds(cert["notAfter"])
        return int((ts - time.time()) // 86400)
    except Exception:
        return None


def _cert_cn(cert: dict[str, Any] | None) -> str | None:
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return str(v)
    return None


def probe_tcp_tls(
    host: str,
    ip: str,
    port: int = 443,
    sni: str | None = None,
    timeout: float = 3.0,
    do_tls: bool = True,
    bind_ip: str | None = None,
) -> dict[str, Any]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    started = time.perf_counter()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if bind_ip:
            sock.bind((bind_ip, 0))
        sock.connect((ip, port))
        tcp_ms = round((time.perf_counter() - started) * 1000, 1)
    except OSError as exc:
        sock.close()
        return {
            "tcp_ok": False,
            "tcp_ms": None,
            "tls_ok": False if do_tls else None,
            "tls_ms": None,
            "error": exc.__class__.__name__,
        }

    if not do_tls:
        sock.close()
        return {"tcp_ok": True, "tcp_ms": tcp_ms, "tls_ok": None, "tls_ms": None}

    server_hostname = sni or (None if is_ip_literal(host) else host)
    tls_started = time.perf_counter()

    def _handshake(verify: bool) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s2 = socket.socket(family, socket.SOCK_STREAM)
        s2.settimeout(timeout)
        if bind_ip:
            s2.bind((bind_ip, 0))
        s2.connect((ip, port))
        with s2:
            with ctx.wrap_socket(s2, server_hostname=server_hostname) as ss:
                tls_ms = round((time.perf_counter() - tls_started) * 1000, 1)
                cert = ss.getpeercert()
                cipher = ss.cipher()
                return {
                    "tcp_ok": True,
                    "tcp_ms": tcp_ms,
                    "tls_ok": True,
                    "tls_ms": tls_ms,
                    "tls_version": ss.version(),
                    "cipher": cipher[0] if cipher else None,
                    "alpn": ss.selected_alpn_protocol(),
                    "cert_verified": verify,
                    "cert_cn": _cert_cn(cert),
                    "cert_days_left": _cert_days_left(cert),
                    "sni": server_hostname,
                }

    # Try verified handshake on the already-open socket first
    try:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if server_hostname is None:
            ctx.check_hostname = False
        with sock:
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as ss:
                tls_ms = round((time.perf_counter() - tls_started) * 1000, 1)
                cert = ss.getpeercert()
                cipher = ss.cipher()
                return {
                    "tcp_ok": True,
                    "tcp_ms": tcp_ms,
                    "tls_ok": True,
                    "tls_ms": tls_ms,
                    "tls_version": ss.version(),
                    "cipher": cipher[0] if cipher else None,
                    "alpn": ss.selected_alpn_protocol(),
                    "cert_verified": server_hostname is not None,
                    "cert_cn": _cert_cn(cert),
                    "cert_days_left": _cert_days_left(cert),
                    "sni": server_hostname,
                }
    except ssl.SSLCertVerificationError as exc:
        # Retry unverified to confirm TLS works even with self-signed/mismatched cert
        try:
            tls_started = time.perf_counter()
            res = _handshake(verify=False)
            res["cert_error"] = str(exc.verify_message if hasattr(exc, "verify_message") else exc)[:120]
            return res
        except OSError as exc2:
            return {"tcp_ok": True, "tcp_ms": tcp_ms, "tls_ok": False, "tls_ms": None, "error": exc2.__class__.__name__}
    except OSError as exc:
        return {"tcp_ok": True, "tcp_ms": tcp_ms, "tls_ok": False, "tls_ms": None, "error": exc.__class__.__name__}


def _ping_df(ip: str, payload_size: int, timeout: float, bind_ip: str | None = None) -> bool:
    is_win = platform.system().lower().startswith("win")
    is_mac = platform.system().lower() == "darwin"
    if is_win:
        cmd = ["ping", "-n", "1", "-f", "-l", str(payload_size), "-w", str(int(timeout * 1000))]
        if bind_ip:
            cmd += ["-S", bind_ip]
        cmd.append(ip)
    elif is_mac:
        cmd = ["ping", "-c", "1", "-D", "-s", str(payload_size), "-W", str(int(timeout * 1000))]
        if bind_ip:
            cmd += ["-S", bind_ip]
        cmd.append(ip)
    else:
        cmd = ["ping", "-c", "1", "-M", "do", "-s", str(payload_size), "-W", str(max(1, int(round(timeout))))]
        if bind_ip:
            cmd += ["-I", bind_ip]
        cmd.append(ip)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout + 2.0)
        return proc.returncode == 0 and parse_ping_output(proc.stdout, 1)["ok"]
    except (OSError, subprocess.TimeoutExpired):
        return False


def probe_mtu(ip: str, timeout: float = 1.5, bind_ip: str | None = None) -> dict[str, Any]:
    if ":" in ip:
        return {"ok": False, "mtu": None, "note": "ipv6_not_supported_for_df_ping"}
    # Check baseline 1200-byte payload first
    if not _ping_df(ip, 1200, timeout, bind_ip):
        return {"ok": False, "mtu": None, "note": "baseline_1200_failed"}
    if _ping_df(ip, 1472, timeout, bind_ip):
        return {"ok": True, "mtu": 1500, "payload": 1472}
    lo, hi = 1200, 1472
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _ping_df(ip, mid, timeout, bind_ip):
            lo = mid
        else:
            hi = mid - 1
    return {"ok": True, "mtu": lo + 28, "payload": lo}


def diagnose(report: dict[str, Any]) -> dict[str, str]:
    icmp = report.get("icmp")
    tcp = report.get("tcp_tls")
    quic = report.get("quic_udp")
    quic_ref = report.get("quic_ref")

    icmp_ok = bool(icmp and icmp.get("ok"))
    tcp_ok = bool(tcp and tcp.get("tcp_ok"))
    tls_ok = tcp.get("tls_ok") if tcp else None
    quic_ok = quic.get("ok") if quic else None

    if not icmp_ok and not tcp_ok and not quic_ok:
        return {
            "code": "UNREACHABLE",
            "summary": "Host unreachable across ICMP, TCP, and UDP (outage, firewall drop, or route blackhole).",
        }
    if quic is not None and not quic_ok and (icmp_ok or tcp_ok):
        if quic_ref is not None and quic_ref.get("ok"):
            return {
                "code": "UDP_TARGET_NO_REPLY",
                "summary": (
                    f"Target UDP/QUIC:{quic.get('port')} got 0/{quic.get('sent')} replies, "
                    f"while reference QUIC endpoint {quic_ref.get('target')} responded ({quic_ref.get('avg_ms')} ms): "
                    "target may not serve QUIC on this port or is rate-limiting UDP amplification."
                ),
            }
        if quic_ref is not None and not quic_ref.get("ok"):
            return {
                "code": "UDP_PATH_FILTERED",
                "summary": (
                    f"ICMP/TCP reachable, but UDP/QUIC:{quic.get('port')} got 0/{quic.get('sent')} replies "
                    f"and reference QUIC endpoint {quic_ref.get('target')} also got 0/{quic_ref.get('sent')} "
                    "(confirmed path-level UDP/QUIC filtering or firewall drop)."
                ),
            }
        return {
            "code": "UDP_PATH_FILTERED",
            "summary": f"ICMP/TCP reachable, but UDP/QUIC:{quic.get('port')} got 0/{quic.get('sent')} replies (ISP UDP filtering, firewall drop, or service not listening on UDP).",
        }
    if tcp_ok and tls_ok is False:
        return {
            "code": "TCP_TLS_DEGRADED",
            "summary": f"TCP port connected ({tcp.get('tcp_ms')} ms), but TLS handshake failed ({tcp.get('error')}).",
        }
    if icmp is not None and not icmp_ok and (tcp_ok or quic_ok):
        return {
            "code": "ICMP_BLOCKED_SERVICE_UP",
            "summary": "ICMP echo blocked on path or host firewall, while TCP/UDP transport is healthy.",
        }
    if tcp and tcp.get("cert_days_left") is not None and tcp["cert_days_left"] <= 14:
        return {
            "code": "CERT_EXPIRING_SOON",
            "summary": f"Transport healthy, but TLS certificate expires in {tcp['cert_days_left']} days.",
        }
    return {
        "code": "HEALTHY_ALL",
        "summary": "All probed layers (DNS, ICMP, TCP/TLS, QUIC/UDP) responded cleanly.",
    }


def _resolve_quic_ref(resolved_ip: str, quic_ref: str | None) -> tuple[str, int] | None:
    if quic_ref is None or quic_ref.lower() in ("none", "off", ""):
        return None
    if quic_ref == "auto":
        return ("8.8.8.8", 443) if resolved_ip == "1.1.1.1" else ("1.1.1.1", 443)
    ref_host, ref_port = quic_ref.strip(), 443
    if ":" in ref_host and not is_ip_literal(ref_host):
        h_part, p_part = ref_host.rsplit(":", 1)
        if p_part.isdigit():
            ref_host, ref_port = h_part, int(p_part)
    if ref_host == resolved_ip:
        return None
    return (ref_host, ref_port)


def run_probe(
    target: str,
    *,
    port: int = 443,
    sni: str | None = None,
    dns_resolver: str = "1.1.1.1",
    count: int = 3,
    timeout: float = 2.5,
    bind_ip: str | None = None,
    do_icmp: bool = True,
    do_tls: bool = True,
    do_quic: bool = True,
    do_mtu: bool = False,
    quic_ref: str | None = "auto",
) -> dict[str, Any]:
    host = target.strip()
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0]
    if ":" in host and not is_ip_literal(host):
        h_part, p_part = host.rsplit(":", 1)
        if p_part.isdigit():
            host, port = h_part, int(p_part)

    report: dict[str, Any] = {
        "target": target,
        "host": host,
        "port": port,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bind_ip": bind_ip,
    }

    resolved_ip = host
    if not is_ip_literal(host):
        dns_res = query_dns_ttl(host, resolver=dns_resolver, qtype=QTYPE_A, timeout=timeout, bind_ip=bind_ip)
        report["dns"] = dns_res
        if dns_res["ok"] and dns_res["records"]:
            resolved_ip = dns_res["records"][0]["ip"]
        else:
            try:
                resolved_ip = socket.gethostbyname(host)
                report["dns"]["os_fallback_ip"] = resolved_ip
            except OSError as exc:
                report["ip"] = None
                report["verdict"] = {"code": "DNS_FAILED", "summary": f"Could not resolve {host}: {exc}"}
                return report
    else:
        report["dns"] = {"ok": True, "literal_ip": True, "records": [{"type": "IP", "ip": host, "ttl": None}], "min_ttl": None}

    report["ip"] = resolved_ip
    report["icmp"] = probe_icmp(resolved_ip, count=count, timeout=timeout, bind_ip=bind_ip) if do_icmp else None
    report["tcp_tls"] = probe_tcp_tls(host, resolved_ip, port=port, sni=sni, timeout=timeout, do_tls=do_tls, bind_ip=bind_ip)
    report["quic_udp"] = probe_quic_udp(resolved_ip, port=port, count=count, timeout=timeout, bind_ip=bind_ip) if do_quic else None
    report["quic_ref"] = None
    if do_quic and report["quic_udp"] and not report["quic_udp"]["ok"] and (
        (report["icmp"] and report["icmp"]["ok"]) or (report["tcp_tls"] and report["tcp_tls"]["tcp_ok"])
    ):
        ref = _resolve_quic_ref(resolved_ip, quic_ref)
        if ref is not None:
            ref_ip, ref_port = ref
            ref_res = probe_quic_udp(ref_ip, port=ref_port, count=min(count, 2), timeout=timeout, bind_ip=bind_ip)
            ref_res["target"] = f"{ref_ip}:{ref_port}"
            report["quic_ref"] = ref_res
    report["mtu"] = probe_mtu(resolved_ip, timeout=min(timeout, 2.0), bind_ip=bind_ip) if do_mtu else None
    report["verdict"] = diagnose(report)
    return report
