"""CLI entrypoint for net-path-probe."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .probes import run_probe


def _fmt_ms(v: float | None) -> str:
    return f"{v:.1f}ms" if v is not None else "-"


def format_single_report(rep: dict[str, Any]) -> str:
    lines = [
        f"Target:  {rep['host']}:{rep['port']}  (IP: {rep.get('ip') or 'unresolved'})",
    ]
    if rep.get("bind_ip"):
        lines.append(f"Source:  {rep['bind_ip']}")

    dns = rep.get("dns") or {}
    if not dns.get("literal_ip"):
        if dns.get("ok"):
            ips = ", ".join(r["ip"] for r in dns.get("records", [])[:3])
            lines.append(f"DNS:     OK ({_fmt_ms(dns.get('rtt_ms'))} via {dns.get('resolver')}) | TTL={dns.get('min_ttl')}s | {ips}")
        else:
            lines.append(f"DNS:     FAIL ({dns.get('error')}) via {dns.get('resolver')}")

    icmp = rep.get("icmp")
    if icmp is not None:
        if icmp["ok"]:
            lines.append(
                f"ICMP:    OK ({icmp['received']}/{icmp['sent']}, loss {icmp['loss_pct']}%) | "
                f"min/avg/max = {_fmt_ms(icmp['min_ms'])} / {_fmt_ms(icmp['avg_ms'])} / {_fmt_ms(icmp['max_ms'])}"
            )
        else:
            lines.append(f"ICMP:    FAIL (0/{icmp['sent']}, {icmp.get('error')})")

    tcp = rep.get("tcp_tls")
    if tcp is not None:
        if tcp.get("tcp_ok"):
            t_str = f"TCP:{rep['port']} OK ({_fmt_ms(tcp.get('tcp_ms'))})"
            if tcp.get("tls_ok") is True:
                ver = tcp.get("tls_version") or "TLS"
                alpn = tcp.get("alpn") or "-"
                cert_note = f"CN={tcp.get('cert_cn')} ({tcp.get('cert_days_left')}d)" if tcp.get("cert_cn") else ("verified" if tcp.get("cert_verified") else "unverified")
                t_str += f" | {ver} OK ({_fmt_ms(tcp.get('tls_ms'))}, ALPN={alpn}, {cert_note})"
            elif tcp.get("tls_ok") is False:
                t_str += f" | TLS FAIL ({tcp.get('error')})"
            lines.append(f"TCP/TLS: {t_str}")
        else:
            lines.append(f"TCP/TLS: FAIL ({tcp.get('error')})")

    quic = rep.get("quic_udp")
    if quic is not None:
        if quic["ok"]:
            vers = ", ".join(quic.get("versions") or []) or ("non-VN UDP reply" if not quic.get("quic_vn") else "unknown")
            lines.append(
                f"QUIC/UDP:{quic['port']} OK ({quic['received']}/{quic['sent']}, loss {quic['loss_pct']}%) | "
                f"avg={_fmt_ms(quic['avg_ms'])} | {vers}"
            )
        else:
            lines.append(f"QUIC/UDP:{quic['port']} FAIL (0/{quic['sent']}, {quic.get('error')})")

    qref = rep.get("quic_ref")
    if qref is not None:
        if qref.get("ok"):
            lines.append(
                f"QUIC-Ref: {qref.get('target')} OK ({qref['received']}/{qref['sent']}, avg={_fmt_ms(qref.get('avg_ms'))}) "
                "| path UDP works"
            )
        else:
            lines.append(
                f"QUIC-Ref: {qref.get('target')} FAIL (0/{qref['sent']}, {qref.get('error')}) "
                "| path-level UDP drop confirmed"
            )

    mtu = rep.get("mtu")
    if mtu is not None:
        lines.append(f"PathMTU: {mtu['mtu']} bytes" if mtu.get("ok") else f"PathMTU: FAIL ({mtu.get('note')})")

    v = rep.get("verdict") or {}
    lines.append(f"Verdict: [{v.get('code')}] {v.get('summary')}")
    return "\n".join(lines)


def format_compare_table(reports: list[dict[str, Any]]) -> str:
    hdr = f"{'HOST':24s} {'IP':16s} {'TTL':6s} {'ICMP':9s} {'TCP':9s} {'TLS':9s} {'QUIC/UDP':14s} VERDICT"
    lines = [hdr, "-" * len(hdr)]
    for r in reports:
        ttl = f"{r['dns']['min_ttl']}s" if r.get("dns") and r["dns"].get("min_ttl") is not None else "-"
        icmp = _fmt_ms(r["icmp"]["avg_ms"]) if r.get("icmp") and r["icmp"]["ok"] else ("FAIL" if r.get("icmp") else "-")
        tcp = _fmt_ms(r["tcp_tls"]["tcp_ms"]) if r.get("tcp_tls") and r["tcp_tls"]["tcp_ok"] else "FAIL"
        tls_v = r.get("tcp_tls", {}).get("tls_ok")
        tls = _fmt_ms(r["tcp_tls"]["tls_ms"]) if tls_v is True else ("FAIL" if tls_v is False else "-")
        q = r.get("quic_udp")
        if q is None:
            quic = "-"
        elif q["ok"]:
            quic = f"{_fmt_ms(q['avg_ms'])}({q['received']}/{q['sent']})"
        else:
            quic = f"0/{q['sent']} DROP"
        lines.append(
            f"{r['host'][:24]:24s} {str(r.get('ip') or '-'):16s} {ttl:6s} {icmp:9s} {tcp:9s} {tls:9s} {quic:14s} {r['verdict']['code']}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="net-path-probe",
        description="Zero-dependency multi-protocol network path diagnostics: DNS TTL, ICMP, TCP, TLS, QUIC/UDP, Path MTU.",
    )
    parser.add_argument("targets", nargs="+", help="Hostnames or IP addresses (optional :port suffix)")
    parser.add_argument("-p", "--port", type=int, default=443, help="Target TCP/UDP port (default: 443)")
    parser.add_argument("--sni", default=None, help="Override TLS SNI hostname")
    parser.add_argument("--dns", default="1.1.1.1", help="UDP DNS resolver for exact TTL query (default: 1.1.1.1)")
    parser.add_argument("-c", "--count", type=int, default=3, help="Packet count for ICMP and QUIC/UDP probes (default: 3)")
    parser.add_argument("-t", "--timeout", type=float, default=2.5, help="Per-probe timeout in seconds (default: 2.5)")
    parser.add_argument("--bind", default=None, help="Bind source IP address (e.g. physical NIC IP)")
    parser.add_argument("--mtu", action="store_true", help="Run ICMP Don't-Fragment Path MTU discovery (IPv4)")
    parser.add_argument("--no-icmp", action="store_true", help="Skip ICMP ping probe")
    parser.add_argument("--no-tls", action="store_true", help="Skip TLS handshake (TCP connect only)")
    parser.add_argument("--no-quic", action="store_true", help="Skip RFC 9000 QUIC/UDP probe")
    parser.add_argument(
        "--quic-ref",
        default="auto",
        help="Secondary QUIC endpoint (ip[:port]) cross-checked when target QUIC fails (default: auto = 1.1.1.1:443 / 8.8.8.8:443)",
    )
    parser.add_argument("--no-quic-ref", action="store_true", help="Disable secondary QUIC endpoint cross-check")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args(argv)
    reports = [
        run_probe(
            t,
            port=args.port,
            sni=args.sni,
            dns_resolver=args.dns,
            count=args.count,
            timeout=args.timeout,
            bind_ip=args.bind,
            do_icmp=not args.no_icmp,
            do_tls=not args.no_tls,
            do_quic=not args.no_quic,
            do_mtu=args.mtu,
            quic_ref=None if args.no_quic_ref else args.quic_ref,
        )
        for t in args.targets
    ]

    if args.json:
        print(json.dumps(reports[0] if len(reports) == 1 else reports, ensure_ascii=False, indent=2))
    elif len(reports) == 1:
        print(format_single_report(reports[0]))
    else:
        print(format_compare_table(reports))

    bad = {"UNREACHABLE", "DNS_FAILED", "UDP_PATH_FILTERED", "UDP_TARGET_NO_REPLY", "TCP_TLS_DEGRADED"}
    return 0 if all(r["verdict"]["code"] not in bad for r in reports) else 2


if __name__ == "__main__":
    sys.exit(main())
