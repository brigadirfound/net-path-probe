"""Offline unit & mock-socket tests for net-path-probe."""
from __future__ import annotations

import socket
import struct
import threading
import unittest

from net_path_probe.cli import format_compare_table, format_single_report
from net_path_probe.dns_probe import QTYPE_A, build_dns_query, is_ip_literal, parse_dns_response, query_dns_ttl
from net_path_probe.probes import diagnose, parse_ping_output, probe_tcp_tls
from net_path_probe.quic_probe import build_quic_vn_probe, parse_quic_vn_response, probe_quic_udp


class DnsTests(unittest.TestCase):
    def test_build_and_parse_dns_a_response_with_compression(self) -> None:
        tid, query = build_dns_query("edge.example.com", qtype=QTYPE_A, txid=0x1234)
        self.assertEqual(tid, 0x1234)
        self.assertEqual(query[:2], b"\x12\x34")
        self.assertIn(b"\x04edge\x07example\x03com\x00", query)

        # Build synthetic RFC 1035 response with compression pointer 0xC00C and TTL=60
        question = query[12:]
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("203.0.113.42")
        parsed = parse_dns_response(header + question + answer, 0x1234)
        self.assertTrue(parsed["ok"])
        self.assertEqual(len(parsed["records"]), 1)
        self.assertEqual(parsed["records"][0]["ip"], "203.0.113.42")
        self.assertEqual(parsed["records"][0]["ttl"], 60)
        self.assertEqual(parsed["records"][0]["name"], "edge.example.com")

    def test_txid_mismatch_and_ip_literals(self) -> None:
        self.assertFalse(parse_dns_response(b"\x00" * 12, 0x9999)["ok"])
        self.assertTrue(is_ip_literal("1.1.1.1"))
        self.assertTrue(is_ip_literal("2001:4860:4860::8888"))
        self.assertFalse(is_ip_literal("cloudflare.com"))


class QuicTests(unittest.TestCase):
    def test_build_and_parse_rfc9000_version_negotiation(self) -> None:
        pkt, dcid, scid = build_quic_vn_probe(dcid=b"\x01" * 8, scid=b"\x02" * 8)
        self.assertEqual(len(pkt), 1200)
        self.assertEqual(pkt[0], 0xC3)

        # Synthetic RFC 9000 Version Negotiation packet reflecting SCID -> DCID and DCID -> SCID
        vn = (
            bytes([0x80])
            + struct.pack("!I", 0)
            + bytes([len(scid)]) + scid
            + bytes([len(dcid)]) + dcid
            + struct.pack("!III", 0x00000001, 0x6B3343CF, 0x2A2A2A2A)
        )
        parsed = parse_quic_vn_response(vn, expected_dcid=dcid, expected_scid=scid)
        self.assertTrue(parsed["quic_vn"])
        self.assertTrue(parsed["cids_match"])
        self.assertEqual(parsed["versions"], ["QUICv1", "QUICv2"])

    def test_probe_quic_udp_against_local_mock_server(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.settimeout(2.0)

        def serve() -> None:
            for _ in range(2):
                data, addr = srv.recvfrom(4096)
                dlen = data[5]
                dcid = data[6 : 6 + dlen]
                slen = data[6 + dlen]
                scid = data[7 + dlen : 7 + dlen + slen]
                vn = (
                    bytes([0x80])
                    + struct.pack("!I", 0)
                    + bytes([slen]) + scid
                    + bytes([dlen]) + dcid
                    + struct.pack("!I", 0x00000001)
                )
                srv.sendto(vn, addr)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            res = probe_quic_udp("127.0.0.1", port=port, count=2, timeout=1.0)
            self.assertTrue(res["ok"])
            self.assertEqual(res["received"], 2)
            self.assertEqual(res["loss_pct"], 0.0)
            self.assertTrue(res["quic_vn"])
            self.assertEqual(res["versions"], ["QUICv1"])
        finally:
            t.join(timeout=2.0)
            srv.close()


class PingTcpDiagnoseTests(unittest.TestCase):
    def test_parse_ping_output_linux_and_ru_windows(self) -> None:
        linux_out = (
            "64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=12.4 ms\n"
            "64 bytes from 1.1.1.1: icmp_seq=2 ttl=58 time=13.6 ms\n"
        )
        p1 = parse_ping_output(linux_out, sent=2)
        self.assertEqual((p1["ok"], p1["received"], p1["avg_ms"]), (True, 2, 13.0))

        ru_win_out = (
            "Ответ от 1.1.1.1: число байт=32 время=24мс TTL=56\n"
            "Ответ от 1.1.1.1: число байт=32 время<1мс TTL=56\n"
        )
        p2 = parse_ping_output(ru_win_out, sent=3)
        self.assertEqual((p2["ok"], p2["received"], p2["loss_pct"]), (True, 2, 33.3))

    def test_probe_tcp_plain_local_socket(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def accept_once() -> None:
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                pass

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        try:
            res = probe_tcp_tls("127.0.0.1", "127.0.0.1", port=port, timeout=1.5, do_tls=False)
            self.assertTrue(res["tcp_ok"])
            self.assertIsNotNone(res["tcp_ms"])
        finally:
            t.join(timeout=2.0)
            srv.close()

    def test_diagnose_catches_udp_filtered_while_icmp_tcp_alive(self) -> None:
        rep = {
            "host": "edge.example.com",
            "port": 443,
            "ip": "203.0.113.10",
            "dns": {"ok": True, "resolver": "1.1.1.1", "rtt_ms": 14.0, "min_ttl": 60, "records": [{"ip": "203.0.113.10", "ttl": 60}]},
            "icmp": {"ok": True, "sent": 3, "received": 3, "loss_pct": 0.0, "min_ms": 23.0, "avg_ms": 24.0, "max_ms": 25.0},
            "tcp_tls": {"tcp_ok": True, "tcp_ms": 26.0, "tls_ok": True, "tls_ms": 55.0, "tls_version": "TLSv1.3", "alpn": "h2", "cert_cn": "edge.example.com", "cert_days_left": 65, "cert_verified": True},
            "quic_udp": {"ok": False, "port": 443, "sent": 3, "received": 0, "loss_pct": 100.0, "error": "TimeoutError"},
        }
        verdict = diagnose(rep)
        self.assertEqual(verdict["code"], "UDP_PATH_FILTERED")
        rep["verdict"] = verdict
        txt = format_single_report(rep)
        self.assertIn("UDP_PATH_FILTERED", txt)
        self.assertIn("TTL=60s", txt)
        tbl = format_compare_table([rep])
        self.assertIn("0/3 DROP", tbl)

    def test_diagnose_unreachable_and_icmp_blocked(self) -> None:
        self.assertEqual(
            diagnose({"icmp": {"ok": False}, "tcp_tls": {"tcp_ok": False}, "quic_udp": {"ok": False}})["code"],
            "UNREACHABLE",
        )
        self.assertEqual(
            diagnose({"icmp": {"ok": False}, "tcp_tls": {"tcp_ok": True, "tls_ok": True}, "quic_udp": {"ok": True}})["code"],
            "ICMP_BLOCKED_SERVICE_UP",
        )

    def test_diagnose_quic_ref_distinguishes_target_rate_limit_from_path_filter(self) -> None:
        base = {
            "host": "edge.example.com",
            "port": 443,
            "ip": "203.0.113.10",
            "icmp": {"ok": True, "sent": 3, "received": 3, "loss_pct": 0.0, "min_ms": 15.0, "avg_ms": 16.0, "max_ms": 17.0},
            "tcp_tls": {"tcp_ok": True, "tcp_ms": 20.0, "tls_ok": True, "tls_ms": 40.0},
            "quic_udp": {"ok": False, "port": 443, "sent": 3, "received": 0, "loss_pct": 100.0, "error": "TimeoutError"},
        }
        # Secondary QUIC reference responds -> target-only issue (no QUIC or rate-limiting), NOT path-wide UDP drop
        rep_target = dict(base, quic_ref={"ok": True, "target": "1.1.1.1:443", "sent": 2, "received": 2, "avg_ms": 18.2})
        self.assertEqual(diagnose(rep_target)["code"], "UDP_TARGET_NO_REPLY")
        rep_target["verdict"] = diagnose(rep_target)
        self.assertIn("QUIC-Ref: 1.1.1.1:443 OK", format_single_report(rep_target))

        # Secondary QUIC reference also drops -> confirmed path-level UDP/QUIC filtering
        rep_path = dict(base, quic_ref={"ok": False, "target": "1.1.1.1:443", "sent": 2, "received": 0, "error": "TimeoutError"})
        self.assertEqual(diagnose(rep_path)["code"], "UDP_PATH_FILTERED")
        self.assertIn("confirmed path-level", diagnose(rep_path)["summary"])


if __name__ == "__main__":
    unittest.main()
