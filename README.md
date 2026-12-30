# net-path-probe

[![Tests](https://github.com/brigadirfound/net-path-probe/actions/workflows/test.yml/badge.svg)](https://github.com/brigadirfound/net-path-probe/actions/workflows/test.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Zero-dependency Python 3.10+ CLI utility that probes **DNS TTL, ICMP, TCP, TLS 1.3, RFC 9000 QUIC/UDP, and Path MTU** in one 3-second run to immediately catch **asymmetric path failures** (such as ISP UDP/QUIC filtering where `ping` and SSH stay green while UDP packets silently drop).

- **Author:** [Max Brigadir (brigadirfound.ru)](https://brigadirfound.ru/)
- **Zero dependencies:** pure Python standard library (`socket`, `ssl`, `struct`, `subprocess`). Works on Linux, Windows, and macOS.

## Why This Exists

Standard uptime monitors (`ping`, HTTP/TCP checks, or datacenter-only probes) miss a whole class of real network failures:

- **ICMP 24 ms OK + TCP 443 OK + UDP/QUIC 443 0/3 replies:** residential ISP UDP filtering or stateful firewall drops while ping looks completely healthy.
- **Stale DNS TTLs:** verifying that failover A records actually serve `TTL=60` from `1.1.1.1` or `8.8.8.8`.
- **Broken Path MTU:** packets silently blackholing on paths that reject 1500-byte DF frames.

`net-path-probe` sends an authentic **1200-byte RFC 9000 QUIC Version Negotiation probe** (greased version `0x1a2a3a4a`) over raw UDP without needing any crypto libraries. Any live QUIC / HTTP/3 server replies with its supported QUIC versions (`QUICv1`, `QUICv2`) and exact UDP RTT, while filtered paths show `0/3 DROP` right alongside live ICMP and TCP/TLS metrics.

## Quick Start

```bash
# Single host deep check (DNS TTL + ICMP + TCP/TLS + QUIC/UDP)
python3 -m net_path_probe cloudflare.com

# Compare multiple edge servers side by side
python3 -m net_path_probe cloudflare.com google.com 1.1.1.1 --port 443

# Bind directly to a physical NIC IP + run Path MTU discovery
python3 -m net_path_probe edge.example.com --port 443 --bind 192.168.1.50 --mtu

# Machine-readable JSON output for scripts/alerting
python3 -m net_path_probe cloudflare.com --json
```

### Example Output

```text
Target:  cloudflare.com:443  (IP: 104.16.132.229)
DNS:     OK (18.2ms via 1.1.1.1) | TTL=182s | 104.16.132.229, 104.16.133.229
ICMP:    OK (3/3, loss 0.0%) | min/avg/max = 19.0ms / 19.7ms / 20.4ms
TCP/TLS: TCP:443 OK (21.3ms) | TLSv1.3 OK (48.1ms, ALPN=h2, CN=cloudflare.com (74d))
QUIC/UDP:443 OK (3/3, loss 0.0%) | avg=22.4ms | QUICv1, QUICv2
Verdict: [HEALTHY_ALL] All probed layers (DNS, ICMP, TCP/TLS, QUIC/UDP) responded cleanly.
```

### Automatic Verdict Codes

| Verdict | Meaning |
| :--- | :--- |
| `HEALTHY_ALL` | DNS, ICMP, TCP/TLS, and QUIC/UDP all responded cleanly |
| `UDP_PATH_FILTERED` | ICMP/TCP reachable, but both target and reference QUIC endpoint (`--quic-ref`) got `0/N` UDP replies |
| `UDP_TARGET_NO_REPLY` | Target QUIC/UDP got `0/N`, while secondary reference QUIC endpoint (`1.1.1.1:443` / `8.8.8.8:443`) answered (target not serving QUIC or rate-limiting UDP amplification) |
| `ICMP_BLOCKED_SERVICE_UP` | ICMP blocked on path/firewall while TCP/UDP services respond |
| `TCP_TLS_DEGRADED` | TCP connected, but TLS handshake failed |
| `CERT_EXPIRING_SOON` | Transport healthy, TLS certificate expires in `<= 14` days |
| `UNREACHABLE` | All probed layers failed (host down or route blackhole) |

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT
