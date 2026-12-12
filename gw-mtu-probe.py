#!/usr/bin/env python3
"""
gw-mtu-probe.py - Clean-slate IPv6 RA MTU, ICMPv6 Type 2 PMTUD, and large-payload
HTTP/3 (QUIC) diagnostic probe for T-Mobile Home Internet gateways (G4SE / G5SE).
"""

import argparse
import datetime
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

GW_API_URL = "http://192.168.12.1/TMI/v1/gateway?get=all"
PING_TARGET = "2606:4700:4700::1111"
GLOBAL_NET = ipaddress.IPv6Network("2000::/3")


class DualLogger:
    def __init__(self):
        self.buffer = []
        self.fh = None
        self.path = None

    def open_file(self, path: str):
        self.path = path
        self.fh = open(path, "w", encoding="utf-8", buffering=1)
        for line in self.buffer:
            self.fh.write(line + "\n")
        self.buffer.clear()

    def log(self, msg: str = ""):
        print(msg, flush=True)
        if self.fh is not None:
            self.fh.write(msg + "\n")
        else:
            self.buffer.append(msg)

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None
            # Hand ownership back to the invoking non-root user if run via sudo
            sudo_uid = os.environ.get("SUDO_UID")
            sudo_gid = os.environ.get("SUDO_GID")
            if sudo_uid and sudo_gid and self.path and os.path.exists(self.path):
                try:
                    os.chown(self.path, int(sudo_uid), int(sudo_gid))
                except OSError:
                    pass


def run_cmd(cmd, timeout=15):
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(
            cmd,
            124,
            stdout=exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            stderr=exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
        )


def get_iface_mtu(iface: str):
    res = run_cmd(["ip", "-6", "-j", "link", "show", "dev", iface])
    if res.returncode != 0:
        return None
    try:
        data = json.loads(res.stdout)
        return data[0].get("mtu") if data else None
    except (json.JSONDecodeError, IndexError):
        return None


def get_global_v6_addrs(iface: str):
    res = run_cmd(["ip", "-6", "-j", "addr", "show", "dev", iface])
    if res.returncode != 0:
        return []
    out = []
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError:
        return []
    for entry in data:
        for a in entry.get("addr_info", []):
            if a.get("family") == "inet6" and a.get("scope") == "global":
                try:
                    ip = ipaddress.IPv6Address(a["local"])
                except ValueError:
                    continue
                if ip in GLOBAL_NET:
                    out.append(
                        {
                            "local": a["local"],
                            "prefixlen": a["prefixlen"],
                            "pref": a.get("preferred_life_time"),
                            "valid": a.get("valid_life_time"),
                            "deprecated": a.get("deprecated", False),
                        }
                    )
    return out


def has_default_v6_route(iface: str) -> bool:
    res = run_cmd(["ip", "-6", "route", "show", "default", "dev", iface])
    return bool(res.stdout.strip())


def get_gateway_info():
    info = {
        "model": "UNKNOWN",
        "serial": "UNKNOWN",
        "firmware": "UNKNOWN",
        "upTime": "UNKNOWN",
        "mode": "UNKNOWN",
        "gNB": "-",
        "sinr": "-",
        "rsrp": "-",
    }
    try:
        with urllib.request.urlopen(GW_API_URL, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        dev = data.get("device", {})
        sig5 = data.get("signal", {}).get("5g", {})
        sig4 = data.get("signal", {}).get("4g", {})
        info["model"] = str(dev.get("model", "UNKNOWN"))
        info["serial"] = str(dev.get("serial", "UNKNOWN"))
        info["firmware"] = str(dev.get("softwareVersion", "UNKNOWN"))
        info["upTime"] = str(data.get("time", {}).get("upTime", "UNKNOWN"))
        if sig5 and sig5.get("gNBID") is not None:
            bands = ",".join(sig5.get("bands", []) or [])
            info["mode"] = "5G-NSA" if sig4.get("eNBID") else "5G-SA"
            info["gNB"] = f"{sig5.get('gNBID')}({bands})"
            info["sinr"] = str(sig5.get("sinr", "-"))
            info["rsrp"] = str(sig5.get("rsrp", "-"))
    except Exception as exc:
        info["error"] = str(exc)
    return info


def send_router_solicitation(iface: str) -> str:
    if shutil.which("rdisc6"):
        run_cmd(["rdisc6", "-1", "-w", "2000", iface], timeout=5)
        return "rdisc6"
    try:
        ifindex = socket.if_nametoindex(iface)
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\x00")
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("I", ifindex))
        pkt = struct.pack("!BBHI", 133, 0, 0, 0)
        sock.sendto(pkt, ("ff02::2", 0, 0, ifindex))
        sock.close()
        return "raw-rs"
    except OSError as exc:
        return f"failed({exc})"


def reset_network_manager(iface: str, logger: DualLogger):
    logger.log("=== PHASE 1: RESET NETWORKMANAGER & FLUSH STALE IPv6 / PMTU CACHE ===")
    before_mtu = get_iface_mtu(iface)
    before_addrs = [f"{a['local']}/{a['prefixlen']}" for a in get_global_v6_addrs(iface)]
    logger.log(f"Pre-reset {iface}: mtu={before_mtu} | global_v6={before_addrs or ['NONE']}")

    # Record active NM connection name for iface in case it needs explicit bring-up
    nm_con = None
    res = run_cmd(["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"])
    for line in res.stdout.splitlines():
        if ":" in line:
            name, dev = line.rsplit(":", 1)
            if dev == iface:
                nm_con = name
                break

    logger.log("Stopping NetworkManager to purge in-memory NDISC/RA prefix cache...")
    run_cmd(["systemctl", "stop", "NetworkManager"], timeout=15)

    logger.log(f"Flushing global IPv6 addresses, RA routes, and PMTU cache on {iface}...")
    run_cmd(["ip", "-6", "addr", "flush", "dev", iface, "scope", "global"])
    run_cmd(["ip", "-6", "route", "flush", "dev", iface, "proto", "ra"])
    run_cmd(["ip", "-6", "route", "flush", "cache"])

    logger.log(f"Unclamping {iface}: setting accept_ra_mtu=1 and mtu=1500...")
    run_cmd(["sysctl", "-w", f"net.ipv6.conf.{iface}.accept_ra_mtu=1"])
    run_cmd(["ip", "link", "set", "dev", iface, "mtu", "1500"])

    logger.log("Starting fresh NetworkManager instance...")
    run_cmd(["systemctl", "start", "NetworkManager"], timeout=15)
    time.sleep(2.0)

    # Re-ensure unclamped sysctl in case NM or a dispatcher toggled it
    run_cmd(["sysctl", "-w", f"net.ipv6.conf.{iface}.accept_ra_mtu=1"])

    if nm_con:
        chk = run_cmd(["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"])
        if f":{iface}" not in chk.stdout:
            logger.log(f"Re-activating NM profile '{nm_con}' on {iface}...")
            run_cmd(["nmcli", "con", "up", nm_con], timeout=15)

    logger.log(f"Waiting for fresh global IPv6 prefix and default route on {iface} (up to 25s)...")
    deadline = time.time() + 25.0
    sent_rs = False
    while time.time() < deadline:
        addrs = get_global_v6_addrs(iface)
        if addrs and has_default_v6_route(iface):
            break
        if not sent_rs and time.time() > deadline - 20.0:
            method = send_router_solicitation(iface)
            logger.log(f"Sent Router Solicitation ({method}) to prompt immediate RA...")
            sent_rs = True
        time.sleep(0.5)

    after_addrs = get_global_v6_addrs(iface)
    after_mtu = get_iface_mtu(iface)
    prefixes = sorted({str(ipaddress.IPv6Interface(f"{a['local']}/64").network) for a in after_addrs})
    logger.log(f"Post-reset {iface}: mtu={after_mtu} | default_v6_route={has_default_v6_route(iface)} | unique_/64s={len(prefixes)}")
    for a in after_addrs:
        logger.log(f"  ADDR {a['local']}/{a['prefixlen']} (pref={a['pref']}s valid={a['valid']}s)")
    if not after_addrs:
        logger.log("WARNING: No global IPv6 address acquired after reset; downstream IPv6 tests may fail.")
    logger.log("")
    return prefixes


def probe_ra_mtu(iface: str, logger: DualLogger, wait_sec: int = 15):
    logger.log("=== PHASE 2: POSSIBILITY 1 - ROUTER ADVERTISEMENT (RA) MTU INSPECTION ===")
    # Reset MTU to 1500 with accept_ra_mtu=1 right before capturing a fresh RA
    run_cmd(["sysctl", "-w", f"net.ipv6.conf.{iface}.accept_ra_mtu=1"])
    run_cmd(["ip", "link", "set", "dev", iface, "mtu", "1500"])
    logger.log(f"Baseline set: accept_ra_mtu=1, {iface} mtu={get_iface_mtu(iface)}")

    proc = subprocess.Popen(
        ["tcpdump", "-i", iface, "-n", "-vv", "-U", "-l", "icmp6 and ip6[40] == 134"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.6)
    method = send_router_solicitation(iface)
    logger.log(f"Triggered Router Solicitation via {method}; listening for RA up to {wait_sec}s...")

    ra_lines = []
    start = time.time()
    saw_ra_at = None
    try:
        while time.time() - start < wait_sec:
            if saw_ra_at and (time.time() - saw_ra_at) >= 2.0:
                break
            line = proc.stdout.readline() if proc.stdout else ""
            if line:
                stripped = line.rstrip("\n")
                ra_lines.append(stripped)
                if "router advertisement" in stripped.lower() and saw_ra_at is None:
                    saw_ra_at = time.time()
            else:
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            rem_out, _ = proc.communicate(timeout=2)
            for l in rem_out.splitlines():
                if l.strip():
                    ra_lines.append(l)
        except subprocess.TimeoutExpired:
            proc.kill()

    time.sleep(0.5)
    adopted_mtu = get_iface_mtu(iface)
    ra_text = "\n".join(ra_lines)

    mtu_matches = re.findall(r"mtu option\s*\(\d+\)[^:]*:\s*(\d+)", ra_text, flags=re.IGNORECASE)
    ra_mtu = int(mtu_matches[-1]) if mtu_matches else None
    rl_match = re.search(r"router lifetime\s+(\d+)s", ra_text, flags=re.IGNORECASE)
    router_lifetime = int(rl_match.group(1)) if rl_match else None

    if ra_lines:
        logger.log("Captured RA dump:")
        for l in ra_lines[:40]:
            logger.log(f"  {l}")
        if len(ra_lines) > 40:
            logger.log(f"  ... ({len(ra_lines) - 40} more lines truncated)")
    else:
        logger.log("WARNING: No Router Advertisement captured within listen window.")

    logger.log(
        f"RA summary: captured={bool(ra_lines)} | ra_mtu_option={ra_mtu if ra_mtu is not None else 'OMITTED'} "
        f"| router_lifetime={router_lifetime}s | kernel_adopted_mtu({iface})={adopted_mtu}"
    )
    logger.log("")
    return {
        "captured": bool(ra_lines),
        "ra_mtu": ra_mtu,
        "router_lifetime": router_lifetime,
        "adopted_mtu": adopted_mtu,
    }


def single_ping_do(target: str, payload: int, count: int = 2):
    res = run_cmd(["ping", "-6", "-M", "do", "-c", str(count), "-W", "2", "-s", str(payload), target], timeout=8)
    combined = (res.stdout + "\n" + res.stderr).strip()
    local_mtu = re.search(r"message too long,\s*mtu=(\d+)", combined, flags=re.IGNORECASE)
    remote_ptb = re.search(r"packet too big[:\s]+mtu=(\d+)", combined, flags=re.IGNORECASE)
    rtt_match = re.search(r"min/avg/max(?:/mdev)?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)", combined)
    loss_match = re.search(r"(\d+)%\s+packet loss", combined)
    loss_pct = int(loss_match.group(1)) if loss_match else 100

    if res.returncode == 0 and loss_pct == 0:
        status = "PASS"
    elif local_mtu:
        status = f"LOCAL_TOO_LONG(mtu={local_mtu.group(1)})"
    elif remote_ptb:
        status = f"REMOTE_PTB(mtu={remote_ptb.group(1)})"
    elif "message too long" in combined.lower():
        status = "LOCAL_TOO_LONG"
    else:
        status = f"DROP({loss_pct}%_loss)"

    return {
        "payload": payload,
        "ip6_mtu": payload + 48,
        "status": status,
        "avg_ms": float(rtt_match.group(2)) if rtt_match else None,
        "local_mtu": int(local_mtu.group(1)) if local_mtu else None,
        "remote_ptb": int(remote_ptb.group(1)) if remote_ptb else None,
        "raw": combined,
    }


def probe_pmtud(iface: str, target: str, logger: DualLogger):
    logger.log("=== PHASE 3: POSSIBILITY 2 - ICMPv6 TYPE 2 (PACKET TOO BIG) & PATH MTU SWEEP ===")
    run_cmd(["ip", "-6", "route", "flush", "cache"])
    cur_mtu = get_iface_mtu(iface)
    logger.log(f"Starting sweep on {iface} (current mtu={cur_mtu}) -> target {target}")

    ptb_proc = subprocess.Popen(
        ["tcpdump", "-i", iface, "-n", "-vv", "-U", "-l", "icmp6 and ip6[40] == 2"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.5)

    # First probe 1500B explicitly (payload 1452 + 48 IPv6/ICMPv6 header = 1500)
    probe_1500 = single_ping_do(target, 1452, count=3)
    logger.log(
        f"  1500B probe (payload=1452): {probe_1500['status']}"
        + (f" avg={probe_1500['avg_ms']:.1f}ms" if probe_1500["avg_ms"] is not None else "")
    )

    ladder = [1432, 1412, 1392, 1380, 1372, 1352, 1232]
    results = [probe_1500]
    for payload in ladder:
        r = single_ping_do(target, payload, count=1)
        results.append(r)
        logger.log(
            f"  MTU {r['ip6_mtu']} (payload={payload}): {r['status']}"
            + (f" avg={r['avg_ms']:.1f}ms" if r["avg_ms"] is not None else "")
        )

    # Refine exact ceiling via binary search between highest PASS and lowest non-PASS above it
    passing = [r["payload"] for r in results if r["status"] == "PASS"]
    failing = [r["payload"] for r in results if r["status"] != "PASS"]
    exact_max_mtu = None
    if passing:
        lo = max(passing)
        hi_candidates = [p for p in failing if p > lo]
        if not hi_candidates:
            exact_max_mtu = lo + 48
        else:
            hi = min(hi_candidates)
            while hi - lo > 1:
                mid = (lo + hi) // 2
                rmid = single_ping_do(target, mid, count=1)
                if rmid["status"] == "PASS":
                    lo = mid
                else:
                    hi = mid
            exact_max_mtu = lo + 48
            logger.log(f"  Binary search exact ceiling: payload={lo} -> IPv6 Path MTU = {exact_max_mtu} bytes")

    time.sleep(0.5)
    ptb_proc.send_signal(signal.SIGTERM)
    try:
        ptb_out, _ = ptb_proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        ptb_proc.kill()
        ptb_out, _ = ptb_proc.communicate()

    ptb_lines = [l for l in ptb_out.splitlines() if l.strip()]
    ptb_mtus = [int(m) for m in re.findall(r"packet too big[,\s]+mtu\s+(\d+)", ptb_out, flags=re.IGNORECASE)]

    route_res = run_cmd(["ip", "-6", "route", "get", target])
    route_line = " ".join(route_res.stdout.split())
    cached_mtu_match = re.search(r"\bmtu\s+(\d+)", route_line)
    cached_route_mtu = int(cached_mtu_match.group(1)) if cached_mtu_match else None

    logger.log(f"ICMPv6 Type 2 (Packet Too Big) packets captured on {iface}: {len(ptb_lines)}")
    for l in ptb_lines[:10]:
        logger.log(f"  PTB: {l}")
    logger.log(f"Kernel route lookup: {route_line}")
    logger.log(f"Cached kernel PMTU: {cached_route_mtu if cached_route_mtu else 'NONE'}")
    logger.log("")

    return {
        "probe_1500": probe_1500,
        "exact_max_mtu": exact_max_mtu,
        "ptb_count": len(ptb_lines),
        "ptb_mtus": sorted(set(ptb_mtus)),
        "cached_route_mtu": cached_route_mtu,
    }


def make_synthetic_journal_payload(size_kb: int) -> str:
    """Create a temp file containing realistic systemctl/journalctl text of size_kb KB."""
    target_bytes = size_kb * 1024
    lines = []
    total = 0
    idx = 0
    while total < target_bytes:
        line = (
            f"Dec 12 10:{(idx // 60) % 60:02d}:{idx % 60:02d} kali NetworkManager[453572]: "
            f"<info> [1797089{idx:03d}.4098] dhcp6 (br0): state changed new lease, "
            f"address=2607:fb92:1c9d:9cda::97f7 seq={idx:05d} "
            f"unit=systemd-networkd.service status=active/running\n"
        )
        lines.append(line)
        total += len(line.encode("utf-8"))
        idx += 1
    fd, path = tempfile.mkstemp(prefix="gw-h3-payload-", suffix=".log")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join(lines))
    return path


def run_h3_probe_with_capture(
    iface: str,
    label: str,
    url: str,
    mode: str,
    payload_path: str,
    timeout_sec: int,
    logger: DualLogger,
):
    cap_proc = subprocess.Popen(
        [
            "tcpdump",
            "-i",
            iface,
            "-n",
            "-v",
            "-U",
            "-l",
            "ip6 and (udp port 443 or (icmp6 and ip6[40] == 2))",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.4)

    fmt = (
        "code=%{http_code} proto=%{http_version} remote=%{remote_ip} "
        "up=%{size_upload} down=%{size_download} tot=%{time_total} rc=%{exitcode}"
    )
    cmd = [
        "curl",
        "-6",
        "--http3-only",
        "-s",
        "-S",
        "-o",
        "/dev/null",
        "--max-time",
        str(timeout_sec),
        "-w",
        fmt,
    ]
    if mode == "POST":
        cmd += [
            "-X",
            "POST",
            "-H",
            "Expect:",
            "-H",
            "Content-Type: text/plain",
            "--data-binary",
            f"@{payload_path}",
        ]
    cmd.append(url)

    res = run_cmd(cmd, timeout=timeout_sec + 4)
    time.sleep(0.35)

    cap_proc.send_signal(signal.SIGTERM)
    try:
        cap_out, _ = cap_proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        cap_proc.kill()
        cap_out, _ = cap_proc.communicate()

    # Parse wire packet sizes from tcpdump -v output
    tx_sizes = []
    rx_sizes = []
    ptb_events = []
    pending_payload_len = None

    for raw_line in cap_out.splitlines():
        line = raw_line.strip()
        if "packet too big" in line.lower():
            ptb_events.append(line)
        plen_m = re.search(r"payload length\s+(\d+)", line)
        if plen_m:
            pending_payload_len = int(plen_m.group(1))
        if " > " in line and "UDP" in line and pending_payload_len is not None:
            ip6_total = pending_payload_len + 40
            # Destination port .443: means outbound (TX); source port .443 means inbound (RX)
            if re.search(r">\s+\S+\.443:", line):
                tx_sizes.append(ip6_total)
            elif re.search(r"\.443\s+>", line):
                rx_sizes.append(ip6_total)
            pending_payload_len = None

    # Parse curl -w fields
    fields = {}
    for tok in res.stdout.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            fields[k] = v

    rc = res.returncode
    code = fields.get("code", "000")
    proto = fields.get("proto", "-")
    remote = fields.get("remote", "-")
    up_b = int(fields.get("up", "0") or 0)
    down_b = int(fields.get("down", "0") or 0)
    tot_s = fields.get("tot", "-")
    max_tx = max(tx_sizes) if tx_sizes else 0
    max_rx = max(rx_sizes) if rx_sizes else 0
    err_msg = res.stderr.strip().splitlines()[-1] if res.stderr.strip() else ""

    status = "OK" if rc == 0 else f"FAIL(rc={rc})"
    logger.log(
        f"  [{label}] {status} | {mode} {url}\n"
        f"    curl: code={code} proto={proto} remote={remote} up={up_b}B down={down_b}B total={tot_s}s"
        + (f" err='{err_msg}'" if err_msg else "")
        + "\n"
        f"    wire: tx_pkts={len(tx_sizes)} max_tx_ip6={max_tx}B | "
        f"rx_pkts={len(rx_sizes)} max_rx_ip6={max_rx}B | icmp6_ptb={len(ptb_events)}"
    )
    for p in ptb_events[:5]:
        logger.log(f"    PTB: {p}")

    return {
        "label": label,
        "mode": mode,
        "url": url,
        "rc": rc,
        "code": code,
        "up_bytes": up_b,
        "down_bytes": down_b,
        "total_s": tot_s,
        "tx_pkts": len(tx_sizes),
        "max_tx_ip6": max_tx,
        "rx_pkts": len(rx_sizes),
        "max_rx_ip6": max_rx,
        "ptb_count": len(ptb_events),
    }


def probe_http3_large(iface: str, upload_kb: int, post_url: str, down_url: str, logger: DualLogger):
    logger.log(f"=== PHASE 4: HTTP/3 (QUIC) LARGE-PAYLOAD TESTS (mtu={get_iface_mtu(iface)}, post={upload_kb}KB) ===")
    payload_path = make_synthetic_journal_payload(upload_kb)
    payload_size = os.path.getsize(payload_path)
    logger.log(f"Generated synthetic systemctl/journalctl payload: {payload_size} bytes ({payload_path})")

    tests = []
    try:
        tests.append(
            run_h3_probe_with_capture(
                iface, "H3_CTRL_GET", "https://www.google.com/generate_204", "GET", payload_path, 8, logger
            )
        )
        tests.append(
            run_h3_probe_with_capture(
                iface, f"H3_POST_{upload_kb}KB_PRIMARY", post_url, "POST", payload_path, 12, logger
            )
        )
        tests.append(
            run_h3_probe_with_capture(
                iface, f"H3_POST_{upload_kb}KB_CF", "https://cloudflare.com/cdn-cgi/trace", "POST", payload_path, 12, logger
            )
        )
        tests.append(
            run_h3_probe_with_capture(
                iface, "H3_GET_LARGE_GFE", down_url, "GET", payload_path, 12, logger
            )
        )
        tests.append(
            run_h3_probe_with_capture(
                iface, "H3_GET_LARGE_CF", "https://www.cloudflare.com/", "GET", payload_path, 12, logger
            )
        )
    finally:
        try:
            os.remove(payload_path)
        except OSError:
            pass

    logger.log("")
    return tests


def print_verdict(gw, prefixes, ra_res, pmtud_res, h3_res, iface, logger: DualLogger):
    logger.log("# === DIAGNOSTIC VERDICT ===")
    logger.log(
        f"# Gateway:       {gw['model']} | serial={gw['serial']} | fw={gw['firmware']} | "
        f"upTime={gw['upTime']}s | {gw['mode']} gNB={gw['gNB']} SINR={gw['sinr']} RSRP={gw['rsrp']}"
    )
    logger.log(f"# Active /64s:   {len(prefixes)} ({', '.join(prefixes) if prefixes else 'NONE'})")
    logger.log(
        f"# Possibility 1: RA_MTU={ra_res['ra_mtu'] if ra_res['ra_mtu'] is not None else 'OMITTED'} | "
        f"adopted_{iface}_mtu={ra_res['adopted_mtu']}"
    )
    logger.log(
        f"# Possibility 2: 1500B_ping={pmtud_res['probe_1500']['status']} | "
        f"exact_path_mtu={pmtud_res['exact_max_mtu']}B | "
        f"icmp6_type2_ptb={pmtud_res['ptb_count']} (mtus={pmtud_res['ptb_mtus'] or 'none'}) | "
        f"cached_route_mtu={pmtud_res['cached_route_mtu'] or 'none'}"
    )

    h3_summary = []
    for t in h3_res:
        h3_summary.append(
            f"{t['label']}:rc={t['rc']}/http={t['code']}/txMax={t['max_tx_ip6']}B/rxMax={t['max_rx_ip6']}B/ptb={t['ptb_count']}"
        )
    logger.log("# HTTP/3 probes:")
    for item in h3_summary:
        logger.log(f"#   {item}")

    # Classify overall conclusion
    adopted = ra_res["adopted_mtu"]
    ra_mtu = ra_res["ra_mtu"]
    p1500 = pmtud_res["probe_1500"]["status"]
    ptb_total = pmtud_res["ptb_count"] + sum(t["ptb_count"] for t in h3_res)

    if ra_mtu is not None and ra_mtu < 1500 and adopted == ra_mtu:
        verdict = (
            f"POSSIBILITY 1 CONFIRMED: Gateway advertises lower RA MTU ({ra_mtu}B) and {iface} adopted it, "
            f"preventing 1500B frames from ever hitting the wire."
        )
    elif p1500 == "PASS":
        verdict = (
            f"FULL 1500B PATH WORKS: Gateway passed unfragmented 1500B IPv6 frames end-to-end "
            f"(RA_MTU={ra_mtu or 'OMITTED'}, adopted={adopted}B)."
        )
    elif ptb_total > 0 or pmtud_res["cached_route_mtu"] is not None:
        verdict = (
            f"POSSIBILITY 2 CONFIRMED: Gateway leaves MTU at {adopted}B (RA_MTU={ra_mtu or 'OMITTED'}) "
            f"but returns ICMPv6 Type 2 Packet Too Big ({ptb_total} seen, cached_mtu={pmtud_res['cached_route_mtu']}), "
            f"allowing PMTUD to shrink packets cleanly to ~{pmtud_res['exact_max_mtu']}B."
        )
    else:
        verdict = (
            f"SILENT PMTUD BLACKHOLE: Gateway leaves MTU at {adopted}B (RA_MTU={ra_mtu or 'OMITTED'}), "
            f"silently drops 1500B IPv6 frames with 0 ICMPv6 Type 2 PTB replies "
            f"(true ceiling = {pmtud_res['exact_max_mtu']}B). Manual MTU clamping is required."
        )

    logger.log(f"# Conclusion:    {verdict}")
    logger.log(f"# Log file:      {logger.path}")


def main():
    parser = argparse.ArgumentParser(description="Reset NM IPv6 cache and diagnose gateway RA MTU, PMTUD, and large-payload HTTP/3.")
    parser.add_argument("--iface", default="br0", help="Interface to probe (default: br0)")
    parser.add_argument("--target", default=PING_TARGET, help=f"IPv6 ping target for PMTUD sweep (default: {PING_TARGET})")
    parser.add_argument("--upload-kb", type=int, default=64, help="Synthetic journalctl POST size in KB (default: 64)")
    parser.add_argument("--h3-post-url", default="https://gemini.google.com/", help="Primary IPv6 HTTP/3 POST endpoint")
    parser.add_argument("--h3-down-url", default="https://www.youtube.com/", help="Primary large IPv6 HTTP/3 GET endpoint")
    parser.add_argument("--ra-wait", type=int, default=15, help="Max seconds to wait for a Router Advertisement (default: 15)")
    parser.add_argument("--skip-nm-reset", action="store_true", help="Skip NetworkManager restart and IPv6 cache flush")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Error: must run as root (e.g., sudo ~/gw-mtu-probe.py)")

    for tool in ("ip", "sysctl", "tcpdump", "ping", "curl", "systemctl"):
        if not shutil.which(tool):
            sys.exit(f"Error: required tool '{tool}' not found in PATH")

    logger = DualLogger()
    started = datetime.datetime.now()
    logger.log(f"# Started: {started.isoformat(timespec='seconds')} | iface={args.iface} | target={args.target}")

    if not args.skip_nm_reset:
        prefixes = reset_network_manager(args.iface, logger)
    else:
        addrs = get_global_v6_addrs(args.iface)
        prefixes = sorted({str(ipaddress.IPv6Interface(f"{a['local']}/64").network) for a in addrs})
        logger.log(f"Skipped NM reset. Current {args.iface} mtu={get_iface_mtu(args.iface)} | /64s={prefixes}\n")

    gw = get_gateway_info()
    ts_tag = started.strftime("%Y%m%d-%H%M%S")
    safe_model = re.sub(r"[^A-Za-z0-9_-]", "", gw["model"]) or "UNKNOWN"
    safe_serial = re.sub(r"[^A-Za-z0-9_-]", "", gw["serial"]) or "UNKNOWN"
    log_path = os.path.abspath(f"gw-mtu-probe-{ts_tag}-{safe_model}-{safe_serial}.log")
    logger.open_file(log_path)

    logger.log(
        f"# Gateway: model={gw['model']} | serial={gw['serial']} | fw={gw['firmware']} | "
        f"upTime={gw['upTime']}s | {gw['mode']} gNB={gw['gNB']} SINR={gw['sinr']} RSRP={gw['rsrp']}"
    )
    logger.log("")

    try:
        ra_res = probe_ra_mtu(args.iface, logger, wait_sec=args.ra_wait)
        pmtud_res = probe_pmtud(args.iface, args.target, logger)
        h3_res = probe_http3_large(args.iface, args.upload_kb, args.h3_post_url, args.h3_down_url, logger)
        print_verdict(gw, prefixes, ra_res, pmtud_res, h3_res, args.iface, logger)
    finally:
        logger.close()


if __name__ == "__main__":
    main()
