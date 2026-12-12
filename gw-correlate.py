#!/usr/bin/env python3
"""Correlate T-Mobile gateway telemetry, cached IPv6 /64 prefixes, and HTTP/3 latency."""

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import statistics
import subprocess
import time
import urllib.error
import urllib.request


def get_ci(mapping, *keys, default=None):
    """Case-insensitive dict lookup across candidate key names."""
    if not isinstance(mapping, dict):
        return default
    lowered = {k.lower(): v for k, v in mapping.items()}
    for key in keys:
        if key.lower() in lowered and lowered[key.lower()] is not None:
            return lowered[key.lower()]
    return default


def sanitize_filename_part(value):
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip()).strip("_")
    return cleaned or "UNKNOWN"


def prune_stale_ipv6(iface, url, timeout, emit):
    """Test each global 2000::/3 IPv6 address on iface and delete any that fail to return HTTP 204."""
    emit(f"# Startup IPv6 Prune: testing global 2000::/3 addresses on {iface} against {url}")
    proc = subprocess.run(
        ["ip", "-6", "-j", "addr", "show", "dev", iface],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        emit(f"#   Prune skipped: unable to read IPv6 addresses on {iface}")
        return {"tested": 0, "kept": 0, "deleted": 0, "failed_del": 0}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        emit("#   Prune skipped: invalid JSON from ip command")
        return {"tested": 0, "kept": 0, "deleted": 0, "failed_del": 0}

    global_net = ipaddress.IPv6Network("2000::/3")
    addrs = []
    for entry in data:
        for a in entry.get("addr_info", []):
            if a.get("family") != "inet6" or a.get("scope") != "global":
                continue
            local = a.get("local")
            prefixlen = a.get("prefixlen")
            if not local or prefixlen is None:
                continue
            try:
                if ipaddress.IPv6Address(local) in global_net:
                    addrs.append((local, prefixlen))
            except ValueError:
                continue

    if not addrs:
        emit(f"#   No global IPv6 addresses currently bound to {iface}")
        return {"tested": 0, "kept": 0, "deleted": 0, "failed_del": 0}

    kept = 0
    deleted = 0
    failed_del = 0
    cmd_prefix = [] if os.geteuid() == 0 else ["sudo"]

    for local, prefixlen in addrs:
        res = subprocess.run(
            [
                "curl",
                "-6",
                "--interface",
                local,
                "-s",
                "-o",
                "/dev/null",
                "--max-time",
                str(timeout),
                "-w",
                "%{http_code}",
                url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        code = res.stdout.strip() or "000"
        if code == "204":
            kept += 1
            emit(f"#   KEEP   {local}/{prefixlen} (HTTP 204)")
        else:
            del_res = subprocess.run(
                cmd_prefix + ["ip", "-6", "addr", "del", f"{local}/{prefixlen}", "dev", iface],
                capture_output=True,
                text=True,
                check=False,
            )
            if del_res.returncode == 0:
                deleted += 1
                emit(f"#   DELETE {local}/{prefixlen} (HTTP {code}, rc={res.returncode})")
            else:
                failed_del += 1
                err_msg = del_res.stderr.strip() or f"rc={del_res.returncode}"
                emit(f"#   FAILED DELETE {local}/{prefixlen} (HTTP {code}): {err_msg}")

    emit(
        f"# Startup IPv6 Prune complete: tested={len(addrs)} kept={kept} "
        f"deleted={deleted} failed_del={failed_del}"
    )
    return {"tested": len(addrs), "kept": kept, "deleted": deleted, "failed_del": failed_del}


def fetch_gateway(url, timeout=2.5):
    """Query the T-Mobile gateway local API and return normalized telemetry."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": type(exc).__name__}

    dev_blk = get_ci(data, "device", default={}) or {}
    time_blk = get_ci(data, "time", default={}) or {}
    sig_blk = get_ci(data, "signal", default={}) or {}
    g5 = get_ci(sig_blk, "5g", default={}) or {}
    g4 = get_ci(sig_blk, "4g", default={}) or {}

    model = get_ci(dev_blk, "model", "friendlyName", "name", default="UNKNOWN")
    serial = get_ci(dev_blk, "serial", "serialNumber", "sn", default="UNKNOWN")
    firmware = get_ci(dev_blk, "softwareVersion", "firmwareVersion", "fwVersion", "version", default="UNKNOWN")

    uptime = get_ci(time_blk, "upTime", "uptime")
    gnb = get_ci(g5, "gNBID", "gnbId", "gNBId")
    enb = get_ci(g4, "eNBID", "enbId", "eNBId")
    bands_5g = sorted(str(b) for b in (get_ci(g5, "bands", default=[]) or []))
    bands_4g = sorted(str(b) for b in (get_ci(g4, "bands", default=[]) or []))
    sinr_5g = get_ci(g5, "sinr")
    rsrp_5g = get_ci(g5, "rsrp")

    if bands_5g and bands_4g:
        mode = "5G-NSA"
    elif bands_5g:
        mode = "5G-SA"
    elif bands_4g:
        mode = "4G-LTE"
    else:
        mode = "NO-CELL"

    return {
        "ok": True,
        "model": str(model),
        "serial": str(serial),
        "firmware": str(firmware),
        "uptime": int(uptime) if uptime is not None else None,
        "mode": mode,
        "gnb": str(gnb) if gnb is not None else "-",
        "enb": str(enb) if enb is not None else "-",
        "bands_5g": ",".join(bands_5g) if bands_5g else "-",
        "bands_4g": ",".join(bands_4g) if bands_4g else "-",
        "sinr": sinr_5g if sinr_5g is not None else "-",
        "rsrp": rsrp_5g if rsrp_5g is not None else "-",
    }


def fetch_br0_prefixes(iface):
    """Return dict of cached global IPv6 /64 prefixes on iface -> max preferred_lft."""
    cmd = ["ip", "-j", "-6", "addr", "show", "dev", iface]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}

    try:
        ifaces = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}

    prefixes = {}
    for entry in ifaces:
        for info in entry.get("addr_info", []):
            if info.get("family") != "inet6":
                continue
            local = info.get("local")
            if not local:
                continue
            try:
                ip_obj = ipaddress.IPv6Address(local)
            except ValueError:
                continue
            if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_link_local:
                continue

            net64 = str(ipaddress.IPv6Interface(f"{local}/64").network)
            pref_raw = info.get("preferred_life_time", 0)
            try:
                pref_lft = int(pref_raw)
            except (TypeError, ValueError):
                pref_lft = 0
            if info.get("deprecated"):
                pref_lft = 0

            if net64 not in prefixes or pref_lft > prefixes[net64]:
                prefixes[net64] = pref_lft

    return prefixes


def probe_http3(url, timeout=4.0):
    """Run a single curl HTTP/3 probe and return latency (ms), HTTP code, and IP family."""
    cmd = [
        "curl",
        "-s",
        "-o",
        "/dev/null",
        "--http3-only",
        "--max-time",
        str(timeout),
        "-w",
        "%{http_code} %{time_total} %{remote_ip}",
        url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2.0, check=False)
    except FileNotFoundError:
        return {"ok": False, "code": "NOCURL", "ms": None, "ip": "-", "family": "-", "rc": -1}
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "TIMEOUT", "ms": timeout * 1000.0, "ip": "-", "family": "-", "rc": 28}

    parts = proc.stdout.strip().split()
    code = parts[0] if len(parts) >= 1 else "000"
    try:
        ms = float(parts[1]) * 1000.0 if len(parts) >= 2 else None
    except ValueError:
        ms = None
    remote_ip = parts[2] if len(parts) >= 3 else "-"

    if ":" in remote_ip:
        family = "v6"
    elif "." in remote_ip:
        family = "v4"
    else:
        family = "-"

    try:
        code_num = int(code)
    except ValueError:
        code_num = 0
    ok = proc.returncode == 0 and 200 <= code_num < 400

    return {
        "ok": ok,
        "code": code,
        "ms": ms,
        "ip": remote_ip,
        "family": family,
        "rc": proc.returncode,
    }


def format_h3(h3):
    if h3["ok"]:
        ms_str = f"{h3['ms']:.0f}ms" if h3["ms"] is not None else "?ms"
        return f"{ms_str}({h3['code']},{h3['family']})"
    ms_str = f"{h3['ms']:.0f}ms," if h3["ms"] is not None else ""
    return f"FAIL({ms_str}rc={h3['rc']},code={h3['code']})"


def format_prefixes(prefixes):
    if not prefixes:
        return "NONE"
    parts = []
    for pfx in sorted(prefixes):
        lft = prefixes[pfx]
        tag = f"pref={lft}s" if lft > 0 else "DEPR"
        parts.append(f"{pfx}({tag})")
    return " ".join(parts)


def main():
    parser = argparse.ArgumentParser(
        description="Correlate T-Mobile gateway telemetry, cached IPv6 /64 prefixes, and HTTP/3 latency."
    )
    parser.add_argument("--iface", default="br0", help="Network interface to watch (default: br0)")
    parser.add_argument("--url", default="http://192.168.12.1/TMI/v1/gateway?get=all", help="Gateway API URL")
    parser.add_argument("--h3-url", default="https://www.google.com/generate_204", help="URL for HTTP/3 latency and prune probes")
    parser.add_argument("--h3-timeout", type=float, default=4.0, help="HTTP/3 curl timeout in seconds (default: 4)")
    parser.add_argument("--prune-timeout", type=float, default=3.0, help="Startup IPv6 prune curl timeout in seconds (default: 3)")
    parser.add_argument("--no-prune", action="store_true", help="Skip pruning stale IPv6 addresses on startup")
    parser.add_argument("-i", "--interval", type=float, default=5.0, help="Polling interval in seconds (default: 5)")
    parser.add_argument("--heartbeat", type=float, default=60.0, help="Force a status line every N seconds (default: 60)")
    parser.add_argument("-d", "--duration", type=float, default=35.0, help="Run duration in minutes; 0 for unlimited (default: 35)")
    parser.add_argument("-o", "--out", default=None, help="Override output log path (default: gw-correlate-TIMESTAMP-SERIAL.log)")
    args = parser.parse_args()

    init_gw = fetch_gateway(args.url)
    device_model = init_gw["model"] if init_gw["ok"] else "UNKNOWN"
    device_serial = init_gw["serial"] if init_gw["ok"] else "UNKNOWN"
    device_firmware = init_gw["firmware"] if init_gw["ok"] else "UNKNOWN"
    init_uptime = f"{init_gw['uptime']}s" if init_gw.get("ok") and init_gw.get("uptime") is not None else "ERR"

    ts_tag = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    serial_tag = sanitize_filename_part(device_serial)
    out_path = args.out or f"gw-correlate-{ts_tag}-{serial_tag}.log"

    last_api_ok = None
    last_valid_uptime = None
    last_cell_sig = None
    last_h3_ok = None
    last_h3_family = None
    known_prefixes = set()
    all_seen_prefixes = []
    peak_prefix_count = 0
    events_log = []
    h3_ok_ms = []
    h3_fail_count = 0
    h3_v4_count = 0
    h3_total = 0
    last_print_mono = 0.0
    prune_stats = None

    header = (
        f"# Started: {dt.datetime.now().isoformat(timespec='seconds')} | "
        f"iface={args.iface} | interval={args.interval}s | duration={args.duration}m | h3_url={args.h3_url}\n"
        f"# Gateway: model={device_model} | serial={device_serial} | firmware={device_firmware} | init_upTime={init_uptime}"
    )

    with open(out_path, "a", encoding="utf-8") as logf:
        def emit(line):
            print(line, flush=True)
            logf.write(line + "\n")
            logf.flush()

        emit(header)

        if not args.no_prune:
            prune_stats = prune_stale_ipv6(args.iface, args.h3_url, args.prune_timeout, emit)
        else:
            emit("# Startup IPv6 Prune: skipped (--no-prune)")

        emit(
            "# Columns: TIMESTAMP | EVENT | upTime | MODE | gNB/5G | eNB/4G | "
            "SINR/RSRP | H3_LATENCY | PFX_COUNT | CACHED_GLOBAL_/64_PREFIXES"
        )

        # Start the duration timer after startup pruning finishes.
        end_time = time.monotonic() + (args.duration * 60.0) if args.duration > 0 else None

        try:
            while True:
                loop_start = time.monotonic()
                now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                gw = fetch_gateway(args.url)
                prefixes = fetch_br0_prefixes(args.iface)
                h3 = probe_http3(args.h3_url, timeout=args.h3_timeout)

                curr_pfx_set = set(prefixes.keys())
                pfx_count = len(curr_pfx_set)
                if pfx_count > peak_prefix_count:
                    peak_prefix_count = pfx_count

                h3_total += 1
                if h3["ok"]:
                    if h3["ms"] is not None:
                        h3_ok_ms.append(h3["ms"])
                    if h3["family"] == "v4":
                        h3_v4_count += 1
                else:
                    h3_fail_count += 1

                tags = []

                if not gw["ok"]:
                    if last_api_ok is not False:
                        tags.append(f"API_DOWN({gw['error']})")
                    last_api_ok = False
                else:
                    if last_api_ok is False:
                        tags.append("API_UP")
                    last_api_ok = True

                    if device_serial == "UNKNOWN" and gw["serial"] != "UNKNOWN":
                        device_model = gw["model"]
                        device_serial = gw["serial"]
                        device_firmware = gw["firmware"]
                        tags.append(f"DEVICE({device_model}/{device_serial}/fw={device_firmware})")

                    up = gw["uptime"]
                    if up is not None:
                        if last_valid_uptime is not None and up < last_valid_uptime:
                            tags.append(f"REBOOT({last_valid_uptime}s->{up}s)")
                        last_valid_uptime = up

                    cell_sig = (gw["mode"], gw["gnb"], gw["bands_5g"], gw["enb"], gw["bands_4g"])
                    if last_cell_sig is not None and cell_sig != last_cell_sig:
                        tags.append("CELL_CHANGE")
                    last_cell_sig = cell_sig

                if not h3["ok"]:
                    if last_h3_ok is not False:
                        tags.append(f"H3_FAIL(rc={h3['rc']},code={h3['code']})")
                    last_h3_ok = False
                else:
                    if last_h3_ok is False:
                        tags.append("H3_RECOVER")
                    last_h3_ok = True
                    if last_h3_family is not None and h3["family"] != last_h3_family:
                        tags.append(f"H3_FAM({last_h3_family}->{h3['family']})")
                    elif last_h3_family is None and h3["family"] == "v4":
                        tags.append("H3_INIT_V4")
                    last_h3_family = h3["family"]

                added = sorted(curr_pfx_set - known_prefixes)
                removed = sorted(known_prefixes - curr_pfx_set)
                if added:
                    if known_prefixes:
                        tags.append(f"NEW_PREFIX({','.join(added)})")
                    else:
                        tags.append(f"INIT_PREFIX({','.join(added)})")
                    for pfx in added:
                        all_seen_prefixes.append(
                            (
                                now_str,
                                pfx,
                                gw.get("uptime"),
                                gw.get("mode", "API_ERR"),
                                gw.get("gnb", "-"),
                                gw.get("bands_5g", "-"),
                                pfx_count,
                                format_h3(h3),
                            )
                        )
                if removed:
                    tags.append(f"DROP_PREFIX({','.join(removed)})")
                known_prefixes = curr_pfx_set

                now_mono = time.monotonic()
                is_heartbeat = (now_mono - last_print_mono) >= args.heartbeat
                if tags or is_heartbeat:
                    event_str = ";".join(tags) if tags else "HEARTBEAT"
                    h3_str = format_h3(h3)
                    if gw["ok"]:
                        line = (
                            f"{now_str} | {event_str:<28} | up={gw['uptime']}s | "
                            f"{gw['mode']:<6} | gNB={gw['gnb']}({gw['bands_5g']}) | "
                            f"eNB={gw['enb']}({gw['bands_4g']}) | "
                            f"SINR={gw['sinr']} RSRP={gw['rsrp']} | "
                            f"H3={h3_str:<17} | pfxs={pfx_count} | {format_prefixes(prefixes)}"
                        )
                    else:
                        line = (
                            f"{now_str} | {event_str:<28} | up=ERR | "
                            f"API_ERR | gNB=-(-) | eNB=-(-) | SINR=- RSRP=- | "
                            f"H3={h3_str:<17} | pfxs={pfx_count} | {format_prefixes(prefixes)}"
                        )
                    emit(line)
                    if tags:
                        events_log.append((now_str, event_str))
                    last_print_mono = now_mono

                if end_time is not None and time.monotonic() >= end_time:
                    break

                elapsed = time.monotonic() - loop_start
                sleep_for = max(0.0, args.interval - elapsed)
                if end_time is not None:
                    sleep_for = min(sleep_for, max(0.0, end_time - time.monotonic()))
                if sleep_for > 0:
                    time.sleep(sleep_for)

        except KeyboardInterrupt:
            emit(f"\n# Stopped early by user at {dt.datetime.now().isoformat(timespec='seconds')}")

        reboots = [e for e in events_log if "REBOOT" in e[1]]
        cell_flips = [e for e in events_log if "CELL_CHANGE" in e[1]]
        api_drops = [e for e in events_log if "API_DOWN" in e[1]]

        if h3_ok_ms:
            h3_stats = (
                f"min={min(h3_ok_ms):.0f}ms median={statistics.median(h3_ok_ms):.0f}ms "
                f"max={max(h3_ok_ms):.0f}ms"
            )
        else:
            h3_stats = "N/A"

        emit("\n# === CORRELATION SUMMARY ===")
        emit(f"# Gateway:          {device_model} | serial={device_serial} | firmware={device_firmware}")
        emit(f"# Log file:         {out_path}")
        if prune_stats is not None:
            emit(
                f"# Startup prune:    tested={prune_stats['tested']} kept={prune_stats['kept']} "
                f"deleted={prune_stats['deleted']} failed_del={prune_stats['failed_del']}"
            )
        emit(f"# Total /64s seen:  {len(all_seen_prefixes)} (peak simultaneous cached: {peak_prefix_count})")
        emit(f"# Reboots detected: {len(reboots)}")
        emit(f"# Cell/band flips:  {len(cell_flips)}")
        emit(f"# API dropouts:     {len(api_drops)}")
        emit(f"# HTTP/3 probes:    total={h3_total} ok={len(h3_ok_ms)} fail={h3_fail_count} v4_fallbacks={h3_v4_count} ({h3_stats})")
        emit("# Prefix Arrival Timeline:")
        for ts, pfx, up, mode, gnb, b5, cnt, h3_s in all_seen_prefixes:
            emit(f"#   {ts} | {pfx:<26} | pfxs={cnt} | upTime={up}s | {mode} | gNB={gnb}({b5}) | H3={h3_s}")


if __name__ == "__main__":
    main()
