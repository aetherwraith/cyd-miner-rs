#!/usr/bin/env python3
"""Zero-dependency CLI for managing a LAN fleet of cyd-miner-rs ESP32 miners.

Examples:
  python3 tools/fleet.py status --subnet 192.168.4.
  python3 tools/fleet.py diff 192.168.4.60 --subnet 192.168.4.
  python3 tools/fleet.py backup fleet-backup.json --subnet 192.168.4.
  python3 tools/fleet.py sync 192.168.4.60 --cats pool,loc,disp
  python3 tools/fleet.py ota /tmp/cyd-v140.bin --subnet 192.168.4. --canary
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request

CAT_KEYS = {
    "pool": [
        "pool_host", "pool_port", "wallet", "pool_suggest_diff", "pool_extranonce_sub",
        "backup_pool_host", "backup_pool_port", "backup_wallet", "backup_suggest_diff",
        "backup_extranonce_sub", "currency", "coin", "mine_start_mins", "mine_end_mins",
    ],
    "loc": ["timezone", "tz_offset_mins", "latitude", "longitude", "ntp_host"],
    "disp": [
        "night_dim", "night_clock", "night_clock_color", "clock_12h",
        "night_brightness", "night_fade_mins", "night_start_mins", "night_end_mins",
        "invert_colors", "auto_brightness", "temp_limit", "dac_chime",
    ],
    "sec": [
        "chain_api_url", "local_only_chain", "alert_url", "ota_require_sha256",
        "co2_alert_ppm", "mold_alert",
    ],
}

DIFF_SKIP = {
    "hostname", "worker", "backup_worker", "static_ip", "static_gw", "static_mask",
    "static_dns", "accent_rgb", "accent", "led_color", "touch_cal", "wifi_pw",
    "pool_pw", "backup_pool_pw", "mqtt_pass", "auth_pass", "ota_hmac_key",
}


def norm_ver(v: str) -> str:
    s = str(v or "").strip()
    if s.lower().startswith("v"):
        s = s[1:]
    if s.lower().endswith("-rs"):
        s = s[:-3]
    return s


def http_req(ip: str, path: str, method: str = "GET", data: bytes | None = None,
             headers: dict | None = None, token: str = "", timeout: float = 4.0):
    hdrs = dict(headers or {})
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"http://{ip}{path}", data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def probe_ip(ip: str, timeout: float = 1.2):
    try:
        st, body = http_req(ip, "/probe", timeout=timeout)
        if st == 200:
            d = json.loads(body.decode("utf-8"))
            if isinstance(d, dict) and d.get("version"):
                d["_ip"] = ip
                return d
    except Exception:
        pass
    return None


def discover_nodes(hosts_arg: str, subnet_arg: str) -> list[dict]:
    if hosts_arg:
        ips = [h.strip() for h in hosts_arg.split(",") if h.strip()]
        timeout = 2.0
    else:
        sub = subnet_arg if subnet_arg.endswith(".") else subnet_arg + "."
        ips = [f"{sub}{i}" for i in range(1, 255)]
        timeout = 0.8
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        for res in ex.map(lambda ip: probe_ip(ip, timeout), ips):
            if res:
                found.append(res)
    found.sort(key=lambda d: (str(d.get("hostname", "")).lower(), d["_ip"]))
    return found


def parse_app_desc(raw: bytes):
    if len(raw) < 112 or raw[0] != 0xE9:
        raise ValueError("Invalid ESP32 firmware image (missing 0xE9 magic)")
    chip_id = struct.unpack_from("<H", raw, 12)[0]
    if chip_id != 0:
        raise ValueError(f"Firmware is not built for ESP32 (chip_id={chip_id})")
    magic = struct.unpack_from("<I", raw, 32)[0]
    if magic != 0xABCD5432:
        raise ValueError("Missing ESP-IDF esp_app_desc header")
    ver = raw[48:80].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
    proj = raw[80:112].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
    return ver, proj


def cmd_status(nodes: list[dict]):
    if not nodes:
        print("No cyd-miner-rs nodes found.")
        return 1
    hdr = f"{'IP':15} {'HOST':14} {'VER':9} {'SLOT':6} {'RATE':9} {'SHARES':10} {'BEST':8} {'TEMP':6} {'ENV'}"
    print(hdr)
    print("-" * len(hdr))
    tot_khs, tot_ok, tot_rej = 0.0, 0, 0
    for d in nodes:
        khs = float(d.get("rate_khs", 0))
        tot_khs += khs
        ok = int(d.get("shares_ok", 0))
        rej = int(d.get("shares_rej", 0))
        tot_ok += ok
        tot_rej += rej
        rate_s = f"{khs/1000:.2f}MH/s" if khs >= 1000 else f"{khs:.1f}kH/s"
        env_s = f"{d.get('env_sensor')} {d.get('env_temp_c', 0):.1f}C" if d.get("has_env") else "-"
        print(
            f"{d['_ip']:15} {str(d.get('hostname','?'))[:14]:14} {str(d.get('version',''))[:9]:9} "
            f"{str(d.get('ota_slot','?'))[:6]:6} {rate_s:9} {f'{ok}/{rej}':10} "
            f"{float(d.get('best_diff',0)):8.2f} {float(d.get('temp_c',0)):5.1f}C {env_s}"
        )
    tot_s = f"{tot_khs/1000:.2f} MH/s" if tot_khs >= 1000 else f"{tot_khs:.1f} KH/s"
    print(f"\nTotal: {len(nodes)} node(s) | {tot_s} | shares {tot_ok}/{tot_rej}")
    return 0


def cmd_diff(nodes: list[dict], ref_ip: str, token: str):
    _, body = http_req(ref_ip, "/api/config", token=token)
    ref_cfg = json.loads(body.decode("utf-8"))
    for d in nodes:
        ip = d["_ip"]
        if ip == ref_ip:
            continue
        try:
            _, pbody = http_req(ip, "/api/config", token=token)
            pcfg = json.loads(pbody.decode("utf-8"))
        except Exception as exc:
            print(f"{d.get('hostname', ip)} ({ip}): ERROR {exc}")
            continue
        diffs = []
        for k in sorted(ref_cfg.keys()):
            if k in DIFF_SKIP or pcfg.get(k) == "********" or ref_cfg.get(k) == "********":
                continue
            if pcfg.get(k) != ref_cfg.get(k):
                diffs.append(f"  {k}: {pcfg.get(k)!r} (ref {ref_cfg.get(k)!r})")
        if diffs:
            print(f"{d.get('hostname', ip)} ({ip}): {len(diffs)} diff(s)")
            for line in diffs:
                print(line)
        else:
            print(f"{d.get('hostname', ip)} ({ip}): IDENTICAL")
    return 0


def cmd_backup(nodes: list[dict], out_path: str, token: str):
    out = {"exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nodes": {}}
    for d in nodes:
        ip = d["_ip"]
        try:
            _, body = http_req(ip, "/api/config", token=token)
            out["nodes"][ip] = {"hostname": d.get("hostname", ip), "config": json.loads(body.decode("utf-8"))}
            print(f"  backed up {d.get('hostname', ip)} ({ip})")
        except Exception as exc:
            print(f"  SKIP {ip}: {exc}")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"Wrote {len(out['nodes'])} node configs to {out_path}")
    return 0


def cmd_restore(nodes: list[dict], in_path: str, token: str):
    with open(in_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    by_ip = {d["_ip"]: d for d in nodes}
    ok = 0
    for ip, rec in (data.get("nodes") or {}).items():
        node = by_ip.get(ip)
        if not node:
            print(f"  SKIP {ip} (offline)")
            continue
        clean = {k: v for k, v in (rec.get("config") or {}).items() if v != "********"}
        if clean.get("auth_enabled") and not clean.get("auth_pass") and not node.get("auth_enabled"):
            clean.pop("auth_enabled", None)
        try:
            http_req(ip, "/api/config", method="POST", data=json.dumps(clean).encode("utf-8"),
                     headers={"Content-Type": "application/json"}, token=token, timeout=6.0)
            print(f"  restored {node.get('hostname', ip)} ({ip})")
            ok += 1
        except Exception as exc:
            print(f"  FAIL {ip}: {exc}")
    print(f"Restored {ok} node(s).")
    return 0


def cmd_sync(nodes: list[dict], ref_ip: str, cats: str, token: str):
    _, body = http_req(ref_ip, "/api/config", token=token)
    ref_cfg = json.loads(body.decode("utf-8"))
    keys = []
    for c in [x.strip() for x in cats.split(",") if x.strip()]:
        keys.extend(CAT_KEYS.get(c, []))
    payload = {k: ref_cfg[k] for k in keys if k in ref_cfg and ref_cfg[k] != "********"}
    raw = json.dumps(payload).encode("utf-8")
    for d in nodes:
        ip = d["_ip"]
        if ip == ref_ip:
            continue
        try:
            http_req(ip, "/api/config", method="POST", data=raw,
                     headers={"Content-Type": "application/json"}, token=token, timeout=6.0)
            print(f"  synced {d.get('hostname', ip)} ({ip})")
        except Exception as exc:
            print(f"  FAIL {ip}: {exc}")
    return 0


def cmd_ota(nodes: list[dict], bin_path: str, token: str, hmac_key: str, canary: bool, force: bool):
    with open(bin_path, "rb") as f:
        raw = f.read()
    bin_ver, proj = parse_app_desc(raw)
    sha_hex = hashlib.sha256(raw).hexdigest()
    sig_hex = hmac.new(hmac_key.encode("utf-8"), raw, hashlib.sha256).hexdigest() if hmac_key else ""
    print(f"Firmware: {bin_path} ({len(raw)} B) | {proj} v{bin_ver} | sha256={sha_hex[:16]}...")
    targets = [
        d for d in nodes
        if d.get("hasDualOta", True) and (force or norm_ver(d.get("version", "")) != norm_ver(bin_ver))
    ]
    if not targets:
        print(f"All {len(nodes)} node(s) already on v{bin_ver} (use --force to reflash).")
        return 0
    for idx, d in enumerate(targets, 1):
        ip, name, prev_slot = d["_ip"], d.get("hostname", d["_ip"]), d.get("ota_slot", "")
        print(f"[{idx}/{len(targets)}] Flashing {name} ({ip})...", flush=True)
        hdrs = {"Content-Type": "application/octet-stream", "X-Firmware-Sha256": sha_hex}
        if sig_hex:
            hdrs["X-Firmware-Sig"] = sig_hex
        try:
            http_req(ip, "/update", method="POST", data=raw, headers=hdrs, token=token, timeout=90.0)
        except Exception as exc:
            print(f"  UPLOAD FAILED on {name}: {exc}")
            if canary and idx == 1:
                return 1
            continue
        time.sleep(5.5)
        ok = False
        for _ in range(25):
            pd = probe_ip(ip, timeout=1.8)
            if pd and (
                (prev_slot and pd.get("ota_slot") != prev_slot)
                or norm_ver(pd.get("version", "")) == norm_ver(bin_ver)
            ):
                print(f"  OK: {name} booted {pd.get('version')} on {pd.get('ota_slot')}")
                ok = True
                break
            time.sleep(2.0)
        if not ok:
            print(f"  FAIL: {name} did not return on new slot!")
            return 1
        if canary and idx == 1 and len(targets) > 1:
            ans = input(f"Canary {name} succeeded. Continue remaining {len(targets)-1} node(s)? [y/N] ")
            if ans.strip().lower() != "y":
                print("Stopped after canary.")
                return 0
    return 0


def main() -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--hosts", default=argparse.SUPPRESS, help="Comma-separated node IPs (skips /24 scan)")
    common.add_argument("--subnet", default=argparse.SUPPRESS, help="Subnet prefix to scan (default: 192.168.4.)")
    common.add_argument("--token", default=argparse.SUPPRESS, help="Bearer admin token")

    ap = argparse.ArgumentParser(description="cyd-miner-rs LAN fleet management CLI", parents=[common])
    ap.set_defaults(hosts="", subnet="192.168.4.", token=os.environ.get("CYD_TOKEN", ""))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", parents=[common], help="Show live fleet status table")
    p_diff = sub.add_parser("diff", parents=[common], help="Diff fleet configs against a reference IP")
    p_diff.add_argument("ref_ip")
    p_bak = sub.add_parser("backup", parents=[common], help="Backup all fleet configs to JSON")
    p_bak.add_argument("file")
    p_rst = sub.add_parser("restore", parents=[common], help="Restore fleet configs from JSON")
    p_rst.add_argument("file")
    p_syn = sub.add_parser("sync", parents=[common], help="Sync category settings from reference IP")
    p_syn.add_argument("ref_ip")
    p_syn.add_argument("--cats", default="pool,loc,disp,sec")
    p_pool = sub.add_parser("pool", parents=[common], help="Switch active pool profile (primary or backup)")
    p_pool.add_argument("target", choices=["primary", "backup"])
    p_ota = sub.add_parser("ota", parents=[common], help="Sequential rolling OTA with SHA-256 & optional HMAC")
    p_ota.add_argument("bin")
    p_ota.add_argument("--hmac-key", default=os.environ.get("CYD_HMAC_KEY", ""))
    p_ota.add_argument("--canary", action="store_true")
    p_ota.add_argument("--force", action="store_true")
    sub.add_parser("identify", parents=[common], help="Strobe LED on all fleet nodes")
    sub.add_parser("reboot", parents=[common], help="Reboot all fleet nodes")
    args = ap.parse_args()

    nodes = discover_nodes(args.hosts, args.subnet)
    if args.cmd == "status":
        return cmd_status(nodes)
    if args.cmd == "diff":
        return cmd_diff(nodes, args.ref_ip, args.token)
    if args.cmd == "backup":
        return cmd_backup(nodes, args.file, args.token)
    if args.cmd == "restore":
        return cmd_restore(nodes, args.file, args.token)
    if args.cmd == "sync":
        return cmd_sync(nodes, args.ref_ip, args.cats, args.token)
    if args.cmd == "pool":
        payload = json.dumps({"target": args.target}).encode("utf-8")
        for d in nodes:
            try:
                http_req(d["_ip"], "/api/pool/switch", method="POST", data=payload,
                         headers={"Content-Type": "application/json"}, token=args.token)
                print(f"  pool:{args.target} -> {d.get('hostname', d['_ip'])} ({d['_ip']})")
            except Exception as exc:
                print(f"  FAIL {d['_ip']}: {exc}")
        return 0
    if args.cmd == "ota":
        return cmd_ota(nodes, args.bin, args.token, args.hmac_key, args.canary, args.force)
    if args.cmd in ("identify", "reboot"):
        ep = "/api/identify" if args.cmd == "identify" else "/api/reboot"
        for d in nodes:
            try:
                http_req(d["_ip"], ep, method="POST", token=args.token)
                print(f"  {args.cmd} -> {d.get('hostname', d['_ip'])} ({d['_ip']})")
            except Exception as exc:
                print(f"  FAIL {d['_ip']}: {exc}")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
