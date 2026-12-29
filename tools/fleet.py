#!/usr/bin/env python3
"""Zero-dependency CLI for managing a LAN fleet of cyd-miner-rs ESP32 miners.

Examples:
  python3 tools/fleet.py status
  python3 tools/fleet.py status --json --subnet 192.168.4.
  python3 tools/fleet.py diff 192.168.4.60 --exit-code
  python3 tools/fleet.py backup fleet-backup.json
  python3 tools/fleet.py sync 192.168.4.60 --cats pool,loc,disp
  python3 tools/fleet.py ota /tmp/cyd-v150.bin --canary
  python3 tools/fleet.py github-ota --canary --yes
  python3 tools/fleet.py csv-pull ./sd_logs
  python3 tools/fleet.py diag
  python3 tools/fleet.py watch --interval 5
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import json
import os
import re
import socket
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
        "invert_colors", "auto_brightness", "temp_limit", "dac_chime", "eco_mode",
    ],
    "sec": [
        "chain_api_url", "local_only_chain", "alert_url", "ota_require_sha256",
        "tls_pin", "mqtt_tls_pin", "co2_alert_ppm", "mold_alert",
    ],
}

DIFF_SKIP = {
    "hostname", "worker", "backup_worker", "static_ip", "static_gw", "static_mask",
    "static_dns", "accent_rgb", "accent", "led_color", "led_enabled", "blocks_found",
    "shares_ok_total", "shares_rej_total", "shares_stale_total", "best_diff",
    "touch_cal", "wifi_pw", "pool_pw", "backup_pool_pw", "mqtt_pass", "auth_pass", "ota_hmac_key",
}

GITHUB_LATEST_API = "https://api.github.com/repos/aetherwraith/cyd-miner-rs/releases/latest"


def detect_default_subnet() -> str:
    """Auto-detect local LAN /24 prefix via UDP route lookup (no packets sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        parts = ip.split(".")
        if len(parts) == 4 and not ip.startswith("127."):
            return ".".join(parts[:3]) + "."
    except OSError:
        pass
    finally:
        s.close()
    return "192.168.4."


def norm_ver(v: str) -> str:
    s = str(v or "").strip()
    if s.lower().startswith("v"):
        s = s[1:]
    if s.lower().endswith("-rs"):
        s = s[:-3]
    return s


def fmt_err(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        msg = f"HTTP {exc.code}"
        try:
            raw = exc.read().decode("utf-8", "ignore").strip()
            if raw:
                try:
                    d = json.loads(raw)
                    if isinstance(d, dict) and d.get("error"):
                        return f"{msg}: {d['error']}"
                except ValueError:
                    pass
                return f"{msg}: {raw[:120]}"
        except Exception:
            pass
        return msg
    return str(exc)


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


def discover_nodes(hosts_arg: str, subnet_arg: str, seed_arg: str = "") -> list[dict]:
    if hosts_arg:
        ips = [h.strip() for h in hosts_arg.split(",") if h.strip()]
        timeout = 2.0
    elif seed_arg:
        # Ultra-fast <100 ms fleet discovery via a known rig's passive UDP 33339 /api/peers cache.
        ips_set = {seed_arg.strip()}
        try:
            _, body = http_req(seed_arg.strip(), "/api/peers", timeout=2.0)
            peers = json.loads(body.decode("utf-8"))
            if isinstance(peers, list):
                for p in peers:
                    if isinstance(p, dict) and p.get("ip"):
                        ips_set.add(str(p["ip"]).strip())
        except Exception:
            pass
        ips = sorted(ips_set)
        timeout = 1.5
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


def parse_app_desc(raw: bytes, allow_foreign_proj: bool = False):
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
    if proj and proj != "cyd-miner-rs" and not allow_foreign_proj:
        raise ValueError(f"Unexpected firmware project '{proj}' (expected 'cyd-miner-rs'; pass --force to override)")
    return ver, proj


def fmt_env_probe(d: dict) -> str:
    if not d.get("has_env"):
        return "-"
    sensor = str(d.get("env_sensor") or "env")
    if sensor in ("BH1750", "ENS160", "INA219", "INA226"):
        return sensor
    t = d.get("env_temp_c")
    if isinstance(t, (int, float)):
        return f"{sensor} {t:.1f}C"
    return sensor


def cmd_status(nodes: list[dict], as_json: bool = False) -> int:
    if as_json:
        print(json.dumps(nodes, indent=2))
        return 0 if nodes else 1
    if not nodes:
        print("No cyd-miner-rs nodes found.")
        return 1
    hdr = f"{'IP':15} {'HOST':14} {'VER':9} {'SLOT':6} {'RATE':9} {'SHARES':10} {'BEST':8} {'TEMP':6} {'ENV'}"
    print(hdr)
    print("-" * len(hdr))
    tot_khs, tot_ok, tot_rej = 0.0, 0, 0
    for d in nodes:
        khs = float(d.get("rate_khs") or 0)
        tot_khs += khs
        ok = int(d.get("shares_ok") or 0)
        rej = int(d.get("shares_rej") or 0)
        tot_ok += ok
        tot_rej += rej
        rate_s = f"{khs/1000:.2f}MH/s" if khs >= 1000 else f"{khs:.1f}kH/s"
        temp_v = float(d.get("temp_c") or 0)
        best_v = float(d.get("best_diff") or 0)
        flag = ""
        if d.get("safe_mode"):
            flag = " [SAFE]"
        elif d.get("mining_enabled") is False:
            flag = " [SCHED]" if d.get("mine_window_paused") else " [PAUSED]"
        elif d.get("pool_connected") is False:
            flag = " [NO-POOL]"
        print(
            f"{d['_ip']:15} {str(d.get('hostname') or '?')[:14]:14} {str(d.get('version') or '')[:9]:9} "
            f"{str(d.get('ota_slot') or '?')[:6]:6} {rate_s:9} {f'{ok}/{rej}':10} "
            f"{best_v:8.2f} {temp_v:5.1f}C {fmt_env_probe(d)}{flag}"
        )
    tot_s = f"{tot_khs/1000:.2f} MH/s" if tot_khs >= 1000 else f"{tot_khs:.1f} KH/s"
    print(f"\nTotal: {len(nodes)} node(s) | {tot_s} | shares {tot_ok}/{tot_rej}")
    return 0


def cmd_diff(nodes: list[dict], ref_ip: str, token: str, as_json: bool = False,
             exit_code: bool = False) -> int:
    try:
        _, body = http_req(ref_ip, "/api/config", token=token)
        ref_cfg = json.loads(body.decode("utf-8"))
    except Exception as exc:
        print(f"ERROR fetching reference {ref_ip}: {fmt_err(exc)}", file=sys.stderr)
        return 1
    results = {}
    has_err = False
    has_drift = False
    for d in nodes:
        ip = d["_ip"]
        if ip == ref_ip:
            continue
        try:
            _, pbody = http_req(ip, "/api/config", token=token)
            pcfg = json.loads(pbody.decode("utf-8"))
        except Exception as exc:
            has_err = True
            results[ip] = {"hostname": d.get("hostname", ip), "error": fmt_err(exc)}
            if not as_json:
                print(f"{d.get('hostname', ip)} ({ip}): ERROR {fmt_err(exc)}")
            continue
        diffs = {}
        all_keys = sorted(set(ref_cfg.keys()) | set(pcfg.keys()))
        for k in all_keys:
            if k in DIFF_SKIP or pcfg.get(k) == "********" or ref_cfg.get(k) == "********":
                continue
            if pcfg.get(k) != ref_cfg.get(k):
                diffs[k] = {"peer": pcfg.get(k), "ref": ref_cfg.get(k)}
        results[ip] = {"hostname": d.get("hostname", ip), "diffs": diffs}
        if diffs:
            has_drift = True
            if not as_json:
                print(f"{d.get('hostname', ip)} ({ip}): {len(diffs)} diff(s)")
                for k, v in diffs.items():
                    print(f"  {k}: {v['peer']!r} (ref {v['ref']!r})")
        elif not as_json:
            print(f"{d.get('hostname', ip)} ({ip}): IDENTICAL")
    if as_json:
        print(json.dumps({"ref": ref_ip, "peers": results}, indent=2))
    if has_err:
        return 1
    if exit_code and has_drift:
        return 2
    return 0


def cmd_backup(nodes: list[dict], out_path: str, token: str) -> int:
    out = {"exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "nodes": {}}
    errs = 0
    def fetch_one(d):
        ip = d["_ip"]
        try:
            _, body = http_req(ip, "/api/config", token=token)
            return ip, d.get("hostname", ip), json.loads(body.decode("utf-8")), None
        except Exception as exc:
            return ip, d.get("hostname", ip), None, exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for ip, name, cfg, exc in ex.map(fetch_one, nodes):
            if exc is None:
                out["nodes"][ip] = {"hostname": name, "config": cfg}
                print(f"  backed up {name} ({ip})")
            else:
                errs += 1
                print(f"  SKIP {ip}: {fmt_err(exc)}")
    if not out["nodes"]:
        print("ERROR: 0 nodes backed up; refusing to overwrite backup file.", file=sys.stderr)
        return 1
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"Wrote {len(out['nodes'])} node configs to {out_path}")
    return 1 if errs else 0


def cmd_restore(nodes: list[dict], in_path: str, token: str, dry_run: bool = False) -> int:
    with open(in_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), dict):
        print("ERROR: invalid backup JSON (missing 'nodes' object)", file=sys.stderr)
        return 1
    by_ip = {d["_ip"]: d for d in nodes}
    ok, fails = 0, 0
    used_ips = set()
    plan = []
    for ip, rec in data["nodes"].items():
        if not isinstance(rec, dict) or not isinstance(rec.get("config"), dict):
            print(f"  SKIP {ip} (invalid entry)")
            fails += 1
            continue
        node = by_ip.get(ip)
        if not node and rec.get("hostname"):
            want = str(rec["hostname"]).lower()
            hits = [n for n in nodes if str(n.get("hostname") or "").lower() == want and n["_ip"] not in used_ips]
            if len(hits) == 1:
                node = hits[0]
        if not node:
            print(f"  SKIP {ip} (offline)")
            fails += 1
            continue
        target_ip = node["_ip"]
        used_ips.add(target_ip)
        clean = {k: v for k, v in rec["config"].items() if v != "********"}
        if clean.get("auth_enabled") and not clean.get("auth_pass") and not node.get("auth_enabled"):
            clean.pop("auth_enabled", None)
        plan.append((node, target_ip, clean))

    if dry_run:
        for node, target_ip, clean in plan:
            print(f"  [DRY-RUN] would restore {len(clean)} keys -> {node.get('hostname', target_ip)} ({target_ip})")
        return 0 if fails == 0 and plan else 1

    def apply_one(item):
        node, target_ip, clean = item
        try:
            http_req(target_ip, "/api/config", method="POST", data=json.dumps(clean).encode("utf-8"),
                     headers={"Content-Type": "application/json"}, token=token, timeout=6.0)
            return node, target_ip, None
        except Exception as exc:
            return node, target_ip, exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for node, target_ip, exc in ex.map(apply_one, plan):
            if exc is None:
                print(f"  restored {node.get('hostname', target_ip)} ({target_ip})")
                ok += 1
            else:
                fails += 1
                print(f"  FAIL {target_ip}: {fmt_err(exc)}")
    print(f"Restored {ok} node(s).")
    return 0 if fails == 0 and ok > 0 else 1


def parse_sync_cats(cats: str) -> list[str]:
    names = [x.strip() for x in cats.split(",") if x.strip()]
    bad = [c for c in names if c not in CAT_KEYS]
    if bad:
        raise ValueError(f"Unknown sync category(s): {', '.join(bad)} (valid: {', '.join(CAT_KEYS)})")
    if not names:
        raise ValueError("At least one sync category is required")
    return names


def cmd_sync(nodes: list[dict], ref_ip: str, cats: list[str], token: str, dry_run: bool = False) -> int:
    try:
        _, body = http_req(ref_ip, "/api/config", token=token)
        ref_cfg = json.loads(body.decode("utf-8"))
    except Exception as exc:
        print(f"ERROR fetching reference {ref_ip}: {fmt_err(exc)}", file=sys.stderr)
        return 1
    keys = []
    for c in cats:
        keys.extend(CAT_KEYS[c])
    payload = {k: ref_cfg[k] for k in keys if k in ref_cfg and ref_cfg[k] != "********"}
    targets = [d for d in nodes if d["_ip"] != ref_ip]
    if dry_run:
        print(f"[DRY-RUN] would sync {len(payload)} key(s) from {ref_ip} to {len(targets)} node(s): {', '.join(sorted(payload))}")
        return 0
    raw = json.dumps(payload).encode("utf-8")
    fails = 0
    def push_one(d):
        ip = d["_ip"]
        try:
            http_req(ip, "/api/config", method="POST", data=raw,
                     headers={"Content-Type": "application/json"}, token=token, timeout=6.0)
            return d, None
        except Exception as exc:
            return d, exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for d, exc in ex.map(push_one, targets):
            ip = d["_ip"]
            if exc is None:
                print(f"  synced {d.get('hostname', ip)} ({ip})")
            else:
                fails += 1
                print(f"  FAIL {ip}: {fmt_err(exc)}")
    return 1 if fails else 0


def wait_ota_boot(ip: str, name: str, prev_slot: str, prev_up: int, bin_ver: str) -> bool:
    time.sleep(5.5)
    for _ in range(25):
        pd = probe_ip(ip, timeout=1.8)
        if pd:
            cur_slot = str(pd.get("ota_slot") or "")
            cur_up = int(pd.get("uptime_s") or 999999)
            slot_flipped = bool(prev_slot and cur_slot and cur_slot != prev_slot)
            if slot_flipped:
                print(f"  OK: {name} booted {pd.get('version')} on {cur_slot}")
                return True
            if prev_slot and cur_slot == prev_slot and cur_up < 45 and (prev_up == 0 or cur_up < prev_up):
                print(f"  ROLLBACK DETECTED on {name}: booted back on {cur_slot} ({pd.get('version')})")
                return False
            if not prev_slot and cur_up < 45 and (prev_up == 0 or cur_up < prev_up):
                print(f"  OK: {name} rebooted to {pd.get('version')}")
                return True
        time.sleep(2.0)
    print(f"  FAIL: {name} did not return on new slot!")
    return False


def confirm_canary(name: str, remaining: int, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    try:
        ans = input(f"Canary {name} succeeded. Continue remaining {remaining} node(s)? [y/N] ")
    except EOFError:
        print("Non-interactive stdin after canary (pass --yes to continue automatically).")
        return False
    return ans.strip().lower() == "y"


def ota_push_bytes(nodes: list[dict], raw: bytes, label: str, token: str, hmac_key: str,
                   canary: bool, force: bool, assume_yes: bool) -> int:
    bin_ver, proj = parse_app_desc(raw, allow_foreign_proj=force)
    sha_hex = hashlib.sha256(raw).hexdigest()
    sig_hex = hmac.new(hmac_key.encode("utf-8"), raw, hashlib.sha256).hexdigest() if hmac_key else ""
    print(f"Firmware: {label} ({len(raw)} B) | {proj} v{bin_ver} | sha256={sha_hex[:16]}...")
    targets = [
        d for d in nodes
        if d.get("hasDualOta", True) and (force or norm_ver(d.get("version", "")) != norm_ver(bin_ver))
    ]
    if not targets:
        print(f"All {len(nodes)} node(s) already on v{bin_ver} (use --force to reflash).")
        return 0
    fails = 0
    for idx, d in enumerate(targets, 1):
        ip, name = d["_ip"], d.get("hostname", d["_ip"])
        prev_slot, prev_up = str(d.get("ota_slot") or ""), int(d.get("uptime_s") or 0)
        print(f"[{idx}/{len(targets)}] Flashing {name} ({ip})...", flush=True)
        hdrs = {"Content-Type": "application/octet-stream", "X-Firmware-Sha256": sha_hex}
        if sig_hex:
            hdrs["X-Firmware-Sig"] = sig_hex
        try:
            http_req(ip, "/update", method="POST", data=raw, headers=hdrs, token=token, timeout=90.0)
        except Exception as exc:
            fails += 1
            print(f"  UPLOAD FAILED on {name}: {fmt_err(exc)}")
            if canary and idx == 1:
                return 1
            continue
        if not wait_ota_boot(ip, name, prev_slot, prev_up, bin_ver):
            return 1
        if canary and idx == 1 and len(targets) > 1:
            if not confirm_canary(name, len(targets) - 1, assume_yes):
                print("Stopped after canary.")
                return 0
    return 1 if fails else 0


def cmd_ota(nodes: list[dict], bin_path: str, token: str, hmac_key: str,
            canary: bool, force: bool, assume_yes: bool) -> int:
    with open(bin_path, "rb") as f:
        raw = f.read()
    return ota_push_bytes(nodes, raw, bin_path, token, hmac_key, canary, force, assume_yes)


def fetch_github_release() -> tuple[str, str, str, str]:
    req = urllib.request.Request(GITHUB_LATEST_API, headers={"User-Agent": "cyd-miner-fleet/1.5"})
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        rel = json.loads(resp.read().decode("utf-8"))
    tag = str(rel.get("tag_name") or "")
    assets = rel.get("assets") or []
    bin_a = next((a for a in assets if a.get("name", "").endswith(".bin") and "merged" not in a.get("name", "")), None)
    if not bin_a:
        bin_a = next((a for a in assets if a.get("name", "").endswith(".bin")), None)
    if not bin_a:
        raise ValueError(f"No .bin asset found in GitHub release {tag}")
    sha = ""
    if isinstance(bin_a.get("digest"), str):
        m = re.search(r"[a-fA-F0-9]{64}", bin_a["digest"])
        if m:
            sha = m.group(0).lower()
    if not sha and rel.get("body"):
        m = re.search(r"[a-fA-F0-9]{64}", rel["body"])
        if m:
            sha = m.group(0).lower()
    if not sha:
        sha_a = next((a for a in assets if a.get("name", "").endswith(".sha256")), None)
        if sha_a:
            sreq = urllib.request.Request(sha_a["browser_download_url"], headers={"User-Agent": "cyd-miner-fleet/1.5"})
            with urllib.request.urlopen(sreq, timeout=15.0) as sresp:
                m = re.search(r"[a-fA-F0-9]{64}", sresp.read().decode("utf-8", "ignore"))
                if m:
                    sha = m.group(0).lower()
    return tag, bin_a["name"], bin_a["browser_download_url"], sha


def cmd_github_ota(nodes: list[dict], token: str, hmac_key: str, canary: bool,
                   force: bool, assume_yes: bool, pull_url: bool) -> int:
    tag, name, url, expected_sha = fetch_github_release()
    bin_ver = norm_ver(tag)
    print(f"GitHub latest: {tag} ({name}) sha256={expected_sha[:16] if expected_sha else 'none'}...")
    if not pull_url:
        req = urllib.request.Request(url, headers={"User-Agent": "cyd-miner-fleet/1.5"})
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            raw = resp.read()
        if expected_sha and hashlib.sha256(raw).hexdigest() != expected_sha:
            print("ERROR: SHA-256 mismatch on downloaded GitHub release!", file=sys.stderr)
            return 1
        return ota_push_bytes(nodes, raw, name, token, hmac_key, canary, force, assume_yes)

    targets = [
        d for d in nodes
        if d.get("hasDualOta", True) and (force or norm_ver(d.get("version", "")) != bin_ver)
    ]
    if not targets:
        print(f"All {len(nodes)} node(s) already on v{bin_ver}.")
        return 0
    fails = 0
    for idx, d in enumerate(targets, 1):
        ip, hname = d["_ip"], d.get("hostname", d["_ip"])
        prev_slot, prev_up = str(d.get("ota_slot") or ""), int(d.get("uptime_s") or 0)
        print(f"[{idx}/{len(targets)}] Triggering URL pull on {hname} ({ip})...", flush=True)
        payload = {"url": url}
        if expected_sha:
            payload["sha256"] = expected_sha
        try:
            http_req(ip, "/api/ota_url", method="POST", data=json.dumps(payload).encode("utf-8"),
                     headers={"Content-Type": "application/json"}, token=token, timeout=15.0)
        except Exception as exc:
            fails += 1
            print(f"  FAILED to queue URL OTA on {hname}: {fmt_err(exc)}")
            if canary and idx == 1:
                return 1
            continue
        # Poll /api/system/update until rebooting or error, then verify new slot.
        err_msg = ""
        saw_active = False
        poll_miss = 0
        for _ in range(90):
            time.sleep(1.5)
            try:
                _, sbody = http_req(ip, "/api/system/update", timeout=2.5)
                poll_miss = 0
                sd = json.loads(sbody.decode("utf-8"))
                st = sd.get("otaState", "")
                if sd.get("otaActive") or st == "active":
                    saw_active = True
                if st == "error":
                    err_msg = sd.get("otaError") or "url ota failed"
                    break
                if st == "rebooting" or (saw_active and not sd.get("otaActive") and st == "idle"):
                    break
            except Exception:
                poll_miss += 1
                if saw_active and poll_miss >= 2:
                    break
                if poll_miss >= 4:
                    err_msg = "poll timeout"
                    break
        if err_msg:
            print(f"  URL OTA ERROR on {hname}: {err_msg}")
            return 1
        if not wait_ota_boot(ip, hname, prev_slot, prev_up, bin_ver):
            return 1
        if canary and idx == 1 and len(targets) > 1:
            if not confirm_canary(hname, len(targets) - 1, assume_yes):
                print("Stopped after canary.")
                return 0
    return 1 if fails else 0


def cmd_csv_pull(nodes: list[dict], out_dir: str, token: str, clear_after: bool) -> int:
    os.makedirs(out_dir, exist_ok=True)
    pulled, fails = 0, 0
    for d in nodes:
        ip, name = d["_ip"], re.sub(r"[^A-Za-z0-9_.-]+", "_", str(d.get("hostname") or d["_ip"]))
        dst = os.path.join(out_dir, f"{name}-cydlog.csv")
        offset = os.path.getsize(dst) if os.path.exists(dst) else 0
        hdrs = {"Range": f"bytes={offset}-"} if offset > 0 else {}
        try:
            st, body = http_req(ip, "/api/sd/csv", headers=hdrs, token=token, timeout=120.0)
            mode = "ab" if st == 206 and offset > 0 else "wb"
            with open(dst, mode) as f:
                f.write(body)
            pulled += 1
            print(f"  pulled {dst} ({'+' if mode == 'ab' else ''}{len(body)} B)")
            if clear_after:
                http_req(ip, "/api/sd/clear", method="POST", token=token, timeout=10.0)
                print(f"    cleared SD CSV on {name}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            if exc.code == 416 and offset > 0:
                cr = exc.headers.get("Content-Range", "") if exc.headers else ""
                m_cr = re.search(r"/(\d+)", cr)
                remote_sz = int(m_cr.group(1)) if m_cr else None
                if remote_sz is not None and remote_sz < offset:
                    # Remote CSV was cleared/rotated — re-fetch cleanly from byte 0.
                    if remote_sz == 0:
                        with open(dst, "wb") as f:
                            pass
                        print(f"  {dst}: remote empty after clear (reset local to 0 B)")
                        pulled += 1
                        continue
                    try:
                        _, body = http_req(ip, "/api/sd/csv", token=token, timeout=120.0)
                        with open(dst, "wb") as f:
                            f.write(body)
                        pulled += 1
                        print(f"  pulled {dst} (reset after remote shrink: {len(body)} B)")
                        if clear_after:
                            http_req(ip, "/api/sd/clear", method="POST", token=token, timeout=10.0)
                            print(f"    cleared SD CSV on {name}")
                        continue
                    except Exception as exc2:
                        fails += 1
                        print(f"  FAIL {name} ({ip}): {fmt_err(exc2)}")
                        continue
                print(f"  {dst}: already up to date ({offset} B)")
                pulled += 1
                continue
            fails += 1
            print(f"  FAIL {name} ({ip}): {fmt_err(exc)}")
        except Exception as exc:
            fails += 1
            print(f"  FAIL {name} ({ip}): {fmt_err(exc)}")
    print(f"Pulled CSV from {pulled} node(s).")
    return 1 if fails else 0


def cmd_diag(nodes: list[dict], as_json: bool = False) -> int:
    rows = []
    fails = 0
    for d in nodes:
        ip = d["_ip"]
        try:
            _, body = http_req(ip, "/api/diag", timeout=4.0)
            dg = json.loads(body.decode("utf-8"))
            dg["_ip"] = ip
            dg["_host"] = d.get("hostname", ip)
            rows.append(dg)
        except Exception as exc:
            fails += 1
            rows.append({"_ip": ip, "_host": d.get("hostname", ip), "error": fmt_err(exc)})
    if as_json:
        print(json.dumps(rows, indent=2))
        return 1 if fails else 0
    if not rows:
        print("No cyd-miner-rs nodes found.")
        return 1
    hdr = f"{'HOST':14} {'TIER':10} {'FH/ST':7} {'HEAP(F/M)':11} {'SEQ':5} {'TOUCH':7} {'I2C':8} {'SD':9} {'INCIDENTS'}"
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        if "error" in r:
            print(f"{str(r['_host'])[:14]:14} ERROR: {r['error']}")
            continue
        hf = int(r.get("heap_free") or 0) // 1024
        hm = int(r.get("heap_min_free") or 0) // 1024
        sd = f"{r.get('sd_rows', 0)}r" if r.get("sd_present") else "-"
        incs = r.get("incidents") or []
        inc_s = ",".join(str(x.get("tag") or x.get("ev") or "?") for x in incs[-3:]) if incs else "-"
        i2c_s = f"{r.get('i2c_khz', 0)}k/{len(r.get('i2c_addrs') or [])}"
        fh_st = f"{r.get('hw_false_hits', 0)}/{r.get('hw_stalls', 0)}"
        heap_s = f"{hf}K/{hm}K"
        print(
            f"{str(r['_host'])[:14]:14} {str(r.get('hw_loop_name') or '?')[:10]:10} "
            f"{fh_st:7} "
            f"{heap_s:11} {str(r.get('config_flash_seq', '-'))[:5]:5} "
            f"{str(r.get('touch_chip') or '-')[:7]:7} {i2c_s:8} {sd:9} {inc_s}"
        )
    return 1 if fails else 0


def cmd_doctor(nodes: list[dict], token: str, as_json: bool = False) -> int:
    """Audit fleet health: version drift, low heap, incidents, HW stalls, high temp, PSU sag, pool drops."""
    if not nodes:
        print("No cyd-miner-rs nodes found.")
        return 1
    vers = {str(d.get("version") or "?") for d in nodes}
    findings = []
    def check_one(d):
        ip, host = d["_ip"], str(d.get("hostname") or d["_ip"])
        issues = []
        if not d.get("pool_connected") and d.get("mining_enabled", True):
            issues.append("pool_disconnected")
        if d.get("safe_mode"):
            issues.append("safe_mode")
        if d.get("psu_sag"):
            issues.append("psu_sag(<4.65V)")
        if (d.get("temp_c") or 0) >= 72:
            issues.append(f"hot({d['temp_c']:.1f}C)")
        try:
            _, body = http_req(ip, "/api/diag", token=token, timeout=4.0)
            dg = json.loads(body.decode("utf-8"))
            if (dg.get("heap_free") or 999999) < 70_000:
                issues.append(f"low_heap({dg['heap_free']//1024}K)")
            if dg.get("hw_false_hits", 0) > 0:
                issues.append(f"false_hits({dg['hw_false_hits']})")
            if dg.get("hw_stalls", 0) > 0:
                issues.append(f"hw_stalls({dg['hw_stalls']})")
            incs = dg.get("incidents") or []
            if incs:
                issues.append(f"incidents({len(incs)}:{','.join(str(x.get('tag','?')) for x in incs[-2:])})")
            if dg.get("last_crash"):
                issues.append(f"last_crash({dg['last_crash'][:24]})")
        except Exception as exc:
            issues.append(f"diag_err({fmt_err(exc)})")
        return {"ip": ip, "hostname": host, "version": d.get("version", "?"), "issues": issues}

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for res in ex.map(check_one, nodes):
            findings.append(res)
    if as_json:
        print(json.dumps({"versions": sorted(vers), "nodes": findings}, indent=2))
    else:
        if len(vers) > 1:
            print(f"WARN: Version drift across fleet: {', '.join(sorted(vers))}")
        for r in findings:
            st = "OK" if not r["issues"] else "WARN: " + ", ".join(r["issues"])
            print(f"  {r['hostname'][:14]:14} ({r['ip']:13}) [{r['version']:8}] {st}")
    any_issue = len(vers) > 1 or any(r["issues"] for r in findings)
    return 1 if any_issue else 0


def cmd_env(nodes: list[dict], as_json: bool = False) -> int:
    """Show environmental & power telemetry across rigs with attached I2C sensors."""
    def fetch_env(d):
        if not d.get("has_env"):
            return None
        try:
            _, body = http_req(d["_ip"], "/api/env", timeout=3.0)
            ev = json.loads(body.decode("utf-8"))
            ev["_ip"] = d["_ip"]
            ev["_host"] = d.get("hostname", d["_ip"])
            return ev
        except Exception:
            return None

    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for r in ex.map(fetch_env, nodes):
            if r:
                rows.append(r)
    if as_json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("No environmental/power sensors detected on fleet.")
        return 0
    print(f"{'HOST':14} {'SENSOR':8} {'TEMP':7} {'RH':6} {'PRESS':9} {'CO2':6} {'LUX':7} {'POWER':14}")
    print("-" * 78)
    for r in rows:
        co2 = f"{r['co2_ppm']}" if r.get("co2_ppm") else "-"
        lux = f"{r['lux']:.0f}" if r.get("has_lux") else "-"
        pwr = f"{r['bus_v']:.2f}V {r['power_w']:.2f}W" if r.get("has_power") else "-"
        pr = f"{r['pressure_hpa']:.1f}hPa" if r.get("pressure_hpa", 0) > 100 else "-"
        rh = f"{r['humidity']:.1f}%" if r.get("humidity", 0) > 0 else "-"
        print(
            f"{str(r['_host'])[:14]:14} {str(r.get('sensor','?'))[:8]:8} "
            f"{r.get('temp_c',0):5.1f}C {rh:6} {pr:9} {co2:6} {lux:7} {pwr}"
        )
    return 0


def cmd_logs(nodes: list[dict], token: str, grep_pat: str = "", tail_n: int = 20) -> int:
    fails = 0
    rx = re.compile(grep_pat, re.IGNORECASE) if grep_pat else None
    def fetch_log(d):
        try:
            _, body = http_req(d["_ip"], "/api/logs", token=token, timeout=5.0)
            return d, body.decode("utf-8", "replace"), None
        except Exception as exc:
            return d, "", exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for d, txt, exc in ex.map(fetch_log, nodes):
            name = d.get("hostname", d["_ip"])
            if exc is not None:
                fails += 1
                print(f"=== {name} ({d['_ip']}) FAIL: {fmt_err(exc)} ===")
                continue
            lines = [ln for ln in txt.splitlines() if (not rx or rx.search(ln))]
            if tail_n > 0:
                lines = lines[-tail_n:]
            print(f"=== {name} ({d['_ip']}) [{len(lines)} line(s)] ===")
            for ln in lines:
                print(" ", ln)
    return 1 if fails else 0


def cmd_rollback(nodes: list[dict], token: str, assume_yes: bool = False, dry_run: bool = False) -> int:
    dual = [d for d in nodes if d.get("hasDualOta", True)]
    if not dual:
        print("No Dual-OTA nodes found.")
        return 1
    if dry_run:
        for d in dual:
            print(f"  [DRY-RUN] would rollback {d.get('hostname', d['_ip'])} ({d['_ip']}) from {d.get('ota_slot','?')}")
        return 0
    if not assume_yes:
        try:
            ans = input(f"Rollback {len(dual)} Dual-OTA node(s) to alternate OTA slot? [y/N]: ").strip().lower()
        except EOFError:
            ans = ""
        if ans not in ("y", "yes"):
            print("Cancelled.")
            return 0
    fails = 0
    for d in dual:
        ip, name = d["_ip"], d.get("hostname", d["_ip"])
        prev_slot, prev_up = str(d.get("ota_slot") or ""), int(d.get("uptime_s") or 0)
        try:
            http_req(ip, "/api/ota/rollback", method="POST", token=token, timeout=6.0)
            print(f"  rollback triggered on {name} ({ip}), waiting for reboot...")
            if not wait_ota_boot(ip, name, prev_slot, prev_up, ""):
                fails += 1
        except Exception as exc:
            fails += 1
            print(f"  FAIL {name} ({ip}): {fmt_err(exc)}")
    return 1 if fails else 0


def cmd_watch(hosts_arg: str, subnet_arg: str, interval: float, seed_arg: str = "") -> int:
    cached_hosts = hosts_arg
    tick = 0
    try:
        while True:
            # Avoid full 254-IP scan every tick: reuse discovered IPs for 10 ticks before rescanning.
            if not cached_hosts or (not hosts_arg and tick > 0 and tick % 10 == 0):
                nodes = discover_nodes(hosts_arg, subnet_arg, seed_arg)
                if nodes and not hosts_arg:
                    cached_hosts = ",".join(d["_ip"] for d in nodes)
            else:
                nodes = discover_nodes(cached_hosts, subnet_arg, "")
            tick += 1
            if sys.stdout.isatty():
                sys.stdout.write("\x1b[2J\x1b[H")
            print(f"cyd-miner-rs fleet watch ({time.strftime('%H:%M:%S')}) — Ctrl-C to stop\n")
            cmd_status(nodes, as_json=False)
            sys.stdout.flush()
            time.sleep(max(1.0, interval))
    except KeyboardInterrupt:
        print()
        return 0


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--hosts", default=argparse.SUPPRESS, help="Comma-separated node IPs (skips /24 scan)")
    common.add_argument("--seed", default=argparse.SUPPRESS, help="Seed rig IP for <100 ms discovery via /api/peers")
    common.add_argument("--subnet", default=argparse.SUPPRESS, help="Subnet prefix to scan (default: auto-detect LAN /24)")
    common.add_argument("--token", default=argparse.SUPPRESS, help="Bearer admin token")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON")
    common.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview changes without modifying rigs")

    ap = argparse.ArgumentParser(description="cyd-miner-rs LAN fleet management CLI", parents=[common])
    ap.set_defaults(hosts="", seed="", subnet="", token=os.environ.get("CYD_TOKEN", ""), json=False, dry_run=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", parents=[common], help="Show live fleet status table")
    p_diff = sub.add_parser("diff", parents=[common], help="Diff fleet configs against a reference IP")
    p_diff.add_argument("ref_ip")
    p_diff.add_argument("--exit-code", action="store_true", help="Exit with code 2 if any config drift is found")
    p_bak = sub.add_parser("backup", parents=[common], help="Backup all fleet configs to JSON")
    p_bak.add_argument("file")
    p_rst = sub.add_parser("restore", parents=[common], help="Restore fleet configs from JSON")
    p_rst.add_argument("file")
    p_syn = sub.add_parser("sync", parents=[common], help="Sync category settings from reference IP")
    p_syn.add_argument("ref_ip")
    p_syn.add_argument("--cats", default="pool,loc,disp,sec")
    p_pool = sub.add_parser("pool", parents=[common], help="Switch active pool profile (primary or backup)")
    p_pool.add_argument("target", choices=["primary", "backup"])
    p_mine = sub.add_parser("mine", parents=[common], help="Bulk pause/resume mining or toggle eco mode")
    p_mine.add_argument("state", choices=["on", "off", "eco-on", "eco-off"])
    p_scr = sub.add_parser("screen", parents=[common], help="Bulk turn rig screens on or off")
    p_scr.add_argument("state", choices=["on", "off"])
    p_ota = sub.add_parser("ota", parents=[common], help="Sequential rolling OTA with SHA-256 & optional HMAC")
    p_ota.add_argument("bin")
    p_ota.add_argument("--hmac-key", default=os.environ.get("CYD_HMAC_KEY", ""))
    p_ota.add_argument("--canary", action="store_true")
    p_ota.add_argument("--force", action="store_true")
    p_ota.add_argument("--yes", action="store_true", help="Auto-confirm canary prompt")
    p_gh = sub.add_parser("github-ota", parents=[common], help="Rolling OTA from latest GitHub release")
    p_gh.add_argument("--hmac-key", default=os.environ.get("CYD_HMAC_KEY", ""))
    p_gh.add_argument("--canary", action="store_true")
    p_gh.add_argument("--force", action="store_true")
    p_gh.add_argument("--yes", action="store_true", help="Auto-confirm canary prompt")
    p_gh.add_argument("--pull-url", action="store_true", help="Have each rig pull directly via /api/ota_url")
    p_rb = sub.add_parser("rollback", parents=[common], help="Rollback Dual-OTA rigs to alternate slot")
    p_rb.add_argument("--yes", action="store_true", help="Skip confirmation prompt")
    p_csv = sub.add_parser("csv-pull", parents=[common], help="Pull microSD CYDLOG.CSV from fleet (resumable Range)")
    p_csv.add_argument("dir")
    p_csv.add_argument("--clear", action="store_true", help="Clear SD CSV on each node after pull")
    sub.add_parser("diag", parents=[common], help="Show hardware diagnostics across fleet")
    sub.add_parser("doctor", parents=[common], help="Audit fleet health, heap, incidents & version drift")
    sub.add_parser("env", parents=[common], help="Show environmental & power telemetry across fleet")
    p_logs = sub.add_parser("logs", parents=[common], help="Fetch recent log ring lines from fleet")
    p_logs.add_argument("--grep", default="", help="Regex filter on log lines")
    p_logs.add_argument("--tail", type=int, default=20, help="Lines per node (default 20)")
    p_watch = sub.add_parser("watch", parents=[common], help="Live refreshing fleet status table")
    p_watch.add_argument("--interval", type=float, default=5.0)
    sub.add_parser("identify", parents=[common], help="Strobe LED on all fleet nodes")
    sub.add_parser("reboot", parents=[common], help="Reboot all fleet nodes")
    args = ap.parse_args(argv)

    # Validate local arguments BEFORE spending time on a /24 network scan!
    sync_cats = None
    if args.cmd == "sync":
        try:
            sync_cats = parse_sync_cats(args.cats)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "ota":
        if not os.path.isfile(args.bin):
            print(f"ERROR: firmware file not found: {args.bin}", file=sys.stderr)
            return 2
        try:
            with open(args.bin, "rb") as f:
                parse_app_desc(f.read(256), allow_foreign_proj=args.force)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    elif args.cmd == "restore":
        if not os.path.isfile(args.file):
            print(f"ERROR: backup file not found: {args.file}", file=sys.stderr)
            return 2

    subnet = args.subnet or detect_default_subnet()
    if args.cmd == "watch":
        return cmd_watch(args.hosts, subnet, args.interval, args.seed)

    nodes = discover_nodes(args.hosts, subnet, args.seed) if args.seed else discover_nodes(args.hosts, subnet)
    if args.cmd == "status":
        return cmd_status(nodes, as_json=args.json)
    if not nodes:
        print("No cyd-miner-rs nodes found.", file=sys.stderr)
        return 1
    if args.cmd == "diff":
        return cmd_diff(nodes, args.ref_ip, args.token, as_json=args.json, exit_code=args.exit_code)
    if args.cmd == "backup":
        return cmd_backup(nodes, args.file, args.token)
    if args.cmd == "restore":
        return cmd_restore(nodes, args.file, args.token, dry_run=args.dry_run)
    if args.cmd == "sync":
        return cmd_sync(nodes, args.ref_ip, sync_cats, args.token, dry_run=args.dry_run)
    if args.cmd == "pool":
        payload = json.dumps({"target": args.target}).encode("utf-8")
        if args.dry_run:
            print(f"[DRY-RUN] would switch {len(nodes)} node(s) to {args.target} pool")
            return 0
        fails = 0
        def sw_one(d):
            try:
                http_req(d["_ip"], "/api/pool/switch", method="POST", data=payload,
                         headers={"Content-Type": "application/json"}, token=args.token)
                return d, None
            except Exception as exc:
                return d, exc
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for d, exc in ex.map(sw_one, nodes):
                if exc is None:
                    print(f"  pool:{args.target} -> {d.get('hostname', d['_ip'])} ({d['_ip']})")
                else:
                    fails += 1
                    print(f"  FAIL {d['_ip']}: {fmt_err(exc)}")
        return 0 if fails == 0 else 1
    if args.cmd == "mine":
        body_obj = {
            "on": {"mining_enabled": True},
            "off": {"mining_enabled": False},
            "eco-on": {"eco_mode": True},
            "eco-off": {"eco_mode": False},
        }[args.state]
        if args.dry_run:
            print(f"[DRY-RUN] would POST {body_obj} to {len(nodes)} node(s)")
            return 0
        raw = json.dumps(body_obj).encode("utf-8")
        fails = 0
        def set_m(d):
            try:
                http_req(d["_ip"], "/api/config", method="POST", data=raw,
                         headers={"Content-Type": "application/json"}, token=args.token)
                return d, None
            except Exception as exc:
                return d, exc
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for d, exc in ex.map(set_m, nodes):
                if exc is None:
                    print(f"  mine:{args.state} -> {d.get('hostname', d['_ip'])} ({d['_ip']})")
                else:
                    fails += 1
                    print(f"  FAIL {d['_ip']}: {fmt_err(exc)}")
        return 0 if fails == 0 else 1
    if args.cmd == "screen":
        ep = "/api/screen/on" if args.state == "on" else "/api/screen/off"
        if args.dry_run:
            print(f"[DRY-RUN] would POST {ep} to {len(nodes)} node(s)")
            return 0
        fails = 0
        def set_s(d):
            try:
                http_req(d["_ip"], ep, method="POST", token=args.token)
                return d, None
            except Exception as exc:
                return d, exc
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for d, exc in ex.map(set_s, nodes):
                if exc is None:
                    print(f"  screen:{args.state} -> {d.get('hostname', d['_ip'])} ({d['_ip']})")
                else:
                    fails += 1
                    print(f"  FAIL {d['_ip']}: {fmt_err(exc)}")
        return 0 if fails == 0 else 1
    if args.cmd == "ota":
        return cmd_ota(nodes, args.bin, args.token, args.hmac_key, args.canary, args.force, args.yes)
    if args.cmd == "github-ota":
        return cmd_github_ota(nodes, args.token, args.hmac_key, args.canary, args.force, args.yes, args.pull_url)
    if args.cmd == "rollback":
        return cmd_rollback(nodes, args.token, assume_yes=args.yes, dry_run=args.dry_run)
    if args.cmd == "csv-pull":
        return cmd_csv_pull(nodes, args.dir, args.token, args.clear)
    if args.cmd == "diag":
        return cmd_diag(nodes, as_json=args.json)
    if args.cmd == "doctor":
        return cmd_doctor(nodes, args.token, as_json=args.json)
    if args.cmd == "env":
        return cmd_env(nodes, as_json=args.json)
    if args.cmd == "logs":
        return cmd_logs(nodes, args.token, grep_pat=args.grep, tail_n=args.tail)
    if args.cmd in ("identify", "reboot"):
        ep = "/api/identify" if args.cmd == "identify" else "/api/reboot"
        if args.dry_run:
            print(f"[DRY-RUN] would POST {ep} to {len(nodes)} node(s)")
            return 0
        fails = 0
        def fire_one(d):
            try:
                http_req(d["_ip"], ep, method="POST", token=args.token)
                return d, None
            except Exception as exc:
                return d, exc
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
            for d, exc in ex.map(fire_one, nodes):
                if exc is None:
                    print(f"  {args.cmd} -> {d.get('hostname', d['_ip'])} ({d['_ip']})")
                else:
                    fails += 1
                    print(f"  FAIL {d['_ip']}: {fmt_err(exc)}")
        return 0 if fails == 0 else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
