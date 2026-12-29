"""Unit tests for tools/fleet.py (zero external dependencies)."""

import io
import json
import os
import struct
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))
import fleet  # noqa: E402


def make_fake_bin(version: str = "1.5.0", proj: str = "cyd-miner-rs", chip_id: int = 0) -> bytes:
    buf = bytearray(256)
    buf[0] = 0xE9
    struct.pack_into("<H", buf, 12, chip_id)
    struct.pack_into("<I", buf, 32, 0xABCD5432)
    vb = version.encode("utf-8")[:31]
    pb = proj.encode("utf-8")[:31]
    buf[48 : 48 + len(vb)] = vb
    buf[80 : 80 + len(pb)] = pb
    return bytes(buf)


class TestFleetHelpers(unittest.TestCase):
    def test_norm_ver(self):
        self.assertEqual(fleet.norm_ver("v1.5.0-rs"), "1.5.0")
        self.assertEqual(fleet.norm_ver("1.5.0-rs"), "1.5.0")
        self.assertEqual(fleet.norm_ver("V1.4.0"), "1.4.0")
        self.assertEqual(fleet.norm_ver(""), "")

    def test_parse_app_desc(self):
        raw = make_fake_bin("1.5.0", "cyd-miner-rs")
        self.assertEqual(fleet.parse_app_desc(raw), ("1.5.0", "cyd-miner-rs"))
        with self.assertRaises(ValueError):
            fleet.parse_app_desc(b"\x00" * 128)
        with self.assertRaises(ValueError):
            fleet.parse_app_desc(make_fake_bin("1.5.0", "cyd-miner-rs", chip_id=2))
        with self.assertRaises(ValueError):
            fleet.parse_app_desc(make_fake_bin("1.5.0", "other-fw"))
        self.assertEqual(
            fleet.parse_app_desc(make_fake_bin("1.5.0", "other-fw"), allow_foreign_proj=True),
            ("1.5.0", "other-fw"),
        )

    def test_parse_sync_cats(self):
        self.assertEqual(fleet.parse_sync_cats("pool,loc"), ["pool", "loc"])
        with self.assertRaises(ValueError):
            fleet.parse_sync_cats("pool,typo")
        with self.assertRaises(ValueError):
            fleet.parse_sync_cats("")

    def test_fmt_env_probe(self):
        self.assertEqual(fleet.fmt_env_probe({"has_env": False}), "-")
        self.assertEqual(fleet.fmt_env_probe({"has_env": True, "env_sensor": "BMP280", "env_temp_c": 22.4}), "BMP280 22.4C")
        self.assertEqual(fleet.fmt_env_probe({"has_env": True, "env_sensor": "BH1750", "env_temp_c": 0.0}), "BH1750")
        self.assertEqual(fleet.fmt_env_probe({"has_env": True, "env_sensor": "ENS160"}), "ENS160")
        self.assertEqual(fleet.fmt_env_probe({"has_env": True, "env_sensor": "INA226"}), "INA226")


class TestFleetCommands(unittest.TestCase):
    def setUp(self):
        self.nodes = [
            {
                "_ip": "192.168.4.60",
                "hostname": "AltiTemp",
                "version": "1.5.0-rs",
                "ota_slot": "ota_0",
                "rate_khs": 1012.3,
                "shares_ok": 12,
                "shares_rej": 0,
                "best_diff": 45.2,
                "temp_c": 52.0,
                "uptime_s": 3600,
                "hasDualOta": True,
                "pool_connected": True,
                "mining_enabled": True,
                "has_env": True,
                "env_sensor": "BMP280",
                "env_temp_c": 21.5,
            },
            {
                "_ip": "192.168.4.30",
                "hostname": "nm2",
                "version": "1.4.0-rs",
                "ota_slot": "ota_1",
                "rate_khs": 995.0,
                "shares_ok": None,
                "shares_rej": 1,
                "best_diff": 12.0,
                "temp_c": 55.0,
                "uptime_s": 5000,
                "hasDualOta": True,
                "pool_connected": False,
                "mining_enabled": True,
                "has_env": False,
            },
        ]

    def test_status_table_and_json(self):
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = fleet.cmd_status(self.nodes, as_json=False)
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("AltiTemp", out)
        self.assertIn("BMP280 21.5C", out)
        self.assertIn("[NO-POOL]", out)

        jbuf = io.StringIO()
        with mock.patch("sys.stdout", jbuf):
            rc = fleet.cmd_status(self.nodes, as_json=True)
        self.assertEqual(rc, 0)
        parsed = json.loads(jbuf.getvalue())
        self.assertEqual(len(parsed), 2)

    def test_diff_detects_peer_only_keys_and_exit_code(self):
        def fake_req(ip, path, **_kw):
            if ip == "192.168.4.60":
                return 200, json.dumps({"pool_port": 3333, "temp_limit": 85}).encode()
            return 200, json.dumps({"pool_port": 3333, "temp_limit": 85, "extra_key": True}).encode()

        buf = io.StringIO()
        with mock.patch.object(fleet, "http_req", side_effect=fake_req), mock.patch("sys.stdout", buf):
            rc = fleet.cmd_diff(self.nodes, "192.168.4.60", "", as_json=False, exit_code=True)
        self.assertEqual(rc, 2)
        self.assertIn("extra_key", buf.getvalue())

    def test_backup_refuses_empty_and_restore_hostname_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            bak_path = os.path.join(td, "bak.json")
            with open(bak_path, "w") as f:
                f.write("KEEP")
            with mock.patch.object(fleet, "http_req", side_effect=OSError("down")):
                rc = fleet.cmd_backup(self.nodes, bak_path, "")
            self.assertEqual(rc, 1)
            with open(bak_path) as f:
                self.assertEqual(f.read(), "KEEP")

            # Restore matches renamed IP via hostname fallback
            with open(bak_path, "w") as f:
                json.dump(
                    {"nodes": {"192.168.4.99": {"hostname": "AltiTemp", "config": {"brightness": 40, "wifi_pw": "********"}}}},
                    f,
                )
            posted = []
            def fake_post(ip, path, method="GET", data=None, **_kw):
                posted.append((ip, path, method, json.loads(data.decode())))
                return 200, b'{"ok":true}'

            with mock.patch.object(fleet, "http_req", side_effect=fake_post):
                rc = fleet.cmd_restore(self.nodes, bak_path, "")
            self.assertEqual(rc, 0)
            self.assertEqual(posted[0][0], "192.168.4.60")
            self.assertEqual(posted[0][3], {"brightness": 40})

    def test_ota_detects_force_rollback(self):
        raw = make_fake_bin("1.5.0", "cyd-miner-rs")
        # Device reboots back onto SAME slot ota_0 with low uptime -> must be caught as ROLLBACK!
        with (
            mock.patch.object(fleet, "http_req", return_value=(200, b'{"ok":true}')),
            mock.patch.object(fleet.time, "sleep"),
            mock.patch.object(
                fleet,
                "probe_ip",
                return_value={"_ip": "192.168.4.60", "version": "1.5.0-rs", "ota_slot": "ota_0", "uptime_s": 8},
            ),
        ):
            rc = fleet.ota_push_bytes([self.nodes[0]], raw, "test.bin", "", "", canary=False, force=True, assume_yes=True)
        self.assertEqual(rc, 1)

    def test_csv_pull_resumes_range_and_handles_416(self):
        with tempfile.TemporaryDirectory() as td:
            dst = os.path.join(td, "AltiTemp-cydlog.csv")
            with open(dst, "wb") as f:
                f.write(b"hdr\n")
            calls = []
            def fake_req(ip, path, headers=None, **_kw):
                calls.append((ip, path, headers))
                if ip == "192.168.4.60":
                    return 206, b"row1\n"
                raise urllib.error.HTTPError(f"http://{ip}{path}", 404, "Not Found", {}, io.BytesIO(b""))

            with mock.patch.object(fleet, "http_req", side_effect=fake_req):
                rc = fleet.cmd_csv_pull(self.nodes, td, "", clear_after=False)
            self.assertEqual(rc, 0)
            self.assertEqual(calls[0][2], {"Range": "bytes=4-"})
            with open(dst, "rb") as f:
                self.assertEqual(f.read(), b"hdr\nrow1\n")

            # After remote --clear shrinks file to 3 bytes, 416 with Content-Range: bytes */3 must re-fetch from 0.
            def fake_req_shrunk(ip, path, headers=None, **_kw):
                if headers and "Range" in headers:
                    raise urllib.error.HTTPError(
                        f"http://{ip}{path}", 416, "Range Not Satisfiable",
                        {"Content-Range": "bytes */3"}, io.BytesIO(b""),
                    )
                return 200, b"new"

            with mock.patch.object(fleet, "http_req", side_effect=fake_req_shrunk):
                rc2 = fleet.cmd_csv_pull([self.nodes[0]], td, "", clear_after=False)
            self.assertEqual(rc2, 0)
            with open(dst, "rb") as f:
                self.assertEqual(f.read(), b"new")

    def test_diag_prints_fields(self):
        diag_payload = {
            "hw_loop_tier": 1,
            "hw_loop_name": "asm_v2",
            "hw_false_hits": 0,
            "hw_stalls": 0,
            "heap_free": 72000,
            "heap_min_free": 61000,
            "config_flash_seq": 7,
            "touch_chip": "XPT2046",
            "i2c_khz": 400,
            "i2c_addrs": ["0x76"],
            "sd_present": False,
            "incidents": [{"up": 42, "tag": "wifi_drop"}],
        }
        buf = io.StringIO()
        with (
            mock.patch.object(fleet, "http_req", return_value=(200, json.dumps(diag_payload).encode())),
            mock.patch("sys.stdout", buf),
        ):
            rc = fleet.cmd_diag([self.nodes[0]], as_json=False)
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("asm_v2", out)
        self.assertIn("400k/1", out)
        self.assertIn("wifi_drop", out)

    def test_main_validates_args_before_discover(self):
        with mock.patch.object(fleet, "discover_nodes", side_effect=AssertionError("should not scan")):
            self.assertEqual(fleet.main(["sync", "192.168.4.60", "--cats", "badcat"]), 2)
            self.assertEqual(fleet.main(["ota", "/nonexistent/fw.bin"]), 2)
            self.assertEqual(fleet.main(["restore", "/nonexistent/bak.json"]), 2)

    def test_seed_discovery_and_v160_commands(self):
        def fake_req(ip, path, method="GET", **_kw):
            if path == "/api/peers":
                return 200, json.dumps([{"ip": "192.168.4.30", "hostname": "nm2"}]).encode()
            if path == "/probe":
                return 200, json.dumps({
                    "version": "1.6.0-rs", "hostname": "AltiTemp" if ip.endswith(".60") else "nm2",
                    "ota_slot": "ota_1", "pool_connected": True, "temp_c": 42.0,
                    "has_env": ip.endswith(".60"), "hasDualOta": True,
                }).encode()
            if path == "/api/diag":
                return 200, json.dumps({
                    "heap_free": 110000, "hw_false_hits": 0, "hw_stalls": 0, "incidents": [], "last_crash": "",
                }).encode()
            if path == "/api/env":
                return 200, json.dumps({
                    "sensor": "BME688", "temp_c": 21.5, "humidity": 48.0,
                    "pressure_hpa": 1012.3, "co2_ppm": 0, "has_lux": False, "has_power": False,
                }).encode()
            if path == "/api/logs":
                return 200, b"[I] boot ok\n[W] wifi_drop\n"
            return 200, b"{}"

        with mock.patch.object(fleet, "http_req", side_effect=fake_req):
            nodes = fleet.discover_nodes("", "", seed_arg="192.168.4.60")
            self.assertEqual(len(nodes), 2)
            self.assertEqual(fleet.cmd_doctor(nodes, "", as_json=False), 0)
            self.assertEqual(fleet.cmd_env(nodes, as_json=False), 0)
            self.assertEqual(fleet.cmd_logs(nodes, "", grep_pat="wifi_drop", tail_n=5), 0)
            self.assertEqual(fleet.cmd_rollback(nodes, "", assume_yes=True, dry_run=True), 0)

        # Dry-run mine/screen must not invoke POST
        with (
            mock.patch.object(fleet, "discover_nodes", return_value=self.nodes),
            mock.patch.object(fleet, "http_req", side_effect=AssertionError("should not POST on dry-run")),
        ):
            self.assertEqual(fleet.main(["mine", "eco-on", "--dry-run"]), 0)
            self.assertEqual(fleet.main(["screen", "off", "--dry-run"]), 0)

        # 0 nodes found returns non-zero exit code
        with mock.patch.object(fleet, "discover_nodes", return_value=[]):
            self.assertEqual(fleet.main(["diag"]), 1)


if __name__ == "__main__":
    unittest.main()
