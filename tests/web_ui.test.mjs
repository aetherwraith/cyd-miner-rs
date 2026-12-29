import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const root = path.resolve(import.meta.dirname, "..");
const indexHtml = fs.readFileSync(path.join(root, "src/assets/index.html"), "utf8");
const updateHtml = fs.readFileSync(path.join(root, "src/assets/update.html"), "utf8");

const indexScript = indexHtml.match(/<script>([\s\S]*?)<\/script>/)?.[1];
const updateScript = updateHtml.match(/<script>([\s\S]*?)<\/script>/)?.[1];

test("index.html and update.html inline scripts parse cleanly", () => {
  assert.ok(indexScript, "index.html <script> found");
  assert.ok(updateScript, "update.html <script> found");
  assert.doesNotThrow(() => new Function(indexScript));
  assert.doesNotThrow(() => new Function(updateScript));
});

test("no unguarded raw localStorage calls outside lsGet/lsSet/lsDel", () => {
  for (const [name, src] of [["index.html", indexScript], ["update.html", updateScript]]) {
    const stripped = src
      .replace(/function lsGet[^\n]+/g, "")
      .replace(/function lsSet[^\n]+/g, "")
      .replace(/function lsDel[^\n]+/g, "");
    assert.equal(
      stripped.includes("localStorage"),
      false,
      `${name} must route all localStorage calls through try/catch helpers`
    );
  }
});

// Extract pure helpers from index.html for direct execution
function loadIndexHelpers() {
  const dom = new Map();
  const makeEl = () => ({ value: "", textContent: "", style: {} });
  const $ = (id) => {
    if (!dom.has(id)) dom.set(id, makeEl());
    return dom.get(id);
  };
  const extract = (re) => {
    const m = indexScript.match(re);
    assert.ok(m, `expected match for ${re}`);
    return m[0];
  };
  const code = [
    extract(/function lsGet[^\n]+/),
    extract(/function lsSet[^\n]+/),
    extract(/function lsDel[^\n]+/),
    extract(/function parseHHMM[^\n]+/),
    extract(/function fmtHHMM[^\n]+/),
    extract(/function normVer[^\n]+/),
    extract(/function parseAppDesc\([^)]*\)\{[\s\S]*?\n\}/),
    extract(/const SHA_K=[^\n]+/),
    extract(/function sha256Bytes\([^)]*\)\{[\s\S]*?\n\}/),
    extract(/function sha256Hex[^\n]+/),
    extract(/function checkWallet\(\)\{[\s\S]*?\n\}/),
    "return { lsGet, lsSet, lsDel, parseHHMM, fmtHHMM, normVer, parseAppDesc, sha256Bytes, sha256Hex, checkWallet };",
  ].join("\n");
  const fns = new Function("$", "localStorage", code)($, {
    getItem() { throw new Error("SecurityError"); },
    setItem() { throw new Error("SecurityError"); },
    removeItem() { throw new Error("SecurityError"); },
  });
  return { ...fns, $, dom };
}

test("localStorage helpers survive SecurityError in restricted WebViews", () => {
  const { lsGet, lsSet, lsDel } = loadIndexHelpers();
  assert.equal(lsGet("cyd_snd"), null);
  assert.doesNotThrow(() => lsSet("cyd_snd", "1"));
  assert.doesNotThrow(() => lsDel("cyd_snd"));
});

test("dynamic SHA-256 matches Node crypto across NIST & boundary lengths", () => {
  const { sha256Hex } = loadIndexHelpers();
  const inputs = [
    new Uint8Array(0),
    new TextEncoder().encode("abc"),
    new Uint8Array(55).fill(0x61),
    new Uint8Array(56).fill(0x62),
    new Uint8Array(64).fill(0x63),
    new Uint8Array(128).map((_, i) => i & 0xff),
  ];
  for (const buf of inputs) {
    const expected = crypto.createHash("sha256").update(buf).digest("hex");
    assert.equal(sha256Hex(buf), expected);
  }
  // Verify update.html dynamic SHA-256 matches too
  const updKMatch = updateScript.match(/const SHA_K=[^\n]+/);
  const updMatch = updateScript.match(/function sha256Hex\(u8\)\{[\s\S]*?\n\}/);
  assert.ok(updKMatch && updMatch, "update.html sha256Hex + SHA_K found");
  const updSha = new Function(updKMatch[0] + "\n" + updMatch[0] + "\nreturn sha256Hex;")();
  for (const buf of inputs) {
    const expected = crypto.createHash("sha256").update(buf).digest("hex");
    assert.equal(updSha(buf), expected);
  }
});

test("checkWallet validates Bech32, Bech32m, padding bits, CashAddr & Base58Check", () => {
  const { checkWallet, $ } = loadIndexHelpers();
  const run = (addr) => {
    $("f_wl").value = addr;
    checkWallet();
    return $("wl_chk").textContent;
  };
  // Valid vectors
  assert.equal(run("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "\u2713 Bech32");
  assert.equal(run("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"), "\u2713 Bech32");
  assert.equal(run("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"), "\u2713 CashAddr");
  assert.equal(run("qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"), "\u2713 CashAddr");
  assert.equal(run("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), "\u2713 Base58");
  assert.equal(run("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"), "\u2713 Base58");
  // Invalid vectors: bad checksum, mixed case, invalid non-zero padding bits, wrong version
  assert.equal(run("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"), "\u26a0 checksum");
  assert.equal(run("BC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "\u26a0 bech32");
  // BIP-173 invalid non-zero padding in last 5-bit group (witness v0 20B program uses 32 groups = 160 bits,
  // 33 groups -> 165 bits -> padBits = 5 -> MUST be rejected!)
  assert.equal(run("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kq8f3t4q"), "\u26a0 bech32");
  assert.equal(run("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"), "\u26a0 checksum");
  assert.equal(run("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6p"), "\u26a0 checksum");
});

test("parseAppDesc, normVer, parseHHMM, fmtHHMM", () => {
  const { parseAppDesc, normVer, parseHHMM, fmtHHMM } = loadIndexHelpers();
  const bin = new Uint8Array(128);
  new DataView(bin.buffer).setUint32(32, 0xabcd5432, true);
  bin.set(new TextEncoder().encode("1.0.3"), 48);
  bin.set(new TextEncoder().encode("cyd-miner-rs"), 80);
  assert.deepEqual(parseAppDesc(bin), { version: "1.0.3", project: "cyd-miner-rs" });
  assert.equal(parseAppDesc(new Uint8Array(128)), null);
  assert.equal(normVer("1.0.3-rs"), "1.0.3");
  assert.equal(normVer("v1.0.3"), "1.0.3");
  assert.equal(parseHHMM("22:30"), 1350);
  assert.equal(parseHHMM("00:00"), 0);
  assert.equal(parseHHMM("25:00"), -1);
  assert.equal(parseHHMM("07:60"), -1);
  assert.equal(fmtHHMM(1350), "22:30");
  assert.equal(fmtHHMM(-1), "");
});

test("v1.1.0 UI controls & endpoints wired cleanly in index.html and update.html", () => {
  for (const needle of [
    "/api/diag",
    "/api/diag/i2c_scan",
    "/api/peers",
    "/api/alert/test",
    "mine_start_mins",
    "ntp_host",
    "ota_hmac_key",
    "dac_chime",
    "local_only_chain",
    "X-Firmware-Sig",
    "fl_can",
    "fl_auto",
    "fleetBackupAll",
    "sc_pool",
  ]) {
    assert.ok(indexHtml.includes(needle), `index.html missing ${needle}`);
  }
  for (const needle of ["X-Firmware-Sig", "otaProgressPct", "altVersion", "hmacRequired"]) {
    assert.ok(updateHtml.includes(needle), `update.html missing ${needle}`);
  }
});

test("v1.2.0 UI controls & sensor/TLS/SD wiring in index.html", () => {
  for (const needle of [
    "sd_present",
    "sd_rows",
    "stratum+ssl://",
    "co2_ppm",
    "has_lux",
    "curSchedPaused",
    "fl_sum",
  ]) {
    assert.ok(indexHtml.includes(needle), `index.html missing ${needle}`);
  }
});

test("v1.3.0 UI controls, SD export, power card, Night Clock, ST7789, mqtts & Fleet Restore/GH OTA", () => {
  for (const needle of [
    "pwr_card",
    "pw_w",
    "sd_dl",
    "sd_clr",
    "/api/sd/csv",
    "/api/sd/clear",
    "fleetRestoreAll",
    "fleetGithubOta",
    "f_st7",
    "f_nclk",
    "f_ina",
    "mqtts://",
  ]) {
    assert.ok(indexHtml.includes(needle), `index.html missing ${needle}`);
  }
});

test("v1.4.0 UI controls, Fleet Aggregator, Config Diff, Pool Switch & async 202 OTA", () => {
  for (const needle of [
    "f_bgr",
    "f_12h",
    "f_ncc",
    "f_co2a",
    "f_mold",
    "switchPool",
    "/api/pool/switch",
    "fl_agg",
    "fl_spk",
    "fleetDiffNode",
    "fl_diff",
    "incidents",
    "ENS160",
    "tvoc_ppb",
  ]) {
    assert.ok(indexHtml.includes(needle), `index.html missing ${needle}`);
  }
  assert.ok(updateHtml.includes("202"), "update.html must handle 202 Accepted async URL OTA");
});

test("v1.5.0 UI wiring: toast, tls_pin, 1h dual chart, Fleet pool switch/SSE, update.html pre-check & otaState", () => {
  for (const needle of [
    "f_tpin",
    "tls_pin",
    "toast(",
    "hist_svg",
    "fleetPoolSwitch",
    "toggleFleetSse",
    "fl_sse",
    "fl_feed",
    "runFleetOta",
    "x.tag",
    "config_flash_seq",
    "i2c_khz",
    "touch_chip",
    "visibilitychange",
    "sec-d",
  ]) {
    assert.ok(indexHtml.includes(needle), `index.html missing ${needle}`);
  }
  for (const needle of [
    "validateEsp32Bin",
    "waitReboot",
    "otaState",
    "otaError",
    "sha256Required",
    "ROLLBACK detected",
  ]) {
    assert.ok(updateHtml.includes(needle), `update.html missing ${needle}`);
  }
});

test("v1.5.0 VM behavioral tests: applyTel (ENS160/BME688/INA226), openDiag incidents, renderFleet & update.html bin check", async () => {
  // Minimal DOM harness for running index.html script in an isolated Function sandbox
  const elems = new Map();
  const makeNode = (tag = "div") => {
    const node = {
      tagName: tag,
      value: "",
      checked: false,
      textContent: "",
      innerHTML: "",
      className: "",
      style: {},
      dataset: {},
      children: [],
      firstChild: null,
      firstElementChild: null,
      attrs: {},
      setAttribute(k, v) { this.attrs[k] = v; },
      scrollIntoView() {},
      append(...items) { this.children.push(...items); this.firstElementChild = this.children[0] || null; },
      prepend(item) { this.children.unshift(item); this.firstElementChild = this.children[0] || null; },
      classList: { toggle() {} },
    };
    return node;
  };
  const doc = {
    getElementById(id) {
      if (!elems.has(id)) elems.set(id, makeNode());
      return elems.get(id);
    },
    createElement(tag) { return makeNode(tag); },
    querySelectorAll() { return []; },
    addEventListener() {},
    hidden: false,
    documentElement: { style: { props: {}, setProperty(k, v) { this.props[k] = v; } } },
  };
  let mockFetch = async () => ({ ok: false, status: 404, json: async () => ({}), text: async () => "" });
  const sandbox = new Function(
    "document", "window", "location", "localStorage", "fetch", "setTimeout", "clearTimeout",
    "setInterval", "clearInterval", "confirm", "prompt", "AbortController",
    indexScript + "\nreturn { applyTel, openDiag, renderFleet, buildBody, fillForm, fleet };"
  );
  const ctx = sandbox(
    doc,
    { addEventListener() {} },
    { hostname: "192.168.4.60" },
    { getItem: () => null, setItem() {}, removeItem() {} },
    (...a) => mockFetch(...a),
    () => 1,
    () => {},
    () => 1,
    () => {},
    () => true,
    () => null,
    AbortController
  );

  // 1) ENS160 standalone hides Calibrate Temp & displays IAQ/CO2 cleanly without stray bullets
  ctx.applyTel({
    hostname: "rig-ens", ip: "192.168.4.61", version: "1.5.0-rs", coin: "btc", currency: "gbp",
    rate_khs: 1015, hw_khs: 980, sw_khs: 35, shares_ok: 5, shares_rej: 0, pool_diff: 1,
    session_best: 12, best_diff: 50, jobs: 10, pool_connected: true, mining_enabled: true,
    env: {
      connected: true, sensor: "ENS160", addr: 0x53, sda: 22, scl: 27,
      co2_ppm: 650, co2_desc: "Good", tvoc_ppb: 90, has_tvoc: true, iaq: 2, iaq_desc: "Good",
      pressure_hpa: 0, temp_c: 0, raw_temp_c: 0, humidity: 0,
    },
    pwr: { connected: true, chip: "INA226", v: 4.95, min_v: 4.78, ma: 220, w: 1.09, mwh: 140, eff: 931 },
  });
  assert.equal(doc.getElementById("cal_btn").style.display, "none");
  assert.ok(doc.getElementById("e_hum").textContent.includes("IAQ 2"));
  assert.ok(doc.getElementById("e_iaq").textContent.includes("650 ppm"));
  assert.ok(doc.getElementById("pw_sub").textContent.includes("min 4.78V"));
  assert.ok(doc.getElementById("pw_sub").textContent.includes("140mWh"));

  // 2) openDiag renders incidents with `x.tag` (not undefined `x.ev`) & new v1.5.0 diag fields
  mockFetch = async (url) => ({
    ok: true,
    status: 200,
    json: async () => ({
      hw_loop_tier: 1, hw_loop_name: "asm_v2", hw_false_hits: 0, hw_stalls: 0,
      touch_chip: "CST820", ldr_raw: 1200, config_flash_seq: 9, heap_free: 74000, heap_min_free: 62000,
      reset_reason: "power_on", uptime_s: 120, ota_state: "idle", ota_error: "",
      env_sensor: "BMP280", env_addr: 0x76, env_sda: 22, env_scl: 27, i2c_khz: 400,
      sd_present: false, i2c_addrs: ["0x76"], incidents: [{ up: 0, tag: "wifi_drop" }],
    }),
  });
  await ctx.openDiag(false);
  const diagTxt = doc.getElementById("diag_pre").textContent;
  assert.ok(diagTxt.includes("0s wifi_drop"), `expected incident tag in diag: ${diagTxt}`);
  assert.ok(diagTxt.includes("CST820"));
  assert.ok(diagTxt.includes("cfg_seq=9"));
  assert.ok(diagTxt.includes("400kHz"));

  // 3) renderFleet surfaces SAFE-MODE and no-pool alerts
  ctx.fleet.push(
    { _ip: "192.168.4.30", hostname: "nm2", version: "1.5.0-rs", rate_khs: 1000, safe_mode: true, pool_connected: true },
    { _ip: "192.168.4.31", hostname: "nm3", version: "1.5.0-rs", rate_khs: 0, pool_connected: false, mining_enabled: true }
  );
  ctx.renderFleet(false);
  const alerts = doc.getElementById("fl_al").textContent;
  assert.ok(alerts.includes("nm2 SAFE-MODE"), alerts);
  assert.ok(alerts.includes("nm3 no pool"), alerts);

  // 4) fillForm + buildBody handles tls_pin and clamps co2_alert_ppm < 600 -> 600
  ctx.fillForm({
    pool_host: "solo.ckpool.org", pool_port: 3333, wallet: "bc1qtest",
    tls_pin: "a".repeat(64), co2_alert_ppm: 300,
  });
  const built = ctx.buildBody();
  assert.equal(built.tls_pin, "a".repeat(64));
  assert.equal(built.co2_alert_ppm, 600);

  // 5) update.html validateEsp32Bin rejects non-ESP32 and accepts valid header
  const vMatch = updateScript.match(/function validateEsp32Bin\(buf\)\{[\s\S]*?\n\}/);
  assert.ok(vMatch, "validateEsp32Bin found");
  const validateEsp32Bin = new Function(vMatch[0] + "\nreturn validateEsp32Bin;")();
  assert.ok(validateEsp32Bin(new Uint8Array(2048)).err);
  const goodBin = new Uint8Array(2048);
  goodBin[0] = 0xe9;
  new DataView(goodBin.buffer).setUint32(32, 0xabcd5432, true);
  goodBin.set(new TextEncoder().encode("1.5.0"), 48);
  goodBin.set(new TextEncoder().encode("cyd-miner-rs"), 80);
  assert.deepEqual(validateEsp32Bin(goodBin), { version: "1.5.0", project: "cyd-miner-rs" });
});

test("v1.6.0 UI wiring: eco_mode, mqtt_tls_pin, fleetRollbackAll, hoisted SHA_K & Wi-Fi lock/ch", () => {
  for (const needle of [
    "f_eco",
    "eco_mode",
    "f_mqtp",
    "mqtt_tls_pin",
    "fleetRollbackAll",
    "const SHA_K=",
    "dBm",
  ]) {
    assert.ok(indexHtml.includes(needle), `index.html missing ${needle}`);
  }
  assert.ok(updateHtml.includes("const SHA_K="), "update.html missing hoisted SHA_K");
});
