// What the client's matrix (the LWE pad) costs in Chromium: time to build
// the client and its first query, and the renderer's peak RSS.
//
//   node crates/blindfold-wasm/tests/node/matris-chromium.mjs HEADER.json
//
// A measurement, not a test: run it only under the cap (systemd-run --user
// --scope -q -p MemoryMax=8G -p MemorySwapMax=0 -p CPUQuota=800% -- node ...)
// and never at the same time as a test run. Serves web/dist and the header
// on 127.0.0.1 only and drives a fresh, logged-out headless Chromium from
// Playwright (the global `playwright` module). HEADER.json may come straight from `pird
// --gen-header`; missing fields are filled in as in roundtrip.mjs.

import { createServer } from "node:http";
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../../..");
const dist = join(root, "web/dist");
const headerPath = process.argv[2];
if (!headerPath) throw new Error("usage: matris-chromium.mjs HEADER.json");

const header = JSON.stringify({
  format: 1, method: "hintless-v1", region: "eu", db_version: 0,
  built_at: "2026-11-28T00:00:00Z", slot_bytes: 64,
  hash_key_hex: "07".repeat(16), db_sha256: "00".repeat(32),
  ...JSON.parse(readFileSync(headerPath, "utf8")),
});

const page = `<!doctype html><meta charset="utf-8"><title>matris</title>
<script type="module">
import BlindfoldWasm from "/blindfold.mjs";
const t0 = performance.now();
const m = await BlindfoldWasm();
const header = new Uint8Array(await (await fetch("/header.json")).arrayBuffer());
const hp = m._bf_alloc(header.length); m.HEAPU8.set(header, hp);
const t1 = performance.now();
const h = m._bf_new(hp, header.length);
const t2 = performance.now();
const name = new TextEncoder().encode("example.se");
const np = m._bf_alloc(name.length); m.HEAPU8.set(name, np);
const t3 = performance.now();
const p1 = m._bf_prepare(h, np, name.length);
const t4 = performance.now();
const p2 = m._bf_prepare(h, np, name.length);
const t5 = performance.now();
window.result = { ok: h !== 0 && p1 !== 0 && p2 !== 0,
  load_ms: Math.round(t1 - t0), new_ms: Math.round(t2 - t1),
  first_query_ms: Math.round(t4 - t3), next_query_ms: Math.round(t5 - t4),
  build_ms: Math.round(t2 - t1 + (t4 - t3)),
  wasm_memory_mb: Math.round(m.HEAPU8.length / 2 ** 20) };
</script>`;

const types = { ".mjs": "text/javascript", ".wasm": "application/wasm" };
const server = createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  let body, type;
  if (url.pathname === "/") [body, type] = [page, "text/html; charset=utf-8"];
  else if (url.pathname === "/header.json") [body, type] = [header, "application/json"];
  else {
    const f = url.pathname.slice(1);
    if (!readdirSync(dist).includes(f)) { res.writeHead(404).end(); return; }
    [body, type] = [readFileSync(join(dist, f)), types[f.slice(f.lastIndexOf("."))] ?? "application/octet-stream"];
  }
  res.writeHead(200, { "Content-Type": type }).end(body);
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${server.address().port}/`;

const require = createRequire(join(execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim(), "x.js"));
const { chromium } = require("playwright");
const browser = await chromium.launch({ headless: true });
try {
  const ctx = await browser.newContext();
  const tab = await ctx.newPage();
  await tab.goto(url);
  await tab.waitForFunction(() => window.result !== undefined, null, { timeout: 120000 });
  const result = await tab.evaluate(() => window.result);

  // Peak RSS of the renderer processes (the wasm memory lives there).
  const kids = (pid) => {
    try {
      return readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim().split(/\s+/).filter(Boolean);
    } catch { return []; }
  };
  const all = [];
  const walk = (pid) => { all.push(pid); kids(pid).forEach(walk); };
  walk(String(process.pid)); // Chromium runs as a child of this process
  let peak = 0;
  for (const pid of all) {
    try {
      if (!readFileSync(`/proc/${pid}/cmdline`, "utf8").includes("--type=renderer")) continue;
      const m = readFileSync(`/proc/${pid}/status`, "utf8").match(/^VmHWM:\s+(\d+) kB/m);
      if (m) peak = Math.max(peak, Number(m[1]) / 1024);
    } catch { /* gone */ }
  }
  result.renderer_peak_rss_mb = Math.round(peak);
  result.chromium = browser.version();
  console.log(JSON.stringify(result));
} finally {
  await browser.close();
  server.close();
}
