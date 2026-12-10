// Measures the test page in headless Chromium against a running
// blindfold-server --web on 127.0.0.1 (started by scripts/mat-sida.sh).
//
//   node scripts/mat-sida.mjs URL NAMN... [--strypning 4]
//
// A measurement, not a test: run it only through scripts/mat-sida.sh, under
// the cap and never at the same time as a test run. Drives a fresh,
// logged-out headless Chromium from Playwright (the global `playwright`
// module) against 127.0.0.1 only.
//
// Without --strypning the real page is used: the names are typed into the
// form one after another, and each lookup runs in the page's worker. The
// times come from the worker's resource timing (wasm, /v1/header, /v1/pir)
// and from when the page shows "Svaret visas nedan.".
//
// With --strypning N the main thread is slowed down N times with the DevTools
// protocol (Emulation.setCPUThrottlingRate). Chromium does not apply that to
// workers ("Operation is only supported for pages, not workers"), so in that
// mode the same lookup() from dist/blindfold.mjs is called on the page's main
// thread instead of in the worker. Same code and same requests; an estimate
// of a slower device.
//
// Prints one JSON line per lookup and a summary line (median of the lookups
// after the first).

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

const args = process.argv.slice(2);
let throttle = 1;
const rest = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--strypning") throttle = Number(args[++i]);
  else rest.push(args[i]);
}
const [url, ...names] = rest;
if (!url || names.length < 2 || !(throttle >= 1)) {
  throw new Error("usage: mat-sida.mjs URL NAMN NAMN... [--strypning N]");
}
if (new URL(url).hostname !== "127.0.0.1") throw new Error("only http://127.0.0.1");

const require = createRequire(join(execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim(), "x.js"));
const { chromium } = require("playwright");

// Renderer processes below this process (Chromium is a child of it).
function rendererMemory() {
  const kids = (pid) => {
    try {
      return readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim().split(/\s+/).filter(Boolean);
    } catch { return []; }
  };
  const all = [];
  const walk = (pid) => { all.push(pid); kids(pid).forEach(walk); };
  walk(String(process.pid));
  let hwm = 0;
  let rss = 0;
  for (const pid of all) {
    try {
      if (!readFileSync(`/proc/${pid}/cmdline`, "utf8").includes("--type=renderer")) continue;
      const st = readFileSync(`/proc/${pid}/status`, "utf8");
      hwm = Math.max(hwm, Number(st.match(/^VmHWM:\s+(\d+) kB/m)[1]) / 1024);
      rss = Math.max(rss, Number(st.match(/^VmRSS:\s+(\d+) kB/m)[1]) / 1024);
    } catch { /* gone */ }
  }
  return { hwm: Math.round(hwm), rss: Math.round(rss) };
}

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
const r1 = (x) => Math.round(x * 10) / 10;

// Splits one lookup into its parts. `t0` and `done` and every entry are
// absolute (timeOrigin + time).
function split(t0, done, entries) {
  const last = (suffix) => entries.filter((e) => new URL(e.name).pathname.endsWith(suffix)).at(-1);
  const wasm = last("/dist/blindfold.wasm");
  const header = last("/v1/header");
  const pir = last("/v1/pir");
  if (!header || !pir) throw new Error("no /v1/header or /v1/pir entry");
  return {
    total_ms: r1(done - t0),
    // Worker start, module and wasm download and instantiation (first lookup).
    wasm_ms: wasm ? r1(header.startTime - t0) : 0,
    wasm_download_ms: wasm ? r1(wasm.responseEnd - wasm.startTime) : 0,
    header_ms: r1(header.responseEnd - header.startTime),
    // bf_new and bf_prepare: the client (the matrix on the first lookup) and the query.
    client_and_query_ms: r1(pir.startTime - header.responseEnd),
    // POST /v1/pir: upload, pird and the answer.
    server_ms: r1(pir.responseEnd - pir.startTime),
    // bf_finish, the message back to the page and the result on screen.
    decode_and_show_ms: r1(done - pir.responseEnd),
  };
}

const browser = await chromium.launch({ headless: true });
const out = [];
try {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const requests = [];
  ctx.on("requestfinished", async (req) => {
    const s = await req.sizes();
    requests.push({ url: new URL(req.url()).pathname, method: req.method(), up: s.requestBodySize + s.requestHeadersSize, down: s.responseBodySize + s.responseHeadersSize });
  });
  const cdp = await ctx.newCDPSession(page);
  if (throttle > 1) await cdp.send("Emulation.setCPUThrottlingRate", { rate: throttle });

  const tNav = Date.now();
  await page.goto(url, { waitUntil: "load" });
  const pageLoadMs = Date.now() - tNav;

  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    let t0;
    let done;
    let entries;
    let svar;
    if (throttle === 1) {
      await page.fill("#namn", name);
      t0 = await page.evaluate(() => {
        window.__done = null;
        const status = document.getElementById("status");
        status.textContent = "";
        new MutationObserver((_, o) => {
          if (status.textContent === "Svaret visas nedan." && window.__done === null) {
            window.__done = performance.timeOrigin + performance.now();
            o.disconnect();
          }
        }).observe(status, { childList: true, characterData: true, subtree: true });
        const t = performance.timeOrigin + performance.now();
        document.querySelector("#uppslag button[type=submit]").click();
        return t;
      });
      await page.waitForFunction(() => window.__done !== null, null, { timeout: 600000 });
      done = await page.evaluate(() => window.__done);
      svar = await page.textContent("#svar");
      const worker = page.workers()[0];
      entries = await worker.evaluate(() => {
        const o = performance.timeOrigin;
        const es = performance.getEntriesByType("resource").map((e) => ({
          name: e.name, startTime: o + e.startTime, responseEnd: o + e.responseEnd, transferSize: e.transferSize,
        }));
        performance.clearResourceTimings();
        return es;
      });
    } else {
      const r = await page.evaluate(async (n) => {
        const t0 = performance.timeOrigin + performance.now();
        const m = await import("/dist/blindfold.mjs");
        const res = await m.lookup(n);
        const done = performance.timeOrigin + performance.now();
        const o = performance.timeOrigin;
        const entries = performance.getEntriesByType("resource")
          .filter((e) => /\/(dist\/blindfold\.wasm|v1\/header|v1\/pir)$/.test(new URL(e.name).pathname))
          .map((e) => ({ name: e.name, startTime: o + e.startTime, responseEnd: o + e.responseEnd, transferSize: e.transferSize }));
        performance.clearResourceTimings();
        return { t0, done, entries, svar: res.svar };
      }, name);
      ({ t0, done, entries, svar } = r);
    }
    const mem = rendererMemory();
    const row = { n: i + 1, svar: svar.trim(), ...split(t0, done, entries), renderer_rss_mb: mem.rss, renderer_peak_mb: mem.hwm };
    out.push(row);
    console.log(JSON.stringify(row));
  }

  const sum = (f) => requests.filter(f).reduce((a, r) => a + r.down, 0);
  const following = out.slice(1);
  const summary = {
    chromium: browser.version(),
    throttle,
    mode: throttle === 1 ? "sidan (worker)" : "huvudtråden (lookup)",
    page_load_ms: pageLoadMs,
    first: out[0],
    following_median: Object.fromEntries(
      ["total_ms", "header_ms", "client_and_query_ms", "server_ms", "decode_and_show_ms"]
        .map((k) => [k, r1(median(following.map((r) => r[k])))]),
    ),
    client_build_ms_estimate: r1(out[0].client_and_query_ms - median(following.map((r) => r.client_and_query_ms))),
    renderer_peak_mb: rendererMemory().hwm,
    bytes: {
      requests: requests.length,
      page_files_down: sum((r) => !r.url.startsWith("/v1/")),
      header_down_each: requests.find((r) => r.url === "/v1/header")?.down ?? 0,
      pir_down_each: requests.find((r) => r.url === "/v1/pir")?.down ?? 0,
      pir_up_each: requests.find((r) => r.url === "/v1/pir")?.up ?? 0,
      total_down: sum(() => true),
      total_up: requests.reduce((a, r) => a + r.up, 0),
      paths: [...new Set(requests.map((r) => `${r.method} ${r.url}`))].sort(),
    },
  };
  console.log("SAMMANFATTNING " + JSON.stringify(summary));
} finally {
  await browser.close();
}
