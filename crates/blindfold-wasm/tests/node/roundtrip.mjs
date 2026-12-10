// End to end for the wasm client in Node: builder -> pird -> blindfold-server,
// then lookup() from web/dist/blindfold.mjs, compared with `blindfold lookup
// --server`. Also checks the error paths of lookup() (a body cut off halfway,
// a trap in wasm) and measures what the client's matrix (the LWE pad) costs.
//
// It is a test: run it only through cargo and the test lock, which also
// builds the native binaries and sets BF_PIRD and BF_BIN_DIR:
//   scripts/test-capped.sh -p blindfold-wasm --test node
// Never start it directly next to another test run.
//
// Needs web/dist from scripts/bygg-wasm.sh and the native binaries:
//   BF_PIRD     pird (default native/bazel-out/k8-opt/bin/pird/pird)
//   BF_BIN_DIR  blindfold-builder, blindfold-server, blindfold (default target/debug)
//   BF_FULL_HEADER  a header of the full form (pird --gen-header --rows 2048
//                   --cols 40960, made once); with it the matrix is measured in
//                   full and must stay under 512 MB peak and 5 s to build.
//                   Without it only the small form is measured.
//
// Every child is started here and stopped by PID; scratch files live under
// $TMPDIR and are removed at the end.

import { spawn, spawnSync, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { createServer, connect } from "node:net";
import { createServer as createHttpServer } from "node:http";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../../..");
const dist = join(root, "web/dist/blindfold.mjs");

// ---- Measurement child: `node roundtrip.mjs --measure HEADER` --------------

function peakRssMb() {
  const m = readFileSync("/proc/self/status", "utf8").match(/^VmHWM:\s+(\d+) kB/m);
  return m ? Number(m[1]) / 1024 : NaN;
}

async function measure(headerPath) {
  const t0 = performance.now();
  const { default: BlindfoldWasm } = await import(pathToFileURL(dist).href);
  const m = await BlindfoldWasm();
  const tLoad = performance.now();
  // `pird --gen-header` writes only the shape, parameters and lengths; the
  // rest of a served header does not change what the client costs.
  const header = Buffer.from(JSON.stringify({
    format: 1, method: "hintless-v1", region: "eu", db_version: 0,
    built_at: "2026-11-28T00:00:00Z", slot_bytes: 64,
    hash_key_hex: "07".repeat(16), db_sha256: "00".repeat(32),
    ...JSON.parse(readFileSync(headerPath, "utf8")),
  }));
  const hp = m._bf_alloc(header.length);
  m.HEAPU8.set(header, hp);
  const t1 = performance.now();
  const h = m._bf_new(hp, header.length);
  const t2 = performance.now();
  m._bf_dealloc(hp, header.length);
  assert.notEqual(h, 0, `bf_new failed: ${m._bf_error()}`);
  const name = new TextEncoder().encode("example.se");
  const np = m._bf_alloc(name.length);
  m.HEAPU8.set(name, np);
  const t3 = performance.now();
  const p1 = m._bf_prepare(h, np, name.length);
  const t4 = performance.now();
  const p2 = m._bf_prepare(h, np, name.length);
  const t5 = performance.now();
  assert.ok(p1 !== 0 && p2 !== 0, `bf_prepare failed: ${m._bf_error()}`);
  const meta = JSON.parse(header.toString());
  const out = {
    rows: meta.rows,
    cols: meta.cols,
    request_bytes: meta.request_len,
    load_ms: Math.round(tLoad - t0),
    new_ms: Math.round(t2 - t1),
    first_query_ms: Math.round(t4 - t3),
    next_query_ms: Math.round(t5 - t4),
    build_ms: Math.round(t2 - t1 + (t4 - t3)),
    rss_mb: Math.round(process.memoryUsage().rss / 2 ** 20),
    peak_rss_mb: Math.round(peakRssMb()),
    wasm_memory_mb: Math.round(m.HEAPU8.length / 2 ** 20),
  };
  m._bf_free_prepared(p1);
  m._bf_free_prepared(p2);
  m._bf_free(h);
  console.log(JSON.stringify(out));
}

if (process.argv[2] === "--measure") {
  await measure(process.argv[3]);
  process.exit(0);
}

// ---- The round trip ---------------------------------------------------------

const tmpRoot = process.env.TMPDIR || tmpdir();
const pird = process.env.BF_PIRD || join(root, "native/bazel-out/k8-opt/bin/pird/pird");
const binDir = process.env.BF_BIN_DIR || join(root, "target/debug");
const builder = join(binDir, "blindfold-builder");
const serverBin = join(binDir, "blindfold-server");
const cli = join(binDir, "blindfold");

const children = [];
const dir = mkdtempSync(join(tmpRoot, "bfw-rt-"));
function cleanup() {
  for (const c of children) {
    if (c.exitCode === null && c.signalCode === null) c.kill("SIGKILL");
  }
  rmSync(dir, { recursive: true, force: true });
}
process.on("exit", cleanup);
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    cleanup();
    process.exit(128 + (sig === "SIGINT" ? 2 : 15));
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitUntil(what, secs, ok) {
  const end = Date.now() + secs * 1000;
  while (Date.now() < end) {
    if (await ok()) return;
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${what}`);
}
function freePort() {
  return new Promise((res, rej) => {
    const s = createServer();
    s.once("error", rej);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => res(port));
    });
  });
}
function canConnect(port) {
  return new Promise((res) => {
    const c = connect(port, "127.0.0.1");
    c.once("connect", () => (c.destroy(), res(true)));
    c.once("error", () => res(false));
  });
}

for (const f of [dist, pird, builder, serverBin, cli]) {
  assert.ok(existsSync(f), `missing ${f} (run scripts/bygg-wasm.sh and build the native binaries)`);
}

// 1. Database from the fixture, 256 x 64, fixed hash key. The builder makes
// the header (one pird --gen-header) once for the whole run.
const db = join(dir, "db");
execFileSync(builder, [
  "--input", join(root, "fixtures/names-small.csv"),
  "--rows", "256", "--cols", "64",
  "--hash-key", "000102030405060708090a0b0c0d0e0f",
  "--out", db, "--pird", pird,
], { stdio: ["ignore", "ignore", "inherit"] });
const header = JSON.parse(readFileSync(join(db, "header.json"), "utf8"));

// 2. pird and the server on loopback.
const socket = join(dir, "p.sock");
children.push(spawn(pird, ["--db", join(db, "db.bin"), "--header", join(db, "header.json"), "--socket", socket],
  { stdio: ["ignore", "ignore", "inherit"] }));
await waitUntil("pird socket", 60, () => existsSync(socket));
const port = await freePort();
children.push(spawn(serverBin, ["--listen", `127.0.0.1:${port}`, "--pird-socket", socket, "--header", join(db, "header.json")],
  { stdio: ["ignore", "ignore", "inherit"] }));
await waitUntil("server", 30, () => canConnect(port));
const url = `http://127.0.0.1:${port}`;

const seen = async () => (await (await fetch(`${url}/v1/seen`)).json());

// The CLI's answer: exit code and addresses.
function cliLookup(name) {
  const r = spawnSync(cli, ["lookup", name, "--server", url], { encoding: "utf8" });
  const addrs = r.stdout.split("\n").filter((l) => l.startsWith("adress:")).map((l) => l.slice(7).trim());
  const svar = { 0: "finns", 2: "finns_inte", 3: "ogiltigt" }[r.status];
  assert.ok(svar, `blindfold lookup ${name}: exit ${r.status}\n${r.stdout}${r.stderr}`);
  return { svar, addrs: addrs.sort() };
}

const { lookup, BlindfoldError } = await import(pathToFileURL(dist).href);

const results = {};
for (const name of ["example.se", "EXAMPLE.SE.", "www.example.se", "finns-inte.se"]) {
  const before = (await seen()).length;
  const r = await lookup(name, url);
  results[name] = r;
  const c = cliLookup(name);
  assert.equal(r.svar, c.svar, `${name}: wasm ${r.svar}, CLI ${c.svar}`);
  assert.deepEqual([...r.a, ...r.aaaa].sort(), c.addrs, `${name}: addresses differ`);
  // One frame per lookup reached the server (and one from the CLI).
  const after = await seen();
  assert.equal(after.length, before + 2, name);
  // The frame the page shows is the frame the server saw.
  assert.equal(r.requestBytes, header.request_len);
  assert.match(r.requestHex32, /^[0-9a-f]{32}$/);
  assert.match(r.sha8, /^[0-9a-f]{8}$/);
  assert.equal(after[before].sha8, r.sha8, `${name}: sha8 not in /v1/seen`);
  assert.equal(after[before].bytes, r.requestBytes);
}
assert.deepEqual(results["example.se"].a, ["192.0.2.10", "192.0.2.11"]);
assert.deepEqual(results["example.se"].aaaa, ["2001:db8::10", "2001:db8::11"]);
assert.deepEqual(results["EXAMPLE.SE."].a, results["example.se"].a);
assert.equal(results["finns-inte.se"].svar, "finns_inte");
assert.notEqual(results["example.se"].sha8, results["EXAMPLE.SE."].sha8, "every frame is fresh");

// An invalid name gives "ogiltigt" and sends nothing, not even to a server
// that does not exist.
const before = (await seen()).length;
for (const bad of ["a".repeat(254), "räksmörgås.se", ""]) {
  const r = await lookup(bad, url);
  assert.equal(r.svar, "ogiltigt", bad);
  assert.equal(r.requestBytes, 0);
  assert.equal((await lookup(bad, "http://127.0.0.1:1")).svar, "ogiltigt");
}
assert.equal((await seen()).length, before, "an invalid name must not reach the server");

// No server: a clear error, no answer.
await assert.rejects(lookup("example.se", "http://127.0.0.1:1"),
  (e) => e instanceof BlindfoldError && e.kind === "natverk");

// 3. Error paths: a connection that breaks in the middle of a body, and a
// trap in wasm, each give a BlindfoldError (never a raw TypeError or
// RuntimeError), and after a trap the next lookup gets a fresh module.

// A front that passes /v1/* through to the server, except that it can cut a
// body off halfway and close the connection.
let cut = null; // null, "header" or "pir"
const front = createHttpServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const up = await fetch(url + req.url, {
    method: req.method,
    headers: req.method === "POST" ? { "Content-Type": "application/octet-stream" } : {},
    body: req.method === "POST" ? Buffer.concat(chunks) : undefined,
  });
  const body = Buffer.from(await up.arrayBuffer());
  const which = req.url === "/v1/header" ? "header" : req.url === "/v1/pir" ? "pir" : null;
  if (cut !== null && cut === which) {
    res.writeHead(200, { "Content-Length": String(body.length) });
    res.write(body.subarray(0, Math.floor(body.length / 2)));
    setTimeout(() => res.socket.destroy(), 20);
    return;
  }
  res.writeHead(up.status, { "Content-Type": up.headers.get("content-type") ?? "application/octet-stream" });
  res.end(body);
});
await new Promise((r) => front.listen(0, "127.0.0.1", r));
const frontUrl = `http://127.0.0.1:${front.address().port}`;

// A second, separate copy of the module (its own module cache), whose wasm
// instances can be made to trap: once `trap` names an export, its next call
// throws a WebAssembly.RuntimeError and the instance is dead from then on,
// as after an abort in extern "C".
const glue = readFileSync(dist, "utf8");
const exportName = (fn) => {
  const m = glue.match(new RegExp(`Module\\["_${fn}"\\]=wasmExports\\["(\\w+)"\\]`));
  assert.ok(m, `the export of ${fn} not found in the glue`);
  return m[1];
};
const trapWhere = { bf_prepare: exportName("bf_prepare"), bf_finish: exportName("bf_finish") };
let trap = null;
let instances = 0;
const realInstantiate = WebAssembly.instantiate;
WebAssembly.instantiate = async (...args) => {
  const r = await realInstantiate.apply(WebAssembly, args);
  instances += 1;
  let dead = false;
  const exports = {};
  for (const [k, v] of Object.entries(r.instance.exports)) {
    exports[k] = typeof v !== "function" ? v : (...a) => {
      if (dead) throw new WebAssembly.RuntimeError("unreachable (dead instance)");
      if (trap !== null && trapWhere[trap] === k) {
        trap = null;
        dead = true;
        throw new WebAssembly.RuntimeError("unreachable");
      }
      return v(...a);
    };
  }
  return { module: r.module, instance: { exports } };
};
const copy = await import(pathToFileURL(dist).href + "?felvagar");

const isKind = (kind) => (e) => {
  assert.ok(e instanceof copy.BlindfoldError || e instanceof BlindfoldError,
    `not a BlindfoldError: ${e?.name}: ${e?.message}`);
  assert.equal(e.kind, kind);
  return true;
};
const errorPaths = {
  async felvag_huvudet_bryts_mitt_i() {
    cut = "header";
    await assert.rejects(lookup("example.se", frontUrl), isKind("natverk"));
    cut = null;
  },
  async felvag_svaret_bryts_mitt_i() {
    cut = "pir";
    await assert.rejects(lookup("example.se", frontUrl), isKind("natverk"));
    cut = null;
    assert.equal((await lookup("example.se", frontUrl)).svar, "finns", "the next lookup works");
  },
  async felvag_falla_i_prepare_ger_ny_modul() {
    assert.equal((await copy.lookup("example.se", url)).svar, "finns");
    const before = instances;
    trap = "bf_prepare";
    await assert.rejects(copy.lookup("example.se", url), isKind("internt"));
    assert.equal(trap, null, "the trap fired");
    assert.equal((await copy.lookup("example.se", url)).svar, "finns", "the next lookup works");
    assert.equal(instances, before + 1, "a fresh module after the trap");
  },
  async felvag_falla_i_finish_ger_ny_modul() {
    const before = instances;
    const seenBefore = (await seen()).length;
    trap = "bf_finish";
    await assert.rejects(copy.lookup("www.example.se", url), isKind("internt"));
    assert.equal(trap, null, "the trap fired");
    assert.equal((await seen()).length, seenBefore + 1, "the frame was sent before the trap");
    const r = await copy.lookup("www.example.se", url);
    assert.equal(r.svar, "finns", "the next lookup works");
    assert.equal(instances, before + 1, "a fresh module after the trap");
  },
};
let errorPathFailures = 0;
for (const [name, fn] of Object.entries(errorPaths)) {
  try {
    await fn();
    console.log(`ok ${name}`);
  } catch (e) {
    errorPathFailures += 1;
    console.log(`FAIL ${name}: ${String(e?.message ?? e).split("\n").slice(0, 4).join(" | ")}`);
  } finally {
    cut = null;
    trap = null;
  }
}
WebAssembly.instantiate = realInstantiate;
front.close();
assert.equal(errorPathFailures, 0, `${errorPathFailures} error paths failed`);

// 4. What the matrix costs, each measured in a fresh Node process.
function measureIn(headerPath) {
  const out = execFileSync(process.execPath, [fileURLToPath(import.meta.url), "--measure", headerPath],
    { encoding: "utf8" });
  return JSON.parse(out.trim().split("\n").pop());
}
const small = measureIn(join(db, "header.json"));
console.log(`matris liten form ${small.rows}x${small.cols}: ${JSON.stringify(small)}`);
const full = process.env.BF_FULL_HEADER;
if (full) {
  const f = measureIn(full);
  console.log(`matris full form ${f.rows}x${f.cols}: ${JSON.stringify(f)}`);
  if (process.env.BF_NO_BUDGET !== "1") {
    assert.ok(f.peak_rss_mb < 512, `peak RSS ${f.peak_rss_mb} MB, budget 512 MB`);
    assert.ok(f.build_ms < 5000, `client and first query ${f.build_ms} ms, budget 5000 ms`);
  }
} else {
  console.log("matris full form: inget BF_FULL_HEADER, bara liten form mätt");
}

console.log("roundtrip: ok");
cleanup();
process.exit(0);
