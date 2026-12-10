// Test environment for the web pages, on loopback only:
//
//   builder -> pird -> blindfold-server --web web/, so the pages, the API
//   and every security header come from the real server, on one origin.
//
// In front of the server sits a byte-for-byte TCP relay. It changes nothing
// in either direction (the browser gets the server's own answers and
// headers); it only reads a copy of the request bytes to record every
// request the server receives (method, path, headers, body), so the tests
// can check what reached the server.
//
// Test code only. Every child is started here and stopped by PID; scratch
// files live under $TMPDIR and are removed by stop().
//
//   BF_PIRD     pird (default native/bazel-out/k8-opt/bin/pird/pird)
//   BF_BIN_DIR  blindfold-builder and blindfold-server (default target/debug)

import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, existsSync, readFileSync } from "node:fs";
import { connect, createServer as createNetServer } from "node:net";
import { createRequire } from "node:module";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

const here = dirname(fileURLToPath(import.meta.url));
export const root = resolve(here, "../..");
export const webDir = join(root, "web");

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
    const s = createNetServer();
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

/** Playwright from the global npm install (as matris-chromium.mjs). */
export function playwright() {
  const base = process.env.BF_PLAYWRIGHT_ROOT
    || execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
  return createRequire(join(base, "x.js"))("playwright");
}

// Parses the request bytes of one connection, as they arrive, into
// { method, url, headers, body } records (HTTP/1.1 with Content-Length; the
// browser sends no chunked bodies to these paths). Anything it cannot parse
// is recorded as { unparsed: true }, which onlyAllowed() refuses.
function requestRecorder(out) {
  let buf = Buffer.alloc(0);
  let broken = false;
  return (chunk) => {
    if (broken) return;
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) return;
      const lines = buf.subarray(0, end).toString("latin1").split("\r\n");
      const [method, url, version] = lines[0].split(" ");
      const headers = {};
      for (const l of lines.slice(1)) {
        const i = l.indexOf(":");
        const k = l.slice(0, i).trim().toLowerCase();
        const v = l.slice(i + 1).trim();
        headers[k] = k in headers ? `${headers[k]}, ${v}` : v;
      }
      if (!version?.startsWith("HTTP/1.") || headers["transfer-encoding"]) {
        out.push({ unparsed: true, method, url, headers, body: Buffer.alloc(0) });
        broken = true;
        return;
      }
      const len = Number(headers["content-length"] || 0);
      if (buf.length < end + 4 + len) return;
      const body = Buffer.from(buf.subarray(end + 4, end + 4 + len));
      out.push({ method, url, headers, body });
      buf = buf.subarray(end + 4 + len);
    }
  };
}

/**
 * Starts the environment. Returns
 *   { url, header, requests, seen(), stop() }
 * where `requests` records every request that reached the server.
 */
export async function start() {
  const tmpRoot = process.env.TMPDIR || tmpdir();
  const pird = process.env.BF_PIRD || join(root, "native/bazel-out/k8-opt/bin/pird/pird");
  const binDir = process.env.BF_BIN_DIR || join(root, "target/debug");
  const builder = join(binDir, "blindfold-builder");
  const serverBin = join(binDir, "blindfold-server");
  for (const f of [join(webDir, "dist/blindfold.mjs"), pird, builder, serverBin]) {
    if (!existsSync(f)) throw new Error(`missing ${f} (run scripts/bygg-wasm.sh and build the native binaries)`);
  }

  const children = [];
  const dir = mkdtempSync(join(tmpRoot, "bfw-sida-"));
  let front = null;
  const stop = () => {
    for (const c of children) {
      if (c.exitCode === null && c.signalCode === null) c.kill("SIGKILL");
    }
    if (front) front.close();
    rmSync(dir, { recursive: true, force: true });
  };
  process.on("exit", stop);
  for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, () => {
      stop();
      process.exit(128 + (sig === "SIGINT" ? 2 : 15));
    });
  }

  try {
    // 1. Database from the fixture, 256 x 64, fixed hash key; the builder
    // makes the header (one pird --gen-header) once for the whole run.
    const db = join(dir, "db");
    execFileSync(builder, [
      "--input", join(root, "fixtures/names-small.csv"),
      "--rows", "256", "--cols", "64",
      "--hash-key", "000102030405060708090a0b0c0d0e0f",
      "--out", db, "--pird", pird,
    ], { stdio: ["ignore", "ignore", "inherit"] });
    const header = JSON.parse(readFileSync(join(db, "header.json"), "utf8"));

    // 2. pird and blindfold-server, which serves web/ itself, on loopback.
    const socket = join(dir, "p.sock");
    children.push(spawn(pird, ["--db", join(db, "db.bin"), "--header", join(db, "header.json"), "--socket", socket],
      { stdio: ["ignore", "ignore", "inherit"] }));
    await waitUntil("pird socket", 60, () => existsSync(socket));
    const apiPort = await freePort();
    children.push(spawn(serverBin, [
      "--listen", `127.0.0.1:${apiPort}`, "--pird-socket", socket,
      "--header", join(db, "header.json"), "--web", webDir,
    ], { stdio: ["ignore", "ignore", "inherit"] }));
    await waitUntil("server", 30, () => canConnect(apiPort));

    // 3. The recording relay: bytes pass unchanged both ways.
    const requests = [];
    front = createNetServer((client) => {
      const upstream = connect(apiPort, "127.0.0.1");
      const record = requestRecorder(requests);
      client.on("data", (c) => {
        record(c);
        upstream.write(c);
      });
      client.on("end", () => upstream.end());
      upstream.pipe(client);
      // The server closing its side ends the client's through the pipe
      // (after the last bytes); errors and a closed client drop both.
      const drop = () => { client.destroy(); upstream.destroy(); };
      client.on("error", drop);
      upstream.on("error", drop);
      client.on("close", () => upstream.destroy());
    });
    await new Promise((r) => front.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${front.address().port}`;
    const seen = async () => (await (await fetch(`http://127.0.0.1:${apiPort}/v1/seen`)).json());
    return { url, header, requests, seen, stop };
  } catch (e) {
    stop();
    throw e;
  }
}

// The pages, the same file names in Swedish (web/) and English (web/en/).
export const PAGES = ["index.html", "installera.html", "om.html", "sa-fungerar.html", "teknik.html", "vad-servern-ser.html"];
// The pictures in web/bilder/, each as NAME-sv.svg and NAME-en.svg.
export const PICTURES = [
  "uppslag", "tre-lager", "blind-fraga", "servern-ser", "efterat",
  "arkitektur", "lager1", "lager2", "lager3", "sa-fungerar-blindfold",
];

// The pages' own files, exactly; nothing else may be fetched (shared by
// sida.spec.mjs and seen.spec.mjs, and read by scripts/test-deploy.sh, which
// checks that the image context holds exactly these files).
export const PAGE_FILES = new Set([
  "/",
  ...PAGES.map((p) => `/${p}`),
  ...PAGES.map((p) => `/en/${p}`),
  ...PICTURES.flatMap((b) => [`/bilder/${b}-sv.svg`, `/bilder/${b}-en.svg`]),
  "/app.js", "/worker.js", "/seen.js", "/kopiera.js", "/style.css", "/ikon.png",
  "/dist/blindfold.mjs", "/dist/blindfold.wasm",
]);

/**
 * Every request in `reqs` (from env.requests) must be one of the three API
 * calls or one of the pages' own static files.
 */
export function onlyAllowed(env, reqs) {
  for (const r of reqs) {
    const what = `${r.method} ${r.url}`;
    assert.ok(!r.unparsed, `request the relay could not parse: ${what}`);
    const u = new URL(r.url, env.url);
    if (u.pathname === "/v1/header" || u.pathname === "/v1/seen") {
      assert.equal(r.method, "GET", what);
      assert.equal(u.search, "", what);
      assert.equal(r.body.length, 0, what);
    } else if (u.pathname === "/v1/pir") {
      assert.equal(r.method, "POST", what);
      assert.equal(u.search, "", what);
      assert.equal(r.body.length, env.header.request_len, `${what}: frame size`);
    } else {
      assert.equal(r.method, "GET", what);
      assert.equal(u.search, "", what);
      assert.ok(PAGE_FILES.has(u.pathname), `not allowed: ${what}`);
    }
  }
}
