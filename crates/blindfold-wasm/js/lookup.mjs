// Appended to the Emscripten glue (--extern-post-js) by scripts/bygg-wasm.sh,
// so web/dist/blindfold.mjs is one ES module: the factory `BlindfoldWasm`
// (default export) and `lookup`.
//
// JavaScript does all transport, wasm does crypto and formats. The only
// requests are GET /v1/header and POST /v1/pir. The name is normalized and
// hashed inside wasm and never leaves it: it is not in any URL, header or
// body, and it is not stored.

const BF_ERR_INVALID_NAME = 1;

// How long one request may take, body included, before it counts as a
// network failure ("natverk"). A phone that changes network can otherwise
// hang in fetch for minutes. /v1/pir stays under Cloudflare's 100 s limit.
const HEADER_TIMEOUT_MS = 20000;
const PIR_TIMEOUT_MS = 90000;

// AbortSignal.timeout where it exists, else the same with a controller.
function timeoutSignal(ms) {
  if (typeof AbortSignal.timeout === "function") return AbortSignal.timeout(ms);
  const c = new AbortController();
  setTimeout(() => c.abort(new DOMException("timed out", "TimeoutError")), ms);
  return c.signal;
}

/** A lookup that could not be completed (no answer to show). */
export class BlindfoldError extends Error {
  /**
   * @param {"natverk"|"server"|"huvud"|"internt"} kind
   * @param {string} message
   * @param {number} [status] HTTP status, when the server answered.
   */
  constructor(kind, message, status) {
    super(message);
    this.name = "BlindfoldError";
    this.kind = kind;
    this.status = status;
  }
}

let modulePromise = null;
// The client for the current header: { base, headerText, handle, pending, stale }.
let current = null;
// Module instances that trapped. A trap in wasm (a panic is an abort in
// `extern "C"`) leaves the instance unusable, so nothing is called on it again.
const dead = new WeakSet();

function wasm() {
  if (modulePromise === null) {
    const p = BlindfoldWasm().then(
      (m) => {
        p.m = m;
        return m;
      },
      (e) => {
        if (modulePromise === p) modulePromise = null;
        throw e;
      },
    );
    modulePromise = p;
  }
  return modulePromise;
}

/**
 * Fetches and instantiates the wasm module ahead of the first lookup.
 * Resolves when it is ready; rejects when it cannot be loaded (the next call
 * tries again).
 */
export async function ready() {
  await wasm();
}

// Runs `fn` (calls into wasm). A trap there throws a raw RuntimeError: the
// instance is then given up, the next lookup instantiates a fresh module, and
// the caller gets a BlindfoldError.
function guarded(m, fn) {
  try {
    return fn();
  } catch (e) {
    if (e instanceof BlindfoldError) throw e;
    dead.add(m);
    if (current && current.m === m) current = null;
    if (modulePromise !== null && modulePromise.m === m) modulePromise = null;
    throw new BlindfoldError("internt", "krypteringen i webbläsaren slutade fungera");
  }
}

// Copies bytes into wasm memory; free with m._bf_dealloc(ptr, bytes.length).
function put(m, bytes) {
  const ptr = m._bf_alloc(bytes.length);
  m.HEAPU8.set(bytes, ptr);
  return ptr;
}

function takeString(m, ptr) {
  if (ptr === 0) throw new BlindfoldError("internt", "wasm gav inget svar");
  const s = m.UTF8ToString(ptr);
  m._bf_free_str(ptr);
  return s;
}

function withBytes(m, bytes, fn) {
  const ptr = put(m, bytes);
  try {
    return fn(ptr, bytes.length);
  } finally {
    m._bf_dealloc(ptr, bytes.length);
  }
}

function release(m, client) {
  if (dead.has(m)) return;
  if (client.stale && client.pending === 0 && client.handle !== 0) {
    m._bf_free(client.handle);
    client.handle = 0;
  }
}

// Fetches `url` and reads the whole body, as "text" or "bytes", within
// `timeoutMs`. A connection that fails or takes too long (a TimeoutError),
// also in the middle of the body, is "natverk"; a status other than 200 is
// "server".
async function fetchOk(url, init, as, timeoutMs) {
  let resp;
  try {
    resp = await fetch(url, {
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      ...init,
      signal: timeoutSignal(timeoutMs),
    });
  } catch {
    throw new BlindfoldError("natverk", "servern gick inte att nå");
  }
  if (!resp.ok) {
    throw new BlindfoldError("server", `servern svarade ${resp.status}`, resp.status);
  }
  try {
    return as === "text" ? await resp.text() : new Uint8Array(await resp.arrayBuffer());
  } catch {
    throw new BlindfoldError("natverk", "förbindelsen bröts innan svaret hade kommit fram");
  }
}

// The client for the server's current header. A new header (new database
// version or parameters) gives a new client; the old one is freed when its
// last pending query has finished.
async function clientFor(m, base) {
  const headerText = await fetchOk(`${base}/v1/header`, {}, "text", HEADER_TIMEOUT_MS);
  if (current && current.m === m && current.base === base && current.headerText === headerText) {
    return current;
  }
  const handle = guarded(m, () => withBytes(m, new TextEncoder().encode(headerText), (p, n) => m._bf_new(p, n)));
  if (handle === 0) {
    throw new BlindfoldError("huvud", "serverns versionshuvud gick inte att använda");
  }
  if (current) {
    current.stale = true;
    release(current.m, current);
  }
  current = { m, base, headerText, handle, pending: 0, stale: false };
  return current;
}

const invalid = () => ({
  svar: "ogiltigt",
  a: [],
  aaaa: [],
  requestBytes: 0,
  requestHex32: "",
  sha8: "",
});

/**
 * Looks up `name` blindly in layer 2 of the server at `serverUrl` ("" for the
 * page's own origin).
 *
 * Resolves to `{svar, a, aaaa, requestBytes, requestHex32, sha8}`, where
 * `svar` is "finns", "finns_inte" or "ogiltigt". An invalid name sends
 * nothing at all. Rejects with a BlindfoldError when the server cannot be
 * reached, does not answer in time (20 s for the header, 90 s for the
 * query), does not answer 200 or the connection breaks in the middle of an
 * answer ("natverk" or "server"), and when wasm traps ("internt"; the next
 * lookup then starts a fresh module). Nothing is retried.
 */
export async function lookup(name, serverUrl = "") {
  const m = await wasm();
  const nameBytes = new TextEncoder().encode(String(name));
  if (guarded(m, () => withBytes(m, nameBytes, (p, n) => m._bf_valid_name(p, n))) !== 1) {
    return invalid();
  }
  const base = String(serverUrl).replace(/\/+$/, "");
  const client = await clientFor(m, base);

  const prepared = guarded(m, () => withBytes(m, nameBytes, (p, n) => m._bf_prepare(client.handle, p, n)));
  if (prepared === 0) {
    if (guarded(m, () => m._bf_error()) === BF_ERR_INVALID_NAME) return invalid();
    throw new BlindfoldError("internt", "frågan gick inte att bygga");
  }
  client.pending += 1;
  let done = false;
  try {
    const { request, info } = guarded(m, () => {
      const lenPtr = m._bf_alloc(4);
      let request;
      try {
        const reqPtr = m._bf_request(prepared, lenPtr);
        const reqLen = m.HEAPU32[lenPtr >>> 2];
        request = m.HEAPU8.slice(reqPtr, reqPtr + reqLen);
      } finally {
        m._bf_dealloc(lenPtr, 4);
      }
      return { request, info: JSON.parse(takeString(m, m._bf_request_info(prepared))) };
    });

    const body = await fetchOk(`${base}/v1/pir`, {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: request,
    }, "bytes", PIR_TIMEOUT_MS);
    // bf_finish frees the query and wipes its secret.
    done = true;
    const out = guarded(m, () => withBytes(m, body, (p, n) => takeString(m, m._bf_finish(client.handle, prepared, p, n))));
    const r = JSON.parse(out);
    return {
      svar: r.svar,
      a: r.a,
      aaaa: r.aaaa,
      requestBytes: info.bytes,
      requestHex32: info.hex32,
      sha8: info.sha8,
    };
  } finally {
    if (!done && !dead.has(m)) {
      try {
        m._bf_free_prepared(prepared);
      } catch {
        dead.add(m);
      }
    }
    client.pending -= 1;
    release(m, client);
  }
}
