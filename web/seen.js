// "Vad servern ser": the server's list of the frames it received in the last
// 15 minutes, at most 500 (GET /v1/seen), with the minute, the size and the checksum of
// each, and nothing else.
//
// The list is fetched every 10 seconds. At the first error the updates stop
// and a message with a button "Försök igen" is shown; one click is one try,
// and only a try that works starts the updates again. Nothing is retried on
// its own.
//
// The visitor's own query is marked by its checksum, which the test page keeps
// in sessionStorage under SESSION_KEY (the checksum only, never the name).
//
// Without WebAssembly, or with one too old for the module, the browser cannot
// make a blind query at all; then the page says so and sends nothing, like the
// test page.
//
// When the very first fetch fails (no answer in time, no connection, or an
// error status other than 503), the lookup is not running yet: the page then
// shows the calm notice "inte-igang" with links to the explaining pages and a
// button to try again, instead of an error. A 503 means the server runs but
// is busy, and keeps its own message. Once a list has been shown, a failure
// is an error as before.
//
// The same file serves the Swedish and the English page: the language is read
// from <html lang>.

const SESSION_KEY = "blindfold-sha8";
const EN = document.documentElement.lang === "en";
const LOCALE = EN ? "en-GB" : "sv-SE";
const EVERY_MS = 10000;
// A request that takes longer than this, body included, counts as a network
// failure, so a stalled connection does not stop the updates silently.
const TIMEOUT_MS = 20000;

function timeoutSignal(ms) {
  if (typeof AbortSignal.timeout === "function") return AbortSignal.timeout(ms);
  const c = new AbortController();
  setTimeout(() => c.abort(new DOMException("timed out", "TimeoutError")), ms);
  return c.signal;
}

const el = (id) => document.getElementById(id);
const list = el("lista");
const table = el("tabell");
const rows = el("rader");
const empty = el("tom");
const updated = el("uppdaterad");
const own = el("egen");
const failure = el("fel");
const failureText = el("fel-text");
const retry = el("forsok-igen");
const notRunning = el("inte-igang");
const retryCalm = el("forsok-igen-lugn");

const number = new Intl.NumberFormat(LOCALE);
const minuteFormat = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit" });
const timeFormat = new Intl.DateTimeFormat(LOCALE, { hour: "2-digit", minute: "2-digit", second: "2-digit" });

const TEXT = EN ? {
  bytes: (n) => `${n} bytes`,
  mine: "your query",
  found: ["Your latest query from the test page has the checksum ", " and is marked in the list."],
  gone: ["Your latest query from the test page had the checksum ",
    ". It is no longer in the list. The list shows only the last 15 minutes and at most 500 queries."],
  updated: (t) => `Updated ${t}. The list is fetched again every ten seconds.`,
  stopped: "Updates have stopped.",
  again: "Press Try again whenever you like.",
  natverk: "The list could not be fetched, because the server could not be reached or did not answer in time.",
  busy: "The server has many queries right now and could not send the list.",
  busyAgain: "Wait a moment and then press Try again.",
  code: (s) => `The server could not send the list (error code ${s}).`,
  format: "The server sent a list that the page cannot read.",
  paused: "The list below is not being updated right now.",
} : {
  bytes: (n) => `${n} byte`,
  mine: "din fråga",
  found: ["Din senaste fråga från testsidan har kontrollsumman ", " och är markerad i listan."],
  gone: ["Din senaste fråga från testsidan hade kontrollsumman ",
    ". Den finns inte i listan längre. Listan visar bara de senaste 15 minuterna och högst 500 frågor."],
  updated: (t) => `Uppdaterad ${t}. Listan hämtas igen var tionde sekund.`,
  stopped: "Uppdateringen har stoppats.",
  again: "Tryck på Försök igen när du vill.",
  natverk: "Listan gick inte att hämta, eftersom servern inte gick att nå eller inte svarade i tid.",
  busy: "Servern har många frågor just nu och kunde inte skicka listan.",
  busyAgain: "Vänta en stund och tryck sedan på Försök igen.",
  code: (s) => `Servern kunde inte skicka listan (felkod ${s}).`,
  format: "Servern skickade en lista som sidan inte kan läsa.",
  paused: "Listan nedan uppdateras inte just nu.",
};

const MINUTE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:00Z$/;
const SHA8 = /^[0-9a-f]{8}$/;

let timer = null;
let busy = false;
let shown = false; // a list has been shown at least once

class ListError extends Error {
  /** @param {"natverk"|"server"|"format"} kind */
  constructor(kind, status) {
    super(kind);
    this.kind = kind;
    this.status = status;
  }
}

function ownSha8() {
  try {
    const v = sessionStorage.getItem(SESSION_KEY);
    return v !== null && SHA8.test(v) ? v : null;
  } catch {
    return null;
  }
}

async function fetchList() {
  let resp;
  try {
    resp = await fetch("/v1/seen", {
      cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: timeoutSignal(TIMEOUT_MS),
    });
  } catch {
    throw new ListError("natverk");
  }
  if (!resp.ok) throw new ListError("server", resp.status);
  let data;
  try {
    data = await resp.json();
  } catch (e) {
    // A connection that broke in the middle is a TypeError, one that took too
    // long a TimeoutError, bad JSON a SyntaxError.
    throw new ListError(e instanceof SyntaxError ? "format" : "natverk");
  }
  const ok = Array.isArray(data) && data.every((e) => e !== null && typeof e === "object"
    && typeof e.minute === "string" && MINUTE.test(e.minute)
    && Number.isSafeInteger(e.bytes) && e.bytes >= 0
    && typeof e.sha8 === "string" && SHA8.test(e.sha8));
  if (!ok) throw new ListError("format");
  // Only the three fields are kept.
  return data.map((e) => ({ minute: e.minute, bytes: e.bytes, sha8: e.sha8 }));
}

function code(text) {
  const c = document.createElement("code");
  c.className = "hex";
  c.textContent = text;
  return c;
}

function render(entries) {
  const mine = ownSha8();
  let found = false;
  const out = [];
  // Newest first.
  for (const e of [...entries].reverse()) {
    const tr = document.createElement("tr");
    const when = document.createElement("td");
    const time = document.createElement("time");
    time.dateTime = e.minute;
    time.textContent = minuteFormat.format(new Date(e.minute));
    when.append(time);
    const size = document.createElement("td");
    size.textContent = TEXT.bytes(number.format(e.bytes));
    const sum = document.createElement("td");
    sum.append(code(e.sha8));
    if (mine !== null && e.sha8 === mine) {
      found = true;
      tr.className = "egen";
      const mark = document.createElement("span");
      mark.className = "markering";
      mark.textContent = TEXT.mine;
      sum.append(" ", mark);
    }
    tr.append(when, size, sum);
    out.push(tr);
  }
  rows.replaceChildren(...out);
  table.hidden = entries.length === 0;
  empty.hidden = entries.length !== 0;

  own.replaceChildren();
  if (mine !== null) {
    own.append(...(found
      ? [TEXT.found[0], code(mine), TEXT.found[1]]
      : [TEXT.gone[0], code(mine), TEXT.gone[1]]));
  }
  own.hidden = mine === null;
  updated.textContent = TEXT.updated(timeFormat.format(new Date()));
  list.hidden = false;
  shown = true;
}

const STOPPED = TEXT.stopped;
const AGAIN = TEXT.again;

function showFailure(e) {
  let text;
  if (e.kind === "natverk") {
    text = `${TEXT.natverk} ${STOPPED} ${AGAIN}`;
  } else if (e.kind === "server" && e.status === 503) {
    text = `${TEXT.busy} ${STOPPED} ${TEXT.busyAgain}`;
  } else if (e.kind === "server") {
    text = `${TEXT.code(e.status)} ${STOPPED} ${AGAIN}`;
  } else {
    text = `${TEXT.format} ${STOPPED} ${AGAIN}`;
  }
  failureText.textContent = text;
  failure.hidden = false;
  if (!list.hidden) updated.textContent = TEXT.paused;
}

// Before any list was shown: no connection, no answer in time or an error
// status other than 503 means the lookup is not running yet.
function isNotRunning(e) {
  return !shown && (e.kind === "natverk" || (e.kind === "server" && e.status !== 503));
}

async function load() {
  timer = null;
  busy = true;
  retry.disabled = true;
  retryCalm.disabled = true;
  try {
    const entries = await fetchList();
    failure.hidden = true;
    notRunning.hidden = true;
    render(entries);
    timer = setTimeout(load, EVERY_MS);
  } catch (e) {
    // No new timer: the next try is the visitor's click.
    const err = e instanceof ListError ? e : new ListError("format");
    if (isNotRunning(err)) {
      failure.hidden = true;
      notRunning.hidden = false;
    } else {
      notRunning.hidden = true;
      showFailure(err);
    }
  } finally {
    busy = false;
    retry.disabled = false;
    retryCalm.disabled = false;
  }
}

for (const b of [retry, retryCalm]) {
  b.addEventListener("click", () => {
    if (busy || timer !== null) return;
    load();
  });
}

// WebAssembly with the two features the module is built with (-msimd128 and
// -fwasm-exceptions, scripts/bygg-wasm.sh): "saknas" without WebAssembly,
// "gammal" when the browser lacks one of them (Safari before 16.4, for
// example), else "ok". Each test module is one function:
//   (func (result v128) i32.const 0 i8x16.splat i8x16.popcnt)
//   (func try catch_all end)
function wasmSupport() {
  if (typeof WebAssembly !== "object" || WebAssembly === null
    || typeof WebAssembly.instantiate !== "function") return "saknas";
  try {
    const simd = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0,
      10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11]);
    const exceptions = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0,
      10, 8, 1, 6, 0, 6, 64, 25, 11, 11]);
    return WebAssembly.validate(simd) && WebAssembly.validate(exceptions) ? "ok" : "gammal";
  } catch {
    return "gammal";
  }
}

const support = wasmSupport();
if (support === "ok") {
  load();
} else {
  el(support === "gammal" ? "saknas-gammal" : "saknas-av").hidden = false;
  el("saknas").hidden = false;
}
