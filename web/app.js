// The test page: one blind lookup in layer 2 (PIR), run in a module worker
// (worker.js) so the page does not freeze while the client's matrix is built
// on the first lookup.
//
// The name stays in this page and the worker. It is never put in the URL
// (the field has no name attribute and the form is never submitted), never
// stored and never sent: the worker sends only the encrypted frame. Only the
// frame's checksum (sha8) is kept in sessionStorage, under SESSION_KEY, so
// that vad-servern-ser.html can mark the visitor's own query.
//
// A pasted web address is cut down to the name here, before the lookup:
// http:// or https:// and everything from the first "/", "?" or "#" are
// removed, and so is white space around it. A name with white space inside,
// or one that blindfold_proto::normalize would refuse, is invalid here and
// makes no request at all.
//
// The same file serves the Swedish page (web/index.html) and the English one
// (web/en/index.html): the language is read from <html lang>, nothing else.
//
// When the page loads it asks once for GET /v1/header. Without an answer, or
// with an error, the lookup is not running yet (for instance before the
// server has its database): the page then says so calmly, points to the
// pages that explain Blindfold and turns the form off. Nothing is retried on
// its own.

const form = document.getElementById("uppslag");
const input = document.getElementById("namn");
const button = form.querySelector("button[type=submit]");
// The example buttons fill in a name and look it up. They follow the field:
// off while the form is off.
const examples = [...form.querySelectorAll("button.exempel")];
const examplesOn = (on) => examples.forEach((b) => { b.disabled = !on; });
const status = document.getElementById("status");
const result = document.getElementById("resultat");
const failure = document.getElementById("fel");
const el = (id) => document.getElementById(id);

const SESSION_KEY = "blindfold-sha8";

const EN = document.documentElement.lang === "en";
const LOCALE = EN ? "en-GB" : "sv-SE";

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

// Without WebAssembly, or with one that cannot run the module, nothing can be
// encrypted here: say so, and send nothing (not even the module is fetched).
const support = wasmSupport();
const hasWasm = support === "ok";
if (!hasWasm) {
  el(support === "gammal" ? "saknas-gammal" : "saknas-av").hidden = false;
  el("saknas").hidden = false;
  input.disabled = true;
  button.disabled = true;
  examplesOn(false);
}

// Is the lookup running? One GET /v1/header when the page loads, with a time
// limit. The form stays off until the answer is in; with no answer, an error
// status or something that is not JSON, the calm notice "inte-igang" is shown
// and the form stays off. form.dataset.server says how it went ("igang" or
// "av"), for the tests.
const PROBE_TIMEOUT_MS = 20000;
let running = false;

function timeoutSignal(ms) {
  if (typeof AbortSignal.timeout === "function") return AbortSignal.timeout(ms);
  const c = new AbortController();
  setTimeout(() => c.abort(new DOMException("timed out", "TimeoutError")), ms);
  return c.signal;
}

async function serverRunning() {
  try {
    const resp = await fetch("/v1/header", {
      cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer", signal: timeoutSignal(PROBE_TIMEOUT_MS),
    });
    if (!resp.ok) return false;
    const h = await resp.json();
    return h !== null && typeof h === "object" && !Array.isArray(h);
  } catch {
    return false;
  }
}

if (hasWasm) {
  input.disabled = true;
  button.disabled = true;
  examplesOn(false);
  serverRunning().then((ok) => {
    running = ok;
    form.dataset.server = ok ? "igang" : "av";
    if (ok) {
      input.disabled = false;
      button.disabled = false;
      examplesOn(true);
    } else {
      el("inte-igang").hidden = false;
    }
  });
}

// How long the worker may take to load the module and blindfold.wasm (1,8 MB)
// on the first lookup before it counts as a network failure ("natverk"). The
// worker is then stopped, which also stops its downloads, and the next lookup
// starts a new one.
const LOAD_TIMEOUT_MS = 60000;

let worker = null;
let loadTimer = null; // set until the worker has said it is loaded
let nextId = 1;
const waiting = new Map();
let prepared = false; // the first lookup builds the matrix
let busy = false;

function failAll(kind) {
  for (const done of waiting.values()) done({ ok: false, kind });
  waiting.clear();
}

function dropWorker(kind) {
  clearTimeout(loadTimer);
  loadTimer = null;
  if (worker !== null) worker.terminate();
  worker = null;
  failAll(kind);
}

function getWorker() {
  if (worker === null) {
    worker = new Worker(new URL("worker.js", import.meta.url), { type: "module" });
    loadTimer = setTimeout(() => dropWorker("natverk"), LOAD_TIMEOUT_MS);
    worker.addEventListener("message", (e) => {
      if ("loaded" in e.data) {
        if (e.data.loaded) {
          clearTimeout(loadTimer);
          loadTimer = null;
        } else {
          // The module or blindfold.wasm could not be loaded.
          dropWorker("natverk");
        }
        return;
      }
      const done = waiting.get(e.data.id);
      if (done) {
        waiting.delete(e.data.id);
        done(e.data);
      }
    });
    worker.addEventListener("error", (e) => {
      // The worker or the WebAssembly module could not be started.
      e.preventDefault();
      dropWorker("start");
    });
  }
  return worker;
}

function ask(name) {
  return new Promise((done) => {
    const id = nextId++;
    waiting.set(id, done);
    getWorker().postMessage({ id, name });
  });
}

const number = new Intl.NumberFormat(LOCALE);

// The name in what the visitor typed or pasted: no scheme, no path, no
// surrounding white space. `cut` tells whether anything but white space went.
function clean(typed) {
  const trimmed = typed.trim();
  let name = trimmed.replace(/^https?:\/\//i, "");
  const end = name.search(/[/?#]/);
  if (end !== -1) name = name.slice(0, end);
  return { name, cut: name !== trimmed };
}

// Why a name cannot be looked up, in the order blindfold_proto::normalize
// checks it (plus white space, which is refused here before anything else).
const TEXT = EN ? {
  space: "The name contains a space.",
  ascii: "The name has characters outside a to z, such as å, ä or ö. Such names are written in the form that starts with xn--.",
  backslash: "The character \\ cannot be in a name looked up here.",
  empty: "There is no name to look up.",
  long: (n) => `The name is ${n} characters long.`,
  dots: "The name has two dots in a row, or a dot first.",
  label: "One part of the name between two dots is longer than 63 characters.",
  rule: "A domain name is parts with a dot between them, such as www.example.se, without spaces. "
    + "Each part may be at most 63 characters and the whole name at most 253 characters. Nothing was sent.",
  cut: (name) => `The page looked up ${name}. The rest of what you typed was removed here in the browser and was not sent.`,
  found: " is in the test database.",
  missing: " is not in the test database.",
  invalid: "That cannot be looked up.",
  spelling: "Check the spelling.",
  again: "Press Look up to try again whenever you like.",
  natverk: "The server could not be reached, did not answer in time, or the connection broke before the answer arrived.",
  huvud: "The server sent a version of the database that the page cannot use.",
  start: "The browser could not start the encryption. The page needs JavaScript and WebAssembly. Nothing was sent.",
  internt: "Something went wrong in the encryption here in the browser, and the query could not be completed.",
  busy: "The server has many queries right now. Wait a moment and then press Look up to try again.",
  code: (s) => `The server could not answer (error code ${s}).`,
  sending: "Sending the blind query.",
  preparing: "Preparing the blind query. The first time takes a few seconds.",
  shown: "The answer is shown below.",
} : {
  space: "Namnet innehåller mellanslag.",
  ascii: "Namnet har tecken utanför a till z, till exempel å, ä eller ö. Sådana namn skrivs i den form som börjar med xn--.",
  backslash: "Tecknet \\ kan inte finnas i ett namn som slås upp här.",
  empty: "Det finns inget namn att slå upp.",
  long: (n) => `Namnet är ${n} tecken långt.`,
  dots: "Namnet har två punkter i rad, eller en punkt först.",
  label: "En del av namnet mellan två punkter är längre än 63 tecken.",
  rule: "Ett domännamn är delar med en punkt emellan, till exempel www.example.se, utan mellanslag. "
    + "Varje del får vara högst 63 tecken och hela namnet högst 253 tecken. Ingenting skickades.",
  cut: (name) => `Sidan slog upp ${name}. Resten av det du skrev togs bort här i webbläsaren och skickades inte.`,
  found: " finns i testdatabasen.",
  missing: " finns inte i testdatabasen.",
  invalid: "Det där går inte att slå upp.",
  spelling: "Kontrollera stavningen.",
  again: "Tryck på Slå upp för att försöka igen när du vill.",
  natverk: "Servern gick inte att nå, svarade inte i tid eller förbindelsen bröts innan svaret kom fram.",
  huvud: "Servern skickade en version av databasen som sidan inte kan använda.",
  start: "Webbläsaren kunde inte starta krypteringen. Sidan behöver JavaScript och WebAssembly. Ingenting skickades.",
  internt: "Något gick fel i krypteringen här i webbläsaren, och frågan kunde inte slutföras.",
  busy: "Servern har många frågor just nu. Vänta en stund och tryck sedan på Slå upp för att försöka igen.",
  code: (s) => `Servern kunde inte svara (felkod ${s}).`,
  sending: "Skickar den blinda frågan.",
  preparing: "Förbereder den blinda frågan. Första gången tar det några sekunder.",
  shown: "Svaret visas nedan.",
};

function whyInvalid(name) {
  if (/\s/.test(name)) return TEXT.space;
  if (/[^\x00-\x7f]/.test(name)) return TEXT.ascii;
  if (name.includes("\\")) return TEXT.backslash;
  const bare = name.endsWith(".") ? name.slice(0, -1) : name;
  if (bare === "") return TEXT.empty;
  if (bare.length > 253) return TEXT.long(number.format(bare.length));
  const labels = bare.split(".");
  if (labels.some((l) => l === "")) return TEXT.dots;
  if (labels.some((l) => l.length > 63)) return TEXT.label;
  return "";
}

const GENERAL_RULE = TEXT.rule;

const INVALID = { svar: "ogiltigt", a: [], aaaa: [], requestBytes: 0, requestHex32: "", sha8: "" };

function showAnswer(name, r, cut) {
  const valid = r.svar !== "ogiltigt";
  el("lager").hidden = !valid;
  el("skickat").hidden = !valid;
  el("ogiltigt").hidden = valid;
  const rensat = el("rensat");
  rensat.hidden = !(valid && cut);
  rensat.textContent = valid && cut
    ? TEXT.cut(name)
    : "";
  const svar = el("svar");
  const list = el("adresser");
  svar.replaceChildren();
  list.replaceChildren();
  const strong = document.createElement("strong");
  strong.textContent = name;
  if (r.svar === "finns") {
    svar.append(strong, TEXT.found);
    for (const a of [...r.a, ...r.aaaa]) {
      const li = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = a;
      li.append(a.includes(":") ? "IPv6: " : "IPv4: ", code);
      list.append(li);
    }
  } else if (r.svar === "finns_inte") {
    svar.append(strong, TEXT.missing);
  } else {
    svar.textContent = TEXT.invalid;
    const why = whyInvalid(name);
    el("ogiltigt").textContent = why ? `${why} ${GENERAL_RULE}` : `${TEXT.spelling} ${GENERAL_RULE}`;
  }
  el("storlek").textContent = valid ? number.format(r.requestBytes) : "";
  el("hex32").textContent = valid ? r.requestHex32 : "";
  el("sha8").textContent = valid ? r.sha8 : "";
  result.hidden = false;
}

// Nothing is retried on its own: the visitor tries again with the button.
const AGAIN = TEXT.again;
const MESSAGES = {
  natverk: `${TEXT.natverk} ${AGAIN}`,
  huvud: TEXT.huvud,
  start: TEXT.start,
  internt: `${TEXT.internt} ${AGAIN}`,
};

function showFailure(r) {
  let text = MESSAGES[r.kind] ?? MESSAGES.internt;
  if (r.kind === "server") {
    text = r.status === 503 ? TEXT.busy : `${TEXT.code(r.status)} ${AGAIN}`;
  }
  failure.textContent = text;
  failure.hidden = false;
}

for (const b of examples) {
  b.addEventListener("click", () => {
    if (busy || input.disabled) return;
    input.value = b.dataset.namn;
    form.requestSubmit();
  });
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (busy || !hasWasm || !running) return;
  if (input.value.trim() === "") return;
  const { name, cut } = clean(input.value);
  // White space inside, nothing left, or a name that normalize refuses (the
  // checks in whyInvalid): invalid here, before the worker or the module is
  // even fetched, so nothing at all leaves the page. A name that passes is
  // checked again by blindfold_proto::normalize in wasm.
  if (name === "" || whyInvalid(name) !== "") {
    failure.hidden = true;
    showAnswer(name, INVALID, cut);
    status.textContent = TEXT.shown;
    return;
  }
  busy = true;
  button.disabled = true;
  result.hidden = true;
  failure.hidden = true;
  status.textContent = prepared ? TEXT.sending : TEXT.preparing;
  try {
    const r = await ask(name);
    if (r.ok) {
      if (r.r.svar !== "ogiltigt") {
        prepared = true;
        try {
          sessionStorage.setItem(SESSION_KEY, r.r.sha8);
        } catch {
          // No sessionStorage: the other page just marks nothing.
        }
      }
      showAnswer(name, r.r, cut);
      status.textContent = TEXT.shown;
    } else {
      showFailure(r);
      status.textContent = "";
    }
  } finally {
    busy = false;
    button.disabled = false;
  }
});
