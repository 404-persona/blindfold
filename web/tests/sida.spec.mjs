// Playwright tests for the test page (web/index.html), against loopback only.
//
// A test: run it only through cargo and the test lock, which also builds the
// native binaries and sets BF_PIRD and BF_BIN_DIR:
//   scripts/test-capped.sh -p blindfold-wasm --test sida
// Never start it directly next to another test run.
//
// Plain Node with the playwright library (global npm install, a fresh,
// logged-out headless Chromium); each test gets a new browser context. Prints
// "ok NAME" or "FAIL NAME: why" per test and "sida: ok" when all passed.
//
//   BF_SKARMDUMPAR  directory for screenshots (360 px and 1280 px); unset, none
//                   are taken. Never a directory inside the repository.

import assert from "node:assert/strict";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { start, playwright, onlyAllowed as checkOnlyAllowed, PAGES, PICTURES, webDir } from "./miljo.mjs";

const env = await start();
const { chromium } = playwright();
const browser = await chromium.launch({ headless: true });
const shots = process.env.BF_SKARMDUMPAR || "";

// A name that exists in the fixture, written as a visitor might: capitals and
// a trailing dot. Normalized it is "www.example.se".
const TYPED = "WWW.Example.SE.";
const NORMALIZED = "www.example.se";

// Every spelling of a name that could leak it: as typed, lowercased,
// normalized, URL-encoded and its labels, in text and in UTF-8 bytes.
function needles(...names) {
  const out = new Set();
  for (const n of names) {
    for (const v of [n, n.toLowerCase(), n.toUpperCase(), n.replace(/\.$/, "")]) {
      out.add(v);
      out.add(encodeURIComponent(v));
    }
  }
  return [...out].filter((s) => s.length >= 4);
}

// The same spellings encoded the way code might send them: hex (both cases)
// and base64 and base64url of the UTF-8 bytes, as text; UTF-16 (both byte
// orders) as bytes. A base64 run inside a longer one depends on where it
// starts, so all three alignments are made, without the edge characters
// that depend on the neighbouring bytes.
function encodedNeedles(plain) {
  const text = new Set();
  const bytes = [];
  for (const n of plain) {
    const b = Buffer.from(n, "utf8");
    text.add(b.toString("hex"));
    text.add(b.toString("hex").toUpperCase());
    for (let k = 0; k < 3; k++) {
      const enc = Buffer.concat([Buffer.alloc(k), b]).toString("base64").replace(/=+$/, "");
      const core = enc.slice(Math.ceil((k * 4) / 3), -2);
      if (core.length >= 6) {
        text.add(core);
        text.add(core.replace(/\+/g, "-").replace(/\//g, "_"));
      }
    }
    const le = Buffer.from(n, "utf16le");
    const be = Buffer.from(le).swap16();
    bytes.push(le, be);
  }
  return { text: [...text], bytes };
}

// Records every request the browser makes, the worker's included.
async function newPage(opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, ...opts });
  const seenByBrowser = [];
  ctx.on("request", (r) => seenByBrowser.push(r));
  // Anything not to our own origin is stopped and remembered.
  const foreign = [];
  await ctx.route((u) => !u.href.startsWith(env.url + "/"), (route) => {
    foreign.push(route.request().url());
    return route.abort();
  });
  const page = await ctx.newPage();
  // Console errors (a CSP violation is one) and uncaught exceptions, from the
  // page and from the worker.
  const errors = [];
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("worker", (w) => w.on("console", (m) => { if (m.type() === "error") errors.push(`worker: ${m.text()}`); }));
  const close = async () => {
    await ctx.close();
    assert.deepEqual(errors, [], "no errors in the console");
  };
  return { ctx, page, seenByBrowser, foreign, close };
}

async function lookUp(page, name) {
  await page.fill("#namn", name);
  await page.click("button[type=submit]");
  await page.waitForSelector("#resultat:not([hidden]), #fel:not([hidden])", { timeout: 60000 });
}

const onlyAllowed = (reqs) => checkOnlyAllowed(env, reqs);

const tests = {
  async uppslag_visar_svar_och_fragans_storlek() {
    const { ctx, page, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      assert.ok(await page.locator("h1").isVisible(), "a heading");
      // While the first lookup runs, a status line says what is going on:
      // record every text it shows.
      await page.evaluate(() => {
        window.statusTexts = [];
        const el = document.querySelector("#status");
        new MutationObserver(() => window.statusTexts.push(el.textContent))
          .observe(el, { childList: true, characterData: true, subtree: true });
      });
      await lookUp(page, TYPED);
      const statusTexts = await page.evaluate(() => window.statusTexts);
      assert.ok(statusTexts.some((t) => /Förbereder den blinda frågan/.test(t)), `status: ${JSON.stringify(statusTexts)}`);
      const text = await page.locator("#resultat").innerText();
      assert.match(text, /Lager 2: blind fråga/);
      assert.match(text, /finns/i);
      assert.match(text, /192\.0\.2\.10/);
      assert.match(text, /2001:db8::10/);
      const size = (await page.locator("#storlek").innerText()).replace(/\D/g, "");
      assert.equal(Number(size), env.header.request_len, "the frame size the page shows");
      const hex32 = (await page.locator("#hex32").innerText()).trim();
      assert.match(hex32, /^[0-9a-f]{32}$/);
      assert.match((await page.locator("#sha8").innerText()).trim(), /^[0-9a-f]{8}$/);
      // The digits come from the encrypted part, not the frame's fixed
      // header ("BFQ1", version, db_version): the same name asked again
      // gives other digits.
      assert.ok(!hex32.startsWith("42465131"), `hex32 is the frame header: ${hex32}`);
      await lookUp(page, TYPED);
      const again = (await page.locator("#hex32").innerText()).trim();
      assert.notEqual(again, hex32, "a new query shows new encrypted digits");
      const link = page.locator("#resultat").getByRole("link", { name: /Vad servern ser/ });
      assert.equal(await link.getAttribute("href"), "vad-servern-ser.html");
      // A name that is not in the test database.
      await page.fill("#namn", "finns-inte.example.se");
      await page.click("button[type=submit]");
      await page.waitForFunction(() => /finns inte i testdatabasen/.test(document.querySelector("#resultat")?.innerText ?? ""),
        null, { timeout: 30000 });
      assert.equal((await page.locator("#adresser li").count()), 0, "no addresses for a missing name");
      // The page about what it promises.
      const om = page.getByRole("link", { name: /lovar/ }).first();
      assert.equal(await om.getAttribute("href"), "om.html");
      await om.click();
      await page.waitForURL(env.url + "/om.html");
      const omText = await page.locator("main").innerText();
      for (const s of ["Lager 1", "Lager 2", "Lager 3", "installerade", "koden"]) assert.ok(omText.includes(s), `om.html: ${s}`);
      const img = page.locator("img[src='bilder/sa-fungerar-blindfold-sv.svg']");
      assert.ok(await img.getAttribute("alt"), "the picture has a text");
      assert.ok(await img.evaluate((i) => i.complete && i.naturalWidth > 0), "the picture loads");
    } finally {
      await close();
    }
  },

  async exempel_slar_upp_namnet() {
    for (const lang of ["sv", "en"]) {
      const { page, close } = await newPage();
      try {
        await page.goto(env.url + (lang === "sv" ? "/" : "/en/index.html"));
        await page.waitForSelector("#uppslag[data-server='igang']");
        const ex = page.locator("button.exempel");
        assert.equal(await ex.count(), 3, `${lang}: three examples`);
        const name = await ex.first().getAttribute("data-namn");
        assert.equal((await ex.first().innerText()).trim(), name, `${lang}: the button shows its name`);
        await ex.first().click();
        await page.waitForSelector("#resultat:not([hidden]), #fel:not([hidden])", { timeout: 60000 });
        assert.equal(await page.inputValue("#namn"), name, `${lang}: the field holds the example`);
        assert.ok(await page.locator("#resultat").isVisible(), `${lang}: an answer is shown`);
        assert.ok((await page.locator("#svar").innerText()).includes(name), `${lang}: the answer is for the example`);
      } finally {
        await close();
      }
    }
  },

  // What Blindfold is (h1 and the intro), the test box with the examples and
  // the note, and on a laptop also the three layers, are on the first screen
  // without scrolling.
  async det_viktiga_syns_utan_att_scrolla() {
    const screens = [["laptop", 1366, 657, true], ["small laptop", 1280, 600, true], ["phone", 390, 664, false]];
    for (const lang of ["sv", "en"]) for (const [what, width, height, layers] of screens) {
      const { page, close } = await newPage({ viewport: { width, height } });
      try {
        await page.goto(env.url + (lang === "sv" ? "/" : "/en/index.html"));
        await page.waitForSelector("#uppslag[data-server='igang']");
        const bottom = (sel) => page.locator(sel).evaluate((e) => e.getBoundingClientRect().bottom);
        const must = ["h1", ".ingress", "#uppslag .rad", ".exempelrad", "#uppslag .hjalp", "nav a.nav-installera"];
        if (layers) must.push(".tre-lager", ".installera-rad a.knapp");
        for (const sel of must) {
          const b = await bottom(sel);
          assert.ok(b <= height, `${lang} ${what}: ${sel} ends at ${Math.round(b)} px, the screen is ${height} px`);
        }
        assert.match(await page.locator("h1").innerText(), /DNS/, `${lang}: the heading says DNS`);
      } finally {
        await close();
      }
    }
  },

  // The install page: the download and the commands point at the latest
  // release on GitHub, removing is described for every system, and the copy
  // buttons copy exactly the command.
  async installera_sidan() {
    const REL = "https://github.com/404-persona/blindfold/releases/latest/download";
    const CMD = `curl -fsSL ${REL}/blindfold-installera.sh | sudo bash`;
    for (const lang of ["sv", "en"]) {
      const { ctx, page, close } = await newPage();
      try {
        await ctx.grantPermissions(["clipboard-write"], { origin: env.url });
        await page.goto(env.url + (lang === "sv" ? "/" : "/en/index.html"));
        await page.waitForSelector("#uppslag[data-server='igang']");
        await page.locator(".installera-rad a.knapp").click();
        await page.waitForURL(/installera\.html$/);
        const zip = page.locator("#windows a", { hasText: /Windows/ }).first();
        assert.equal(await zip.getAttribute("href"), `${REL}/blindfold-windows-x86_64.zip`, `${lang}: Windows download`);
        const codes = (await page.locator(".kommando code").allInnerTexts()).map((t) => t.trim());
        assert.equal(codes.filter((c) => c === CMD).length, 2, `${lang}: the install command for Mac and Linux`);
        assert.equal(codes.filter((c) => c === "sudo /usr/local/lib/blindfold/avinstallera.sh").length, 2, `${lang}: removing on Mac and Linux`);
        assert.ok(codes.includes("sudo blindfold status"), `${lang}: the status command on Mac and Linux`);
        assert.ok(codes.includes('cmd /k "C:\\Program Files\\Blindfold\\blindfold.exe" status'), `${lang}: the status command on Windows`);
        assert.ok(codes.some((c) => c.startsWith("gh attestation verify ")), `${lang}: how to check the attestation`);
        assert.match(await page.locator("#windows").innerText(), /(Avinstallera|Uninstall)/, `${lang}: removing on Windows`);
        const first = page.locator(".kommando").first();
        // Reading the clipboard is off on the page (Permissions-Policy), and
        // headless Chromium refuses the real write without window focus, so
        // the test records what the button writes. The header that allows
        // the write is checked in crates/blindfold-server/tests/web.rs.
        await page.evaluate(() => {
          navigator.clipboard.writeText = async (t) => { window.copied = t; };
        });
        await first.locator("button.kopiera").click();
        await page.waitForFunction(() => window.copied !== undefined);
        assert.equal(await page.evaluate(() => window.copied), CMD, `${lang}: the copy button`);
        assert.match(await first.locator("button.kopiera").innerText(), /(Kopierat|Copied)/, `${lang}: the button says it copied`);
        assert.equal(await page.locator("a[href^='https://github.com/404-persona/blindfold']").count() >= 2, true, `${lang}: links to the code`);
      } finally {
        await close();
      }
    }
  },

  async bara_tre_sorters_begaran() {
    const from = env.requests.length;
    const { page, seenByBrowser, foreign, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      await lookUp(page, TYPED);
      await lookUp(page, "example.org");
      await page.getByRole("link", { name: /lovar/ }).first().click();
      await page.waitForLoadState("load");
      await page.waitForTimeout(500);
      const got = env.requests.slice(from);
      onlyAllowed(got);
      // The control: the API calls were made and seen, by the front and by
      // the browser recording (the worker's requests too).
      const paths = got.map((r) => `${r.method} ${new URL(r.url, env.url).pathname}`);
      assert.ok(paths.includes("GET /v1/header"), "GET /v1/header reached the server");
      assert.equal(paths.filter((p) => p === "POST /v1/pir").length, 2, "one frame per lookup");
      const browserPaths = seenByBrowser.map((r) => `${r.method()} ${new URL(r.url()).pathname}`);
      assert.ok(browserPaths.includes("POST /v1/pir"), "the browser recording sees the worker");
      for (const r of seenByBrowser) {
        const u = new URL(r.url());
        assert.equal(u.origin, env.url, `other origin: ${r.url()}`);
      }
      assert.deepEqual(foreign, [], "no request to any other origin");
    } finally {
      await close();
    }
  },

  async namnet_finns_aldrig_i_trafiken() {
    const from = env.requests.length;
    const { page, seenByBrowser, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      await lookUp(page, TYPED);
      assert.match(await page.locator("#resultat").innerText(), /192\.0\.2\.10/);
      const plain = needles(TYPED, NORMALIZED, "example");
      const encoded = encodedNeedles(plain);
      const hay = [...plain, ...encoded.text];
      const check = (where, s) => {
        for (const n of hay) assert.ok(!s.includes(n), `"${n}" found in ${where}`);
      };
      const checkBytes = (where, buf) => {
        for (const n of encoded.bytes) assert.ok(buf.indexOf(n) < 0, `UTF-16 "${n.toString("hex")}" found in ${where}`);
      };
      for (const r of env.requests.slice(from)) {
        check(`URL ${r.url}`, r.url);
        check(`headers of ${r.url}`, JSON.stringify(r.headers));
        check(`body of ${r.url}`, r.body.toString("latin1"));
        check(`body of ${r.url} (utf-8)`, r.body.toString("utf8"));
        checkBytes(`body of ${r.url}`, r.body);
        checkBytes(`headers of ${r.url}`, Buffer.from(JSON.stringify(r.headers), "latin1"));
      }
      for (const r of seenByBrowser) {
        check(`browser URL ${r.url()}`, r.url());
        check(`browser headers of ${r.url()}`, JSON.stringify(await r.allHeaders()));
        const b = r.postDataBuffer();
        if (b) {
          check(`browser body of ${r.url()}`, b.toString("latin1"));
          checkBytes(`browser body of ${r.url()}`, b);
        }
      }
      // The search finds what it looks for: the normalized name planted at
      // any offset in base64, base64url, hex or UTF-16 is caught.
      for (let k = 0; k < 3; k++) {
        const planted = Buffer.concat([randomBytes(7 + k), Buffer.from(NORMALIZED), randomBytes(5)]);
        for (const form of [planted.toString("base64"), planted.toString("base64url"), planted.toString("hex")]) {
          assert.ok(hay.some((n) => form.includes(n)), `self-check: the name at offset ${k} in ${form}`);
        }
        const wide = Buffer.concat([randomBytes(7 + k), Buffer.from(NORMALIZED, "utf16le"), randomBytes(5)]);
        assert.ok(encoded.bytes.some((n) => wide.indexOf(n) >= 0), "self-check: the name in UTF-16");
      }
      assert.ok(env.requests.slice(from).some((r) => r.url === "/v1/pir"), "the lookup was sent");
    } finally {
      await close();
    }
  },

  async ogiltigt_namn_skickar_ingenting() {
    const { ctx, page, seenByBrowser, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      await page.waitForLoadState("load");
      // The check that the lookup is running (one GET /v1/header) is done.
      await page.waitForSelector("#uppslag[data-server='igang']");
      await page.waitForTimeout(500);
      const seenBefore = (await env.seen()).length;
      for (const bad of ["räk..se", "Räksmörgås.se", "a..b.se", `${"a".repeat(64)}.se`, "ex\\ample.se"]) {
        const from = env.requests.length;
        const fromBrowser = seenByBrowser.length;
        await lookUp(page, bad);
        await page.waitForTimeout(300);
        // No request at all: not the API, and not even the worker or the
        // wasm module (an invalid name is refused before anything starts).
        assert.deepEqual(env.requests.slice(from).map((r) => `${r.method} ${r.url}`), [], `${bad}: no request reached the server`);
        assert.deepEqual(seenByBrowser.slice(fromBrowser).map((r) => `${r.method()} ${r.url()}`), [], `${bad}: the browser made no request`);
        assert.equal(page.workers().length, 0, `${bad}: no worker was started`);
        const text = await page.locator("#resultat").innerText();
        assert.match(text, /Ingenting skickades/, bad);
        assert.ok(await page.locator("#hex32").isHidden(), `${bad}: no frame to show`);
      }
      assert.equal((await env.seen()).length, seenBefore, "no frame reached the server");
    } finally {
      await close();
    }
  },

  async webbadress_rensas_lokalt_fore_uppslaget() {
    const { page, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      for (const typed of ["  https://WWW.Example.SE/sida/under?x=1  ", "HTTP://www.example.se/", "www.example.se/sida"]) {
        const from = env.requests.length;
        await lookUp(page, typed);
        const text = await page.locator("#resultat").innerText();
        assert.match(text, /www\.example\.se finns i testdatabasen/i, typed);
        assert.match(text, /192\.0\.2\.10/, typed);
        assert.match(await page.locator("#rensat").innerText(), /Sidan slog upp www\.example\.se/i, typed);
        const got = env.requests.slice(from);
        onlyAllowed(got);
        assert.equal(got.filter((r) => r.url === "/v1/pir").length, 1, `${typed}: one frame`);
        // The removed parts never leave the page either (the frame is random
        // bytes, so only needles of 4 or more characters are looked for in it).
        for (const r of got) {
          for (const n of ["sida", "under", "http", "x=1"]) assert.ok(!r.url.includes(n), `${typed}: "${n}" in ${r.url}`);
          for (const n of ["sida", "under", "http"]) assert.ok(!r.body.toString("latin1").includes(n), `${typed}: "${n}" in a body`);
        }
      }
      if (shots) await page.screenshot({ path: join(shots, "sida-1280-webbadress.png"), fullPage: true });
      // A plain name gets no note about what was removed.
      await lookUp(page, "www.example.se");
      assert.ok(await page.locator("#rensat").isHidden(), "no note for a plain name");
    } finally {
      await close();
    }
  },

  async ogiltigt_namn_forklaras_allmant() {
    const { page, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      await page.waitForLoadState("load");
      await page.waitForSelector("#uppslag[data-server='igang']");
      const seenBefore = (await env.seen()).length;
      const cases = [
        ["exa mple.se", /mellanslag/],
        ["https://exa mple.se/", /mellanslag/],
        [`${"a".repeat(64)}.se`, /63 tecken/],
        ["ex\\ample.se", /\\/],
        ["a..b.se", /två punkter i rad/],
        [".example.se", /punkt/],
        [`${"abcdefgh.".repeat(29)}se`, /253 tecken/],
      ];
      for (const [bad, why] of cases) {
        const from = env.requests.length;
        await lookUp(page, bad);
        await page.waitForTimeout(200);
        const api = env.requests.slice(from).filter((r) => r.url.startsWith("/v1/"));
        assert.deepEqual(api.map((r) => r.url), [], `${bad}: nothing to the API`);
        const text = await page.locator("#ogiltigt").innerText();
        assert.match(text, why, `${bad}: ${text}`);
        // The general rule is always there.
        assert.match(text, /högst 63 tecken/, `${bad}: ${text}`);
        assert.match(text, /högst 253 tecken/, `${bad}: ${text}`);
        assert.match(text, /Ingenting skickades/, bad);
        assert.ok(await page.locator("#hex32").isHidden(), `${bad}: no frame to show`);
        if (shots && bad === "exa mple.se") await page.screenshot({ path: join(shots, "sida-1280-mellanslag.png"), fullPage: true });
      }
      assert.equal((await env.seen()).length, seenBefore, "no frame reached the server");
    } finally {
      await close();
    }
  },

  async kontrollsumman_finns_i_vad_servern_ser() {
    const { ctx, page, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      await lookUp(page, "example.se");
      const sha8 = (await page.locator("#sha8").innerText()).trim();
      assert.match(sha8, /^[0-9a-f]{8}$/);
      const end = Date.now() + 2000;
      let hit;
      while (!hit && Date.now() < end) {
        hit = (await env.seen()).find((e) => e.sha8 === sha8);
        if (!hit) await new Promise((r) => setTimeout(r, 100));
      }
      assert.ok(hit, `${sha8} not in /v1/seen within 2 s`);
      assert.equal(hit.bytes, env.header.request_len);
    } finally {
      await close();
    }
  },

  async fungerar_pa_360_px() {
    for (const [w, h] of [[360, 740], [1280, 900]]) {
      const { page, close } = await newPage({ viewport: { width: w, height: h } });
      try {
        const noSideScroll = async (what) => {
          const sw = await page.evaluate(() => document.documentElement.scrollWidth);
          assert.ok(sw <= w, `${what} at ${w} px: page is ${sw} px wide`);
        };
        await page.goto(env.url + "/");
        await noSideScroll("start");
        if (shots) await page.screenshot({ path: join(shots, `sida-${w}-start.png`), fullPage: true });
        await lookUp(page, "api.example.net");
        await noSideScroll("answer");
        for (const sel of ["#namn", "button[type=submit]", "#hex32", "#sha8", "#storlek"]) {
          const b = await page.locator(sel).boundingBox();
          assert.ok(b && b.x >= 0 && b.x + b.width <= w + 0.5, `${sel} at ${w} px: ${JSON.stringify(b)}`);
        }
        // Text stays readable: the smallest font size on the page.
        const minFont = await page.evaluate(() => Math.min(...[...document.querySelectorAll("body *")]
          .filter((e) => e.offsetParent !== null && e.childNodes.length && [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim()))
          .map((e) => parseFloat(getComputedStyle(e).fontSize))));
        assert.ok(minFont >= 14, `smallest text ${minFont} px`);
        if (shots) await page.screenshot({ path: join(shots, `sida-${w}-svar.png`), fullPage: true });
        await lookUp(page, "räk..se");
        if (shots) await page.screenshot({ path: join(shots, `sida-${w}-ogiltigt.png`), fullPage: true });
        await page.goto(env.url + "/om.html");
        await noSideScroll("om.html");
        if (shots) await page.screenshot({ path: join(shots, `om-${w}.png`), fullPage: true });
      } finally {
        await close();
      }
    }
  },

  async inget_namn_i_url_eller_lagring() {
    const { ctx, page, close } = await newPage();
    try {
      const navigations = [];
      page.on("framenavigated", (f) => { if (f === page.mainFrame()) navigations.push(f.url()); });
      await page.goto(env.url + "/");
      const from = env.requests.length;
      // Enter in the field, as a visitor would, and the button.
      await page.fill("#namn", TYPED);
      await page.press("#namn", "Enter");
      await page.waitForSelector("#resultat:not([hidden])", { timeout: 60000 });
      await lookUp(page, "mail.example.se");
      assert.equal(page.url(), env.url + "/", "the address bar did not change");
      assert.deepEqual(navigations, [env.url + "/"], "the form never navigated");
      for (const r of env.requests.slice(from)) {
        assert.ok(!r.url.includes("?") && !r.url.includes("#"), `query in ${r.url}`);
      }
      // The field has no name, so not even a plain form submission could
      // carry it, and the browser is asked not to remember it.
      assert.equal(await page.locator("#namn").getAttribute("name"), null);
      assert.equal(await page.locator("#namn").getAttribute("autocomplete"), "off");
      const stored = await page.evaluate(async () => {
        const dump = (s) => Object.fromEntries(Object.keys(s).map((k) => [k, s.getItem(k)]));
        const dbs = indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : [];
        const cacheNames = await caches.keys();
        return { local: dump(localStorage), session: dump(sessionStorage), dbs, cacheNames, cookie: document.cookie };
      });
      const blob = JSON.stringify(stored);
      for (const n of needles(TYPED, NORMALIZED, "mail.example.se", "example")) assert.ok(!blob.includes(n), `"${n}" stored: ${blob}`);
      assert.deepEqual(stored.local, {}, "nothing in localStorage");
      assert.deepEqual(stored.dbs, [], "no IndexedDB");
      assert.deepEqual(stored.cacheNames, [], "no Cache Storage");
      assert.equal(stored.cookie, "");
      assert.deepEqual(await ctx.cookies(), []);
    } finally {
      await close();
    }
  },

  // Every page in both languages, at 1280 and 390 px: it loads without an
  // error in the console and without any request outside PAGE_FILES, the
  // language link and <link rel="alternate" hreflang> lead to the same page
  // in the other language, the menu has the six pages, every picture loads
  // and has a text, nothing sticks out sideways and no text is smaller than
  // 14 px. The texts have no dashes or ellipsis, and the Swedish ones no "hen".
  async alla_sidor_pa_bada_spraken() {
    const at = (lang, p) => (lang === "sv" ? "" : "/en") + (p === "index.html" && lang === "sv" ? "/" : `/${p}`);
    const same = (a, b) => a.replace(/\/index\.html$/, "/") === b.replace(/\/index\.html$/, "/");
    const NAV_ORDER = ["index.html", "installera.html", "sa-fungerar.html", "teknik.html", "om.html", "vad-servern-ser.html"];
    assert.deepEqual([...NAV_ORDER].sort(), [...PAGES].sort());
    const MENU = {
      sv: ["Testa", "Installera", "Så fungerar det", "Teknisk fördjupning", "Vad sidan lovar", "Vad servern ser"],
      en: ["Try it", "Install", "How it works", "Technical deep dive", "What the page promises", "What the server sees"],
    };
    for (const lang of ["sv", "en"]) {
      const other = lang === "sv" ? "en" : "sv";
      for (const p of PAGES) {
        for (const [w, h] of [[1280, 900], [390, 844]]) {
          const from = env.requests.length;
          const { page, foreign, close } = await newPage({ viewport: { width: w, height: h } });
          const what = `${lang} ${p} at ${w} px`;
          try {
            const resp = await page.goto(env.url + at(lang, p));
            assert.equal(resp.status(), 200, what);
            await page.waitForLoadState("load");
            if (p === "index.html") await page.waitForSelector("#uppslag[data-server='igang']");
            if (p === "vad-servern-ser.html") await page.waitForSelector("#lista:not([hidden])");
            assert.equal(await page.getAttribute("html", "lang"), lang, `${what}: <html lang>`);
            const path = (href) => new URL(href, page.url()).pathname;
            // The language link and the alternates.
            const sprak = page.locator("a.sprak");
            assert.equal(await sprak.getAttribute("hreflang"), other, what);
            assert.equal(await sprak.getAttribute("lang"), other, what);
            assert.ok(same(path(await sprak.getAttribute("href")), at(other, p)), `${what}: language link ${await sprak.getAttribute("href")}`);
            for (const l of ["sv", "en"]) {
              const href = await page.getAttribute(`link[rel=alternate][hreflang=${l}]`, "href");
              assert.ok(href && same(path(href), at(l, p)), `${what}: alternate ${l} is ${href}`);
            }
            // The menu: six pages in this language, the current one marked.
            const nav = page.locator("nav a");
            assert.deepEqual((await nav.allInnerTexts()).map((t) => t.trim()), MENU[lang], `${what}: the menu`);
            const hrefs = await nav.evaluateAll((as) => as.map((a) => a.getAttribute("href")));
            assert.deepEqual(hrefs.map((x) => path(x).replace(/\/index\.html$/, "/")),
              NAV_ORDER.map((q) => at(lang, q).replace(/\/index\.html$/, "/")), `${what}: menu links`);
            assert.equal(await page.locator("nav a[aria-current=page]").count(), 1, `${what}: one current page`);
            assert.ok(same(path(await page.locator("nav a[aria-current=page]").getAttribute("href")), at(lang, p)), `${what}: current`);
            // Every picture loads and has a text.
            for (const img of await page.locator("img").all()) {
              const src = await img.getAttribute("src");
              assert.ok((await img.getAttribute("alt") ?? "").length > 20, `${what}: alt text of ${src}`);
              assert.ok(await img.evaluate((i) => i.complete && i.naturalWidth > 0), `${what}: ${src} loads`);
              assert.ok(src.endsWith(`-${lang}.svg`), `${what}: ${src} is in the page's language`);
            }
            const sw = await page.evaluate(() => document.documentElement.scrollWidth);
            assert.ok(sw <= w, `${what}: the page is ${sw} px wide`);
            const minFont = await page.evaluate(() => Math.min(...[...document.querySelectorAll("body *")]
              .filter((e) => e.offsetParent !== null && [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim()))
              .map((e) => parseFloat(getComputedStyle(e).fontSize))));
            assert.ok(minFont >= 14, `${what}: smallest text ${minFont} px`);
            const text = await page.locator("body").innerText();
            assert.doesNotMatch(text, /[–—…]/, `${what}: no dashes or ellipsis`);
            if (lang === "sv") assert.doesNotMatch(text, /\bhen\b/i, `${what}: no "hen"`);
            if (shots) await page.screenshot({ path: join(shots, `${lang}-${p.replace(".html", "")}-${w}.png`), fullPage: true });
            // The page the language link leads to is there.
            const target = await page.request.get(new URL(await sprak.getAttribute("href"), page.url()).href);
            assert.equal(target.status(), 200, `${what}: the other language`);
            await page.waitForTimeout(200);
            onlyAllowed(env.requests.slice(from));
            assert.deepEqual(foreign, [], `${what}: no request to any other origin`);
          } finally {
            await close();
          }
        }
      }
    }
  },

  // No English line in a Swedish picture: every text of NAME-sv.svg that is
  // also a text of NAME-en.svg must be a name, a number or a formula.
  async svenska_bilder_har_inga_engelska_rader() {
    const NEUTRAL = new Set([
      "192.0.2.10", "example.se = 192.0.2.10", "Cloudflare", "Caddy", "blindfold-server", "pird",
      "blindfold-builder", "Resolver", "q = A·s + e + Δ·uⱼ", "/v1/header, /v1/pir,", "Delta (.bfd)",
      "1", "2", "3", "4",
    ]);
    const unescape = (t) => t.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    const texts = (f) => [...readFileSync(join(webDir, "bilder", f), "utf8").matchAll(/<text[^>]*>([^<]*)<\/text>/g)]
      .map((m) => unescape(m[1]).trim()).filter((t) => t !== "");
    for (const b of PICTURES) {
      const sv = texts(`${b}-sv.svg`);
      const en = new Set(texts(`${b}-en.svg`));
      assert.ok(sv.length > 3 && en.size > 3, `${b}: texts found`);
      const same = sv.filter((t) => en.has(t) && !NEUTRAL.has(t));
      assert.deepEqual(same, [], `${b}-sv.svg has lines from ${b}-en.svg`);
    }
    // The check finds what it looks for.
    const planted = [...texts("lager1-sv.svg"), "meant to be the same for all"];
    assert.ok(planted.some((t) => new Set(texts("lager1-en.svg")).has(t) && !NEUTRAL.has(t)), "self-check");
  },

  // The explaining pages need no JavaScript: text and pictures are there
  // with it turned off, and nothing goes to the API.
  async forklarande_sidor_utan_javascript() {
    for (const path of ["/sa-fungerar.html", "/teknik.html", "/om.html", "/en/sa-fungerar.html", "/en/teknik.html", "/en/om.html"]) {
      const from = env.requests.length;
      const { page, close } = await newPage({ javaScriptEnabled: false });
      try {
        await page.goto(env.url + path);
        await page.waitForLoadState("load");
        assert.ok((await page.locator("h1").innerText()).length > 5, `${path}: a heading`);
        assert.ok((await page.locator("main").innerText()).length > 1500, `${path}: the text`);
        const imgs = await page.locator("img").all();
        assert.ok(imgs.length >= 1, `${path}: pictures`);
        for (const img of imgs) assert.ok(await img.evaluate((i) => i.complete && i.naturalWidth > 0), `${path}: a picture loads`);
        const got = env.requests.slice(from);
        assert.deepEqual(got.filter((r) => r.url.startsWith("/v1/")).map((r) => r.url), [], `${path}: nothing to the API`);
        onlyAllowed(got);
      } finally {
        await close();
      }
    }
    // The two new pages have the illustrations they promise.
    for (const [path, n] of [["/sa-fungerar.html", 5], ["/teknik.html", 4], ["/en/sa-fungerar.html", 5], ["/en/teknik.html", 4]]) {
      const { page, close } = await newPage({ javaScriptEnabled: false });
      try {
        await page.goto(env.url + path);
        assert.equal(await page.locator("figure img").count(), n, `${path}: ${n} pictures`);
      } finally {
        await close();
      }
    }
  },

  // The headers come from blindfold-server itself, and Chromium accepts all
  // of them: no console message (of any level, page or worker) about the
  // Permissions-Policy, the CSP or the cross-origin policies.
  async serverns_huvuden_utan_varningar() {
    const { ctx, page, close } = await newPage();
    const messages = [];
    page.on("console", (m) => messages.push(`${m.type()}: ${m.text()}`));
    page.on("worker", (w) => w.on("console", (m) => messages.push(`worker ${m.type()}: ${m.text()}`)));
    const responses = [];
    ctx.on("response", (r) => responses.push(r));
    try {
      const doc = await page.goto(env.url + "/");
      const h = doc.headers();
      assert.ok(h["content-security-policy"]?.endsWith("; worker-src 'self'"), `CSP: ${h["content-security-policy"]}`);
      assert.ok(h["permissions-policy"]?.includes("camera=()"), "Permissions-Policy from the server");
      assert.equal(h["cross-origin-embedder-policy"], "require-corp");
      assert.equal(h["cache-control"], "no-cache");
      await lookUp(page, TYPED);
      assert.match(await page.locator("#resultat").innerText(), /192\.0\.2\.10/);
      for (const path of ["/om.html", "/vad-servern-ser.html"]) {
        await page.goto(env.url + path);
        await page.waitForLoadState("load");
      }
      await page.waitForTimeout(500);
      const wasm = responses.find((r) => new URL(r.url()).pathname === "/dist/blindfold.wasm");
      assert.ok(wasm, "the wasm file was fetched");
      assert.equal(wasm.headers()["content-type"], "application/wasm");
      for (const r of responses) {
        const rh = r.headers();
        assert.ok(rh["content-security-policy"] && rh["x-content-type-options"] === "nosniff", `headers on ${r.url()}`);
      }
      const bad = messages.filter((m) => /Permissions-Policy|Content-Security-Policy|Cross-Origin|Unrecognized feature|Refused to/i.test(m));
      assert.deepEqual(bad, [], "no warning about the headers");
    } finally {
      await close();
    }
  },
};

let failed = 0;
try {
  for (const [name, fn] of Object.entries(tests)) {
    try {
      await fn();
      console.log(`ok ${name}`);
    } catch (e) {
      failed += 1;
      console.log(`FAIL ${name}: ${String(e?.message ?? e).split("\n").slice(0, 6).join(" | ")}`);
    }
  }
} finally {
  await browser.close();
  env.stop();
}
console.log(failed ? `sida: ${failed} FAIL` : "sida: ok");
process.exit(failed ? 1 : 0);
