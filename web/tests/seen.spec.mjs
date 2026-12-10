// Playwright tests for the page "Vad servern ser" (web/vad-servern-ser.html)
// and the error paths of both pages, against loopback only.
//
// A test: run it only through cargo and the test lock, which also builds the
// native binaries and sets BF_PIRD and BF_BIN_DIR:
//   scripts/test-capped.sh -p blindfold-wasm --test seen
// Never start it directly next to another test run.
//
// Plain Node with the playwright library (global npm install, a fresh,
// logged-out headless Chromium); each test gets a new browser context. Prints
// "ok NAME" or "FAIL NAME: why" per test and "seen: ok" when all passed.
//
//   BF_SKARMDUMPAR  directory for screenshots; unset, none are taken. Never a
//                   directory inside the repository.

import assert from "node:assert/strict";
import { join } from "node:path";
import { start, playwright, onlyAllowed as checkOnlyAllowed } from "./miljo.mjs";

const env = await start();
const { chromium } = playwright();
const browser = await chromium.launch({ headless: true });
const shots = process.env.BF_SKARMDUMPAR || "";
const onlyAllowed = (reqs) => checkOnlyAllowed(env, reqs);

const SEEN_PAGE = "/vad-servern-ser.html";
const SESSION_KEY = "blindfold-sha8";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Waits in real time (Node's own timers, not the page's clock).
async function until(what, ok, ms = 10000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await ok()) return;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function newPage(opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, ...opts });
  const foreign = [];
  await ctx.route((u) => !u.href.startsWith(env.url + "/"), (route) => {
    foreign.push(route.request().url());
    return route.abort();
  });
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (m) => {
    // A failed /v1/ request that a test makes on purpose is logged by the
    // browser itself; anything else (a CSP violation, an exception) is not.
    if (m.type() === "error" && !/status of 503|net::ERR_FAILED|Failed to load resource/.test(m.text())) errors.push(m.text());
  });
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("worker", (w) => w.on("console", (m) => { if (m.type() === "error") errors.push(`worker: ${m.text()}`); }));
  const close = async () => {
    await ctx.close();
    assert.deepEqual(errors, [], "no errors in the console");
    assert.deepEqual(foreign, [], "no request to any other origin");
  };
  return { ctx, page, close };
}

// Counts the page's requests to an API path and decides what happens to them:
// "ok" passes them on, "natverk" breaks the connection, "stanna" never
// answers (a stalled connection; release() lets them go at the end), a number
// answers with that status.
async function control(ctx, path) {
  const held = [];
  const c = {
    count: 0,
    mode: "ok",
    release: () => Promise.all(held.splice(0).map((r) => r.abort().catch(() => {}))),
  };
  await ctx.route((u) => u.pathname === path, (route) => {
    c.count += 1;
    if (c.mode === "ok") return route.continue();
    if (c.mode === "natverk") return route.abort("connectionreset");
    if (c.mode === "stanna") {
      held.push(route);
      return undefined;
    }
    return route.fulfill({ status: c.mode, body: "" });
  });
  return c;
}

// Serves the page's own file at `path` with each `from` text replaced by its
// `to` (test code only: the real timeouts are 20 and 90 s). Returns how many
// replacements were made, counted when the file is fetched.
async function rewrite(ctx, path, pairs) {
  const done = { count: 0 };
  await ctx.route((u) => u.pathname === path, async (route) => {
    const resp = await route.fetch();
    let body = await resp.text();
    for (const [from, to] of pairs) {
      if (body.includes(from)) done.count += 1;
      body = body.replace(from, to);
    }
    return route.fulfill({ response: resp, body });
  });
  return done;
}
const SHORT_LOOKUP = [
  ["const HEADER_TIMEOUT_MS = 20000;", "const HEADER_TIMEOUT_MS = 1500;"],
  ["const PIR_TIMEOUT_MS = 90000;", "const PIR_TIMEOUT_MS = 1500;"],
];
const SHORT_SEEN = [["const TIMEOUT_MS = 20000;", "const TIMEOUT_MS = 1500;"]];
const SHORT_LOAD = [["const LOAD_TIMEOUT_MS = 60000;", "const LOAD_TIMEOUT_MS = 1500;"]];
const SHORT_PROBE = [["const PROBE_TIMEOUT_MS = 20000;", "const PROBE_TIMEOUT_MS = 1500;"]];

async function lookUp(page, name) {
  await page.fill("#namn", name);
  await page.click("button[type=submit]");
  await page.waitForSelector("#resultat:not([hidden]), #fel:not([hidden])", { timeout: 60000 });
}

const rows = (page) => page.evaluate(() => [...document.querySelectorAll("#tabell tbody tr")].map((tr) => ({
  cells: [...tr.children].map((td) => td.innerText.trim()),
  time: tr.querySelector("time")?.getAttribute("datetime") ?? null,
  sha8: tr.querySelector("code")?.textContent ?? null,
  own: tr.classList.contains("egen"),
})));

const updated = (page) => page.evaluate(() => document.querySelector("#uppdaterad")?.textContent ?? "");
const visible = (page, sel) => page.evaluate((s) => {
  const e = document.querySelector(s);
  return !!e && !e.closest("[hidden]") && e.getClientRects().length > 0;
}, sel);

const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV6 = /(?:[0-9a-f]{1,4}:){3,}|::1\b|::ffff:/i;

const tests = {
  async listan_visar_minut_storlek_och_summa() {
    const { page, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      for (const n of ["example.se", "api.example.net", "finns-inte.example.se"]) await lookUp(page, n);
      const from = env.requests.length;
      await page.getByRole("link", { name: "Vad servern ser" }).first().click();
      await page.waitForURL(env.url + SEEN_PAGE);
      await page.waitForSelector("#tabell tbody tr");
      const json = await env.seen();
      assert.ok(json.length >= 3, `three frames in /v1/seen: ${json.length}`);
      // The JSON has the three fields and nothing else.
      for (const e of json) assert.deepEqual(Object.keys(e).sort(), ["bytes", "minute", "sha8"], JSON.stringify(e));
      const raw = await (await fetch(env.url + "/v1/seen")).text();
      assert.doesNotMatch(raw, IPV4, `an IPv4 address in the JSON: ${raw}`);
      assert.doesNotMatch(raw, IPV6, `an IPv6 address in the JSON: ${raw}`);
      // The page: three columns, one row per entry, newest first.
      const heads = await page.locator("#tabell thead th").allInnerTexts();
      assert.deepEqual(heads.map((h) => h.trim()), ["Minut", "Storlek", "Kontrollsumma"]);
      const got = await rows(page);
      assert.equal(got.length, json.length, "one row per entry");
      for (let i = 0; i < got.length; i++) {
        const e = json[json.length - 1 - i];
        const r = got[i];
        assert.equal(r.cells.length, 3, `row ${i}: ${JSON.stringify(r.cells)}`);
        assert.equal(r.time, e.minute, `row ${i}: the minute`);
        assert.match(r.cells[0], /^\d{2}:\d{2}$/, `row ${i}: the minute as shown`);
        assert.equal(Number(r.cells[1].replace(/\D/g, "")), e.bytes, `row ${i}: the size`);
        assert.match(r.cells[1], /byte$/, `row ${i}: the size as shown`);
        assert.equal(r.sha8, e.sha8, `row ${i}: the checksum`);
        assert.equal(e.bytes, env.header.request_len, "every frame has the fixed size");
      }
      // No address anywhere in the page, and the text explains the list.
      const html = await page.content();
      const text = await page.locator("body").innerText();
      for (const [what, s] of [["html", html], ["text", text]]) {
        assert.doesNotMatch(s, IPV4, `an IPv4 address in the page ${what}`);
        assert.doesNotMatch(s, IPV6, `an IPv6 address in the page ${what}`);
      }
      for (const s of ["namnet", "IP-adress", "15 minuter", "var tionde sekund"]) assert.ok(text.includes(s), `the page explains: ${s}`);
      assert.doesNotMatch(text, /[–—…]/, "no dashes or ellipsis");
      assert.doesNotMatch(text, /\bhen\b/i);
      onlyAllowed(env.requests.slice(from));
      if (shots) {
        await page.screenshot({ path: join(shots, "seen-1280.png"), fullPage: true });
        await page.emulateMedia({ colorScheme: "dark" });
        await page.screenshot({ path: join(shots, "seen-1280-mork.png"), fullPage: true });
        await page.emulateMedia({ colorScheme: "light" });
      }
      // 360 px: no sideways scrolling, every cell inside the screen.
      await page.setViewportSize({ width: 360, height: 740 });
      const sw = await page.evaluate(() => document.documentElement.scrollWidth);
      assert.ok(sw <= 360, `the page is ${sw} px wide at 360 px`);
      for (const b of await page.locator("#tabell td, #tabell th").evaluateAll((els) => els.map((e) => e.getBoundingClientRect().toJSON()))) {
        assert.ok(b.x >= 0 && b.right <= 360.5, `a cell outside the screen: ${JSON.stringify(b)}`);
      }
      const minFont = await page.evaluate(() => Math.min(...[...document.querySelectorAll("body *")]
        .filter((e) => e.offsetParent !== null && [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim()))
        .map((e) => parseFloat(getComputedStyle(e).fontSize))));
      assert.ok(minFont >= 14, `smallest text ${minFont} px`);
      if (shots) await page.screenshot({ path: join(shots, "seen-360.png"), fullPage: true });
    } finally {
      await close();
    }
  },

  async markerar_besokarens_egen_fraga() {
    const { ctx, page, close } = await newPage();
    try {
      await page.goto(env.url + "/");
      await lookUp(page, "mail.example.se");
      const sha8 = (await page.locator("#sha8").innerText()).trim();
      assert.match(sha8, /^[0-9a-f]{8}$/);
      // Only the checksum is kept, under one fixed key, and only for the tab.
      const stored = await page.evaluate(() => ({
        session: Object.fromEntries(Object.keys(sessionStorage).map((k) => [k, sessionStorage.getItem(k)])),
        local: Object.keys(localStorage),
      }));
      assert.deepEqual(stored, { session: { [SESSION_KEY]: sha8 }, local: [] });
      // An invalid name changes nothing.
      await lookUp(page, "a..b.se");
      assert.equal(await page.evaluate((k) => sessionStorage.getItem(k), SESSION_KEY), sha8);
      await page.locator("nav").getByRole("link", { name: "Vad servern ser" }).click();
      await page.waitForURL(env.url + SEEN_PAGE);
      await page.waitForSelector("#tabell tbody tr.egen");
      const own = (await rows(page)).filter((r) => r.own);
      assert.equal(own.length, 1, "exactly one row is marked");
      assert.equal(own[0].sha8, sha8);
      assert.match(own[0].cells[2], /din fråga/i);
      assert.match(await page.locator("#egen").innerText(), new RegExp(sha8));
      // Another tab has its own sessionStorage: nothing is marked there.
      const other = await ctx.newPage();
      await other.goto(env.url + SEEN_PAGE);
      await other.waitForSelector("#tabell tbody tr");
      assert.equal((await rows(other)).filter((r) => r.own).length, 0, "nothing marked in a fresh tab");
      assert.ok(await other.locator("#egen").isHidden(), "no note about an own query in a fresh tab");
      await other.close();
      // A stored value that is not a checksum is ignored.
      await page.evaluate((k) => sessionStorage.setItem(k, "<b>x</b>"), SESSION_KEY);
      await page.reload();
      await page.waitForSelector("#tabell tbody tr");
      assert.equal((await rows(page)).filter((r) => r.own).length, 0, "an odd stored value marks nothing");
    } finally {
      await close();
    }
  },

  async uppdateras_var_tionde_sekund_utan_slinga_vid_fel() {
    const { ctx, page, close } = await newPage();
    try {
      const seen = await control(ctx, "/v1/seen");
      await page.clock.install();
      await page.goto(env.url + SEEN_PAGE);
      await page.waitForSelector("#lista:not([hidden])");
      await until("the first fetch", () => seen.count === 1);
      // Advances the page's clock and waits until the page has drawn the
      // answer, so the next timer is set from the new time.
      const tick = async (ms) => {
        const before = await updated(page);
        await page.clock.runFor(ms);
        return before;
      };
      let before = await updated(page);
      await until("the first list", async () => (await updated(page)) !== "");
      before = await tick(9000);
      await sleep(300);
      assert.equal(seen.count, 1, "nothing before 10 s");
      await page.clock.runFor(1000);
      await until("the fetch at 10 s", () => seen.count === 2);
      await until("the list at 10 s", async () => (await updated(page)) !== before);
      before = await tick(10000);
      await until("the fetch at 20 s", () => seen.count === 3);
      await until("the list at 20 s", async () => (await updated(page)) !== before);
      // The connection breaks: one failed fetch, then nothing more.
      seen.mode = "natverk";
      await page.clock.runFor(10000);
      await until("the failed fetch", () => seen.count === 4);
      await until("the error", () => visible(page, "#fel"));
      const msg = await page.locator("#fel").innerText();
      assert.match(msg, /gick inte att nå|gick inte att hämta/, msg);
      const retry = page.getByRole("button", { name: "Försök igen" });
      assert.ok(await retry.isVisible(), "a button to try again");
      await page.clock.runFor(10 * 60 * 1000);
      await sleep(500);
      assert.equal(seen.count, 4, "no new fetch after an error, not even after 10 minutes");
      // One click, one try; it fails again and the page waits again.
      await retry.click();
      await until("the try after the click", () => seen.count === 5);
      await until("the error again", async () => (await visible(page, "#fel")) && (await retry.isEnabled()));
      await page.clock.runFor(60 * 1000);
      await sleep(300);
      assert.equal(seen.count, 5, "still no fetch of its own");
      // The server is back: one click, the list again, and updates again.
      seen.mode = "ok";
      before = await updated(page);
      await retry.click();
      await until("the try that works", () => seen.count === 6);
      await until("the list after the click", async () => (await updated(page)) !== before);
      assert.ok(!(await visible(page, "#fel")), "the error is gone");
      await page.clock.runFor(10000);
      await until("updates again", () => seen.count === 7);
      if (shots) await page.screenshot({ path: join(shots, "seen-uppdaterad.png"), fullPage: true });
    } finally {
      await close();
    }
  },

  async server_503_ger_begripligt_fel_och_inget_nytt_forsok() {
    // The list.
    {
      const { ctx, page, close } = await newPage();
      try {
        const seen = await control(ctx, "/v1/seen");
        seen.mode = 503;
        await page.clock.install();
        await page.goto(env.url + SEEN_PAGE);
        await until("the error", () => visible(page, "#fel"));
        const msg = await page.locator("#fel").innerText();
        assert.match(msg, /många frågor just nu/, msg);
        assert.doesNotMatch(msg, /503|Service Unavailable|Error/i, `no raw status text: ${msg}`);
        assert.ok(!(await visible(page, "#tabell")), "no list without an answer");
        await page.clock.runFor(10 * 60 * 1000);
        await sleep(500);
        assert.equal(seen.count, 1, "no new try of its own");
        await page.getByRole("button", { name: "Försök igen" }).click();
        await until("one try after the click", () => seen.count === 2);
        await page.clock.runFor(60 * 1000);
        await sleep(300);
        assert.equal(seen.count, 2, "exactly one try per click");
        if (shots) {
          await page.setViewportSize({ width: 360, height: 740 });
          await page.screenshot({ path: join(shots, "seen-360-fel.png"), fullPage: true });
        }
      } finally {
        await close();
      }
    }
    // The test page: the blind query is answered 503.
    {
      const { ctx, page, close } = await newPage();
      try {
        const pir = await control(ctx, "/v1/pir");
        pir.mode = 503;
        await page.goto(env.url + "/");
        await lookUp(page, "example.se");
        await until("the error", () => visible(page, "#fel"));
        const msg = await page.locator("#fel").innerText();
        assert.match(msg, /många frågor just nu/, msg);
        assert.match(msg, /Slå upp/, `says how to try again: ${msg}`);
        if (shots) await page.screenshot({ path: join(shots, "sida-503-fel.png"), fullPage: true });
        assert.ok(await page.locator("#resultat").isHidden(), "no answer is shown");
        assert.equal(await page.evaluate((k) => sessionStorage.getItem(k), SESSION_KEY), null, "nothing stored after a failure");
        await sleep(2000);
        assert.equal(pir.count, 1, "no new try of its own");
        // The connection breaks: a clear message too.
        pir.mode = "natverk";
        await lookUp(page, "example.se");
        await until("the network error", async () => /gick inte att nå/.test(await page.locator("#fel").innerText()));
        await sleep(1000);
        assert.equal(pir.count, 2, "one try per click");
        // The server is back: the next click works.
        pir.mode = "ok";
        await lookUp(page, "example.se");
        await page.waitForSelector("#resultat:not([hidden])");
        assert.ok(await page.locator("#fel").isHidden());
        assert.equal(pir.count, 3);
        if (shots) await page.screenshot({ path: join(shots, "sida-503.png"), fullPage: true });
      } finally {
        await close();
      }
    }
  },

  async server_som_aldrig_svarar_ger_fel_efter_tidsgransen() {
    // The list: the request to /v1/seen stalls.
    {
      const { ctx, page, close } = await newPage();
      const seen = await control(ctx, "/v1/seen");
      try {
        const short = await rewrite(ctx, "/seen.js", SHORT_SEEN);
        seen.mode = "stanna";
        await page.goto(env.url + SEEN_PAGE);
        // No answer to the very first fetch: the lookup is not running yet,
        // which the page says calmly, with a button to try again.
        await until("the calm notice after the time limit", () => visible(page, "#inte-igang"), 15000);
        const msg = await page.locator("#inte-igang").innerText();
        assert.match(msg, /inte är igång ännu/, msg);
        assert.ok(!(await visible(page, "#fel")), "no error box");
        assert.ok(await page.getByRole("button", { name: "Försök igen" }).isEnabled(), "the button can be pressed");
        assert.equal(short.count, 1, "the time limit in seen.js was shortened for the test");
        await sleep(2500);
        assert.equal(seen.count, 1, "no new try of its own");
        // The server answers again: one click is one try, and it works.
        seen.mode = "ok";
        await page.getByRole("button", { name: "Försök igen" }).click();
        await until("the list", () => visible(page, "#lista"));
        assert.ok(!(await visible(page, "#inte-igang")), "the notice is gone");
        assert.equal(seen.count, 2);
        // Once a list has been shown, a stalled update is an error as before
        // (the next update comes after 10 s).
        seen.mode = "stanna";
        await until("the error after the time limit", () => visible(page, "#fel"), 20000);
        const err = await page.locator("#fel").innerText();
        assert.match(err, /inte svarade i tid/, err);
        assert.ok(!(await visible(page, "#inte-igang")), "no calm notice once the list was shown");
      } finally {
        await seen.release();
        await close();
      }
    }
    // The test page: first the header stalls, then the blind query.
    {
      const { ctx, page, close } = await newPage();
      const header = await control(ctx, "/v1/header");
      const pir = await control(ctx, "/v1/pir");
      try {
        const short = await rewrite(ctx, "/dist/blindfold.mjs", SHORT_LOOKUP);
        await page.goto(env.url + "/");
        // The check at load got its answer before anything stalls.
        await page.waitForSelector("#uppslag[data-server='igang']");
        for (const [stalled, what] of [[header, "the header"], [pir, "the query"]]) {
          stalled.mode = "stanna";
          await page.fill("#namn", "example.se");
          await page.click("button[type=submit]");
          await until(`the error when ${what} stalls`, () => visible(page, "#fel"), 30000);
          const msg = await page.locator("#fel").innerText();
          assert.match(msg, /svarade inte i tid/, `${what}: ${msg}`);
          assert.match(msg, /Slå upp/, `${what}: says how to try again: ${msg}`);
          assert.ok(await page.locator("button[type=submit]").isEnabled(), `${what}: the button works again`);
          assert.equal(await page.locator("#status").innerText(), "", `${what}: no status left saying it is sending`);
          assert.ok(await page.locator("#resultat").isHidden(), `${what}: no answer is shown`);
          const count = stalled.count;
          await sleep(2500);
          assert.equal(stalled.count, count, `${what}: no new try of its own`);
          stalled.mode = "ok";
          await stalled.release();
        }
        assert.equal(short.count, 2, "both time limits in blindfold.mjs were shortened for the test");
        // Both answer again: the next click works.
        await lookUp(page, "example.se");
        await page.waitForSelector("#resultat:not([hidden])");
        assert.ok(await page.locator("#fel").isHidden());
      } finally {
        await header.release();
        await pir.release();
        await close();
      }
    }
  },

  async modulen_som_aldrig_kommer_ger_fel_efter_tidsgransen() {
    // The worker's module, and then the wasm file, stall on the first lookup.
    for (const path of ["/dist/blindfold.mjs", "/dist/blindfold.wasm"]) {
      const { ctx, page, close } = await newPage();
      const file = await control(ctx, path);
      try {
        const short = await rewrite(ctx, "/app.js", SHORT_LOAD);
        await page.goto(env.url + "/");
        file.mode = "stanna";
        await page.fill("#namn", "example.se");
        await page.click("button[type=submit]");
        await until(`the error when ${path} stalls`, () => visible(page, "#fel"), 15000);
        const msg = await page.locator("#fel").innerText();
        assert.match(msg, /svarade inte i tid/, `${path}: ${msg}`);
        assert.match(msg, /Slå upp/, `${path}: says how to try again: ${msg}`);
        assert.ok(await page.locator("button[type=submit]").isEnabled(), `${path}: the button works again`);
        assert.equal(await page.locator("#status").innerText(), "", `${path}: no status left`);
        assert.equal(short.count, 1, "the load time limit in app.js was shortened for the test");
        const count = file.count;
        await sleep(2500);
        assert.equal(file.count, count, `${path}: no new try of its own`);
        // The file comes again: the next click starts a new worker and works.
        file.mode = "ok";
        await file.release();
        await lookUp(page, "example.se");
        await page.waitForSelector("#resultat:not([hidden])");
        assert.ok(await page.locator("#fel").isHidden(), `${path}: the error is gone`);
      } finally {
        await file.release();
        await close();
      }
    }
  },

  // Before the server is running (no database yet, the container stopped):
  // GET /v1/header or /v1/seen gets no answer, a broken connection or an
  // error status. Both pages then say calmly that the lookup is not running
  // yet and point to the explaining pages, with no technical message, and the
  // test page turns its form off. Nothing is retried on its own. In both
  // languages.
  async utan_server_visas_ett_lugnt_besked() {
    const CALM = {
      sv: { page: /Testuppslaget är inte igång ännu/, list: /inte är igång ännu/, again: "Försök igen" },
      en: { page: /The test lookup is not running yet/, list: /not running yet/, again: "Try again" },
    };
    const TECHNICAL = /felkod|error code|50\d|Error|gick inte att nå|could not be reached|svarade inte|did not answer/i;
    for (const lang of ["sv", "en"]) {
      const base = lang === "sv" ? "" : "/en";
      // The test page: the header fails in three ways.
      for (const mode of ["natverk", 502, "stanna"]) {
        const what = `${lang} test page, header ${mode}`;
        const from = env.requests.length;
        const { ctx, page, close } = await newPage();
        const header = await control(ctx, "/v1/header");
        try {
          const short = await rewrite(ctx, "/app.js", SHORT_PROBE);
          header.mode = mode;
          await page.goto(env.url + base + (lang === "sv" ? "/" : "/index.html"));
          await until(`${what}: the notice`, () => visible(page, "#inte-igang"), 10000);
          assert.equal(short.count, 1, "the time limit of the check was shortened for the test");
          const msg = await page.locator("#inte-igang").innerText();
          assert.match(msg, CALM[lang].page, `${what}: ${msg}`);
          assert.doesNotMatch(msg, TECHNICAL, `${what}: nothing technical: ${msg}`);
          const links = await page.locator("#inte-igang a").evaluateAll((as) => as.map((a) => a.getAttribute("href")));
          assert.deepEqual(links, ["sa-fungerar.html", "teknik.html"], `${what}: links`);
          assert.equal(await page.getAttribute("#uppslag", "data-server"), "av");
          assert.ok(await page.locator("#namn").isDisabled(), `${what}: the field is off`);
          assert.ok(await page.locator("button[type=submit]").isDisabled(), `${what}: the button is off`);
          await page.locator("#namn").press("Enter").catch(() => {});
          assert.ok(!(await visible(page, "#fel")), `${what}: no error box`);
          assert.ok(!(await visible(page, "#resultat")), `${what}: no answer`);
          assert.equal(await page.locator("#status").innerText(), "", `${what}: no status`);
          if (shots && mode === "natverk") {
            await page.screenshot({ path: join(shots, `utan-server-${lang}-sida-1280.png`), fullPage: true });
            await page.setViewportSize({ width: 390, height: 844 });
            await page.screenshot({ path: join(shots, `utan-server-${lang}-sida-390.png`), fullPage: true });
          }
          await sleep(2000);
          assert.equal(header.count, 1, `${what}: one check, no new try of its own`);
          const got = env.requests.slice(from);
          assert.ok(!got.some((r) => r.url === "/v1/pir" || r.url.startsWith("/dist/")), `${what}: no query, not even the module`);
          onlyAllowed(got);
        } finally {
          await header.release();
          await close();
        }
      }
      // Vad servern ser: the list fails at the first fetch.
      for (const mode of ["natverk", 502]) {
        const what = `${lang} list, ${mode}`;
        const { ctx, page, close } = await newPage();
        const seen = await control(ctx, "/v1/seen");
        try {
          seen.mode = mode;
          await page.goto(env.url + base + SEEN_PAGE);
          await until(`${what}: the notice`, () => visible(page, "#inte-igang"));
          const msg = await page.locator("#inte-igang").innerText();
          assert.match(msg, CALM[lang].list, `${what}: ${msg}`);
          assert.doesNotMatch(msg, TECHNICAL, `${what}: nothing technical: ${msg}`);
          assert.equal(await page.locator("#inte-igang a").getAttribute("href"), "sa-fungerar.html");
          assert.ok(!(await visible(page, "#fel")), `${what}: no error box`);
          assert.ok(!(await visible(page, "#lista")), `${what}: no list`);
          if (shots && mode === "natverk") {
            await page.screenshot({ path: join(shots, `utan-server-${lang}-seen-1280.png`), fullPage: true });
            await page.setViewportSize({ width: 390, height: 844 });
            await page.screenshot({ path: join(shots, `utan-server-${lang}-seen-390.png`), fullPage: true });
          }
          await sleep(1500);
          assert.equal(seen.count, 1, `${what}: no new try of its own`);
          // The server is up: one click shows the list.
          seen.mode = "ok";
          await page.getByRole("button", { name: CALM[lang].again }).click();
          await until(`${what}: the list`, () => visible(page, "#lista"));
          assert.ok(!(await visible(page, "#inte-igang")), `${what}: the notice is gone`);
          assert.equal(seen.count, 2);
        } finally {
          await close();
        }
      }
    }
  },

  async utan_javascript_eller_webassembly_sags_det_och_inget_skickas() {
    for (const path of ["/", SEEN_PAGE]) {
      // No JavaScript: the <noscript> text, and nothing to the API.
      {
        const from = env.requests.length;
        const { page, close } = await newPage({ javaScriptEnabled: false });
        try {
          await page.goto(env.url + path);
          await page.waitForLoadState("load");
          await sleep(500);
          const text = await page.locator("main").innerText();
          assert.match(text, /behöver JavaScript/, `${path} without JavaScript: ${text}`);
          assert.match(text, /skickas ingenting|skickar ingenting/, `${path}: says nothing is sent`);
          const api = env.requests.slice(from).filter((r) => r.url.startsWith("/v1/"));
          assert.deepEqual(api.map((r) => r.url), [], `${path} without JavaScript: nothing to the API`);
          onlyAllowed(env.requests.slice(from));
          if (shots) await page.screenshot({ path: join(shots, `utan-js${path === "/" ? "-sida" : "-seen"}.png`), fullPage: true });
        } finally {
          await close();
        }
      }
      // JavaScript but no WebAssembly, and WebAssembly without SIMD or
      // exceptions (an older browser: the module cannot be instantiated).
      for (const [variant, init, says] of [
        ["utan-wasm", () => { delete globalThis.WebAssembly; }, /inte WebAssembly påslaget/],
        ["gammal-wasm", () => { WebAssembly.validate = () => false; }, /för gammal/],
      ]) {
        const from = env.requests.length;
        const { page, close } = await newPage();
        try {
          await page.addInitScript(init);
          await page.goto(env.url + path);
          await page.waitForLoadState("load");
          await until("the message", () => visible(page, "#saknas"), 5000);
          const text = await page.locator("#saknas").innerText();
          assert.match(text, says, `${path} ${variant}: ${text}`);
          assert.match(text, /WebAssembly/, `${path}: ${text}`);
          assert.match(text, /skickas ingenting|skickar ingenting/, `${path}: says nothing is sent`);
          if (path === "/") {
            assert.ok(await page.locator("#namn").isDisabled(), "the field is off");
            assert.ok(await page.locator("button[type=submit]").isDisabled(), "the button is off");
            // Enter in the field does nothing either.
            await page.locator("#namn").press("Enter").catch(() => {});
          } else {
            assert.ok(!(await visible(page, "#tabell")), "no list");
          }
          await sleep(1000);
          const api = env.requests.slice(from).filter((r) => r.url.startsWith("/v1/"));
          assert.deepEqual(api.map((r) => r.url), [], `${path} ${variant}: nothing to the API`);
          assert.ok(!env.requests.slice(from).some((r) => r.url.startsWith("/dist/")), `${path}: the wasm client is not even fetched`);
          onlyAllowed(env.requests.slice(from));
          if (shots) await page.screenshot({ path: join(shots, `${variant}${path === "/" ? "-sida" : "-seen"}.png`), fullPage: true });
        } finally {
          await close();
        }
      }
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
console.log(failed ? `seen: ${failed} FAIL` : "seen: ok");
process.exit(failed ? 1 : 0);
