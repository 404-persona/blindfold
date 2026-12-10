// Used only by scripts/mat-minne.sh, which copies it next to a copy of the
// page's files: N lookups in the page's own worker (worker.js), one after
// another, with nothing else on the page and no DevTools attached. N comes
// from ?n= in the address. Alternates a name in the database and one that is
// not. The progress is read from the server's /v1/seen.
const n = Number(new URLSearchParams(location.search).get("n") || 60);
const worker = new Worker(new URL("worker.js", import.meta.url), { type: "module" });
let id = 0;
const ask = (name) => new Promise((done) => {
  const mine = ++id;
  const on = (e) => {
    if (e.data.id !== mine) return;
    worker.removeEventListener("message", on);
    done(e.data);
  };
  worker.addEventListener("message", on);
  worker.postMessage({ id: mine, name });
});
const names = (new URLSearchParams(location.search).get("namn") || "google.com").split(",");
for (let i = 1; i <= n; i++) {
  await ask(i % 2 ? names[(i >> 1) % names.length] : "finns-inte.blindfold.test");
}
document.title = "klar";
