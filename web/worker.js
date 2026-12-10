// Runs the blind lookup off the page's main thread (see app.js). Besides the
// module itself and blindfold.wasm, the only requests are those of lookup():
// GET /v1/header and POST /v1/pir on this origin. An invalid name sends
// nothing.

import { lookup, ready, BlindfoldError } from "./dist/blindfold.mjs";

// Tell the page when the module and the wasm file are loaded, so that it can
// give up on a load that never finishes (app.js, LOAD_TIMEOUT_MS).
ready().then(
  () => self.postMessage({ loaded: true }),
  () => self.postMessage({ loaded: false }),
);

self.addEventListener("message", async (e) => {
  const { id, name } = e.data;
  try {
    const r = await lookup(name);
    self.postMessage({ id, ok: true, r });
  } catch (err) {
    const known = err instanceof BlindfoldError;
    self.postMessage({
      id,
      ok: false,
      kind: known ? err.kind : "internt",
      status: known && typeof err.status === "number" ? err.status : null,
    });
  }
});
