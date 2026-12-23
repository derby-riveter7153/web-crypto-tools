// Runs the key derivation in a worker that the page discards afterwards, so the 256 MiB that
// Argon2id needs is given back instead of staying reserved for as long as the page is open.
// It also keeps the page responsive while the key is derived.
import { derive } from './derive.js';

self.onmessage = async ({ data }) => {
  try {
    const { identity } = await derive(data.secret, data.identifier, { mode: data.mode });
    self.postMessage({ ok: true, identity });
  } catch (err) {
    self.postMessage({ ok: false, error: err.message });
  }
};
