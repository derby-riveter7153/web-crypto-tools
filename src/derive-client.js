// Derives a key in a short-lived worker (derive-worker.js, embedded by build.mjs as
// __DERIVE_WORKER__): the 256 MiB that Argon2id needs is given back when the worker ends, and
// the page stays responsive. Falls back to deriving in the page if a worker can't start.
import { derive } from './derive.js';

export async function deriveIdentity(secret, identifier, mode) {
  const url = URL.createObjectURL(new Blob([__DERIVE_WORKER__], { type: 'text/javascript' }));
  const inPage = async () => (await derive(secret, identifier, { mode })).identity;
  let w;
  try {
    w = new Worker(url);
  } catch {
    URL.revokeObjectURL(url);
    return inPage();
  }
  try {
    return await new Promise((resolve, reject) => {
      w.onmessage = ({ data }) => (data.ok ? resolve(data.identity) : reject(new Error(data.error)));
      w.onerror = (e) => { // the worker failed to start or crashed, not a derivation error
        e.preventDefault();
        reject(Object.assign(new Error(e.message || 'worker failed'), { workerFailed: true }));
      };
      w.postMessage({ secret, identifier, mode });
    });
  } catch (err) {
    if (err.workerFailed) return inPage();
    throw err;
  } finally {
    w.terminate();
    URL.revokeObjectURL(url);
  }
}
