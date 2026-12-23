// Writes output into the browser's private storage (OPFS) for browsers whose page can't do it
// directly (older Safari): synchronous access handles are only available in workers.
// Messages: open {name}, write {data: ArrayBuffer}, close. Each is acknowledged when done.
let handle = null;
let pos = 0;

self.onmessage = async ({ data: m }) => {
  try {
    if (m.type === 'open') {
      if (handle) handle.close();
      const root = await navigator.storage.getDirectory();
      const dir = await root.getDirectoryHandle(m.dir, { create: true });
      const file = await dir.getFileHandle(m.name, { create: true });
      handle = await file.createSyncAccessHandle();
      handle.truncate(0);
      pos = 0;
    } else if (m.type === 'write') {
      pos += handle.write(new Uint8Array(m.data), { at: pos });
    } else if (m.type === 'close') {
      if (handle) {
        handle.flush();
        handle.close();
        handle = null;
      }
    }
    self.postMessage({ id: m.id, ok: true });
  } catch (err) {
    self.postMessage({ id: m.id, ok: false, error: err?.message ?? String(err) });
  }
};
