// Where encrypted or decrypted files go. Output is streamed, never held whole, where the
// browser allows it:
//
//   picker  Save as... dialog (File System Access API; Chrome and Edge on desktop). The user
//           chooses the file first and the output streams into it. Any size. For several files
//           at once, the user chooses a folder instead.
//   opfs    The browser's private storage for this page (Origin Private File System): iPhone,
//           Android, Firefox, Safari on Mac. Output streams into a file there, which is then
//           offered to save or share. Written from the page if the browser allows
//           (createWritable), otherwise from a worker (createSyncAccessHandle), which is what
//           older Safari supports.
//   memory  Fallback, such as a page opened from a file: the output is collected in memory.
//
// opfs files hold the last results until they are replaced, the page is cleared, or the page
// is next opened. They are in storage only this page can read, but they are on the device.

const DIR = 'age-output';
export const MEMORY_WARN_BYTES = 250 * 1024 * 1024;

const hasPicker = typeof window.showSaveFilePicker === 'function';
const hasFolderPicker = typeof window.showDirectoryPicker === 'function';
const hasOpfs = location.protocol !== 'file:' && typeof navigator.storage?.getDirectory === 'function';
const hasCreateWritable = typeof globalThis.FileSystemFileHandle?.prototype.createWritable === 'function';

export const mode = hasPicker ? 'picker' : hasOpfs ? 'opfs' : 'memory';

export function describeMode() {
  if (mode === 'picker') return 'You choose where to save, then the file is written as it is processed; for several files, you choose a folder. Files of any size.';
  if (mode === 'opfs') {
    return 'Files are processed in chunks and written to this browser\'s private storage on the device, ' +
      `not held in memory (${hasCreateWritable ? 'direct' : 'via a worker'}). Clear all removes them.`;
  }
  return 'Files are processed in memory, so very large files may be too much for this device.';
}

async function outputDir() {
  return (await navigator.storage.getDirectory()).getDirectoryHandle(DIR, { create: true });
}

// Delete any results left in private storage.
export async function clearStored() {
  if (!hasOpfs) return;
  try {
    await (await navigator.storage.getDirectory()).removeEntry(DIR, { recursive: true });
  } catch {
    // nothing stored, or storage unavailable
  }
}

// Open destinations for a run of output files. Call it straight from the click handler, before
// any other await: the Save as... and folder dialogs need the click's user activation.
//   names  suggested file names
//   slot   'encrypt' or 'decrypt': each keeps only its latest results in private storage
// Returns a function: open(i) gives { writable, finish, abort } for names[i]. Pipe the output
// into writable (pipeTo aborts it on error), then call finish(), which returns { file } to offer
// for saving, or { saved: true, name } when it already went where the user chose.
export async function openSinks(names, slot) {
  if (mode === 'picker' && names.length === 1) {
    const sink = await pickerSink(names[0]);
    return async () => sink;
  }
  if (mode === 'picker' && hasFolderPicker) {
    const dir = await window.showDirectoryPicker({ mode: 'readwrite' }); // AbortError if cancelled
    return (i) => folderSink(dir, names[i]);
  }
  await clearSlot(slot);
  return async (i) => {
    if (hasOpfs) {
      try {
        return await (hasCreateWritable ? opfsSink(names[i], `${slot}-${i}`) : workerSink(names[i], `${slot}-${i}`));
      } catch {
        // private storage refused (private browsing, quota): fall back to memory
      }
    }
    return memorySink(names[i]);
  };
}

async function clearSlot(slot) {
  if (!hasOpfs) return;
  try {
    const dir = await outputDir();
    const old = [];
    for await (const name of dir.keys()) if (name.startsWith(`${slot}-`)) old.push(name);
    for (const name of old) await dir.removeEntry(name);
  } catch {
    // storage unavailable
  }
}

// A file in the chosen folder, never replacing one that is there: "name (2).ext" instead.
async function folderSink(dir, name) {
  const dot = name.lastIndexOf('.') > 0 ? name.lastIndexOf('.') : name.length;
  let free = name;
  for (let n = 2; ; n++) {
    try {
      await dir.getFileHandle(free);
    } catch (e) {
      if (e.name === 'NotFoundError') break;
      if (e.name !== 'TypeMismatchError') throw e; // that one is a folder of this name
    }
    free = `${name.slice(0, dot)} (${n})${name.slice(dot)}`;
  }
  const out = ownBuffers(await (await dir.getFileHandle(free, { create: true })).createWritable());
  return {
    writable: out.writable,
    finish: async () => ({ saved: true, name: free }),
    abort: async () => {
      await out.abort();
      await dir.removeEntry(free).catch(() => {});
    },
  };
}

// Safari's FileSystemWritableFileStream writes a typed-array view from the start of its
// underlying buffer, ignoring where the view begins. So everything goes to it as arrays that
// are their whole buffer, copied when they aren't. abort() works even while the returned
// writable is in use.
const whole = (d) => (ArrayBuffer.isView(d) && (d.byteOffset !== 0 || d.byteLength !== d.buffer.byteLength)
  ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength).slice()
  : d);
export function ownBuffers(native) {
  const w = native.getWriter();
  const writable = new WritableStream({
    write: (c) => w.write(whole(c)),
    close: () => w.close(),
    abort: (reason) => w.abort(reason),
  });
  return { writable, abort: () => w.abort().catch(() => {}) };
}

async function pickerSink(name) {
  const handle = await window.showSaveFilePicker({ suggestedName: name }); // AbortError if cancelled
  // Writes go to a temporary file that replaces the target only on close, so an error
  // part-way (a damaged file) leaves an existing file untouched. Choosing a new name creates
  // an empty file at once, though; that one is removed on error.
  const existed = (await handle.getFile()).size > 0;
  const out = ownBuffers(await handle.createWritable());
  return {
    writable: out.writable,
    finish: async () => ({ saved: true, name: handle.name }),
    abort: async () => {
      await out.abort();
      if (!existed) await handle.remove?.().catch(() => {});
    },
  };
}

async function opfsSink(name, slot) {
  const dir = await outputDir();
  const handle = await dir.getFileHandle(slot, { create: true });
  const out = ownBuffers(await handle.createWritable());
  return {
    writable: out.writable,
    finish: async () => ({ file: new File([await handle.getFile()], name) }),
    abort: async () => {
      await out.abort();
      await dir.removeEntry(slot).catch(() => {});
    },
  };
}

// Safari before createWritable: synchronous access handles exist only in workers.
let worker = null;
let nextId = 0;
const pending = new Map();
function call(msg, transfer = []) {
  if (!worker) {
    worker = new Worker('opfs-worker.js');
    worker.onmessage = ({ data }) => {
      const p = pending.get(data.id);
      pending.delete(data.id);
      if (data.ok) p.resolve();
      else p.reject(new Error(data.error));
    };
  }
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ ...msg, id, dir: DIR }, transfer);
  });
}

async function workerSink(name, slot) {
  await call({ type: 'open', name: slot });
  const remove = async () => {
    await call({ type: 'close' }).catch(() => {});
    await (await outputDir()).removeEntry(slot).catch(() => {});
  };
  const writable = new WritableStream({
    // One chunk at a time, each acknowledged after it is on disk, so nothing piles up in memory.
    write: (chunk) => {
      const copy = chunk.slice(); // own buffer, safe to transfer
      return call({ type: 'write', data: copy.buffer }, [copy.buffer]);
    },
    close: () => call({ type: 'close' }),
    abort: remove,
  });
  return {
    writable,
    finish: async () => {
      const handle = await (await outputDir()).getFileHandle(slot);
      return { file: new File([await handle.getFile()], name) };
    },
    abort: remove,
  };
}

function memorySink(name) {
  let parts = [];
  return {
    writable: new WritableStream({ write: (c) => { parts.push(c.slice()); } }),
    finish: async () => ({ file: new File(parts, name) }),
    abort: async () => { parts = []; },
  };
}
