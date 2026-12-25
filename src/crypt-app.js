// crypt.html: encrypt and decrypt files and text.
import { parseRecipients, encryptStream, encryptText, decryptStream, decryptText } from './agefile.js';
import { mode as outputMode, describeMode, openSinks, clearStored, MEMORY_WARN_BYTES } from './output.js';
import { $, el, say, busy, nextPaint, copyText, deriveKey, readPrivateKey, canonicalSecret, mark, secretForm, footer } from './ui.js';

const status = $('status');

// ---- 1. The key ---------------------------------------------------------------------------

let key = null; // from deriveKey or readPrivateKey, or { passphrase }

const form = secretForm({
  onEdit: () => { setKey(null); showAgain(); },
  onMode: (mode) => { $('identbox').hidden = mode === 'key' || mode === 'direct'; showAgain(); },
});
$('ident').addEventListener('input', () => setKey(null));
$('again').addEventListener('input', () => { setKey(null); showAgain(); });

const task = () => document.querySelector('input[name=task]:checked').value;
// Encrypting with words alone has no fingerprint to show a mistyped word, so they are typed twice.
const needAgain = () => form.mode() === 'direct' && task() === 'encrypt';
function sameTwice() {
  try {
    return canonicalSecret($('again').value, 'direct') === canonicalSecret($('secret').value, 'direct');
  } catch {
    return false;
  }
}
function showAgain() {
  $('againbox').hidden = !needAgain();
  if (!$('again').value.trim()) mark($('againcheck'), '');
  else if (sameTwice()) mark($('againcheck'), '✓ The same words', 'ok');
  else mark($('againcheck'), 'Not the same yet', '');
}

function setKey(k) {
  key = k;
  $('fp').value = k?.fingerprint ?? '';
  $('keyresult').hidden = !k?.fingerprint;
  if (!k) say(status, '');
  update();
}

$('derive').addEventListener('click', () => busy($('derive'), status, async () => {
  setKey(null);
  const mode = form.mode();
  const secret = $('secret').value;
  if (mode === 'direct') {
    const passphrase = canonicalSecret(secret, mode);
    if (needAgain() && !sameTwice()) throw new Error('The two boxes don\'t hold the same words.');
    setKey({ passphrase });
    say(status, '✓ Ready.');
    return;
  }
  say(status, mode === 'key' ? 'Reading the key…' : 'Making the key… (this takes a few seconds)');
  const k = mode === 'key' ? await readPrivateKey(secret) : await deriveKey(secret, $('ident').value, mode);
  if (secret !== $('secret').value || mode !== form.mode()) return; // edited meanwhile
  setKey(k);
  say(status, '✓ Key ready.');
}));

// ---- Encrypt or decrypt -------------------------------------------------------------------

function showTask() {
  const enc = task() === 'encrypt';
  $('s-encrypt').hidden = !enc;
  $('s-decrypt').hidden = enc;
  $('keynote').hidden = !enc;
  showAgain();
  if (key?.passphrase && needAgain() && !sameTwice()) setKey(null); // set while decrypting
}
for (const r of document.querySelectorAll('input[name=task]')) r.addEventListener('change', showTask);

let working = false;
// Enabled when there is something to do, and a key to do it with.
function update() {
  const to = ($('tome').checked && key) || $('others').value.trim();
  $('encfilebtn').disabled = working || !(to && $('encfile').files.length);
  $('enctextbtn').disabled = working || !(to && $('enctext').value);
  $('decfilebtn').disabled = working || !(key && $('decfile').files.length);
  $('dectextbtn').disabled = working || !(key && $('dectext').value.trim());
}
for (const id of ['tome', 'others', 'enctext', 'dectext', 'encfile', 'decfile']) $(id).addEventListener('input', update);

// ---- Results --------------------------------------------------------------------------------

const urls = new Map(); // result box → object URLs of its files
function clearResult(box) {
  box.hidden = true;
  box.replaceChildren();
  for (const u of urls.get(box) ?? []) URL.revokeObjectURL(u);
  urls.set(box, []);
}
const formatSize = (n) => (n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

function showText(box, text, msgEl) {
  clearResult(box);
  const copy = el('button', { type: 'button', className: 'secondary', textContent: 'Copy' });
  copy.addEventListener('click', () => copyText(text, msgEl));
  box.append(el('textarea', { readOnly: true, rows: 6, value: text, spellcheck: false }), el('div', { className: 'row' }, copy));
  box.hidden = false;
}

async function runText(msgEl, box, fn) {
  clearResult(box);
  working = true;
  update();
  say(msgEl, 'Working…');
  try {
    await nextPaint();
    say(msgEl, await fn());
  } catch (e) {
    say(msgEl, e.message, true);
  } finally {
    working = false;
    update();
  }
}

/**
 * Stream each file to the best destination this browser offers (output.js). One that fails is
 * reported, and the rest go on. Call it straight from a click handler: openSinks may show a
 * dialog, which needs the click's user activation, so nothing is awaited before it.
 */
async function runFiles({ msgEl, box, slot, files, rename, stream, done }) {
  const total = files.reduce((n, f) => n + f.size, 0);
  if (outputMode === 'memory' && total > MEMORY_WARN_BYTES
      && !confirm(`${files.length > 1 ? 'These files are' : 'This file is'} ${formatSize(total)}. This browser has to hold that in memory, which may fail or close the page. Continue?`)) return;
  clearResult(box); // before the destination is reused
  const names = files.map((f) => rename(f.name));
  const opened = openSinks(names, slot);
  working = true;
  update();
  say(msgEl, 'Working…');
  try {
    let open;
    try {
      open = await opened;
    } catch (e) {
      say(msgEl, e.name === 'AbortError' ? 'Cancelled.' : e.message, e.name !== 'AbortError');
      return;
    }
    const list = el('ul', { className: 'filelist' });
    const outputs = [];
    const saved = [];
    const errors = [];
    for (const [i, file] of files.entries()) {
      const prefix = files.length > 1 ? `File ${i + 1} of ${files.length}: ` : '';
      let sink = null;
      try {
        sink = await open(i);
        await nextPaint();
        let bytes = 0;
        let shown = -1;
        const progress = new TransformStream({
          transform(chunk, c) {
            bytes += chunk.length;
            const pct = Math.min(99, Math.floor((100 * bytes) / Math.max(file.size, 1)));
            if (pct !== shown) say(msgEl, `Working… ${prefix}${(shown = pct)}%`);
            c.enqueue(chunk);
          },
        });
        await (await stream(file)).pipeThrough(progress).pipeTo(sink.writable);
        const result = await sink.finish();
        if (result.saved) {
          saved.push(result.name);
          list.append(el('li', { textContent: `✓ ${result.name}` }));
        } else {
          outputs.push(new File([result.file], names[i], { type: 'application/octet-stream' }));
          const url = URL.createObjectURL(result.file);
          urls.get(box).push(url);
          list.append(el('li', {}, el('a', { href: url, download: names[i], className: 'button', textContent: `Save ${names[i]}` }),
            ' ', el('span', { className: 'msg', textContent: formatSize(result.file.size) })));
        }
      } catch (e) {
        await sink?.abort();
        errors.push(e.message);
        list.append(el('li', { className: 'bad', textContent: `✗ ${file.name}: ${e.message}` }));
      }
    }
    const good = files.length - errors.length;
    if (files.length === 1) {
      say(msgEl, errors[0] ?? `${done}${saved.length ? ` Saved as ${saved[0]}.` : ''}`, errors.length > 0);
    } else {
      say(msgEl, `${good} of ${files.length} files done. ${good ? done : ''}`.trim(), errors.length > 0);
    }
    if (outputs.length || files.length > 1) {
      box.append(list);
      // On phones, sharing is how files get into Files or another app.
      if (outputs.length && navigator.canShare?.({ files: outputs })) {
        const share = el('button', { type: 'button', className: 'secondary', textContent: outputs.length > 1 ? 'Share all…' : 'Share…' });
        share.addEventListener('click', () => navigator.share({ files: outputs }).catch(() => {}));
        box.append(el('div', { className: 'row' }, share));
      }
      box.hidden = false;
    }
  } finally {
    working = false;
    update();
  }
}

// ---- 2. Encrypt -----------------------------------------------------------------------------

const encStatus = $('encstatus');
function recipients() {
  const list = parseRecipients($('others').value);
  if ($('tome').checked) {
    if (!key) throw new Error('Set your words or key first (step 1), or untick “With my words, or to my key”.');
    if (key.passphrase) {
      if (list.length) throw new Error('age can\'t combine words with public keys in one file. Clear the public keys, or use a key in step 1.');
      return { passphrase: key.passphrase };
    }
    list.unshift(key.recipient);
  }
  return [...new Set(list)];
}
const encrypted = (r) => (r.passphrase ? 'Encrypted with the words.' : `Encrypted to ${r.length} key${r.length > 1 ? 's' : ''}.`);

$('encfilebtn').addEventListener('click', () => {
  let r;
  try {
    r = recipients();
  } catch (e) {
    say(encStatus, e.message, true);
    return;
  }
  runFiles({
    msgEl: encStatus, box: $('encresult'), slot: 'encrypt', files: [...$('encfile').files],
    rename: (name) => `${name}.age`, stream: (f) => encryptStream(f, r), done: encrypted(r),
  });
});
$('enctextbtn').addEventListener('click', () => runText(encStatus, $('encresult'), async () => {
  const r = recipients();
  showText($('encresult'), await encryptText($('enctext').value, r), encStatus);
  return encrypted(r);
}));

// ---- 2. Decrypt -----------------------------------------------------------------------------

const decStatus = $('decstatus');
$('decfilebtn').addEventListener('click', () => {
  const identity = key.identity ?? key;
  runFiles({
    msgEl: decStatus, box: $('decresult'), slot: 'decrypt', files: [...$('decfile').files],
    rename: (name) => (/.\.age$/i.test(name) ? name.slice(0, -4) : `${name}.decrypted`),
    stream: (f) => decryptStream(f, identity), done: 'Decrypted.',
  });
});
$('dectextbtn').addEventListener('click', () => runText(decStatus, $('decresult'), async () => {
  showText($('decresult'), await decryptText($('dectext').value, key.identity ?? key), decStatus);
  return 'Decrypted.';
}));

// ---- Clear all, and start -------------------------------------------------------------------

$('clear').addEventListener('click', () => {
  for (const id of ['ident', 'again', 'others', 'enctext', 'dectext', 'encfile', 'decfile']) $(id).value = '';
  $('tome').checked = true;
  form.set('');
  for (const box of [$('encresult'), $('decresult')]) clearResult(box);
  for (const m of [encStatus, decStatus]) say(m, '');
  clearStored();
  say(status, 'Cleared.');
});

for (const n of document.querySelectorAll('.filemode')) n.textContent = describeMode();
function fromHash() {
  const t = location.hash.slice(1);
  if (t === 'encrypt' || t === 'decrypt') document.querySelector(`input[name=task][value=${t}]`).checked = true;
  showTask();
}
window.addEventListener('hashchange', fromHash);
fromHash();
form.show();
update();
clearStored(); // results left in private storage by an earlier visit
footer();
