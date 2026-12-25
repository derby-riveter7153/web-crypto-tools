// recover.html: from share sheets back to the words or the key; or from a secret to its key.
import { passwordFor, canonicalIdentifier } from './derive.js';
import { $, el, say, mark, busy, sentence, copyText, deriveKey, secretForm, footer } from './ui.js';
import { parseSheets, readShareFile, recover, progress, ShareError } from './shares.js';

const status = $('status');
const pad3 = (x) => String(x).padStart(3, '0');

const form = secretForm({
  onEdit: () => clearResult(),
  onMode: (mode) => {
    const shares = mode === 'shares';
    $('sharesbox').hidden = !shares;
    $('secretbox').hidden = shares;
    $('identhint').textContent = shares ? '(leave empty: it\'s on the sheets)' : '(as on the recovery kit)';
  },
});

let secret = null; // the recovered secret
let keyUrl = null;
function clearResult() {
  secret = null;
  if (keyUrl) URL.revokeObjectURL(keyUrl);
  keyUrl = null;
  $('savekey').href = '#';
  for (const id of ['result', 'next', 'rsecret']) $(id).hidden = true;
  for (const id of ['key', 'fp', 'rid', 'rsecret', 'rwords']) $(id).value = '';
  $('showsecret').textContent = 'Show the recovered secret';
  $('notes').replaceChildren();
  say(status, '');
}
$('ident').addEventListener('input', clearResult);

// ---- 1. The shares, counted as they are typed ------------------------------------------------

let files = []; // { name, bytes }
function showProgress() {
  const p = progress($('paste').value, files);
  mark($('sharecheck'), p.message, p.bad ? 'bad' : p.enough ? 'ok' : '');
}
$('paste').addEventListener('input', () => { clearResult(); showProgress(); });
$('files').addEventListener('change', async () => {
  clearResult();
  const list = [...$('files').files];
  files = await Promise.all(list.map(async (f) => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })));
  showProgress();
});

async function fromShares() {
  const shares = [];
  if ($('paste').value.trim()) {
    const got = parseSheets($('paste').value);
    if (!got.length) throw new ShareError('no share sheet found in the text: each starts with a line like "Share 042 · any 3 of 5"');
    shares.push(...got);
  }
  for (const f of files) shares.push(...readShareFile(f.name, f.bytes));
  if (!shares.length) throw new ShareError('type or paste the share sheets, or choose their files');
  const keys = new Map(); // each takes a second or more to make
  const keyFor = async (s, mode, id) => {
    const k = JSON.stringify([s, mode, canonicalIdentifier(id)]);
    if (!keys.has(k)) keys.set(k, await deriveKey(s, id, mode));
    return keys.get(k);
  };
  say(status, 'Combining the shares and checking the key…');
  const r = await recover(shares, async (...a) => (await keyFor(...a)).fingerprint);
  const notes = [`Recovered from shares ${r.used.map(pad3).join(', ')}.`, ...r.notes.map((n) => `${sentence(n)}.`)];
  if (r.mode === 'direct') return { secret: r.secret, key: null, direct: true, name: r.identifiers[0], notes };
  const id = $('ident').value.trim() || r.identifiers[0] || '';
  return {
    secret: r.secret,
    key: id ? await keyFor(r.secret, r.mode, id) : null,
    expected: r.fingerprint,
    notes,
  };
}

async function fromSecret() {
  const mode = form.mode();
  say(status, 'Making the key… (this takes a few seconds)');
  const text = $('secret').value;
  return { secret: passwordFor(text, mode), key: await deriveKey(text, $('ident').value, mode), expected: null, notes: [] };
}

// ---- 2. The key --------------------------------------------------------------------------------

const inputs = () => JSON.stringify([form.mode(), $('paste').value, $('secret').value, $('ident').value, files.map((f) => f.name)]);
$('recover').addEventListener('click', () => busy($('recover'), status, async () => {
  clearResult();
  const before = inputs();
  const r = await (form.mode() === 'shares' ? fromShares() : fromSecret());
  if (before !== inputs()) return; // edited meanwhile
  secret = r.secret;
  $('notes').replaceChildren(...r.notes.map((n) => el('li', { textContent: n })));
  $('keyresult').hidden = !r.key;
  $('next').hidden = !(r.key || r.direct);
  for (const [id, on] of [['wordsresult', r.direct], ['nextwords', r.direct], ['nextkey', !r.direct], ['showrow', !r.direct]]) $(id).hidden = !on;
  $('agekey').textContent = r.direct ? '' : ' -i identity.txt';
  if (r.direct) {
    $('rwords').value = r.secret;
    $('wname').textContent = r.name ? `These are the words kept as “${r.name}”. They open the files as they are.` : 'These words open the files as they are.';
    say(status, '✓ Recovered: the words are below.');
  } else if (r.key) {
    $('rid').value = r.key.id;
    $('fp').value = r.key.fingerprint;
    $('key').value = r.key.identity;
    const right = r.expected === r.key.fingerprint;
    $('fpnote').textContent = right ? '✓ This is the fingerprint on the share sheets, so the key is right.'
      : 'Compare it with the recovery kit. If it differs, the secret or the identifier is mistyped.';
    keyUrl = URL.createObjectURL(new Blob([`# public key: ${r.key.recipient}\n${r.key.identity}\n`], { type: 'text/plain' }));
    $('savekey').href = keyUrl;
    say(status, right ? '✓ Recovered, and the key is the right one.' : '✓ Done. Check the key fingerprint below.');
  } else {
    say(status, '✓ The secret is recovered. Give the identifier too, and press Recover again, for the key.');
  }
  $('result').hidden = false;
  $('result').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}));

$('copywords').addEventListener('click', () => copyText($('rwords').value, status));
$('copykey').addEventListener('click', () => copyText($('key').value, status));
$('showsecret').addEventListener('click', () => {
  const box = $('rsecret');
  box.hidden = !box.hidden;
  box.value = box.hidden ? '' : secret ?? '';
  $('showsecret').textContent = box.hidden ? 'Show the recovered secret' : 'Hide the recovered secret';
});

$('clear').addEventListener('click', () => {
  for (const id of ['paste', 'files', 'ident']) $(id).value = '';
  files = [];
  form.set('');
  showProgress();
  clearResult();
  say(status, 'Cleared.');
});

form.show();
showProgress();
footer();
