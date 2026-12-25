// create.html: make a secret, and a key from it if wanted, check the written copy, and print the recovery kit. With shares,
// the kit is a set of packets: one for each share holder (their share, and how to recover) and
// one for the owner (no share in it), so that no packet but all of them together, or k of the
// holders', gives the secret away.
import qrcode from 'qrcode-generator';
import { generateWords, canonicalIdentifier, InputError, SPEC } from './derive.js';
import { $, el, say, mark, busy, copyText, canonicalSecret, deriveKey, secretForm, footer } from './ui.js';
import { makeKit, isDirect, recoverySteps, RECOVER, MODE_NAMES } from './kit.js';
import { makeSet, relabel, sheetWithNote, checkReport, fileName, DEFAULT_K, DEFAULT_N } from './shares.js';
import { RELEASE } from './release.js';

/* global __FROZEN__ */
const FROZEN = __FROZEN__; // { url, sums } of the frozen copy (build.mjs), or null
const pad3 = (x) => String(x).padStart(3, '0');
const status = $('status');

const a = SPEC.argon2;
$('params').textContent = `Scheme v${SPEC.version}: Argon2id v0x13 · m=${a.memoryKiB / 1024} MiB · t=${a.iterations} · `
  + `p=${a.parallelism} · salt = first 16 bytes of SHA-256("${SPEC.domain}" ‖ identifier)`;

// ---- 1. The key ---------------------------------------------------------------------------

// { id, mode, secret (canonical) }, and unless mode is 'direct' what deriveKey gives.
let key = null;

const KEY_IDENT = ['Identifier', '(plain ASCII, such as an email address; capitals don\'t matter)',
  'Not secret, but needed to recover. Use one that is yours alone. It\'s printed on the recovery kit.', 'Create the key'];
const KINDS = { // the note, then the identifier's label, hint and note, and the button
  direct: ['The words open your files as they are. This is the simplest to recover: the age tool and the words are enough. You need the words to encrypt, too.',
    'Name', '(for these words, such as “home”; plain ASCII)', 'Not secret, and not needed to decrypt. It only tells you, years from now, which words to look for.', 'Use these words'],
  words: ['The words and an identifier make a key pair. You, or other people, can then encrypt to its public key without the words. Recovery takes one more step.', ...KEY_IDENT],
};
KINDS.passphrase = [KINDS.words[0].replace('The words and', 'The passphrase and').replace('without the words', 'without the passphrase'), ...KEY_IDENT];

const form = secretForm({
  onEdit: () => setKey(null),
  onMode: (mode) => {
    const words = mode !== 'passphrase';
    for (const [i, id] of ['kindnote', 'identlabel', 'identhint', 'identnote', 'derive'].entries()) $(id).textContent = KINDS[mode][i];
    $('wordsnote').hidden = !words;
    $('passnote').hidden = words;
    $('generate').hidden = !words;
    $('count').hidden = !words;
  },
});

function setKey(k) {
  key = k;
  $('fp').value = k?.fingerprint ?? '';
  $('pub').value = k?.recipient ?? '';
  $('key').value = k?.identity ?? '';
  for (const id of ['s-again', 's-kit']) $(id).hidden = !k;
  $('keyresult').hidden = !k?.identity;
  $('again').value = '';
  mark($('againcheck'), '');
  if (!k) say(status, '');
  clearKit();
}

$('ident').addEventListener('input', () => setKey(null));
$('generate').addEventListener('click', () => {
  if ($('secret').value.trim() && !confirm('Replace the words in the box with new random words?')) return;
  form.set(generateWords(Number($('count').value)).join(' '));
  say(status, 'Write these words down now.');
});

$('derive').addEventListener('click', () => busy($('derive'), status, async () => {
  setKey(null);
  if (form.mode() !== 'direct') say(status, 'Making the key… (this takes a few seconds)');
  const secret = $('secret').value;
  const mode = form.mode();
  const text = canonicalSecret(secret, mode);
  let k = { id: canonicalIdentifier($('ident').value), mode };
  if (!k.id) throw new Error(mode === 'direct' ? 'Give the words a name.' : 'Give an identifier.');
  if (mode !== 'direct') k = await deriveKey(secret, $('ident').value, mode);
  if (secret !== $('secret').value || mode !== form.mode()) return; // edited meanwhile
  setKey({ ...k, secret: text });
  say(status, 'Done. Now check what you wrote down, below.');
}));

$('copypub').addEventListener('click', () => copyText(key.recipient, status));
$('copykey').addEventListener('click', () => copyText(key.identity, status));

// ---- 2. The written copy ------------------------------------------------------------------

function copyMatches() {
  try {
    return canonicalSecret($('again').value, key.mode) === key.secret;
  } catch (e) {
    if (!(e instanceof InputError)) throw e;
    return false;
  }
}

$('again').addEventListener('focus', () => $('secret').classList.add('veiled'));
$('again').addEventListener('blur', () => $('secret').classList.remove('veiled'));
$('again').addEventListener('input', () => {
  const node = $('againcheck');
  if (!$('again').value.trim()) return mark(node, '');
  if (copyMatches()) return mark(node, '✓ Your copy is right.', 'ok');
  if (key.mode === 'passphrase') return mark(node, 'Not the same yet.', '');
  // Point at the first word that is wrong, once it is finished.
  const typed = $('again').value.toLowerCase().split(/[^a-z]+/).filter(Boolean);
  if (/[a-z]$/i.test($('again').value)) typed.pop(); // still being typed
  const want = key.secret.split(' ');
  const same = (t, w) => t === w || (t.length === 4 && w?.startsWith(t));
  const i = typed.findIndex((t, n) => !same(t, want[n]));
  if (i >= 0) return mark(node, i < want.length ? `Word ${i + 1} is different from the one above.` : `There are more than ${want.length} words here.`, 'bad');
  return mark(node, `${typed.length} of ${want.length} words right so far`, '');
});

// ---- 3. The recovery kit ------------------------------------------------------------------

let made = null; // the shares last made for this key: { set, k, n }
let unprinted = false; // shares on the page that leaving it would lose
const urls = [];

// The kit no longer matches the form. The shares are kept in `made`: making the kit again with
// the same k and n reuses them, so packets already printed stay good.
function clearPackets() {
  for (const u of urls.splice(0)) URL.revokeObjectURL(u);
  $('kit').replaceChildren();
  $('print').disabled = true;
  $('printwarn').hidden = true;
  unprinted = false;
}
function clearKit() {
  made = null;
  clearPackets();
  say($('kitstatus'), '');
}
function showSplit() {
  $('splitbox').hidden = !$('dosplit').checked;
  $('nosplit').hidden = $('dosplit').checked;
}
for (const id of ['ktitle', 'kwhere', 'knotes', 'dosplit', 'k', 'n']) {
  $(id).addEventListener('input', () => {
    showSplit();
    if ($('kit').children.length) say($('kitstatus'), 'Changed: make the kit again.');
    clearPackets();
  });
}

function link(name, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  urls.push(url);
  return el('a', { href: url, download: name, textContent: name });
}

// A QR code as an SVG element: one path of dark modules, with the 4-module quiet zone.
function qrSvg(text) {
  const q = qrcode(0, 'M');
  q.addData(text, 'Byte');
  q.make();
  const n = q.getModuleCount();
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c + 4} ${r + 4}h1v1h-1z`;
  const make = (tag, attrs, ...kids) => {
    const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    e.append(...kids);
    return e;
  };
  return make('svg', { viewBox: `0 0 ${n + 8} ${n + 8}`, class: 'qr', 'shape-rendering': 'crispEdges', role: 'img', 'aria-label': `QR code: ${text}` },
    make('rect', { width: n + 8, height: n + 8, fill: '#fff' }), make('path', { d, fill: '#000' }));
}

const lines = (text) => el('p', { className: 'lines', textContent: text });
function places(kit) {
  return [
    el('h3', { textContent: 'Where the encrypted files are' }),
    kit.where ? lines(kit.where) : el('table', {}, ...Array.from({ length: 3 }, () => el('tr', {}, el('td')))),
    ...(kit.notes ? [el('h3', { textContent: 'Notes' }), lines(kit.notes)] : []),
  ];
}
const meta = () => el('p', { className: 'meta', textContent: `Made ${new Date().toISOString().slice(0, 10)} with web-crypto-tools, release ${RELEASE}.` });

// The page that is the same in every packet.
function howPage(kit, extra = []) {
  const doc = el('div', { className: 'kitdoc how' },
    el('div', { className: 'khead' },
      el('div', {}, el('h2', { textContent: `How to recover: ${kit.title}` }), ...extra),
      el('figure', {}, qrSvg(RECOVER), el('figcaption', { textContent: 'The recovery page' }))));
  for (const s of recoverySteps(kit, FROZEN)) {
    doc.append(el('h3', { textContent: s.title }),
      ...s.paras.map((p) => (typeof p === 'string' ? el('p', { textContent: p }) : el('pre', { textContent: p.code }))));
  }
  return doc;
}

function packet(title, note, links, pages) {
  const print = el('button', { type: 'button', className: 'secondary', textContent: 'Print this packet' });
  const box = el('section', { className: 'packet' },
    el('h3', { textContent: title }),
    el('p', { className: 'note', textContent: note }),
    el('div', { className: 'row' }, print, ...links), ...pages);
  print.addEventListener('click', () => {
    document.body.classList.add('one');
    box.classList.add('this');
    window.print();
  });
  return box;
}
window.addEventListener('afterprint', () => {
  document.body.classList.remove('one');
  for (const p of document.querySelectorAll('.packet.this')) p.classList.remove('this');
});

function ownerPacket(kit, set) {
  const [k] = kit.keys;
  const first = el('div', { className: 'kitdoc' },
    el('h2', { textContent: `Recovery kit: ${kit.title}` }), meta(),
    el('p', { textContent: `There is no secret in this kit, so it can be kept with the encrypted files. ${kit.shares
      ? `The secret is split: ${kit.shares.n} other people or places each have a packet with one share, and any ${kit.shares.k} of those recover it.`
      : 'The secret is written down separately. Keep the two apart: together they open the files.'}` }),
    ...(isDirect(kit) ? [
      el('h3', { textContent: 'Passphrase' }),
      el('p', {}, 'Name: ', el('strong', { textContent: k.id }), ' (which words to look for; not needed to decrypt)'),
      el('p', { textContent: `Secret: ${MODE_NAMES[k.mode]} (BIP-39 words)` }),
    ] : [
      el('h3', { textContent: 'Key' }),
      el('p', {}, 'Identifier: ', el('strong', { textContent: k.id })),
      el('p', { textContent: `Secret: ${MODE_NAMES[k.mode]}` }),
      el('p', { textContent: 'Key fingerprint (shows that the recovered key is the right one):' }),
      el('p', { className: 'kfp', textContent: k.fingerprint }),
    ]));
  if (set) {
    first.append(el('h3', { textContent: `Shares: set ${kit.shares.set}, any ${kit.shares.k} of ${kit.shares.n}` }),
      el('p', { textContent: 'Fill in by hand as you give them out:' }),
      el('table', {}, el('tr', {}, ...['Share', 'Held by', 'Where'].map((t) => el('th', { textContent: t }))),
        ...set.shares.map((s) => el('tr', {}, el('td', { textContent: pad3(s.number) }), el('td'), el('td')))));
  }
  first.append(...places(kit));
  const pages = [first, howPage(kit)];
  const links = [];
  if (set) {
    const report = checkReport(set);
    pages.push(el('div', { className: 'kitdoc' }, el('pre', { className: 'report', textContent: report })));
    links.push(link('recovery-check.txt', report, 'text/plain'));
  }
  return packet(set ? 'Your packet' : 'Your recovery kit', set ? 'For you. It has no share in it.' : 'It has no secret on it.', links, pages);
}

function holderPacket(kit, share) {
  const { k, n } = kit.shares;
  const text = sheetWithNote(share);
  return packet(`Packet for share ${pad3(share.number)}`, 'For one person or place. Don\'t keep it with another share.',
    [link(`share-${pad3(share.number)}.txt`, text, 'text/plain'), link(fileName(share), share.data, 'application/octet-stream')],
    [
      el('div', { className: 'kitdoc' },
        el('h2', { textContent: `Share ${pad3(share.number)}: ${kit.title}` }),
        el('p', { textContent: `This is one of ${n} shares of a secret. Any ${k} of them recover it; this one alone reveals nothing. Keep it private, and away from the other shares. The next page says how to recover.` }),
        el('pre', { className: 'sheet', textContent: text })),
      howPage(kit, places(kit)),
    ]);
}

$('make').addEventListener('click', () => busy($('make'), $('kitstatus'), async () => {
  const node = $('kitstatus');
  clearPackets();
  const split = $('dosplit').checked;
  if (!split && !copyMatches()) {
    $('again').focus();
    throw new Error('First check your written copy (step 2): without shares, it is the only copy of the secret.');
  }
  const k = Number($('k').value);
  const n = Number($('n').value);
  const title = $('ktitle').value.trim();
  let replaced = null;
  if (split) {
    if (made && made.k === k && made.n === n) made.set = relabel(made.set, title);
    else {
      const set = makeSet(key.secret, key.mode, k, n, { label: title, identifiers: [key.id], fingerprint: key.fingerprint ?? null });
      replaced = made?.set.shares[0].setId;
      made = { set, k, n };
    }
  }
  const set = split ? made.set : null;
  const kit = makeKit({
    title, keys: [key], where: $('kwhere').value, notes: $('knotes').value,
    ...(split ? { set: set.shares[0].setId, k, n } : {}),
  });
  // The holders' packets come first, each two pages, and the owner's, of any length, last: printed
  // on both sides, no sheet of paper then holds parts of two packets.
  $('kit').append(...(split ? set.shares.map((s) => holderPacket(kit, s)) : []), ownerPacket(kit, set));
  $('print').disabled = false;
  if (split) {
    unprinted = true;
    $('printwarn').textContent = 'Print now: these exact shares can\'t be made again after you leave this page. '
      + 'Splitting again gives new shares that don\'t mix with these, and these keep working. '
      + 'Don\'t save everything as one PDF: that file would hold the whole secret.';
    $('printwarn').hidden = false;
  }
  say(node, split
    ? `✓ ${n + 1} packets below: ${n} to give out, and the last one for you. ${set.check.all
      ? `All ${set.check.total} combinations of ${k} shares were tried, and each recovers the secret.`
      : `Every combination of ${k} shares recovers the secret; your packet has the proof.`}${replaced
      ? ` This is a new set: destroy anything you printed from set ${replaced}.` : ''}`
    : '✓ The kit is below.');
}));

$('print').addEventListener('click', () => { window.print(); unprinted = false; });
window.addEventListener('beforeunload', (e) => { if (unprinted) e.preventDefault(); });

// ---- Clear all, and start -------------------------------------------------------------------

$('clear').addEventListener('click', () => {
  if (unprinted && !confirm('The shares haven\'t been printed. Clear them anyway?')) return;
  for (const id of ['ident', 'ktitle', 'kwhere', 'knotes']) $(id).value = '';
  $('k').value = DEFAULT_K;
  $('n').value = DEFAULT_N;
  $('dosplit').checked = true;
  showSplit();
  form.set('');
  say(status, 'Cleared.');
});

form.show();
showSplit();
footer();
