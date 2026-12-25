// Secret sharing compatible with gfshare (spec/shares.md), as python/src/wct/shares.py.
// Shamir per byte in GF(2^8) with polynomial 0x11d, the secret as the constant term; share x
// holds f(x). Share sheets add a set ID, threshold, check value and key fingerprint, outside
// the share bytes.
import { sha256 } from '@noble/hashes/sha2.js';
import { passwordFor, canonicalWords, canonicalPassphrase, InputError } from './derive.js';

const EXP = new Uint8Array(510);
const LOG = new Uint8Array(256);
for (let i = 0, v = 1; i < 255; i++) {
  EXP[i] = v; LOG[v] = i;
  v <<= 1;
  if (v & 0x100) v ^= 0x11d;
}
for (let i = 255; i < 510; i++) EXP[i] = EXP[i - 255];

export const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
export const gfDiv = (a, b) => {
  if (b === 0) throw new RangeError('division by zero');
  return a === 0 ? 0 : EXP[(LOG[a] - LOG[b] + 255) % 255];
};

export const BLOCK = 64;
export const DEFAULT_K = 3;
export const DEFAULT_N = 5;
// direct: BIP-39 words used as an age passphrase as they are, with no key derived from them.
export const STEMS = { words: 'words.txt', passphrase: 'passphrase.txt', direct: 'words.txt' };
export const MODE_NAMES = { words: 'BIP-39 words', passphrase: 'passphrase', direct: 'age passphrase' };

export class ShareError extends Error {}

const enc = new TextEncoder();
const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => Uint8Array.from(h.match(/../g) ?? [], (b) => parseInt(b, 16));
const pad3 = (x) => String(x).padStart(3, '0');
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// ---- the secret file (section 2) ----

export function secretFile(password) {
  const s = enc.encode(password);
  if (!s.length || password.includes('\n') || password.endsWith(' ')) {
    throw new ShareError('the secret must be one line, not ending in a space');
  }
  const pad = (BLOCK - ((s.length + 1) % BLOCK)) % BLOCK;
  const f = new Uint8Array(s.length + pad + 1).fill(0x20);
  f.set(s);
  f[f.length - 1] = 0x0a;
  return f;
}

export function readSecretFile(data) {
  let end = data.length;
  if (end && data[end - 1] === 0x0a) end--;
  while (end && data[end - 1] === 0x20) end--;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(0, end));
  } catch {
    throw new ShareError('the combined secret is not text: wrong or mixed shares');
  }
}

// ---- splitting and combining (sections 3 and 6) ----

const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/** n distinct share numbers in 1..255, uniformly at random, ascending. */
export function randomShareNumbers(n) {
  const chosen = new Set();
  while (chosen.size < n) {
    for (const b of randomBytes(64)) if (b !== 0 && chosen.size < n) chosen.add(b);
  }
  return [...chosen].sort((a, b) => a - b);
}

/** Share bytes for each x. coefficients[j-1] holds, per byte, the coefficient of x^j. */
export function split(data, k, xs, coefficients = null) {
  if (!(k >= 2 && k <= xs.length && xs.length <= 255)) throw new ShareError('need 2 ≤ threshold ≤ shares ≤ 255');
  if (new Set(xs).size !== xs.length || !xs.every((x) => Number.isInteger(x) && x >= 1 && x <= 255)) {
    throw new ShareError('share numbers must be distinct, from 1 to 255');
  }
  coefficients ??= Array.from({ length: k - 1 }, () => randomBytes(data.length));
  if (coefficients.length !== k - 1 || coefficients.some((c) => c.length !== data.length)) {
    throw new ShareError('need k − 1 coefficient arrays as long as the secret');
  }
  const polys = [data, ...coefficients];
  const out = new Map();
  for (const x of xs) {
    const y = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      let acc = 0;
      for (let j = polys.length - 1; j >= 0; j--) acc = gfMul(acc, x) ^ polys[j][i];
      y[i] = acc;
    }
    out.set(x, y);
  }
  return out;
}

/** Lagrange interpolation at 0, per byte, over every share given: Map(x → bytes). */
export function combine(shares) {
  if (shares.size < 2) throw new ShareError('need at least 2 shares');
  const lengths = new Set([...shares.values()].map((v) => v.length));
  if (lengths.size !== 1) throw new ShareError('shares differ in length: they are not from the same split');
  const out = new Uint8Array([...lengths][0]);
  for (const [xi, yi] of shares) {
    let li = 1;
    for (const xj of shares.keys()) if (xj !== xi) li = gfMul(li, gfDiv(xj, xj ^ xi));
    for (let i = 0; i < yi.length; i++) out[i] ^= gfMul(yi[i], li);
  }
  return out;
}

// ---- share sheets (section 5) ----

export function checkValue(x, data) {
  const buf = new Uint8Array(data.length + 1);
  buf[0] = x;
  buf.set(data, 1);
  const h = hex(sha256(buf)).slice(0, 8);
  return `${h.slice(0, 4)}-${h.slice(4)}`;
}

export function newSetId() {
  const h = hex(randomBytes(4));
  return `${h.slice(0, 4)}-${h.slice(4)}`;
}

/** A share: { number, data, threshold, count, setId, label, mode, identifiers, fingerprint, check, source } */
export function makeShare(fields) {
  return {
    threshold: null, count: null, setId: null, label: '', mode: null, identifiers: [],
    fingerprint: null, check: null, source: '', ...fields,
  };
}

export const shareName = (s) => `share ${pad3(s.number)}${s.source ? ` (${s.source})` : ''}`;

const W = 18;
const field = (name, value) => `${`${name}:`.padEnd(W)}${value}`;

export function formatSheet(s) {
  const lines = [`--- BEGIN GFSHARE SHARE ${fileName(s)} ---`,
    `Share ${pad3(s.number)} · any ${s.threshold} of ${s.count}`, field('Set', s.setId)];
  if (s.label) lines.push(field('Label', s.label));
  lines.push(field('Secret', MODE_NAMES[s.mode ?? 'words']));
  for (const id of s.identifiers) lines.push(field('Identifier', id));
  if (s.fingerprint) lines.push(field('Key fingerprint', s.fingerprint));
  lines.push('Data:');
  const groups = hex(s.data).match(/.{1,4}/g);
  for (let i = 0; i < groups.length; i += 8) lines.push(`  ${groups.slice(i, i + 8).join(' ')}`);
  lines.push(field('Check', checkValue(s.number, s.data)));
  lines.push(`--- END GFSHARE SHARE ${fileName(s)} ---`);
  return `${lines.join('\n')}\n`;
}

export const PAGE = 'derby-riveter7153.github.io/web-crypto-tools';

// Instructions printed under a sheet: recover with stock tools (xxd, shasum, gfcombine), with
// this sheet's own file name, share number (as an octal byte) and expected check value.
// Combining stops reading a sheet at its Check line, so the note can be pasted along with it.
// Must match recovery_note in python/src/wct/shares.py (tested against vectors/shares.json).
export function recoveryNote(s) {
  const stem = STEMS[s.mode ?? 'words'];
  const f = fileName(s);
  const k = s.threshold;
  const more = k - 1;
  const what = s.mode === 'passphrase' ? 'the passphrase' : 'the BIP-39 words';
  const ident = s.identifiers.length ? 'an identifier above' : 'its identifier';
  const last = s.mode === 'direct' ? [
    '5. The words open the files as they are. For a file ending .age, run',
    '     age -d -o FILE FILE.age',
    '   and type them when it asks: lowercase, in full, one space between.',
    '   The recovery kit says how to open backup archives. The web page',
    '   takes these sheets, and gives the words:',
    `   ${PAGE}/recover.html`,
  ] : [
    `5. Make the key from the secret and ${ident}, with`,
    '   `wct key` or the web page:',
    `   ${PAGE}/recover.html`,
    ...(s.fingerprint ? [`   Its fingerprint must be ${s.fingerprint}.`] : []),
  ];
  const lines = [
    'Recovering with gfshare instead of the web page',
    '(gfcombine: on Debian/Ubuntu, apt install gfshare; xxd and shasum come',
    'with macOS)',
    '',
    'Each sheet becomes the gfshare file named on its BEGIN line; for',
    `this sheet, ${f}.`,
    '',
    '1. Type in this sheet. In Terminal, in a new empty folder, run',
    `     xxd -r -p > ${f}`,
    "   then type the Data lines (spaces and line breaks don't matter),",
    '   press Return, then Ctrl-D.',
    `2. Check the typing. This must print ${checkValue(s.number, s.data).replace('-', '')} (the Check line,`,
    '   without the dash):',
    `     (printf '\\${s.number.toString(8).padStart(3, '0')}'; cat ${f}) | shasum -a 256 | cut -c1-8`,
    "   If it doesn't, go back to step 1.",
    `3. Do steps 1 and 2 for ${more} more sheet${more > 1 ? 's' : ''}, any ${k} in all, in the`,
    '   same folder, using the commands printed on each. Then run',
    `     gfcombine -o ${stem} ${stem}.*`,
    `4. The first line of ${stem} is the secret (${what}); the`,
    '   spaces after it are padding.',
    ...last,
    '',
    ...(s.fingerprint
      ? ['gfcombine checks nothing itself: step 2 and the fingerprint are the', 'checks.']
      : ['gfcombine checks nothing itself: step 2 is the check.']),
  ];
  return `${lines.join('\n')}\n`;
}

/** The gfshare file name for a share: words.txt.017. */
export const fileName = (s) => `${STEMS[s.mode ?? 'words']}.${pad3(s.number)}`;

// A sheet as printed or saved: the sheet, then how to recover with stock tools.
export const sheetWithNote = (s) => `${formatSheet(s)}\n${recoveryNote(s)}`;

const BEGIN = /^-+\s*begin\s+gfshare\s+share\s+(\S+)\s*-*$/i;
const END = /^-+\s*end\s+gfshare\s+share\b.*$/i;
const HEAD = /^\s*share\s+(\d{1,3})\s*(?:·|-|:)?\s*any\s+(\d+)\s+of\s+(\d+)\s*$/i;
const FIELD = /^\s*([a-z][a-z ]*?)\s*:\s*(.*?)\s*$/i;
const HEX8 = /^([0-9a-f]{4})-?([0-9a-f]{4})$/;
const FP = /^([02-9ac-hj-np-z]{4})-?([02-9ac-hj-np-z]{4})$/; // Bech32 characters
const HEXLINE = /^[0-9a-f\s]+$/i;

function norm8(value, what, where) {
  const m = HEX8.exec(value.trim().toLowerCase());
  if (!m) throw new ShareError(`${where}: ${what} should be 8 hex digits, got "${value}"`);
  return `${m[1]}-${m[2]}`;
}

/** Every share sheet in a text (typed, pasted or saved). */
export function parseSheets(text, source = '') {
  const shares = [];
  let cur = null;
  let inData = false;
  let digits = [];
  let begin = null; // file name on the BEGIN line before the current sheet

  const finish = () => {
    if (!cur) return;
    const where = shareName(cur);
    const h = digits.join('');
    if (!h || h.length % 2 || /[^0-9a-f]/.test(h)) throw new ShareError(`${where}: Data is not whole bytes of hex`);
    cur.data = fromHex(h);
    if (cur.check === null) throw new ShareError(`${where}: no Check line`);
    if (begin !== null && begin !== fileName(cur)) {
      throw new ShareError(`${where}: the BEGIN line names ${begin}, but the sheet is ${fileName(cur)}`);
    }
    shares.push(cur);
    cur = null;
    begin = null;
  };

  for (const raw of text.split(/\r?\n|\r/)) {
    const line = raw.trim();
    if (!line) continue;
    const b = BEGIN.exec(line);
    if (b) {
      if (cur) finish(); // a sheet cut short: no Check line
      begin = b[1].toLowerCase();
      continue;
    }
    if (END.test(line)) continue;
    const m = HEAD.exec(line);
    if (m) {
      finish();
      inData = false;
      digits = [];
      const [num, k, n] = m.slice(1).map(Number);
      cur = makeShare({ number: num, data: new Uint8Array(), threshold: k, count: n, source });
      if (!(num >= 1 && num <= 255 && k >= 2 && k <= n && n <= 255)) {
        throw new ShareError(`${shareName(cur)}: bad share number or "any ${k} of ${n}"`);
      }
      continue;
    }
    if (!cur) continue; // text around the sheets
    const f = FIELD.exec(line);
    if (f && !(inData && HEXLINE.test(line))) {
      const key = f[1].toLowerCase();
      const value = f[2];
      inData = false;
      const where = shareName(cur);
      if (key === 'set') cur.setId = norm8(value, 'Set', where);
      else if (key === 'label') cur.label = value;
      else if (key === 'secret') {
        const mode = Object.keys(MODE_NAMES).find((k) => MODE_NAMES[k].toLowerCase() === value.toLowerCase());
        if (!mode) throw new ShareError(`${where}: Secret should be "${MODE_NAMES.words}", "${MODE_NAMES.passphrase}" or "${MODE_NAMES.direct}"`);
        cur.mode = mode;
      } else if (key === 'identifier') cur.identifiers.push(value);
      else if (key === 'key fingerprint') {
        const fm = FP.exec(value.trim().toLowerCase());
        if (!fm) throw new ShareError(`${where}: Key fingerprint should be 8 characters like q8x2-kf7m, got "${value}"`);
        cur.fingerprint = `${fm[1]}-${fm[2]}`;
      } else if (key === 'data') {
        inData = true;
        digits.push(value.toLowerCase().replace(/\s/g, ''));
      } else if (key === 'check') { // the last line of a sheet
        cur.check = norm8(value, 'Check', where);
        finish();
      } else throw new ShareError(`${where}: unknown field "${f[1]}"`);
      continue;
    }
    if (inData) {
      digits.push(line.toLowerCase().replace(/\s/g, ''));
      continue;
    }
    throw new ShareError(`${shareName(cur)}: can't read line "${line}"`);
  }
  finish();
  return shares;
}

/** A file: share sheet(s) as text, or a gfshare file (raw bytes, number in the name's last 3 chars). */
export function readShareFile(name, bytes) {
  let text = null;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { /* binary */ }
  if (text !== null && text.split(/\r?\n|\r/).some((l) => HEAD.test(l.trim()))) return parseSheets(text, name);
  const m = /(\d{3})$/.exec(name);
  if (!m || +m[1] < 1 || +m[1] > 255) {
    throw new ShareError(`${name}: not a share sheet, and the name doesn't end in a share number (.001 to .255) as gfshare files do`);
  }
  return [makeShare({ number: +m[1], data: new Uint8Array(bytes), source: name })];
}

// ---- recovery (section 6) ----

function consistent(shares, attr, what) {
  const values = new Set(shares.map((s) => s[attr]).filter((v) => v !== null && v !== undefined));
  if (values.size > 1) throw new ShareError(`the shares disagree on ${what}: ${[...values].sort().join(', ')}`);
  return values.size ? [...values][0] : null;
}

/** Steps 2–4. Returns { k, mode } as far as the sheets say. */
export function checkShares(shares) {
  if (!shares.length) throw new ShareError('no shares given');
  for (const s of shares) {
    if (s.check !== null && s.check !== checkValue(s.number, s.data)) {
      throw new ShareError(`${shareName(s)}: the check value doesn't match: a typo in its Data or Check, or the wrong share number`);
    }
  }
  const nums = shares.map((s) => s.number);
  const dup = [...new Set(nums.filter((n, i) => nums.indexOf(n) !== i))].sort((a, b) => a - b);
  if (dup.length) {
    const identical = dup.every((d) => {
      const ds = shares.filter((s) => s.number === d);
      return ds.every((s) => same(s.data, ds[0].data));
    });
    throw new ShareError(identical ? `share ${dup.map(pad3).join(', ')} given twice`
      : `two different shares numbered ${dup.map(pad3).join(', ')}`);
  }
  consistent(shares, 'setId', 'the set');
  if (new Set(shares.map((s) => s.data.length)).size > 1) {
    throw new ShareError('the shares differ in length: they are not from the same split');
  }
  const k = consistent(shares, 'threshold', 'the threshold');
  consistent(shares, 'count', 'the share count');
  const mode = consistent(shares, 'mode', 'the kind of secret');
  consistent(shares, 'fingerprint', 'the key fingerprint');
  if (k !== null && shares.length < k) {
    throw new ShareError(`${shares.length} shares; this set needs ${k}: ${k - shares.length} more`);
  }
  if (shares.length < 2) throw new ShareError('need at least 2 shares');
  return { k, mode };
}

/** Step 6, the cheap check. Returns { secret, mode }. */
export function decodeSecret(data, mode) {
  const secret = readSecretFile(data);
  if (mode !== 'passphrase') {
    try { return { secret: canonicalWords(secret), mode: mode ?? 'words' }; } catch (e) {
      if (!(e instanceof InputError)) throw e;
      if (mode !== null) throw new ShareError("the combined secret isn't BIP-39 words: wrong or mixed shares");
    }
  }
  try { return { secret: canonicalPassphrase(secret), mode: 'passphrase' }; } catch (e) {
    if (!(e instanceof InputError)) throw e;
    throw new ShareError('the combined secret is too short to be a passphrase: wrong or mixed shares');
  }
}

function* subsets(items, k, limit = 2000) {
  const idx = Array.from({ length: k }, (_, i) => i);
  for (let n = 0; n < limit; n++) {
    yield idx.map((i) => items[i]);
    let i = k - 1;
    while (i >= 0 && idx[i] === items.length - k + i) i--;
    if (i < 0) return;
    idx[i]++;
    for (let j = i + 1; j < k; j++) idx[j] = idx[j - 1] + 1;
  }
}

/**
 * Combine and check. fingerprintOf(secret, mode, identifier) → Promise<fingerprint> is the
 * end-to-end check (one key derivation); without it only the cheap checks run.
 * Returns { secret, mode, used, threshold, identifiers, fingerprint, notes }.
 */
export async function recover(shares, fingerprintOf = null) {
  const notes = [];
  const mistyped = shares.filter((s) => s.check !== null && s.check !== checkValue(s.number, s.data));
  const kSheets = shares.find((s) => s.threshold)?.threshold ?? null;
  if (mistyped.length && kSheets && shares.length - mistyped.length >= kSheets) {
    shares = shares.filter((s) => !mistyped.includes(s));
    notes.push(`check value doesn't match (a typo?), not used: ${mistyped.map(shareName).join(', ')}`);
  }
  const { k, mode } = checkShares(shares);
  const expected = shares.find((s) => s.fingerprint)?.fingerprint ?? null;
  const identifiers = shares.find((s) => s.identifiers.length)?.identifiers ?? [];
  const canVerify = Boolean(expected && identifiers.length && fingerprintOf);

  const groups = k === null ? [shares] : [...subsets(shares, k)];
  const byValue = new Map(); // hex of the combined file → subsets giving it
  for (const g of groups) {
    const v = hex(combine(new Map(g.map((s) => [s.number, s.data]))));
    if (!byValue.has(v)) byValue.set(v, []);
    byValue.get(v).push(g);
  }
  const candidates = [];
  for (const [v, subs] of [...byValue].sort((a, b) => b[1].length - a[1].length)) {
    try { candidates.push({ ...decodeSecret(fromHex(v), mode), subs }); } catch (e) {
      if (!(e instanceof ShareError)) throw e;
    }
  }
  let chosen = null;
  if (canVerify) {
    for (const c of candidates.slice(0, 8)) { // one key derivation each
      if ((await fingerprintOf(c.secret, c.mode, identifiers[0])) === expected) {
        chosen = c;
        notes.push(`key fingerprint ${expected} matches the sheets`);
        break;
      }
    }
  } else if (candidates.length && (candidates.length === 1 || candidates[0].subs.length > candidates[1].subs.length)) {
    chosen = candidates[0];
    if (!expected && mode !== 'direct') notes.push('no key fingerprint on the shares: compare the key with your records');
  }
  if (chosen) {
    const good = new Set(chosen.subs.flat().map((s) => s.number));
    const bad = shares.filter((s) => !good.has(s.number));
    if (bad.length) notes.push(`inconsistent with the others, not used: ${bad.map(shareName).join(', ')}`);
    return {
      secret: chosen.secret, mode: chosen.mode, used: chosen.subs[0].map((s) => s.number).sort((a, b) => a - b),
      threshold: k, identifiers, fingerprint: expected, notes,
    };
  }
  if (byValue.size === 1) {
    if (canVerify && candidates.length) {
      throw new ShareError("the shares combine, but the key fingerprint doesn't match the sheets: a wrong share, or a share from another set");
    }
    throw new ShareError("the shares don't combine to a valid secret: a wrong share, too few shares, or shares from different splits");
  }
  throw new ShareError(`the shares are inconsistent, and no subset of them gives ${canVerify ? 'the key on the sheets' : 'a secret that can be trusted'}; with exactly the threshold, a bad share can't be identified`);
}

// ---- the recovery check (section 3.1) ----

export const LIST_LIMIT = 1000; // most combinations tried and listed one by one

function binomial(n, k) {
  let c = 1n;
  for (let i = 1n; i <= BigInt(k); i++) c = (c * (BigInt(n) - BigInt(k) + i)) / i;
  return c;
}

/**
 * Check that every combination of k of these shares gives back `file`, the secret file.
 * Up to LIST_LIMIT combinations, each one is tried. Beyond that, the first k - 1 shares are
 * combined with each other share: if all of those give the secret, every share is on the one
 * polynomial that the k - 1 shares and the secret fix, so every combination gives it.
 * Returns { total (BigInt), tried: [[share numbers]], all }; throws if any combination fails.
 */
export function checkCombinations(shares, k, file) {
  const total = binomial(shares.length, k);
  const all = total <= BigInt(LIST_LIMIT);
  const groups = all ? subsets(shares, k, LIST_LIMIT)
    : shares.slice(k - 1).map((s) => [...shares.slice(0, k - 1), s]);
  const tried = [];
  for (const g of groups) {
    const numbers = g.map((s) => s.number);
    if (!same(combine(new Map(g.map((s) => [s.number, s.data]))), file)) {
      throw new ShareError(`shares ${numbers.map(pad3).join(',')} do NOT recover the secret: don't use this set, split again`);
    }
    tried.push(numbers);
  }
  return { total, tried, all };
}

/** The recovery check as text. Must match check_report in python/src/wct/shares.py. */
export function checkReport({ shares, check }) {
  const s = shares[0];
  const total = check.total.toLocaleString('en-US');
  const lines = [`Recovery check: set ${s.setId}, any ${s.threshold} of ${s.count}`];
  if (s.label) lines.push(`Label: ${s.label}`);
  if (s.fingerprint) lines.push(`Key fingerprint: ${s.fingerprint}`);
  lines.push('', 'Shares combined from the finished sheets and compared with the secret:', '');
  for (const g of check.tried) lines.push(`${g.map(pad3).join(',')}: Recovered OK`);
  lines.push('', check.all
    ? (check.total === 1n ? 'The only combination recovers the secret.' : `All ${total} combinations recover the secret.`)
    : `All ${total} combinations recover the secret. That is too many to list: the\n${check.tried.length} above prove the rest (spec/shares.md section 3.1).`);
  lines.push('There is no secret and no share data on this page.');
  return `${lines.join('\n')}\n`;
}

// ---- making a set (section 3) ----

export function makeSet(secret, mode, k = DEFAULT_K, n = DEFAULT_N, {
  xs = null, label = '', identifiers = [], fingerprint = null, setId = null, coefficients = null,
} = {}) {
  const data = secretFile(passwordFor(secret, mode === 'direct' ? 'words' : mode));
  if (!(Number.isInteger(k) && Number.isInteger(n) && k >= 2 && k <= n && n <= 255)) {
    throw new ShareError('need 2 ≤ threshold ≤ shares ≤ 255');
  }
  xs ??= randomShareNumbers(n);
  if (xs.length !== n) throw new ShareError('need one share number per share');
  const raw = split(data, k, xs, coefficients);
  const sid = setId ?? newSetId();
  const shares = xs.map((x) => makeShare({
    number: x, data: raw.get(x), threshold: k, count: n, setId: sid, label, mode,
    identifiers: [...identifiers], fingerprint,
  }));
  // Checked from the sheets' own text, as someone combining them would read it.
  const check = checkCombinations(shares.flatMap((s) => parseSheets(sheetWithNote(s))), k, data);
  return { file: data, shares, check };
}

/** The same shares (set ID, numbers and data) with another label, checked again. */
export function relabel(set, label) {
  const shares = set.shares.map((s) => ({ ...s, label }));
  const check = checkCombinations(shares.flatMap((s) => parseSheets(sheetWithNote(s))), shares[0].threshold, set.file);
  return { file: set.file, shares, check };
}

/**
 * How far the shares given so far go, for a live message: { message, enough, bad }.
 * Never throws: a sheet half typed is just not counted yet.
 */
export function progress(text, files = []) {
  const shares = [];
  const problems = [];
  // Each sheet on its own, so one that is unfinished or mistyped doesn't hide the others.
  for (const part of text.split(/^(?=\s*share\s+\d{1,3}\s*(?:·|-|:)?\s*any\s)/im)) {
    try { shares.push(...parseSheets(part)); } catch (e) { problems.push(e.message); }
  }
  for (const f of files) {
    try { shares.push(...readShareFile(f.name, f.bytes)); } catch (e) { problems.push(e.message); }
  }
  const good = shares.filter((s) => s.check === null || s.check === checkValue(s.number, s.data));
  for (const s of shares) if (!good.includes(s)) problems.push(`${shareName(s)}: the check value doesn't match, so look for a typo`);
  const sets = new Set(good.map((s) => s.setId).filter(Boolean));
  if (sets.size > 1) problems.push(`these are from different sets: ${[...sets].join(', ')}`);
  const numbers = [...new Set(good.map((s) => s.number))].sort((a, b) => a - b);
  const k = good.find((s) => s.threshold)?.threshold ?? null;
  const enough = sets.size <= 1 && numbers.length >= (k ?? 2);
  let message = '';
  if (numbers.length) {
    const more = k === null ? 0 : k - numbers.length;
    message = `${enough ? '✓ ' : ''}${numbers.length}${k === null ? '' : ` of ${k}`} shares (${numbers.map(pad3).join(', ')})`
      + (more > 0 ? `: ${more} more needed` : '');
  }
  return { message: [message, ...problems].filter(Boolean).join(' · '), enough, bad: problems.length > 0 };
}

export { hex as toHex, fromHex };
