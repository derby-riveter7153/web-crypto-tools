// The recovery kit: its contents, checked, and how to recover, as text. create.html prints it
// (create-app.js), and `wct kit` prints the same (python/src/wct/kit.py, tested to match
// through vectors/kit.json). It holds no secret and no public key: only what a recovery needs.
import { canonicalIdentifier, IdentifierError } from './derive.js';

export const PAGE = 'https://derby-riveter7153.github.io/web-crypto-tools/';
export const RECOVER = `${PAGE}recover.html`;
export const REPO = 'https://github.com/derby-riveter7153/web-crypto-tools';
// direct: BIP-39 words used as an age passphrase as they are; its id is only a name for them.
export const MODE_NAMES = { words: 'BIP-39 words', passphrase: 'passphrase', direct: 'age passphrase' };

export class KitError extends Error {}

const FP = /^[02-9ac-hj-np-z]{4}-[02-9ac-hj-np-z]{4}$/; // Bech32 characters
const SET = /^([0-9a-f]{4})-?([0-9a-f]{4})$/;
const tidy = (s) => String(s ?? '').replace(/\r\n?/g, '\n').trim();

/**
 * The kit's contents, checked and completed: { title, keys: [{ id, mode, fingerprint }] (or one
 * passphrase, { id, mode: 'direct' }: age puts no other key beside it),
 * shares: { set, k, n } or null, where, notes }.
 * input: { title, keys: [{ id, mode, fingerprint }], set, k, n, where, notes }.
 */
export function makeKit(input) {
  const given = input.keys ?? [];
  const keys = given.map((k, i) => {
    const where = given.length > 1 ? `Key ${i + 1}: ` : '';
    let id;
    try {
      id = canonicalIdentifier(k.id ?? '');
    } catch (e) {
      if (!(e instanceof IdentifierError)) throw e;
      throw new KitError(`${where}${e.message[0].toUpperCase()}${e.message.slice(1)}.`);
    }
    if (!id) throw new KitError(`${where}an identifier is needed.`);
    if (!Object.hasOwn(MODE_NAMES, k.mode)) throw new KitError(`${where}choose BIP-39 words or passphrase.`);
    if (k.mode === 'direct') return { id, mode: k.mode };
    if (!FP.test(k.fingerprint ?? '')) throw new KitError(`${where}a key fingerprint is 8 characters, like wcnt-6rra.`);
    return { id, mode: k.mode, fingerprint: k.fingerprint };
  });
  if (!keys.length) throw new KitError('Add at least one key.');
  if (keys.length > 1 && keys.some((k) => k.mode === 'direct')) throw new KitError('An age passphrase can\'t be combined with other keys.');
  let shares = null;
  if (input.set || input.k || input.n) {
    const m = SET.exec(String(input.set ?? '').trim().toLowerCase());
    if (!m) throw new KitError('The set ID is 8 hex digits, as on the share sheets (like 909c-d4dc).');
    const k = Number(input.k);
    const n = Number(input.n);
    if (!(Number.isInteger(k) && Number.isInteger(n) && k >= 2 && k <= n && n <= 255)) {
      throw new KitError('Shares: any k of n, with 2 ≤ k ≤ n ≤ 255.');
    }
    shares = { set: `${m[1]}-${m[2]}`, k, n };
  }
  return { title: tidy(input.title) || 'Backups', keys, shares, where: tidy(input.where), notes: tidy(input.notes) };
}

/** Whether the files open with the words themselves, and no key. */
export const isDirect = (kit) => kit.keys[0].mode === 'direct';

/** What a recovery needs, in one sentence. */
export function needs(kit) {
  if (isDirect(kit)) {
    const what = `the BIP-39 words kept as “${kit.keys[0].id}”`;
    return kit.shares ? `any ${kit.shares.k} of the ${kit.shares.n} share sheets of set ${kit.shares.set} (or ${what})`
      : `${what}, which are not in this kit`;
  }
  const kinds = [...new Set(kit.keys.map((k) => MODE_NAMES[k.mode]))].join(' or ');
  return kit.shares
    ? `any ${kit.shares.k} of the ${kit.shares.n} share sheets of set ${kit.shares.set} (or the secret itself: ${kinds})`
    : `the secret (${kinds}), which is kept apart from this kit`;
}

// The archive commands: the same for a key and for a passphrase, but for age's option.
const archives = (opt) => [
  'A backup archive, ending .backup.tar, is a tar file with an encrypted tar file inside. Take the newest one ending -base.backup.tar, and the newest delta of that base: its name starts the same way, with -delta- and a time in place of -base. There may be no delta. In a new, empty folder:',
  { code: `tar -xOf BASE.backup.tar payload.tar.age | age -d${opt} | tar -x\nshasum -a 256 -c SHA256SUMS\ntar -xOf DELTA.backup.tar payload.tar.age | age -d${opt} | tar -x\nshasum -a 256 -c SHA256SUMS` },
];

function directSteps(kit, copy) {
  return [{
    title: '1. Get the words',
    paras: [
      `You need ${needs(kit)}.`,
      ...(kit.shares ? [
        `Open ${RECOVER} on any computer or phone, type in the share sheets, and press Recover. It shows the words.`,
        'Without the page: each share sheet says how to combine the shares with gfcombine.',
      ] : []),
      'The words open the files as they are. No key is made from them, and the name is only a reminder. When age asks for the passphrase, type them exactly: lowercase, every word in full, one space between words, nothing before or after.',
    ],
  }, {
    title: '2. Open the files',
    paras: [
      `The files are encrypted with age (version 1.3 or later; https://age-encryption.org). For a file ending .age, use ${PAGE}crypt.html, or:`,
      { code: 'age -d -o FILE FILE.age' },
      ...archives(''),
      'age asks for the words each time. Every shasum line should say OK. The files are under data/. Files deleted since the base are still there; the delta\'s MANIFEST.jsonl lists the ones that belong.',
      'Or, on a Mac, wct does all of this for archives, and asks for the words:',
      { code: `git clone ${REPO}.git\ncd web-crypto-tools && python/install.sh\nwct restore BASE.backup.tar [DELTA.backup.tar] --to NEW-FOLDER` },
    ],
  }, {
    title: 'If the tools are gone',
    paras: [
      'Nothing here depends on this project\'s pages or tools: age, tar and shasum are enough. The files are in age\'s own passphrase format (scrypt), described at https://age-encryption.org/v1.',
      ...copy,
    ],
  }];
}

/**
 * How to recover, as sections of plain text: { title, paras: [string | {code}] }.
 * The page renders them; `wct kit` prints the same steps (python/src/wct/kit.py).
 * frozen: { url, sums } for the frozen copy of the pages, if there is one.
 */
export function recoverySteps(kit, frozen = null) {
  const copy = frozen ? [`A copy of the web pages that never changes: ${frozen.url}. Its file list, ${frozen.url}SHA256SUMS, has SHA-256 ${frozen.sums}; with it, shasum -a 256 -c checks the files.`] : [];
  if (isDirect(kit)) return directSteps(kit, copy);
  const fps = kit.keys.map((k) => `${k.fingerprint} (${k.id})`).join(' or ');
  const out = [];
  out.push({
    title: '1. Get the key',
    paras: [
      `You need ${needs(kit)}.`,
      `Open ${RECOVER} on any computer or phone. ${kit.shares ? 'Type in the share sheets, or the secret and the identifier' : 'Type the secret and the identifier'}, and press Recover. The key fingerprint must be ${fps}; if it isn't, something is mistyped. Then save the key as identity.txt.`,
      ...(kit.shares ? ['Without the page: each share sheet says how to combine the shares with gfcombine; then make the key as in “If the tools are gone”, below.'] : []),
    ],
  });
  out.push({
    title: '2. Open the files',
    paras: [
      `The files are encrypted with age (version 1.3 or later; https://age-encryption.org). For a file ending .age, use ${PAGE}crypt.html, or:`,
      { code: 'age -d -i identity.txt -o FILE FILE.age' },
      ...archives(' -i identity.txt'),
      'Every line should say OK. The files are under data/. Files deleted since the base are still there; the delta\'s MANIFEST.jsonl lists the ones that belong. Delete identity.txt afterwards.',
      'Or, on a Mac, wct does all of this for archives, and asks for the secret:',
      { code: `git clone ${REPO}.git\ncd web-crypto-tools && python/install.sh\nwct restore BASE.backup.tar [DELTA.backup.tar] --to NEW-FOLDER` },
    ],
  });
  out.push({
    title: 'If the tools are gone',
    paras: [
      '“The tools” are this project\'s; you still need age. The key is made in five steps (scheme v1; spec/key.md in the repository has every detail). No text below includes a line ending or quote marks.',
      '1. Password, from words: lowercase, each word in full (its first 4 letters are enough to find it in the BIP-39 English list), one space between words. Only the list is used, not BIP-39\'s checksum or seed. From a passphrase: Unicode NFKD, no spaces at the ends, each run of spaces or line breaks made one space, UTF-8; keep the case.',
      '2. Identifier: no spaces at the ends, A-Z lowercased, spaces inside kept. ASCII only: anything else is a mistake.',
      '3. Salt: the first 16 bytes (32 hex digits) of the SHA-256 of this text with the identifier straight after it, nothing in between:',
      { code: 'web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1' },
      '4. Seed: Argon2id, version 0x13, of the password and salt; memory 262144 KiB, 3 passes, 1 lane, 32 bytes out. Leave its optional “secret” and “associated data” inputs empty.',
      '5. Key: Bech32 (BIP-173, not Bech32m) of the seed\'s 32 bytes, with prefix age-secret-key-pq- and no version number; then all in uppercase. Saved as identity.txt, it is an age post-quantum identity. age-keygen -y identity.txt prints its public key, whose last 8 characters are the fingerprint.',
      'Check your work with this example (not your key):',
      { code: 'password     abandon ability able about above absent absorb abstract\nidentifier   alice@example.com\nsalt         5564ad41fa7c15b301817235aabd3180\nseed         7ee0bb9d021acd8f45d1d48fafc8995b1f3198a833f61ab433b6d04fac3ec323\nfingerprint  wcnt-6rra' },
      ...copy,
    ],
  });
  return out;
}

/**
 * Lines of at most `width` characters (indent included), broken at spaces and tabs. A word
 * longer than the line (a URL) gets a line of its own. `wct kit` wraps the same way.
 */
export function wrap(text, width = 72, indent = '  ') {
  const out = [];
  for (const line of text.split('\n')) {
    let cur = '';
    for (const w of line.split(/[ \t]+/).filter(Boolean)) {
      if (cur && indent.length + cur.length + 1 + w.length > width) {
        out.push(indent + cur);
        cur = w;
      } else cur = cur ? `${cur} ${w}` : w;
    }
    out.push(indent + cur);
  }
  return out;
}

/** The kit as plain text, lines of at most 72 characters (but for long URLs): what `wct kit` prints. */
export function kitText(kit, frozen = null) {
  const out = [`RECOVERY KIT: ${kit.title}`, ''];
  out.push(...wrap('There is no secret in this kit. It says what you need to get the files back, and how.', 72, ''));
  out.push('', isDirect(kit) ? 'PASSPHRASE' : kit.keys.length > 1 ? 'KEYS (any one of them opens the files)' : 'KEY');
  for (const [i, k] of kit.keys.entries()) {
    if (i) out.push('');
    out.push(`  Identifier   ${k.id}`, `  Secret       ${MODE_NAMES[k.mode]}${isDirect(kit) ? ' (BIP-39 words)' : ''}`);
    if (k.fingerprint) out.push(`  Fingerprint  ${k.fingerprint}`);
  }
  if (kit.shares) {
    const s = kit.shares;
    out.push('', 'SHARES', ...wrap(`Set ${s.set}: any ${s.k} of the ${s.n} share sheets recover the secret. Fewer reveal nothing about it.`));
  }
  if (kit.where) out.push('', 'WHERE THE FILES ARE', ...wrap(kit.where));
  if (kit.notes) out.push('', 'NOTES', ...wrap(kit.notes));
  out.push('', 'HOW TO RECOVER');
  for (const s of recoverySteps(kit, frozen)) {
    out.push('', s.title);
    for (const [i, p] of s.paras.entries()) {
      if (i) out.push('');
      if (typeof p === 'string') out.push(...wrap(p));
      else out.push(...p.code.split('\n').map((l) => `    ${l}`));
    }
  }
  return `${out.join('\n')}\n`;
}
