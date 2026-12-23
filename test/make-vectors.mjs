// Generates vectors/key.json, the reference vectors for key scheme v1, from this implementation.
// v1 is frozen: the vectors must never change, and test/test.mjs checks the file's SHA-256.
// A different result means a broken implementation. Don't overwrite vectors/key.json.
// Run: node test/make-vectors.mjs [path/to/age-keygen]
import { writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { derive, fingerprint, SPEC } from '../src/derive.js';

const keygen = process.argv[2] || process.env.AGE_KEYGEN || 'age-keygen';
const W8 = 'abandon ability able about above absent absorb abstract';
const CHS = 'Correct Horse Battery Staple, 2026!';
const CREME = 'Crème brûlée à la façon de Zoë';
const inputs = [
  // --- BIP-39 words ---
  { mode: 'words', secret: W8, id: 'alice@example.com' },
  { mode: 'words', secret: W8, id: 'bob@example.com' },
  // Same words and identifier as the first vector, written differently: same key.
  { mode: 'words', secret: '1. ABANDON-Ability_able, abou\tabov\nＡＢＳＥＮＴ absorb.Abstract', id: '  Alice@Example.COM\t' },
  { mode: 'words', secret: 'legal winner thank year wave sausage worth useful legal winner thank yellow', id: 'x' },
  { mode: 'words', secret: 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote', id: 'x' },
  { mode: 'words', secret: W8, id: 'Backups 2026: Ivy & Co. ~#1' },
  // --- Passphrases ---
  // A canonical word string is unchanged by passphrase normalization: same key as the first vector.
  { mode: 'passphrase', secret: W8, id: 'alice@example.com' },
  { mode: 'passphrase', secret: CHS, id: 'alice@example.com' },
  // Case matters in a passphrase: a different key.
  { mode: 'passphrase', secret: CHS.toLowerCase(), id: 'alice@example.com' },
  // Surrounding whitespace is removed and inner runs become one space: same key as CHS.
  { mode: 'passphrase', secret: ` \t${CHS.replaceAll(' ', '\u00a0 \n')}\u2028\n`, id: 'alice@example.com' },
  // Composed (NFC) and decomposed (NFD) accents, and fullwidth letters, all give the NFKD form.
  { mode: 'passphrase', secret: CREME.normalize('NFC'), id: 'x' },
  { mode: 'passphrase', secret: CREME.normalize('NFD'), id: 'x' },
  { mode: 'passphrase', secret: CREME.replace('Zoë', 'Ｚｏë'), id: 'x' },
  { mode: 'passphrase', secret: 'ΠΑΝΤΑ ΡΕΙ και ουδέν μένει', id: 'Backups 2026: Ivy & Co. ~#1' },
  // A salt whose first byte is 0x00 (001f98a6…): an implementation that passes the salt as a
  // C string would see an empty salt and fail, or get a different key, here.
  { mode: 'words', secret: W8, id: 'zero-byte-81@example.com' },
];

const vectors = [];
for (const v of inputs) {
  const r = await derive(v.secret, v.id, { mode: v.mode });
  const recipient = execFileSync(keygen, ['-y'], { input: r.identity + '\n' }).toString().trim();
  const hex = (u) => Buffer.from(u).toString('hex');
  vectors.push({ ...v, password: r.password, password_hex: hex(new TextEncoder().encode(r.password)),
    salt_hex: hex(r.salt), seed_hex: hex(r.seed), identity: r.identity, recipient, fingerprint: fingerprint(recipient) });
  console.log(r.identity, fingerprint(recipient), v.mode, JSON.stringify(v.secret).slice(0, 40));
}
writeFileSync(process.env.OUT || 'vectors/key.new.json', JSON.stringify({ spec: SPEC, vectors }, null, 2) + '\n');
