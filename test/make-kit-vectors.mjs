// Generates vectors/kit.json: recovery kits as src/kit.js makes them (checked, and as
// plain text), so `wct kit` (python/src/wct/kit.py) can be tested to match.
// Unlike the key vectors these are not frozen: regenerate after changing the kit's wording.
// Run: node test/make-kit-vectors.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { makeKit, kitText, PAGE } from '../src/kit.js';

const { vectors } = JSON.parse(readFileSync(new URL('../vectors/key.json', import.meta.url)));
const sums = createHash('sha256').update(readFileSync(new URL('../docs/v1/SHA256SUMS', import.meta.url))).digest('hex');
const frozen = { url: `${PAGE}v1/`, sums };
const key = (v) => ({ id: v.id, mode: v.mode, fingerprint: v.fingerprint });
const inputs = [
  { title: '', keys: [key(vectors[0])] },
  {
    title: 'Family documents',
    keys: [key(vectors[0])],
    set: '909CD4DC', k: '3', n: '5',
    where: 'Google Drive, folder backups/documents (rclone remote gdrive:backups/documents)\nUSB drive “BackupDrive” in the desk drawer',
    notes: 'Ask Sam for share 2. Tabs\tand  double  spaces, *stars*, ~tilde~ & ampersand = equals + plus',
  },
  {
    title: 'Photos ü',
    keys: [key(vectors[7]), { ...key(vectors[13]), id: '  Backups 2026: Ivy & Co. ~#1 ' }],
    where: '/Volumes/Backup/photos',
  },
  { title: 'Direct', keys: [{ id: 'Home', mode: 'direct' }] },
  { title: 'Direct, shared', keys: [{ id: 'home', mode: 'direct' }], set: '909c-d4dc', k: 3, n: 5, where: 'Google Drive' },
];
const kits = inputs.map((input) => {
  const kit = makeKit(input);
  return { input, kit, text: kitText(kit, frozen), text_unfrozen: kitText(kit) };
});
writeFileSync(new URL('../vectors/kit.json', import.meta.url), `${JSON.stringify({ frozen, kits }, null, 2)}\n`);
