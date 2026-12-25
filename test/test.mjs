// Node tests for the derivation. Run: npm test
// Set AGE_KEYGEN to an age-keygen v1.3+ binary to also check identities with age itself.
// Set FULL=1 to cross-check full-size Argon2 against @noble/hashes (slow, about a minute).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { bech32 } from '@scure/base';
import { argon2id as nobleArgon2id } from '@noble/hashes/argon2.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { createHash } from 'node:crypto';
import {
  derive, encodeIdentity, canonicalIdentifier, canonicalWords, canonicalPassphrase, parseWords, generateWords, saltFor,
  fingerprint, passwordFor, wordlist, WordError, PassphraseError, IdentifierError, SPEC,
} from '../src/derive.js';
import {
  identityToRecipient, parseRecipients, encryptText, decryptText, encryptFile, decryptFile,
} from '../src/agefile.js';
import * as sh from '../src/shares.js';
import * as kit from '../src/kit.js';

let failed = 0;
async function test(name, fn) {
  try { await fn(); console.log(`ok    ${name}`); }
  catch (e) { failed++; console.log(`FAIL  ${name}\n      ${e.message}`); }
}
const hex = (u) => Buffer.from(u).toString('hex');
const utf8 = (s) => new TextEncoder().encode(s);

// --- Bech32 -------------------------------------------------------------------
await test('bech32: BIP-173 valid strings round-trip', () => {
  for (const s of ['A12UEL5L', 'a12uel5l', 'abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw',
    'split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w']) {
    const d = bech32.decode(s, false);
    assert.equal(bech32.encode(d.prefix, d.words, false), s.toLowerCase());
  }
});

await test('bech32: identity format and round-trip', () => {
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
  const id = encodeIdentity(seed);
  assert.match(id, /^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]+$/);
  const d = bech32.decode(id, false);
  assert.equal(d.prefix, SPEC.hrp);
  assert.equal(hex(bech32.fromWords(d.words)), hex(seed));
  assert.throws(() => encodeIdentity(new Uint8Array(31)));
});

// --- BIP-39 word list -----------------------------------------------------------
await test('wordlist: identical to the official BIP-39 English list', () => {
  const official = readFileSync(new URL('./bip39-english.txt', import.meta.url));
  assert.equal(createHash('sha256').update(official).digest('hex'),
    '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda');
  assert.deepEqual(wordlist, official.toString().trim().split('\n'));
});

// --- Canonical encoding of words ------------------------------------------------
const W8 = 'abandon ability able about above absent absorb abstract';

await test('words: separators, case and numbering all give the same encoding', () => {
  for (const s of [W8, `  ${W8.toUpperCase()}  `, W8.replaceAll(' ', '-'), W8.replaceAll(' ', '\n'),
    W8.replaceAll(' ', ', '), W8.replaceAll(' ', '_'), W8.replaceAll(' ', '–'), W8.replaceAll(' ', '　'),
    W8.split(' ').map((w, i) => `${i + 1}. ${w}`).join('\n'), 'Abandon-Ability-Able-About-Above-Absent-Absorb-Abstract']) {
    assert.equal(canonicalWords(s), W8, JSON.stringify(s));
  }
});

await test('words: fullwidth letters fold to ASCII', () => {
  assert.equal(canonicalWords(W8.replace('abandon', 'ＡＢＡＮＤＯＮ')), W8);
});

await test('words: 4-letter prefixes expand, shorter or wrong ones do not', () => {
  assert.equal(canonicalWords('aban abil able abou abov abse abso abst'), W8);
  assert.equal(canonicalWords('aband abili able about above absen absor abstr'), W8);
  assert.deepEqual(parseWords('act acti').words, ['act', 'action']); // exact match wins
  assert.deepEqual(parseWords('aba abandn abandonx').errors, ['aba', 'abandn', 'abandonx']);
});

await test('words: non-words and accented letters are rejected', () => {
  assert.throws(() => canonicalWords(W8 + ' bitcoinx'), WordError);
  assert.throws(() => canonicalWords(W8.replace('able', 'ablé')), WordError);
  assert.deepEqual(parseWords('abandon zzzz').errors, ['zzzz']);
});

await test('words: at least 8', () => {
  assert.throws(() => canonicalWords('abandon ability able about above absent absorb'), /7 words/);
  assert.equal(canonicalWords(W8 + ' zoo').split(' ').length, 9);
});

await test('generate: valid words, requested count, every word reachable', () => {
  assert.equal(generateWords().length, 8);
  assert.equal(generateWords(24).length, 24);
  const seen = new Set();
  for (let i = 0; i < 2000; i++) for (const w of generateWords(24)) seen.add(w);
  assert.ok([...seen].every((w) => wordlist.includes(w)));
  assert.equal(seen.size, 2048); // 48000 draws: missing any word has probability ~1e-7
  assert.equal(canonicalWords(generateWords().join(' ')).split(' ').length, 8);
});

// --- Identifier and salt --------------------------------------------------------
await test('identifier: trim, plain ASCII only, A-Z lowercased', () => {
  assert.equal(canonicalIdentifier('  Alice@Example.COM\t'), 'alice@example.com');
  assert.equal(canonicalIdentifier('\u3000\u00a0ID X\u2028'), 'id x'); // any WS is trimmed
  assert.equal(canonicalIdentifier('a  b-c'), 'a  b-c'); // inner characters kept
  let ascii = '';
  for (let c = 0x20; c <= 0x7e; c++) ascii += String.fromCharCode(c);
  assert.equal(canonicalIdentifier(`x${ascii}`), `x${ascii.replace(/[A-Z]/g, (c) => c.toLowerCase())}`);
  assert.equal(canonicalIdentifier(' \t '), '');
  for (const bad of ['ü', 'e\u0301', 'ＩＤ', 'ΟΔΟΣ', 'a\tb', 'a\u00a0b', 'a\u0085', 'a\u007f', 'a\u200bb', 'x\u{1F600}']) {
    assert.throws(() => canonicalIdentifier(bad), IdentifierError, JSON.stringify(bad));
  }
  assert.throws(() => canonicalIdentifier('café'), /plain ASCII.*"é" \(U\+00E9\) is not/);
  assert.throws(() => canonicalIdentifier('a\tb'), /; U\+0009 is not/);
});

await test('salt: first 16 bytes of SHA-256(domain || identifier), checked against @noble/hashes', async () => {
  const s = await saltFor(' Alice@Example.com ');
  assert.equal(hex(s), hex(nobleSha256(utf8(SPEC.domain + 'alice@example.com')).slice(0, 16)));
});

// --- Argon2id: hash-wasm vs independent pure-JS implementation -----------------
await test('argon2id: hash-wasm matches @noble/hashes at small parameters', async () => {
  const small = { ...SPEC.argon2, memoryKiB: 64, iterations: 2 };
  for (const [w, id] of [[W8, 'a'], [W8 + ' zoo', 'b'], [generateWords(24).join(' '), 'long']]) {
    const r = await derive(w, id, { params: small });
    const n = nobleArgon2id(utf8(r.password), r.salt, { t: 2, m: 64, p: 1, dkLen: 32, version: 0x13 });
    assert.equal(hex(r.seed), hex(n));
  }
});

if (process.env.FULL) {
  await test('argon2id: hash-wasm matches @noble/hashes at full parameters', async () => {
    const a = SPEC.argon2;
    const r = await derive(W8, 'alice@example.com');
    const n = nobleArgon2id(utf8(r.password), r.salt, { t: a.iterations, m: a.memoryKiB, p: a.parallelism, dkLen: a.hashLength, version: 0x13 });
    assert.equal(hex(r.seed), hex(n));
  });
}

// --- Unconstrained (passphrase) mode ----------------------------------------------
await test('passphrase: NFKD, whitespace trimmed and collapsed, case and punctuation kept', () => {
  assert.equal(canonicalPassphrase('  Correct\u00a0Horse\n\n battery\u3000 staple!\t'), 'Correct Horse battery staple!');
  assert.equal(canonicalPassphrase('Crème brûlée à la façon'.normalize('NFC')), 'Crème brûlée à la façon'.normalize('NFKD'));
  assert.equal(canonicalPassphrase('Ｆｕｌｌｗｉｄｔｈ letters here!'), 'Fullwidth letters here!');
  assert.equal(canonicalPassphrase('keeps\u200bzero-width space ok'), 'keeps\u200bzero-width space ok'); // not WS
  assert.notEqual(canonicalPassphrase('Correct Horse Battery'), canonicalPassphrase('correct horse battery'));
});

await test('passphrase: at least 20 code points, counted after normalization', () => {
  assert.throws(() => canonicalPassphrase('nineteen characters'), PassphraseError); // 19
  assert.equal(canonicalPassphrase('exactly twenty chars'), 'exactly twenty chars'); // 20
  assert.equal(canonicalPassphrase('  exactly   twenty   chars  '), 'exactly twenty chars'); // counted after collapsing
  assert.throws(() => canonicalPassphrase('nineteen    chars ok!!'), PassphraseError); // 22 typed, 19 once collapsed
  // NFKD splits é into e + U+0301, so 10 é count as 20 code points.
  assert.equal(Array.from(canonicalPassphrase('éééééééééé'.normalize('NFC'))).length, 20);
});

await test('passphrase: canonical words pass through unchanged, so both modes give the same password', () => {
  assert.equal(passwordFor(W8, 'passphrase'), passwordFor(W8, 'words'));
  assert.throws(() => passwordFor(W8, 'other'), /unknown input mode/);
});

await test('fingerprint: last 8 characters of the public key, as two groups of 4', () => {
  assert.equal(fingerprint('age1pq1' + 'q'.repeat(40) + 'q8x2kf7m'), 'q8x2-kf7m');
  assert.throws(() => fingerprint('age1qqqqqqqqqqqqqqq'), /age1pq1/);
});

// --- Vectors -------------------------------------------------------------------
// Scheme v1 is frozen: the vectors file must never change.
const FROZEN_VECTORS_SHA256 = '23ab987c5f8eb53ff2660f251556ebfa5ef0f0d4bdb485530936a329947f62fb';
const vectorsFile = readFileSync(new URL('../vectors/key.json', import.meta.url));
await test('vectors: vectors/key.json is the frozen v1 file', () => {
  assert.equal(createHash('sha256').update(vectorsFile).digest('hex'), FROZEN_VECTORS_SHA256);
});
const { vectors } = JSON.parse(vectorsFile);
// Every npm package is pinned exactly and has an integrity hash, which `npm ci` enforces.
await test('dependencies: package.json pins exact versions; package-lock.json hashes every package', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url)));
  for (const [n, v] of Object.entries({ ...pkg.dependencies, ...pkg.devDependencies })) {
    assert.match(v, /^\d+\.\d+\.\d+$/, `${n}: ${v} is not an exact version`);
    assert.equal(lock.packages[`node_modules/${n}`]?.version, v, `${n}: package-lock.json has another version`);
  }
  for (const [path, p] of Object.entries(lock.packages)) {
    if (path && !p.link) assert.match(p.integrity ?? '', /^sha512-/, `${path}: no sha512 integrity`);
  }
});

// Release 1 of the pages is frozen at docs/v1/: its files must never change (DESIGN.md 5.1).
const FROZEN_PAGES = { v1: 'cd4471c2972ffcb2b2f8c8d4e904fe256669f9015616e9587150867120615147' };
for (const [dir, want] of Object.entries(FROZEN_PAGES)) {
  await test(`frozen pages: docs/${dir}/ is unchanged`, async () => {
    const { readdirSync } = await import('node:fs');
    const root = new URL(`../docs/${dir}/`, import.meta.url);
    const sums = readFileSync(new URL('SHA256SUMS', root));
    assert.equal(createHash('sha256').update(sums).digest('hex'), want, 'SHA256SUMS');
    const listed = sums.toString().trim().split('\n').map((l) => l.split('  '));
    assert.deepEqual(readdirSync(root).sort(), [...listed.map(([, n]) => n), 'SHA256SUMS'].sort(), 'no files added or removed');
    for (const [h, n] of listed) assert.equal(createHash('sha256').update(readFileSync(new URL(n, root))).digest('hex'), h, n);
  });
}

// --- Words alone, as an age passphrase -------------------------------------------------------
await test('passphrase: files made by age and by the page open with the words, however typed', async () => {
  const v = JSON.parse(readFileSync(new URL('../vectors/passphrase.json', import.meta.url)));
  for (const t of v.typed) assert.equal(canonicalWords(t), v.words);
  for (const [by, file] of Object.entries(v.files)) assert.equal(await decryptText(file, { passphrase: v.words }), v.contents, by);
  const file = v.files['age v1.4.0'];
  await assert.rejects(decryptText(file, { passphrase: `${v.words} zoo` }), /words don't open/);
  await assert.rejects(decryptText(file, vectors[0].identity), /opens with words alone/);
  const toKey = await encryptText('x', [vectors[0].recipient]);
  await assert.rejects(decryptText(toKey, { passphrase: v.words }), /encrypted to a key/);
});
await test('kit: an age passphrase stands alone, and its kit says nothing about keys', () => {
  const k = kit.makeKit({ keys: [{ id: 'Home', mode: 'direct' }] });
  assert.deepEqual(k.keys, [{ id: 'home', mode: 'direct' }]);
  assert.ok(!/identity\.txt|ingerprint|Argon2/.test(kit.kitText(k)));
  assert.throws(() => kit.makeKit({ keys: [{ id: 'a', mode: 'direct' }, { id: 'b', mode: 'direct' }] }), /can't be combined/);
});

// --- Recovery kit (src/kit.js) ---------------------------------------------------------------
{
  const fingerprint = vectors[0].fingerprint;
  await test('kit: makeKit checks and completes the details', () => {
    const k = kit.makeKit({ keys: [{ id: '  Alice@Example.COM\t', mode: 'words', fingerprint }], set: '909CD4DC', k: '3', n: '5', where: 'a\r\nb ' });
    assert.deepEqual(k, {
      title: 'Backups', keys: [{ id: 'alice@example.com', mode: 'words', fingerprint }],
      shares: { set: '909c-d4dc', k: 3, n: 5 }, where: 'a\nb', notes: '',
    });
    const bad = (input, re) => assert.throws(() => kit.makeKit(input), (e) => e instanceof kit.KitError && re.test(e.message));
    bad({ keys: [] }, /at least one key/);
    bad({ keys: [{ id: ' ', mode: 'words', fingerprint }] }, /identifier/);
    bad({ keys: [{ id: 'zoë', mode: 'words', fingerprint }] }, /^The identifier must be plain ASCII.*"ë"/);
    bad({ keys: [{ id: 'a', mode: 'pin', fingerprint }] }, /choose/);
    bad({ keys: [{ id: 'a', mode: 'words', fingerprint }, { id: 'b', mode: 'words', fingerprint: 'age1x' }] }, /^Key 2: /);
    bad({ keys: [{ id: 'a', mode: 'words', fingerprint }], set: '909c-d4d', k: 2, n: 3 }, /8 hex digits/);
    bad({ keys: [{ id: 'a', mode: 'words', fingerprint }], set: '909c-d4dc', k: 4, n: 3 }, /k of n/);
    bad({ keys: [{ id: 'a', mode: 'words', fingerprint }], set: '909c-d4dc', k: 1, n: 3 }, /k of n/);
    bad({ keys: [{ id: 'a', mode: 'words', fingerprint }], set: '909c-d4dc', k: 2, n: 256 }, /k of n/);
  });
  await test('kit: the recovery steps name every fingerprint, the shares and the frozen copy', () => {
    const k = kit.makeKit({ keys: [{ id: 'a', mode: 'words', fingerprint }, { id: 'b', mode: 'passphrase', fingerprint: vectors[7].fingerprint }], set: '909cd4dc', k: 2, n: 3 });
    const text = JSON.stringify(kit.recoverySteps(k, { url: 'U/', sums: 'S' }));
    for (const f of [vectors[0].fingerprint, vectors[7].fingerprint, 'set 909c-d4dc', 'any 2 of the 3', 'U/SHA256SUMS, has SHA-256 S', 'BIP-39 words or passphrase', 'recover.html']) assert.ok(text.includes(f), f);
    assert.ok(!JSON.stringify(kit.recoverySteps(k)).includes('never changes'));
    // no public key, and no private one, anywhere on it
    assert.ok(!/age1pq1|AGE-SECRET-KEY-PQ-1/.test(kit.kitText(k)));
  });
  const KV = JSON.parse(readFileSync(new URL('../vectors/kit.json', import.meta.url)));
  await test('kit: vectors/kit.json is what src/kit.js makes (node test/make-kit-vectors.mjs)', () => {
    const sums = createHash('sha256').update(readFileSync(new URL('../docs/v1/SHA256SUMS', import.meta.url))).digest('hex');
    assert.deepEqual(KV.frozen, { url: `${kit.PAGE}v1/`, sums });
    for (const v of KV.kits) {
      const k = kit.makeKit(v.input);
      assert.deepEqual(k, v.kit);
      assert.equal(kit.kitText(k, KV.frozen), v.text);
      assert.equal(kit.kitText(k), v.text_unfrozen);
      for (const l of v.text.split('\n')) {
        assert.ok(l.length <= 72 || /^ {4}|https:\/\//.test(l), `line too long: ${l}`);
      }
    }
  });
}

const keygen = process.env.AGE_KEYGEN;
for (const v of vectors) {
  await test(`vector ${v.mode} ${JSON.stringify(v.secret).slice(0, 30)} / ${JSON.stringify(v.id)}`, async () => {
    const r = await derive(v.secret, v.id, { mode: v.mode });
    assert.equal(r.password, v.password);
    assert.equal(hex(utf8(r.password)), v.password_hex);
    assert.equal(hex(r.salt), v.salt_hex);
    assert.equal(hex(r.seed), v.seed_hex);
    assert.equal(r.identity, v.identity);
    assert.equal(fingerprint(v.recipient), v.fingerprint);
    if (keygen) {
      const rec = execFileSync(keygen, ['-y'], { input: r.identity + '\n' }).toString().trim();
      assert.equal(rec, v.recipient);
      // The spec's stock-tool recipe: age-keygen -y identity.txt | tail -c 9
      assert.equal(rec.slice(-8), v.fingerprint.replace('-', ''));
    }
  });
}

// --- age encryption via typage (src/agefile.js) ----------------------------------
// --- Shares (spec/shares.md), against vectors/shares.json -----------------------
{
  const SV = JSON.parse(readFileSync(new URL('../vectors/shares.json', import.meta.url)));
  const fromHex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
  const sheets = (texts) => texts.flatMap((t) => sh.parseSheets(t));
  function* combos(a, k, start = 0, pre = []) {
    if (pre.length === k) { yield pre; return; }
    for (let i = start; i < a.length; i++) yield* combos(a, k, i + 1, [...pre, a[i]]);
  }

  await test('shares: GF(2^8)/0x11d', () => {
    assert.equal(sh.gfMul(2, 0x80), 0x1d);
    for (let a = 1; a < 256; a++) assert.equal(sh.gfMul(a, sh.gfDiv(1, a)), 1);
  });

  await test('shares: secret file padding', () => {
    for (const v of SV.secret_files) {
      const f = sh.secretFile(v.password);
      assert.equal(hex(f), v.file_hex);
      assert.equal(sh.readSecretFile(f), v.password);
    }
    assert.throws(() => sh.secretFile('ends in a space '), sh.ShareError);
  });

  await test('shares: deterministic splits, check values and sheets match the vectors', () => {
    for (const v of SV.splits) {
      assert.equal(passwordFor(v.secret, v.mode === 'direct' ? 'words' : v.mode), v.password);
      const f = fromHex(v.file_hex);
      const got = sh.split(f, v.k, v.shares.map((s) => s.x), v.coefficients_hex.map(fromHex));
      for (const s of v.shares) {
        assert.equal(hex(got.get(s.x)), s.hex, v.name);
        assert.equal(sh.checkValue(s.x, got.get(s.x)), s.check);
        const share = sh.makeShare({ number: s.x, data: got.get(s.x), threshold: v.k, count: v.n, setId: v.set,
          label: v.label, mode: v.mode, identifiers: v.identifiers, fingerprint: v.fingerprint });
        assert.equal(sh.formatSheet(share), s.sheet);
        assert.equal(sh.recoveryNote(share), s.note, v.name);
        assert.equal(sh.sheetWithNote(share), `${s.sheet}\n${s.note}`);
        assert.equal(hex(sh.parseSheets(sh.sheetWithNote(share))[0].data), s.hex);
        const [back] = sh.parseSheets(s.sheet);
        assert.deepEqual([back.number, hex(back.data), back.setId, back.mode, back.identifiers, back.fingerprint, back.label],
          [s.x, s.hex, v.set, v.mode, v.identifiers, v.fingerprint, v.label]);
      }
      for (const c of combos(v.shares, v.k)) {
        assert.equal(hex(sh.combine(new Map(c.map((s) => [s.x, fromHex(s.hex)])))), v.file_hex);
      }
    }
  });

  await test('shares: real gfsplit 2.0.0 shares combine', async () => {
    for (const v of SV.gfsplit) {
      for (const c of combos(v.shares, v.k)) {
        const r = await sh.recover(c.map((s) => sh.makeShare({ number: s.x, data: fromHex(s.hex) })));
        assert.equal(r.secret, v.password);
        assert.equal(r.mode, v.mode);
      }
    }
  });

  await test('shares: combine cases', async () => {
    for (const c of SV.combine) {
      const got = sheets(c.sheets);
      if (c.error) {
        await assert.rejects(sh.recover(got), (e) => e instanceof sh.ShareError && e.message.includes(c.error), c.name);
        continue;
      }
      const r = await sh.recover(got);
      assert.equal(r.secret, c.secret, c.name);
      if (c.used) assert.deepEqual(r.used, c.used);
      if (c.mistyped) assert.ok(r.notes.some((n) => n.includes('check value') && n.includes(`share ${String(c.mistyped[0]).padStart(3, '0')}`)), c.name);
      if (c.inconsistent) assert.ok(r.notes.some((n) => n.includes('inconsistent') && n.includes(`share ${c.inconsistent[0]}`)), c.name);
    }
  });

  await test('shares: tolerant sheet parsing; text around sheets ignored', () => {
    const s = SV.splits[0].shares[0];
    const text = `from the box\n\n${s.sheet.toUpperCase().replace('SHARE', 'Share').replace('ANY', 'any').replace(' OF ', ' of ')}\nend\n`;
    const [p] = sh.parseSheets(text);
    assert.equal(hex(p.data), s.hex);
    assert.equal(p.check, s.check);
  });

  await test('shares: fingerprint check uses fingerprintOf; wrong fingerprint refused', async () => {
    const keys = JSON.parse(readFileSync(new URL('../vectors/key.json', import.meta.url))).vectors;
    const fp = async (secret, mode, id) => {
      const v = keys.find((k) => passwordFor(k.secret, k.mode) === secret && canonicalIdentifier(k.id) === canonicalIdentifier(id));
      return v ? v.fingerprint : 'none-none';
    };
    const a = SV.splits[0].shares;
    const r = await sh.recover(sheets([a[0].sheet, a[3].sheet, a[4].sheet]), fp);
    assert.ok(r.notes.some((n) => n.includes('matches')));
    await assert.rejects(sh.recover(sheets([0, 1, 2].map((i) => a[i].sheet.replace('wcnt-6rra', 'aaaa-aaaa'))), fp),
      /fingerprint doesn't match/);
  });

  await test('shares: BEGIN and END lines name the gfshare file; optional; checked against the sheet', () => {
    const text = SV.splits[0].shares[0].sheet;
    assert.ok(text.startsWith('--- BEGIN GFSHARE SHARE words.txt.017 ---\n') && text.endsWith('--- END GFSHARE SHARE words.txt.017 ---\n'));
    const bare = text.split('\n').slice(1, -2).join('\n');
    assert.equal(hex(sh.parseSheets(bare)[0].data), hex(sh.parseSheets(text)[0].data));
    assert.equal(sh.parseSheets(text.replace('--- BEGIN GFSHARE SHARE words.txt.017 ---', '-----begin  gfshare share WORDS.TXT.017'))[0].number, 17);
    assert.throws(() => sh.parseSheets(text.replace('Share 017', 'Share 018')), /BEGIN line names words.txt.017, but the sheet is words.txt.018/);
    assert.throws(() => sh.parseSheets(text.replace('BIP-39 words', 'passphrase')), /but the sheet is passphrase.txt.017/);
    assert.throws(() => sh.parseSheets(text.split('Check:')[0] + SV.splits[0].shares[1].sheet), /no Check line/);
  });

  await test('shares: every combination is checked from the sheets and listed', () => {
    const make = (v, xs, setId) => sh.makeSet(v.secret, v.mode, v.k, xs.length, { xs, setId,
      label: v.label, identifiers: v.identifiers, fingerprint: v.fingerprint, coefficients: v.coefficients_hex.map(fromHex) });
    for (const v of SV.splits) {
      const set = make(v, v.shares.map((s) => s.x), v.set);
      assert.equal(sh.checkReport(set), v.check_report, v.name);
      assert.deepEqual(set.check.tried, [...combos(v.shares, v.k)].map((c) => c.map((s) => s.x)));
    }
    const L = SV.check_large;
    const big = make(L, L.xs, L.set);
    assert.equal(sh.checkReport(big), L.check_report);
    assert.equal(big.check.total, 3003n);
    assert.deepEqual(big.check.tried.map((g) => g.at(-1)), L.xs.slice(4));
    // one wrong byte in any one share is caught, listed one by one or not
    for (const [set, k] of [[make(SV.splits[0], SV.splits[0].shares.map((s) => s.x), SV.splits[0].set), 3], [big, 5]]) {
      for (let i = 0; i < set.shares.length; i++) {
        const bad = set.shares.map((s, j) => (i === j ? { ...s, data: s.data.map((b, n) => (n === 9 ? b ^ 1 : b)) } : s));
        assert.throws(() => sh.checkCombinations(bad, k, set.file), /do NOT recover the secret/, `share ${i}`);
      }
    }
    // no secret and no share data in the report
    assert.ok(!big.shares.some((s) => L.check_report.includes(hex(s.data).slice(0, 4))) && !L.check_report.includes('abandon'));
  });

  await test('shares: the same set with another label keeps its shares', () => {
    const set = sh.makeSet(W8, 'words', 2, 3, { label: 'old', identifiers: ['a'] });
    const again = sh.relabel(set, 'new');
    assert.deepEqual(again.shares.map((s) => [s.setId, s.number, hex(s.data), s.label]), set.shares.map((s) => [s.setId, s.number, hex(s.data), 'new']));
    assert.equal(again.check.tried.length, 3);
  });

  await test('shares: progress counts the sheets as they are typed', () => {
    const [a, b, c] = SV.splits[0].shares.map((s) => s.sheet);
    const other = sh.formatSheet(sh.makeSet(W8, 'words', 3, 5, { xs: [1, 2, 3, 4, 5] }).shares[0]);
    const p = (text, files) => sh.progress(text, files);
    assert.deepEqual(p(''), { message: '', enough: false, bad: false });
    assert.deepEqual(p(a), { message: '1 of 3 shares (017): 2 more needed', enough: false, bad: false });
    assert.deepEqual(p(`${a}\n${a}`), { message: '1 of 3 shares (017): 2 more needed', enough: false, bad: false });
    assert.deepEqual(p([a, b, c].join('\n')), { message: '✓ 3 of 3 shares (017, 042, 099)', enough: true, bad: false });
    assert.match(p(a + b.slice(0, 200)).message, /^1 of 3 shares \(017\): 2 more needed · share 042: /);
    const typo = b.replace(/^(  )(.)/m, (_, x, d) => x + (d === 'f' ? 'e' : 'f'));
    assert.match(p(a + typo + c).message, /^2 of 3 shares \(017, 099\): 1 more needed · share 042: the check value/);
    assert.match(p(a + other).message, /different sets/);
    const f = SV.splits[0].shares.slice(0, 2).map((s) => ({ name: `words.txt.${String(s.x).padStart(3, '0')}`, bytes: fromHex(s.hex) }));
    assert.deepEqual(p('', f), { message: '✓ 2 shares (017, 042)', enough: true, bad: false });
    assert.deepEqual(p(a, [{ name: 'notes.txt', bytes: new Uint8Array([1]) }]).bad, true);
  });

  await test('shares: random splits round-trip; fresh coefficients; distinct share numbers', async () => {
    for (const [mode, secret] of [['words', generateWords(12).join(' ')], ['passphrase', 'Correct Horse Battery Staple, 2026!']]) {
      const set = sh.makeSet(secret, mode, 3, 6);
      const xs = set.shares.map((s) => s.number);
      assert.equal(new Set(xs).size, 6);
      const r = await sh.recover(sheets(set.shares.slice(2, 5).map(sh.formatSheet)));
      assert.equal(r.secret, passwordFor(secret, mode));
    }
    const w = wordlist.slice(0, 8).join(' ');
    assert.notEqual(hex(sh.makeSet(w, 'words', 2, 2, { xs: [1, 2] }).shares[0].data),
      hex(sh.makeSet(w, 'words', 2, 2, { xs: [1, 2] }).shares[0].data));
    const all = new Set();
    for (let i = 0; i < 200; i++) for (const x of sh.randomShareNumbers(5)) all.add(x);
    assert.ok(all.size > 240 && !all.has(0));
  });

  await test('shares: gfshare files read by name; text files as sheets', () => {
    const v = SV.gfsplit[0];
    const [g] = sh.readShareFile(`words.txt.${String(v.shares[0].x).padStart(3, '0')}`, fromHex(v.shares[0].hex));
    assert.equal(g.number, v.shares[0].x);
    assert.equal(g.check, null);
    const [t] = sh.readShareFile('share-017.txt', new TextEncoder().encode(SV.splits[0].shares[0].sheet));
    assert.equal(t.number, 17);
    assert.throws(() => sh.readShareFile('photo.jpg', new Uint8Array([0xff, 0xd8])), /share number/);
  });
}

await test('typage: public key matches age-keygen -y for every vector', async () => {
  for (const v of vectors) assert.equal(await identityToRecipient(v.identity), v.recipient, v.id);
});

await test('recipients: only post-quantum keys, comments and duplicates handled', () => {
  const [a, b] = [vectors[0].recipient, vectors[1].recipient];
  assert.deepEqual(parseRecipients(`${a}\n# a comment\n${b}, ${a.toUpperCase()}  # me again\n\n`), [a, b]);
  assert.throws(() => parseRecipients('age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'), /classic/);
  assert.throws(() => parseRecipients('ssh-ed25519 AAAA'), /not an age post-quantum/);
  assert.deepEqual(parseRecipients(' \n # nothing\n'), []);
});

await test('encrypt/decrypt text: round trip, armored, wrong key refused', async () => {
  const msg = 'héllo 世界\n'.repeat(50);
  const ct = await encryptText(msg, [vectors[0].recipient, vectors[1].recipient]);
  assert.match(ct, /^-----BEGIN AGE ENCRYPTED FILE-----\n/);
  assert.equal(await decryptText(ct, vectors[0].identity), msg);
  assert.equal(await decryptText(ct.replace(/\n/g, '\r\n'), vectors[1].identity), msg);
  await assert.rejects(decryptText(ct, vectors[3].identity), /not encrypted to this key/);
  await assert.rejects(decryptText('hello', vectors[0].identity), /armored/);
  await assert.rejects(encryptText('x', []), /at least one recipient/);
});

await test('encrypt/decrypt file: 5 MB binary round trip, armored input, tampering detected', async () => {
  const data = new Uint8Array(5e6);
  for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536));
  const ct = await encryptFile(new Blob([data]), [vectors[0].recipient]);
  const pt = new Uint8Array(await (await decryptFile(ct, vectors[0].identity)).arrayBuffer());
  assert.equal(hex(createHash('sha256').update(pt).digest()), hex(createHash('sha256').update(data).digest()));
  const armored = new Blob([await encryptText('armored file', [vectors[0].recipient])]);
  assert.equal(await (await decryptFile(armored, vectors[0].identity)).text(), 'armored file');
  const bad = new Uint8Array(await ct.arrayBuffer());
  bad[bad.length - 100] ^= 1;
  await assert.rejects(async () => (await decryptFile(new Blob([bad]), vectors[0].identity)).arrayBuffer());
});

if (keygen) {
  await test('age interop: Go age decrypts page output; page decrypts Go age output (binary and armored)', async () => {
    const { mkdtempSync, writeFileSync } = await import('node:fs');
    const { join, dirname } = await import('node:path');
    const age = join(dirname(keygen), 'age');
    const dir = mkdtempSync(join(process.env.TMPDIR || '/tmp', 'agetest-'));
    const idFile = join(dir, 'id.txt');
    writeFileSync(idFile, vectors[0].identity + '\n');
    const fromPage = new Uint8Array(await (await encryptFile(new Blob(['from the page']), [vectors[0].recipient])).arrayBuffer());
    assert.equal(execFileSync(age, ['-d', '-i', idFile], { input: fromPage }).toString(), 'from the page');
    assert.equal(execFileSync(age, ['-d', '-i', idFile], { input: await encryptText('armored from the page', [vectors[0].recipient]) }).toString(), 'armored from the page');
    for (const args of [[], ['-a']]) {
      const ct = execFileSync(age, [...args, '-r', vectors[0].recipient], { input: 'from Go age' });
      assert.equal(await (await decryptFile(new Blob([ct]), vectors[0].identity)).text(), 'from Go age');
    }
    const armoredCt = execFileSync(age, ['-a', '-r', vectors[0].recipient], { input: 'text from Go age' }).toString();
    assert.equal(await decryptText(armoredCt, vectors[0].identity), 'text from Go age');
  });

  await test('age: encrypt to derived recipient, decrypt with derived identity', async () => {
    const { mkdtempSync, writeFileSync } = await import('node:fs');
    const { join, dirname } = await import('node:path');
    const dir = mkdtempSync(join(process.env.TMPDIR || '/tmp', 'agetest-'));
    const idFile = join(dir, 'id.txt');
    writeFileSync(idFile, vectors[0].identity + '\n');
    const age = join(dirname(keygen), 'age');
    const ct = execFileSync(age, ['-r', vectors[0].recipient], { input: 'hello' });
    assert.equal(execFileSync(age, ['-d', '-i', idFile], { input: ct }).toString(), 'hello');
  });
} else {
  console.log('skip  age checks (set AGE_KEYGEN to an age-keygen v1.3+ binary)');
}

console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exit(failed ? 1 : 0);
