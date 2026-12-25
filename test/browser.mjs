// Drives the built pages (docs/) in Chromium: creating a key and its recovery kit, encrypting
// and decrypting, recovering, printing, and offline use. Also checks that no page makes a
// network request, logs an error or breaks its Content-Security-Policy.
// The groups are independent and run side by side; ONLY=crypt,recover runs just those.
// Run: npm run build && npm run test:browser
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright'); // npm i -D playwright, or a global install
import { readFileSync, existsSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { join, extname } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as sh from '../src/shares.js';

const docs = new URL('../docs/', import.meta.url).pathname;
const fileUrl = pathToFileURL(docs).href;
const { vectors } = JSON.parse(readFileSync(new URL('../vectors/key.json', import.meta.url)));
const SV = JSON.parse(readFileSync(new URL('../vectors/shares.json', import.meta.url)));
const wordlist = readFileSync(new URL('./bip39-english.txt', import.meta.url), 'utf8').trim().split('\n');
const [alice] = vectors; // 8 words
const pass = vectors.find((v) => v.mode === 'passphrase');
const pad3 = (x) => String(x).padStart(3, '0');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const screenshot = (name) => (process.env.SCREENSHOT || 'screenshot.png').replace(/\.png$/, `-${name}.png`);

let failed = 0;
const expect = (cond, msg) => { if (!cond) failed++; console.log(`${cond ? 'ok   ' : 'FAIL '} ${msg}`); };
const problem = (msg) => { failed++; console.log(`FAIL  ${msg}`); };

const browser = await chromium.launch();

// A server for docs/, for what needs one: service workers and private storage.
const types = { '.html': 'text/html', '.js': 'text/javascript', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
async function serve() {
  const served = [];
  const server = createServer((req, res) => {
    const name = req.url.split('?')[0].replace(/\/$/, '/index.html');
    const file = join(docs, name);
    served.push(name);
    if (!file.startsWith(docs) || !existsSync(file)) { res.writeHead(404).end(); return; }
    res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' }).end(readFileSync(file));
  });
  await new Promise((r) => server.listen(0, 'localhost', r));
  return {
    origin: `http://localhost:${server.address().port}/`,
    served,
    stop: () => new Promise((r) => { server.close(r); server.closeAllConnections(); }),
  };
}
const main = await serve();

/** A page in a context of its own. where: 'file' (opened from disk) or 'http'. */
async function open(label, name, { where = 'file', init = null, accept = false } = {}) {
  const c = await browser.newContext({ acceptDownloads: true });
  if (init) await c.addInitScript(init);
  const p = await c.newPage();
  p.setDefaultTimeout(90000);
  p.dialogs = [];
  p.on('dialog', (d) => { p.dialogs.push(d.type()); return accept || d.type() === 'beforeunload' ? d.accept() : d.dismiss(); });
  p.on('request', (r) => {
    if (!['blob:', fileUrl, main.origin].some((u) => r.url().startsWith(u))) problem(`network request (${label}): ${r.url()}`);
  });
  p.on('console', (m) => { if (m.type() === 'error') problem(`console error (${label}): ${m.text()}`); });
  p.on('pageerror', (e) => problem(`page error (${label}): ${e.message}`));
  await p.goto((where === 'file' ? fileUrl : main.origin) + name);
  return p;
}
const text = (p, sel) => p.textContent(sel);
const value = (p, sel) => p.$eval(sel, (e) => e.value);
const settled = (p, sel) => p.waitForFunction((s) => {
  const t = document.querySelector(s).textContent;
  return t && !/^(Working|Making|Reading|Combining)/.test(t) && !document.body.classList.contains('busy');
}, sel);
async function derive(p, v) {
  await p.check(`input[name=mode][value=${v.mode}]`);
  await p.fill('#secret', v.secret);
  await p.fill('#ident', v.id);
  await p.click('#derive');
  await p.waitForFunction(() => !document.body.classList.contains('busy') && (document.getElementById('fp').value
    || document.getElementById('status').classList.contains('bad')));
}
async function save(p, sel) {
  const [d] = await Promise.all([p.waitForEvent('download'), p.click(sel)]);
  return { name: d.suggestedFilename(), bytes: readFileSync(await d.path()) };
}
const pdfPages = async (p, format) => ((await p.pdf({ format })).toString('latin1').match(/\/Type\s*\/Page[^s]/g) || []).length;
// The kit's text without its worked example, which is alice's key vector, as the tests use.
const own = (t) => {
  const rest = t.replace(/Check your work with this example \(not your key\):\s*password[\s\S]*?fingerprint +wcnt-6rra/g, '');
  if (rest === t) problem('kit: the worked example is missing');
  return rest;
};
const upload = (name, buffer) => ({ name, mimeType: 'application/octet-stream', buffer });

const groups = {
  async home() {
    const p = await open('home', 'index.html');
    expect((await p.$$eval('ul.tasks a', (a) => a.map((x) => x.getAttribute('href')))).join() === 'create.html,crypt.html,recover.html', 'home: leads to the three tasks');
    for (const [href, title] of [['create.html', 'Create a key'], ['crypt.html', 'Encrypt or decrypt'], ['recover.html', 'Recover']]) {
      await p.goto(`${fileUrl}index.html`);
      await p.click(`ul.tasks a[href="${href}"]`);
      expect((await p.title()) === title && (await text(p, 'nav strong')).length > 0, `home: ${href} opens`);
    }
  },

  // Every key vector, through the page.
  async vectors() {
    const p = await open('vectors', 'create.html');
    for (const v of vectors) {
      await derive(p, v);
      const got = [await p.inputValue('#key'), await p.inputValue('#pub'), await value(p, '#fp')];
      expect(got.join() === [v.identity, v.recipient, v.fingerprint].join(), `create: ${v.mode} ${JSON.stringify(v.secret).slice(0, 24)} / ${JSON.stringify(v.id)}  ${got[2]}`);
    }
  },

  async create() {
    const p = await open('create', 'create.html');
    for (const n of ['24', '8']) {
      await p.fill('#secret', '');
      await p.selectOption('#count', n);
      await p.click('#generate');
      const gen = (await p.inputValue('#secret')).split(' ');
      expect(gen.length === Number(n) && gen.every((w) => wordlist.includes(w)), `create: generates ${n} BIP-39 words`);
      expect((await text(p, '#secretcheck')) === `✓ ${n} words · ${n * 11} bits`, `create: live check after generating ${n}`);
    }
    const before = await p.inputValue('#secret');
    await p.click('#generate'); // asks; the test says no
    expect((await p.inputValue('#secret')) === before && p.dialogs.join() === 'confirm', 'create: Generate asks before replacing words');
    for (const [typed, want] of [['abandon ability nope', 'Not BIP-39 words: nope'], ['abandon ability', '2 of at least 8 words']]) {
      await p.fill('#secret', typed);
      expect((await text(p, '#secretcheck')) === want, `create: live check says "${want}"`);
    }
    await p.check('input[name=mode][value=passphrase]');
    expect((await p.isVisible('#passnote')) && !(await p.isVisible('#generate')) && (await text(p, '#secretlabel')) === 'Passphrase', 'create: passphrase mode warns, and hides Generate');
    for (const [typed, want] of [['too short', '9 of at least 20 characters'], ['  Correct  Horse\nBattery Staple, 2026! ', '✓ 35 characters'],
      ['ABANDON ability able about above absent absorb abstract', 'look like BIP-39 words']]) {
      await p.fill('#secret', typed);
      expect((await text(p, '#secretcheck')).includes(want), `create: live check says "${want}"`);
    }
    await derive(p, { ...alice, id: 'zoë' });
    expect(/plain ASCII/.test(await text(p, '#status')) && !(await p.isVisible('#keyresult')), 'create: an identifier that isn\'t ASCII is refused');
    expect(!(await p.isVisible('#s-again')) && !(await p.isVisible('#s-kit')), 'create: the next steps wait for the key');

    await derive(p, alice);
    expect(!(await p.isVisible('#key')) && (await p.isVisible('#s-again')) && (await p.isVisible('#s-kit')), 'create: the key is folded away, and the next steps appear');
    // The written copy.
    await p.focus('#again');
    expect((await p.$eval('#secret', (e) => getComputedStyle(e).color)) === 'rgba(0, 0, 0, 0)', 'create: the words are hidden while retyping them');
    const w = alice.secret.split(' ');
    for (const [typed, want] of [[`${w[0]} ${w[1]} zoo `, 'Word 3 is different'], [`${w[0]} ${w[1]} ${w[2].slice(0, 2)}`, '2 of 8 words right so far'],
      [alice.secret.toUpperCase().replaceAll(' ', '-'), '✓ Your copy is right.']]) {
      await p.fill('#again', typed);
      expect((await text(p, '#againcheck')).startsWith(want), `create: retyping says "${want}"`);
    }
    // Without shares the written copy must have been checked.
    await p.fill('#again', w.slice(0, 7).join(' '));
    await p.uncheck('#dosplit');
    await p.click('#make');
    await settled(p, '#kitstatus');
    expect(/First check your written copy/.test(await text(p, '#kitstatus')) && !(await p.$('.packet')), 'create: no kit without shares until the written copy is checked');
    await p.fill('#again', alice.secret);
    await p.click('#make');
    await p.waitForSelector('.packet');
    const kit = own(await text(p, '#kit'));
    expect((await p.$$('.packet')).length === 1 && !kit.includes(w.slice(0, 3).join(' ')) && !/age1pq1|AGE-SECRET-KEY/.test(kit), 'create: a kit without shares has no secret, no private key and no public key');
    expect((await pdfPages(p, 'Letter')) === 2, 'create: a kit without shares is 2 pages');
    await p.fill('#ident', 'x');
    expect(!(await p.isVisible('#keyresult')) && !(await p.isVisible('#s-kit')) && !(await p.$('.packet')) && (await value(p, '#key')) === '', 'create: editing the identifier forgets the key and the kit');
  },

  async kit() {
    const p = await open('kit', 'create.html');
    await p.evaluate(() => { window.print = () => { window.printed = [...document.querySelectorAll('.packet')].filter((x) => !document.body.classList.contains('one') || x.classList.contains('this')).length; }; });
    await derive(p, alice);
    await p.fill('#ktitle', 'Family documents');
    await p.fill('#kwhere', 'Google Drive, backups\nUSB drive in the desk\nThird\nFourth\nFifth\nSixth');
    await p.fill('#knotes', 'Ask Sam.');
    await p.fill('#k', '6');
    await p.click('#make');
    await settled(p, '#kitstatus');
    expect(/2 ≤ threshold ≤ shares/.test(await text(p, '#kitstatus')) && !(await p.$('.packet')) && (await p.isDisabled('#print')), 'kit: k > n is refused');
    await p.fill('#k', '3');
    const make = async () => { await p.click('#make'); await p.waitForSelector('.packet'); await settled(p, '#kitstatus'); };
    const sheetsNow = () => p.$$eval('pre.sheet', (e) => e.map((x) => x.textContent));
    await make();
    expect(/^✓ 6 packets .* All 10 combinations of 3 shares were tried/.test(await text(p, '#kitstatus')), 'kit: 6 packets for 3 of 5, every combination tried');
    const sheets = await sheetsNow();
    const parsed = sheets.flatMap((t) => sh.parseSheets(t));
    const nums = parsed.map((s) => pad3(s.number));
    expect(parsed.length === 5 && parsed.every((s, i) => sheets[i] === sh.sheetWithNote(s) && s.fingerprint === alice.fingerprint && s.label === 'Family documents' && s.identifiers.join() === alice.id),
      'kit: the sheets carry the title, identifier and fingerprint');
    expect((await sh.recover(parsed.slice(1, 4))).secret === alice.password, 'kit: 3 of the sheets give the secret back');
    // One share per packet, and none in the owner's.
    const packets = (await p.$$eval('.packet', (e) => e.map((x) => x.textContent))).map(own);
    const has = packets.map((t) => parsed.filter((s) => t.includes(sh.toHex(s.data).slice(0, 4) + ' ' + sh.toHex(s.data).slice(4, 8))).length);
    expect(has.join() === '1,1,1,1,1,0', `kit: one share in each holder's packet and none in the owner's (${has})`);
    expect(!packets.some((t) => t.includes(alice.secret) || /age1pq1|AGE-SECRET-KEY/.test(t)), 'kit: no secret and no key in any packet');
    expect(packets.every((t) => ['Google Drive, backups', 'Ask Sam.', 'recover.html', 'age -d -i identity.txt', alice.fingerprint].every((x) => t.includes(x))), 'kit: every packet says where the files are and how to recover');
    expect((await p.$$eval('.packet .qr', (e) => e.map((x) => x.getAttribute('aria-label')))).every((l, i, all) => all.length === 6 && l === 'QR code: https://derby-riveter7153.github.io/web-crypto-tools/recover.html'), 'kit: one QR code per packet, for the recovery page');
    const owner = packets.at(-1);
    const listed = [...owner.matchAll(/^([\d,]+): Recovered OK$/gm)].map((m) => m[1]);
    expect(new Set(listed).size === 10 && listed.every((l) => l.split(',').length === 3 && l.split(',').every((x) => nums.includes(x))), 'kit: the owner\'s packet lists all 10 combinations');
    expect((await p.$$eval('.packet:last-child td:first-child', (e) => e.map((x) => x.textContent))).join() === nums.join(), 'kit: the owner\'s table has the share numbers filled in');
    const gf = await save(p, '.packet:first-child .row a:nth-of-type(2)');
    expect(gf.name === `words.txt.${nums[0]}` && gf.bytes.equals(Buffer.from(parsed[0].data)), `kit: gfshare file ${gf.name}`);

    // Printing.
    for (const format of ['Letter', 'A4']) {
      const n = await pdfPages(p, format);
      expect(n === 13, `kit: 2 pages for each holder and 3 for the owner on ${format} (${n})`);
    }
    await p.emulateMedia({ media: 'print' });
    const shown = await p.evaluate(() => [...document.querySelectorAll('main > *, .packet > *')].filter((e) => e.offsetParent).map((e) => e.id || e.classList[0]));
    expect(new Set(shown).size === 2 && shown.includes('kit') && shown.includes('kitdoc'), `kit: only the packets are printed (${[...new Set(shown)]})`);
    await p.emulateMedia({ media: null });
    await p.click('.packet:nth-child(2) button');
    expect((await p.evaluate(() => window.printed)) === 1 && (await pdfPages(p, 'Letter')) === 2, 'kit: one packet can be printed alone');
    await p.evaluate(() => window.dispatchEvent(new Event('afterprint')));
    expect((await pdfPages(p, 'Letter')) === 13, 'kit: and then all of them again');
    await p.screenshot({ path: screenshot('kit'), fullPage: true });

    // Correcting the form keeps the shares; another k of n makes a new set, and says so.
    await p.fill('#ktitle', 'Corrected');
    expect(!(await p.$('.packet')) && (await p.isDisabled('#print')), 'kit: editing the form withdraws the packets');
    await make();
    const fixed = (await sheetsNow()).flatMap((t) => sh.parseSheets(t));
    expect(fixed.every((s, i) => s.label === 'Corrected' && s.setId === parsed[0].setId && Buffer.from(s.data).equals(Buffer.from(parsed[i].data))), 'kit: correcting the title keeps the same shares');
    await p.fill('#n', '4');
    await make();
    expect((await text(p, '#kitstatus')).includes(`destroy anything you printed from set ${parsed[0].setId}`), 'kit: a new set says to destroy the old one');
    await p.click('#clear'); // asks first: the shares are not printed
    expect(p.dialogs.at(-1) === 'confirm' && (await p.$('.packet')), 'kit: Clear asks while shares are unprinted');
    await p.goto(`${fileUrl}index.html`);
    expect(p.dialogs.at(-1) === 'beforeunload', 'kit: leaving with unprinted shares asks first');
  },

  // Encrypt and decrypt, opened from disk (files in memory, as Safari or Firefox do it).
  async crypt() {
    const p = await open('crypt', 'crypt.html', { init: () => { delete window.showSaveFilePicker; } });
    expect(/in memory/.test(await text(p, '.filemode')), 'crypt: a page opened from a file works in memory');
    await p.fill('#others', vectors[1].recipient);
    await p.fill('#enctext', 'for you');
    expect(!(await p.isVisible('#s-decrypt')) && (await p.isEnabled('#enctextbtn')), 'crypt: a public key alone is enough to encrypt');
    await p.click('#enctextbtn');
    await settled(p, '#encstatus');
    expect(/Set your words or key first/.test(await text(p, '#encstatus')), 'crypt: "To my key" without a key is explained');
    await p.uncheck('#tome');
    await p.click('#enctextbtn');
    await settled(p, '#encstatus');
    const forBob = await p.inputValue('#encresult textarea');
    await p.check('#tome');
    await derive(p, alice);
    expect((await value(p, '#fp')) === alice.fingerprint, 'crypt: shows the key fingerprint');
    await p.fill('#enctext', 'secret note');
    await p.click('#enctextbtn');
    await settled(p, '#encstatus');
    const armored = await p.inputValue('#encresult textarea');
    expect(armored.startsWith('-----BEGIN AGE ENCRYPTED FILE-----') && (await text(p, '#encstatus')) === 'Encrypted to 2 keys.', 'crypt: encrypts text to two keys');
    await p.fill('#others', 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p');
    await p.click('#enctextbtn');
    await settled(p, '#encstatus');
    expect(/classic/.test(await text(p, '#encstatus')), 'crypt: a classic public key is refused');
    await p.fill('#others', '');

    const photo = Buffer.from(Array.from({ length: 300000 }, (_, i) => (i * 7919) % 251));
    await p.setInputFiles('#encfile', [upload('photo.jpg', photo), upload('empty.txt', Buffer.alloc(0))]);
    await p.click('#encfilebtn');
    await settled(p, '#encstatus');
    const enc = [await save(p, '#encresult li:nth-child(1) a'), await save(p, '#encresult li:nth-child(2) a')];
    expect(enc.map((e) => e.name).join() === 'photo.jpg.age,empty.txt.age' && enc[0].bytes.subarray(0, 21).toString() === 'age-encryption.org/v1', 'crypt: encrypts several files');

    // Decrypt them together with one that can't be: the others still come out.
    await p.check('input[name=task][value=decrypt]');
    expect((await p.isVisible('#s-decrypt')) && !(await p.isVisible('#s-encrypt')), 'crypt: Decrypt shows only decrypting');
    await p.setInputFiles('#decfile', [upload('photo.jpg.age', enc[0].bytes), upload('bob.age', Buffer.from(forBob)), upload('notes.txt', Buffer.from('plain')), upload('empty.txt.age', enc[1].bytes)]);
    await p.click('#decfilebtn');
    await settled(p, '#decstatus');
    expect((await text(p, '#decstatus')) === '2 of 4 files done. Decrypted.', `crypt: a batch goes on past files that fail (${await text(p, '#decstatus')})`);
    const bad = await p.$$eval('#decresult li.bad', (e) => e.map((x) => x.textContent));
    expect(/bob.age: This file was not encrypted to this key/.test(bad[0]) && /notes.txt: This is not an age-encrypted file/.test(bad[1]), 'crypt: and says why each one failed');
    const dec = [await save(p, '#decresult li:nth-child(1) a'), await save(p, '#decresult li:nth-child(4) a')];
    expect(dec[0].name === 'photo.jpg' && dec[0].bytes.equals(photo) && dec[1].name === 'empty.txt' && dec[1].bytes.length === 0, 'crypt: identical files back');

    // With the private key, as copied from the recovery page or read from identity.txt.
    await p.check('input[name=mode][value=key]');
    expect(!(await p.isVisible('#ident')) && !(await p.isVisible('#keyresult')) && (await p.isDisabled('#decfilebtn')), 'crypt: changing the kind of key forgets the key');
    for (const [typed, want] of [['hello', 'starts AGE-SECRET-KEY-PQ-1'], ['AGE-SECRET-KEY-1QQQ', 'classic'], [alice.identity.slice(0, -1), 'damaged or incomplete']]) {
      await p.fill('#secret', typed);
      await p.click('#derive');
      await settled(p, '#status');
      expect((await text(p, '#status')).includes(want), `crypt: a wrong private key: "${want}"`);
    }
    await p.fill('#secret', `# public key: ${alice.recipient}\n${alice.identity}\n`);
    await p.click('#derive');
    await settled(p, '#status');
    await p.fill('#dectext', armored);
    await p.click('#dectextbtn');
    await settled(p, '#decstatus');
    expect((await value(p, '#fp')) === alice.fingerprint && (await p.inputValue('#decresult textarea')) === 'secret note', 'crypt: decrypts text with a pasted private key');
    await p.screenshot({ path: screenshot('crypt'), fullPage: true });
    await p.click('#clear');
    expect((await value(p, '#secret')) === '' && (await value(p, '#fp')) === '' && !(await p.isVisible('#decresult')), 'crypt: Clear all');
    await p.goto('about:blank');
    await p.goto(`${fileUrl}crypt.html#decrypt`);
    expect(await p.isVisible('#s-decrypt'), 'crypt: the recovery page\'s link opens Decrypt');
  },

  async recover() {
    const p = await open('recover', 'recover.html');
    const sheets = SV.splits[0].shares.map((s) => s.sheet);
    const go = async () => { await p.click('#recover'); await settled(p, '#status'); };
    await p.fill('#paste', sheets[0]);
    expect((await text(p, '#sharecheck')) === '1 of 3 shares (017): 2 more needed', 'recover: counts the shares as they are typed');
    await go();
    expect((await text(p, '#status')) === '1 shares; this set needs 3: 2 more', 'recover: too few');
    await p.fill('#paste', `notes\n${sheets[0]}\n${sheets[2]}\n${sheets[4]}`);
    expect((await text(p, '#sharecheck')).startsWith('✓ 3 of 3 shares'), 'recover: says when there are enough');
    await go();
    expect((await text(p, '#status')) === '✓ Recovered, and the key is the right one.', 'recover: checks the key against the sheets');
    expect((await p.inputValue('#key')) === alice.identity && (await value(p, '#fp')) === alice.fingerprint && (await value(p, '#rid')) === alice.id, 'recover: the right key');
    expect(await p.isVisible('#next'), 'recover: says how to open the files');
    const id = await save(p, '#savekey');
    expect(id.name === 'identity.txt' && id.bytes.toString() === `# public key: ${alice.recipient}\n${alice.identity}\n`, 'recover: saves identity.txt');
    expect(!(await p.isVisible('#rsecret')), 'recover: the secret is hidden until asked for');
    await p.click('#showsecret');
    expect((await p.inputValue('#rsecret')) === alice.password, 'recover: and then shown');
    await p.screenshot({ path: screenshot('recover'), fullPage: true });
    const typo = sheets[1].replace(/^(  )(.)/m, (_, a, c) => a + (c === 'f' ? 'e' : 'f'));
    await p.fill('#paste', [sheets[0], typo, sheets[2], sheets[3]].join('\n'));
    expect(!(await p.isVisible('#result')) && (await value(p, '#key')) === '' && (await value(p, '#rsecret')) === '', 'recover: editing clears the result');
    await go();
    expect((await text(p, '#notes')).includes("Check value doesn't match (a typo?), not used: share 042"), 'recover: a typo among k + 1 is set aside');
    await p.fill('#paste', [sheets[0], typo, sheets[2]].join('\n'));
    expect(/2 of 3 shares .* share 042: the check value doesn't match/.test(await text(p, '#sharecheck')), 'recover: a typo shows as it is typed');
    await go();
    expect(/^Share 042: the check value doesn't match/.test(await text(p, '#status')), 'recover: and among k is refused');
    await p.fill('#paste', '');
    // gfsplit's own files carry no identifier.
    await p.setInputFiles('#files', SV.gfsplit[0].shares.slice(0, 3).map((s) => upload(`words.txt.${pad3(s.x)}`, Buffer.from(s.hex, 'hex'))));
    await p.waitForFunction(() => document.getElementById('sharecheck').textContent);
    await go();
    expect(/Give the identifier too/.test(await text(p, '#status')) && !(await p.isVisible('#keyresult')) && !(await p.isVisible('#next')), 'recover: gfsplit files give the secret, and it asks for the identifier');
    await p.fill('#ident', alice.id);
    await go();
    expect((await p.inputValue('#key')) === alice.identity, 'recover: and with it, the key');
    // From the secret itself.
    for (const v of [alice, pass]) {
      await p.check(`input[name=mode][value=${v.mode}]`);
      await p.fill('#secret', v.secret);
      await p.fill('#ident', v.id);
      await go();
      expect((await p.inputValue('#key')) === v.identity && /Check the key fingerprint/.test(await text(p, '#status')), `recover: from the ${v.mode} itself`);
    }
    expect(!(await p.isVisible('#sharesbox')), 'recover: the share boxes are hidden then');
    await p.click('#clear');
    expect((await value(p, '#secret')) === '' && !(await p.isVisible('#result')), 'recover: Clear all');
  },

  // Words alone, as an age passphrase, from creating them to decrypting.
  async direct() {
    const p = await open('direct', 'create.html');
    const words = alice.password;
    expect((await p.isChecked('input[name=mode][value=direct]')) && (await text(p, '#identlabel')) === 'Name' && (await text(p, '#derive')) === 'Use these words', 'direct: random words are the default');
    await p.fill('#secret', words.toUpperCase().replaceAll(' ', '-'));
    await p.click('#derive');
    await settled(p, '#status');
    expect((await text(p, '#status')) === 'Give the words a name.', 'direct: asks for a name');
    await p.fill('#ident', 'Home');
    await p.click('#derive');
    await p.waitForSelector('#s-kit:visible');
    expect(!(await p.isVisible('#keyresult')) && (await value(p, '#key')) === '' && (await value(p, '#fp')) === '', 'direct: no key is made');
    await p.uncheck('#dosplit');
    await p.click('#make');
    await settled(p, '#kitstatus');
    expect(/First check your written copy/.test(await text(p, '#kitstatus')), 'direct: without shares, the written copy is checked first');
    await p.fill('#again', words);
    expect((await text(p, '#againcheck')) === '✓ Your copy is right.', 'direct: the written copy is right');
    await p.click('#make');
    await p.waitForSelector('.packet');
    const plain = await text(p, '#kit');
    expect(!plain.includes('abandon') && !/identity\.txt|ingerprint|Argon2/.test(plain) && plain.includes('| age -d | tar -x') && plain.includes('Name: home'), 'direct: the kit has no secret, and nothing about keys');
    expect((await pdfPages(p, 'Letter')) === 2, 'direct: the kit is 2 pages');
    await p.check('#dosplit');
    await p.fill('#ktitle', 'Family documents');
    await p.fill('#kwhere', 'Google Drive\nUSB drive');
    await p.click('#make');
    await p.waitForSelector('.packet:nth-child(6)');
    const sheets = await p.$$eval('pre.sheet', (e) => e.map((x) => x.textContent));
    const parsed = sheets.flatMap((t) => sh.parseSheets(t));
    expect(parsed.length === 5 && parsed.every((s) => s.mode === 'direct' && s.identifiers.join() === 'home' && s.fingerprint === null), 'direct: the sheets say "age passphrase" and the name');
    expect((await pdfPages(p, 'Letter')) === 13 && (await pdfPages(p, 'A4')) === 13, 'direct: 2 pages for each holder and 3 for the owner');
    await p.screenshot({ path: screenshot('direct-kit'), fullPage: true });

    // Three of the sheets, on the recovery page.
    const r = await open('direct recover', 'recover.html');
    await r.fill('#paste', sheets.slice(1, 4).join('\n'));
    await r.click('#recover');
    await settled(r, '#status');
    expect((await r.inputValue('#rwords')) === words && (await text(r, '#wname')).includes('“home”') && !(await r.isVisible('#keyresult')) && !(await r.isVisible('#showsecret')), 'direct: the shares give the words, and no key');
    expect((await r.isVisible('#nextwords')) && !(await r.isVisible('#nextkey')) && (await text(r, '#next')).includes('| age -d | tar -x'), 'direct: and how to open the files with them');
    expect(!/fingerprint/.test(await text(r, '#notes')), 'direct: no talk of a fingerprint');
    await r.screenshot({ path: screenshot('direct-recover'), fullPage: true });
    await r.fill('#paste', '');
    expect((await value(r, '#rwords')) === '' && !(await r.isVisible('#result')), 'direct: editing clears the words');

    // Encrypt with them, typed twice, and decrypt.
    const c = await open('direct crypt', 'crypt.html', { init: () => { delete window.showSaveFilePicker; } });
    const use = async () => { await c.click('#derive'); await settled(c, '#status'); };
    expect(!(await c.isVisible('#ident')) && (await c.isVisible('#again')), 'direct: no identifier, but the words twice to encrypt');
    await c.fill('#secret', words);
    await c.fill('#again', words.replace('abstract', 'absurd'));
    await use();
    expect(/don't hold the same words/.test(await text(c, '#status')) && (await text(c, '#againcheck')) === 'Not the same yet', 'direct: a mistyped word is caught before encrypting');
    await c.fill('#again', words.toUpperCase());
    await use();
    await c.fill('#others', vectors[1].recipient);
    await c.fill('#enctext', 'note');
    await c.click('#enctextbtn');
    await settled(c, '#encstatus');
    expect(/can't combine words with public keys/.test(await text(c, '#encstatus')), 'direct: words and public keys don\'t mix');
    await c.fill('#others', '');
    await c.click('#enctextbtn');
    await settled(c, '#encstatus');
    const armored = await c.inputValue('#encresult textarea');
    expect((await text(c, '#encstatus')) === 'Encrypted with the words.', 'direct: encrypts text');
    const photo = randomBytes(200000);
    await c.setInputFiles('#encfile', [upload('photo.jpg', photo)]);
    await c.click('#encfilebtn');
    await settled(c, '#encstatus');
    const enc = await save(c, '#encresult li a');
    expect(enc.bytes.subarray(0, 32).toString().startsWith('age-encryption.org/v1\n-> scrypt '), 'direct: a file in age\'s own passphrase format');
    // A set made for decrypting, without the second box, can't be used to encrypt.
    await c.fill('#again', '');
    await c.check('input[name=task][value=decrypt]');
    expect(!(await c.isVisible('#again')), 'direct: once is enough to decrypt');
    await use();
    await c.setInputFiles('#decfile', [upload('photo.jpg.age', enc.bytes)]);
    await c.click('#decfilebtn');
    await settled(c, '#decstatus');
    expect((await save(c, '#decresult li a')).bytes.equals(photo), 'direct: identical file back');
    await c.fill('#dectext', armored);
    await c.click('#dectextbtn');
    await settled(c, '#decstatus');
    expect((await c.inputValue('#decresult textarea')) === 'note', 'direct: decrypts text');
    await c.screenshot({ path: screenshot('direct-crypt'), fullPage: true });
    await c.check('input[name=task][value=encrypt]');
    expect(await c.isDisabled('#encfilebtn'), 'direct: words given once to decrypt aren\'t used to encrypt');
    // The wrong words, and the wrong kind of secret, are explained.
    await c.check('input[name=task][value=decrypt]');
    await c.fill('#secret', words.replace('abstract', 'absurd'));
    await use();
    await c.click('#dectextbtn');
    await settled(c, '#decstatus');
    expect(/words don't open/.test(await text(c, '#decstatus')), 'direct: wrong words are explained');
    await derive(c, alice);
    await c.click('#decfilebtn');
    await settled(c, '#decstatus');
    expect(/opens with words alone/.test(await text(c, '#decstatus')), 'direct: a key on a passphrase file is explained');
    await c.check('input[name=task][value=encrypt]');
    await c.click('#enctextbtn');
    await settled(c, '#encstatus');
    const toKey = await c.inputValue('#encresult textarea');
    await c.check('input[name=task][value=decrypt]');
    await c.check('input[name=mode][value=direct]');
    await use();
    await c.fill('#dectext', toKey);
    await c.click('#dectextbtn');
    await settled(c, '#decstatus');
    expect(/encrypted to a key/.test(await text(c, '#decstatus')), 'direct: words on a key file are explained');
  },

  offline,
};

// ---- Streaming file output, in each mode the page can pick ------------------------------------
const big = randomBytes(20 * 1024 * 1024); // 20 MB: many age chunks
const opfsRead = (p, path) => p.evaluate(async (parts) => {
  let d = await navigator.storage.getDirectory();
  for (const part of parts.slice(0, -1)) d = await d.getDirectoryHandle(part);
  const f = await (await d.getFileHandle(parts.at(-1))).getFile();
  const url = await new Promise((r) => { const fr = new FileReader(); fr.onload = () => r(fr.result); fr.readAsDataURL(f); });
  return url.slice(url.indexOf(',') + 1);
}, path).then((b64) => Buffer.from(b64, 'base64'));
const opfsList = (p) => p.evaluate(async () => {
  const out = [];
  const walk = async (d, pre) => { for await (const [n, h] of d.entries()) { if (h.kind === 'directory') await walk(h, `${pre}${n}/`); else out.push(pre + n); } };
  await walk(await navigator.storage.getDirectory(), '');
  return out.sort();
});
const encrypt = async (p, ...files) => { await p.check('input[name=task][value=encrypt]'); await p.setInputFiles('#encfile', files); await p.click('#encfilebtn'); await settled(p, '#encstatus'); };
const decrypt = async (p, ...files) => { await p.check('input[name=task][value=decrypt]'); await p.setInputFiles('#decfile', files); await p.click('#decfilebtn'); await settled(p, '#decstatus'); };
const damaged = (b) => { const x = Buffer.from(b); x[x.length - 1000] ^= 1; return x; };

// Chrome and Edge. The real dialogs can't be clicked in a test, so they are replaced by ones that
// "choose" a file or folder in private storage; everything after that is the real code.
groups.picker = async () => {
  const p = await open('picker', 'crypt.html', { where: 'http', init: () => {
    window.showSaveFilePicker = async ({ suggestedName }) => (await navigator.storage.getDirectory()).getFileHandle(`picked-${suggestedName}`, { create: true });
    window.showDirectoryPicker = async () => {
      if (window.cancel) throw new DOMException('no', 'AbortError');
      return (await navigator.storage.getDirectory()).getDirectoryHandle('folder', { create: true });
    };
  } });
  await derive(p, alice);
  expect(/You choose where to save/.test(await text(p, '.filemode')), 'picker: mode shown');
  await encrypt(p, upload('big.bin', big));
  expect((await text(p, '#encstatus')) === 'Encrypted to 1 key. Saved as picked-big.bin.age.', 'picker: encrypted file saved where chosen');
  const enc = await opfsRead(p, ['picked-big.bin.age']);
  await decrypt(p, upload('big.bin.age', enc));
  expect(sha(await opfsRead(p, ['picked-big.bin'])) === sha(big), 'picker: 20 MB decrypts to identical bytes');
  await decrypt(p, upload('bad.age', damaged(enc)));
  expect(!(await opfsList(p)).includes('picked-bad') && /damaged or incomplete/.test(await text(p, '#decstatus')), 'picker: damaged file reported, and the new empty file removed');
  await p.evaluate(async () => { const w = await (await (await navigator.storage.getDirectory()).getFileHandle('picked-bad', { create: true })).createWritable(); await w.write('keep me'); await w.close(); });
  await decrypt(p, upload('bad.age', damaged(enc)));
  expect((await opfsRead(p, ['picked-bad'])).toString() === 'keep me', 'picker: existing file kept when decryption fails');
  // Several files go into a folder; nothing there is replaced.
  await encrypt(p, upload('a.txt', Buffer.from('one')), upload('b', Buffer.from('two')));
  const [a, b] = [await opfsRead(p, ['folder', 'a.txt.age']), await opfsRead(p, ['folder', 'b.age'])];
  const three = [upload('a.txt.age', a), upload('bad.age', damaged(enc)), upload('b.age', b)];
  await decrypt(p, ...three);
  await decrypt(p, ...three);
  const list = (await opfsList(p)).filter((f) => f.startsWith('folder/')).join();
  expect(list === 'folder/a (2).txt,folder/a.txt,folder/a.txt.age,folder/b,folder/b (2),folder/b.age', `folder: several files, none replaced, nothing left of the damaged one (${list})`);
  expect((await opfsRead(p, ['folder', 'a (2).txt'])).toString() === 'one' && (await text(p, '#decstatus')) === '2 of 3 files done. Decrypted.', 'folder: contents, and the count');
  await p.evaluate(() => { window.cancel = true; });
  await decrypt(p, ...three);
  expect((await text(p, '#decstatus')) === 'Cancelled.' && (await p.isEnabled('#decfilebtn')), 'folder: cancelling the dialog');
};

// Safari's FileSystemWritableFileStream (as found from a Mac): a typed-array view is written
// from the start of its buffer, not from where the view begins. Emulated here, Safari only
// partly: the page must still write correct files through it.
function safariWriter() {
  delete window.showSaveFilePicker;
  const real = FileSystemFileHandle.prototype.createWritable;
  FileSystemFileHandle.prototype.createWritable = async function (...args) {
    const w = (await real.apply(this, args)).getWriter();
    const bug = (x) => (ArrayBuffer.isView(x) ? new Uint8Array(x.buffer, 0, x.byteLength) : x);
    return new WritableStream({ write: (c) => w.write(bug(c)), close: () => w.close(), abort: (r) => w.abort(r) });
  };
}

// Private storage, written directly (createWritable) and through the worker
// (createSyncAccessHandle, as older Safari needs).
for (const [label, init] of [
  ['opfs', () => { delete window.showSaveFilePicker; }],
  ['opfs-worker', () => { delete window.showSaveFilePicker; delete FileSystemFileHandle.prototype.createWritable; }],
  ['opfs-safari', safariWriter],
]) {
  groups[label] = async () => {
    const p = await open(label, 'crypt.html', { where: 'http', init });
    await derive(p, alice);
    const modeText = await text(p, '.filemode');
    expect(/private storage/.test(modeText) && modeText.includes(label === 'opfs-worker' ? '(via a worker)' : '(direct)'), `${label}: mode shown`);
    await encrypt(p, upload('big.bin', big), upload('small', Buffer.from('small')));
    const enc = await save(p, '#encresult li:nth-child(1) a');
    const small = await save(p, '#encresult li:nth-child(2) a');
    expect(enc.name === 'big.bin.age' && (await opfsList(p)).join() === 'age-output/encrypt-0,age-output/encrypt-1', `${label}: encrypted into private storage`);
    await decrypt(p, upload('big.bin.age', enc.bytes), upload('small.age', small.bytes));
    const dec = [await save(p, '#decresult li:nth-child(1) a'), await save(p, '#decresult li:nth-child(2) a')];
    expect(dec[0].name === 'big.bin' && sha(dec[0].bytes) === sha(big) && dec[1].bytes.toString() === 'small', `${label}: 20 MB decrypts to identical bytes, and a second file`);
    await decrypt(p, upload('bad.age', damaged(enc.bytes)));
    expect((await p.isHidden('#decresult')) && !(await opfsList(p)).some((f) => f.includes('decrypt')), `${label}: a damaged file leaves no output, and the last results are gone`);
    await p.click('#clear');
    await p.waitForTimeout(300);
    expect((await opfsList(p)).length === 0, `${label}: Clear all empties private storage`);
  };
}

// ---- Offline: install from a server, then use every page with the network cut -------------------
async function offline() {
  const site = await serve();
  const ctx = await browser.newContext();
  const p = await ctx.newPage();
  p.setDefaultTimeout(90000);
  p.on('console', (m) => { if (m.type() === 'error') problem(`console error (served): ${m.text()}`); });
  p.on('pageerror', (e) => problem(`page error (served): ${e.message}`));
  const installed = () => p.waitForFunction(() => document.getElementById('offline').textContent.startsWith('✓'));
  await p.goto(site.origin);
  await installed();
  const sums = readFileSync(join(docs, 'SHA256SUMS'), 'utf8').trim().split('\n').map((l) => l.split('  ')[1]);
  expect(sums.filter((f) => !f.includes('/') && f !== 'sw.js').every((f) => site.served.includes(`/${f}`)), 'offline: every file was fetched for the cache');
  expect(/^Release \d+\. Each release is also kept unchanged/.test(await text(p, '#release')), 'offline: the page names its release');
  // The frozen copy gets its own worker and cache, which the main page's worker leaves alone.
  const frozen = [...new Set(sums.filter((f) => /^v\d+\//.test(f)).map((f) => f.split('/')[0]))];
  expect(frozen.length > 0, `offline: frozen copies listed in SHA256SUMS: ${frozen.join(', ')}`);
  for (const d of frozen) {
    await p.goto(`${site.origin}${d}/`);
    await installed();
    expect(/the frozen copy/.test(await text(p, '#release')), `${d}: says it is the frozen copy, and installs for offline use`);
  }
  await p.goto(site.origin);
  await p.reload();
  await site.stop();
  await ctx.setOffline(true);
  for (const base of ['', ...frozen.map((d) => `${d}/`)]) {
    const at = base || 'main';
    await p.goto(`${site.origin}${base}`);
    expect(await p.isVisible('ul.tasks'), `offline ${at}: home loads with the network cut and the server stopped`);
    await p.goto(`${site.origin}${base}create.html`);
    await derive(p, alice);
    expect((await p.inputValue('#key')) === alice.identity, `offline ${at}: creates the right key`);
    await p.goto(`${site.origin}${base}crypt.html`);
    expect((await p.title()) === 'Encrypt or decrypt', `offline ${at}: encrypt or decrypt loads`);
    await p.goto(`${site.origin}${base}recover.html`);
    await p.fill('#paste', [0, 1, 2].map((i) => SV.splits[0].shares[i].sheet).join('\n'));
    await p.click('#recover');
    await settled(p, '#status');
    expect((await p.inputValue('#key')) === alice.identity, `offline ${at}: recovers from shares`);
  }
}

const only = process.env.ONLY?.split(',');
const queue = Object.entries(groups).filter(([n]) => !only || only.includes(n));
await Promise.all(Array.from({ length: 4 }, async () => { // four at a time: each key takes 256 MiB
  for (let g = queue.shift(); g; g = queue.shift()) {
    try { await g[1](); } catch (e) { problem(`${g[0]}: ${e.stack.split('\n').slice(0, 6).join('\n      ')}`); }
  }
}));
await browser.close();
await main.stop();
console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exit(failed ? 1 : 0);
