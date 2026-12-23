// Bundles src/ into self-contained pages (PAGES, below; libraries vendored, CSP hashes filled in),
// plus the service worker, manifest and icons for offline use, and docs/SHA256SUMS.
// The output is committed, so GitHub Pages needs no build step. Run: npm run build
//
// Releases: RELEASE numbers the pages. `npm run freeze` also copies the build into
// docs/v<RELEASE>/, once: a frozen copy is never rebuilt or changed (DESIGN.md section 5.1),
// and its files keep their lines in docs/SHA256SUMS.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync, readdirSync } from 'node:fs';

export const RELEASE = 1;
const freeze = process.argv.includes('--freeze');

const cspHash = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;

// The key-derivation worker is bundled first and embedded in the page as a string; the page
// starts it from a blob: URL, which works for a page opened from a file too.
const worker = await build({
  entryPoints: ['src/derive-worker.js'],
  bundle: true,
  format: 'iife',
  minify: true,
  legalComments: 'inline',
  target: 'es2020',
  write: false,
});

const style = readFileSync('src/style.css', 'utf8');

// The newest frozen copy, for the recovery kit: its URL and the SHA-256
// of its SHA256SUMS (which lists the SHA-256 of each of its files).
const PAGE = 'https://derby-riveter7153.github.io/web-crypto-tools/';
const frozenDirs = () => (existsSync('docs') ? readdirSync('docs').filter((d) => /^v\d+$/.test(d)).sort((a, b) => a.slice(1) - b.slice(1)) : []);
const lastFrozen = frozenDirs().at(-1);
const FROZEN = lastFrozen
  ? { url: `${PAGE}${lastFrozen}/`, sums: createHash('sha256').update(readFileSync(`docs/${lastFrozen}/SHA256SUMS`)).digest('hex') }
  : null;

// Each page is src/<name>.html (its body) in src/layout.html, with src/<name>-app.js.
const PAGES = [
  { file: 'index.html', name: 'home', link: './', nav: 'Home', title: 'web-crypto-tools' },
  { file: 'create.html', name: 'create', nav: 'Create a key', title: 'Create a key' },
  { file: 'crypt.html', name: 'crypt', nav: 'Encrypt or decrypt', title: 'Encrypt or decrypt' },
  { file: 'recover.html', name: 'recover', nav: 'Recover', title: 'Recover a key' },
];
const nav = (here) => PAGES.map((p) => (p === here ? `<strong aria-current="page">${p.nav}</strong>` : `<a href="${p.link ?? p.file}">${p.nav}</a>`)).join(' · ');

async function page(p) {
  const { outputFiles } = await build({
    define: { __DERIVE_WORKER__: JSON.stringify(worker.outputFiles[0].text), __RELEASE__: String(RELEASE), __FROZEN__: JSON.stringify(FROZEN) },
    entryPoints: [`src/${p.name}-app.js`],
    bundle: true,
    format: 'iife',
    minify: true,
    legalComments: 'inline',
    target: 'es2020',
    write: false,
  });
  // Keep the inline script from closing its own <script> element.
  const script = outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
  return readFileSync('src/layout.html', 'utf8')
    .replace('{{TITLE}}', p.title)
    .replace('{{NAME}}', p.name)
    .replace('{{NAV}}', () => nav(p))
    .replace('{{BODY}}\n', () => readFileSync(`src/${p.name}.html`, 'utf8'))
    .replace('{{SCRIPT_HASH}}', cspHash(script))
    .replace('{{STYLE_HASH}}', cspHash(style))
    .replace('{{STYLE}}', () => style)
    .replace('{{SCRIPT}}', () => script);
}

// Files served from docs/. The service worker caches all of them for offline use.
const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const files = {
  ...Object.fromEntries(await Promise.all(PAGES.map(async (p) => [p.file, Buffer.from(await page(p))]))),
  'manifest.webmanifest': readFileSync('src/manifest.webmanifest'),
  'icon-180.png': readFileSync('src/icon-180.png'),
  'icon-192.png': readFileSync('src/icon-192.png'),
  'icon-512.png': readFileSync('src/icon-512.png'),
  'opfs-worker.js': readFileSync('src/opfs-worker.js'),
};
const version = sha256(Object.entries(files).map(([n, b]) => `${sha256(b)}  ${n}\n`).join('')).slice(0, 16);
files['sw.js'] = Buffer.from(readFileSync('src/sw.js', 'utf8')
  .replace('{{VERSION}}', version)
  .replace('{{FILES}}', JSON.stringify(['./', ...Object.keys(files)])));

mkdirSync('docs', { recursive: true });
for (const old of ['shares.html', 'kit.html']) rmSync(`docs/${old}`, { force: true }); // pages before the rework
for (const [name, bytes] of Object.entries(files)) writeFileSync(`docs/${name}`, bytes);

if (freeze) {
  const dir = `docs/v${RELEASE}`;
  if (existsSync(dir)) throw new Error(`${dir} exists: a frozen copy is never rebuilt. Raise RELEASE for a new one.`);
  mkdirSync(dir);
  // The same files: the service worker caches by its own location, so it serves this copy.
  for (const [name, bytes] of Object.entries(files)) writeFileSync(`${dir}/${name}`, bytes);
  writeFileSync(`${dir}/SHA256SUMS`, Object.entries(files).map(([n, b]) => `${sha256(b)}  ${n}\n`).join(''));
}

// Every file served, frozen copies included (read from disk, never rewritten).
const frozen = frozenDirs();
const lines = Object.entries(files).map(([n, b]) => `${sha256(b)}  ${n}\n`);
for (const d of frozen) {
  for (const n of readdirSync(`docs/${d}`).sort()) lines.push(`${sha256(readFileSync(`docs/${d}/${n}`))}  ${d}/${n}\n`);
}
const sums = lines.join('');
writeFileSync('docs/SHA256SUMS', sums);
process.stdout.write(sums);
