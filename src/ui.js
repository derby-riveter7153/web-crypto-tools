// What every page shares: small DOM helpers, the secret box and its live check, deriving a
// key, and the footer with offline support.
import {
  parseWords, passwordFor, canonicalPassphrase, canonicalIdentifier, fingerprint, SPEC, BITS_PER_WORD,
} from './derive.js';
import { identityToRecipient } from './agefile.js';
import { deriveIdentity } from './derive-client.js';
import { releaseNote } from './release.js';

export const $ = (id) => document.getElementById(id);
export function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}
export function say(node, msg, bad = false) {
  node.textContent = msg;
  node.classList.toggle('bad', bad);
}
export function mark(node, msg, cls = '') {
  node.textContent = msg;
  node.className = `check ${cls}`;
}
export const sentence = (s) => s[0].toUpperCase() + s.slice(1);

// Let the browser paint a busy state before long work occupies the main thread.
export const nextPaint = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));

export async function copyText(text, node) {
  try {
    await navigator.clipboard.writeText(text);
    say(node, 'Copied to clipboard.');
  } catch {
    say(node, 'Clipboard unavailable: select the text and copy it.', true);
  }
}

/** Disable a button and show the page as busy while fn runs; errors go to msgEl. */
export async function busy(btn, msgEl, fn) {
  btn.disabled = true;
  document.body.classList.add('busy');
  try {
    await nextPaint();
    await fn();
  } catch (e) {
    say(msgEl, sentence(e.message), true);
  } finally {
    btn.disabled = false;
    document.body.classList.remove('busy');
  }
}

// The kinds of secret (the radios named "mode"): 'direct', BIP-39 words that are an age passphrase
// as they are; 'words' and 'passphrase', made into a key together with an identifier; and 'key',
// a private key.

/** The secret as it is used: canonical words, or a normalized passphrase. */
export const canonicalSecret = (text, mode) => passwordFor(text, mode === 'direct' ? 'words' : mode);

/** A key from what was typed: { identity, recipient, fingerprint, id, mode }. */
export async function deriveKey(secret, identifier, mode) {
  const identity = await deriveIdentity(secret, identifier, mode);
  const recipient = await identityToRecipient(identity);
  return { identity, recipient, fingerprint: fingerprint(recipient), id: canonicalIdentifier(identifier), mode };
}

const PRIVATE = /AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]+/i;
/** A key from a pasted private key, or a whole identity.txt. */
export async function readPrivateKey(text) {
  const m = PRIVATE.exec(text.replace(/^\s*#.*$/gm, '').replace(/\s/g, '')); // not its comments
  if (!m) {
    throw new Error(/AGE-SECRET-KEY-1/i.test(text) ? 'That is a classic age key. This page uses post-quantum keys (AGE-SECRET-KEY-PQ-1…).'
      : 'Paste the private key: it starts AGE-SECRET-KEY-PQ-1…');
  }
  const identity = m[0].toUpperCase();
  let recipient;
  try {
    recipient = await identityToRecipient(identity);
  } catch {
    throw new Error('That private key is damaged or incomplete.');
  }
  return { identity, recipient, fingerprint: fingerprint(recipient), id: null, mode: 'key' };
}

/** What the live check says about a secret as typed: [message, 'ok' | 'bad' | '']. */
export function checkSecret(text, mode) {
  if (!text.trim() || mode === 'key') return ['', ''];
  const { words, errors } = parseWords(text);
  if (mode !== 'passphrase') {
    if (errors.length) return [`Not BIP-39 words: ${errors.join(', ')}`, 'bad'];
    if (words.length < SPEC.minWords) return [`${words.length} of at least ${SPEC.minWords} words`, 'bad'];
    return [`✓ ${words.length} words · ${words.length * BITS_PER_WORD} bits`, 'ok'];
  }
  try {
    const p = canonicalPassphrase(text);
    const hint = !errors.length && words.length >= SPEC.minWords && words.join(' ') !== p
      ? ' · these look like BIP-39 words: choose words above, and case and separators won\'t matter' : '';
    return [`✓ ${Array.from(p).length} characters${hint}`, 'ok'];
  } catch (e) {
    return [`${/^\d+/.exec(e.message)[0]} of at least ${SPEC.minPassphraseChars} characters`, 'bad'];
  }
}

const LABELS = { direct: 'Words (BIP-39)', words: 'Words (BIP-39)', passphrase: 'Passphrase', key: 'Private key (AGE-SECRET-KEY-PQ-1…)' };

/**
 * The secret box: #secret with its label and live check, and the radios named "mode".
 * onEdit runs when the secret or its kind changes, onMode(mode) also at the start.
 */
export function secretForm({ onEdit, onMode = () => {} }) {
  const mode = () => document.querySelector('input[name=mode]:checked').value;
  const check = () => mark($('secretcheck'), ...checkSecret($('secret').value, mode()));
  const show = () => {
    $('secretlabel').textContent = LABELS[mode()] ?? LABELS.words;
    check();
    onMode(mode());
  };
  $('secret').addEventListener('input', () => { check(); onEdit(); });
  for (const r of document.querySelectorAll('input[name=mode]')) r.addEventListener('change', () => { onEdit(); show(); });
  return {
    mode,
    show, // call once the page is set up: the browser may have restored the choice on reload
    set: (text) => { $('secret').value = text; check(); onEdit(); },
  };
}

/** The footer: the release, and offline support (which a copy opened from a file doesn't need). */
export function footer() {
  $('release').textContent = releaseNote();
  const node = $('offline');
  if (!('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost'))) return;
  navigator.serviceWorker.register('sw.js').then(
    () => navigator.serviceWorker.ready.then(() => {
      node.textContent = '✓ Saved for offline use. To get an app icon on iPhone: Share → Add to Home Screen.';
    }),
    (e) => { node.textContent = `Offline use unavailable: ${e.message}`; },
  );
}
