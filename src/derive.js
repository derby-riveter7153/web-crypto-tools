// Deterministic age identity derivation: BIP-39 words or a passphrase, plus an identifier
// -> AGE-SECRET-KEY-PQ-1...
//
// This file is the reference implementation of spec/key.md. Every value here changes the
// derived key: changing any of them is a new scheme version, never an edit to v1.

import { argon2id, createSHA256 } from 'hash-wasm';
import { bech32 } from '@scure/base';
import { wordlist } from '@scure/bip39/wordlists/english.js';

export const SPEC = Object.freeze({
  version: 1,
  // Salt = first 16 bytes of SHA-256(UTF-8(domain) || UTF-8(canonical identifier)).
  // 16 bytes because libsodium's crypto_pwhash accepts no other salt length.
  // The string names the scheme and its parameters; it is hashed as a literal.
  domain: 'web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1',
  minWords: 8, // 8 words x 11 bits = 88 bits
  minPassphraseChars: 20, // code points, after normalization
  argon2: Object.freeze({
    variant: 'argon2id',
    version: 0x13, // hash-wasm always uses 0x13; recorded here for the spec only
    memoryKiB: 262144, // 256 MiB
    iterations: 3,
    parallelism: 1,
    hashLength: 32,
  }),
  hrp: 'age-secret-key-pq-',
});

export { wordlist }; // BIP-39 English, 2048 words
export const BITS_PER_WORD = 11;

const index = new Set(wordlist);
const byPrefix = new Map(wordlist.map((w) => [w.slice(0, 4), w])); // first 4 letters are unique
const utf8 = (s) => new TextEncoder().encode(s);

// Lowercase each code point on its own: Unicode default full mapping, no context or locale.
const lowerEach = (s) => Array.from(s, (c) => c.toLowerCase()).join('');

// Whitespace trimmed from the identifier, spelled out (the same set as JavaScript's \s) so
// that ports don't depend on their language's idea of whitespace.
const WS = '[\\t\\n\\v\\f\\r \\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]+';
const TRIM = new RegExp(`^${WS}|${WS}$`, 'gu');
const RUNS = new RegExp(WS, 'gu');

// Input that can't be turned into a password: not BIP-39 words, too few, or too short.
export class InputError extends Error {}
export class WordError extends InputError {}
export class PassphraseError extends InputError {}
export class IdentifierError extends InputError {}

// One token to a BIP-39 word: an exact word, or else the one word that a token of 4 or
// more letters is the start of. Anything else is not a word.
function resolve(token) {
  if (index.has(token)) return token;
  if (token.length >= 4) {
    const w = byPrefix.get(token.slice(0, 4));
    if (w && w.startsWith(token)) return w;
  }
  return null;
}

// Free-form input to BIP-39 words. Words are runs of letters; everything else (spaces,
// hyphens, punctuation, digits, line breaks) only separates them. Case is ignored.
// Returns { words, errors }: errors lists the tokens that are not BIP-39 words.
export function parseWords(input) {
  const tokens = lowerEach(input.normalize('NFKD')).match(/[\p{L}\p{M}]+/gu) ?? [];
  const words = [];
  const errors = [];
  for (const t of tokens) {
    const w = resolve(t);
    if (w) words.push(w);
    else errors.push(t);
  }
  return { words, errors };
}

// The canonical encoding: full lowercase BIP-39 words joined by single spaces (pure ASCII).
// Throws WordError if the input contains a non-word or has too few words.
export function canonicalWords(input) {
  const { words, errors } = parseWords(input);
  if (errors.length) throw new WordError(`not BIP-39 words: ${errors.join(', ')}`);
  if (words.length < SPEC.minWords) throw new WordError(`${words.length} words; at least ${SPEC.minWords} are needed`);
  return words.join(' ');
}

// Unconstrained mode: NFKD, surrounding whitespace removed, inner whitespace runs replaced by
// one space. Case and punctuation are kept. A canonical word string passes through unchanged.
export function canonicalPassphrase(input) {
  const p = input.normalize('NFKD').replace(TRIM, '').replace(RUNS, ' ');
  const n = Array.from(p).length; // code points
  if (n < SPEC.minPassphraseChars) {
    throw new PassphraseError(`${n} characters; at least ${SPEC.minPassphraseChars} are needed`);
  }
  return p;
}

export const MODES = Object.freeze(['words', 'passphrase']);

// The password string for a secret typed in the given input mode.
export function passwordFor(secret, mode = 'words') {
  if (mode === 'words') return canonicalWords(secret);
  if (mode === 'passphrase') return canonicalPassphrase(secret);
  throw new Error(`unknown input mode: ${mode}`);
}

// The key fingerprint: the last 8 characters of the public key (the end of its Bech32
// checksum), as two groups of 4. Safe to print: it comes from the public key.
export function fingerprint(recipient) {
  if (!/^age1pq1[02-9ac-hj-np-z]{8,}$/.test(recipient)) throw new Error('not an age1pq1… public key');
  const t = recipient.slice(-8);
  return `${t.slice(0, 4)}-${t.slice(4)}`;
}

// Surrounding whitespace removed, then printable ASCII only (U+0020 to U+007E), with A-Z
// lowercased. No Unicode tables are involved, so every implementation gets the same bytes.
// Throws IdentifierError for any other character; an empty result is returned as ''.
export function canonicalIdentifier(id) {
  const s = id.replace(TRIM, '');
  const bad = Array.from(s).find((c) => c < ' ' || c > '~');
  if (bad !== undefined) {
    const u = `U+${bad.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
    const shown = /[\p{L}\p{N}\p{P}\p{S}]/u.test(bad) ? `"${bad}" (${u})` : u;
    throw new IdentifierError(`the identifier must be plain ASCII (letters, digits, punctuation, spaces); ${shown} is not`);
  }
  return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

// Uniformly random words: 2048 = 2^11 divides 2^16, so masking 16 random bits is unbiased.
export function generateWords(count = SPEC.minWords) {
  const r = crypto.getRandomValues(new Uint16Array(count));
  return Array.from(r, (x) => wordlist[x & 0x7ff]);
}

export async function saltFor(identifier) {
  const h = await createSHA256();
  h.init().update(utf8(SPEC.domain)).update(utf8(canonicalIdentifier(identifier)));
  return h.digest('binary').slice(0, 16);
}

export function encodeIdentity(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
  // Original Bech32 (not Bech32m); `false` lifts the 90-character limit.
  return bech32.encode(SPEC.hrp, bech32.toWords(seed), false).toUpperCase();
}

// secret: BIP-39 words or a passphrase, as typed; mode: 'words' or 'passphrase'.
export async function derive(secret, identifier, { mode = 'words', params = SPEC.argon2 } = {}) {
  const password = passwordFor(secret, mode);
  if (!canonicalIdentifier(identifier)) throw new Error('identifier is empty');
  const salt = await saltFor(identifier);
  const seed = await argon2id({
    password: utf8(password),
    salt,
    memorySize: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: params.hashLength,
    outputType: 'binary',
  });
  return { password, salt, seed, identity: encodeIdentity(seed) };
}
