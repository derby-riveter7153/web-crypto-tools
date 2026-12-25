// age encryption and decryption with typage (age-encryption, age's official TypeScript
// implementation), restricted to post-quantum recipients, or a passphrase.
//
// What encrypts is a list of public keys, or { passphrase } (age allows no other recipient beside
// one); what decrypts is a private key, or { passphrase }.

import { Encrypter, Decrypter, identityToRecipient, armor } from 'age-encryption';
// Not in typage's public exports; importing the file gives the same module instance.
import { forceWebCryptoOff } from '../node_modules/age-encryption/dist/x25519.js';

// typage uses WebCrypto's X25519 where it can. Where crypto.subtle is missing (a page that
// isn't a secure context), make it use its pure-JS fallback instead of failing.
if (!globalThis.crypto?.subtle) forceWebCryptoOff(true);

export { identityToRecipient };

const ARMOR_BEGIN = '-----BEGIN AGE ENCRYPTED FILE-----';
const PQ_PREFIX = 'age1pq1';

export class RecipientError extends Error {}

// Recipients typed by the user, one per line or separated by spaces or commas; lines starting
// with # are comments. Only post-quantum recipients are allowed: age accepts a mix, but a file
// is then only as strong as its weakest recipient, so a classic key would undo the PQ protection.
export function parseRecipients(text) {
  const out = [];
  for (const line of text.split('\n')) {
    const body = line.replace(/#.*/, '');
    for (const r of body.split(/[\s,]+/).filter(Boolean)) {
      const lower = r.toLowerCase();
      if (!lower.startsWith(PQ_PREFIX)) {
        throw new RecipientError(lower.startsWith('age1')
          ? `${short(r)} is a classic (non-post-quantum) key. Only age1pq1… keys can be added: mixing in a classic key would make the file only as strong as that key.`
          : `${short(r)} is not an age post-quantum public key (age1pq1…).`);
      }
      out.push(lower);
    }
  }
  return [...new Set(out)];
}

const short = (r) => (r.length > 24 ? `${r.slice(0, 16)}…${r.slice(-6)}` : r);

function encrypter(recipients) {
  if (recipients.passphrase) {
    const e = new Encrypter();
    e.setPassphrase(recipients.passphrase);
    return e;
  }
  if (!recipients.length) throw new RecipientError('Add at least one recipient.');
  const e = new Encrypter();
  for (const r of recipients) {
    try {
      e.addRecipient(r);
    } catch (err) {
      throw new RecipientError(`${short(r)} is not a valid public key (${err.message}).`);
    }
  }
  return e;
}

// File (or Blob) -> stream of the encrypted file, binary age format. Nothing is held whole.
export async function encryptStream(file, recipients) {
  return encrypter(recipients).encrypt(file.stream());
}

// Convenience for tests: the whole encrypted file as a Blob.
export async function encryptFile(file, recipients) {
  return new Response(await encryptStream(file, recipients)).blob();
}

// Text -> ASCII-armored age file.
export async function encryptText(text, recipients) {
  return armor.encode(await encrypter(recipients).encrypt(text));
}

function decrypter(identity) {
  const d = new Decrypter();
  if (identity.passphrase) d.addPassphrase(identity.passphrase);
  else d.addIdentity(identity);
  return d;
}

// Whether an age file's header, given its first bytes, asks for a passphrase.
const asksPassphrase = (head) => /^age-encryption\.org\/v1\n-> scrypt /.test(new TextDecoder('latin1').decode(head.subarray(0, 64)));

// typage's errors, in words a person can act on.
function friendly(err, identity, head) {
  const m = err?.message ?? '';
  if (/no identity matched/.test(m)) {
    const direct = asksPassphrase(head);
    if (direct && identity.passphrase) return new Error('These words don\'t open this file.');
    if (direct) return new Error('This file opens with words alone (an age passphrase), not a key. In step 1, choose “Words”.');
    if (identity.passphrase) return new Error('This file was encrypted to a key, so the words alone don\'t open it. In step 1, choose “Words and identifier”, or the private key.');
    return new Error('This file was not encrypted to this key.');
  }
  if (/invalid version/.test(m)) return new Error('This is not an age-encrypted file.');
  if (/invalid tag|final chunk is empty|ciphertext is too small|ciphertext size is invalid|invalid header|invalid stanza|base64|armor/i.test(m)) {
    return new Error(`This file is damaged or incomplete, so it can't be decrypted. Nothing was saved. (${m})`);
  }
  return err;
}

// File (binary or armored) -> stream of the decrypted file. Binary files stream; armored
// files are text and normally small, so they are decoded whole. Errors that turn up partway
// (a damaged or truncated file) arrive as errors on the stream, after earlier chunks.
export async function decryptStream(file, identity) {
  let head = new Uint8Array(await file.slice(0, 64).arrayBuffer());
  try {
    if (new TextDecoder('latin1').decode(head).trimStart().startsWith(ARMOR_BEGIN)) {
      const data = armor.decode((await file.text()).replace(/\r\n?/g, '\n').trim());
      head = data;
      return new Blob([await decrypter(identity).decrypt(data)]).stream();
    }
    return mapErrors(await decrypter(identity).decrypt(file.stream()), identity, head);
  } catch (err) {
    throw friendly(err, identity, head);
  }
}

// Convenience for tests: the whole decrypted file as a Blob.
export async function decryptFile(file, identity) {
  return new Response(await decryptStream(file, identity)).blob();
}

function mapErrors(stream, identity, head) {
  const reader = stream.getReader();
  return new ReadableStream({
    async pull(c) {
      try {
        const { done, value } = await reader.read();
        if (done) c.close();
        else c.enqueue(value);
      } catch (err) {
        c.error(friendly(err, identity, head));
      }
    },
    cancel: (r) => reader.cancel(r),
  });
}

// Armored text -> decrypted text.
export async function decryptText(armored, identity) {
  const text = armored.replace(/\r\n?/g, '\n').trim();
  if (!text.startsWith(ARMOR_BEGIN)) throw new Error(`Paste the whole armored file, starting with ${ARMOR_BEGIN}`);
  let head = new Uint8Array();
  try {
    const data = armor.decode(text);
    head = data;
    return await decrypter(identity).decrypt(data, 'text');
  } catch (err) {
    throw friendly(err, identity, head);
  }
}
