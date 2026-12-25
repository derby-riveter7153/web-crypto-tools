"""The recovery kit as text.

A port of src/kit.js: the same checks and the same text, byte for byte (vectors/kit.json is
made by src/kit.js and tests/test_kit.py checks this module against it). The kit holds no
secret and no public key: only what a recovery needs.
"""
from __future__ import annotations

import re

from . import bech32, keyspec

PAGE = "https://derby-riveter7153.github.io/web-crypto-tools/"
RECOVER = PAGE + "recover.html"
REPO = "https://github.com/derby-riveter7153/web-crypto-tools"
# "direct": BIP-39 words used as an age passphrase as they are; its id is only a name for them.
MODE_NAMES = {"words": "BIP-39 words", "passphrase": "passphrase", "direct": "age passphrase"}
# The newest frozen copy of the pages (docs/v1/) and the SHA-256 of its SHA256SUMS.
# tests/test_kit.py checks it against docs/.
FROZEN = {"url": PAGE + "v1/", "sums": "cd4471c2972ffcb2b2f8c8d4e904fe256669f9015616e9587150867120615147"}


class KitError(ValueError):
    pass


def check_recipient(text: str) -> str:
    """A public key as age prints it (lowercase), checked: age1pq1…, Bech32 checksum intact."""
    whole = re.sub(r"\s+", "", text).lower()
    if not whole:
        raise KitError("Give the public key (age1pq1…).")
    if "age-secret-key-" in whole:
        raise KitError("That is a private key (AGE-SECRET-KEY-…), which nobody else should see. "
                       "Give the public key, age1pq1….")
    # The key may come with a label, such as "public key: age1pq1…" from wct key.
    at = whole.find("age1pq1")
    if at < 0:
        if "age1" in whole:
            raise KitError("That is a classic age key; only post-quantum keys (age1pq1…) are used.")
        start = text.strip()
        raise KitError(f"A public key starts age1pq1…; this starts “{start[:12]}"
                       f"{'…' if len(start) > 12 else ''}”.")
    r = re.match(r"age1pq1[02-9ac-hj-np-z]*", whole[at:]).group(0)
    try:
        bech32.decode(r)
    except ValueError:
        raise KitError("That public key is damaged or mistyped (its checksum doesn't match).") from None
    return r


_SET = re.compile(r"([0-9a-f]{4})-?([0-9a-f]{4})")
_FP = re.compile(r"[02-9ac-hj-np-z]{4}-[02-9ac-hj-np-z]{4}")  # Bech32 characters


def _tidy(s) -> str:
    return re.sub(r"\r\n?", "\n", str(s or "")).strip()


def make_kit(inp: dict) -> dict:
    """The kit's contents, checked and completed: {title, keys: [{id, mode, fingerprint}] (or
    one passphrase, {id, mode: "direct"}: age puts no other key beside it), shares: {set, k, n} or None, where, notes}. inp: {title, keys: [{id, mode, fingerprint}],
    set, k, n, where, notes}."""
    given = inp.get("keys") or []
    keys = []
    for i, k in enumerate(given):
        where = f"Key {i + 1}: " if len(given) > 1 else ""
        try:
            ident = keyspec.canonical_identifier(k.get("id") or "")
        except keyspec.IdentifierError as e:
            raise KitError(f"{where}{str(e)[0].upper()}{str(e)[1:]}.") from None
        if not ident:
            raise KitError(f"{where}an identifier is needed.")
        if k.get("mode") not in MODE_NAMES:
            raise KitError(f"{where}choose BIP-39 words or passphrase.")
        if k["mode"] == "direct":
            keys.append({"id": ident, "mode": k["mode"]})
            continue
        if not _FP.fullmatch(k.get("fingerprint") or ""):
            raise KitError(f"{where}a key fingerprint is 8 characters, like wcnt-6rra.")
        keys.append({"id": ident, "mode": k["mode"], "fingerprint": k["fingerprint"]})
    if not keys:
        raise KitError("Add at least one key.")
    if len(keys) > 1 and any(k["mode"] == "direct" for k in keys):
        raise KitError("An age passphrase can't be combined with other keys.")
    shares = None
    if inp.get("set") or inp.get("k") or inp.get("n"):
        m = _SET.fullmatch(str(inp.get("set") or "").strip().lower())
        if not m:
            raise KitError("The set ID is 8 hex digits, as on the share sheets (like 909c-d4dc).")
        try:
            k, n = int(inp.get("k")), int(inp.get("n"))
        except (TypeError, ValueError):
            k = n = 0
        if not 2 <= k <= n <= 255:
            raise KitError("Shares: any k of n, with 2 ≤ k ≤ n ≤ 255.")
        shares = {"set": f"{m[1]}-{m[2]}", "k": k, "n": n}
    return {"title": _tidy(inp.get("title")) or "Backups", "keys": keys, "shares": shares,
            "where": _tidy(inp.get("where")), "notes": _tidy(inp.get("notes"))}


def is_direct(kit: dict) -> bool:
    """Whether the files open with the words themselves, and no key."""
    return kit["keys"][0]["mode"] == "direct"


def needs(kit: dict) -> str:
    """What a recovery needs, in one sentence."""
    if is_direct(kit):
        what, s = f"the BIP-39 words kept as “{kit['keys'][0]['id']}”", kit["shares"]
        return (f"any {s['k']} of the {s['n']} share sheets of set {s['set']} (or {what})" if s
                else f"{what}, which are not in this kit")
    kinds = " or ".join(dict.fromkeys(MODE_NAMES[k["mode"]] for k in kit["keys"]))
    s = kit["shares"]
    if s:
        return f"any {s['k']} of the {s['n']} share sheets of set {s['set']} (or the secret itself: {kinds})"
    return f"the secret ({kinds}), which is kept apart from this kit"


def _archives(opt: str) -> list:
    """The archive commands: the same for a key and for a passphrase, but for age's option."""
    return [
        "A backup archive, ending .backup.tar, is a tar file with an encrypted tar file inside. Take the "
        "newest one ending -base.backup.tar, and the newest delta of that base: its name starts the same "
        "way, with -delta- and a time in place of -base. There may be no delta. In a new, empty folder:",
        {"code": f"tar -xOf BASE.backup.tar payload.tar.age | age -d{opt} | tar -x\n"
                 "shasum -a 256 -c SHA256SUMS\n"
                 f"tar -xOf DELTA.backup.tar payload.tar.age | age -d{opt} | tar -x\n"
                 "shasum -a 256 -c SHA256SUMS"},
    ]


def _direct_steps(kit: dict, copy: list[str]) -> list[dict]:
    return [{"title": "1. Get the words", "paras": [
        f"You need {needs(kit)}.",
        *([f"Open {RECOVER} on any computer or phone, type in the share sheets, and press Recover. It "
           "shows the words.",
           "Without the page: each share sheet says how to combine the shares with gfcombine."]
          if kit["shares"] else []),
        "The words open the files as they are. No key is made from them, and the name is only a "
        "reminder. When age asks for the passphrase, type them exactly: lowercase, every word in full, "
        "one space between words, nothing before or after.",
    ]}, {"title": "2. Open the files", "paras": [
        "The files are encrypted with age (version 1.3 or later; https://age-encryption.org). For a file "
        f"ending .age, use {PAGE}crypt.html, or:",
        {"code": "age -d -o FILE FILE.age"},
        *_archives(""),
        "age asks for the words each time. Every shasum line should say OK. The files are under data/. "
        "Files deleted since the base are still there; the delta's MANIFEST.jsonl lists the ones that "
        "belong.",
        "Or, on a Mac, wct does all of this for archives, and asks for the words:",
        {"code": f"git clone {REPO}.git\ncd web-crypto-tools && python/install.sh\n"
                 "wct restore BASE.backup.tar [DELTA.backup.tar] --to NEW-FOLDER"},
    ]}, {"title": "If the tools are gone", "paras": [
        "Nothing here depends on this project's pages or tools: age, tar and shasum are enough. The "
        "files are in age's own passphrase format (scrypt), described at https://age-encryption.org/v1.",
        *copy,
    ]}]


def recovery_steps(kit: dict, frozen: dict | None = None) -> list[dict]:
    """How to recover, as sections {title, paras: [str | {"code": str}]}: src/kit.js recoverySteps."""
    copy = [f"A copy of the web pages that never changes: {frozen['url']}. Its file list, "
            f"{frozen['url']}SHA256SUMS, has SHA-256 {frozen['sums']}; with it, shasum -a 256 -c checks "
            "the files."] if frozen else []
    if is_direct(kit):
        return _direct_steps(kit, copy)
    fps = " or ".join(f"{k['fingerprint']} ({k['id']})" for k in kit["keys"])
    typed = ("Type in the share sheets, or the secret and the identifier" if kit["shares"]
             else "Type the secret and the identifier")
    out = [{"title": "1. Get the key", "paras": [
        f"You need {needs(kit)}.",
        f"Open {RECOVER} on any computer or phone. {typed}, and press Recover. The key fingerprint "
        f"must be {fps}; if it isn't, something is mistyped. Then save the key as identity.txt.",
        *(["Without the page: each share sheet says how to combine the shares with gfcombine; then make "
           "the key as in “If the tools are gone”, below."] if kit["shares"] else []),
    ]}]
    out.append({"title": "2. Open the files", "paras": [
        "The files are encrypted with age (version 1.3 or later; https://age-encryption.org). For a file "
        f"ending .age, use {PAGE}crypt.html, or:",
        {"code": "age -d -i identity.txt -o FILE FILE.age"},
        *_archives(" -i identity.txt"),
        "Every line should say OK. The files are under data/. Files deleted since the base are still "
        "there; the delta's MANIFEST.jsonl lists the ones that belong. Delete identity.txt afterwards.",
        "Or, on a Mac, wct does all of this for archives, and asks for the secret:",
        {"code": f"git clone {REPO}.git\ncd web-crypto-tools && python/install.sh\n"
                 "wct restore BASE.backup.tar [DELTA.backup.tar] --to NEW-FOLDER"},
    ]})
    out.append({"title": "If the tools are gone", "paras": [
        "“The tools” are this project's; you still need age. The key is made in five steps (scheme "
        "v1; spec/key.md in the repository has every detail). No text below includes a line ending "
        "or quote marks.",
        "1. Password, from words: lowercase, each word in full (its first 4 letters are enough to "
        "find it in the BIP-39 English list), one space between words. Only the list is used, not "
        "BIP-39's checksum or seed. From a passphrase: Unicode NFKD, no spaces at the ends, each "
        "run of spaces or line breaks made one space, UTF-8; keep the case.",
        "2. Identifier: no spaces at the ends, A-Z lowercased, spaces inside kept. ASCII only: "
        "anything else is a mistake.",
        "3. Salt: the first 16 bytes (32 hex digits) of the SHA-256 of this text with the "
        "identifier straight after it, nothing in between:",
        {"code": "web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1"},
        "4. Seed: Argon2id, version 0x13, of the password and salt; memory 262144 KiB, 3 passes, 1 "
        "lane, 32 bytes out. Leave its optional “secret” and “associated data” inputs empty.",
        "5. Key: Bech32 (BIP-173, not Bech32m) of the seed's 32 bytes, with prefix "
        "age-secret-key-pq- and no version number; then all in uppercase. Saved as identity.txt, it"
        " is an age post-quantum identity. age-keygen -y identity.txt prints its public key, whose "
        "last 8 characters are the fingerprint.",
        "Check your work with this example (not your key):",
        {"code": "password     abandon ability able about above absent absorb abstract\n"
                 "identifier   alice@example.com\n"
                 "salt         5564ad41fa7c15b301817235aabd3180\n"
                 "seed         7ee0bb9d021acd8f45d1d48fafc8995b1f3198a833f61ab433b6d04fac3ec323\n"
                 "fingerprint  wcnt-6rra"},
        *copy,
    ]})
    return out


def wrap(text: str, width: int = 72, indent: str = "  ") -> list[str]:
    """Lines of at most `width` characters, broken at spaces and tabs; a longer word gets a line."""
    out = []
    for line in text.split("\n"):
        cur = ""
        for w in (w for w in re.split(r"[ \t]+", line) if w):
            if cur and len(indent) + len(cur) + 1 + len(w) > width:
                out.append(indent + cur)
                cur = w
            else:
                cur = f"{cur} {w}" if cur else w
        out.append(indent + cur)
    return out


def kit_text(kit: dict, frozen: dict | None = None) -> str:
    """The kit as plain text: src/kit.js kitText."""
    s = kit["shares"]
    out = [f"RECOVERY KIT: {kit['title']}", ""]
    out += wrap("There is no secret in this kit. It says what you need to get the files back, and how.", 72, "")
    out += ["", "PASSPHRASE" if is_direct(kit) else "KEYS (any one of them opens the files)" if len(kit["keys"]) > 1 else "KEY"]
    for i, k in enumerate(kit["keys"]):
        if i:
            out.append("")
        out += [f"  Identifier   {k['id']}",
                f"  Secret       {MODE_NAMES[k['mode']]}{' (BIP-39 words)' if is_direct(kit) else ''}"]
        if "fingerprint" in k:
            out.append(f"  Fingerprint  {k['fingerprint']}")
    if s:
        out += ["", "SHARES"] + wrap(f"Set {s['set']}: any {s['k']} of the {s['n']} share sheets recover "
                                     "the secret. Fewer reveal nothing about it.")
    if kit["where"]:
        out += ["", "WHERE THE FILES ARE"] + wrap(kit["where"])
    if kit["notes"]:
        out += ["", "NOTES"] + wrap(kit["notes"])
    out += ["", "HOW TO RECOVER"]
    for sec in recovery_steps(kit, frozen):
        out += ["", sec["title"]]
        for i, p in enumerate(sec["paras"]):
            if i:
                out.append("")
            out += wrap(p) if isinstance(p, str) else [f"    {line}" for line in p["code"].split("\n")]
    return "\n".join(out) + "\n"
