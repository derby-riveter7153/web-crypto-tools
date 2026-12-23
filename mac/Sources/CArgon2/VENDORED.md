# Argon2 reference implementation (vendored)

Unmodified files from the reference implementation named by spec/key.md:

- Source: https://github.com/P-H-C/phc-winner-argon2, release tag `20190702`
  (archive `https://github.com/P-H-C/phc-winner-argon2/archive/refs/tags/20190702.tar.gz`,
  SHA-256 `daf972a89577f8772602bf2eb38b6a3dd3d922bf5724d45e7f9589b5e830442c`, downloaded
  2026-12-20).
- Files: `include/argon2.h`, and from `src/`: `argon2.c`, `core.c`, `core.h`, `encoding.c`,
  `encoding.h`, `ref.c` (the portable implementation; `opt.c` is not used), `thread.c`,
  `thread.h`, `blake2/blake2b.c`, `blake2/blake2.h`, `blake2/blake2-impl.h`,
  `blake2/blamka-round-ref.h`; and `LICENSE` (CC0 1.0 or Apache 2.0, at your option).
- `SHA256SUMS` lists every file; `shasum -a 256 -c SHA256SUMS` in this folder checks them, and
  `agekeys-check` runs that check too.
- Built with `ARGON2_NO_THREADS` (the scheme uses one lane).

Its output is checked against every vector in `vectors/key.json`, which three other
implementations (hash-wasm, @noble/hashes and libsodium) also reproduce.
