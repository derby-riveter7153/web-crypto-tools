// Checks AgeKeys against vectors/key.json and the rules of spec/key.md, mirroring test/test.mjs.
// Run: swift run -c release agekeys-check [path/to/vectors/key.json]
// Set AGE_KEYGEN to an age-keygen v1.3+ binary to also check each public key and fingerprint.
// Exits non-zero if anything fails. (XCTest and Swift Testing need Xcode; this needs neither.)
import AgeKeys
import CryptoKit
import Foundation

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent()   // mac/Sources/agekeys-check
let repo = here.appendingPathComponent("../../..").standardized
var failures = 0
var passed = 0

@MainActor func check(_ name: String, _ body: () throws -> Void) {
    do { try body(); passed += 1; print("ok    \(name)") }
    catch { failures += 1; print("FAIL  \(name): \(error)") }
}
struct Mismatch: Error, CustomStringConvertible { let description: String }
func eq<T: Equatable>(_ got: T, _ want: T, _ what: String = "") throws {
    if got != want { throw Mismatch(description: "\(what) got \(got), want \(want)") }
}
func expect(_ ok: Bool, _ what: @autoclosure () -> String) throws { if !ok { throw Mismatch(description: what()) } }
func throwsInput(_ kind: InputError.Kind, _ contains: String = "", _ body: () throws -> Any) throws {
    do { _ = try body() } catch let e as InputError {
        if e.kind != kind || (!contains.isEmpty && !e.message.contains(contains)) { throw Mismatch(description: "wrong error: \(e.message)") }
        return
    }
    throw Mismatch(description: "no error thrown")
}
func hex<S: Sequence>(_ b: S) -> String where S.Element == UInt8 { b.map { String(format: "%02x", $0) }.joined() }
func sha256(_ d: Data) -> String { hex(SHA256.hash(data: d)) }

// ---- the vendored Argon2 source ----------------------------------------------------------------
check("CArgon2: vendored files match SHA256SUMS") {
    let dir = here.appendingPathComponent("../CArgon2").standardized
    let sums = try String(contentsOf: dir.appendingPathComponent("SHA256SUMS"), encoding: .utf8)
    var n = 0
    for line in sums.split(separator: "\n") {
        let parts = line.split(separator: " ", maxSplits: 1)
        let name = parts[1].trimmingCharacters(in: .whitespaces)
        try eq(sha256(try Data(contentsOf: dir.appendingPathComponent(name))), String(parts[0]), name)
        n += 1
    }
    try eq(n, 14, "files listed")
}

// ---- Bech32 ------------------------------------------------------------------------------------
check("bech32: BIP-173 strings") {
    try eq(AgeKeys.bech32(hrp: "a", data5: []), "a12uel5l")
    try eq(AgeKeys.bech32(hrp: "abcdef", data5: Array(0..<32)), "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw")
}
// BIP-173 test vectors, copied from bip-0173.mediawiki in github.com/bitcoin/bips (master,
// fetched 2026-12-20, SHA-256 b19eab06b264bbd15ad7f7d640fa34de8f4a8809fba8a6ecc3e165545b27a543).
// We only encode, so each valid string is split into its prefix and data and encoded again;
// the BIP's invalid strings test decoders and don't apply.
let bip173Valid = [
    "A12UEL5L",
    "a12uel5l",
    "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
    "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
    "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
    "?1ezyfcl",
]
// Valid segwit addresses and their scriptPubKey: version byte (0x00, or 0x50 + v), push length,
// program. They exercise the 8-to-5-bit conversion and its padding for 2- to 40-byte programs.
let bip173Segwit: [(String, String)] = [
    ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"),
    ("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
    ("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"),
    ("BC1SW50QA3JX3S", "6002751e"),
    ("bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj", "5210751e76e8199196d454941c45d1b3a323"),
    ("tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
]
// A decoder written separately from AgeKeys, for the tests only: prefix, 5-bit data, checksum.
let alphabet = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
func split(_ s: String) throws -> (hrp: String, data: [UInt8], check: [UInt8]) {
    let l = s.lowercased()
    guard let sep = l.lastIndex(of: "1") else { throw Mismatch(description: "no separator in \(s)") }
    let values = try l[l.index(after: sep)...].map { c -> UInt8 in
        guard let i = alphabet.firstIndex(of: c) else { throw Mismatch(description: "bad character \(c)") }
        return UInt8(i)
    }
    guard values.count >= 6 else { throw Mismatch(description: "short \(s)") }
    return (String(l[..<sep]), Array(values.dropLast(6)), Array(values.suffix(6)))
}
func fromWords(_ w: [UInt8]) throws -> [UInt8] {
    var acc: UInt32 = 0, bits = 0, out: [UInt8] = []
    for v in w { acc = (acc << 5) | UInt32(v); bits += 5; if bits >= 8 { bits -= 8; out.append(UInt8((acc >> UInt32(bits)) & 0xff)) } }
    guard bits < 5, acc & ((1 << UInt32(bits)) - 1) == 0 else { throw Mismatch(description: "bad padding") }
    return out
}
func unhex(_ h: String) -> [UInt8] {
    var out: [UInt8] = []; var i = h.startIndex
    while i < h.endIndex { let j = h.index(i, offsetBy: 2); out.append(UInt8(h[i..<j], radix: 16)!); i = j }
    return out
}

check("bech32: the BIP-173 valid strings encode exactly") {
    for s in bip173Valid {
        let (hrp, data, _) = try split(s)
        try eq(AgeKeys.bech32(hrp: hrp, data5: data), s.lowercased(), s)
    }
}
check("bech32: the BIP-173 segwit addresses (8-to-5-bit conversion and padding)") {
    for (addr, script) in bip173Segwit {
        let b = unhex(script)
        let version = b[0] == 0 ? UInt8(0) : b[0] - 0x50
        try eq(Int(b[1]), b.count - 2, "push length")
        let (hrp, _, _) = try split(addr)
        try eq(AgeKeys.bech32(hrp: hrp, data5: [version] + AgeKeys.toWords(Array(b.dropFirst(2)))), addr.lowercased(), addr)
    }
}
check("bech32: 1,000 random seeds decode back (independent decoder) and differ in their checksums") {
    var checksums = Set<[UInt8]>()
    for _ in 0..<1000 {
        var seed = [UInt8](repeating: 0, count: 32)
        arc4random_buf(&seed, 32)
        let id = AgeKeys.encodeIdentity(seed: seed)
        try eq(id, id.uppercased(), "uppercase")
        let (hrp, data, chk) = try split(id)
        try eq(hrp, AgeKeys.hrp)
        try eq(data.count, 52, "data length")
        try eq(try fromWords(data), seed, "seed")
        try eq(AgeKeys.bech32(hrp: hrp, data5: data), id.lowercased())
        checksums.insert(chk)
    }
    try expect(checksums.count > 990, "checksums repeat: \(checksums.count) distinct")
}
check("bech32: identity format") {
    let id = AgeKeys.encodeIdentity(seed: Array(0..<32))
    guard id.range(of: "^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]+$", options: .regularExpression) != nil else {
        throw Mismatch(description: id)
    }
}

// ---- words -------------------------------------------------------------------------------------
let W8 = "abandon ability able about above absent absorb abstract"
check("wordlist: the official list (2,048 words, checked by SHA-256)") {
    let official = try String(contentsOf: repo.appendingPathComponent("test/bip39-english.txt"), encoding: .utf8)
    try eq(AgeKeys.wordlist, official.split(separator: "\n").map(String.init))
}
check("words: separators, case and numbering all give the same encoding") {
    let numbered = W8.split(separator: " ").enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n")
    for s in [W8, "  \(W8.uppercased())  ", W8.replacingOccurrences(of: " ", with: "-"),
              W8.replacingOccurrences(of: " ", with: "\n"), W8.replacingOccurrences(of: " ", with: ", "),
              W8.replacingOccurrences(of: " ", with: "_"), W8.replacingOccurrences(of: " ", with: "–"),
              W8.replacingOccurrences(of: " ", with: "\u{3000}"), numbered,
              "Abandon-Ability-Able-About-Above-Absent-Absorb-Abstract"] {
        try eq(try AgeKeys.canonicalWords(s), W8, s)
    }
}
check("words: fullwidth letters fold to ASCII") {
    try eq(try AgeKeys.canonicalWords(W8.replacingOccurrences(of: "abandon", with: "ＡＢＡＮＤＯＮ")), W8)
}
check("words: 4-letter prefixes expand, shorter or wrong ones do not") {
    try eq(try AgeKeys.canonicalWords("aban abil able abou abov abse abso abst"), W8)
    try eq(try AgeKeys.canonicalWords("aband abili able about above absen absor abstr"), W8)
    try eq(AgeKeys.parseWords("act acti").words, ["act", "action"])
    try eq(AgeKeys.parseWords("aba abandn abandonx").errors, ["aba", "abandn", "abandonx"])
}
check("words: non-words and accented letters are rejected") {
    try throwsInput(.words, "bitcoinx") { try AgeKeys.canonicalWords(W8 + " bitcoinx") }
    try throwsInput(.words) { try AgeKeys.canonicalWords(W8.replacingOccurrences(of: "able", with: "ablé")) }
    try eq(AgeKeys.parseWords("abandon zzzz").errors, ["zzzz"])
}
check("words: at least 8") {
    try throwsInput(.words, "7 words") { try AgeKeys.canonicalWords("abandon ability able about above absent absorb") }
    try eq(try AgeKeys.canonicalWords(W8 + " zoo").split(separator: " ").count, 9)
}

// ---- passphrase --------------------------------------------------------------------------------
check("passphrase: NFKD, whitespace trimmed and collapsed, case and punctuation kept") {
    try eq(try AgeKeys.canonicalPassphrase("  Correct\u{a0}Horse\n\n battery\u{3000} staple!\t"), "Correct Horse battery staple!")
    let creme = "Crème brûlée à la façon"
    try eq(try AgeKeys.canonicalPassphrase(creme.precomposedStringWithCanonicalMapping).unicodeScalars.map(\.value),
           creme.decomposedStringWithCompatibilityMapping.unicodeScalars.map(\.value))
    try eq(try AgeKeys.canonicalPassphrase("Ｆｕｌｌｗｉｄｔｈ letters here!"), "Fullwidth letters here!")
    try eq(try AgeKeys.canonicalPassphrase("keeps\u{200b}zero-width space ok"), "keeps\u{200b}zero-width space ok")
    try eq(try AgeKeys.canonicalPassphrase("a\u{85}b long enough passphrase"), "a\u{85}b long enough passphrase")
}
check("passphrase: at least 20 code points, counted after normalization") {
    try throwsInput(.passphrase, "19 characters") { try AgeKeys.canonicalPassphrase("nineteen characters") }
    try eq(try AgeKeys.canonicalPassphrase("exactly twenty chars"), "exactly twenty chars")
}

// ---- identifier --------------------------------------------------------------------------------
check("identifier: trim, plain ASCII only, A-Z lowercased") {
    try eq(try AgeKeys.canonicalIdentifier("  Alice@Example.COM\t"), "alice@example.com")
    try eq(try AgeKeys.canonicalIdentifier("\u{3000}\u{a0}ID X\u{2028}"), "id x")
    try eq(try AgeKeys.canonicalIdentifier("a  b-c"), "a  b-c")
    let ascii = String(String.UnicodeScalarView((0x20...0x7E).map { Unicode.Scalar($0)! }))
    try eq(try AgeKeys.canonicalIdentifier("x" + ascii), "x" + ascii.lowercased())
    try eq(try AgeKeys.canonicalIdentifier(" \t "), "")
    for bad in ["ü", "e\u{301}", "ＩＤ", "ΟΔΟΣ", "a\tb", "a\u{a0}b", "a\u{85}", "a\u{7f}", "a\u{200b}b", "x\u{1F600}"] {
        try throwsInput(.identifier) { try AgeKeys.canonicalIdentifier(bad) }
    }
    try throwsInput(.identifier, "plain ASCII (letters, digits, punctuation, spaces); \"é\" (U+00E9) is not") {
        try AgeKeys.canonicalIdentifier("café")
    }
    try throwsInput(.identifier, "; U+0009 is not") { try AgeKeys.canonicalIdentifier("a\tb") }
    try throwsInput(.identifier, "empty") { try AgeKeys.derive(secret: W8, identifier: " ", kind: .words) }
}
check("salt: first 16 bytes of SHA-256(domain ‖ identifier)") {
    let want = Array(SHA256.hash(data: Data((AgeKeys.domain + "alice@example.com").utf8)).prefix(16))
    try eq(try AgeKeys.salt(identifier: " Alice@Example.com "), want)
}
check("fingerprint: last 8 characters of an age1pq1 key") {
    try eq(try AgeKeys.fingerprint(recipient: "age1pq1qqqqqqqqqqqqwcnt6rra"), "wcnt-6rra")
    try throwsInput(.publicKey) { try AgeKeys.fingerprint(recipient: "age1qqqqqqqqqqqqqqqq") }
    try throwsInput(.publicKey) { try AgeKeys.fingerprint(recipient: "age1pq1BADCASE1") }
}

// ---- the vectors -------------------------------------------------------------------------------
struct Vectors: Decodable {
    struct V: Decodable {
        let mode, secret, id, password, password_hex, salt_hex, seed_hex, identity, recipient, fingerprint: String
    }
    let vectors: [V]
}
let path = CommandLine.arguments.dropFirst().first.map { URL(fileURLWithPath: $0) }
    ?? repo.appendingPathComponent("vectors/key.json")
let raw = try Data(contentsOf: path)
check("vectors: key.json is the pinned file") {
    try eq(sha256(raw), "23ab987c5f8eb53ff2660f251556ebfa5ef0f0d4bdb485530936a329947f62fb", "SHA-256")
}
let keygen = ProcessInfo.processInfo.environment["AGE_KEYGEN"]
if keygen == nil { print("note: AGE_KEYGEN not set, so public keys and fingerprints are not checked") }

func recipient(of identity: String, _ keygen: String) throws -> String {
    let p = Process(); p.executableURL = URL(fileURLWithPath: keygen); p.arguments = ["-y"]
    let inp = Pipe(), out = Pipe(); p.standardInput = inp; p.standardOutput = out; p.standardError = FileHandle.nullDevice
    try p.run()
    inp.fileHandleForWriting.write(Data((identity + "\n").utf8)); try inp.fileHandleForWriting.close()
    let d = out.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
    return String(decoding: d, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

let vectors = try JSONDecoder().decode(Vectors.self, from: raw).vectors
for (i, v) in vectors.enumerated() {
    let label = "\(v.secret.prefix(24))".replacingOccurrences(of: "\n", with: "⏎")
    check("vector \(i + 1): \(v.mode) \"\(label)\" / \"\(v.id)\"") {
        guard let kind = SecretKind(rawValue: v.mode) else { throw Mismatch(description: "mode \(v.mode)") }
        var d = try AgeKeys.derive(secret: v.secret, identifier: v.id, kind: kind)
        defer { d.wipe() }
        try eq(d.password, v.password, "password")
        try eq(hex(Array(d.password.utf8)), v.password_hex, "password bytes")
        try eq(hex(d.salt), v.salt_hex, "salt")
        try eq(hex(d.seed), v.seed_hex, "seed")
        try eq(d.identity, v.identity, "identity")
        if let keygen {
            let r = try recipient(of: d.identity, keygen)
            try eq(r, v.recipient, "recipient")
            try eq(try AgeKeys.fingerprint(recipient: r), v.fingerprint, "fingerprint")
        }
    }
}

if let keygen {
    check("bech32: age's own decoder accepts 50 random identities and rejects any changed character") {
        for i in 0..<50 {
            var seed = [UInt8](repeating: 0, count: 32)
            arc4random_buf(&seed, 32)
            let id = AgeKeys.encodeIdentity(seed: seed)
            let pk = try recipient(of: id, keygen)
            try expect(pk.hasPrefix("age1pq1"), "age-keygen refused \(id): \(pk)")
            // Change one data or checksum character to another valid one: age must refuse it.
            var chars = Array(id)
            let at = AgeKeys.hrp.count + 1 + (i * 7) % 58
            let c = Character(chars[at].lowercased())
            chars[at] = Character(String(alphabet[(alphabet.firstIndex(of: c)! + 1 + i % 31) % 32]).uppercased())
            try eq(try recipient(of: String(chars), keygen), "", "age-keygen accepted a changed identity")
        }
    }
}

print(failures == 0 ? "\nall passed (\(passed))" : "\n\(failures) FAILED, \(passed) passed")
exit(failures == 0 ? 0 : 1)
