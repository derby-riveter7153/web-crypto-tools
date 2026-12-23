// Key derivation, scheme v1 (spec/key.md): BIP-39 words or a passphrase, plus an identifier,
// to an age post-quantum identity, AGE-SECRET-KEY-PQ-1…. The reference implementation is
// src/derive.js; this one must reproduce every vector in vectors/key.json.
//
// Work is on Unicode scalars throughout (never Characters), as the spec's porting notes say.
import CArgon2
import CryptoKit
import Foundation

public enum SecretKind: String, CaseIterable, Sendable {
    case words, passphrase
}

/// Input that can't be turned into a password or identifier. The message is for the user.
public struct InputError: Error, CustomStringConvertible, Sendable {
    public enum Kind: Sendable { case words, passphrase, identifier, publicKey }
    public let kind: Kind
    public let message: String
    public var description: String { message }
    public init(kind: Kind, message: String) { self.kind = kind; self.message = message }
}

/// One derivation's results. `seed` is secret: callers should drop it (and `identity`) as soon
/// as they can; `wipe()` zeroes the seed's bytes.
public struct Derived: Sendable {
    public let password: String
    public let salt: [UInt8]
    public var seed: [UInt8]
    public let identity: String
    public mutating func wipe() { for i in seed.indices { seed[i] = 0 } }
}

public enum AgeKeys {
    public static let domain = "web-crypto-tools age-pq v1 argon2id m=262144 t=3 p=1"
    public static let hrp = "age-secret-key-pq-"
    public static let minWords = 8
    public static let minPassphraseChars = 20

    public struct Argon2Params: Sendable {
        public var memoryKiB: UInt32, iterations: UInt32, parallelism: UInt32
        public static let v1 = Argon2Params(memoryKiB: 262_144, iterations: 3, parallelism: 1)
    }

    // ---- the word list ---------------------------------------------------------------------

    static let wordlistSHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

    /// The checked word list, its index and the first-4-letters lookup.
    static let words: (list: [String], index: Set<String>, byPrefix: [String: String]) = {
        let joined = bip39English.joined(separator: "\n") + "\n"
        let got = SHA256.hash(data: Data(joined.utf8)).map { String(format: "%02x", $0) }.joined()
        precondition(got == wordlistSHA256 && bip39English.count == 2048, "BIP-39 word list damaged")
        var byPrefix: [String: String] = [:]
        for w in bip39English { byPrefix[String(w.unicodeScalars.prefix(4))] = w }
        precondition(byPrefix.count == 2048, "BIP-39 words must differ in their first 4 letters")
        return (bip39English, Set(bip39English), byPrefix)
    }()

    public static var wordlist: [String] { words.list }

    // ---- whitespace, case, letters -------------------------------------------------------------

    /// The WS set of spec/key.md (the same as JavaScript's \s). Not U+0085, not U+200B.
    static func isWS(_ s: Unicode.Scalar) -> Bool {
        switch s.value {
        case 0x09...0x0D, 0x20, 0xA0, 0x1680, 0x2000...0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
            return true
        default:
            return false
        }
    }

    static func nfkd(_ s: String) -> String { s.decomposedStringWithCompatibilityMapping }

    /// Each code point lowercased on its own: the default full mapping, no context or locale.
    static func lowerEach(_ s: String) -> String {
        var out = ""
        for u in s.unicodeScalars { out += u.properties.lowercaseMapping }
        return out
    }

    static func isLetterOrMark(_ u: Unicode.Scalar) -> Bool {
        switch u.properties.generalCategory {
        case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .modifierLetter, .otherLetter,
             .nonspacingMark, .spacingMark, .enclosingMark:
            return true
        default:
            return false
        }
    }

    /// Removes leading and trailing runs of WS.
    static func trimWS(_ s: String) -> String.UnicodeScalarView {
        var v = Array(s.unicodeScalars)
        while let f = v.first, isWS(f) { v.removeFirst() }
        while let l = v.last, isWS(l) { v.removeLast() }
        return String.UnicodeScalarView(v)
    }

    // ---- 1a. BIP-39 words ----------------------------------------------------------------------

    /// A token to its word: an exact word, or the one word a token of 4+ letters starts.
    static func resolve(_ token: String) -> String? {
        if words.index.contains(token) { return token }
        let u = token.unicodeScalars
        if u.count >= 4, let w = words.byPrefix[String(String.UnicodeScalarView(u.prefix(4)))],
           w.unicodeScalars.starts(with: u) {
            return w
        }
        return nil
    }

    /// Free-form input to words. Runs of letters and marks are tokens; anything else separates.
    public static func parseWords(_ input: String) -> (words: [String], errors: [String]) {
        var words: [String] = [], errors: [String] = []
        var token = String.UnicodeScalarView()
        func flush() {
            guard !token.isEmpty else { return }
            let t = String(token)
            if let w = resolve(t) { words.append(w) } else { errors.append(t) }
            token = String.UnicodeScalarView()
        }
        for u in lowerEach(nfkd(input)).unicodeScalars {
            if isLetterOrMark(u) { token.append(u) } else { flush() }
        }
        flush()
        return (words, errors)
    }

    public static func canonicalWords(_ input: String) throws -> String {
        let (words, errors) = parseWords(input)
        if !errors.isEmpty {
            throw InputError(kind: .words, message: "not BIP-39 words: \(errors.joined(separator: ", "))")
        }
        if words.count < minWords {
            throw InputError(kind: .words, message: "\(words.count) words; at least \(minWords) are needed")
        }
        return words.joined(separator: " ")
    }

    // ---- 1b. Passphrase ------------------------------------------------------------------------

    public static func canonicalPassphrase(_ input: String) throws -> String {
        var out = String.UnicodeScalarView()
        var inRun = false
        for u in trimWS(nfkd(input)) {
            if isWS(u) { inRun = true; continue }
            if inRun { out.append(" "); inRun = false }
            out.append(u)
        }
        if out.count < minPassphraseChars {
            throw InputError(kind: .passphrase,
                             message: "\(out.count) characters; at least \(minPassphraseChars) are needed")
        }
        return String(out)
    }

    public static func password(for secret: String, kind: SecretKind) throws -> String {
        switch kind {
        case .words: return try canonicalWords(secret)
        case .passphrase: return try canonicalPassphrase(secret)
        }
    }

    // ---- 2. Identifier -------------------------------------------------------------------------

    /// Trimmed of WS, then printable ASCII only (U+0020 to U+007E), A-Z lowercased. Returns "" for
    /// an empty identifier (callers refuse to derive with one).
    public static func canonicalIdentifier(_ id: String) throws -> String {
        var out = String.UnicodeScalarView()
        for u in trimWS(id) {
            guard (0x20...0x7E).contains(u.value) else {
                let code = "U+" + String(format: "%04X", u.value)
                let shown: String
                switch u.properties.generalCategory {
                case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .modifierLetter, .otherLetter,
                     .decimalNumber, .letterNumber, .otherNumber,
                     .connectorPunctuation, .dashPunctuation, .openPunctuation, .closePunctuation,
                     .initialPunctuation, .finalPunctuation, .otherPunctuation,
                     .mathSymbol, .currencySymbol, .modifierSymbol, .otherSymbol:
                    shown = "\"\(Character(u))\" (\(code))"
                default:
                    shown = code
                }
                throw InputError(kind: .identifier, message:
                    "the identifier must be plain ASCII (letters, digits, punctuation, spaces); \(shown) is not")
            }
            out.append((0x41...0x5A).contains(u.value) ? Unicode.Scalar(u.value + 32)! : u)
        }
        return String(out)
    }

    // ---- 3. Salt -------------------------------------------------------------------------------

    /// The first 16 bytes of SHA-256(DOMAIN ‖ identifier).
    public static func salt(identifier: String) throws -> [UInt8] {
        let id = try canonicalIdentifier(identifier)
        var h = SHA256()
        h.update(data: Data(domain.utf8))
        h.update(data: Data(id.utf8))
        return Array(h.finalize().prefix(16))
    }

    // ---- 4. Argon2id ---------------------------------------------------------------------------

    /// Argon2id, version 0x13, 32 bytes, with the reference C implementation.
    public static func argon2id(password: [UInt8], salt: [UInt8], params: Argon2Params = .v1) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        var pw = password
        var sa = salt
        let rc = out.withUnsafeMutableBufferPointer { o in
            pw.withUnsafeMutableBufferPointer { p in
                sa.withUnsafeMutableBufferPointer { s in
                    var ctx = argon2_context()
                    ctx.out = o.baseAddress; ctx.outlen = 32
                    ctx.pwd = p.baseAddress; ctx.pwdlen = UInt32(p.count)
                    ctx.salt = s.baseAddress; ctx.saltlen = UInt32(s.count)
                    ctx.t_cost = params.iterations
                    ctx.m_cost = params.memoryKiB
                    ctx.lanes = params.parallelism
                    ctx.threads = params.parallelism
                    ctx.version = UInt32(ARGON2_VERSION_13.rawValue)
                    ctx.flags = 1  // ARGON2_FLAG_CLEAR_PASSWORD (Swift can't import the macro): wipes our copy
                    return argon2_ctx(&ctx, Argon2_id)
                }
            }
        }
        for i in pw.indices { pw[i] = 0 }
        guard rc == ARGON2_OK.rawValue else {
            throw NSError(domain: "AgeKeys", code: Int(rc),
                          userInfo: [NSLocalizedDescriptionKey: "Argon2id failed: " + String(cString: argon2_error_message(rc))])
        }
        return out
    }

    // ---- 5. Bech32 and the identity ------------------------------------------------------------

    static let charset = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l".unicodeScalars)

    static func polymod(_ values: [UInt8]) -> UInt32 {
        let gen: [UInt32] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        var chk: UInt32 = 1
        for v in values {
            let b = chk >> 25
            chk = ((chk & 0x1ffffff) << 5) ^ UInt32(v)
            for i in 0..<5 where (b >> i) & 1 == 1 { chk ^= gen[i] }
        }
        return chk
    }

    /// Bech32 (BIP-173, checksum constant 1) of 5-bit groups, lowercase. No length limit.
    public static func bech32(hrp: String, data5: [UInt8]) -> String {
        let h = Array(hrp.utf8)
        let expanded = h.map { $0 >> 5 } + [0] + h.map { $0 & 31 }
        let pm = polymod(expanded + data5 + [0, 0, 0, 0, 0, 0]) ^ 1
        let check = (0..<6).map { UInt8((pm >> (5 * (5 - $0))) & 31) }
        var s = hrp + "1"
        for d in data5 + check { s.unicodeScalars.append(charset[Int(d)]) }
        return s
    }

    /// 8-bit bytes to 5-bit groups, the last padded with zero bits.
    public static func toWords(_ bytes: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [], acc: UInt32 = 0, bits = 0
        for b in bytes {
            acc = (acc << 8) | UInt32(b); bits += 8
            while bits >= 5 { bits -= 5; out.append(UInt8((acc >> UInt32(bits)) & 31)) }
        }
        if bits > 0 { out.append(UInt8((acc << UInt32(5 - bits)) & 31)) }
        return out
    }

    public static func encodeIdentity(seed: [UInt8]) -> String {
        precondition(seed.count == 32, "seed must be 32 bytes")
        return bech32(hrp: hrp, data5: toWords(seed)).uppercased()
    }

    // ---- the derivation ------------------------------------------------------------------------

    /// secret as typed, its kind, and the identifier as typed. Takes a few seconds and 256 MiB.
    public static func derive(secret: String, identifier: String, kind: SecretKind,
                              params: Argon2Params = .v1) throws -> Derived {
        let password = try password(for: secret, kind: kind)
        guard !(try canonicalIdentifier(identifier)).isEmpty else {
            throw InputError(kind: .identifier, message: "the identifier is empty")
        }
        let salt = try salt(identifier: identifier)
        let seed = try argon2id(password: Array(password.utf8), salt: salt, params: params)
        return Derived(password: password, salt: salt, seed: seed, identity: encodeIdentity(seed: seed))
    }

    // ---- the fingerprint -----------------------------------------------------------------------

    /// The last 8 characters of an age1pq1… public key, as two groups of 4.
    public static func fingerprint(recipient: String) throws -> String {
        let r = Array(recipient.unicodeScalars)
        let allowed = Set(charset)
        guard recipient.hasPrefix("age1pq1"), r.count >= 15, r.dropFirst(7).allSatisfy({ allowed.contains($0) }) else {
            throw InputError(kind: .publicKey, message: "not an age1pq1… public key")
        }
        let t = String(String.UnicodeScalarView(r.suffix(8)))
        return "\(t.prefix(4))-\(t.suffix(4))"
    }
}
