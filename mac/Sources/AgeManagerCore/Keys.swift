// Keys as stored (mac/DESIGN.md M5): identifier, secret kind, public key and fingerprint. Never
// the secret, and never the private key (saved keys, section 5, are separate and encrypted).
import AgeKeys
import AgeRunner
import Foundation

public struct KeyRecord: Codable, Identifiable, Equatable, Sendable {
    public let identifier: String   // canonical
    public let kind: String         // SecretKind raw value: "words" or "passphrase"
    public let recipient: String    // age1pq1…
    public let fingerprint: String  // xxxx-xxxx
    public let added: Date
    public init(identifier: String, kind: String, recipient: String, fingerprint: String, added: Date) {
        self.identifier = identifier; self.kind = kind; self.recipient = recipient
        self.fingerprint = fingerprint; self.added = added
    }
    public var id: String { fingerprint }
    public var secretKind: SecretKind { SecretKind(rawValue: kind) ?? .words }
    public var kindName: String { secretKind == .words ? "BIP-39 words" : "passphrase" }
    /// "alice@example.com (wcnt-6rra)"
    public var label: String { "\(identifier) (\(fingerprint))" }
}

/// The key list, kept as JSON in a file (the app's container). Use from one thread.
public final class KeyStore {
    public let url: URL
    public private(set) var keys: [KeyRecord] = []

    /// Throws if the file exists but can't be read, rather than starting empty and later
    /// overwriting it.
    public init(url: URL) throws {
        self.url = url
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        do { keys = try dec.decode([KeyRecord].self, from: Data(contentsOf: url)) }
        catch { throw AgeError(kind: .io, message: "can't read the key list \(url.path): \(error.localizedDescription)") }
    }

    public func key(fingerprint: String) -> KeyRecord? { keys.first { $0.fingerprint == fingerprint } }

    public func add(_ k: KeyRecord) throws {
        if let old = key(fingerprint: k.fingerprint) {
            throw AgeError(kind: .exists, message: "That key is already in the list, as \(old.label).")
        }
        keys.append(k)
        try save()
    }

    public func remove(fingerprint: String) throws {
        keys.removeAll { $0.fingerprint == fingerprint }
        try save()
    }

    private func save() throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        try enc.encode(keys).write(to: url, options: .atomic)
    }
}

/// An unlocked private key: the identity line age reads, kept in memory only.
public final class Identity: @unchecked Sendable {
    public private(set) var data: Data
    public let fingerprint: String
    init(_ identity: String, fingerprint: String) {
        data = Data((identity + "\n").utf8)
        self.fingerprint = fingerprint
    }
    /// Overwrites the bytes (best effort: Swift may have made copies).
    public func wipe() { data.resetBytes(in: 0..<data.count) }
    deinit { wipe() }
}

public enum Unlock {
    /// Derives a new key: checks the input, derives (a few seconds, 256 MiB), and gets the public
    /// key from the bundled age-keygen. Returns the record to store and the unlocked identity.
    public static func newKey(identifier: String, kind: SecretKind, secret: String, tools: AgeTools)
        throws -> (KeyRecord, Identity) {
        var d = try AgeKeys.derive(secret: secret, identifier: identifier, kind: kind)
        defer { d.wipe() }
        let recipient = try tools.recipient(of: d.identity)
        let fp = try AgeKeys.fingerprint(recipient: recipient)
        let rec = KeyRecord(identifier: try AgeKeys.canonicalIdentifier(identifier), kind: kind.rawValue,
                            recipient: recipient, fingerprint: fp, added: Date())
        return (rec, Identity(d.identity, fingerprint: fp))
    }

    /// Re-derives a stored key from its secret. The result must be the stored public key: a
    /// mistyped secret gives another key, which is refused with both fingerprints.
    public static func unlock(_ rec: KeyRecord, secret: String, tools: AgeTools) throws -> Identity {
        var d = try AgeKeys.derive(secret: secret, identifier: rec.identifier, kind: rec.secretKind)
        defer { d.wipe() }
        let recipient = try tools.recipient(of: d.identity)
        guard recipient == rec.recipient else {
            let got = (try? AgeKeys.fingerprint(recipient: recipient)) ?? "?"
            throw InputError(kind: rec.secretKind == .words ? .words : .passphrase, message:
                "That \(rec.kindName == "passphrase" ? "passphrase" : "secret") gives key \(got), not \(rec.fingerprint): it is mistyped, or belongs to another key.")
        }
        return Identity(d.identity, fingerprint: rec.fingerprint)
    }
}
