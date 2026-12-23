// Saved keys: unlocking with Touch ID (or the Mac's password) instead of typing the secret.
//
// A folder holds the seal key (an age-plugin-se identity file: a handle only this Mac's Secure
// Enclave can use) and, per saved key, FINGERPRINT.age: the key's age identity encrypted to the
// seal key. Opening one goes through the Secure Enclave, which prompts; the result must give the
// stored public key again, or it is refused.
import AgeKeys
import AgeRunner
import Foundation
import Security

public final class SavedKeys {
    public let folder: URL
    public private(set) var sealKey: SealKey?
    private var sealFile: URL { folder.appendingPathComponent("seal-key.txt") }
    private func file(_ fingerprint: String) -> URL { folder.appendingPathComponent("\(fingerprint).age") }

    public init(folder: URL) throws {
        self.folder = folder
        if let d = try? Data(contentsOf: sealFile) { sealKey = try SealKey(identityFile: d) }
    }

    public func isSaved(_ fingerprint: String) -> Bool {
        sealKey != nil && FileManager.default.fileExists(atPath: file(fingerprint).path)
    }

    /// Saves an unlocked key. Makes the seal key first if there is none (with `access`); an
    /// existing seal key keeps its own access control.
    public func save(_ id: Identity, tools: AgeTools, access: SealAccess) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let key: SealKey
        if let k = sealKey { key = k } else {
            key = try tools.makeSealKey(access: access)
            try write(key.identityFile, to: sealFile)
            sealKey = key
        }
        try write(try tools.seal(id.data, to: key), to: file(id.fingerprint))
    }

    /// Opens a saved key: the Secure Enclave prompts first. Throws if refused, or if the sealed
    /// copy doesn't give the stored public key.
    public func load(_ rec: KeyRecord, tools: AgeTools) throws -> Identity {
        guard let key = sealKey else { throw AgeError(kind: .tool, message: "no saved keys") }
        let sealed = try Data(contentsOf: file(rec.fingerprint))
        var plain = try tools.unseal(sealed, with: key)
        defer { plain.resetBytes(in: 0..<plain.count) }
        let identity = String(decoding: plain, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard identity.hasPrefix("AGE-SECRET-KEY-"), try tools.recipient(of: identity) == rec.recipient else {
            throw AgeError(kind: .verifyFailed, message: "the saved copy of \(rec.fingerprint) isn't that key")
        }
        return Identity(identity, fingerprint: rec.fingerprint)
    }

    public func forget(_ fingerprint: String) {
        try? FileManager.default.removeItem(at: file(fingerprint))
    }

    /// Removes every saved key and the seal key itself.
    public func forgetAll() {
        try? FileManager.default.removeItem(at: folder)
        sealKey = nil
    }

    private func write(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

extension SavedKeys {
    /// `Age Manager --se-test` (run by app-check inside the sandboxed app): saves and loads a random
    /// key through the Secure Enclave in a scratch folder, with a seal key that needs no prompt.
    public static func selfTest(tools: AgeTools, folder: URL) throws -> String {
        func fail(_ why: String) -> AgeError { AgeError(kind: .tool, message: "se-test: " + why) }
        try? FileManager.default.removeItem(at: folder)
        defer { try? FileManager.default.removeItem(at: folder) }
        func randomKey(_ name: String) throws -> (KeyRecord, Identity) {
            var seed = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, 32, &seed) == errSecSuccess else { throw fail("no random bytes") }
            let identity = AgeKeys.encodeIdentity(seed: seed)
            let recipient = try tools.recipient(of: identity)
            let fp = try AgeKeys.fingerprint(recipient: recipient)
            return (KeyRecord(identifier: name, kind: "words", recipient: recipient, fingerprint: fp, added: Date()),
                    Identity(identity, fingerprint: fp))
        }
        let (rec, id) = try randomKey("se-test-a")
        let (other, _) = try randomKey("se-test-b")
        let saved = try SavedKeys(folder: folder)
        try saved.save(id, tools: tools, access: .none)
        let sealed = try Data(contentsOf: folder.appendingPathComponent("\(rec.fingerprint).age"))
        guard String(decoding: sealed.prefix(400), as: UTF8.self).contains("\n-> mlkem768p256tagv2 ") else {
            throw fail("the saved key isn't sealed with the post-quantum stanza")
        }
        let again = try SavedKeys(folder: folder)  // as after a relaunch
        guard again.isSaved(rec.fingerprint), !again.isSaved(other.fingerprint) else { throw fail("isSaved") }
        guard try again.load(rec, tools: tools).data == id.data else { throw fail("loaded another key") }
        // A sealed copy filed under another key's name is refused.
        try FileManager.default.copyItem(at: folder.appendingPathComponent("\(rec.fingerprint).age"),
                                         to: folder.appendingPathComponent("\(other.fingerprint).age"))
        do { _ = try again.load(other, tools: tools); throw fail("a copy for another key was accepted") }
        catch let e as AgeError where e.kind == .verifyFailed {}
        again.forgetAll()
        guard !FileManager.default.fileExists(atPath: folder.path) else { throw fail("forgetAll left files") }
        return "se-test passed: saved and loaded through the Secure Enclave (age-plugin-se \(Pins.pluginVersion), mlkem768p256tagv2)"
    }
}
