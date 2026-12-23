// Saved keys (mac/DESIGN.md): a derived age identity can be kept on disk sealed to a key in this
// Mac's Secure Enclave, made by age-plugin-se. Opening the sealed copy needs the Secure Enclave,
// which asks for Touch ID or the Mac's password as the key's access control says.
//
// The seal key is post-quantum (age-plugin-se --pq: ML-KEM-768 + P-256 in the Secure Enclave).
// age 1.4 encrypts to its age1tagpq1 recipient by itself; decrypting runs age-plugin-se, which age
// finds on PATH, so that is set to the bundled tools' folder and nothing else.
import Darwin
import Foundation

/// Who may use the seal key (age-plugin-se --access-control).
public enum SealAccess: String, CaseIterable, Sendable {
    case anyBiometry = "any-biometry"
    case anyBiometryOrPasscode = "any-biometry-or-passcode"
    case passcode = "passcode"
    /// Tests only: the Secure Enclave releases the key with no prompt.
    case none = "none"
}

/// A seal key: the age-plugin-se identity file (a handle that only this Mac's Secure Enclave can
/// use; not secret by itself) and its post-quantum recipient.
public struct SealKey: Sendable, Equatable {
    public let identityFile: Data
    public let recipient: String
    /// From the file's "# access control:" comment.
    public var access: String? { comment("access control") }
    public var created: String? { comment("created") }

    public init(identityFile: Data) throws {
        self.identityFile = identityFile
        let text = String(decoding: identityFile, as: UTF8.self)
        guard text.split(separator: "\n").contains(where: { $0.hasPrefix("AGE-PLUGIN-SE-1") }),
              let r = text.split(separator: "\n").first(where: { $0.hasPrefix("# public key (post-quantum): age1tagpq1") })
        else { throw AgeError(kind: .tool, message: "not an age-plugin-se post-quantum identity file") }
        recipient = String(r.dropFirst("# public key (post-quantum): ".count))
    }

    private func comment(_ name: String) -> String? {
        let prefix = "# \(name): "
        return String(decoding: identityFile, as: UTF8.self).split(separator: "\n")
            .first(where: { $0.hasPrefix(prefix) }).map { String($0.dropFirst(prefix.count)) }
    }
}

extension AgeTools {
    /// Makes a new post-quantum seal key in the Secure Enclave.
    public func makeSealKey(access: SealAccess) throws -> SealKey {
        let out = DataBox()
        let r = try withInput(Data()) { fd in
            try runChild(path: plugin, args: ["keygen", "--pq", "--access-control", access.rawValue],
                         inputFD: fd, hashInput: false, key: nil, sink: { out.append($0) },
                         progress: { _ in }, cancel: Cancellation())
        }
        guard r.status == 0 else { throw AgeError(kind: .tool, message: "age-plugin-se: " + tidy(r.stderr)) }
        return try SealKey(identityFile: out.data)
    }

    /// Encrypts `secret` to the seal key. No prompt: only opening needs the Secure Enclave.
    public func seal(_ secret: Data, to key: SealKey) throws -> Data {
        let out = DataBox()
        let r = try withInput(secret) { fd in
            try runChild(path: age, args: ["-e", "-r", key.recipient], inputFD: fd, hashInput: false,
                         key: nil, sink: { out.append($0) }, progress: { _ in }, cancel: Cancellation())
        }
        guard r.status == 0 else { throw AgeError(kind: .age, message: tidy(r.stderr)) }
        return out.data
    }

    /// Decrypts a sealed secret. The Secure Enclave asks for Touch ID or the password first, as the
    /// seal key's access control says; refusing that is an error.
    public func unseal(_ sealed: Data, with key: SealKey) throws -> Data {
        let out = DataBox()
        defer { out.wipe() }
        let r = try withInput(sealed) { fd in
            try runChild(path: age, args: ["-d", "-i", "/dev/fd/3"], env: ["PATH=\(directory)"],
                         inputFD: fd, hashInput: false, key: key.identityFile, sink: { out.append($0) },
                         progress: { _ in }, cancel: Cancellation())
        }
        guard r.status == 0 else { throw AgeError(kind: .age, message: tidy(r.stderr)) }
        return out.data
    }

    /// Runs `body` with a descriptor it reads `data` from (written on another thread, so a large
    /// input can't block the child).
    private func withInput(_ data: Data, _ body: (Int32) throws -> ChildResult) throws -> ChildResult {
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { throw AgeError(kind: .io, message: posixMessage("pipe")) }
        _ = fcntl(fds[1], F_SETNOSIGPIPE, 1)
        let w = fds[1]
        let box = DataBox()
        data.withUnsafeBytes { box.append($0) }
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            box.data.withUnsafeBytes { _ = writeAll(w, $0) }
            close(w)
            box.wipe()
            done.signal()
        }
        defer { close(fds[0]); done.wait() }
        return try body(fds[0])
    }
}
