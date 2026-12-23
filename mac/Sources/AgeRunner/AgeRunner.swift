// Encrypting, decrypting and verifying with the official age program (mac/DESIGN.md sections 6
// and 7). This module does no cryptography: age does, and this code moves bytes and files.
import CryptoKit
import Darwin
import Foundation

public struct AgeError: Error, CustomStringConvertible, Equatable, Sendable {
    public enum Kind: Sendable, Equatable {
        case age          // age failed; message is age's own
        case exists       // the output name is taken: nothing is overwritten
        case cancelled
        case verifyFailed // the new .age file didn't decrypt to the original's bytes
        case io           // reading or writing a file failed
        case tool         // a bundled tool is missing or isn't the pinned one
    }
    public let kind: Kind
    public let message: String
    public var description: String { message }
    public init(kind: Kind, message: String) { self.kind = kind; self.message = message }
}

/// age's message without its "age: error: " prefix and its "report … at" line.
func tidy(_ stderr: String) -> String {
    let lines = stderr.split(separator: "\n").map(String.init)
    let errors = lines.filter { $0.hasPrefix("age: error: ") }.map { String($0.dropFirst("age: error: ".count)) }
    let text = errors.isEmpty ? lines.filter { !$0.hasPrefix("age: report ") }.joined(separator: " ") : errors.joined(separator: "; ")
    return text.isEmpty ? "age failed" : text
}

func posixMessage(_ what: String, _ code: Int32 = errno) -> String { "\(what): \(String(cString: strerror(code)))" }

func hex<S: Sequence>(_ b: S) -> String where S.Element == UInt8 { b.map { String(format: "%02x", $0) }.joined() }

public struct AgeTools: Sendable {
    public let age: String
    public let ageKeygen: String
    /// age-plugin-se, which age runs (finding it on PATH) for Secure Enclave identities.
    public let plugin: String
    let directory: String

    public init(directory: URL) {
        self.directory = directory.path
        age = directory.appendingPathComponent("age").path
        ageKeygen = directory.appendingPathComponent("age-keygen").path
        plugin = directory.appendingPathComponent("age-plugin-se").path
    }

    /// The copies inside the running app (Contents/MacOS), if there are any.
    public static func inBundle() -> AgeTools? {
        guard let a = Bundle.main.path(forAuxiliaryExecutable: "age"),
              FileManager.default.isExecutableFile(atPath: a) else { return nil }
        return AgeTools(directory: URL(fileURLWithPath: a).deletingLastPathComponent())
    }

    /// For release binaries as downloaded (tests, the build): all three match their pins.
    public func checkPinnedReleaseBinaries() throws {
        for (path, want) in [(age, Pins.ageSHA256), (ageKeygen, Pins.ageKeygenSHA256), (plugin, Pins.pluginSHA256)] {
            guard let d = FileManager.default.contents(atPath: path) else {
                throw AgeError(kind: .tool, message: "\(path) is missing")
            }
            let got = hex(SHA256.hash(data: d))
            if got != want { throw AgeError(kind: .tool, message: "\(path) has SHA-256 \(got), pinned \(want)") }
        }
    }

    /// `age --version`.
    public func version() throws -> String {
        let out = DataBox()
        let devnull = open("/dev/null", O_RDONLY)
        defer { close(devnull) }
        let r = try runChild(path: age, args: ["--version"], inputFD: devnull, hashInput: false, key: nil,
                             sink: { out.append($0) }, progress: { _ in }, cancel: Cancellation())
        guard r.status == 0 else { throw AgeError(kind: .tool, message: tidy(r.stderr)) }
        return String(decoding: out.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// `age-plugin-se --version`.
    public func pluginVersion() throws -> String {
        let out = DataBox()
        let devnull = open("/dev/null", O_RDONLY)
        defer { close(devnull) }
        let r = try runChild(path: plugin, args: ["--version"], inputFD: devnull, hashInput: false, key: nil,
                             sink: { out.append($0) }, progress: { _ in }, cancel: Cancellation())
        guard r.status == 0 else { throw AgeError(kind: .tool, message: tidy(r.stderr)) }
        return String(decoding: out.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The public key of an identity, from age-keygen -y (the identity goes in on its input).
    public func recipient(of identity: String) throws -> String {
        var key = Data(identity.utf8); key.append(10)
        defer { key.resetBytes(in: 0..<key.count) }
        let out = DataBox()
        let devnull = open("/dev/null", O_RDONLY)
        defer { close(devnull) }
        // The identity goes in on descriptor 3, given to age-keygen as the file /dev/fd/3.
        let r = try runChild(path: ageKeygen, args: ["-y", "/dev/fd/3"], inputFD: devnull, hashInput: false,
                             key: key, sink: { out.append($0) }, progress: { _ in }, cancel: Cancellation())
        guard r.status == 0 else { throw AgeError(kind: .age, message: tidy(r.stderr)) }
        return String(decoding: out.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Encrypts inputFD to the recipients, handing the ciphertext to sink. Returns the SHA-256 and
    /// length of what was encrypted.
    func encrypt(inputFD: Int32, recipients: [String], sink: @escaping @Sendable (UnsafeRawBufferPointer) throws -> Void,
                 progress: @escaping @Sendable (Int64) -> Void, cancel: Cancellation) throws -> (SHA256.Digest, Int64) {
        precondition(!recipients.isEmpty)
        let args = ["-e"] + recipients.flatMap { ["-r", $0] }
        let r = try runChild(path: age, args: args, inputFD: inputFD, hashInput: true, key: nil,
                             sink: sink, progress: progress, cancel: cancel)
        try check(r, cancel)
        return (r.inputHash!, r.inputBytes)
    }

    /// Decrypts inputFD with the identity (on descriptor 3), handing the plaintext to sink (nil:
    /// discarded). Returns the plaintext's SHA-256 and length.
    func decrypt(inputFD: Int32, identity: Data, sink: (@Sendable (UnsafeRawBufferPointer) throws -> Void)?,
                 progress: @escaping @Sendable (Int64) -> Void, cancel: Cancellation) throws -> (SHA256.Digest, Int64) {
        let hash = HashBox()
        let r = try runChild(path: age, args: ["-d", "-i", "/dev/fd/3"], inputFD: inputFD, hashInput: false,
                             key: identity, sink: { b in hash.update(b); try sink?(b) },
                             progress: progress, cancel: cancel)
        try check(r, cancel)
        return hash.finish()
    }

    private func check(_ r: ChildResult, _ cancel: Cancellation) throws {
        if cancel.isCancelled { throw AgeError(kind: .cancelled, message: "cancelled") }
        if let e = r.sinkError { throw (e as? AgeError) ?? AgeError(kind: .io, message: "\(e)") }
        if r.status != 0 { throw AgeError(kind: .age, message: tidy(r.stderr)) }
    }
}

final class DataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var d = Data()
    func append(_ b: UnsafeRawBufferPointer) { lock.withLock { d.append(contentsOf: b) } }
    var data: Data { lock.withLock { d } }
    func wipe() { lock.withLock { d.resetBytes(in: 0..<d.count) } }
}

final class HashBox: @unchecked Sendable {
    private var h = SHA256()
    private var n: Int64 = 0
    func update(_ b: UnsafeRawBufferPointer) { h.update(bufferPointer: b); n += Int64(b.count) }
    func finish() -> (SHA256.Digest, Int64) { (h.finalize(), n) }
}
