// Files (mac/DESIGN.md section 7): output beside the input, written through NAME.partial and
// renamed only on success, never over an existing file; the original disposed of only after the
// encrypted copy has been decrypted to the end and matched by SHA-256.
import CryptoKit
import Darwin
import Foundation

public enum Disposal: String, Sendable, CaseIterable {
    case trash   // move the original to the Trash (the default)
    case delete  // remove it
    case keep    // leave it
}

public enum Phase: String, Sendable { case encrypting, verifying, decrypting }

/// Progress of one file: phase, bytes done, bytes in this phase.
public typealias FileProgress = @Sendable (Phase, Int64, Int64) -> Void

public struct EncryptOutcome: Sendable {
    public let output: URL
    public let verified: Bool
    /// What happened to the original: nil if kept because there was no verification.
    public let disposed: Disposal?
    public let bytes: Int64
}

/// Writes the output through TARGET.partial; the partial file is removed on any failure.
private func writeThroughPartial(_ target: URL, _ body: (_ write: @escaping @Sendable (UnsafeRawBufferPointer) throws -> Void) throws -> Void) throws {
    if FileManager.default.fileExists(atPath: target.path) || (try? target.checkResourceIsReachable()) == true {
        throw AgeError(kind: .exists, message: "\(target.lastPathComponent) already exists; nothing was overwritten")
    }
    let partial = target.appendingPathExtension("partial")
    let fd = open(partial.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
    guard fd >= 0 else {
        let e = errno
        throw AgeError(kind: e == EEXIST ? .exists : .io, message: posixMessage("can't create \(partial.lastPathComponent)", e))
    }
    var done = false
    defer { if !done { unlink(partial.path) } }
    do {
        let partialName = partial.lastPathComponent
        try body { bytes in
            if !writeAll(fd, bytes) { throw AgeError(kind: .io, message: posixMessage("writing \(partialName)")) }
        }
        guard fsync(fd) == 0 else { throw AgeError(kind: .io, message: posixMessage("writing \(partial.lastPathComponent)")) }
        close(fd)
    } catch { close(fd); throw error }
    // Owner-only while partial; the finished file gets the usual permissions.
    chmod(partial.path, 0o644 & ~mode_t(umaskValue()))
    guard renamex_np(partial.path, target.path, UInt32(RENAME_EXCL)) == 0 else {
        let e = errno
        throw AgeError(kind: e == EEXIST ? .exists : .io, message: posixMessage("can't create \(target.lastPathComponent)", e))
    }
    done = true
}

private func umaskValue() -> mode_t { let m = umask(0); umask(m); return m }

private func openForReading(_ url: URL) throws -> (fd: Int32, size: Int64) {
    let fd = open(url.path, O_RDONLY | O_CLOEXEC)
    guard fd >= 0 else { throw AgeError(kind: .io, message: posixMessage("can't read \(url.lastPathComponent)")) }
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
        close(fd)
        throw AgeError(kind: .io, message: "\(url.lastPathComponent) is not a regular file")
    }
    return (fd, Int64(st.st_size))
}

extension AgeTools {
    /// Encrypts `src` to `src.age`. With an identity, verifies the new file (decrypts it to the
    /// end; its SHA-256 must equal the original's) and only then disposes of the original. A
    /// failed or cancelled verification removes the new file and keeps the original.
    public func encryptFile(_ src: URL, recipients: [String], verifyWith identity: Data?,
                            disposal: Disposal, progress: @escaping FileProgress = { _, _, _ in },
                            cancel: Cancellation = Cancellation()) throws -> EncryptOutcome {
        let out = src.appendingPathExtension("age")
        let (ifd, size) = try openForReading(src)
        var want: SHA256.Digest? = nil
        var bytes: Int64 = 0
        do {
            defer { close(ifd) }
            try writeThroughPartial(out) { write in
                (want, bytes) = try encrypt(inputFD: ifd, recipients: recipients, sink: write,
                                            progress: { progress(.encrypting, $0, size) }, cancel: cancel)
            }
        }
        guard let identity else {
            return EncryptOutcome(output: out, verified: false, disposed: nil, bytes: bytes)
        }
        do {
            let (vfd, vsize) = try openForReading(out)
            defer { close(vfd) }
            let (got, n) = try decrypt(inputFD: vfd, identity: identity, sink: nil,
                                       progress: { progress(.verifying, $0, vsize) }, cancel: cancel)
            guard got == want, n == bytes else {
                throw AgeError(kind: .verifyFailed, message: "\(out.lastPathComponent) didn't decrypt to the original's bytes")
            }
        } catch let e as AgeError {
            unlink(out.path)
            if e.kind == .age {
                throw AgeError(kind: .verifyFailed, message: "verifying \(out.lastPathComponent) failed: \(e.message)")
            }
            throw e
        }
        switch disposal {
        case .keep: break
        case .delete:
            guard unlink(src.path) == 0 else {
                throw AgeError(kind: .io, message: posixMessage("encrypted and verified, but can't delete \(src.lastPathComponent)"))
            }
        case .trash:
            do { try FileManager.default.trashItem(at: src, resultingItemURL: nil) }
            catch { throw AgeError(kind: .io, message: "encrypted and verified, but can't move \(src.lastPathComponent) to the Trash: \(error.localizedDescription)") }
        }
        return EncryptOutcome(output: out, verified: true, disposed: disposal, bytes: bytes)
    }

    /// Where decrypting `src` writes: NAME for NAME.age, otherwise NAME.decrypted.
    public static func decryptedName(_ src: URL) -> URL {
        src.pathExtension.lowercased() == "age" ? src.deletingPathExtension() : src.appendingPathExtension("decrypted")
    }

    /// Decrypts `src` beside it (decryptedName). The .age file is kept.
    @discardableResult
    public func decryptFile(_ src: URL, identity: Data, progress: @escaping FileProgress = { _, _, _ in },
                            cancel: Cancellation = Cancellation()) throws -> URL {
        let out = Self.decryptedName(src)
        let (ifd, size) = try openForReading(src)
        defer { close(ifd) }
        try writeThroughPartial(out) { write in
            _ = try decrypt(inputFD: ifd, identity: identity, sink: write,
                            progress: { progress(.decrypting, $0, size) }, cancel: cancel)
        }
        return out
    }

    /// Decrypts `src` to the end and discards the output. Returns the plaintext's length.
    @discardableResult
    public func verifyFile(_ src: URL, identity: Data, progress: @escaping FileProgress = { _, _, _ in },
                           cancel: Cancellation = Cancellation()) throws -> Int64 {
        let (ifd, size) = try openForReading(src)
        defer { close(ifd) }
        return try decrypt(inputFD: ifd, identity: identity, sink: nil,
                           progress: { progress(.verifying, $0, size) }, cancel: cancel).1
    }
}
