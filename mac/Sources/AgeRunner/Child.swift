// Running a bundled tool as a child process with exactly the descriptors it needs:
//   0  input, fed by us from a file descriptor (so we count bytes for progress, and can hash it)
//   1  output, read by us and handed to a sink (a file, a hash, or both)
//   2  messages, collected for errors
//   3  the private key, when there is one: `-i /dev/fd/3`
// Nothing else is inherited (POSIX_SPAWN_CLOEXEC_DEFAULT), and a secret never appears in the
// arguments, the environment or a file.
import CryptoKit
import Darwin
import Foundation

/// Cancels a running operation: the child is killed and the caller cleans up.
public final class Cancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var pid: pid_t = 0
    public init() {}
    public var isCancelled: Bool { lock.withLock { cancelled } }
    public func cancel() {
        lock.withLock {
            cancelled = true
            if pid > 0 { kill(pid, SIGKILL) }
        }
    }
    func attach(_ p: pid_t) { lock.withLock { pid = p; if cancelled { kill(p, SIGKILL) } } }
    func detach() { lock.withLock { pid = 0 } }
}

struct ChildResult {
    var status: Int32
    var stderr: String
    var inputHash: SHA256.Digest?
    var inputBytes: Int64
    var sinkError: Error?
}

/// A thread-safe box for values set on the helper threads.
private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ v: T) { value = v }
    func with<R>(_ f: (inout T) -> R) -> R { lock.withLock { f(&value) } }
}

private func pipePair() throws -> (read: Int32, write: Int32) {
    var p: [Int32] = [0, 0]
    guard pipe(&p) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    _ = fcntl(p[1], F_SETNOSIGPIPE, 1)  // a child that exits early gives EPIPE, not SIGPIPE
    return (p[0], p[1])
}

/// Writes all of `bytes` to fd; false if the reader went away.
@discardableResult
func writeAll(_ fd: Int32, _ bytes: UnsafeRawBufferPointer) -> Bool {
    var off = 0
    while off < bytes.count {
        let n = write(fd, bytes.baseAddress! + off, bytes.count - off)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { return false }
        off += n
    }
    return true
}

/// Runs `path args`, feeding it `inputFD` (read to its end), handing its output to `sink`, and
/// the `key` bytes on descriptor 3. Blocks until the child exits. The child's environment is
/// `env` alone (by default empty).
func runChild(path: String, args: [String], env: [String] = [], inputFD: Int32, hashInput: Bool, key: Data?,
              sink: @escaping @Sendable (UnsafeRawBufferPointer) throws -> Void,
              progress: @escaping @Sendable (Int64) -> Void, cancel: Cancellation) throws -> ChildResult {
    let inp = try pipePair(), out = try pipePair(), err = try pipePair()
    let keyPipe = try key.map { _ in try pipePair() }

    var fa: posix_spawn_file_actions_t? = nil
    var attr: posix_spawnattr_t? = nil
    posix_spawn_file_actions_init(&fa)
    posix_spawnattr_init(&attr)
    defer { posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&attr) }
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
    posix_spawn_file_actions_adddup2(&fa, inp.read, 0)
    posix_spawn_file_actions_adddup2(&fa, out.write, 1)
    posix_spawn_file_actions_adddup2(&fa, err.write, 2)
    if let k = keyPipe { posix_spawn_file_actions_adddup2(&fa, k.read, 3) }

    var pid: pid_t = 0
    let argv: [UnsafeMutablePointer<CChar>?] = ([path] + args).map { strdup($0) } + [nil]
    defer { argv.forEach { free($0) } }
    let envp: [UnsafeMutablePointer<CChar>?] = env.map { strdup($0) } + [nil]
    defer { envp.forEach { free($0) } }
    let rc = posix_spawn(&pid, path, &fa, &attr, argv, envp)
    // Our copies of the child's ends.
    close(inp.read); close(out.write); close(err.write)
    if let k = keyPipe { close(k.read) }
    guard rc == 0 else {
        close(inp.write); close(out.read); close(err.read)
        if let k = keyPipe { close(k.write) }
        throw POSIXError(POSIXErrorCode(rawValue: rc) ?? .EIO)
    }
    let child = pid
    cancel.attach(child)
    defer { cancel.detach() }

    let group = DispatchGroup()
    let q = DispatchQueue.global(qos: .userInitiated)
    let fed = Box<(SHA256?, Int64)>((hashInput ? SHA256() : nil, 0))
    let sinkErr = Box<Error?>(nil)
    let errText = Box(Data())

    if let k = keyPipe, let key {
        q.async(group: group) {
            key.withUnsafeBytes { _ = writeAll(k.write, $0) }
            close(k.write)
        }
    }
    q.async(group: group) {  // input: file -> child, counted and maybe hashed
        var buf = [UInt8](repeating: 0, count: 1 << 20)
        while !cancel.isCancelled {
            let n = read(inputFD, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            let ok = buf.withUnsafeBytes { writeAll(inp.write, UnsafeRawBufferPointer(rebasing: $0[0..<n])) }
            let total = fed.with { f -> Int64 in
                f.0?.update(data: buf[0..<n]); f.1 += Int64(n); return f.1
            }
            progress(total)
            if !ok { break }  // the child stopped reading (it failed); its stderr says why
        }
        close(inp.write)
    }
    q.async(group: group) {  // output: child -> sink
        var buf = [UInt8](repeating: 0, count: 1 << 20)
        var failed = false
        while true {
            let n = read(out.read, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            if failed { continue }  // drain, so the child isn't blocked
            do { try buf.withUnsafeBytes { try sink(UnsafeRawBufferPointer(rebasing: $0[0..<n])) } }
            catch { sinkErr.with { $0 = error }; failed = true; kill(child, SIGKILL) }
        }
        close(out.read)
    }
    q.async(group: group) {  // messages, up to 64 KiB
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(err.read, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            errText.with { if $0.count < 65536 { $0.append(contentsOf: buf[0..<n]) } }
        }
        close(err.read)
    }

    var st: Int32 = 0
    while waitpid(child, &st, 0) < 0 && errno == EINTR {}
    group.wait()
    let status = (st & 0x7f) == 0 ? (st >> 8) & 0xff : 128 + (st & 0x7f)
    let (hasher, bytes) = fed.with { $0 }
    return ChildResult(status: status,
                       stderr: String(decoding: errText.with { $0 }, as: UTF8.self),
                       inputHash: hasher?.finalize(), inputBytes: bytes,
                       sinkError: sinkErr.with { $0 })
}
