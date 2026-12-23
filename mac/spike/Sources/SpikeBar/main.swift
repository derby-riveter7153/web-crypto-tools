// SpikeBar: a throwaway menu bar app that answers mac/DESIGN.md section 10 on a real Mac.
// For each file handed to it (Finder service "Encrypt with SpikeBar", or the menu's file
// picker) it logs, from inside the sandbox:
//   1. whether it may create a file beside the original without help;
//   2. whether NSFileCoordinator "related items" let it create NAME.EXT.age, or NAME.age;
//   3. encrypting with the bundled age (posix_spawn, only fds 0-2 inherited), then
//      verifying with the identity on fd 3 (-i /dev/fd/3) and comparing SHA-256;
//   4. moving the original to the Trash;
//   5. decrypting NAME.EXT.age back to NAME.EXT (a related item of the .age file).
// The log is ~/Library/Containers/dev.wct.spikebar/Data/spike.log. Test files only!
import AppKit
import CryptoKit
import Darwin

let logURL = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("spike.log")

func log(_ s: String) {
    let line = "\(ISO8601DateFormatter().string(from: Date())) \(s)\n"
    FileHandle.standardError.write(line.data(using: .utf8)!)
    if let h = try? FileHandle(forWritingTo: logURL) {
        h.seekToEndOfFile(); h.write(line.data(using: .utf8)!); try? h.close()
    } else {
        try? line.data(using: .utf8)!.write(to: logURL)
    }
}

func errnoText(_ e: Int32 = errno) -> String { "errno \(e) (\(String(cString: strerror(e))))" }
func hex(_ d: SHA256.Digest) -> String { d.map { String(format: "%02x", $0) }.joined() }

// ---- running age ---------------------------------------------------------------------------

struct Run { var status: Int32; var out: Data; var outHash: SHA256.Digest; var outBytes: Int; var err: String }

/// Starts a bundled tool with exactly fds 0, 1, 2 and (if given) 3; nothing else is inherited.
/// stdinFD / stdoutFD: files opened by the app; nil means a pipe (stdout is read and hashed).
func spawn(_ tool: String, _ args: [String], stdinFD: Int32? = nil, stdoutFD: Int32? = nil,
           stdin: Data? = nil, fd3: Data? = nil, keepOut: Bool = false) throws -> Run {
    guard let path = Bundle.main.path(forAuxiliaryExecutable: tool) else {
        throw NSError(domain: "spike", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(tool) not in bundle"])
    }
    func pipePair() -> (Int32, Int32) { var p: [Int32] = [0, 0]; pipe(&p); return (p[0], p[1]) }
    var fa: posix_spawn_file_actions_t? = nil
    posix_spawn_file_actions_init(&fa)
    var attr: posix_spawnattr_t? = nil
    posix_spawnattr_init(&attr)
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
    defer { posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&attr) }

    var parentClose: [Int32] = []
    var inPipe: (Int32, Int32)? = nil
    if let fd = stdinFD { posix_spawn_file_actions_adddup2(&fa, fd, 0) }
    else { let p = pipePair(); inPipe = p; posix_spawn_file_actions_adddup2(&fa, p.0, 0); parentClose.append(p.0) }
    var outPipe: (Int32, Int32)? = nil
    if let fd = stdoutFD { posix_spawn_file_actions_adddup2(&fa, fd, 1) }
    else { let p = pipePair(); outPipe = p; posix_spawn_file_actions_adddup2(&fa, p.1, 1); parentClose.append(p.1) }
    let errPipe = pipePair(); posix_spawn_file_actions_adddup2(&fa, errPipe.1, 2); parentClose.append(errPipe.1)
    var keyPipe: (Int32, Int32)? = nil
    if fd3 != nil { let p = pipePair(); keyPipe = p; posix_spawn_file_actions_adddup2(&fa, p.0, 3); parentClose.append(p.0) }

    var pid: pid_t = 0
    let argv: [UnsafeMutablePointer<CChar>?] = ([path] + args).map { strdup($0) } + [nil]
    defer { argv.forEach { free($0) } }
    let rc = posix_spawn(&pid, path, &fa, &attr, argv, [nil])
    parentClose.forEach { close($0) }
    if rc != 0 { throw NSError(domain: "spike", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: "posix_spawn: \(errnoText(rc))"]) }

    func writeAll(_ fd: Int32, _ d: Data) { d.withUnsafeBytes { b in var o = 0; while o < b.count { let n = write(fd, b.baseAddress! + o, b.count - o); if n <= 0 { break }; o += n } }; close(fd) }
    let g = DispatchGroup()
    if let k = keyPipe { DispatchQueue.global().async(group: g) { writeAll(k.1, fd3!) } }
    if let i = inPipe { DispatchQueue.global().async(group: g) { writeAll(i.1, stdin ?? Data()) } }
    var hasher = SHA256(); var outBytes = 0; var out = Data()
    if let o = outPipe {
        DispatchQueue.global().async(group: g) {
            var buf = [UInt8](repeating: 0, count: 1 << 16)
            while true { let n = read(o.0, &buf, buf.count); if n <= 0 { break }
                hasher.update(data: buf[0..<n]); outBytes += n; if keepOut { out.append(contentsOf: buf[0..<n]) } }
            close(o.0)
        }
    }
    var errData = Data()
    DispatchQueue.global().async(group: g) {
        var buf = [UInt8](repeating: 0, count: 4096)
        while true { let n = read(errPipe.0, &buf, buf.count); if n <= 0 { break }; errData.append(contentsOf: buf[0..<n]) }
        close(errPipe.0)
    }
    var st: Int32 = 0
    waitpid(pid, &st, 0)
    g.wait()
    let status = (st & 0x7f) == 0 ? (st >> 8) & 0xff : 128 + (st & 0x7f)
    return Run(status: status, out: out, outHash: hasher.finalize(), outBytes: outBytes,
               err: String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
}

// ---- a test key, made at launch --------------------------------------------------------------

var identity = Data()
var recipient = ""

func makeKey() {
    let saved = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("test-identity.txt")
    do {
        if let d = try? Data(contentsOf: saved) {
            identity = d
            let y = try spawn("age-keygen", ["-y"], stdin: identity, keepOut: true)
            recipient = String(decoding: y.out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return log("test key loaded: \(recipient.prefix(16))…")
        }
        let k = try spawn("age-keygen", ["-pq"], keepOut: true)
        guard k.status == 0 else { return log("age-keygen -pq failed: \(k.status) \(k.err)") }
        identity = Data(k.out.split(separator: UInt8(ascii: "\n")).first { $0.starts(with: Array("AGE-SECRET-KEY".utf8)) }!) + Data([10])
        try identity.write(to: saved)
        let y = try spawn("age-keygen", ["-y"], stdin: identity, keepOut: true)
        recipient = String(decoding: y.out, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        log("test key ready: \(recipient.prefix(16))… (\(recipient.count) chars); age-keygen ran inside the sandbox")
    } catch { log("making the test key failed: \(error)") }
}

// ---- related items -------------------------------------------------------------------------

final class Related: NSObject, NSFilePresenter {
    let primaryPresentedItemURL: URL?
    let presentedItemURL: URL?
    let presentedItemOperationQueue = OperationQueue()
    init(primary: URL, related: URL) { primaryPresentedItemURL = primary; presentedItemURL = related }
}

/// Runs body(fd) with `target` opened O_CREAT|O_EXCL for writing, as a related item of `primary`.
/// Returns a description of what happened.
func withRelated(_ primary: URL, _ target: URL, _ body: (Int32, URL) -> String) -> String {
    let p = Related(primary: primary, related: target)
    NSFileCoordinator.addFilePresenter(p)
    defer { NSFileCoordinator.removeFilePresenter(p) }
    var result = "coordinator never ran the block"
    var err: NSError?
    NSFileCoordinator(filePresenter: p).coordinate(writingItemAt: target, options: .forReplacing, error: &err) { url in
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL, 0o644)
        if fd < 0 { result = "open failed: \(errnoText())"; return }
        result = body(fd, url)
    }
    if let err { result += "; coordinator error: \(err.localizedDescription)" }
    return result
}

// ---- the test ------------------------------------------------------------------------------


// ---- folder grants (security-scoped bookmarks) ----------------------------------------------

var granted: [URL] = []

func loadGrants() {
    for d in UserDefaults.standard.array(forKey: "grants") as? [Data] ?? [] {
        var stale = false
        do {
            let u = try URL(resolvingBookmarkData: d, options: .withSecurityScope, relativeTo: nil, bookmarkDataIsStale: &stale)
            let ok = u.startAccessingSecurityScopedResource()
            log("grant \(u.path): resolved, stale \(stale), access \(ok ? "STARTED" : "REFUSED")")
            if ok { granted.append(u) }
        } catch { log("grant bookmark did not resolve: \(error.localizedDescription)") }
    }
}

func addGrant(_ u: URL) {
    do {
        let d = try u.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
        var all = UserDefaults.standard.array(forKey: "grants") as? [Data] ?? []
        all.append(d); UserDefaults.standard.set(all, forKey: "grants")
        log("grant saved for \(u.path) (\(d.count)-byte bookmark)")
        granted.removeAll(); loadGrants()
    } catch { log("bookmark failed: \(error.localizedDescription)") }
}

func underGrant(_ u: URL) -> Bool {
    let p = u.resolvingSymlinksInPath().path
    return granted.contains { let g = $0.resolvingSymlinksInPath().path; return p == g || p.hasPrefix(g + "/") }
}

/// Writes `target` through TARGET.partial, renamed only on success and never over an existing
/// file; needs a folder grant. body returns nil on success or an error text.
func writeViaGrant(_ target: URL, _ body: (Int32) -> String?) -> String {
    let partial = target.appendingPathExtension("partial")
    let fd = open(partial.path, O_WRONLY | O_CREAT | O_EXCL, 0o644)
    if fd < 0 { return "partial file: \(errnoText())" }
    if let e = body(fd) { close(fd); unlink(partial.path); return "failed, partial removed: \(e)" }
    close(fd)
    if renamex_np(partial.path, target.path, UInt32(RENAME_EXCL)) != 0 {
        let e = errnoText(); unlink(partial.path); return "rename refused (\(e)), partial removed"
    }
    return "OK"
}

/// The same as a related item of `primary` (no partial file is possible): target removed on failure.
func writeViaRelated(_ primary: URL, _ target: URL, _ body: (Int32) -> String?) -> String {
    withRelated(primary, target) { fd, url in
        if let e = body(fd) { close(fd); unlink(url.path); return "failed, removed: \(e)" }
        close(fd); return "OK"
    }
}

func write(_ primary: URL, _ target: URL, _ body: (Int32) -> String?) -> String {
    underGrant(target) ? "[folder grant] " + writeViaGrant(target, body)
                       : "[related item] " + writeViaRelated(primary, target, body)
}

// ---- the test ------------------------------------------------------------------------------

func sha256(of url: URL) -> SHA256.Digest? {
    guard let h = try? FileHandle(forReadingFrom: url) else { return nil }
    var s = SHA256()
    while let d = try? h.read(upToCount: 1 << 20), !d.isEmpty { s.update(data: d) }
    return s.finalize()
}

func handle(_ src: URL) {
    log("==== \(src.path) (under a folder grant: \(underGrant(src)))")
    src.pathExtension == "age" ? decryptTest(src) : encryptTest(src)
}

func encryptTest(_ src: URL) {
    guard let want = sha256(of: src) else { return log("cannot read the original") }
    let enc = src.appendingPathExtension("age")
    if FileManager.default.fileExists(atPath: enc.path) { return log("\(enc.lastPathComponent) exists: skipped, never overwritten") }
    let r = write(src, enc) { fd in
        let ifd = open(src.path, O_RDONLY); defer { close(ifd) }
        do {
            let e = try spawn("age", ["-e", "-r", recipient], stdinFD: ifd, stdoutFD: fd)
            return e.status == 0 ? nil : "age -e: \(e.err)"
        } catch { return error.localizedDescription }
    }
    log("encrypt to \(enc.lastPathComponent): \(r)")
    guard r.hasSuffix("OK") else { return }
    // Verify: decrypt to the end with the key on fd 3, and compare SHA-256 with the original's.
    let rfd = open(enc.path, O_RDONLY)
    if rfd < 0 { return log("verify: cannot open \(enc.lastPathComponent) afterwards: \(errnoText())") }
    defer { close(rfd) }
    var verified = false
    do {
        let d = try spawn("age", ["-d", "-i", "/dev/fd/3"], stdinFD: rfd, fd3: identity)
        verified = d.status == 0 && d.outHash == want
        log("verify (-i /dev/fd/3): status \(d.status), \(d.outBytes) bytes, SHA-256 \(verified ? "MATCHES" : "differs") \(d.err)")
    } catch { log("verify: \(error.localizedDescription)") }
    guard verified else { return }
    do {
        var t: NSURL? = nil
        try FileManager.default.trashItem(at: src, resultingItemURL: &t)
        log("original moved to the Trash: OK")
    } catch { log("original to the Trash: denied, \(error.localizedDescription)") }
}

func decryptTest(_ src: URL) {
    var out = src.deletingPathExtension()
    if FileManager.default.fileExists(atPath: out.path) { out = out.appendingPathExtension("decrypted") }
    let r = write(src, out) { fd in
        let ifd = open(src.path, O_RDONLY); defer { close(ifd) }
        if ifd < 0 { return "cannot open the .age file: \(errnoText())" }
        do {
            let d = try spawn("age", ["-d", "-i", "/dev/fd/3"], stdinFD: ifd, stdoutFD: fd, fd3: identity)
            return d.status == 0 ? nil : "age -d: \(d.err)"
        } catch { return error.localizedDescription }
    }
    log("decrypt to \(out.lastPathComponent): \(r)")
}

// ---- the app -------------------------------------------------------------------------------

final class Services: NSObject {
    @objc(encryptFiles:userData:error:)
    func encryptFiles(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let urls = pboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
        log("service called with \(urls.count) file(s)")
        urls.forEach(handle)
        log("service done")
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var item: NSStatusItem!
    let services = Services()
    func applicationDidFinishLaunching(_ n: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.title = "🔐"
        let menu = NSMenu()
        menu.addItem(withTitle: "Test files…", action: #selector(pick), keyEquivalent: "").target = self
        menu.addItem(withTitle: "Grant a folder…", action: #selector(grant), keyEquivalent: "").target = self
        menu.addItem(withTitle: "Show log", action: #selector(showLog), keyEquivalent: "").target = self
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit SpikeBar", action: #selector(NSApp.terminate(_:)), keyEquivalent: "q")
        item.menu = menu
        NSApp.servicesProvider = services
        NSUpdateDynamicServices()
        log("launched; sandboxed: \(ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil); home \(NSHomeDirectory())")
        makeKey()
        loadGrants()
    }
    @objc func pick() {
        let p = NSOpenPanel(); p.allowsMultipleSelection = true; p.canChooseDirectories = false
        NSApp.activate(ignoringOtherApps: true)
        if p.runModal() == .OK { p.urls.forEach(handle) }
    }
    @objc func grant() {
        let p = NSOpenPanel(); p.canChooseDirectories = true; p.canChooseFiles = false
        p.directoryURL = URL(fileURLWithPath: "/Users/\(NSUserName())")
        p.message = "SpikeBar test: choose a folder it may write in (for example your home folder)."
        NSApp.activate(ignoringOtherApps: true)
        if p.runModal() == .OK, let u = p.url { addGrant(u) }
    }
    @objc func showLog() { NSWorkspace.shared.open(logURL) }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
