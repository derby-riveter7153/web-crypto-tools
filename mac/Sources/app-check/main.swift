// Checks AgeManagerCore with the real age: stored keys, unlocking, the session, folder grants, batches,
// and (with AGE_MANAGER_APP set to a built Age Manager.app) the launch self-check.
// Run: tools/fetch-pinned.sh && swift run -c release app-check [AGE_DIR]
import AgeManagerCore
import AgeKeys
import AgeRunner
import Darwin
import Foundation

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let mac = here.appendingPathComponent("../..").standardized
let repo = mac.appendingPathComponent("..").standardized
var failures = 0, passed = 0

@MainActor func check(_ name: String, _ body: () throws -> Void) {
    do { try body(); passed += 1; print("ok    \(name)") }
    catch { failures += 1; print("FAIL  \(name): \(error)") }
}
struct Mismatch: Error, CustomStringConvertible { let description: String }
func expect(_ ok: Bool, _ what: @autoclosure () -> String) throws { if !ok { throw Mismatch(description: what()) } }
func eq<T: Equatable>(_ got: T, _ want: T, _ what: String = "") throws {
    if got != want { throw Mismatch(description: "\(what) got \(got), want \(want)") }
}
func exists(_ u: URL) -> Bool { FileManager.default.fileExists(atPath: u.path) }

let ageDir = CommandLine.arguments.dropFirst().first.map { URL(fileURLWithPath: $0) }
    ?? mac.appendingPathComponent(".build/pinned/age")
let tools = AgeTools(directory: ageDir)

struct Vectors: Decodable { struct V: Decodable { let mode, secret, id, identity, recipient, fingerprint: String }; let vectors: [V] }
let vectors = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: repo.appendingPathComponent("vectors/key.json"))).vectors
let v1 = vectors[0], v2 = vectors[1]

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("app-check-\(getpid())")
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: dir) }

// ---- keys --------------------------------------------------------------------------------------
var alice: KeyRecord!
var aliceID: Identity!
check("new key: derived, public key from age-keygen, canonical identifier stored") {
    let (rec, id) = try Unlock.newKey(identifier: "  Alice@Example.COM ", kind: .words, secret: v1.secret, tools: tools)
    try eq(rec.identifier, "alice@example.com")
    try eq(rec.recipient, v1.recipient)
    try eq(rec.fingerprint, v1.fingerprint)
    try eq(rec.kind, "words")
    try eq(String(decoding: id.data, as: UTF8.self), v1.identity + "\n")
    alice = rec; aliceID = id
}
check("unlock: the secret typed differently gives the stored key") {
    let id = try Unlock.unlock(alice, secret: "1. ABANDON-ability able abou abov absent absorb abstract", tools: tools)
    try eq(id.fingerprint, alice.fingerprint)
    try eq(String(decoding: id.data, as: UTF8.self), v1.identity + "\n")
}
check("unlock: another secret is refused, naming both fingerprints") {
    do {
        _ = try Unlock.unlock(alice, secret: "legal winner thank year wave sausage worth useful", tools: tools)
        throw Mismatch(description: "accepted")
    } catch let e as InputError {
        try expect(e.message.contains("gives key") && e.message.contains("not \(alice.fingerprint)"), e.message)
    }
}
check("unlock: input errors come before the slow part") {
    do { _ = try Unlock.unlock(alice, secret: "abandon ability", tools: tools); throw Mismatch(description: "accepted") }
    catch let e as InputError { try expect(e.message.contains("2 words"), e.message) }
}
check("key store: add, reload, refuse a duplicate, remove") {
    let url = dir.appendingPathComponent("keys/keys.json")
    let s = try KeyStore(url: url)
    try s.add(alice)
    let bob = KeyRecord(identifier: "bob@example.com", kind: "words", recipient: v2.recipient, fingerprint: v2.fingerprint, added: Date())
    try s.add(bob)
    do { try s.add(alice); throw Mismatch(description: "duplicate accepted") } catch let e as AgeError { try eq(e.kind, .exists) }
    let again = try KeyStore(url: url)
    try eq(again.keys.map(\.fingerprint), [alice.fingerprint, bob.fingerprint])
    try eq(again.key(fingerprint: v2.fingerprint)?.identifier, "bob@example.com")
    try again.remove(fingerprint: alice.fingerprint)
    try eq(try KeyStore(url: url).keys.map(\.fingerprint), [bob.fingerprint])
    let text = try String(contentsOf: url, encoding: .utf8)
    try expect(!text.contains("AGE-SECRET-KEY") && !text.contains("abandon"), "a secret was stored")
    try Data("not json".utf8).write(to: url)
    do { _ = try KeyStore(url: url); throw Mismatch(description: "a damaged key list was accepted") }
    catch let e as AgeError { try eq(e.kind, .io) }
    try expect(try String(contentsOf: url, encoding: .utf8) == "not json", "the damaged file was changed")
}

// ---- session -----------------------------------------------------------------------------------
final class Clock: @unchecked Sendable { var t = Date(timeIntervalSince1970: 1_000_000) }
check("session: keeps a key for its minutes, then wipes it") {
    let clock = Clock()
    let s = Session(minutes: 15, now: { clock.t })
    let (_, id) = try Unlock.newKey(identifier: "alice@example.com", kind: .words, secret: v1.secret, tools: tools)
    s.keep(id)
    try expect(s.identity(alice.fingerprint) != nil, "not kept")
    try eq(s.remaining().first?.seconds, 900)
    clock.t += 14 * 60
    try expect(s.identity(alice.fingerprint) != nil, "expired early")
    clock.t += 61
    try expect(s.identity(alice.fingerprint) == nil, "kept too long")
    try expect(id.data.allSatisfy { $0 == 0 }, "not wiped")
}
check("session: off keeps nothing; lock now wipes everything") {
    let off = Session(minutes: 0)
    off.keep(aliceID)
    try expect(off.identity(alice.fingerprint) == nil, "kept with the session off")
    let s = Session(minutes: 5)
    let (_, id) = try Unlock.newKey(identifier: "alice@example.com", kind: .words, secret: v1.secret, tools: tools)
    s.keep(id)
    s.lockAll()
    try expect(s.identity(alice.fingerprint) == nil && id.data.allSatisfy { $0 == 0 }, "not locked")
}

// ---- grants ------------------------------------------------------------------------------------
check("grants: cover the folder and its subfolders, persist, and can be removed") {
    let suite = "app-check-\(getpid())"
    let defaults = UserDefaults(suiteName: suite)!
    defer { defaults.removePersistentDomain(forName: suite) }
    let folder = dir.appendingPathComponent("granted")
    try FileManager.default.createDirectory(at: folder.appendingPathComponent("sub"), withIntermediateDirectories: true)
    let g = Grants(defaults: defaults)
    try g.add(folder)
    try g.add(folder)  // once only
    try eq(g.folders.count, 1)
    try expect(g.covers(folder.appendingPathComponent("a.txt")), "file in folder")
    try expect(g.covers(folder.appendingPathComponent("sub/b.txt")), "file in subfolder")
    try expect(!g.covers(dir.appendingPathComponent("c.txt")), "file outside")
    try expect(!g.covers(dir.appendingPathComponent("granted2/d.txt")), "a sibling with the same prefix")
    try eq(Grants(defaults: defaults).folders.count, 1, "after reload")
    g.remove(folder)
    try eq(Grants(defaults: defaults).folders.count, 0, "after remove")
}

// ---- batches -----------------------------------------------------------------------------------
final class Log: @unchecked Sendable {
    private let lock = NSLock(); private var s: [Int: FileState] = [:]; private(set) var updates = 0
    func set(_ i: Int, _ st: FileState) { lock.withLock { s[i] = st; updates += 1 } }
    func state(_ i: Int) -> FileState? { lock.withLock { s[i] } }
}
func text(_ s: FileState?) -> String {
    switch s { case .done(let t)?: "done: \(t)"; case .failed(let t)?: "failed: \(t)"; case .skipped(let t)?: "skipped: \(t)"; default: "\(String(describing: s))" }
}
check("batch: encrypt many with verify; a folder and an .age file are refused, the rest go on") {
    let b = dir.appendingPathComponent("batch")
    try FileManager.default.createDirectory(at: b.appendingPathComponent("folder"), withIntermediateDirectories: true)
    let files = ["a.txt", "b.pdf", "c"].map { b.appendingPathComponent($0) }
    for (i, f) in files.enumerated() { try Data(repeating: UInt8(i), count: 100_000 * (i + 1)).write(to: f) }
    try Data("x".utf8).write(to: b.appendingPathComponent("old.age"))
    try (files[0] as NSURL).setResourceValue(["Project X"], forKey: .tagNamesKey)
    try eq(Tags.of(files[0]), ["Project X"], "can't tag the source")
    let all = [files[0], b.appendingPathComponent("folder"), files[1], b.appendingPathComponent("old.age"), files[2]]
    let log = Log()
    let id = aliceID!
    Batch.run(.encrypt(recipients: [alice.recipient], verify: true, disposal: .delete), files: all, tools: tools,
              key: { _ in id }, cancel: Cancellation(), update: log.set)
    try eq(text(log.state(0)), "done: encrypted and verified; original deleted")
    try expect(text(log.state(1)).contains("a folder"), text(log.state(1)))
    try eq(text(log.state(2)), "done: encrypted and verified; original deleted")
    try expect(text(log.state(3)).contains("already an .age file"), text(log.state(3)))
    try eq(text(log.state(4)), "done: encrypted and verified; original deleted")
    try expect(files.allSatisfy { !exists($0) && exists($0.appendingPathExtension("age")) }, "files")
    try expect(log.updates > 5, "no progress updates")
    try eq(Tags.of(files[0].appendingPathExtension("age")), ["Project X", "Secure Files", "Secure - Encrypted"], "tags kept and added")
    try eq(Tags.of(files[1].appendingPathExtension("age")), ["Secure Files", "Secure - Encrypted"], "tags added")
}
check("batch: decrypt with one key for all; a file for another key fails, the rest go on") {
    let b = dir.appendingPathComponent("batch")
    let other = b.appendingPathComponent("bob.txt")
    try Data("for bob".utf8).write(to: other)
    _ = try tools.encryptFile(other, recipients: [v2.recipient], verifyWith: nil, disposal: .keep)
    try FileManager.default.removeItem(at: other)
    let ages = ["a.txt.age", "bob.txt.age", "b.pdf.age", "c.age"].map { b.appendingPathComponent($0) }
    let log = Log()
    let id = aliceID!
    Batch.run(.decrypt, files: ages, tools: tools, key: { _ in id }, cancel: Cancellation(), update: log.set)
    try eq(text(log.state(0)), "done: decrypted to a.txt")
    try eq(text(log.state(1)), "failed: not encrypted to this key")
    try eq(text(log.state(2)), "done: decrypted to b.pdf")
    try eq(text(log.state(3)), "done: decrypted to c")
    try eq(try Data(contentsOf: b.appendingPathComponent("b.pdf")), Data(repeating: 1, count: 200_000))
    // "Secure - Encrypted" is replaced, not carried over.
    try eq(Tags.of(b.appendingPathComponent("a.txt")), ["Project X", "Secure Files", "Secure - Decrypted"], "decrypted a.txt's tags")
    try eq(Tags.of(b.appendingPathComponent("c")), ["Secure Files", "Secure - Decrypted"], "decrypted c's tags")
    try expect(!exists(other), "bob's file written")
}
check("batch: verify; no key skips the file; cancelled before starting skips all") {
    let b = dir.appendingPathComponent("batch")
    let ages = ["a.txt.age", "c.age"].map { b.appendingPathComponent($0) }
    let log = Log()
    let id = aliceID!
    Batch.run(.verify, files: ages, tools: tools, key: { $0.lastPathComponent == "c.age" ? nil : id },
              cancel: Cancellation(), update: log.set)
    try expect(text(log.state(0)).hasPrefix("done: verified: decrypts completely"), text(log.state(0)))
    try eq(text(log.state(1)), "skipped: no key given")
    let c = Cancellation(); c.cancel()
    let log2 = Log()
    Batch.run(.verify, files: ages, tools: tools, key: { _ in id }, cancel: c, update: log2.set)
    try eq(text(log2.state(0)), "skipped: cancelled")
}

// ---- the launch self-check ---------------------------------------------------------------------
if let app = ProcessInfo.processInfo.environment["AGE_MANAGER_APP"].map({ URL(fileURLWithPath: $0) }) {
    check("self-check: the built app's signature holds") {
        try eq(SelfCheck.signature(bundle: app), nil)
    }
    // The whole check, age included, as the sandboxed app runs it.
    func selfCheck(_ bundle: URL) throws -> (Int32, String) {
        let p = Process()
        p.executableURL = bundle.appendingPathComponent("Contents/MacOS/AgeManager")
        p.arguments = ["--self-check"]
        let out = Pipe(); p.standardOutput = out; p.standardError = out
        try p.run(); p.waitUntilExit()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        return (p.terminationStatus, text.trimmingCharacters(in: .whitespacesAndNewlines))
    }
    check("self-check: the built app passes, run inside its sandbox") {
        let (st, text) = try selfCheck(app)
        // age-plugin-se is checked too; the line ends with the build's saved-key access control.
        try expect(text.hasPrefix("self-check passed: age \(Pins.ageVersion); saved keys unlock with "), text)
        let plist = try PropertyListSerialization.propertyList(
            from: Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")), format: nil) as! [String: Any]
        let access = plist["AgeManagerSealAccess"] as? String ?? "missing"
        try expect(["any-biometry", "any-biometry-or-passcode", "passcode"].contains(access), "AgeManagerSealAccess: \(access)")
        try expect(text.hasSuffix(access), text)
        try eq(st, 0)
    }
    check("saved keys: save and load through the Secure Enclave, inside the sandboxed app") {
        let p = Process()
        p.executableURL = app.appendingPathComponent("Contents/MacOS/AgeManager")
        p.arguments = ["--se-test"]
        let out = Pipe(); p.standardOutput = out; p.standardError = out
        try p.run(); p.waitUntilExit()
        let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        try expect(p.terminationStatus == 0 && text.hasPrefix("se-test passed"), text)
    }
    check("self-check: a changed file in the app fails it") {
        let copy = dir.appendingPathComponent("Age Manager.app")
        try FileManager.default.copyItem(at: app, to: copy)
        let h = try FileHandle(forWritingTo: copy.appendingPathComponent("Contents/MacOS/age"))
        h.seekToEndOfFile(); h.write(Data([0])); try h.close()
        let p = SelfCheck.signature(bundle: copy)
        try expect(p?.contains("code signature") == true, "\(String(describing: p))")
        let (st, text) = try selfCheck(copy)
        try expect(st != 0 && text.contains("code signature"), "status \(st): \(text)")
    }
} else {
    print("note: AGE_MANAGER_APP not set, so the launch self-check is not tested")
}

print(failures == 0 ? "\nall passed (\(passed))" : "\n\(failures) FAILED, \(passed) passed")
exit(failures == 0 ? 0 : 1)
