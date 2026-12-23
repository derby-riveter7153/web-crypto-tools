// Checks AgeRunner against the real age, as pinned (mac/pins.json).
// Run: tools/fetch-pinned.sh && swift run -c release runner-check [AGE_DIR]
// AGE_DIR defaults to mac/.build/pinned/age. Exits non-zero if anything fails.
// Works in a temporary folder; one small test file goes to the Trash and is removed from it.
import AgeRunner
import CryptoKit
import Darwin
import Foundation

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent()   // mac/Sources/runner-check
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
func fails(_ kind: AgeError.Kind, _ contains: String = "", _ body: () throws -> Any) throws {
    do { _ = try body() } catch let e as AgeError {
        try expect(e.kind == kind && (contains.isEmpty || e.message.contains(contains)), "wrong error: \(e.kind) \(e.message)")
        return
    }
    throw Mismatch(description: "no error, expected \(kind)")
}
func exists(_ u: URL) -> Bool { FileManager.default.fileExists(atPath: u.path) }
func random(_ n: Int) -> Data { var d = Data(count: n); d.withUnsafeMutableBytes { arc4random_buf($0.baseAddress!, n) }; return d }
final class Track: @unchecked Sendable {
    private let lock = NSLock(); private var last: Int64 = -1; private var ok = true
    func add(_ v: Int64) { lock.withLock { if v < last { ok = false }; last = v } }
    var result: (Int64, Bool) { lock.withLock { (last, ok) } }
}
func openFDs() -> Int { (try? FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count) ?? -1 }

let ageDir = CommandLine.arguments.dropFirst().first.map { URL(fileURLWithPath: $0) }
    ?? mac.appendingPathComponent(".build/pinned/age")
let tools = AgeTools(directory: ageDir)

// Two keys from the vectors: alice's (1) and bob's (2).
struct Vectors: Decodable { struct V: Decodable { let identity, recipient: String }; let vectors: [V] }
let vectors = try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: repo.appendingPathComponent("vectors/key.json"))).vectors
let alice = (id: Data((vectors[0].identity + "\n").utf8), pk: vectors[0].recipient)
let bob = (id: Data((vectors[1].identity + "\n").utf8), pk: vectors[1].recipient)

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("runner-check-\(getpid())")
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: dir) }
func file(_ name: String, _ data: Data) throws -> URL {
    let u = dir.appendingPathComponent(name); try data.write(to: u); return u
}
let fdsBefore = openFDs()

// ---- pins --------------------------------------------------------------------------------------
check("pins: pins.json and Pins.swift agree") {
    let p = try JSONSerialization.jsonObject(with: Data(contentsOf: mac.appendingPathComponent("pins.json"))) as! [String: Any]
    let age = p["age"] as! [String: String]
    try eq(age["version"]!, Pins.ageVersion, "version")
    try eq(age["archive_sha256"]!, Pins.ageArchiveSHA256, "archive")
    try eq(age["age_sha256"]!, Pins.ageSHA256, "age")
    try eq(age["age_keygen_sha256"]!, Pins.ageKeygenSHA256, "age-keygen")
    let se = p["age_plugin_se"] as! [String: String]
    try eq(se["version"]!, Pins.pluginVersion, "plugin version")
    try eq(se["archive_sha256"]!, Pins.pluginArchiveSHA256, "plugin archive")
    try eq(se["binary_sha256"]!, Pins.pluginSHA256, "age-plugin-se")
    try eq(se["license_sha256"]!, Pins.pluginLicenseSHA256, "plugin license")
    try expect(se["url"]!.contains("/\(Pins.pluginVersion)/") && se["license_url"]!.contains("/\(Pins.pluginVersion)/"), "plugin urls name another version")
}
check("pins: pins.json and wct (install.py) pin the same age release") {
    let py = try String(contentsOf: repo.appendingPathComponent("python/src/wct/install.py"), encoding: .utf8)
    try expect(py.contains("\"darwin-arm64\": \"\(Pins.ageArchiveSHA256)\""), "install.py pins another darwin-arm64 archive")
    try expect(py.contains("version=\"\(Pins.ageVersion)\""), "install.py pins another age version")
}
check("pins: age, age-keygen and age-plugin-se are the pinned releases") { try tools.checkPinnedReleaseBinaries() }

// ---- age-keygen, key on descriptor 3 -------------------------------------------------------------
check("recipient: age-keygen -y with the identity on fd 3") {
    try eq(try tools.recipient(of: vectors[0].identity), alice.pk)
}

// ---- encrypt, verify, decrypt ----------------------------------------------------------------------
check("round trip: 0 B, 1 B, 1 MiB + 1, 9 MiB; verified, original kept, decrypts to the same bytes") {
    for n in [0, 1, (1 << 20) + 1, 9 << 20] {
        let data = random(n)
        let src = try file("rt-\(n).bin", data)
        let track = Track()
        let o = try tools.encryptFile(src, recipients: [alice.pk], verifyWith: alice.id, disposal: .keep,
                                      progress: { phase, done, _ in if phase == .encrypting { track.add(done) } })
        try eq(o.output.lastPathComponent, "rt-\(n).bin.age")
        try expect(o.verified && o.disposed == .keep && exists(src), "outcome \(o)")
        try eq(o.bytes, Int64(n), "bytes")
        let (last, monotonic) = track.result
        try expect(monotonic && (n == 0 || last == Int64(n)), "progress ended at \(last) of \(n)")
        try FileManager.default.moveItem(at: src, to: dir.appendingPathComponent("rt-\(n).orig"))
        let back = try tools.decryptFile(o.output, identity: alice.id)
        try eq(back.lastPathComponent, "rt-\(n).bin")
        try expect(try Data(contentsOf: back) == data, "decrypted bytes differ (\(n))")
        try expect(exists(o.output), ".age file kept")
        try eq(try tools.verifyFile(o.output, identity: alice.id), Int64(n), "verify length")
    }
}
check("disposal: delete removes the original only after verifying") {
    let src = try file("del.txt", Data("delete me".utf8))
    let o = try tools.encryptFile(src, recipients: [alice.pk], verifyWith: alice.id, disposal: .delete)
    try expect(o.verified && !exists(src) && exists(o.output), "\(o)")
}
check("disposal: trash moves the original to the Trash") {
    let name = "runner-check-\(getpid())-trash.txt"
    let src = try file(name, Data("trash me".utf8))
    let o = try tools.encryptFile(src, recipients: [alice.pk], verifyWith: alice.id, disposal: .trash)
    try expect(o.verified && !exists(src), "\(o)")
    let trashed = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".Trash/\(name)")
    try expect(exists(trashed), "not in the Trash")
    try FileManager.default.removeItem(at: trashed)
}
check("no verification: the original is always kept") {
    let src = try file("nover.txt", Data("keep me".utf8))
    let o = try tools.encryptFile(src, recipients: [alice.pk], verifyWith: nil, disposal: .delete)
    try expect(!o.verified && o.disposed == nil && exists(src), "\(o)")
}
check("several recipients: each key opens the file") {
    let src = try file("two.txt", Data("for alice and bob".utf8))
    let o = try tools.encryptFile(src, recipients: [alice.pk, bob.pk], verifyWith: bob.id, disposal: .keep)
    try expect(o.verified, "verified with bob's key")
    try eq(try tools.verifyFile(o.output, identity: alice.id), 17)
}

// ---- refusals and failures -----------------------------------------------------------------------
check("existing output: nothing is overwritten") {
    let src = try file("taken.txt", Data("new".utf8))
    let taken = try file("taken.txt.age", Data("old".utf8))
    try fails(.exists, "already exists") { try tools.encryptFile(src, recipients: [alice.pk], verifyWith: alice.id, disposal: .delete) }
    try expect(try Data(contentsOf: taken) == Data("old".utf8) && exists(src), "something changed")
    let enc = try tools.encryptFile(try file("plain.txt", Data("x".utf8)), recipients: [alice.pk], verifyWith: nil, disposal: .keep)
    try fails(.exists) { try tools.decryptFile(enc.output, identity: alice.id) }  // plain.txt is still there
}
check("wrong key: age's message, no output, no partial file") {
    let enc = try tools.encryptFile(try file("w.txt", Data("secret".utf8)), recipients: [alice.pk], verifyWith: nil, disposal: .delete)
    try FileManager.default.removeItem(at: dir.appendingPathComponent("w.txt"))
    try fails(.age, "no identity matched") { try tools.decryptFile(enc.output, identity: bob.id) }
    try expect(!exists(dir.appendingPathComponent("w.txt")) && !exists(dir.appendingPathComponent("w.txt.partial")), "output left behind")
}
check("verification with the wrong key: the new file is removed, the original kept") {
    let src = try file("vw.txt", Data("verify me".utf8))
    try fails(.verifyFailed, "no identity matched") {
        try tools.encryptFile(src, recipients: [alice.pk], verifyWith: bob.id, disposal: .delete)
    }
    try expect(exists(src) && !exists(src.appendingPathExtension("age")), "files left wrong")
}
check("damaged file: decrypt and verify fail, nothing written") {
    let src = try file("dmg.bin", random(200_000))
    let o = try tools.encryptFile(src, recipients: [alice.pk], verifyWith: nil, disposal: .keep)
    var d = try Data(contentsOf: o.output); d[d.count / 2] ^= 0x01; try d.write(to: o.output)
    try FileManager.default.removeItem(at: src)
    try fails(.age) { try tools.verifyFile(o.output, identity: alice.id) }
    try fails(.age) { try tools.decryptFile(o.output, identity: alice.id) }
    try expect(!exists(src) && !exists(src.appendingPathExtension("partial")), "output left behind")
}
check("not an age file: refused with age's message") {
    let f = try file("plain.age", Data("hello, not encrypted\n".utf8))
    try fails(.age) { try tools.verifyFile(f, identity: alice.id) }
    try expect(!exists(dir.appendingPathComponent("plain")), "output left behind")
}
check("names: NAME.age decrypts to NAME, anything else to NAME.decrypted") {
    try eq(AgeTools.decryptedName(URL(fileURLWithPath: "/x/a.pdf.age")).lastPathComponent, "a.pdf")
    try eq(AgeTools.decryptedName(URL(fileURLWithPath: "/x/a.AGE")).lastPathComponent, "a")
    try eq(AgeTools.decryptedName(URL(fileURLWithPath: "/x/a.bin")).lastPathComponent, "a.bin.decrypted")
}
check("cancel during encryption: no output, no partial, original intact") {
    let data = random(64 << 20)
    let src = try file("big.bin", data)
    let cancel = Cancellation()
    try fails(.cancelled) {
        try tools.encryptFile(src, recipients: [alice.pk], verifyWith: alice.id, disposal: .delete,
                              progress: { _, done, _ in if done >= 8 << 20 { cancel.cancel() } }, cancel: cancel)
    }
    try expect(!exists(src.appendingPathExtension("age")) && !exists(dir.appendingPathComponent("big.bin.age.partial")), "output left behind")
    try expect(try Data(contentsOf: src) == data, "original changed")
}
check("cancel during verification: the new file is removed, the original kept") {
    let src = try file("big2.bin", random(48 << 20))
    let cancel = Cancellation()
    try fails(.cancelled) {
        try tools.encryptFile(src, recipients: [alice.pk], verifyWith: alice.id, disposal: .delete,
                              progress: { phase, done, _ in if phase == .verifying && done >= 8 << 20 { cancel.cancel() } }, cancel: cancel)
    }
    try expect(exists(src) && !exists(src.appendingPathExtension("age")), "files left wrong")
}
check("no partial files and no leaked descriptors afterwards") {
    let left = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".partial") }
    try expect(left.isEmpty, "partial files: \(left)")
    try eq(openFDs(), fdsBefore, "open descriptors")
}

print(failures == 0 ? "\nall passed (\(passed))" : "\n\(failures) FAILED, \(passed) passed")
exit(failures == 0 ? 0 : 1)
