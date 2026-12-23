// A batch: one action on many files, one file at a time, each with its own status
// (mac/DESIGN.md sections 7 and 8). A file that fails doesn't stop the others.
import AgeRunner
import Foundation

public enum Action: Sendable {
    case encrypt(recipients: [String], verify: Bool, disposal: Disposal)
    case decrypt
    case verify

    public var verb: String {
        switch self { case .encrypt: "Encrypt"; case .decrypt: "Decrypt"; case .verify: "Verify" }
    }
}

public enum FileState: Sendable, Equatable {
    case waiting
    case running(Phase, done: Int64, total: Int64)
    case done(String)
    case failed(String)
    case skipped(String)

    public var finished: Bool {
        switch self { case .waiting, .running: false; default: true }
    }
}

public struct FileItem: Sendable, Identifiable, Equatable {
    public let id: Int
    public let url: URL
    public var state: FileState = .waiting
    public var name: String { url.lastPathComponent }
    public init(id: Int, url: URL, state: FileState = .waiting) { self.id = id; self.url = url; self.state = state }
}

/// Where a key comes from for each file: nil means "no key" (the file is skipped).
public typealias KeySource = @Sendable (URL) -> Identity?

public enum Batch {
    /// Runs the action on each file in order, reporting every change through `update`.
    /// Blocks: call it off the main thread. `key` is asked once per file that needs one.
    public static func run(_ action: Action, files: [URL], tools: AgeTools, key: KeySource,
                           cancel: Cancellation, update: @escaping @Sendable (Int, FileState) -> Void) {
        for (i, url) in files.enumerated() {
            if cancel.isCancelled { update(i, .skipped("cancelled")); continue }
            if let why = refusal(url, action) { update(i, .failed(why)); continue }
            let progress: FileProgress = { phase, done, total in update(i, .running(phase, done: done, total: max(total, 1))) }
            do {
                switch action {
                case let .encrypt(recipients, verify, disposal):
                    let identity: Identity?
                    if verify {
                        guard let id = key(url) else { update(i, .skipped("no key to verify with: not encrypted")); continue }
                        identity = id
                    } else { identity = nil }
                    let tags = Tags.of(url)  // before the original may go to the Trash
                    let o = try tools.encryptFile(url, recipients: recipients, verifyWith: identity?.data,
                                                  disposal: disposal, progress: progress, cancel: cancel)
                    update(i, .done(encryptedText(o) + tagNote(Tags.mark(o.output, .encrypted, keeping: tags))))
                case .decrypt:
                    guard let id = key(url) else { update(i, .skipped("no key given")); continue }
                    let out = try tools.decryptFile(url, identity: id.data, progress: progress, cancel: cancel)
                    let tagged = Tags.mark(out, .decrypted, keeping: Tags.of(url))
                    update(i, .done("decrypted to \(out.lastPathComponent)" + tagNote(tagged)))
                case .verify:
                    guard let id = key(url) else { update(i, .skipped("no key given")); continue }
                    let n = try tools.verifyFile(url, identity: id.data, progress: progress, cancel: cancel)
                    update(i, .done("verified: decrypts completely (\(ByteCountFormatter.string(fromByteCount: n, countStyle: .file)))"))
                }
            } catch let e as AgeError {
                update(i, e.kind == .cancelled ? .skipped("cancelled; nothing was changed") : .failed(friendly(e)))
            } catch {
                update(i, .failed("\(error)"))
            }
        }
    }

    static func tagNote(_ tagged: Bool) -> String { tagged ? "" : " (couldn't add the Finder tag)" }

    static func encryptedText(_ o: EncryptOutcome) -> String {
        guard o.verified else { return "encrypted to \(o.output.lastPathComponent), not verified; original kept" }
        switch o.disposed {
        case .trash?: return "encrypted and verified; original moved to the Trash"
        case .delete?: return "encrypted and verified; original deleted"
        default: return "encrypted and verified; original kept"
        }
    }

    static func friendly(_ e: AgeError) -> String {
        if e.message.contains("no identity matched") { return "not encrypted to this key" }
        return e.message
    }

    /// Files an action refuses before starting.
    static func refusal(_ url: URL, _ action: Action) -> String? {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) else { return "not found" }
        if isDir.boolValue { return "a folder: Age Manager encrypts files, not folders" }
        if case .encrypt = action, url.pathExtension.lowercased() == "age" { return "already an .age file" }
        return nil
    }
}
