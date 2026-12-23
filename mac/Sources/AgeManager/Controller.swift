// The app's flows (mac/DESIGN.md sections 3 and 7): adding and unlocking keys, folder grants,
// and running Encrypt, Decrypt and Verify over files from Finder or the menu.
import AgeManagerCore
import AgeKeys
import AgeRunner
import AppKit
import Combine
import LocalAuthentication

enum Defaults {
    static let sessionMinutes = "sessionMinutes"
    static let disposal = "afterVerifiedEncryption"
}

extension SealAccess {
    var label: String {
        switch self {
        case .anyBiometry: "Touch ID"
        case .anyBiometryOrPasscode: "Touch ID or your Mac password"
        case .passcode: "Your Mac password"
        case .none: "No check (tests only)"
        }
    }
    /// For buttons and the keys table.
    var short: String { self == .passcode ? "Password" : self == .none ? "No check" : "Touch ID" }
    /// The same, mid-sentence.
    var phrase: String { self == .passcode ? "your Mac password" : label }
    /// What a build may choose (tools/make-app.sh writes it into Info.plist).
    static var offered: [SealAccess] { [.anyBiometry, .anyBiometryOrPasscode, .passcode] }
    /// This build's choice: Info.plist's AgeManagerSealAccess. It is sealed by the code signature,
    /// so it can't be changed after the build. Missing or unknown values mean Touch ID.
    static var ofThisBuild: SealAccess {
        (Bundle.main.object(forInfoDictionaryKey: "AgeManagerSealAccess") as? String)
            .flatMap(SealAccess.init(rawValue:)).flatMap { offered.contains($0) ? $0 : nil } ?? .anyBiometry
    }
    static var hasTouchID: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
}

@MainActor
final class Controller: ObservableObject {
    let tools: AgeTools?
    let session: Session
    let grants: Grants
    private var store: KeyStore?
    private var saved: SavedKeys?
    /// Why the app can't work, if it can't (the launch self-check, or an unreadable key list).
    private(set) var problem: String?

    @Published private(set) var keys: [KeyRecord] = []
    @Published private(set) var folders: [URL] = []
    @Published var sessionMinutes: Int {
        didSet { UserDefaults.standard.set(sessionMinutes, forKey: Defaults.sessionMinutes)
                 session.minutes = sessionMinutes; if sessionMinutes == 0 { session.lockAll() } }
    }
    @Published var disposal: Disposal {
        didSet { UserDefaults.standard.set(disposal.rawValue, forKey: Defaults.disposal) }
    }
    /// Keys saved for unlocking with Touch ID or the Mac password (by fingerprint).
    @Published private(set) var savedKeys: Set<String> = []
    /// The access control for the seal key, used when it is made (the first save): set by the
    /// build (development builds: the password; releases: Touch ID).
    let sealAccess = SealAccess.ofThisBuild
    /// The existing seal key's access control ("any-biometry", …), if there is one.
    var sealKeyAccess: SealAccess? { saved?.sealKey?.access.flatMap(SealAccess.init(rawValue:)) }

    init() {
        UserDefaults.standard.register(defaults: [Defaults.sessionMinutes: 15, Defaults.disposal: Disposal.trash.rawValue])
        let minutes = UserDefaults.standard.integer(forKey: Defaults.sessionMinutes)
        sessionMinutes = minutes
        disposal = Disposal(rawValue: UserDefaults.standard.string(forKey: Defaults.disposal) ?? "") ?? .trash
        session = Session(minutes: minutes)
        grants = Grants(defaults: .standard)
        folders = grants.folders
        tools = AgeTools.inBundle()
        if let tools {
            problem = SelfCheck.problems(bundle: Bundle.main.bundleURL, tools: tools)
        } else {
            problem = "the bundled age is missing"
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        do {
            store = try KeyStore(url: support.appendingPathComponent("Age Manager/keys.json"))
            keys = store!.keys
            saved = try SavedKeys(folder: support.appendingPathComponent("Age Manager/Saved Keys"))
            refreshSaved()
        } catch {
            problem = problem ?? "\(error)"
        }
    }

    private func refreshSaved() {
        savedKeys = Set(keys.map(\.fingerprint).filter { saved?.isSaved($0) == true })
    }

    // ---- keys ----------------------------------------------------------------------------------

    func addKey() {
        guard let tools, let store, problem == nil else { return showProblem() }
        var form = Dialogs.NewKeyForm()
        while true {
            guard Dialogs.newKey(&form) else { return }
            do {
                let id = try AgeKeys.canonicalIdentifier(form.identifier)
                guard !id.isEmpty else { throw InputError(kind: .identifier, message: "Give an identifier, such as an email address.") }
                guard form.secret == form.again else { throw InputError(kind: form.kind == .words ? .words : .passphrase, message: "The two entries differ.") }
                _ = try AgeKeys.password(for: form.secret, kind: form.kind)
            } catch {
                Dialogs.error("Can't add the key", "\(error)".capitalizedFirst); form.again = ""; continue
            }
            let f = form
            let result = Dialogs.busy("Deriving the key (Argon2id, 256 MiB)…") {
                try Unlock.newKey(identifier: f.identifier, kind: f.kind, secret: f.secret, tools: tools)
            }
            switch result {
            case .failure(let e):
                Dialogs.error("Can't add the key", "\(e)".capitalizedFirst); form.again = ""; continue
            case .success(let (rec, identity)):
                guard Dialogs.confirm("Key \(rec.fingerprint)",
                    "Identifier \(rec.identifier), \(rec.kindName).\n\nCompare the fingerprint \(rec.fingerprint) with your recovery kit before relying on it. Only the public key is kept; the secret is asked for each time it's needed.",
                    ok: "Add Key") else { identity.wipe(); return }
                do {
                    try store.add(rec)
                    keys = store.keys
                    session.keep(identity)
                } catch { Dialogs.error("Can't add the key", "\(error)") }
                return
            }
        }
    }

    func removeKey(_ rec: KeyRecord) {
        guard let store else { return }
        guard Dialogs.confirm("Remove key \(rec.fingerprint)?",
            "\(rec.identifier). Files encrypted to it are not affected, and it can be added again from its secret.",
            ok: "Remove") else { return }
        session.lock(rec.fingerprint)
        saved?.forget(rec.fingerprint)
        do { try store.remove(fingerprint: rec.fingerprint); keys = store.keys }
        catch { Dialogs.error("Can't remove the key", "\(error)") }
        refreshSaved()
    }

    // ---- saved keys ----------------------------------------------------------------------------

    /// Saves a key for unlocking with Touch ID or the password: unlocks it (asking for the secret
    /// unless it is unlocked), seals it to the Secure Enclave, then opens it once to prove it works.
    func saveKey(_ rec: KeyRecord) {
        guard let tools, let saved, problem == nil else { return showProblem() }
        let access = sealKeyAccess ?? sealAccess
        if access == .anyBiometry && !SealAccess.hasTouchID {
            return Dialogs.error("Touch ID isn't available", "This build saves keys for Touch ID, and this Mac has no Touch ID set up. Set up Touch ID, or use a build made for the Mac password (tools/make-app.sh, see INSTALL.md).")
        }
        guard Dialogs.confirm("Unlock key \(rec.fingerprint) with \(access.phrase)?",
            "\(rec.identifier). A copy of the key is kept on this Mac, encrypted to a post-quantum key in its Secure Enclave. Unlocking then asks for \(access.phrase) instead of the secret.\n\nAnyone who can pass that check on this Mac can use the key. The secret still works, and is still needed on any other Mac.",
            ok: "Save") else { return }
        guard let id = identity(for: rec, allowSaved: false) else { return }
        if case .failure(let e) = Dialogs.busy("Saving the key…", { try saved.save(id, tools: tools, access: access) }) {
            saved.forget(rec.fingerprint); refreshSaved()
            return Dialogs.error("Can't save the key", "\(e)".capitalizedFirst)
        }
        switch Dialogs.busy("To finish, confirm with \(access.phrase)…", { try saved.load(rec, tools: tools) }) {
        case .success(let back): back.wipe()
        case .failure(let e):
            saved.forget(rec.fingerprint); refreshSaved()
            return Dialogs.error("The key wasn't saved", "Opening the saved copy failed, so it was removed: \(e)")
        }
        refreshSaved()
    }

    func forgetSaved(_ rec: KeyRecord) {
        saved?.forget(rec.fingerprint); refreshSaved()
    }

    func forgetAllSaved() {
        guard Dialogs.confirm("Remove all saved keys?",
            "Every saved copy and the Secure Enclave key that protects them are deleted. Your keys stay, and unlock with their secrets.",
            ok: "Remove All") else { return }
        saved?.forgetAll(); refreshSaved(); objectWillChange.send()
    }

    /// The unlocked identity for a key: from the session, from its saved copy (Touch ID or the
    /// password), or by asking for the secret.
    func identity(for rec: KeyRecord, allowSaved: Bool = true) -> Identity? {
        if let id = session.identity(rec.fingerprint) { return id }
        guard let tools else { return nil }
        var error: String? = nil
        if allowSaved, let saved, saved.isSaved(rec.fingerprint) {
            let how = (sealKeyAccess ?? sealAccess).phrase
            switch Dialogs.busy("Unlocking \(rec.fingerprint) with \(how)…", { try saved.load(rec, tools: tools) }) {
            case .success(let id): session.keep(id); return id
            case .failure(let e): error = "The saved key didn't open (\(e)). Type the secret instead."
            }
        }
        for _ in 0..<3 {
            guard let secret = Dialogs.askSecret(rec, error: error) else { return nil }
            switch Dialogs.busy("Deriving the key (Argon2id, 256 MiB)…", { try Unlock.unlock(rec, secret: secret, tools: tools) }) {
            case .success(let id): session.keep(id); return id
            case .failure(let e): error = "\(e)".capitalizedFirst
            }
        }
        return nil
    }

    func lockAll() { session.lockAll() }

    // ---- folders -------------------------------------------------------------------------------

    func addFolder(suggesting start: URL? = nil, reason: String? = nil) {
        guard let url = Dialogs.chooseFolder(start: start, reason: reason) else { return }
        do { try grants.add(url); folders = grants.folders }
        catch { Dialogs.error("Can't add the folder", "\(error)") }
    }

    func removeFolder(_ url: URL) { grants.remove(url); folders = grants.folders }

    /// Asks for a grant for each folder that has none. Returns the files that can be written.
    private func writable(_ files: [URL]) -> (ok: [URL], refused: [URL]) {
        for folder in Set(files.map { $0.deletingLastPathComponent().standardizedFileURL }).sorted(by: { $0.path < $1.path })
        where !grants.covers(folder.appendingPathComponent("x")) {
            addFolder(suggesting: folder, reason:
                "Age Manager needs your permission to write in “\(folder.lastPathComponent)”, beside the files. Choose that folder, or one above it such as your home folder. It is asked once per folder.")
        }
        let ok = files.filter { grants.covers($0) }
        return (ok, files.filter { !grants.covers($0) })
    }

    // ---- actions -------------------------------------------------------------------------------

    enum Kind { case encrypt, decrypt, verify }

    func pickAndRun(_ kind: Kind) {
        guard let files = Dialogs.chooseFiles(kind) else { return }
        run(kind, files)
    }

    func run(_ kind: Kind, _ files: [URL]) {
        guard let tools, problem == nil else { return showProblem() }
        guard !files.isEmpty else { return }
        guard !keys.isEmpty else {
            Dialogs.error("No keys yet", "Add a key in Age Manager's Settings first: its identifier and secret, as on your recovery kit.")
            return SettingsWindow.show(self)
        }
        switch kind {
        case .encrypt:
            guard let choice = Dialogs.chooseKey(keys, purpose: .encrypt(files.count, disposal)) else { return }
            let (ok, refused) = writable(files)
            var verifyKey: Identity? = nil
            if choice.verify {
                guard let k = identity(for: choice.key) else { return }
                verifyKey = k
            }
            let id = verifyKey
            start(.encrypt(recipients: [choice.key.recipient], verify: choice.verify, disposal: disposal),
                  files: ok, refused: refused, tools: tools, key: { _ in id })
        case .decrypt, .verify:
            let action: Action = kind == .decrypt ? .decrypt : .verify
            guard let choice = Dialogs.chooseKey(keys, purpose: kind == .decrypt ? .decrypt(files.count) : .verify(files.count)) else { return }
            let (ok, refused) = kind == .decrypt ? writable(files) : (files, [])
            if choice.forAll {
                guard let id = identity(for: choice.key) else { return }
                start(action, files: ok, refused: refused, tools: tools, key: { _ in id })
            } else {
                // Ask for each file, on the main thread, as the batch reaches it.
                let first = FirstChoice(choice.key)
                start(action, files: ok, refused: refused, tools: tools, key: { [weak self] url in
                    DispatchQueue.main.sync {
                        MainActor.assumeIsolated {
                            guard let self else { return nil }
                            let rec: KeyRecord
                            if let f = first.take() { rec = f }
                            else {
                                guard let c = Dialogs.chooseKey(self.keys, purpose: .one(url.lastPathComponent)) else { return nil }
                                rec = c.key
                            }
                            return self.identity(for: rec)
                        }
                    }
                })
            }
        }
    }

    private func start(_ action: Action, files: [URL], refused: [URL], tools: AgeTools, key: @escaping KeySource) {
        let model = BatchModel(action: action, files: files + refused)
        ProgressWindow.show(model)
        for (i, _) in refused.enumerated() {
            model.set(files.count + i, .failed("no permission to write in its folder"))
        }
        let cancel = model.cancellation
        let m = model
        Thread.detachNewThread {
            Batch.run(action, files: files, tools: tools, key: key, cancel: cancel) { i, st in
                DispatchQueue.main.async { MainActor.assumeIsolated { m.set(i, st) } }
            }
            DispatchQueue.main.async { MainActor.assumeIsolated { m.finish() } }
        }
    }

    func showProblem() {
        Dialogs.error("Age Manager can't work", (problem ?? "unknown problem").capitalizedFirst +
                      ".\n\nReinstall Age Manager from a build you trust.")
    }
}

/// The key chosen up front, used for the first file only.
final class FirstChoice: @unchecked Sendable {
    private var k: KeyRecord?
    init(_ k: KeyRecord) { self.k = k }
    func take() -> KeyRecord? { defer { k = nil }; return k }
}

extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}
