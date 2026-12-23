// Small modal dialogs, built on NSAlert: simple, keyboard-friendly, and right for a menu bar app.
import AgeManagerCore
import AgeKeys
import AgeRunner
import AppKit

@MainActor
enum Dialogs {
    private static func alert(_ title: String, _ text: String, buttons: [String]) -> NSAlert {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        buttons.forEach { a.addButton(withTitle: $0) }
        return a
    }

    static func error(_ title: String, _ text: String) {
        let a = alert(title, text, buttons: ["OK"])
        a.alertStyle = .warning
        a.runModal()
    }

    static func confirm(_ title: String, _ text: String, ok: String) -> Bool {
        alert(title, text, buttons: [ok, "Cancel"]).runModal() == .alertFirstButtonReturn
    }

    /// A stack of labelled controls for an alert's accessory view.
    private static func stack(_ rows: [NSView], width: CGFloat = 340) -> NSView {
        let s = NSStackView(views: rows)
        s.orientation = .vertical
        s.alignment = .leading
        s.spacing = 6
        s.translatesAutoresizingMaskIntoConstraints = false
        rows.forEach { if $0 is NSTextField || $0 is NSPopUpButton { $0.widthAnchor.constraint(equalToConstant: width).isActive = true } }
        s.setFrameSize(s.fittingSize)
        return s
    }
    private static func label(_ s: String) -> NSTextField {
        let l = NSTextField(labelWithString: s); l.font = .systemFont(ofSize: NSFont.smallSystemFontSize); return l
    }
    private static func secureField(_ placeholder: String) -> NSSecureTextField {
        let f = NSSecureTextField(); f.placeholderString = placeholder; return f
    }

    // ---- keys ----------------------------------------------------------------------------------

    struct NewKeyForm { var identifier = ""; var kind: SecretKind = .words; var secret = ""; var again = "" }

    static func newKey(_ form: inout NewKeyForm) -> Bool {
        let a = alert("Add a key",
                      "Type the identifier and secret exactly as on your recovery kit. Age Manager derives the key and keeps only its public key and fingerprint.",
                      buttons: ["Derive", "Cancel"])
        let ident = NSTextField(string: form.identifier); ident.placeholderString = "alice@example.com"
        let kind = NSPopUpButton(); kind.addItems(withTitles: ["BIP-39 words", "Passphrase"])
        kind.selectItem(at: form.kind == .words ? 0 : 1)
        let secret = secureField("the words or passphrase"); secret.stringValue = form.secret
        let again = secureField("again"); again.stringValue = form.again
        a.accessoryView = stack([label("Identifier"), ident, label("Secret"), kind, secret, again])
        a.window.initialFirstResponder = form.identifier.isEmpty ? ident : (form.secret.isEmpty ? secret : again)
        let ok = a.runModal() == .alertFirstButtonReturn
        form = NewKeyForm(identifier: ident.stringValue, kind: kind.indexOfSelectedItem == 0 ? .words : .passphrase,
                          secret: secret.stringValue, again: again.stringValue)
        return ok
    }

    /// Asks for a key's secret. nil if cancelled.
    static func askSecret(_ rec: KeyRecord, error: String?) -> String? {
        let what = rec.secretKind == .words ? "BIP-39 words" : "passphrase"
        let a = alert("Unlock \(rec.fingerprint)",
                      (error.map { $0 + "\n\n" } ?? "") + "Type the \(what) for \(rec.identifier).",
                      buttons: ["Unlock", "Cancel"])
        if error != nil { a.alertStyle = .warning }
        let f = secureField(what)
        a.accessoryView = stack([f])
        a.window.initialFirstResponder = f
        return a.runModal() == .alertFirstButtonReturn ? f.stringValue : nil
    }

    enum Purpose { case encrypt(Int, Disposal), decrypt(Int), verify(Int), one(String) }
    struct KeyChoice { let key: KeyRecord; let verify: Bool; let forAll: Bool }

    static func chooseKey(_ keys: [KeyRecord], purpose: Purpose) -> KeyChoice? {
        let files = { (n: Int) in n == 1 ? "1 file" : "\(n) files" }
        let (title, button): (String, String) = {
            switch purpose {
            case .encrypt(let n, _): return ("Encrypt \(files(n))", "Encrypt")
            case .decrypt(let n): return ("Decrypt \(files(n))", "Decrypt")
            case .verify(let n): return ("Verify \(files(n))", "Verify")
            case .one(let name): return ("Key for “\(name)”", "Use This Key")
            }
        }()
        let a = alert(title, "", buttons: [button, "Cancel"])
        let pop = NSPopUpButton()
        for k in keys { pop.addItem(withTitle: "\(k.identifier)   \(k.fingerprint)") }
        var rows: [NSView] = [label("Key"), pop]
        var check: NSButton? = nil
        switch purpose {
        case .encrypt(_, let disposal):
            let after = ["trash": "move the original to the Trash", "delete": "delete the original", "keep": "keep the original"][disposal.rawValue]!
            let c = NSButton(checkboxWithTitle: "Verify (decrypt it and compare), then \(after)", target: nil, action: nil)
            c.state = .on; check = c; rows.append(c)
            a.informativeText = "Each file becomes NAME.age beside it. Verifying needs the key's secret (or an unlocked session)."
        case .decrypt(let n), .verify(let n):
            if n > 1 {
                let c = NSButton(checkboxWithTitle: "Use this key for all the files", target: nil, action: nil)
                c.state = .on; check = c; rows.append(c)
                a.informativeText = "A file this key can't open is marked, and the rest go on."
            }
        case .one: break
        }
        a.accessoryView = stack(rows)
        guard a.runModal() == .alertFirstButtonReturn else { return nil }
        let k = keys[pop.indexOfSelectedItem]
        switch purpose {
        case .encrypt: return KeyChoice(key: k, verify: check?.state == .on, forAll: true)
        default: return KeyChoice(key: k, verify: false, forAll: check.map { $0.state == .on } ?? true)
        }
    }

    // ---- files and folders ---------------------------------------------------------------------

    static func chooseFiles(_ kind: Controller.Kind) -> [URL]? {
        NSApp.activate(ignoringOtherApps: true)
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.canChooseDirectories = false
        p.prompt = ["Encrypt", "Decrypt", "Verify"][kind == .encrypt ? 0 : kind == .decrypt ? 1 : 2]
        return p.runModal() == .OK ? p.urls : nil
    }

    static func chooseFolder(start: URL?, reason: String?) -> URL? {
        NSApp.activate(ignoringOtherApps: true)
        let p = NSOpenPanel()
        p.canChooseDirectories = true
        p.canChooseFiles = false
        p.canCreateDirectories = false
        p.prompt = "Allow"
        p.message = reason ?? "Choose a folder Age Manager may write encrypted and decrypted files in (subfolders included)."
        p.directoryURL = start ?? FileManager.default.homeDirectoryForCurrentUser
        return p.runModal() == .OK ? p.url : nil
    }

    // ---- busy ----------------------------------------------------------------------------------

    /// Runs `work` off the main thread with a small modal panel showing it's busy.
    static func busy<T>(_ message: String, _ work: @escaping () throws -> T) -> Result<T, Error> {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 320, height: 80), styleMask: [.titled], backing: .buffered, defer: false)
        panel.title = "Age Manager"
        let spinner = NSProgressIndicator(); spinner.style = .spinning; spinner.startAnimation(nil)
        let text = NSTextField(labelWithString: message)
        let row = NSStackView(views: [spinner, text]); row.spacing = 12
        row.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        panel.contentView = row
        panel.center()
        var result: Result<T, Error>!
        let box = UncheckedBox(work)
        Thread.detachNewThread {
            let r = Result { try box.value() }
            // Through the run loop, not DispatchQueue.main: busy may itself be running inside a
            // main-queue block (a Finder action, or a per-file key prompt), and a block queued
            // behind it would never run, leaving the panel up forever.
            CFRunLoopPerformBlock(CFRunLoopGetMain(), CFRunLoopMode.commonModes.rawValue) {
                result = r
                NSApp.stopModal()
                // stopModal takes effect when the next event arrives; post one.
                if let e = NSEvent.otherEvent(with: .applicationDefined, location: .zero, modifierFlags: [],
                                              timestamp: 0, windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0) {
                    NSApp.postEvent(e, atStart: false)
                }
            }
            CFRunLoopWakeUp(CFRunLoopGetMain())
        }
        NSApp.runModal(for: panel)
        panel.orderOut(nil)
        return result
    }
}

final class UncheckedBox<T>: @unchecked Sendable { let value: T; init(_ v: T) { value = v } }
