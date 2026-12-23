// Settings (mac/DESIGN.md section 3): keys, folders, the session, what happens to an original
// after a verified encryption, and About.
import AgeManagerCore
import AgeRunner
import AppKit
import SwiftUI

struct KeysTab: View {
    @ObservedObject var c: Controller
    @StateObject private var sel = Selection<String>()
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Note("Only each key's public key and fingerprint are kept. Its secret is asked for when it's needed, unless the key is saved for Touch ID or your Mac password on this Mac.")
            Table(c.keys, selection: $sel.value) {
                TableColumn("Identifier", value: \.identifier)
                TableColumn("Secret", value: \.kindName).width(100)
                TableColumn("Fingerprint", value: \.fingerprint).width(80)
                TableColumn("Unlock") { k in
                    Text(c.savedKeys.contains(k.fingerprint) ? (c.sealKeyAccess ?? c.sealAccess).short : "Secret")
                }.width(110)
            }
            HStack {
                Button("Add Key…") { c.addKey() }
                Button("Remove…") { if let k = selected { c.removeKey(k) } }
                    .disabled(selected == nil)
                Spacer()
                if let k = selected, c.savedKeys.contains(k.fingerprint) {
                    Button("Forget Saved Copy") { c.forgetSaved(k) }
                } else {
                    Button("Save for \((c.sealKeyAccess ?? c.sealAccess).short)…") { if let k = selected { c.saveKey(k) } }
                        .disabled(selected == nil)
                }
            }
        }
        .padding(12)
    }
    private var selected: KeyRecord? { c.keys.first { $0.fingerprint == sel.value } }
}

struct FoldersTab: View {
    @ObservedObject var c: Controller
    @StateObject private var sel = Selection<URL>()
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Note("Age Manager writes .age files, and decrypted files, beside the originals. macOS lets it write only in folders you allow here (subfolders included). It asks when it needs a new one.")
            List(c.folders, id: \.self, selection: $sel.value) { Text($0.path) }
            HStack {
                Button("Add Folder…") { c.addFolder() }
                Button("Remove") { if let s = sel.value { c.removeFolder(s); sel.value = nil } }.disabled(sel.value == nil)
            }
        }
        .padding(12)
    }
}

struct GeneralTab: View {
    @ObservedObject var c: Controller
    var body: some View {
        // A plain column, not a Form: on macOS a Form puts text in a two-column grid, where long
        // notes don't wrap and run out of the window.
        VStack(alignment: .leading, spacing: 8) {
            Text("Keep an unlocked key for").font(.headline)
            Picker("Keep an unlocked key for", selection: $c.sessionMinutes) {
                Text("No time (ask each time)").tag(0)
                Text("5 minutes").tag(5)
                Text("15 minutes").tag(15)
                Text("60 minutes").tag(60)
            }
            .labelsHidden().fixedSize()
            Note("Unlocked keys are also forgotten when the screen locks, the Mac sleeps, or you choose Lock Now.")
            Divider().padding(.vertical, 6)
            Text("After a verified encryption").font(.headline)
            Picker("After a verified encryption", selection: $c.disposal) {
                Text("Move the original to the Trash").tag(Disposal.trash)
                Text("Delete the original").tag(Disposal.delete)
                Text("Keep the original").tag(Disposal.keep)
            }
            .labelsHidden().fixedSize()
            Note("Deleting doesn't erase: earlier copies may remain in Time Machine, APFS snapshots, iCloud Drive versions or on the disk itself.")
            Divider().padding(.vertical, 6)
            Text("Saved keys unlock with").font(.headline)
            if let access = c.sealKeyAccess {
                HStack {
                    Text(access.label)
                    Spacer()
                    Button("Remove All Saved Keys…") { c.forgetAllSaved() }
                }
                Note(access == c.sealAccess
                     ? "Saved keys are sealed to a post-quantum key in this Mac's Secure Enclave (age-plugin-se \(Pins.pluginVersion))."
                     : "They were saved by another build. This build uses \(c.sealAccess.phrase): to switch, remove all saved keys and save them again.")
            } else {
                Text(c.sealAccess.label)
                Note("Set by this build (\(c.sealAccess == .passcode ? "a development build" : "a release")). Saved keys are sealed to a post-quantum key in this Mac's Secure Enclave (age-plugin-se \(Pins.pluginVersion)). Save a key in the Keys tab."
                     + (c.sealAccess == .anyBiometry && !SealAccess.hasTouchID ? " This Mac has no Touch ID set up, so keys can't be saved with this build." : ""))
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
    }
}

/// Secondary text that wraps to the width it is given.
struct Note: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.callout).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct AboutTab: View {
    let c: Controller
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Age Manager").font(.title2)
            Text("Encrypts, decrypts and verifies files with age \(Pins.ageVersion) (bundled), using keys derived as in spec/key.md of web-crypto-tools.")
                .fixedSize(horizontal: false, vertical: true)
            if let p = c.problem { Text("Problem: \(p)").foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            else { Text("Self-check passed: the app's code signature holds, age is \(Pins.ageVersion) and age-plugin-se is \(Pins.pluginVersion).").foregroundStyle(.green).fixedSize(horizontal: false, vertical: true) }
            Divider()
            Text("Pinned releases (SHA-256)").font(.headline)
            Text("""
                age \(Pins.ageVersion)
                  archive       \(Pins.ageArchiveSHA256)
                  age           \(Pins.ageSHA256)
                  age-keygen    \(Pins.ageKeygenSHA256)
                age-plugin-se \(Pins.pluginVersion)
                  archive       \(Pins.pluginArchiveSHA256)
                  age-plugin-se \(Pins.pluginSHA256)
                """)
                .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
    }
}

struct SettingsView: View {
    @ObservedObject var c: Controller
    var body: some View {
        TabView {
            KeysTab(c: c).tabItem { Text("Keys") }
            FoldersTab(c: c).tabItem { Text("Folders") }
            GeneralTab(c: c).tabItem { Text("General") }
            AboutTab(c: c).tabItem { Text("About") }
        }
        .padding(16)
        .frame(minWidth: 560, minHeight: 420)
    }
}

@MainActor
enum SettingsWindow {
    private static var window: NSWindow?
    static func show(_ c: Controller) {
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 460),
                             styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
            w.title = "Age Manager Settings"
            w.isReleasedWhenClosed = false
            w.contentViewController = NSHostingController(rootView: SettingsView(c: c))
            w.center()
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }
}

/// `Age Manager --render-settings`: draws each Settings tab off screen at the window's default size
/// into PNGs in the app's temporary folder, to check the layout without a screen. Prints the paths.
@MainActor
func renderSettingsTabs(_ c: Controller) {
    let tabs: [(String, AnyView)] = [("keys", AnyView(KeysTab(c: c))), ("folders", AnyView(FoldersTab(c: c))),
                                     ("general", AnyView(GeneralTab(c: c))), ("about", AnyView(AboutTab(c: c)))]
    for (name, view) in tabs {
        // The tab's content area: the window less the tab bar and the outer padding.
        let host = NSHostingView(rootView: view.frame(width: 528, height: 390).background(Color(nsColor: .windowBackgroundColor)))
        host.frame = NSRect(x: 0, y: 0, width: 528, height: 390)
        let w = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        w.contentView = host
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { continue }
        host.cacheDisplay(in: host.bounds, to: rep)
        let url = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("settings-\(name).png")
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
        print(url.path)
    }
}

/// A list selection. (SwiftUI's @State is a compiler macro, and the macro
/// plugins only come with Xcode; this builds with the Command Line Tools.)
final class Selection<T: Hashable>: ObservableObject {
    @Published var value: T?
}
