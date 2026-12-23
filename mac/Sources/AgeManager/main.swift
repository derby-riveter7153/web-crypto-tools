// Age Manager: a menu bar app that encrypts, decrypts and verifies files with age (mac/DESIGN.md).
import AgeManagerCore
import AgeRunner
import AppKit

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    var item: NSStatusItem!
    var controller: Controller!
    let services = Services()

    func applicationDidFinishLaunching(_ n: Notification) {
        controller = Controller()
        services.controller = controller
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        updateIcon()
        NSApp.servicesProvider = services
        NSUpdateDynamicServices()

        // Forget unlocked keys when the screen locks, the Mac sleeps, or the user switches away.
        let ws = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                     NSWorkspace.sessionDidResignActiveNotification] {
            ws.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.controller.lockAll(); self?.updateIcon() }
            }
        }
        DistributedNotificationCenter.default().addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.controller.lockAll(); self?.updateIcon() }
        }
        Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.updateIcon() }
        }
        if controller.problem != nil { controller.showProblem() }
        else if controller.keys.isEmpty { SettingsWindow.show(controller) }
    }

    func applicationWillTerminate(_ n: Notification) { controller?.lockAll() }

    func updateIcon() {
        let open = !controller.session.remaining().isEmpty
        item.button?.image = NSImage(systemSymbolName: open ? "lock.open.fill" : "lock.fill", accessibilityDescription: "Age Manager")
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func add(_ title: String, _ action: Selector?, key: String = "") {
            let i = NSMenuItem(title: title, action: action, keyEquivalent: key)
            i.target = self
            if action == nil { i.isEnabled = false }
            menu.addItem(i)
        }
        if let p = controller.problem {
            add("Age Manager can't work: \(p)", nil)
        } else {
            let open = controller.session.remaining()
            if open.isEmpty { add("Locked", nil) }
            for (fp, secs) in open {
                let who = controller.keys.first { $0.fingerprint == fp }?.identifier ?? fp
                add("Unlocked: \(who) (\(fp)), \(max(1, secs / 60)) min left", nil)
            }
            if !open.isEmpty { add("Lock Now", #selector(lockNow)) }
            menu.addItem(.separator())
            // The same marks as the Finder actions (App/Info.plist).
            add("🔒 Encrypt Files…", #selector(encrypt))
            add("🔓 Decrypt Files…", #selector(decrypt))
            add("🔐 Verify Files…", #selector(verify))
        }
        menu.addItem(.separator())
        add("Settings…", #selector(settings), key: ",")
        add("Quit Age Manager", #selector(quit), key: "q")
        updateIcon()
    }

    @objc func lockNow() { controller.lockAll(); updateIcon() }
    @objc func encrypt() { controller.pickAndRun(.encrypt) }
    @objc func decrypt() { controller.pickAndRun(.decrypt) }
    @objc func verify() { controller.pickAndRun(.verify) }
    @objc func settings() { SettingsWindow.show(controller) }
    @objc func quit() { NSApp.terminate(nil) }
}

/// The Finder actions (macOS Services, under Quick Actions / Services when files are selected).
@MainActor
final class Services: NSObject {
    weak var controller: Controller?

    private func files(_ pboard: NSPasteboard) -> [URL] {
        pboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
    }
    // Return at once, so Finder isn't kept waiting; the work starts on the next turn of the loop.
    private func later(_ kind: Controller.Kind, _ urls: [URL]) {
        // Not DispatchQueue.main: work started from a main-queue block would hold the (serial)
        // main queue for as long as its dialogs are open.
        RunLoop.main.perform { [weak self] in MainActor.assumeIsolated { self?.controller?.run(kind, urls) } }
    }
    @objc(encryptFiles:userData:error:)
    func encryptFiles(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        later(.encrypt, files(pboard))
    }
    @objc(decryptFiles:userData:error:)
    func decryptFiles(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        later(.decrypt, files(pboard))
    }
    @objc(verifyFiles:userData:error:)
    func verifyFiles(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        later(.verify, files(pboard))
    }
}

// Test modes, used by app-check: each runs inside the sandboxed app, prints and exits.
switch CommandLine.arguments.dropFirst().first {
case "--self-check":  // the launch check
    guard let tools = AgeTools.inBundle() else { print("the bundled age is missing"); exit(1) }
    if let p = SelfCheck.problems(bundle: Bundle.main.bundleURL, tools: tools) { print(p); exit(1) }
    let access = Bundle.main.object(forInfoDictionaryKey: "AgeManagerSealAccess") as? String ?? "?"
    print("self-check passed: age \(Pins.ageVersion); saved keys unlock with \(access)")
    exit(0)
case "--se-test":  // saved keys through the Secure Enclave, in a scratch folder (no prompt)
    guard let tools = AgeTools.inBundle() else { print("the bundled age is missing"); exit(1) }
    let folder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("se-test")
    do { print(try SavedKeys.selfTest(tools: tools, folder: folder)); exit(0) }
    catch { print("\(error)"); exit(1) }
case "--render-settings":  // the Settings tabs as PNGs
    MainActor.assumeIsolated {
        _ = NSApplication.shared
        renderSettingsTabs(Controller())
    }
    exit(0)
default:
    break
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    app.run()
}
