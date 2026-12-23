// Finder tags: every file Age Manager writes gets "Secure Files", plus "Secure - Encrypted" (.age
// files) or "Secure - Decrypted" (files decrypted from them), so they can be found in Finder's
// sidebar or with a Smart Folder. The source file's other tags are kept.
import Foundation

public enum Tags {
    public static let secure = "Secure Files"
    public static let encrypted = "Secure - Encrypted"
    public static let decrypted = "Secure - Decrypted"

    public enum State: Sendable { case encrypted, decrypted }

    public static func of(_ url: URL) -> [String] {
        ((try? (url as NSURL).resourceValues(forKeys: [.tagNamesKey]))?[.tagNamesKey] as? [String]) ?? []
    }

    /// Sets `keeping` (the source file's tags, less these three) plus "Secure Files" and the
    /// state's tag on `url`. False if it couldn't (not fatal).
    @discardableResult
    public static func mark(_ url: URL, _ state: State, keeping: [String]) -> Bool {
        var names = keeping.filter { ![secure, encrypted, decrypted].contains($0) }
        names += [secure, state == .encrypted ? encrypted : decrypted]
        do { try (url as NSURL).setResourceValue(names, forKey: .tagNamesKey); return true }
        catch { return false }
    }
}
