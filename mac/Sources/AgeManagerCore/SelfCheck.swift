// At launch (mac/DESIGN.md section 6): the app's own code signature must hold, which seals every
// file in the bundle, the signed age binaries included; and the bundled age must be the pinned
// version. If either fails the app refuses to work.
import AgeRunner
import Foundation
import Security

public enum SelfCheck {
    /// nil if all is well, otherwise what's wrong. Runs the bundled age, which is signed to inherit
    /// the app's sandbox and so only runs as a child of the (sandboxed) app itself.
    public static func problems(bundle: URL, tools: AgeTools) -> String? {
        if let p = signature(bundle: bundle) { return p }
        do {
            let v = try tools.version()
            if v != Pins.ageVersion { return "the bundled age is \(v), not the pinned \(Pins.ageVersion)" }
        } catch { return "the bundled age doesn't run: \(error)" }
        do {
            let v = try tools.pluginVersion()
            if v != Pins.pluginVersion { return "the bundled age-plugin-se is \(v), not the pinned \(Pins.pluginVersion)" }
        } catch { return "the bundled age-plugin-se doesn't run: \(error)" }
        return nil
    }

    /// The signature part alone: nil if the app's code signature holds.
    public static func signature(bundle: URL) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(bundle as CFURL, [], &code) == errSecSuccess, let code else {
            return "can't read the app's code signature"
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        var err: Unmanaged<CFError>?
        let st = SecStaticCodeCheckValidityWithErrors(code, flags, nil, &err)
        if st != errSecSuccess {
            let why = (err?.takeRetainedValue()).map { CFErrorCopyDescription($0) as String } ?? "status \(st)"
            return "the app's code signature doesn't hold (\(why)): a file in it was changed"
        }
        return nil
    }
}
