// The session (mac/DESIGN.md M6): unlocked keys stay in memory for a set time, and are cleared
// at screen lock, sleep, user switch, Quit and "Lock now" (the app calls lockAll for those).
import Foundation

public final class Session: @unchecked Sendable {
    private let lock = NSLock()
    private var unlocked: [String: (identity: Identity, expires: Date)] = [:]
    /// Minutes an unlocked key is kept; 0 keeps none (each action unlocks for itself).
    public var minutes: Int { get { lock.withLock { _minutes } } set { lock.withLock { _minutes = max(0, newValue) } } }
    private var _minutes: Int
    private let now: @Sendable () -> Date

    public init(minutes: Int = 15, now: @escaping @Sendable () -> Date = Date.init) {
        _minutes = max(0, minutes)
        self.now = now
    }

    /// Keeps an identity for the session (no-op when the session is off).
    public func keep(_ id: Identity) {
        lock.withLock {
            guard _minutes > 0 else { return }
            unlocked[id.fingerprint] = (id, now().addingTimeInterval(TimeInterval(_minutes * 60)))
        }
    }

    /// The unlocked identity for a fingerprint, if it hasn't expired.
    public func identity(_ fingerprint: String) -> Identity? {
        lock.withLock {
            expire()
            return unlocked[fingerprint]?.identity
        }
    }

    /// Unlocked fingerprints and the seconds each has left.
    public func remaining() -> [(fingerprint: String, seconds: Int)] {
        lock.withLock {
            expire()
            let t = now()
            return unlocked.map { ($0.key, Int($0.value.expires.timeIntervalSince(t).rounded(.up))) }
                .sorted { $0.fingerprint < $1.fingerprint }
        }
    }

    public func lockAll() {
        lock.withLock {
            for v in unlocked.values { v.identity.wipe() }
            unlocked.removeAll()
        }
    }

    public func lock(_ fingerprint: String) {
        lock.withLock { unlocked.removeValue(forKey: fingerprint)?.identity.wipe() }
    }

    private func expire() {
        let t = now()
        for (k, v) in unlocked where v.expires <= t {
            v.identity.wipe()
            unlocked.removeValue(forKey: k)
        }
    }
}
