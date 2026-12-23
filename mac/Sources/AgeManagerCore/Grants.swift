// Folder grants (mac/DESIGN.md M7): folders the sandboxed app may write in, chosen by the user in
// an open panel and kept as app-scoped security-scoped bookmarks. Outside a sandbox (the tests),
// bookmarks still work and access is simply always allowed.
import Foundation

public final class Grants {
    private let defaults: UserDefaults
    private let key = "folderGrants"
    public private(set) var folders: [URL] = []

    public init(defaults: UserDefaults) {
        self.defaults = defaults
        load()
    }

    private var stored: [Data] {
        get { defaults.array(forKey: key) as? [Data] ?? [] }
        set { defaults.set(newValue, forKey: key) }
    }

    /// Resolves every bookmark and starts access; drops bookmarks that no longer resolve.
    private func load() {
        folders.forEach { $0.stopAccessingSecurityScopedResource() }
        folders = []
        var keep: [Data] = []
        for d in stored {
            var stale = false
            guard let u = try? URL(resolvingBookmarkData: d, options: .withSecurityScope, relativeTo: nil,
                                   bookmarkDataIsStale: &stale) else { continue }
            _ = u.startAccessingSecurityScopedResource()
            folders.append(u)
            keep.append(stale ? ((try? Self.bookmark(u)) ?? d) : d)
        }
        stored = keep
    }

    private static func bookmark(_ u: URL) throws -> Data {
        try u.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
    }

    /// Adds a folder the user picked (the open panel's URL carries the access).
    public func add(_ folder: URL) throws {
        guard !folders.contains(where: { $0.standardizedFileURL.path == folder.standardizedFileURL.path }) else { return }
        stored = stored + [try Self.bookmark(folder)]
        load()
    }

    public func remove(_ folder: URL) {
        let p = folder.standardizedFileURL.path
        var data = stored
        for (i, u) in folders.enumerated().reversed() where u.standardizedFileURL.path == p {
            u.stopAccessingSecurityScopedResource()
            data.remove(at: i)
        }
        stored = data
        load()
    }

    /// Whether a file's folder is inside a granted folder.
    public func covers(_ file: URL) -> Bool {
        let p = file.deletingLastPathComponent().resolvingSymlinksInPath().path
        return folders.contains {
            let g = $0.resolvingSymlinksInPath().path
            return p == g || p.hasPrefix(g.hasSuffix("/") ? g : g + "/")
        }
    }
}
