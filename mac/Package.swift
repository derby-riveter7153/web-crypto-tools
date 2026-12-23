// swift-tools-version:6.0
// The Mac menu bar app (mac/DESIGN.md). Builds with the Command Line Tools: `swift build`.
// Tests: `swift run -c release agekeys-check` and `swift run -c release runner-check`
// (XCTest and Swift Testing need Xcode).
import PackageDescription

let package = Package(
    name: "AgeManager",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "AgeKeys", targets: ["AgeKeys"]),
        .library(name: "AgeRunner", targets: ["AgeRunner"]),
        .executable(name: "agekeys-check", targets: ["agekeys-check"]),
        .executable(name: "runner-check", targets: ["runner-check"]),
        .executable(name: "app-check", targets: ["app-check"]),
        .executable(name: "AgeManager", targets: ["AgeManager"]),
    ],
    targets: [
        // phc-winner-argon2, unmodified (Sources/CArgon2/VENDORED.md).
        .target(
            name: "CArgon2",
            exclude: ["LICENSE", "VENDORED.md", "SHA256SUMS"],
            cSettings: [.define("ARGON2_NO_THREADS"), .unsafeFlags(["-w"])]
        ),
        // spec/key.md, scheme v1.
        .target(name: "AgeKeys", dependencies: ["CArgon2"]),
        // Checks AgeKeys against vectors/key.json and the rules of spec/key.md.
        .executableTarget(name: "agekeys-check", dependencies: ["AgeKeys"]),
        // Runs the bundled age: child processes, partial files, verification (no cryptography).
        .target(name: "AgeRunner"),
        // Checks AgeRunner against the real, pinned age (tools/fetch-pinned.sh).
        .executableTarget(name: "runner-check", dependencies: ["AgeRunner"]),
        // The app's logic, without its user interface: keys, unlocking, session, grants, batches.
        .target(name: "AgeManagerCore", dependencies: ["AgeKeys", "AgeRunner"]),
        // Checks AgeManagerCore with the real age.
        .executableTarget(name: "app-check", dependencies: ["AgeManagerCore"]),
        // The menu bar app (AppKit and SwiftUI); tools/make-app.sh assembles Age Manager.app.
        .executableTarget(name: "AgeManager", dependencies: ["AgeManagerCore"], swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
