// swift-tools-version:6.0
// Throwaway spike for mac/DESIGN.md section 10. Not the app.
import PackageDescription

let package = Package(
    name: "SpikeBar",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "SpikeBar", swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
