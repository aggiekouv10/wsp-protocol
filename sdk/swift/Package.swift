// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Wsp",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
        .tvOS(.v16),
        .watchOS(.v9),
    ],
    products: [
        .library(
            name: "Wsp",
            targets: ["Wsp"]
        ),
    ],
    targets: [
        .systemLibrary(
            name: "CWsp",
            path: "Sources/CWsp",
            pkgConfig: "wsp"
        ),
        .target(
            name: "Wsp",
            dependencies: ["CWsp"],
            path: "Sources/Wsp",
            cSettings: [
                .headerSearchPath("../../../c"),
            ],
            linkerSettings: [
                .linkedLibrary("wsp"),
                .unsafeFlags(["-L../../target/release"], .when(platforms: [.macOS, .linux])),
            ]
        ),
    ]
)
