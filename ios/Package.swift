// swift-tools-version: 5.9
// TesseraCore iOS package. The package targets iOS 15+; the pinned libsignal
// 0.110.0 and SQLCipher.swift manifests require a Swift 6/Xcode 16 toolchain.
import PackageDescription

let package = Package(
    name: "TesseraCore",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(name: "TesseraCore", targets: ["TesseraCore"]),
    ],
    dependencies: [
        // The Swift package product is LibSignalClient (not "SignalClient").
        // AGPL-3.0-only. The matching Rust FFI binary is added below.
        .package(url: "https://github.com/signalapp/libsignal", exact: "0.110.0"),
        // Official Zetetic Swift Package for SQLCipher 4.x (BSD-style).
        .package(url: "https://github.com/sqlcipher/SQLCipher.swift.git", exact: "4.22.0"),
        // Reference C Argon2 (dual Apache-2.0/CC0), pinned to the last commit
        // containing the SPM manifest. Used only for Argon2id recovery-code
        // hashing; no implementation lives in this repository.
        .package(
            url: "https://github.com/P-H-C/phc-winner-argon2.git",
            revision: "f57e61e19229e23c4445b85494dbf7c07de721cb"
        ),
    ],
    targets: [
        // Must match the libsignal package release exactly. Checksum is from
        // libsignal v0.110.0 release asset:
        // libsignal-client-ios-build-v0.110.0.xcframework.zip.sha256
        .binaryTarget(
            name: "LibSignalFfi",
            url: "https://build-artifacts.signal.org/libraries/libsignal-client-ios-build-v0.110.0.xcframework.zip",
            checksum: "95ffe7dade92a6859e82f242765b682f388f40a37785d009bf98f31600ba66c8"
        ),
        .target(
            name: "TesseraCore",
            dependencies: [
                .product(name: "LibSignalClient", package: "libsignal"),
                .target(name: "LibSignalFfi"),
                .product(name: "SQLCipher", package: "SQLCipher.swift"),
                .product(name: "argon2", package: "phc-winner-argon2"),
            ],
            swiftSettings: [
                // SQLCipher.swift README asks consuming Swift targets to set
                // this; SQLCipherDatabase also verifies cipher_version at runtime.
                .define("SQLITE_HAS_CODEC"),
            ]
        ),
        .testTarget(
            name: "TesseraCoreTests",
            dependencies: [
                "TesseraCore",
                .product(name: "LibSignalClient", package: "libsignal"),
                .target(name: "LibSignalFfi"),
            ]
        ),
    ]
)
