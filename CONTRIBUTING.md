# Contributing

## Website releases

Guides and examples live in [Documentation/Site](Documentation/Site). The [central documentation repository](https://github.com/modern-swift-dev/docs) owns the shared Astro theme, builds the guides and DocC API reference, and publishes them. For local builds and previews, and for how guides are organized, follow the [docs README](https://github.com/modern-swift-dev/docs/blob/main/README.md).

Keep Markdown guides, example source, and Swift documentation comments in this module. The site describes the latest GitHub release: a change here appears after the next release, when the docs repository is published. Commit documentation sources only.

## Documentation samples

`make check-documentation` (`Scripts/check-documentation-examples.sh`) compiles every Swift sample of `README.md` and `Documentation/Site` against the current source, on macOS. Lockbox has no CI, so run it yourself after you change a sample or a public API. It never runs a sample, because running them would change your keychain.

The samples of a page form one program. A line with `<!-- separate example -->` above a sample starts a new one, and `<!-- not compiled: <reason> -->` skips a sample. Samples titled `Package.swift` are skipped too.

## DocC plugin dependency

`Package.swift` depends on [`swift-docc-plugin`](https://github.com/swiftlang/swift-docc-plugin) only for the central documentation build. That build runs `swift package generate-documentation --target Lockbox` in this repository's checkout (see `scripts/build-api.ts` in the [docs repository](https://github.com/modern-swift-dev/docs)), and SwiftPM only offers that command when the package itself depends on the plugin. Keep the dependency unless the docs repository stops using the plugin.

`make documentation` (`Scripts/build-documentation.sh`) uses `xcodebuild docbuild` instead, which doesn't need the plugin.

## Tests and the keychain

Tests never touch your own keychain items:

- **macOS:** package tests create a temporary keychain file, send every Lockbox call to it, and delete it when they finish. Your login keychain stays the default and is never read or changed. A test that uses the keychain needs the `.requiresKeychain` trait, which installs the temporary keychain first. Call Keychain Services only through `KeychainServices`, so the redirection covers every call.
- **iOS:** package tests have no host app, so they lack the keychain entitlement and skip keychain operations. `make test-examples` runs keychain tests inside the example app, against the simulator's keychain.
- **tvOS, watchOS, and visionOS:** package tests check queries, URL mapping, records, and errors, but skip keychain operations for the same reason as on iOS. The example app supports only iOS, so no create, read, update, and delete round trip runs on these platforms.
