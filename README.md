# Lockbox

Lockbox is a type-safe Swift wrapper around Apple Keychain Services and Local Authentication. It stores generic and internet passwords and builds keychain queries from Swift enum values. On iOS and macOS, it also protects secrets with biometrics or a PIN.

**[Read the documentation](https://modern-swift-dev.github.io/docs/lockbox-swift/)** for the guides, the platform limits, and the API reference.

## Install

Add the package in Xcode, or in your package manifest:

```swift title="Package.swift"
dependencies: [
    .package(
        url: "https://github.com/modern-swift-dev/lockbox-swift.git",
        from: "4.0.0"
    )
],
targets: [
    .target(name: "YourTarget", dependencies: ["Lockbox"])
]
```

Lockbox needs Swift 6.4 and supports iOS 18, macOS 15, tvOS 18, watchOS 10, and visionOS 1 or newer. Some APIs have [narrower platform limits](https://modern-swift-dev.github.io/docs/lockbox-swift/documentation/platform-limits/).

## Use

```swift
import Lockbox

let password = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com"
)

try password.set(string: "a-secret")
let savedPassword = try password.getString()
try password.remove()
```

## Upgrade

Read the guide for each major version that you pass: [1.x to 2](https://modern-swift-dev.github.io/docs/lockbox-swift/documentation/migrating-to-2/), [2.x to 3](https://modern-swift-dev.github.io/docs/lockbox-swift/documentation/migrating-to-3/), and [3.x to 4](https://modern-swift-dev.github.io/docs/lockbox-swift/documentation/migrating-to-4/).

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). Lockbox is available under the [MIT license](LICENSE).
