---
title: "Getting started"
description: "Add Lockbox to your app, then save, read, update, and remove one secret."
group: Start
order: 1
---

<a id="content"></a>
<a id="store-one-secret-end-to-end"></a>

# Getting started

<a id="requirements"></a>

Add the package and store one password. You need an app target, or a command-line tool on macOS. A package test bundle without a host app can lack the keychain entitlement, and then calls [fail](/docs/lockbox-swift/documentation/platform-limits/#simulator-and-tests).

## Install

In Xcode, add the package and its `Lockbox` product to your target. In a package manifest, add:

```swift title="Package.swift"
dependencies: [
    .package(
        url: "https://github.com/modern-swift-dev/lockbox-swift.git",
        from: "{{version}}"
    )
],
targets: [
    .target(name: "YourTarget", dependencies: ["Lockbox"])
]
```

## Save, read, update, and remove

A generic password has a service and an account. Together they say which item you mean. Creating the value does not touch the keychain.

```swift
import Lockbox

let password = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com"
)

try password.set(string: "first-secret")
let firstValue = try password.getString()
```

<a id="save-and-update-one-keychain-record"></a>

A second `set` replaces the secret of the same item. It does not create another one.

```swift
try password.set(string: "replacement-secret")
let updatedValue = try password.getString()
```

Remove the item when the app must no longer keep the secret. Removing an item that does not exist succeeds.

```swift
try password.remove()
let removedValue = try password.getString() // nil
```

## Handle errors

Operations throw `KeychainError`. A missing item is not an error for a password handle: reads return `nil`.

```swift
do {
    try password.set(string: "a-secret")
} catch .interactionNotAllowed {
    // The keychain can't be used now, for example because the device is locked. Try again later.
} catch {
    // `error` is a `KeychainError`, and `error.status` is the status of the Security framework.
    print(error.status)
}
```

Do not delete a saved secret because a read failed. An error does not mean that the item is gone.

## Keep the main thread free

The methods of `KeychainPassword` and `KeychainCriterion` are synchronous. They block the calling thread until Keychain Services answers, and longer when the system asks the user to authenticate. Call them away from the main thread.

<a id="macos-keychains"></a>

## On macOS

A handle uses the login keychain unless you ask for the data protection keychain. The two differ in what they can protect. Read [keychains on macOS](/docs/lockbox-swift/documentation/macos-keychains/) before you ship a Mac app.

## See also

- [Store generic passwords](/docs/lockbox-swift/documentation/generic-passwords/): data, labels, and lists of items.
- [Control when an item can be read](/docs/lockbox-swift/documentation/protecting-items/): the default policy may not be the one you want.
- [The example app](https://github.com/modern-swift-dev/lockbox-swift/tree/main/Examples/LockboxExample): an iOS app that saves, reads, and deletes each kind of password.
