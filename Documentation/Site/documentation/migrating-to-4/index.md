---
title: "Migrating from 3.x to 4"
description: "Update code and stored items from Lockbox 3.x to 4.0."
group: Guides
order: 20
---

<a id="content"></a>

<a id="update-a-lockbox-3x-app"></a>

# Migrating from 3.x to 4

In Lockbox 4, a handle refers to exactly one item. Lockbox 3 handles could also read, overwrite, or remove an item with the same service and account in another access group or, on macOS, in the other keychain. Most code compiles without changes, but a handle may no longer find an item that Lockbox 3 found elsewhere.

`KeychainError` has a new case, `.dataProtectionKeychainRequired`, so exhaustive `switch` statements need updating.

## Access groups

This affects apps that belong to several keychain access groups or app groups, such as an app that shares credentials with an extension or another app. Nothing changes if your app has only its own group, or if you always pass `accessGroup`.

Without an access group, `KeychainPassword` and `BiometricService` now use only the app's default group, where new items go. The default is the first group in the Keychain Sharing entitlement or, without that entitlement, the app's own identifier.

| Without an access group | Lockbox 3 | Lockbox 4 |
| --- | --- | --- |
| `getData()`, `getString()`, `hasCredentials`, `retrieve()` | Any group | Default group |
| `set(data:)`, `set(string:)`, `save(username:password:)` | Could overwrite an item in any group | Default group |
| `remove()`, `forget()` | Every group | Default group |
| `allGenericPassword`, `allInternetPassword`, `KeychainCriterion.findAll` | Every group | Every group |
| `create(data:)` and `createOrUpdate(data:)` on criteria | See below | Default group |
| `retrieve()`, `exists()`, `update(data:)`, and `delete()` on criteria | Every group | Every group |

Lockbox 3's `createOrUpdate(data:)` created items in the default group, but could update them in any group.

An app and its extension usually have different default groups. An extension that read the app's item without naming its group no longer finds it.

To reach an item in a shared group, name the group, including your team's prefix:

```swift
import Lockbox

let shared = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com",
    accessGroup: "ABCDE12345.com.example.shared"
)
let secret = try shared.getString()
```

If you don't know which group holds an item, list them. Each listed handle keeps to its own item:

```swift
for record in try KeychainCriterion.findAll(service: "com.example.account") {
    print(record.account, record.accessGroup ?? "none")
}
```

If your app relied on `remove()` to clear an account from every group, for example at sign-out, remove the account's item from each one. This also removes it for the other apps in those groups:

<!-- separate example -->
```swift
import Lockbox

let account = "person@example.com"
for record in try KeychainCriterion.findAll(service: "com.example.account") where record.account == account {
    try KeychainPassword.generic(
        service: "com.example.account",
        account: account,
        accessGroup: record.accessGroup,
        synchronizable: record.synchronizable
    ).remove()
}
```

### Handles with incomplete criteria

A handle made with `KeychainPassword(criteria:)` that leaves out an identifying attribute, such as the account, now refers to the item stored without one. In Lockbox 3 it wrote that item, but could read or remove an item with any account. To work with several items, use a search or the methods on criteria.

The macOS login keychain has no access groups and ignores the ones you pass.

To find the default group, Lockbox adds an empty item with the service `com.lockbox.default-access-group` and removes it. It does this once per launch, when a handle without an access group first needs it.

## macOS keychains

This affects macOS apps signed with a keychain access group. An app without one can use only the login keychain, as before.

macOS has two keychains. Lockbox 3 didn't tell Keychain Services when to use only the login keychain, so without `useDataProtectionKeychain: true` a handle added items to the login keychain, but read, updated, and removed them in both. Lockbox 4 uses exactly one keychain for every call: the data protection keychain with `useDataProtectionKeychain: true`, and otherwise the login keychain. `BiometricService` always uses the data protection keychain.

### Access control and synchronization

The login keychain can't protect an item with an access-control policy or synchronize it. Lockbox 3 let Keychain Services redirect such items to the data protection keychain, or fail with `.missingEntitlement` in an app without a keychain access group. In Lockbox 4, every call throws `KeychainError.dataProtectionKeychainRequired` instead.

Items saved this way aren't lost. They're in the data protection keychain, so select it to find them again:

<!-- separate example -->
```swift
import Lockbox

let token = KeychainPassword.generic(
    service: "com.example.session",
    account: "current",
    synchronizable: true,
    useDataProtectionKeychain: true
)
```

The same goes for any other item that you saved with `useDataProtectionKeychain: true` and read without it.

### Move from the login keychain to the data protection keychain

Move each item once. The old item is removed only after the new one holds the same secret, so an error in between loses nothing:

<!-- separate example -->
```swift
import Lockbox

let old = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com"
)
let new = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com",
    useDataProtectionKeychain: true
)

if let secret = try old.getData() {
    if try new.getData() == nil {
        try new.set(data: secret)
    }
    if try new.getData() == secret {
        try old.remove()
    }
}
```

If both items exist with different secrets, this keeps both. That can happen when someone goes back to an older version of your app and saves again, so decide which one your app should trust.

Don't do this with Lockbox 3: there, `old.remove()` also removes the new item.

### What the login keychain ignores

The login keychain accepts these without an error, but they have no effect:

- Accessibility policies, such as `.accessibility(.whenUnlockedThisDeviceOnly)`.
- Access groups. A query that names one also matches items outside it.
- Criteria that don't apply to the item class, such as a service on an internet password. A search or `delete()` then matches more items than you may expect.

## Internet passwords

Lockbox 4 stores a few unusual URLs under another identity, so a handle may no longer find an internet password saved by 3.x:

- **Unicode hosts are always stored as Punycode.** This changes URLs with a percent-encoded Unicode host, such as `https://b%C3%BCcher.example`, and URLs without a scheme that contain a Unicode host.
- **URLs without a scheme keep their escapes.** This changes input that combines a bracketed IPv6 host with escapes, such as `[::1]/a%5Bb`. It now maps like the same input with `https://`.
- **An unreadable path has its own item.** A URL whose path isn't valid UTF-8, such as `/a/%FF`, or contains `%00`, used to read and overwrite the item for `/`.

`KeychainRecord.url` is now `nil` when the URL would lead to another item: one stored without a protocol or a path, or an `http` or `https` item stored without a port. To display such a record, use `urlHost` and its other attributes.

## Criteria on macOS

`update(data:)` and `delete()` on criteria change every match, as documented. In the login keychain, Lockbox 3 changed only the first one. That keychain also holds other apps' items, so check that your criteria name the item's service or server.
