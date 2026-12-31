---
title: "Share items between apps"
description: "Use a keychain access group to share a secret with an extension or another app."
group: Guides
order: 7
---

# Share items between apps

Apps and extensions of one team can share items through a keychain access group or an app group. Each of them needs the entitlement for the group. The macOS login keychain has no access groups: there, use `useDataProtectionKeychain: true`.

The samples on this page use these values:

```swift
import Lockbox

let service = "com.example.account"
let account = "person@example.com"
```

## Name the group

Every app that shares the item names the same group. For a keychain access group, include your team's prefix.

```swift
let shared = KeychainPassword.generic(
    service: service,
    account: account,
    accessGroup: "ABCDE12345.com.example.shared",
    useDataProtectionKeychain: true
)

try shared.set(string: "a-secret")
```

Every app with the entitlement can read, replace, and remove the item.

Without `accessGroup`, a handle uses only the app's [default group](/docs/lockbox-swift/documentation/how-items-are-identified/#access-groups). An app and its extension usually have different default groups, so an extension that does not name the group does not find the app's item.

## Find the group of an item

A search without an access group covers every group of the app.

```swift
for record in try KeychainCriterion.findAll(service: service, useDataProtectionKeychain: true) {
    print(record.account, record.accessGroup ?? "none")
}
```

## Remove an account from every group

`remove()` acts on one group. At sign-out, remove the item from each group that has it:

```swift
let records = try KeychainCriterion.findAll(service: service, useDataProtectionKeychain: true)
for record in records where record.account == account {
    try KeychainPassword.generic(
        service: service,
        account: account,
        accessGroup: record.accessGroup,
        synchronizable: record.synchronizable,
        useDataProtectionKeychain: true
    ).remove()
}
```

This also removes the item for the other apps in those groups.

## See also

- `BiometricService` and `PINProtectedSecret` also take an `accessGroup`.
- [Store generic passwords](/docs/lockbox-swift/documentation/generic-passwords/)
