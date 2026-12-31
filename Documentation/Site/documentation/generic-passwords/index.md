---
title: "Store generic passwords"
description: "Store tokens and other data by service and account, describe the items, and list them."
group: Guides
order: 1
---

# Store generic passwords

Use a generic password for a small secret that a service and an account identify, such as a token. The samples on this page use one item:

```swift
import Foundation
import Lockbox

let token = KeychainPassword.generic(
    service: "com.example.session",
    account: "current"
)
```

## Store data

A secret does not have to be text.

```swift
try token.set(data: Data("session-token".utf8))
let savedToken = try token.getData()
```

`getString()` reads the same bytes as UTF-8. When the item exists but its data is not valid UTF-8, it throws `KeychainError.invalidUTF8`. Read such an item with `getData()`.

## Describe an item

```swift
let described = KeychainPassword.generic(
    service: "com.example.session",
    account: "current",
    label: "Session token",
    comment: "Renewed at each sign-in",
    description: "Token"
)

try described.set(string: "renewed-token")
```

These attributes are written with the secret and are [not used to find it](/docs/lockbox-swift/documentation/how-items-are-identified/#what-does-not-name-an-item). **They are not secret storage.** Put secrets only in the data.

## List the items of a service

```swift
for password in try KeychainPassword.allGenericPassword(service: "com.example.session") {
    let data = try password.getData()
    print(data?.count ?? 0)
}
```

The list includes synchronized and unsynchronized items of every access group of the app. On macOS it covers one keychain: pass `useDataProtectionKeychain: true` for the data protection keychain.

To read the account names, use [`KeychainCriterion.findAll`](/docs/lockbox-swift/documentation/keychain-criteria/#find-items).

## Remove every item of a service

```swift
for password in try KeychainPassword.allGenericPassword(service: "com.example.session") {
    try password.remove()
}
```

This also removes synchronized items and, without `accessGroup`, the items in groups that your app shares with other apps.

## See also

- [Control when an item can be read](/docs/lockbox-swift/documentation/protecting-items/)
- [`KeychainPassword`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/keychainpassword/) in the API reference
