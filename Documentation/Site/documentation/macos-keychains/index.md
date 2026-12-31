---
title: "Keychains on macOS"
description: "Choose between the login keychain and the data protection keychain, and know what each one ignores."
group: Learn
order: 2
---

# Keychains on macOS

macOS has two keychains. Each Lockbox call uses exactly one of them.

| | Login keychain | Data protection keychain |
| --- | --- | --- |
| Selected | By default | With `useDataProtectionKeychain: true` or the `.useDataProtectionKeychain` criterion |
| Needs | Nothing | A signed app with a keychain access group |
| Accessibility policies | Ignored | Applied |
| Access groups | Ignored | Applied |
| Access control and synchronization | Refused | Applied |
| Other apps' items | It holds them | Only your app's access groups |

The data protection keychain behaves like the keychain on iOS. The other platforms always use it.

`BiometricService` and `PINProtectedSecret` always use the data protection keychain.

```swift
import Lockbox

let token = KeychainPassword.generic(
    service: "com.example.session",
    account: "current",
    useDataProtectionKeychain: true
)

try token.set(string: "session-token")
```

An app without a keychain access group gets `KeychainError.missingEntitlement` from the data protection keychain.

## What the login keychain refuses

It can't protect an item with an access-control policy, and it can't synchronize an item. Lockbox then throws `KeychainError.dataProtectionKeychainRequired` before it calls Keychain Services, for reads too.

```swift
let synced = KeychainPassword.generic(
    service: "com.example.session",
    account: "current",
    synchronizable: true
)

do {
    try synced.set(string: "session-token")
} catch .dataProtectionKeychainRequired {
    // Add useDataProtectionKeychain: true.
}
```

## What the login keychain ignores

The login keychain accepts these without an error, but they have no effect:

- Accessibility policies, such as `.accessibility(.whenUnlockedThisDeviceOnly)`. **The item is not protected by that policy.**
- Access groups. A query that names one also matches items outside it.
- Criteria that don't apply to the item class, such as a service on an internet password. A search or `delete()` then matches more items than you may expect.

The login keychain also holds the items of other apps. A handle can name an item that another app saved. Give your services names that only your app uses, and narrow searches and deletes.

## Change keychains

A handle for one keychain does not see the items of the other. When an app starts to use the data protection keychain, [move its items](/docs/lockbox-swift/documentation/migrating-to-4/#move-from-the-login-keychain-to-the-data-protection-keychain).
