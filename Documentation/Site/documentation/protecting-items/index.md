---
title: "Control when an item can be read"
description: "Set an accessibility policy or access control on a password, or synchronize it with iCloud Keychain."
group: Guides
order: 3
---

# Control when an item can be read

By default, a new item gets the protection that the system chooses. Set a policy when a secret must stay on the device, must be readable in the background, or must need the user.

On macOS, every sample here uses the data protection keychain. The [login keychain](/docs/lockbox-swift/documentation/macos-keychains/) ignores accessibility policies and refuses the rest.

```swift
import Foundation
import LocalAuthentication
import Lockbox
import Security
```

## Choose an accessibility policy

| Policy | The item can be read | Stays on this device |
| --- | --- | --- |
| `.whenUnlocked` | While the device is unlocked | No |
| `.whenUnlockedThisDeviceOnly` | While the device is unlocked | Yes |
| `.afterFirstUnlock` | From the first unlock after a restart, also while locked | No |
| `.afterFirstUnlockThisDeviceOnly` | From the first unlock after a restart, also while locked | Yes |
| `.whenPasswordSetThisDeviceOnly` | While the device is unlocked, and only if it has a passcode | Yes |

```swift
let backgroundToken = KeychainPassword.generic(
    service: "com.example.session",
    account: "background",
    useDataProtectionKeychain: true,
    protection: .accessibility(.afterFirstUnlockThisDeviceOnly)
)

try backgroundToken.set(string: "refresh-token")
```

The policy is applied at every write, so writing with another policy changes the item's protection. A handle without `protection` keeps the policy that the item has.

A policy without "this device" lets the item move to another device, for example through a backup. If the user removes the passcode, the system deletes the items saved with `.whenPasswordSetThisDeviceOnly`.

## Require the user to authenticate

An access-control policy makes the system check the user before it gives the data. Create it with the Security framework.

```swift
var error: Unmanaged<CFError>?
guard let accessControl = SecAccessControlCreateWithFlags(
    nil,
    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    .userPresence,
    &error
) else {
    throw error!.takeRetainedValue()
}

let apiKey = KeychainPassword.generic(
    service: "com.example.session",
    account: "api-key",
    useDataProtectionKeychain: true,
    protection: .accessControl(accessControl),
    contextProvider: {
        let context = LAContext()
        context.localizedReason = "Read your API key"
        return context
    }
)
```

`.userPresence` accepts biometrics or the passcode. `contextProvider` supplies the context for each query, here to set the text of the prompt. tvOS has no such parameter.

Reading `apiKey` blocks the thread while the system shows its prompt, and so can `set` when the item exists, because it updates the item. Do not call them on the main thread. For a username and password behind biometrics only, use [`BiometricService`](/docs/lockbox-swift/documentation/biometrics/).

An item has an accessibility policy or an access-control policy, never both. The access control carries its own accessibility.

## Synchronize with iCloud Keychain

```swift
let shared = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com",
    synchronizable: true,
    useDataProtectionKeychain: true
)

try shared.set(string: "a-secret")
```

A synchronized item reaches the user's other devices. **Removing it removes it on all of them.** A synchronized item can't use a policy that keeps it on this device.

## See also

- [`KeychainPassword.Protection`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/keychainpassword/protection) in the API reference
- [Platform limits](/docs/lockbox-swift/documentation/platform-limits/)
