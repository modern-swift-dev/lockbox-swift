---
title: "Migrating from 1.x to 2"
description: "Update code and stored items from Lockbox 1.x to 2.0."
group: Guides
order: 22
---

<a id="content"></a>

<a id="update-a-lockbox-1x-app"></a>

# Migrating from 1.x to 2

Lockbox 2 fixes keychain and biometric behavior that 1.x got wrong. Most changes are caught by the compiler. A few change runtime behavior or which stored items a handle finds.

## Source changes

| Lockbox 1.x | Lockbox 2 |
| --- | --- |
| `KeychainPassword.internet(url:service:account:)` | `KeychainPassword.internet(url:securityDomain:account:)`; internet passwords have no service |
| `allInternetPassword(service:)` | `allInternetPassword(server:securityDomain:)` |
| `internet(url:account:)` and `BiometricService(...)` defaulted `service` to the bundle identifier | Pass the service explicitly to `generic(service:account:)` and `BiometricService(service:...)` |
| `BiometricService.save(email:password:)` | `save(username:password:)` |
| `KeychainError.encodingFailed` | Removed; Lockbox never threw it |
| `KeychainError.underlyingError(status:message:)` for every status | Typed cases such as `.itemNotFound`, `.duplicateItem`, and `.interactionNotAllowed`; operations are `throws(KeychainError)` |
| `LAContext.PolicyEvaluationResult.biometricChanged` | Removed; `BiometricService` reports changes through `BiometricServiceResult.biometricChanged` |
| `LocalAuthenticationServiceProtocol.recordBiometricState()` | Replaced by the `biometricState` property |

`KeychainCriterion`, `KeychainError`, and `BiometricServiceError` have new cases, so exhaustive `switch` statements need updating.

## Behavior changes

- **`remove()` succeeds when the item doesn't exist.** `[KeychainCriterion].delete()` still throws `.itemNotFound`.
- **A biometric lockout keeps the saved credentials.** Lockbox 1.x deleted them. Call `forget()` if your app should discard them.
- **`retrieve()` throws `.noCredentials` before prompting** when nothing is stored, instead of prompting and then throwing `.unconfigured`.
- **The fallback button reports `.userFallback`** instead of `.failed`.
- **`LocalAuthenticationService.invalidate()` replaces its context.** Read `context` for each operation instead of storing it.
- **Biometric changes are tracked per saved item.** Until each item is saved again with Lockbox 2, `retrieve()` reports `.success` rather than `.biometricChanged`.
- **`BiometricService` is also available on macOS**, where it stores credentials in the data protection keychain.

## Stored internet passwords

On iOS, Lockbox 1.x couldn't save internet passwords at all, so there's nothing to migrate.

On macOS, Lockbox 2 builds a different query for some URLs, so a handle may no longer find an item saved by 1.x:

- `internet(url:...)` with an `ftp`, `ftps`, `smb`, or `ssh` URL now records the protocol.
- `internet(url:...)` with a custom scheme now records an explicit port.
- The `.url` criterion now records `http` and `https` default ports, the `/` path, and no protocol for `sftp`.

Move each affected item to its new identity once. Rebuild the exact identity 1.x stored instead of searching by server and account, which would also select the person's other logins on that server:

```swift
import Foundation
import Lockbox

/// Moves an item saved by Lockbox 1.x to its new identity.
func move(_ old: KeychainPassword, to new: KeychainPassword) throws {
    guard try new.getData() == nil, let secret = try old.getData() else { return }
    try new.set(data: secret)
    try old.remove()
}

// An item saved with `internet(url:...)`: Lockbox 1.x stored no protocol and no port for
// schemes other than http and https. The later criteria replace the ones of the handle.
let url = URL(string: "ssh://files.example.com")!
let handle = KeychainPassword.internet(url: url, account: "person@example.com")
let lockbox1Item = KeychainPassword(criteria: handle.criteria + [
    .urlHost("files.example.com"), // Exactly as your app wrote it, including uppercase letters.
    .urlScheme(.other("")),
    .urlPort(0),
    .securityDomain("")
])
try move(lockbox1Item, to: handle)

// An item saved with the `.url` criterion: Lockbox 1.x stored a port and a path only if the
// URL had them. If yours has one, leave out `.urlPort` or `.urlPath`. For an `sftp` URL, add
// `.urlScheme(.ftps)`.
let item: [KeychainCriterion] = [
    .securityClass(.internetPassword),
    .url(URL(string: "https://example.com")!, .htmlForm),
    .account("person@example.com"),
    .securityDomain("")
]
let lockbox1CriteriaItem = item + [.urlHost("example.com"), .urlPort(0), .urlPath("")]
try move(KeychainPassword(criteria: lockbox1CriteriaItem), to: KeychainPassword(criteria: item))
```

If you saved the item with an access group, add `.accessGroup(...)` to both handles.
