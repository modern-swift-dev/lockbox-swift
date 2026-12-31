---
title: "Lockbox"
description: "Store passwords and other secrets in the Apple keychain with typed Swift values, and protect them with biometrics or a PIN."
---

<a id="content"></a>
<a id="put-keychain-calls-behind-swift-types"></a>
<a id="latest-release"></a>

Keychain Services is a C API. Each call takes a dictionary of untyped keys and returns a status code. To save a secret, you add an item, then update it if it already exists. A query that leaves out an attribute usually matches any value of it, so a small mistake can read, overwrite, or delete another item.

Lockbox puts these calls behind Swift types. A `KeychainPassword` value stands for exactly one item. Two more types protect a secret with the enrolled biometrics, or with a PIN and the Secure Enclave.

<a id="save-read-update-then-remove"></a>
<a id="save-and-update-one-keychain-record"></a>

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

`set` creates the item, or updates it when it exists. `getString` returns `nil` when there is no item.

<a id="built-for-current-apple-platforms"></a>

## When not to use it

- **Your code runs on Linux or another system without Apple's Security framework.** Lockbox needs that framework.
- **You work with keys, certificates, or identities as objects.** Lockbox reads attributes and data. It does not return `SecKey`, `SecCertificate`, or `SecIdentity` values.
- **You need a query option that Lockbox has no case for**, such as a persistent reference.
- **You need biometrics or a PIN on tvOS, watchOS, or visionOS.** See [platform limits](/docs/lockbox-swift/documentation/platform-limits/).
- **The value is not secret.** Use `UserDefaults` or a file.

<a id="the-parts-of-keychain-services-that-apps-use-every-day"></a>
<a id="generic-passwords"></a>
<a id="internet-passwords"></a>
<a id="typed-queries"></a>
<a id="biometrics"></a>

## Compared with Keychain Services

| | Keychain Services | Lockbox |
| --- | --- | --- |
| A query | A `CFDictionary` with `kSec…` keys | Typed values and enum cases |
| Save or replace a secret | `SecItemAdd`, then `SecItemUpdate` after `errSecDuplicateItem` | `set(data:)` or `set(string:)` |
| An attribute that you leave out | Matches any value, but skips synchronized items | A password handle matches only the item stored without it |
| No access group | Searches, updates, and deletes cover every group of the app | A password handle uses only the app's default group |
| No macOS keychain named | Adds to the login keychain, but searches, updates, and deletes in both | Every call uses exactly one keychain |
| Errors | An `OSStatus` number | `KeychainError`, with typed `throws` |
| Biometric sign-in | You write the access control, the prompt, and the check for changed enrollment | `BiometricService` |
| A secret behind your app's PIN | You write it with a Secure Enclave key | `PINProtectedSecret` |

The searches and bulk changes of [`KeychainCriterion`](/docs/lockbox-swift/documentation/keychain-criteria/) follow Keychain Services: they match any value of an attribute that you leave out, except that they skip synchronized items.

Lockbox calls Keychain Services for every item. The system still enforces the protection, and its limits still apply.

<a id="read-the-source-before-you-store-a-secret"></a>

## Next steps

- [Get started](/docs/lockbox-swift/documentation/getting-started/): add the package and store a first secret.
- [How an item is identified](/docs/lockbox-swift/documentation/how-items-are-identified/): which item a handle reads and writes.
- [Protect credentials with biometrics](/docs/lockbox-swift/documentation/biometrics/) or [protect a secret with a PIN](/docs/lockbox-swift/documentation/pin-protected-secrets/).
