---
title: "Protect a secret with a PIN"
description: "Encrypt a secret with a Secure Enclave key that works only with your app's PIN, and limit the attempts."
group: Guides
order: 5
---

# Protect a secret with a PIN

Use `PINProtectedSecret` when your app asks for a PIN itself, for example to resume a session on a shared device. It works on iOS and macOS. On macOS, sign the app with a keychain access group.

Lockbox encrypts the secret with a key that lives in the Secure Enclave. The key can't be exported. It works only with the PIN, on the device that created it.

**Your app must limit the attempts.** Neither the system nor Lockbox does. A 6-digit PIN has only a million values.

The samples on this page use these declarations:

```swift
import Foundation
import Lockbox

let session = PINProtectedSecret(
    service: "com.example.session",
    account: "worker-42"
)

// The number of attempts, in its own keychain item, so a restart does not reset it.
let attempts = KeychainPassword.generic(
    service: "com.example.session.attempts",
    account: "worker-42",
    useDataProtectionKeychain: true,
    protection: .accessibility(.whenUnlockedThisDeviceOnly)
)
```

Use a service and account that no `KeychainPassword` or `BiometricService` of your app uses.

## Save the secret

```swift
if PINProtectedSecret.isAvailable {
    try session.save(Data("session-token".utf8), pin: "483920")
    try attempts.remove()
}
```

A PIN has at least 6 digits, in any script, and nothing else. A shorter PIN, or one with other characters, throws `.invalidPIN`. A device without a Secure Enclave can't save a PIN, so check `isAvailable` before you offer one.

`save` replaces a saved secret and its PIN. It does not ask for the old PIN.

## Unlock and count the attempts

```swift
func unlockSession(pin: String) throws -> Data? {
    let used = try attempts.getString().flatMap(Int.init) ?? 0
    guard used < 3 else {
        try session.remove()
        return nil
    }
    // Count before the check, so ending the app during it gives no free attempt.
    try attempts.set(string: String(used + 1))
    do {
        let secret = try session.unlock(pin: pin)
        try attempts.remove()
        return secret
    } catch PINProtectedSecretError.wrongPIN {
        if used + 1 == 3 {
            try session.remove()
        }
        return nil
    }
}

let token = try unlockSession(pin: "483920")
```

Here the third wrong PIN in a row removes the secret, and the user signs in again. An attempt that ends with another error also counts.

## Change the PIN

```swift
if try unlockSession(pin: "483920") != nil {
    try session.changePIN(from: "483920", to: "175306")
}
```

`changePIN` checks the current PIN and can throw `.wrongPIN`, so it is an attempt too. Check the PIN through your counter first, as above. When the change fails, the current PIN still works.

## Remove the secret

```swift
try session.remove()
try attempts.remove()
```

`remove` needs no PIN, and succeeds when nothing is saved. `session.isSaved` needs no PIN either.

## Handle errors

The cases of `PINProtectedSecretError`:

| Error | Meaning |
| --- | --- |
| `.unavailable` | The device has no Secure Enclave. |
| `.invalidPIN` | The new PIN is too short, or has characters other than digits. |
| `.noSecret` | Nothing is saved. |
| `.wrongPIN` | The PIN does not unlock the secret. |
| `.unreadable` | Lockbox did not save the item, or the item is damaged. |
| `.keychain` | A keychain error, such as `.interactionNotAllowed` while the device is locked. |
| `.underlying` | Another error. |

Apple does not document the error for a wrong PIN. Lockbox reports every CryptoTokenKit error as `.wrongPIN`, so that your limit does not miss an attempt. A damaged key, or another failure of that kind, can therefore count as a wrong PIN.

## What the PIN protects against

The PIN protects the secret from someone who holds the unlocked device, such as the next person on a shared one. The encrypted secret can't be attacked elsewhere. It is not readable while the device is locked, and it does not move to a new device, even through a backup.

It does **not** protect against:

- code that runs inside your app, or on a compromised device, because such code can skip your limit;
- removal or replacement of the secret, which need no PIN;
- reading the secret after `unlock` returns it.

The simulator emulates the Secure Enclave and does not protect the key. Use it only to develop and test.

## See also

- [`PINProtectedSecret`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/pinprotectedsecret/) in the API reference
- [Protect credentials with biometrics](/docs/lockbox-swift/documentation/biometrics/)
