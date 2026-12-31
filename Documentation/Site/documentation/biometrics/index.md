---
title: "Protect credentials with biometrics"
description: "Save a username and password that only the enrolled face or fingerprints can read, and handle each failure."
group: Guides
order: 4
---

# Protect credentials with biometrics

Use `BiometricService` to keep a username and password that the user unlocks with Face ID or Touch ID, for example to sign in again. It works on iOS and macOS.

Before you start:

- On iOS, add `NSFaceIDUsageDescription` to your `Info.plist`.
- On macOS, sign the app with a keychain access group. The credentials live in the [data protection keychain](/docs/lockbox-swift/documentation/macos-keychains/).
- The device needs a passcode and enrolled biometrics.
- Keep another way to sign in.

The samples on this page use these declarations. `signIn` and `showSignInForm` stand for your app's code.

```swift
import LocalAuthentication
import Lockbox

func signIn(username: String, password: String) {}
func showSignInForm() {}

let authentication = LocalAuthenticationService(
    reason: "Access your saved credentials"
)
let credentials = BiometricService(
    service: "com.example.credentials",
    localAuthenticationService: authentication
)
```

One service and `account` hold one username and password. The account is `"credentials"` unless you pass another.

## Check the device

```swift
if credentials.supportedByDevice && credentials.isProperlyConfigured {
    // Offer biometric sign-in.
}
```

`isProperlyConfigured` is also `false` during a lockout, and when the user has denied the app access to Face ID.

## Save the credentials

```swift
try await credentials.save(
    username: "person@example.com",
    password: "a-secret"
)
```

The user authenticates on every `save`. `save` replaces stored credentials: it deletes the old item, then adds the new one. **If adding fails, the old credentials are already gone.**

## Retrieve the credentials

```swift
do {
    let saved = try await credentials.retrieve()
    signIn(username: saved.username, password: saved.password)
} catch BiometricServiceError.noCredentials, BiometricServiceError.biometricChanged {
    showSignInForm()
} catch BiometricServiceError.cancelled {
    // The user or your app stopped the request.
} catch {
    showSignInForm()
}
```

Every `retrieve` asks the user to authenticate. A successful call does not unlock the next one. When nothing is stored, or the biometrics changed, `retrieve` throws before it shows a prompt.

Printing or logging a `Credentials` value hides the password. The `password` property is a plain `String`: do not log it.

## Handle errors

The cases of `BiometricServiceError`:

| Error | Meaning |
| --- | --- |
| `.unsupported` | The device has no biometric hardware. |
| `.unconfigured` | Nothing is enrolled or paired, or the device has no passcode. |
| `.unavailable` | The app can't use biometrics now, for example because the user denied Face ID. `save` also throws it when the device does not report its biometric state. |
| `.lockedOut` | Too many failed attempts. The credentials are kept. The system ends the lockout after the user enters the passcode. |
| `.noCredentials` | Nothing is stored. |
| `.biometricChanged` | The stored credentials can't be used. See below. |
| `.failed` | Authentication failed. |
| `.userFallback` | The user chose the fallback button. Show your own sign-in. |
| `.cancelled` | The user, the system, or your app cancelled. |
| `.underlying` | Another error, such as a `KeychainError`. |
| `.unknown` | An error that Local Authentication did not explain. |

## When the enrolled biometrics change

The credentials are protected by the biometric set that was enrolled when they were saved. Adding or removing a fingerprint, or enrolling a face again, makes the keychain invalidate them permanently. Lockbox records the biometric state with the credentials, so it detects this before a prompt:

- `retrieve()` throws `BiometricServiceError.biometricChanged`.
- `hasCredentials` is `false`.
- `save(username:password:)` replaces the credentials. You don't need `forget()` first.

Sign the user in another way, then save again.

`retrieve()` also throws `.biometricChanged` for credentials saved without a recorded state, such as by Lockbox 2, and on a device that does not report its biometric state. Saving again fixes the first case.

A major OS update can, in rare cases, change the biometric state that the system reports while the enrolled biometrics are the same. Lockbox can't tell that from a real change.

## Check for and remove credentials

`hasCredentials` and `forget()` work off the main actor, so both are `async`. Neither shows a prompt.

```swift
if await credentials.hasCredentials {
    // Offer to unlock.
}

await credentials.forget()
```

`forget()` reports no error. If `hasCredentials` is still `true` afterwards, the removal failed. `false` does not prove a removal: it is also the answer when the keychain can't be searched, and for credentials that a biometric change invalidated.

## Overlapping and cancelled calls

Calls to `save` and `retrieve` on one service run one at a time, in order. Cancelling the task of a call dismisses its prompt, and the call throws `.cancelled`. A `save` that is already replacing the item finishes. `forget()` cancels the unfinished calls of the same service, but not those of other services that use the same item.

Services can share a `LocalAuthenticationService`. With your own `LocalAuthenticationServiceProtocol` type, give each service its own instance.

## Limits

- **Anyone enrolled on the device can read the credentials.** The item accepts the whole biometric set, not one person.
- The device passcode can't read them.
- They never synchronize and do not move to another device.
- If the user removes the passcode, the system deletes them.
- Keep the default `mode` of `LocalAuthenticationService`. With `mode: .normal`, the prompt also accepts the passcode or a paired Apple Watch, and it is not tied to the item.
- In the simulator, the default mode is `.normal`, and the service reports Face ID. Test the protection on a device.
- Lockbox does not protect the password after `retrieve` returns it.

## See also

- [Authenticate the user](/docs/lockbox-swift/documentation/local-authentication/): prompts without stored credentials.
- [`BiometricService`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/biometricservice/) in the API reference
- [`BiometricServiceProtocol`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/biometricserviceprotocol/): replace the service in tests.
