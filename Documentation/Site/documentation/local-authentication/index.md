---
title: "Authenticate the user"
description: "Ask for Face ID, Touch ID, or the passcode with LocalAuthenticationService."
group: Guides
order: 8
---

# Authenticate the user

Use `LocalAuthenticationService` to check that the owner of the device is present, for example before your app shows a screen. It works on iOS and macOS.

**A successful check does not protect data.** It is a decision in your app's code, which code on a compromised device can skip. To protect a secret, let the keychain check the user: use [`BiometricService`](/docs/lockbox-swift/documentation/biometrics/) or an [access-control policy](/docs/lockbox-swift/documentation/protecting-items/#require-the-user-to-authenticate).

```swift
import LocalAuthentication
import Lockbox

let authentication = LocalAuthenticationService(
    reason: "Show your account",
    fallbackTitle: "Use a password",
    cancelTitle: "Not now"
)
```

`fallbackTitle` and `cancelTitle` are optional. An evaluation with an empty reason fails with `LAContext.PolicyEvaluationError.emptyReason`. On iOS, Face ID needs `NSFaceIDUsageDescription` in your `Info.plist`.

## Check availability

```swift
if let error = authentication.availabilityError(for: .deviceOwnerAuthenticationWithBiometrics) {
    // For example, error.code is .biometryLockout or .biometryNotEnrolled.
    print(error.code)
}
```

`isProperlyConfigured(for:)` returns the same answer as a `Bool`. `supportedType` says which biometry the device has.

## Ask the user

```swift
switch await authentication.evaluate(policy: .deviceOwnerAuthentication, reason: nil) {
case .success:
    // Continue.
    break
case .failed:
    break
case let .underlying(error):
    print(error.localizedDescription)
}
```

`.deviceOwnerAuthentication` accepts biometrics, the passcode, or a paired Apple Watch. Pass `reason: nil` to use the reason of the service.

Cancelling the task dismisses the prompt and returns `LAError.appCancel`. `invalidate()` discards the authentication of the current context and cancels the evaluations in progress.

## Notice changed biometrics

`biometricState` is an opaque value that changes when the enrolled biometrics change. It is `nil` when none are enrolled or the state is not available. A major OS update can, in rare cases, change it too.

```swift
let state = authentication.biometricState
```

## Without the service

Lockbox also adds `evaluate(policy:reason:)` to `LAContext`. It returns the same result type.

```swift
let result = await LAContext().evaluate(policy: .deviceOwnerAuthentication, reason: "Show your account")
```

## See also

- [`LocalAuthenticationService`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/localauthenticationservice/) in the API reference
- [`LocalAuthenticationServiceProtocol`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/localauthenticationserviceprotocol/): replace the service in tests.
