---
title: "Platform limits"
description: "Which Lockbox APIs each Apple platform has, what they need, and what they do not do."
group: Reference
order: 1
---

# Platform limits

Lockbox needs Apple's Security framework. It does not work on Linux.

## APIs by platform

| API | Platforms |
| --- | --- |
| `KeychainPassword`, `KeychainCriterion`, `KeychainRecord`, `KeychainError` | All |
| The `contextProvider` parameter, and the `.localAuthenticationContext` and `.localAuthenticationContextProvider` criteria | iOS, macOS, watchOS, visionOS |
| `BiometricService`, `BiometricServiceProtocol`, `BiometricServiceError` | iOS, macOS |
| `LocalAuthenticationService`, `LocalAuthenticationServiceProtocol`, and the `LAContext` helpers | iOS, macOS |
| `PINProtectedSecret`, `PINProtectedSecretError` | iOS, macOS |

tvOS has no Local Authentication.

The `useDataProtectionKeychain` parameter and criterion exist everywhere, but change behavior only on [macOS](/docs/lockbox-swift/documentation/macos-keychains/).

The API reference shows the API that exists on macOS.

## What an app needs

| Feature | Needs |
| --- | --- |
| Shared access groups | The entitlement for the group |
| The macOS data protection keychain | A signed app with a keychain access group |
| `BiometricService` | A passcode and enrolled biometrics. On iOS, `NSFaceIDUsageDescription` for Face ID. On macOS, a signed app with a keychain access group. |
| `PINProtectedSecret` | A Secure Enclave. On macOS, a signed app with a keychain access group. |

## Simulator and tests

- In the simulator, `LocalAuthenticationService` reports Face ID. By default, it evaluates the device owner policy there, not the item's access control.
- The simulator emulates the Secure Enclave without protecting the key.
- A package test bundle without a host app can lack the keychain entitlement. Calls then fail with `.missingEntitlement`, except those that use the macOS login keychain. Run keychain tests inside an app.

## What Lockbox does not do

- It does not limit PIN attempts.
- It does not erase secrets from memory.
- It does not move items between access groups or macOS keychains for you.
- It does not return key, certificate, or identity objects.
