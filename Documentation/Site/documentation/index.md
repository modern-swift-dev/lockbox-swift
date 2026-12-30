---
title: "Documentation | Lockbox"
description: "Guides and API documentation for Lockbox."
---

<a id="content"></a>

Documentation

# Start with the API you need.

The guides explain Lockbox-specific behavior. The DocC reference documents the public Lockbox symbols available in a macOS package build. The examples also cover the biometric service for iOS and macOS.

## [Getting started](/docs/lockbox-swift/documentation/getting-started/)

Install the package, save a password, read it, update it, and remove it.

## [Migrating to Lockbox 4](/docs/lockbox-swift/documentation/migrating-to-4/)

Update apps that use several access groups, both macOS keychains, or unusual URLs from Lockbox 3.x.

## [Migrating to Lockbox 3](/docs/lockbox-swift/documentation/migrating-to-3/)

Update source, biometric credentials, and stored internet passwords from Lockbox 2.x.

## [Migrating to Lockbox 2](/docs/lockbox-swift/documentation/migrating-to-2/)

Update source and stored items from Lockbox 1.x.

## [Lockbox API reference](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/)

Browse generated DocC documentation for the public Lockbox module.

## [Generic passwords](/docs/lockbox-swift/examples/#generic-password)

Use a service and account to store a string or raw data.

## [Internet passwords](/docs/lockbox-swift/examples/#internet-password)

Save credentials that belong to a URL, protocol, and authentication type.

## [Keychain criteria](/docs/lockbox-swift/examples/#keychain-criteria)

Build lower-level queries when the password factories do not express your operation.

## [Local authentication](/docs/lockbox-swift/examples/#biometrics)

Evaluate a policy and protect iOS and macOS credentials with biometrics.

## [PIN-protected secrets](/docs/lockbox-swift/examples/#pin)

Unlock a secret on iOS and macOS with a PIN your app asks for and a key in the Secure Enclave.

<a id="platform-limits"></a>

## Platform limits

Generic passwords, internet passwords, and keychain criteria work on macOS 15+, iOS 18+, tvOS 18+, watchOS 10+, and visionOS 1+. Some APIs have narrower availability:

| API | Available on |
| --- | --- |
| `BiometricService`, `LocalAuthenticationService`, `PINProtectedSecret`, and the `LAContext` helpers | iOS and macOS |
| The `contextProvider` parameter of the password factories, and the `.localAuthenticationContext` and `.localAuthenticationContextProvider` criteria | All platforms except tvOS, which has no Local Authentication |
| `useDataProtectionKeychain` | All platforms, but it changes behavior only on macOS. See [macOS keychains](/docs/lockbox-swift/documentation/getting-started/#macos-keychains) |

`BiometricService` and `PINProtectedSecret` on macOS, and the macOS data protection keychain, need an app signed with a keychain access group.
