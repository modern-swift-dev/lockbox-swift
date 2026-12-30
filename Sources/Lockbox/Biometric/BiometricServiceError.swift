#if canImport(Security)
    #if !os(watchOS) && !os(tvOS) && !os(visionOS)
        import Foundation
        import LocalAuthentication

        /// Errors produced while authenticating or accessing biometric credentials.
        public enum BiometricServiceError: LocalizedError {

            /// The device doesn't support biometric authentication.
            case unsupported

            /// Biometric authentication isn't configured on the device.
            case unconfigured

            /// No credentials are stored.
            case noCredentials

            /// The stored credentials can't be used because the biometric state changed after
            /// they were saved, normally because the enrolled biometrics changed.
            ///
            /// Credentials are protected by the biometric set that was enrolled when they
            /// were saved. Adding or removing a fingerprint, or re-enrolling a face, makes
            /// the keychain invalidate them permanently. ``BiometricService/retrieve()``
            /// detects this before prompting, by comparing the current biometric state with
            /// the state recorded with the credentials.
            ///
            /// The same error is reported when that comparison isn't possible: credentials
            /// saved without a recorded state, such as by Lockbox 2, or a device that doesn't
            /// report its current biometric state.
            ///
            /// A major OS update can, exceptionally, change the biometric state the system
            /// reports even though the enrolled biometrics are the same. Lockbox can't tell that
            /// from a real change, so it reports this error then too.
            ///
            /// Ask the user to sign in another way, then call
            /// ``BiometricService/save(username:password:)``, which replaces the credentials.
            /// You don't need to call ``BiometricService/forget()`` first.
            case biometricChanged

            /// Authentication or credential access failed.
            case failed

            /// The user chose the fallback button instead of authenticating.
            ///
            /// Offer the app's own sign-in, such as a password form.
            case userFallback

            /// Biometric authentication is locked after too many failed attempts.
            case lockedOut

            /// The user or system cancelled authentication.
            case cancelled

            /// The device supports biometric authentication, but the app can't use it now, for
            /// example because the user denied the app access to Face ID.
            case unavailable

            /// Local Authentication returned an unrecognized error.
            case unknown

            /// An error that couldn't be represented by another case.
            ///
            /// - Parameter error: The original error.
            case underlying(any Swift.Error)

            static func from(error: any Error) -> BiometricServiceError {
                if let laError = error as? LAError {
                    return from(error: laError)
                }

                return .underlying(error)
            }

            /// A description of the error suitable for display.
            public var errorDescription: String? {
                switch self {
                    case .unsupported:
                        "This device doesn't support biometric authentication."
                    case .unconfigured:
                        "Biometric authentication isn't set up on this device."
                    case .noCredentials:
                        "No saved credentials were found."
                    case .biometricChanged:
                        "The saved credentials can't be used because the enrolled biometrics changed. Sign in again."
                    case .failed:
                        "Biometric authentication failed."
                    case .userFallback:
                        "The user chose another way to sign in."
                    case .lockedOut:
                        "Biometric authentication is locked after too many failed attempts."
                    case .cancelled:
                        "Biometric authentication was cancelled."
                    case .unavailable:
                        "Biometric authentication is unavailable."
                    case .unknown:
                        "Biometric authentication failed with an unknown error."
                    case let .underlying(error):
                        error.localizedDescription
                }
            }

            /// A Boolean value that indicates whether biometric authentication is locked out.
            public var isLockedOut: Bool {
                switch self {
                    case .lockedOut:
                        true
                    default:
                        false
                }
            }

            /// Map a LAError to a BiometricService.Error type
            static func from(error: LAError) -> BiometricServiceError {

                switch error.code {
                    case .biometryLockout,
                         .touchIDLockout:
                        .lockedOut
                    case .biometryNotAvailable,
                         .touchIDNotAvailable:
                        // Missing hardware is checked before authenticating, so the user or a
                        // profile disallows using it.
                        .unavailable
                    case .biometryNotEnrolled,
                         .touchIDNotEnrolled,
                         .biometryNotPaired,
                         .passcodeNotSet:
                        .unconfigured
                    case .appCancel,
                         .userCancel,
                         .systemCancel:
                        .cancelled
                    case .userFallback:
                        .userFallback
                    case .invalidContext,
                         .authenticationFailed,
                         .invalidDimensions:
                        .failed
                    case .notInteractive,
                         .biometryDisconnected:
                        .unavailable
                    case .companionNotAvailable:
                        .unavailable
                    #if !os(iOS)
                        case .watchNotAvailable:
                            .unavailable
                    #endif
                    @unknown default:
                        .unknown
                }
            }
        }
    #endif

#endif
