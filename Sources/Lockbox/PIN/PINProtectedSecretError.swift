#if canImport(Security)
    #if os(iOS) || os(macOS)
        import Foundation

        /// Errors produced while saving or unlocking a ``PINProtectedSecret``.
        public enum PINProtectedSecretError: LocalizedError {

            /// The device has no Secure Enclave.
            case unavailable

            /// The new PIN has fewer than ``PINProtectedSecret/minimumPINLength`` digits, or
            /// contains something other than digits.
            case invalidPIN

            /// No secret is saved.
            case noSecret

            /// The PIN doesn't unlock the secret.
            ///
            /// The system doesn't limit wrong PINs, so count these errors and call
            /// ``PINProtectedSecret/remove()`` after a few in a row. A damaged key or secret can
            /// be reported this way too, because it looks the same.
            case wrongPIN

            /// The saved item wasn't saved by ``PINProtectedSecret``, or is damaged.
            case unreadable

            /// Keychain Services or the Secure Enclave reported an error, such as
            /// ``KeychainError/interactionNotAllowed`` while the device is locked.
            case keychain(KeychainError)

            /// Another error occurred.
            case underlying(any Error)

            /// A description of the error suitable for display.
            public var errorDescription: String? {
                switch self {
                    case .unavailable:
                        "This device can't protect a secret with a PIN."
                    case .invalidPIN:
                        "The PIN needs at least \(PINProtectedSecret.minimumPINLength) digits."
                    case .noSecret:
                        "No secret is saved."
                    case .wrongPIN:
                        "The PIN is wrong."
                    case .unreadable:
                        "The saved secret is damaged."
                    case let .keychain(error):
                        error.errorDescription
                    case let .underlying(error):
                        error.localizedDescription
                }
            }
        }
    #endif
#endif
