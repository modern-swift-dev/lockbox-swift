#if canImport(Security)
    #if os(iOS) || os(macOS)
        import CryptoKit
        import Foundation
        import LocalAuthentication

        /// A PIN with enough digits.
        struct PIN {
            /// The digits as ASCII. Number pads produce other digits in some languages, such as
            /// Arabic.
            let digits: Data

            /// - Returns: `nil` if `text` contains something other than digits, or too few.
            init?(_ text: String) {
                let digits = text.compactMap(\.wholeNumberValue).filter { (0 ... 9).contains($0) }
                guard digits.count == text.count, digits.count >= PINProtectedSecret.minimumPINLength else {
                    return nil
                }
                self.digits = Data(digits.map(String.init).joined().utf8)
            }
        }

        /// Creates and uses private keys that need a PIN.
        protocol PINKeyStore: Sendable {
            /// Whether the device can create keys.
            var isAvailable: Bool { get }

            /// Creates a key that only `pin` can use.
            ///
            /// - Returns: Data that represents the key without revealing it, and its public key.
            func createKey(pin: PIN) throws(PINProtectedSecretError) -> (key: Data, publicKey: P256.KeyAgreement.PublicKey)

            /// Uses a key to receive what was sealed with its public key.
            ///
            /// - Throws: ``PINProtectedSecretError/wrongPIN`` if `pin` doesn't unlock the key.
            func recipient(key: Data, pin: PIN, encapsulatedKey: Data, info: Data) throws(PINProtectedSecretError) -> HPKE.Recipient
        }

        /// Keys that live in the Secure Enclave, which can't export them.
        struct SecureEnclaveKeyStore: PINKeyStore {
            var accessibility = KeychainCriterion.Accessibility.whenUnlockedThisDeviceOnly

            var isAvailable: Bool {
                SecureEnclave.isAvailable
            }

            func createKey(pin: PIN) throws(PINProtectedSecretError) -> (key: Data, publicKey: P256.KeyAgreement.PublicKey) {
                var error: Unmanaged<CFError>?
                guard let accessControl = SecAccessControlCreateWithFlags(
                    nil,
                    accessibility.queryValue,
                    [.privateKeyUsage, .applicationPassword],
                    &error
                ) else {
                    throw .underlying(error?.takeRetainedValue() ?? KeychainError(status: errSecParam))
                }
                do {
                    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                        accessControl: accessControl,
                        authenticationContext: context(pin: pin)
                    )
                    return (key.dataRepresentation, key.publicKey)
                } catch {
                    throw Self.error(from: error)
                }
            }

            func recipient(key: Data, pin: PIN, encapsulatedKey: Data, info: Data) throws(PINProtectedSecretError) -> HPKE.Recipient {
                guard let privateKey = try? SecureEnclave.P256.KeyAgreement.PrivateKey(
                    dataRepresentation: key,
                    authenticationContext: context(pin: pin)
                ) else {
                    throw .unreadable
                }
                do {
                    return try HPKE.Recipient(
                        privateKey: privateKey,
                        ciphersuite: PINProtectedSecret.ciphersuite,
                        info: info,
                        encapsulatedKey: encapsulatedKey
                    )
                } catch {
                    throw Self.recipientError(from: error)
                }
            }

            /// A context that provides the PIN, so the system never asks for it with its own interface.
            private func context(pin: PIN) -> LAContext {
                let context = LAContext()
                context.interactionNotAllowed = true
                context.setCredential(pin.digits, type: .applicationPassword)
                return context
            }

            /// Interprets an error from using a key with a PIN.
            ///
            /// Apple doesn't document the error for a wrong application password. The Secure
            /// Enclave of a Mac reports it as corrupted data in the CryptoTokenKit domain. Any
            /// error of that domain counts as a wrong PIN, so an app that limits attempts
            /// doesn't miss one.
            static func recipientError(from error: any Error) -> PINProtectedSecretError {
                let isWrongPIN = switch ((error as NSError).domain, (error as NSError).code) {
                    case ("CryptoTokenKit", _),
                         (NSOSStatusErrorDomain, Int(errSecAuthFailed)):
                        true
                    default:
                        false
                }
                return isWrongPIN ? .wrongPIN : self.error(from: error)
            }

            private static func error(from error: any Error) -> PINProtectedSecretError {
                let nsError = error as NSError
                if nsError.domain == NSOSStatusErrorDomain, let status = OSStatus(exactly: nsError.code) {
                    return .keychain(KeychainError(status: status))
                }
                return error is CryptoKitError || error is HPKE.Errors ? .unreadable : .underlying(error)
            }
        }
    #endif
#endif
