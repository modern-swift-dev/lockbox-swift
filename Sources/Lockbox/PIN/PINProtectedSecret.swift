#if canImport(Security)
    #if os(iOS) || os(macOS)
        import CryptoKit
        import Foundation

        /// A secret that only a PIN unlocks, on the device that saved it.
        ///
        /// Your app asks for the PIN with its own interface. Lockbox encrypts the secret with a
        /// key that lives in the Secure Enclave, which can't export it and uses it only with the
        /// PIN. The keychain item with the encrypted secret is readable only while the device is
        /// unlocked, and doesn't move to another device.
        ///
        /// ```swift
        /// let session = PINProtectedSecret(service: "com.example.session", account: "worker-42")
        /// try session.save(token, pin: "483920")
        ///
        /// do {
        ///     let token = try session.unlock(pin: enteredPIN)
        /// } catch .wrongPIN {
        ///     // Count wrong PINs, and call session.remove() after three in a row.
        /// }
        /// ```
        ///
        /// ## What it protects against
        ///
        /// The PIN protects the secret from someone who holds the unlocked device, such as the
        /// next person on a shared one. Without the device, the encrypted secret is useless, so
        /// it can't be attacked elsewhere.
        ///
        /// **Your app must limit the attempts.** Neither the system nor Lockbox does. Count each
        /// ``PINProtectedSecretError/wrongPIN``, keep the count where restarting the app
        /// doesn't reset it, and call ``remove()`` after a few in a row. The PIN doesn't
        /// protect against code that runs inside your app, or on a compromised device, where an
        /// attacker can try PINs without your app's limit.
        ///
        /// On macOS the item is stored in the data protection keychain, which requires a signed
        /// app with a keychain access group.
        public struct PINProtectedSecret: Sendable {

            /// The number of digits a PIN needs at least.
            public static let minimumPINLength = 6

            static let ciphersuite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

            /// Whether the device has the Secure Enclave this type needs.
            public static var isAvailable: Bool {
                SecureEnclaveKeyStore().isAvailable
            }

            let item: KeychainPassword
            private let keyStore: any PINKeyStore

            /// Identifies a secret. Nothing is saved until you call ``save(_:pin:)``.
            ///
            /// The secret is stored in a generic password, so use a service and account that
            /// no ``KeychainPassword`` or ``BiometricService`` of your app uses.
            ///
            /// - Parameters:
            ///   - service: An application-defined service namespace.
            ///   - account: The account identifier within the service.
            ///   - accessGroup: A shared keychain access group. The calling app must have the
            ///     corresponding entitlement. Pass `nil` to use the app's default access group.
            public init(service: String, account: String, accessGroup: String? = nil) {
                self.init(
                    item: .generic(
                        service: service,
                        account: account,
                        accessGroup: accessGroup,
                        synchronizable: false,
                        useDataProtectionKeychain: true,
                        protection: .accessibility(.whenUnlockedThisDeviceOnly)
                    ),
                    keyStore: SecureEnclaveKeyStore()
                )
            }

            init(item: KeychainPassword, keyStore: any PINKeyStore) {
                self.item = item
                self.keyStore = keyStore
            }

            /// Whether a secret is saved. Reading this needs no PIN.
            public var isSaved: Bool {
                get throws(PINProtectedSecretError) {
                    try keychain { () throws(KeychainError) in try item.getData() } != nil
                }
            }

            /// Saves a secret that `pin` unlocks, with a new key. Replaces a saved secret and its
            /// PIN, without needing that PIN.
            ///
            /// - Parameters:
            ///   - secret: The data to protect.
            ///   - pin: At least ``minimumPINLength`` digits, in any script.
            /// - Throws: ``PINProtectedSecretError``. The secret saved earlier is then still there.
            public func save(_ secret: Data, pin: String) throws(PINProtectedSecretError) {
                guard let pin = PIN(pin) else {
                    throw .invalidPIN
                }
                guard keyStore.isAvailable else {
                    throw .unavailable
                }
                let (key, publicKey) = try keyStore.createKey(pin: pin)
                let data: Data
                do {
                    var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: Self.ciphersuite, info: Self.info(pin: pin))
                    let ciphertext = try sender.seal(secret)
                    data = try PropertyListEncoder().encode(
                        SealedSecret(key: key, encapsulatedKey: sender.encapsulatedKey, ciphertext: ciphertext)
                    )
                } catch {
                    throw .underlying(error)
                }
                try keychain { () throws(KeychainError) in try item.set(data: data) }
            }

            /// Returns the secret.
            ///
            /// - Parameter pin: The PIN the secret was saved with.
            /// - Throws: ``PINProtectedSecretError/wrongPIN`` when the PIN is wrong,
            ///   ``PINProtectedSecretError/noSecret`` when no secret is saved, or another
            ///   ``PINProtectedSecretError``.
            public func unlock(pin: String) throws(PINProtectedSecretError) -> Data {
                guard let data = try keychain({ () throws(KeychainError) in try item.getData() }) else {
                    throw .noSecret
                }
                guard let sealed = try? PropertyListDecoder().decode(SealedSecret.self, from: data) else {
                    throw .unreadable
                }
                guard let pin = PIN(pin) else {
                    throw .wrongPIN
                }
                var recipient = try keyStore.recipient(
                    key: sealed.key,
                    pin: pin,
                    encapsulatedKey: sealed.encapsulatedKey,
                    info: Self.info(pin: pin)
                )
                do {
                    return try recipient.open(sealed.ciphertext)
                } catch {
                    throw .wrongPIN
                }
            }

            /// Changes the PIN and keeps the secret.
            ///
            /// - Parameters:
            ///   - currentPIN: The PIN the secret was saved with.
            ///   - newPIN: At least ``minimumPINLength`` digits, in any script.
            /// - Throws: ``PINProtectedSecretError``. The current PIN then still unlocks the secret.
            public func changePIN(from currentPIN: String, to newPIN: String) throws(PINProtectedSecretError) {
                guard PIN(newPIN) != nil else {
                    throw .invalidPIN
                }
                try save(unlock(pin: currentPIN), pin: newPIN)
            }

            /// Removes the secret and its key. This needs no PIN, and succeeds if nothing is saved.
            ///
            /// - Throws: ``PINProtectedSecretError/keychain(_:)`` when Keychain Services can't
            ///   remove the item.
            public func remove() throws(PINProtectedSecretError) {
                try keychain { () throws(KeychainError) in try item.remove() }
            }

            /// Binds the encryption to the PIN, so a wrong one can't decrypt the secret even where
            /// the Secure Enclave doesn't check it, as in the simulator. Testing a PIN this way
            /// takes the shared secret, which the Secure Enclave computes only with the right PIN.
            private static func info(pin: PIN) -> Data {
                Data("com.lockbox.pin-protected-secret.1".utf8) + pin.digits
            }

            private func keychain<Value>(_ body: () throws(KeychainError) -> Value) throws(PINProtectedSecretError) -> Value {
                do throws(KeychainError) {
                    return try body()
                } catch {
                    throw .keychain(error)
                }
            }
        }

        /// The contents of the keychain item. One item holds everything, so changing the PIN
        /// can't leave the secret without its key.
        private struct SealedSecret: Codable {
            /// The Secure Enclave's representation of the key, which only this device can use.
            let key: Data
            let encapsulatedKey: Data
            let ciphertext: Data
        }
    #endif
#endif
