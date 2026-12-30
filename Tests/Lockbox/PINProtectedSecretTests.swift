#if canImport(Security) && (os(iOS) || os(macOS))
    import CryptoKit
    import Foundation
    @testable import Lockbox
    import Testing

    /// Software keys that check the PIN like the Secure Enclave does.
    private struct FakeKeyStore: PINKeyStore {
        var isAvailable = true
        var checksPIN = true

        func createKey(pin: PIN) throws(PINProtectedSecretError) -> (key: Data, publicKey: P256.KeyAgreement.PublicKey) {
            let key = P256.KeyAgreement.PrivateKey()
            return (key.rawRepresentation + pin.digits, key.publicKey)
        }

        func recipient(key: Data, pin: PIN, encapsulatedKey: Data, info: Data) throws(PINProtectedSecretError) -> HPKE.Recipient {
            guard !checksPIN || key.dropFirst(32) == pin.digits else {
                throw .wrongPIN
            }
            do {
                return try HPKE.Recipient(
                    privateKey: P256.KeyAgreement.PrivateKey(rawRepresentation: key.prefix(32)),
                    ciphersuite: PINProtectedSecret.ciphersuite,
                    info: info,
                    encapsulatedKey: encapsulatedKey
                )
            } catch {
                throw .underlying(error)
            }
        }
    }

    @Suite(.serialized) struct PINProtectedSecretTests {
        private let item = KeychainPassword.generic(service: "com.lockbox.pin.\(UUID().uuidString)", account: "worker")
        private let secret = Data("session token".utf8)

        private func protected(by keyStore: any PINKeyStore = FakeKeyStore()) -> PINProtectedSecret {
            PINProtectedSecret(item: item, keyStore: keyStore)
        }

        private func error(_ body: () throws(PINProtectedSecretError) -> Void) -> PINProtectedSecretError? {
            do throws(PINProtectedSecretError) {
                try body()
                return nil
            } catch {
                return error
            }
        }

        private func isWrongPIN(_ error: PINProtectedSecretError?) -> Bool {
            if case .wrongPIN = error {
                true
            } else {
                false
            }
        }

        @Test(.requiresKeychain) func `right PIN unlocks the secret`() throws {
            defer { try? item.remove() }
            #expect(try !protected().isSaved)
            try protected().save(secret, pin: "123456")
            #expect(try protected().isSaved)
            #expect(try protected().unlock(pin: "123456") == secret)
        }

        @Test(.requiresKeychain, arguments: ["000000", "12345", "1234567", "", "12345a", "123456 "])
        func `wrong PIN is a distinct error and keeps the secret`(pin: String) throws {
            defer { try? item.remove() }
            try protected().save(secret, pin: "123456")
            #expect(isWrongPIN(error { () throws(PINProtectedSecretError) in _ = try protected().unlock(pin: pin) }))
            #expect(try protected().unlock(pin: "123456") == secret)
        }

        @Test(.requiresKeychain) func `the stored item doesn't contain the secret`() throws {
            defer { try? item.remove() }
            try protected().save(secret, pin: "123456")
            let stored = try #require(try item.getData())
            #expect(!stored.contains(secret))
        }

        @Test(.requiresKeychain) func `changing the PIN keeps the secret`() throws {
            defer { try? item.remove() }
            try protected().save(secret, pin: "123456")
            try protected().changePIN(from: "123456", to: "654321")
            #expect(try protected().unlock(pin: "654321") == secret)
            #expect(isWrongPIN(error { () throws(PINProtectedSecretError) in _ = try protected().unlock(pin: "123456") }))
        }

        @Test(.requiresKeychain) func `failing to change the PIN keeps the current one`() throws {
            defer { try? item.remove() }
            try protected().save(secret, pin: "123456")
            #expect(isWrongPIN(error { () throws(PINProtectedSecretError) in try protected().changePIN(from: "000000", to: "654321") }))
            #expect(throws: PINProtectedSecretError.self) { try protected().changePIN(from: "123456", to: "1") }
            #expect(try protected().unlock(pin: "123456") == secret)
        }

        @Test(.requiresKeychain) func `saving again replaces the secret and the PIN`() throws {
            defer { try? item.remove() }
            try protected().save(secret, pin: "123456")
            try protected().save(Data("new".utf8), pin: "654321")
            #expect(try protected().unlock(pin: "654321") == Data("new".utf8))
        }

        @Test(.requiresKeychain) func `removing needs no PIN and leaves nothing behind`() throws {
            try protected().save(secret, pin: "123456")
            try protected().remove()
            #expect(try item.getData() == nil)
            #expect(try !protected().isSaved)
            guard case .noSecret = error({ () throws(PINProtectedSecretError) in _ = try protected().unlock(pin: "123456") }) else {
                Issue.record("Expected noSecret")
                return
            }
            try protected().remove()
        }

        @Test(.requiresKeychain) func `an item Lockbox didn't seal is unreadable`() throws {
            defer { try? item.remove() }
            try item.set(string: "something else")
            guard case .unreadable = error({ () throws(PINProtectedSecretError) in _ = try protected().unlock(pin: "123456") }) else {
                Issue.record("Expected unreadable")
                return
            }
        }

        @Test(.requiresKeychain) func `digits of another script are the same PIN`() throws {
            defer { try? item.remove() }
            try protected().save(secret, pin: "١٢٣٤٥٦")
            #expect(try protected().unlock(pin: "123456") == secret)
        }

        @Test(.requiresKeychain, arguments: ["", "12345", "12345a", "12 34 56", "abcdef", "½½½½½½", "百百百百百百"])
        func `a PIN needs six digits`(pin: String) {
            guard case .invalidPIN = error({ () throws(PINProtectedSecretError) in try protected().save(secret, pin: pin) }) else {
                Issue.record("Expected invalidPIN")
                return
            }
        }

        @Test(.requiresKeychain) func `saving needs a Secure Enclave`() {
            let secret = protected(by: FakeKeyStore(isAvailable: false))
            guard case .unavailable = error({ () throws(PINProtectedSecretError) in try secret.save(Data(), pin: "123456") }) else {
                Issue.record("Expected unavailable")
                return
            }
        }

        @Test func `the item stays on this device and is readable only while it's unlocked`() {
            let secret = PINProtectedSecret(service: "service", account: "account", accessGroup: "group")
            let query = secret.item.createCriteria.query as NSDictionary
            #expect(query[kSecAttrAccessible] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
            #expect(query[kSecAttrSynchronizable] as? Bool == false)
            #expect(query[kSecUseDataProtectionKeychain] as? Bool == true)
            #expect(query[kSecAttrAccessGroup] as? String == "group")
        }

        /// Uses the real Secure Enclave. The key stays usable while the screen is locked, so
        /// the test doesn't depend on that. The keychain isn't involved in using the key.
        @Test(.requiresKeychain, .enabled(if: PINProtectedSecret.isAvailable))
        func `the Secure Enclave tells a wrong PIN apart`() throws {
            defer { try? item.remove() }
            let secureEnclave = protected(by: SecureEnclaveKeyStore(accessibility: .afterFirstUnlockThisDeviceOnly))
            try secureEnclave.save(secret, pin: "123456")
            for _ in 0 ..< 4 {
                #expect(isWrongPIN(error { () throws(PINProtectedSecretError) in _ = try secureEnclave.unlock(pin: "000000") }))
            }
            #expect(try secureEnclave.unlock(pin: "123456") == secret)
            try secureEnclave.changePIN(from: "123456", to: "654321")
            #expect(isWrongPIN(error { () throws(PINProtectedSecretError) in _ = try secureEnclave.unlock(pin: "123456") }))
            #expect(try secureEnclave.unlock(pin: "654321") == secret)
        }

        /// The simulator's Secure Enclave accepts any PIN.
        @Test(.requiresKeychain) func `a wrong PIN never returns the secret, even if the key doesn't check it`() throws {
            defer { try? item.remove() }
            let lenient = protected(by: FakeKeyStore(checksPIN: false))
            try lenient.save(secret, pin: "123456")
            #expect(isWrongPIN(error { () throws(PINProtectedSecretError) in _ = try lenient.unlock(pin: "000000") }))
            #expect(try lenient.unlock(pin: "123456") == secret)
        }

        @Test func `a locked device isn't a wrong PIN`() {
            let locked = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecInteractionNotAllowed))
            guard case .keychain(.interactionNotAllowed) = SecureEnclaveKeyStore.recipientError(from: locked) else {
                Issue.record("Expected interactionNotAllowed")
                return
            }
        }
    }
#endif
