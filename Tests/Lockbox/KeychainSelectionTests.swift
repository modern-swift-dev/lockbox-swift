#if os(macOS)
    import Foundation
    import LocalAuthentication
    @testable import Lockbox
    import Synchronization
    import Testing

    /// Checks that every macOS query uses exactly one keychain.
    ///
    /// Debug builds also stop when a call reaches Keychain Services without a choice, so the
    /// other tests cover the queries these can't see.
    @Suite(.serialized) struct KeychainSelectionTests {

        private let service = "com.lockbox.selection.\(UUID().uuidString)"

        private func usesDataProtectionKeychain(_ criteria: [KeychainCriterion]) -> Bool? {
            (criteria.query as NSDictionary)[kSecUseDataProtectionKeychain] as? Bool
        }

        @Test func `criteria select the login keychain unless they opt in`() {
            #expect(usesDataProtectionKeychain([.securityClass(.genericPassword)]) == false)
            #expect(usesDataProtectionKeychain([]) == false)
            #expect(usesDataProtectionKeychain([.useDataProtectionKeychain, .service("s")]) == true)
        }

        @Test func `searches select one keychain`() {
            for usesDataProtection in [false, true] {
                let search = KeychainPassword.internetPasswordSearchCriteria(
                    server: "example.com", securityDomain: nil, accessGroup: nil, useDataProtectionKeychain: usesDataProtection
                )
                #expect(usesDataProtectionKeychain(search) == usesDataProtection)
            }
        }

        @MainActor @Test func `biometric credentials select the data protection keychain`() throws {
            let credentials = BiometricService(
                service: service,
                accessGroup: "group.example",
                localAuthenticationService: LocalAuthenticationService(reason: "Test")
            )
            let store = try #require(credentials.keychain as? KeychainBiometricCredentialStore)
            #expect(try store.attributeQuery()[kSecUseDataProtectionKeychain as String] as? Bool == true)
            #expect(usesDataProtectionKeychain(store.password.criteria) == true)
            let addQuery = store.addQuery(data: Data(), biometricState: Data(), context: LAContext())
            #expect(addQuery[kSecUseDataProtectionKeychain as String] as? Bool == true)
        }

        @Test func `the attributes of an update don't select a keychain`() {
            #expect([KeychainCriterion.data(Data()), .label("Label")].attributeValues.count == 2)
        }

        private func needsDataProtectionKeychain(_ body: () throws -> some Any) -> Bool {
            do {
                _ = try body()
                return false
            } catch KeychainError.dataProtectionKeychainRequired {
                return true
            } catch {
                return false
            }
        }

        @Test(.requiresKeychain) func `handles the login keychain can't support always throw`() throws {
            let accessControl = try #require(
                SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, nil)
            )
            let url = try #require(URL(string: "https://example.com"))
            let handles = [
                KeychainPassword.generic(service: service, account: "user", protection: .accessControl(accessControl)),
                KeychainPassword.generic(service: service, account: "user", synchronizable: true),
                KeychainPassword.internet(url: url, account: "user", protection: .accessControl(accessControl)),
                KeychainPassword.internet(url: url, account: "user", synchronizable: true)
            ]
            for handle in handles {
                #expect(needsDataProtectionKeychain { try handle.getData() })
                #expect(needsDataProtectionKeychain { try handle.set(string: "secret") })
                #expect(needsDataProtectionKeychain { try handle.remove() })
            }
        }

        @Test(.requiresKeychain) func `criteria the login keychain can't support always throw`() throws {
            let accessControl = try #require(
                SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, nil)
            )
            let item: [KeychainCriterion] = [.securityClass(.genericPassword), .service(service), .account("user")]
            for criteria in [item + [.synchronizable(true)], item + [.accessControl(accessControl)]] {
                #expect(needsDataProtectionKeychain { try criteria.create(data: Data()) })
                #expect(needsDataProtectionKeychain { try criteria.createOrUpdate(data: Data()) })
                #expect(needsDataProtectionKeychain { try criteria.update(data: Data()) })
                #expect(needsDataProtectionKeychain { try criteria.delete() })
                #expect(needsDataProtectionKeychain { try criteria.exists() })
                #expect(needsDataProtectionKeychain { try criteria.retrieve() })
            }
        }

        @Test func `the later criterion decides whether the login keychain is enough`() {
            let criteria: [KeychainCriterion] = [.synchronizable(true), .synchronizable(false)]
            #expect(!needsDataProtectionKeychain { try criteria.checkedQuery() })
            #expect(!needsDataProtectionKeychain { try [KeychainCriterion.synchronizableAny].checkedQuery() })
            #expect(!needsDataProtectionKeychain {
                try [KeychainCriterion.synchronizable(true), .useDataProtectionKeychain].checkedQuery()
            })
        }

        /// A provider can hand out contexts that the user authenticated for one use.
        @Test(.requiresKeychain) func `an operation asks for one authentication context`() throws {
            let count = Mutex(0)
            let password = KeychainPassword.generic(service: service, account: "user", contextProvider: {
                count.withLock { $0 += 1 }
                return LAContext()
            })
            _ = try password.getData()
            #expect(count.withLock { $0 } == 1)
            try password.set(string: "secret")
            #expect(count.withLock { $0 } == 2)
            try password.remove()
            #expect(count.withLock { $0 } == 3)
        }

        @Test(.requiresKeychain) func `the login keychain ignores accessibility and access groups`() throws {
            let password = KeychainPassword.generic(
                service: service, account: "user", accessGroup: "group.example", protection: .accessibility(.whenUnlockedThisDeviceOnly)
            )
            defer { try? password.remove() }
            try password.set(string: "secret")
            #expect(try KeychainPassword.generic(service: service, account: "user").getString() == "secret")
        }
    }
#endif
