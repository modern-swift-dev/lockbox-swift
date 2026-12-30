#if canImport(Security)
    import Foundation
    #if canImport(LocalAuthentication)
        import LocalAuthentication
    #endif
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct KeychainPasswordGenericTests {

        private let testService = "com.slkeychain.test.\(UUID().uuidString)"

        private func cleanup(service: String, account: String) {
            let password = KeychainPassword.generic(service: service, account: account)
            try? password.remove()
        }

        @Test func `generic password creation`() throws {
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            #expect(!password.criteria.isEmpty)

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
            #expect(query[kSecAttrService as String] as? String == testService)
            #expect(query[kSecAttrAccount as String] as? String == account)
        }

        @Test func `generic password with access group`() throws {
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.generic(
                service: testService,
                account: account,
                accessGroup: "group.com.test"
            )

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrAccessGroup as String] as? String == "group.com.test")
        }

        @Test func `generic password with synchronizable`() throws {
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.generic(
                service: testService,
                account: account,
                synchronizable: true
            )

            let query = try #require(password.criteria.query as? [String: AnyObject])
            let syncValue = try #require(query[kSecAttrSynchronizable as String] as? Bool)
            #expect(syncValue)
        }

        @Test(.requiresKeychain) func `set and get string`() throws {
            let account = "test_string_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            defer { cleanup(service: testService, account: account) }

            try password.set(string: "mySecretPassword")
            let retrieved = try password.getString()

            #expect(retrieved == "mySecretPassword")
        }

        @Test(.requiresKeychain) func `set and get data`() throws {
            let account = "test_data_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            defer { cleanup(service: testService, account: account) }

            let testData = Data([0x01, 0x02, 0x03, 0x04, 0x05])
            try password.set(data: testData)
            let retrieved = try password.getData()

            #expect(retrieved == testData)
        }

        @Test(.requiresKeychain) func `update existing string`() throws {
            let account = "test_update_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            defer { cleanup(service: testService, account: account) }

            try password.set(string: "initialPassword")
            try password.set(string: "updatedPassword")
            let retrieved = try password.getString()

            #expect(retrieved == "updatedPassword")
        }

        @Test(.requiresKeychain) func `remove password`() throws {
            let account = "test_remove_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            try password.set(string: "toBeRemoved")
            try password.remove()

            let retrieved = try password.getString()
            #expect(retrieved == nil)
        }

        @Test(.requiresKeychain) func `write attributes are stored and replaced on update`() throws {
            let account = "test_attributes_\(UUID().uuidString)"
            defer { cleanup(service: testService, account: account) }

            let first = KeychainPassword.generic(
                service: testService,
                account: account,
                protection: .accessibility(.whenUnlocked),
                label: "First label",
                comment: "First comment",
                description: "First description"
            )
            try first.set(string: "first")

            let second = KeychainPassword.generic(
                service: testService,
                account: account,
                protection: .accessibility(.afterFirstUnlock),
                label: "Second label",
                comment: "Second comment",
                description: "Second description"
            )
            try second.set(string: "second")

            let record = try #require(try second.retrieve())
            #expect(record.label == "Second label")
            #expect(record.comment == "Second comment")
            #expect(record.itemDescription == "Second description")
            #expect(try first.getString() == "second")
        }

        @Test(.requiresKeychain) func `remove missing item succeeds`() throws {
            let account = "missing_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            try password.remove()
            try password.set(string: "value")
            try password.remove()
            try password.remove()

            #expect(try password.getString() == nil)
        }

        @Test(.requiresKeychain) func `criteria delete of missing item still throws item not found`() {
            let password = KeychainPassword.generic(service: testService, account: "missing_\(UUID().uuidString)")

            #expect(throws: KeychainError.itemNotFound) {
                try password.criteria.delete()
            }
        }

        @Test(.requiresKeychain, arguments: ["", "héllo wörld 🔐", "line\nbreak\u{0}nul"])
        func `string round trips as UTF-8`(value: String) throws {
            let account = "utf8_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)
            defer { cleanup(service: testService, account: account) }

            try password.set(string: value)

            #expect(try password.getString() == value)
            #expect(try password.getData() == Data(value.utf8))
        }

        @Test(.requiresKeychain) func `get string throws invalid UTF-8 when data is not UTF-8`() throws {
            let account = "invalid_utf8_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)
            defer { cleanup(service: testService, account: account) }

            try password.set(data: Data([0xFF, 0xFE]))

            do {
                _ = try password.getString()
                Issue.record("Expected invalid UTF-8")
            } catch {
                guard case .invalidUTF8 = error else {
                    Issue.record("Unexpected error: \(error)")
                    return
                }
            }
            #expect(try password.getData() == Data([0xFF, 0xFE]))
        }

        @Test(.requiresKeychain) func `get string returns nil when not exists`() throws {
            let account = "nonexistent_\(UUID().uuidString)"
            let password = KeychainPassword.generic(service: testService, account: account)

            let retrieved = try password.getString()
            #expect(retrieved == nil)
        }

        @Test(.requiresKeychain) func `an empty value replaces the old one`() throws {
            let url = try #require(URL(string: "https://\(UUID().uuidString.lowercased()).invalid/login"))
            for password in [
                KeychainPassword.generic(service: testService, account: "empty"),
                KeychainPassword.internet(url: url, account: "empty")
            ] {
                defer { try? password.remove() }
                let labeled = KeychainPassword(criteria: password.criteria, attributes: [.label("Label"), .comment("Comment")])
                try labeled.set(string: "old")

                try password.set(string: "")
                let record = try #require(try password.criteria.retrieve())
                #expect(record.data == Data())
                // Attributes the write doesn't mention stay as they are.
                #expect(record.label == "Label")
                #expect(record.comment == "Comment")

                try password.set(string: "new")
                try password.criteria.update(data: Data())
                #expect(try password.getData() == Data())
                try password.set(string: "newer")
                #expect(try password.getString() == "newer")
            }
        }
    }

#endif
