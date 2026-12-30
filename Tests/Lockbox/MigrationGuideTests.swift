#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    /// Runs the samples of the Lockbox 2 migration guide,
    /// `Documentation/Site/documentation/migrating-to-2/index.md`.
    ///
    /// Keep the samples and these tests the same.
    @Suite(.serialized) struct MigrationGuideTests {

        private let host = "\(UUID().uuidString.lowercased()).example"
        private let account = "person@example.com"

        /// Moves an item saved by Lockbox 1.x to its new identity.
        private func move(_ old: KeychainPassword, to new: KeychainPassword) throws {
            guard try new.getData() == nil, let secret = try old.getData() else {
                return
            }
            try new.set(data: secret)
            try old.remove()
        }

        /// Adds an item with exactly the attributes Lockbox 1.x wrote.
        private func addLockbox1Item(_ attributes: [CFString: Any], secret: String) throws {
            var item: [CFString: Any] = [
                kSecClass: kSecClassInternetPassword,
                kSecAttrServer: host,
                kSecAttrAccount: account,
                kSecUseDataProtectionKeychain: false,
                kSecValueData: Data(secret.utf8)
            ]
            item.merge(attributes) { $1 }
            try #require(KeychainServices.add(item as CFDictionary) == errSecSuccess)
        }

        private func withOtherLogins(_ body: () throws -> Void) throws {
            let others = try [
                KeychainPassword.internet(url: #require(URL(string: "https://\(host)")), account: account),
                KeychainPassword.internet(url: #require(URL(string: "https://\(host):8443/admin")), account: account),
                KeychainPassword.internet(url: #require(URL(string: "sftp://\(host)")), securityDomain: "realm", account: account)
            ]
            defer {
                for password in (try? KeychainPassword.allInternetPassword(server: host)) ?? [] {
                    try? password.remove()
                }
            }
            for (index, password) in others.enumerated() {
                try password.set(string: "other \(index)")
            }

            try body()

            for (index, password) in others.enumerated() {
                #expect(try password.getString() == "other \(index)")
            }
            #expect(try KeychainPassword.allInternetPassword(server: host).count == others.count + 1)
        }

        @Test(.requiresKeychain) func `lockbox 2 guide moves only the intended URL item`() throws {
            try withOtherLogins {
                try addLockbox1Item([kSecAttrPath: "/", kSecAttrAuthenticationType: kSecAttrAuthenticationTypeDefault], secret: "ssh")

                let url = try #require(URL(string: "ssh://\(host)"))
                let handle = KeychainPassword.internet(url: url, account: account)
                let lockbox1Item = KeychainPassword(criteria: handle.criteria + [
                    .urlHost(host),
                    .urlScheme(.other("")),
                    .urlPort(0),
                    .securityDomain("")
                ])
                try move(lockbox1Item, to: handle)

                #expect(try handle.getString() == "ssh")
                #expect(try lockbox1Item.getData() == nil)
            }
        }

        @Test(.requiresKeychain) func `lockbox 2 guide moves only the intended criteria item`() throws {
            try withOtherLogins {
                try addLockbox1Item(
                    [kSecAttrProtocol: kSecAttrProtocolHTTPS, kSecAttrAuthenticationType: kSecAttrAuthenticationTypeHTMLForm],
                    secret: "criteria"
                )

                let item: [KeychainCriterion] = try [
                    .securityClass(.internetPassword),
                    .url(#require(URL(string: "https://\(host)")), .htmlForm),
                    .account(account),
                    .securityDomain("")
                ]
                let lockbox1CriteriaItem = item + [.urlHost(host), .urlPort(0), .urlPath("")]
                try move(KeychainPassword(criteria: lockbox1CriteriaItem), to: KeychainPassword(criteria: item))

                #expect(try item.retrieve()?.data == Data("criteria".utf8))
                #expect(try !lockbox1CriteriaItem.exists())
            }
        }
    }
#endif
