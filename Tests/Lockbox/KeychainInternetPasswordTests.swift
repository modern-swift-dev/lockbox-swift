#if canImport(Security)
    import Foundation
    #if canImport(LocalAuthentication)
        import LocalAuthentication
    #endif
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct KeychainInternetPasswordTests {

        @Test(.requiresKeychain, arguments: [KeychainCriterion.InternetProtocol.ftp, .other(kSecAttrProtocolIMAP as String)])
        func `listed handle reads updates and deletes original item`(internetProtocol: KeychainCriterion.InternetProtocol) throws {
            let service = "LockboxTests.enumeration.\(UUID().uuidString)"
            let account = UUID().uuidString
            let criteria: [KeychainCriterion] = [
                .securityClass(.internetPassword),
                .securityDomain(service),
                .account(account),
                .urlHost("example.invalid"),
                .urlScheme(internetProtocol),
                .urlAuthenticationType(.default),
                .urlPort(0),
                .urlPath("")
            ]
            defer { try? criteria.delete() }
            try criteria.create(data: Data("original".utf8))
            let handles = try KeychainPassword.allInternetPassword(securityDomain: service)
            let handle = try #require(handles.first {
                let query = $0.criteria.query as NSDictionary
                return query[kSecAttrAccount as String] as? String == account
            })
            #expect(try handle.getString() == "original")
            try handle.set(string: "updated")
            #expect(try criteria.retrieve()?.data == Data("updated".utf8))
            try handle.remove()
            #expect(try !criteria.exists())
        }

        /// Other apps save internet passwords without an authentication type.
        @Test(.requiresKeychain) func `listed handle targets an item without an authentication type`() throws {
            let host = "\(UUID().uuidString.lowercased()).invalid"
            let bare: [KeychainCriterion] = [.securityClass(.internetPassword), .account("user"), .urlHost(host)]
            let typed = bare + [.urlAuthenticationType(.httpBasic)]
            defer {
                try? bare.delete()
            }
            try typed.create(data: Data("typed".utf8))
            try bare.create(data: Data("original".utf8))
            func handle() throws -> KeychainPassword {
                try #require(try KeychainPassword.allInternetPassword(server: host).first { try $0.getString() != "typed" })
            }

            let listed = try handle()
            #expect(try listed.getString() == "original")
            try listed.set(string: "updated")
            #expect(try listed.getString() == "updated")
            #expect(try KeychainPassword.allInternetPassword(server: host).count == 2)

            try listed.remove()
            #expect(try listed.getString() == nil)
            try listed.remove()
            #expect(try KeychainPassword.allInternetPassword(server: host).map { try $0.getString() } == ["typed"])

            // Setting a listed handle after its item is gone creates the same item again.
            try listed.set(string: "again")
            #expect(try listed.getString() == "again")
            #expect(try handle().getString() == "again")
            #expect(try typed.retrieve()?.data == Data("typed".utf8))
        }

        private let testDomain = "com.slkeychain.internet.\(UUID().uuidString)"

        private func cleanup(securityDomain: String, account: String, url: URL) {
            let password = KeychainPassword.internet(url: url, securityDomain: securityDomain, account: account)
            try? password.remove()
        }

        @Test func `internet password creation with HTTPS`() throws {
            let url = try #require(URL(string: "https://api.example.com/auth"))
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            #expect(!password.criteria.isEmpty)

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecClass as String] as? String == kSecClassInternetPassword as String)
            // Internet passwords have no service attribute; iOS rejects it.
            #expect(query[kSecAttrService as String] == nil)
            #expect(query[kSecAttrSecurityDomain as String] as? String == testDomain)
            #expect(query[kSecAttrAccount as String] as? String == account)
            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTPS as String)
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 443)
            #expect(query[kSecAttrServer as String] as? String == "api.example.com")
            #expect(query[kSecAttrPath as String] as? String == "/auth")
        }

        @Test func `internet password creation with HTTP`() throws {
            let url = try #require(URL(string: "http://example.com/login"))
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTP as String)
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 80)
        }

        @Test func `internet password creation with custom port`() throws {
            let url = try #require(URL(string: "https://api.example.com:8443/auth"))
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 8443)
        }

        @Test func `internet password creation with nil scheme defaults to HTTPS`() throws {
            var components = URLComponents()
            components.host = "api.example.com"
            components.path = "/auth"
            let url = try #require(components.url)
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTPS as String)
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 443)
            #expect(query[kSecAttrServer as String] as? String == "api.example.com")
            #expect(query[kSecAttrPath as String] as? String == "/auth")
        }

        @Test func `internet password creation with root path uses slash`() throws {
            let url = try #require(URL(string: "https://api.example.com"))
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrPath as String] as? String == "/")
        }

        @Test func `internet password creation with unknown scheme matches no protocol and port`() throws {
            let url = try #require(URL(string: "custom://api.example.com/auth"))
            let account = "test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(
                url: url,
                authenticationType: .httpBasic,
                securityDomain: testDomain,
                account: account
            )

            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrProtocol as String] as? NSNumber == 0)
            #expect(query[kSecAttrPort as String] as? NSNumber == 0)
            #expect(query[kSecAttrServer as String] as? String == "api.example.com")
            #expect(query[kSecAttrPath as String] as? String == "/auth")
            #expect(query[kSecAttrAuthenticationType as String] as? String == kSecAttrAuthenticationTypeHTTPBasic as String)
        }

        #if canImport(LocalAuthentication) && !os(tvOS)
            @Test func `internet password creation with security options adds query keys`() throws {
                let url = try #require(URL(string: "https://api.example.com/auth"))
                let account = "test_\(UUID().uuidString)"
                let accessGroup = "ABC123.com.example.shared"
                var error: Unmanaged<CFError>?
                let accessControl = try #require(SecAccessControlCreateWithFlags(
                    nil,
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    .userPresence,
                    &error
                ))
                let password = KeychainPassword.internet(
                    url: url,
                    authenticationType: .httpDigest,
                    securityDomain: testDomain,
                    account: account,
                    accessGroup: accessGroup,
                    synchronizable: true,
                    protection: .accessControl(accessControl),
                    contextProvider: { LAContext() }
                )

                let query = try #require(password.criteria.query as? [String: AnyObject])
                #expect(query[kSecAttrAccessGroup as String] as? String == accessGroup)
                let synchronizable = try #require(query[kSecAttrSynchronizable as String] as? Bool)
                #expect(synchronizable)
                #expect(query[kSecAttrAuthenticationType as String] as? String == kSecAttrAuthenticationTypeHTTPDigest as String)
                #expect(query[kSecAttrAccessControl as String] == nil)
                #expect(query[kSecUseAuthenticationContext as String] is LAContext)
                let createQuery = try #require(password.createCriteria.query as? [String: AnyObject])
                #expect(createQuery[kSecAttrAccessControl as String] != nil)
            }
        #endif

        @Test(.requiresKeychain) func `internet password set and get`() throws {
            let url = try #require(URL(string: "https://api.test.com/auth"))
            let account = "inet_test_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            defer { cleanup(securityDomain: testDomain, account: account, url: url) }

            try password.set(string: "myInternetPassword")
            let retrieved = try password.getString()

            #expect(retrieved == "myInternetPassword")
        }

        @Test(.requiresKeychain) func `internet password update`() throws {
            let url = try #require(URL(string: "https://api.test.com/auth"))
            let account = "inet_update_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            defer { cleanup(securityDomain: testDomain, account: account, url: url) }

            try password.set(string: "initial")
            try password.set(string: "updated")
            let retrieved = try password.getString()

            #expect(retrieved == "updated")
        }

        @Test(.requiresKeychain) func `internet password remove`() throws {
            let url = try #require(URL(string: "https://api.test.com/auth"))
            let account = "inet_remove_\(UUID().uuidString)"
            let password = KeychainPassword.internet(url: url, securityDomain: testDomain, account: account)

            try password.set(string: "toBeRemoved")
            try password.remove()

            let retrieved = try password.getString()
            #expect(retrieved == nil)
        }

        /// URLs, and the security domain of another item that differs only by the attribute
        /// the handle under test lacks.
        @Test(.requiresKeychain, arguments: [
            ("https", "https", "realm"),
            ("sftp", "https", nil),
            ("sftp", "ftp", nil)
        ] as [(String, String, String?)])
        func `handle targets only its own item`(scheme: String, otherScheme: String, otherDomain: String?) throws {
            let host = "\(UUID().uuidString.lowercased()).invalid"
            let handle = KeychainPassword.internet(url: try #require(URL(string: "\(scheme)://\(host)/p")), account: "user")
            let other = KeychainPassword.internet(
                url: try #require(URL(string: "\(otherScheme)://\(host)/p")),
                securityDomain: otherDomain,
                account: "user"
            )
            defer {
                try? handle.remove()
                try? other.remove()
            }
            try other.set(string: "other")

            #expect(try handle.getString() == nil)
            try handle.set(string: "first")
            try handle.set(string: "second")
            #expect(try handle.getString() == "second")
            #expect(try other.getString() == "other")
            try handle.remove()
            #expect(try handle.getString() == nil)
            #expect(try other.getString() == "other")
        }

        /// Earlier versions created items without the attributes the URL lacks.
        @Test(.requiresKeychain, arguments: ["https", "ftp", "sftp"])
        func `handle finds items created without the missing attributes`(scheme: String) throws {
            let host = "\(UUID().uuidString.lowercased()).invalid"
            var earlier: [KeychainCriterion] = [
                .securityClass(.internetPassword), .account("user"), .urlHost(host), .urlPath("/p"), .urlAuthenticationType(.default)
            ]
            if let internetProtocol = KeychainCriterion.InternetProtocol(urlScheme: scheme) {
                earlier.append(.urlScheme(internetProtocol))
                earlier += internetProtocol.defaultPort.map { [.urlPort($0)] } ?? []
            }
            defer { try? earlier.delete() }
            try earlier.create(data: Data("earlier".utf8))

            let handle = KeychainPassword.internet(url: try #require(URL(string: "\(scheme)://\(host)/p")), account: "user")
            #expect(try handle.getString() == "earlier")
            try handle.set(string: "updated")
            #expect(try earlier.retrieve()?.data == Data("updated".utf8))
            #expect(try KeychainPassword.allInternetPassword(server: host).map { try $0.getString() } == ["updated"])
        }

        /// A URL without a host, such as `mailto:`, must not match items that have one.
        @Test(.requiresKeychain) func `handle without host targets only items without host`() throws {
            let account = UUID().uuidString
            let path = "/\(account)"
            let hostless = KeychainPassword.internet(url: try #require(URL(string: "custom:\(path)")), account: account)
            let hosted = KeychainPassword.internet(url: try #require(URL(string: "custom://example.invalid\(path)")), account: account)
            defer {
                try? hostless.remove()
                try? hosted.remove()
            }
            try hosted.set(string: "hosted")

            #expect(try hostless.getString() == nil)
            try hostless.set(string: "hostless")
            #expect(try hostless.getString() == "hostless")
            #expect(try hosted.getString() == "hosted")
        }
    }

#endif
