#if os(macOS) || os(iOS)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct QueryBuildingTests {

        @Test func `basic query contains security class`() throws {
            let criteria: [KeychainCriterion] = [
                .securityClass(.genericPassword)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
        }

        @Test func `query contains service`() throws {
            let criteria: [KeychainCriterion] = [
                .service("com.test.app")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrService as String] as? String == "com.test.app")
        }

        @Test func `query contains account`() throws {
            let criteria: [KeychainCriterion] = [
                .account("user@example.com")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrAccount as String] as? String == "user@example.com")
        }

        @Test func `query contains synchronizable true`() throws {
            let criteria: [KeychainCriterion] = [
                .synchronizable(true)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let syncValue = try #require(query[kSecAttrSynchronizable as String] as? Bool)
            #expect(syncValue)
        }

        @Test func `query contains synchronizable false`() throws {
            let criteria: [KeychainCriterion] = [
                .synchronizable(false)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let syncValue = try #require(query[kSecAttrSynchronizable as String] as? Bool)
            #expect(!syncValue)
        }

        @Test func `query omits synchronizable when nil`() throws {
            let criteria: [KeychainCriterion] = [
                .synchronizable(nil)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrSynchronizable as String] == nil)
        }

        @Test(arguments: [KeychainCriterion.synchronizable(true), .synchronizable(false), .synchronizableAny])
        func `later nil synchronizable removes earlier value`(earlier: KeychainCriterion) throws {
            let criteria: [KeychainCriterion] = [
                .account("user@example.com"),
                earlier,
                .synchronizable(nil)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrSynchronizable as String] == nil)
            #expect(query[kSecAttrAccount as String] as? String == "user@example.com")
        }

        @Test func `query contains access group`() throws {
            let criteria: [KeychainCriterion] = [
                .accessGroup("group.com.test")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrAccessGroup as String] as? String == "group.com.test")
        }

        @Test func `query contains limit one`() throws {
            let criteria: [KeychainCriterion] = [
                .limitOne
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let limitValue = try #require(query[kSecMatchLimit as String] as? String)
            #expect(limitValue == kSecMatchLimitOne as String)
        }

        @Test func `query contains limit all`() throws {
            let criteria: [KeychainCriterion] = [
                .limitAll
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let limitValue = try #require(query[kSecMatchLimit as String] as? String)
            #expect(limitValue == kSecMatchLimitAll as String)
        }

        @Test func `query contains return attributes true`() throws {
            let criteria: [KeychainCriterion] = [
                .returnAttributes(true)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let attrValue = try #require(query[kSecReturnAttributes as String] as? Bool)
            #expect(attrValue)
        }

        @Test func `query contains return attributes false`() throws {
            let criteria: [KeychainCriterion] = [
                .returnAttributes(false)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let attrValue = try #require(query[kSecReturnAttributes as String] as? Bool)
            #expect(!attrValue)
        }

        @Test func `query contains return data true`() throws {
            let criteria: [KeychainCriterion] = [
                .returnData(true)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let dataValue = try #require(query[kSecReturnData as String] as? Bool)
            #expect(dataValue)
        }

        @Test func `query contains return data false`() throws {
            let criteria: [KeychainCriterion] = [
                .returnData(false)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let dataValue = try #require(query[kSecReturnData as String] as? Bool)
            #expect(!dataValue)
        }

        @Test func `query contains data`() throws {
            let testData = try #require("secret".data(using: .utf8))
            let criteria: [KeychainCriterion] = [
                .data(testData)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecValueData as String] as? Data == testData)
        }

        @Test func `query contains description`() throws {
            let criteria: [KeychainCriterion] = [
                .description("Test description")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrDescription as String] as? String == "Test description")
        }

        @Test func `query contains label`() throws {
            let criteria: [KeychainCriterion] = [
                .label("Test label")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrLabel as String] as? String == "Test label")
        }

        @Test func `query contains comment`() throws {
            let criteria: [KeychainCriterion] = [
                .comment("Test comment")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrComment as String] as? String == "Test comment")
        }

        @Test func `query contains accessibility`() throws {
            let criteria: [KeychainCriterion] = [
                .accessible(.whenUnlocked)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            let accessValue = try #require(query[kSecAttrAccessible as String] as? String)
            #expect(accessValue == kSecAttrAccessibleWhenUnlocked as String)
        }

        @Test func `query contains url host`() throws {
            let criteria: [KeychainCriterion] = [
                .urlHost("example.com")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrServer as String] as? String == "example.com")
        }

        @Test func `query contains url scheme`() throws {
            let criteria: [KeychainCriterion] = [
                .urlScheme(.https)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTPS as String)
        }

        @Test func `query contains url port`() throws {
            let criteria: [KeychainCriterion] = [
                .urlPort(8080)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 8080)
        }

        @Test func `query contains url path`() throws {
            let criteria: [KeychainCriterion] = [
                .urlPath("/api/v1")
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrPath as String] as? String == "/api/v1")
        }

        @Test func `query contains url authentication type`() throws {
            let criteria: [KeychainCriterion] = [
                .urlAuthenticationType(.httpBasic)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrAuthenticationType as String] as? String == kSecAttrAuthenticationTypeHTTPBasic as String)
        }

        @Test func `query contains URL with HTTPS`() throws {
            let url = try #require(URL(string: "https://example.com:8443/api"))
            let criteria: [KeychainCriterion] = [
                .url(url, .httpBasic)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTPS as String)
            #expect(query[kSecAttrServer as String] as? String == "example.com")
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 8443)
            #expect(query[kSecAttrPath as String] as? String == "/api")
            #expect(query[kSecAttrAuthenticationType as String] as? String == kSecAttrAuthenticationTypeHTTPBasic as String)
        }

        @Test func `query contains URL with HTTP`() throws {
            let url = try #require(URL(string: "http://example.com/path"))
            let criteria: [KeychainCriterion] = [
                .url(url)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTP as String)
            #expect(query[kSecAttrServer as String] as? String == "example.com")
        }

        @Test func `query contains URL with FTP`() throws {
            let url = try #require(URL(string: "ftp://files.example.com"))
            let criteria: [KeychainCriterion] = [
                .url(url)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolFTP as String)
        }

        @Test func `query contains URL with SSH`() throws {
            let url = try #require(URL(string: "ssh://server.example.com"))
            let criteria: [KeychainCriterion] = [
                .url(url)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolSSH as String)
        }

        @Test func `query keeps root path for root URL`() throws {
            let url = try #require(URL(string: "https://example.com/"))
            let criteria: [KeychainCriterion] = [
                .url(url)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrPath as String] as? String == "/")
        }

        @Test func `complete generic password query`() throws {
            let criteria: [KeychainCriterion] = [
                .securityClass(.genericPassword),
                .service("com.test.app"),
                .account("user@example.com"),
                .accessible(.whenUnlockedThisDeviceOnly),
                .synchronizable(false)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
            #expect(query[kSecAttrService as String] as? String == "com.test.app")
            #expect(query[kSecAttrAccount as String] as? String == "user@example.com")
            let accessValue = try #require(query[kSecAttrAccessible as String] as? String)
            #expect(accessValue == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
            let syncValue = try #require(query[kSecAttrSynchronizable as String] as? Bool)
            #expect(!syncValue)
        }

        @Test func `complete internet password query`() throws {
            let criteria: [KeychainCriterion] = [
                .securityClass(.internetPassword),
                .service("com.test.app"),
                .account("user@example.com"),
                .urlHost("api.example.com"),
                .urlScheme(.https),
                .urlPort(443),
                .urlAuthenticationType(.httpBasic)
            ]
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecClass as String] as? String == kSecClassInternetPassword as String)
            #expect(query[kSecAttrService as String] as? String == "com.test.app")
            #expect(query[kSecAttrAccount as String] as? String == "user@example.com")
            #expect(query[kSecAttrServer as String] as? String == "api.example.com")
            #expect(query[kSecAttrProtocol as String] as? String == kSecAttrProtocolHTTPS as String)
            #expect((query[kSecAttrPort as String] as? NSNumber)?.intValue == 443)
            #expect(query[kSecAttrAuthenticationType as String] as? String == kSecAttrAuthenticationTypeHTTPBasic as String)
        }
    }
#endif
