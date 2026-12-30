#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct KeychainRecordTests {

        @Test(arguments: [kSecAttrProtocolFTP as String, kSecAttrProtocolIMAP as String]) func `internet identity preserves stored attributes`(protocolValue: String) throws {
            let attributes: [String: AnyObject] = [
                kSecClass as String: kSecClassInternetPassword,
                kSecAttrSecurityDomain as String: "namespace" as NSString,
                kSecAttrAccount as String: "account" as NSString,
                kSecAttrServer as String: "example.com" as NSString,
                kSecAttrProtocol as String: protocolValue as NSString,
                kSecAttrAuthenticationType as String: "custom" as NSString,
                kSecAttrPath as String: "" as NSString,
                kSecAttrPort as String: NSNumber(value: 0),
                kSecAttrAccessGroup as String: "group" as NSString,
                kSecAttrSynchronizable as String: NSNumber(value: false)
            ]
            let handle = try #require(KeychainPassword.internetPasswords(from: [attributes], useDataProtectionKeychain: false).first)
            let query = try #require(handle.criteria.query as? [String: AnyObject])
            #expect(NSDictionary(dictionary: query).isEqual(to: attributes))
        }

        // MARK: - Basic Attribute Parsing

        @Test func `init with empty dictionary uses defaults`() {
            let record = KeychainRecord([:])

            #expect(record.service == "")
            #expect(record.account == "")
            #expect(record.creation == nil)
            #expect(record.lastUpdate == nil)
            #expect(record.itemDescription == "")
            #expect(record.comment == "")
            #expect(record.label == "")
            #expect(record.data == nil)
            #expect(record.urlScheme == nil)
            #expect(record.urlHost == nil)
            #expect(record.urlPort == nil)
            #expect(record.urlPath == nil)
            #expect(record.authenticationType == nil)
        }

        @Test func `init parses service`() {
            let attributes: [String: AnyObject] = [
                kSecAttrService as String: "com.test.service" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.service == "com.test.service")
        }

        @Test func `init parses account`() {
            let attributes: [String: AnyObject] = [
                kSecAttrAccount as String: "user@example.com" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.account == "user@example.com")
        }

        @Test func `init parses creation date`() {
            let creationDate = Date(timeIntervalSince1970: 1_700_000_000)
            let attributes: [String: AnyObject] = [
                kSecAttrCreationDate as String: creationDate as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.creation == creationDate)
        }

        @Test func `init parses last update date`() {
            let lastUpdate = Date(timeIntervalSince1970: 1_700_100_000)
            let attributes: [String: AnyObject] = [
                kSecAttrModificationDate as String: lastUpdate as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.lastUpdate == lastUpdate)
        }

        @Test func `init parses description`() {
            let attributes: [String: AnyObject] = [
                kSecAttrDescription as String: "Test Description" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.itemDescription == "Test Description")
        }

        @Test func `init parses comment`() {
            let attributes: [String: AnyObject] = [
                kSecAttrComment as String: "Test Comment" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.comment == "Test Comment")
        }

        @Test func `init parses label`() {
            let attributes: [String: AnyObject] = [
                kSecAttrLabel as String: "Test Label" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.label == "Test Label")
        }

        @Test func `init parses data`() throws {
            let testData = try #require("secret password".data(using: .utf8))
            let attributes: [String: AnyObject] = [
                kSecValueData as String: testData as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.data == testData)
        }

        // MARK: - URL Attribute Parsing

        @Test func `init parses url scheme`() {
            let attributes: [String: AnyObject] = [
                kSecAttrProtocol as String: (kSecAttrProtocolHTTPS as String) as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.urlScheme == kSecAttrProtocolHTTPS as String)
        }

        @Test func `init parses url host`() {
            let attributes: [String: AnyObject] = [
                kSecAttrServer as String: "api.example.com" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.urlHost == "api.example.com")
        }

        @Test func `init parses url port`() {
            let attributes: [String: AnyObject] = [
                kSecAttrPort as String: NSNumber(value: 8080) as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.urlPort == 8080)
        }

        @Test func `init parses url path`() {
            let attributes: [String: AnyObject] = [
                kSecAttrPath as String: "/api/v1/users" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.urlPath == "/api/v1/users")
        }

        // MARK: - Authentication Type Parsing

        @Test func `init parses authentication type NTLM`() {
            let attributes: [String: AnyObject] = [
                kSecAttrAuthenticationType as String: (kSecAttrAuthenticationTypeNTLM as String) as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.authenticationType?.queryValue == KeychainCriterion.AuthenticationType.ntlm.queryValue)
        }

        @Test func `init parses authentication type HTTP basic`() {
            let attributes: [String: AnyObject] = [
                kSecAttrAuthenticationType as String: (kSecAttrAuthenticationTypeHTTPBasic as String) as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.authenticationType?.queryValue == KeychainCriterion.AuthenticationType.httpBasic.queryValue)
        }

        @Test func `init parses authentication type HTML form`() {
            let attributes: [String: AnyObject] = [
                kSecAttrAuthenticationType as String: (kSecAttrAuthenticationTypeHTMLForm as String) as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.authenticationType?.queryValue == KeychainCriterion.AuthenticationType.htmlForm.queryValue)
        }

        // MARK: - URL Computed Property

        @Test func `url property preserves missing scheme`() {
            let attributes: [String: AnyObject] = [
                kSecAttrServer as String: "example.com" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.url?.scheme == nil)
            #expect(record.url?.host == "example.com")
        }

        @Test(arguments: [
            KeychainCriterion.InternetProtocol.http, .https, .ftp, .ftps, .smb, .ssh
        ]) func `url preserves protocol`(_ internetProtocol: KeychainCriterion.InternetProtocol) throws {
            let record = KeychainRecord([
                kSecAttrProtocol as String: internetProtocol.queryValue as NSString,
                kSecAttrServer as String: "example.com" as NSString,
                kSecAttrPath as String: "/file" as NSString,
                kSecAttrPort as String: NSNumber(value: 1234)
            ])
            let url = try #require(record.url)
            #expect(url.scheme == internetProtocol.urlScheme)
            #expect(url.port == 1234)
            #expect(url.path == "/file")
        }

        @Test func `url does not invent scheme for unknown protocol`() {
            let record = KeychainRecord([
                kSecAttrProtocol as String: "unknown" as NSString,
                kSecAttrServer as String: "example.com" as NSString
            ])
            #expect(record.url == nil)
            #expect(KeychainRecord([:]).url == nil)
        }

        @Test func `url property returns HTTP for HTTP scheme`() {
            let attributes: [String: AnyObject] = [
                kSecAttrProtocol as String: (kSecAttrProtocolHTTP as String) as AnyObject,
                kSecAttrServer as String: "example.com" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.url?.scheme == "http")
            #expect(record.url?.host == "example.com")
        }

        @Test func `url property includes port`() {
            let attributes: [String: AnyObject] = [
                kSecAttrServer as String: "example.com" as AnyObject,
                kSecAttrPort as String: NSNumber(value: 8443) as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.url?.port == 8443)
        }

        @Test func `url property includes path`() {
            let attributes: [String: AnyObject] = [
                kSecAttrServer as String: "example.com" as AnyObject,
                kSecAttrPath as String: "/api/auth" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.url?.path == "/api/auth")
        }

        @Test func `url property with empty path`() {
            let attributes: [String: AnyObject] = [
                kSecAttrServer as String: "example.com" as AnyObject
            ]
            let record = KeychainRecord(attributes)

            #expect(record.url?.path == "")
        }

        @Test func `url property builds complete URL`() {
            let attributes: [String: AnyObject] = [
                kSecAttrProtocol as String: (kSecAttrProtocolHTTPS as String) as AnyObject,
                kSecAttrServer as String: "api.example.com" as AnyObject,
                kSecAttrPort as String: NSNumber(value: 8443) as AnyObject,
                kSecAttrPath as String: "/v1/auth" as AnyObject
            ]
            let record = KeychainRecord(attributes)
            let url = record.url

            #expect(url?.scheme == "https")
            #expect(url?.host == "api.example.com")
            #expect(url?.port == 8443)
            #expect(url?.path == "/v1/auth")
        }

        /// The URL of an item saved for a URL, as Keychain Services reports its attributes.
        @Test(arguments: [
            "https://[::1]:8443/x",
            "https://[2001:db8::1]:443/x",
            "ssh://host.example.com/x",
            "ftp://files.example.com:2121/pub"
        ])
        func `url round trips through its keychain attributes`(string: String) throws {
            let url = try #require(URL(string: string))
            let attributes = try #require([KeychainCriterion.url(url)].query as? [String: AnyObject])

            #expect(KeychainRecord(attributes).url == url)
        }

        // MARK: - Complete Record Parsing

        @Test func `init parses complete generic password attributes`() throws {
            let creationDate = Date(timeIntervalSince1970: 1_700_000_000)
            let modificationDate = Date(timeIntervalSince1970: 1_700_100_000)
            let secretData = try #require("mySecretPassword123".data(using: .utf8))

            let attributes: [String: AnyObject] = [
                kSecAttrService as String: "com.myapp.auth" as AnyObject,
                kSecAttrAccount as String: "john.doe@example.com" as AnyObject,
                kSecAttrCreationDate as String: creationDate as AnyObject,
                kSecAttrModificationDate as String: modificationDate as AnyObject,
                kSecAttrDescription as String: "User login credentials" as AnyObject,
                kSecAttrComment as String: "Primary account" as AnyObject,
                kSecAttrLabel as String: "MyApp Login" as AnyObject,
                kSecValueData as String: secretData as AnyObject
            ]

            let record = KeychainRecord(attributes)

            #expect(record.service == "com.myapp.auth")
            #expect(record.account == "john.doe@example.com")
            #expect(record.creation == creationDate)
            #expect(record.lastUpdate == modificationDate)
            #expect(record.itemDescription == "User login credentials")
            #expect(record.comment == "Primary account")
            #expect(record.label == "MyApp Login")
            #expect(record.data == secretData)
        }

        @Test func `init parses complete internet password attributes`() throws {
            let secretData = try #require("api_token_xyz".data(using: .utf8))

            let attributes: [String: AnyObject] = [
                kSecAttrService as String: "com.myapp.api" as AnyObject,
                kSecAttrAccount as String: "api_user" as AnyObject,
                kSecAttrProtocol as String: (kSecAttrProtocolHTTPS as String) as AnyObject,
                kSecAttrServer as String: "api.service.com" as AnyObject,
                kSecAttrPort as String: NSNumber(value: 443) as AnyObject,
                kSecAttrPath as String: "/oauth/token" as AnyObject,
                kSecAttrAuthenticationType as String: (kSecAttrAuthenticationTypeHTTPBasic as String) as AnyObject,
                kSecValueData as String: secretData as AnyObject
            ]

            let record = KeychainRecord(attributes)

            #expect(record.service == "com.myapp.api")
            #expect(record.account == "api_user")
            #expect(record.urlScheme == kSecAttrProtocolHTTPS as String)
            #expect(record.urlHost == "api.service.com")
            #expect(record.urlPort == 443)
            #expect(record.urlPath == "/oauth/token")
            #expect(record.authenticationType?.queryValue == KeychainCriterion.AuthenticationType.httpBasic.queryValue)
            #expect(record.data == secretData)

            let url = record.url
            #expect(url?.absoluteString == "https://api.service.com:443/oauth/token")
        }
    }
#endif
