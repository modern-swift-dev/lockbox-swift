#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    /// A URL leads to its own login, and a record's URL leads back to its own item.
    struct URLIdentityTests {

        private func query(_ string: String) throws -> [String: AnyObject] {
            let url = try #require(URL(string: string))
            return try #require([KeychainCriterion.url(url)].query as? [String: AnyObject])
        }

        private func path(_ string: String) throws -> String? {
            try query(string)[kSecAttrPath as String] as? String
        }

        private func host(_ string: String) throws -> String? {
            try query(string)[kSecAttrServer as String] as? String
        }

        @Test func `a path that isn't text identifies no other item`() throws {
            let invalid = [
                "https://example.com/a/%FF/b", "https://example.com/%FF", "https://example.com/a/%FE/b", "https://example.com/%00", "example.com/%FF/c"
            ]
            // `%25FF` is the text `%FF`.
            let valid = ["https://example.com/", "https://example.com/a/%25FF/b", "https://example.com/%25FF"]

            let paths = try (invalid + valid).map { try path($0) }

            #expect(Set(paths).count == paths.count, "\(paths)")
            #expect(try path("example.com/%FF") == path("https://example.com/%FF"))
        }

        @Test(arguments: [
            "example.com/a[b]%5B", "[::1]/a%5Bb", "[::1]:8080/a%2Fb", "[fe80::1%25en0]/x", "bücher.example/x", "bücher.example/a%5Bb",
            "BÜCHER.example", "b%C3%BCcher.example/a%3Fb", "ex%61mple.com/x", "日本.jp/パス?q=1", "example.com/%255B", "example.com/a%3Ab#f"
        ])
        func `input without a scheme maps like https`(input: String) throws {
            let schemeless = try query(input)
            let https = try query("https://" + input)

            #expect(NSDictionary(dictionary: schemeless) == NSDictionary(dictionary: https))
        }

        @Test(arguments: [
            "https://bücher.example/x", "https://BÜCHER.example/x", "https://xn--bcher-kva.example/x", "https://XN--BCHER-KVA.example/x",
            "https://b%C3%BCcher.example/x", "bücher.example/x", "xn--bcher-kva.example/x"
        ])
        func `every form of a Unicode host is one host`(input: String) throws {
            #expect(try host(input) == "xn--bcher-kva.example")
            let password = KeychainPassword.internet(url: try #require(URL(string: input)), account: "user")
            let query = try #require(password.criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrServer as String] as? String == "xn--bcher-kva.example")
        }

        @Test(arguments: ["bücher.example", "BÜCHER.example", "xn--bcher-kva.example"])
        func `search finds a Unicode host in either form`(server: String) throws {
            let criteria = KeychainPassword.internetPasswordSearchCriteria(
                server: server,
                securityDomain: nil,
                accessGroup: nil,
                useDataProtectionKeychain: false
            )
            let query = try #require(criteria.query as? [String: AnyObject])
            #expect(query[kSecAttrServer as String] as? String == "xn--bcher-kva.example")
        }

        @Test(arguments: ["::1", "example.com", "192.0.2.1", "my server", "", "a/b"])
        func `search keeps other hosts as they are`(server: String) {
            #expect(KeychainCriterion.canonicalHost(server) == server)
        }

        /// The documented cases where different URLs share an item.
        @Test(arguments: [
            ("https://example.com/login", "https://example.com/login/"),
            ("https://example.com/a/b", "https://example.com/a%2Fb"),
            ("https://example.com", "https://example.com:443/")
        ])
        func `documented URLs share an item`(first: String, second: String) throws {
            #expect(try NSDictionary(dictionary: query(first)) == NSDictionary(dictionary: query(second)))
        }

        private func record(
            _ internetProtocol: CFString?,
            host: String = "example.com",
            port: Int = 0,
            path: String = "/"
        ) -> KeychainRecord {
            var attributes: [String: AnyObject] = [
                kSecAttrServer as String: host as NSString,
                kSecAttrPort as String: port as NSNumber,
                kSecAttrPath as String: path as NSString
            ]
            attributes[kSecAttrProtocol as String] = internetProtocol
            return KeychainRecord(attributes)
        }

        @Test func `record url leads back to the item`() {
            #expect(record(kSecAttrProtocolHTTPS, port: 443, path: "/login").url?.absoluteString == "https://example.com:443/login")
            #expect(record(kSecAttrProtocolSSH, port: 22).url?.absoluteString == "ssh://example.com:22/")
            #expect(record(kSecAttrProtocolFTP, path: "/a b").url?.absoluteString == "ftp://example.com/a%20b")
            #expect(record(kSecAttrProtocolHTTPS, host: "::1", port: 443).url?.absoluteString == "https://[::1]:443/")
            #expect(record(kSecAttrProtocolFTP, host: "fe80::1%en0").url?.absoluteString == "ftp://[fe80::1%25en0]/")
        }

        @Test func `record url is nil when it would lead to another item`() {
            // An sftp URL is stored without a protocol. A URL without a scheme means https.
            #expect(record(nil).url == nil)
            // An https URL without a port means port 443.
            #expect(record(kSecAttrProtocolHTTPS).url == nil)
            // URLs have at least the path `/`, and drop a trailing slash.
            #expect(record(kSecAttrProtocolFTP, path: "").url == nil)
            #expect(record(kSecAttrProtocolFTP, path: "/a/").url == nil)
            #expect(record(kSecAttrProtocolFTP, path: "a").url == nil)
            // Lockbox stores hosts in lowercase, and Unicode hosts as Punycode.
            #expect(record(kSecAttrProtocolFTP, host: "Example.com").url == nil)
            #expect(record(kSecAttrProtocolFTP, host: "bücher.example").url == nil)
        }

        @Test(arguments: [-1, .min, 70000, .max])
        func `record url survives an impossible port`(port: Int) {
            #expect(record(kSecAttrProtocolHTTPS, port: port).url == nil)
        }

        @Test(arguments: ["a b", "[::1", "a/b", "%", "a\u{0}b", "@"])
        func `record url survives an impossible host`(host: String) {
            #expect(record(kSecAttrProtocolFTP, host: host).url == nil)
        }

        @Test(.requiresKeychain) func `an unreadable path never returns the root login`() throws {
            let host = "\(UUID().uuidString.lowercased()).example"
            func password(_ path: String) throws -> KeychainPassword {
                try .internet(url: #require(URL(string: "https://\(host)\(path)")), account: "user")
            }
            let root = try password("/")
            defer { try? root.remove() }
            try root.set(string: "root")

            for path in ["/a/%FF/b", "/%00", "/%FF"] {
                let unreadable = try password(path)
                defer { try? unreadable.remove() }
                #expect(try unreadable.getString() == nil)
                try unreadable.set(string: path)
                #expect(try unreadable.getString() == path)
            }
            #expect(try root.getString() == "root")
            #expect(try KeychainPassword.allInternetPassword(server: host).count == 1)
        }
    }
#endif
