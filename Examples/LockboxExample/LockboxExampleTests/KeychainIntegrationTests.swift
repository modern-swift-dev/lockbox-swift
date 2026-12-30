import Foundation
import Lockbox
import Security
import Testing

/// Exercises the iOS data protection keychain through Lockbox's public API.
///
/// These tests run inside the example app, which gives them the keychain entitlement
/// that SwiftPM test bundles lack on the simulator.
@Suite(.serialized) struct KeychainIntegrationTests {

    private let service = "com.example.LockboxExampleTests.\(UUID().uuidString)"

    private func cleanUp(_ passwords: KeychainPassword...) {
        for password in passwords {
            try? password.remove()
        }
    }

    @Test func `generic password round trip`() throws {
        let password = KeychainPassword.generic(service: service, account: "user")
        defer { cleanUp(password) }

        try password.set(string: "first")
        #expect(try password.getString() == "first")

        try password.set(string: "second")
        #expect(try password.getString() == "second")

        try password.remove()
        #expect(try password.getString() == nil)
        try password.remove()
    }

    @Test func `an empty value replaces the old one`() throws {
        let url = try #require(URL(string: "https://\(UUID().uuidString.lowercased()).invalid/login"))
        for password in [
            KeychainPassword.generic(service: service, account: "empty"),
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

    @Test func `a write without protection keeps the item's own`() throws {
        let protected = KeychainPassword.generic(
            service: service,
            account: "kept-protection",
            protection: .accessibility(.afterFirstUnlockThisDeviceOnly)
        )
        let plain = KeychainPassword.generic(service: service, account: "kept-protection")
        defer { cleanUp(plain) }
        try protected.set(string: "first")

        try plain.set(string: "second")

        #expect(try storedAccessibility(of: plain) == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }

    /// The `kSecAttrAccessible` value Keychain Services stored for a handle's item.
    private func storedAccessibility(of password: KeychainPassword) throws -> String? {
        let query = password.criteria + [.limitOne, .returnAttributes(true)]
        var result: AnyObject?
        let status = SecItemCopyMatching(query.query, &result)
        try #require(status == errSecSuccess)
        return (result as? [String: Any])?[kSecAttrAccessible as String] as? String
    }

    @Test func `accessibility and metadata change on update`() throws {
        let first = KeychainPassword.generic(
            service: service,
            account: "attributes",
            protection: .accessibility(.whenUnlocked),
            label: "First"
        )
        let second = KeychainPassword.generic(
            service: service,
            account: "attributes",
            protection: .accessibility(.afterFirstUnlockThisDeviceOnly),
            label: "Second",
            comment: "Comment"
        )
        defer { cleanUp(first, second) }

        try first.set(string: "first")
        #expect(try storedAccessibility(of: first) == kSecAttrAccessibleWhenUnlocked as String)
        try second.set(string: "second")

        let record = try #require(try second.criteria.retrieve())
        #expect(record.label == "Second")
        #expect(record.comment == "Comment")
        #expect(try first.getString() == "second")
        #expect(try storedAccessibility(of: second) == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }

    @Test func `access controlled item can be updated`() throws {
        let accessControl = try #require(SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [],
            nil
        ))
        let password = KeychainPassword.generic(
            service: service,
            account: "access-control",
            protection: .accessControl(accessControl)
        )
        defer { cleanUp(password) }

        try password.set(string: "first")
        try password.set(string: "second")

        #expect(try password.getString() == "second")
        #expect(try storedAccessibility(of: password) == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }

    @Test func `protection changes on update`() throws {
        let afterFirstUnlock = try #require(SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [],
            nil
        ))
        let whenUnlocked = try #require(SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [],
            nil
        ))
        let accessible = KeychainPassword.generic(
            service: service,
            account: "protection-change",
            protection: .accessibility(.whenUnlocked)
        )
        let firstAccessControl = KeychainPassword.generic(
            service: service,
            account: "protection-change",
            protection: .accessControl(afterFirstUnlock)
        )
        let secondAccessControl = KeychainPassword.generic(
            service: service,
            account: "protection-change",
            protection: .accessControl(whenUnlocked)
        )
        defer { cleanUp(accessible) }

        try accessible.set(string: "first")
        #expect(try storedAccessibility(of: accessible) == kSecAttrAccessibleWhenUnlocked as String)

        try firstAccessControl.set(string: "second")
        #expect(try storedAccessibility(of: accessible) == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)

        try secondAccessControl.set(string: "third")
        #expect(try storedAccessibility(of: accessible) == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #expect(try accessible.getString() == "third")
    }

    /// Documents why `KeychainPassword.Protection` allows only one kind of protection.
    @Test func `keychain rejects accessibility with access control`() throws {
        let accessControl = try #require(SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [],
            nil
        ))
        let password = KeychainPassword.generic(service: service, account: "both-protections")
        defer { cleanUp(password) }
        let bothProtections: [KeychainCriterion] = [
            .accessible(.whenUnlockedThisDeviceOnly),
            .accessControl(accessControl)
        ]

        #expect(throws: KeychainError.underlyingError(status: errSecParam, message: errSecParam.errorMessage)) {
            try (password.criteria + bothProtections).create(data: Data("secret".utf8))
        }

        try password.set(string: "existing")
        let update = ([.data(Data("new".utf8))] + bothProtections).query
        #expect(SecItemUpdate(password.criteria.query, update) == errSecParam)
    }

    @Test func `data protection keychain option works on iOS`() throws {
        let password = KeychainPassword.generic(service: service, account: "data-protection", useDataProtectionKeychain: true)
        let plain = KeychainPassword.generic(service: service, account: "data-protection")
        defer { cleanUp(password) }

        try password.set(string: "secret")

        // iOS always uses the data protection keychain, so both handles find the item.
        #expect(try password.getString() == "secret")
        #expect(try plain.getString() == "secret")
    }

    @Test func `internet password round trip`() throws {
        let url = try #require(URL(string: "https://api.example.com/login"))
        let password = KeychainPassword.internet(url: url, securityDomain: service, account: "user")
        defer { cleanUp(password) }

        try password.set(string: "secret")
        #expect(try password.getString() == "secret")

        let listed = try KeychainPassword.allInternetPassword(securityDomain: service)
        #expect(try listed.compactMap { try $0.getString() } == ["secret"])
    }

    @Test(arguments: [
        ("https", "https", "realm"),
        ("sftp", "https", nil),
        ("sftp", "ftp", nil)
    ] as [(String, String, String?)])
    func `internet password targets only its own item`(scheme: String, otherScheme: String, otherDomain: String?) throws {
        let host = "\(UUID().uuidString.lowercased()).invalid"
        let handle = KeychainPassword.internet(url: try #require(URL(string: "\(scheme)://\(host)/p")), account: "user")
        let other = KeychainPassword.internet(
            url: try #require(URL(string: "\(otherScheme)://\(host)/p")),
            securityDomain: otherDomain,
            account: "user"
        )
        defer { cleanUp(handle, other) }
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
    @Test(arguments: [
        ("https", [.urlScheme(.https), .urlPort(443)]),
        ("ftp", [.urlScheme(.ftp)]),
        ("sftp", [])
    ] as [(String, [KeychainCriterion])])
    func `internet password finds items created without the missing attributes`(scheme: String, stored: [KeychainCriterion]) throws {
        let host = "\(UUID().uuidString.lowercased()).invalid"
        let earlier: [KeychainCriterion] = [
            .securityClass(.internetPassword), .account("user"), .urlHost(host), .urlPath("/p"), .urlAuthenticationType(.default)
        ] + stored
        defer { try? earlier.delete() }
        try earlier.create(data: Data("earlier".utf8))

        let handle = KeychainPassword.internet(url: try #require(URL(string: "\(scheme)://\(host)/p")), account: "user")
        #expect(try handle.getString() == "earlier")
        try handle.set(string: "updated")
        #expect(try earlier.retrieve()?.data == Data("updated".utf8))
        #expect(try KeychainPassword.allInternetPassword(server: host).map { try $0.getString() } == ["updated"])
    }

    /// A URL without a host must not match items that have one.
    @Test func `internet password without host targets only items without host`() throws {
        let path = "/\(service)"
        let hostless = KeychainPassword.internet(url: try #require(URL(string: "custom:\(path)")), account: "user")
        let hosted = KeychainPassword.internet(url: try #require(URL(string: "custom://example.invalid\(path)")), account: "user")
        defer { cleanUp(hostless, hosted) }
        try hosted.set(string: "hosted")

        #expect(try hostless.getString() == nil)
        try hostless.set(string: "hostless")
        #expect(try hostless.getString() == "hostless")
        #expect(try hosted.getString() == "hosted")
    }

    @Test func `find all returns device only and synchronizable items`() throws {
        let local = KeychainPassword.generic(service: service, account: "local", synchronizable: false)
        let synced = KeychainPassword.generic(service: service, account: "synced", synchronizable: true)
        defer { cleanUp(local, synced) }

        try local.set(string: "local")
        try synced.set(string: "synced")

        let handles = try KeychainPassword.allGenericPassword(service: service)
        let values = try handles.compactMap { try $0.getString() }.sorted()
        #expect(values == ["local", "synced"])
    }

    @Test func `duplicate create throws typed error`() throws {
        let password = KeychainPassword.generic(service: service, account: "duplicate")
        defer { cleanUp(password) }

        try password.criteria.create(data: Data("first".utf8))

        #expect(throws: KeychainError.duplicateItem) {
            try password.criteria.create(data: Data("second".utf8))
        }
    }

    /// Identity attributes other apps in the access group can store, which `String` and enum
    /// criteria can't express.
    @Test func `listed generic handle targets exactly its item`() throws {
        let identities: [[CFString: Any]] = [
            [kSecAttrAccount: Data([1, 0xFF, 2])],
            [kSecAttrAccount: Data("text".utf8)],
            [kSecAttrAccount: 42],
            [kSecAttrAccount: "before\u{0}after"],
            [:]
        ]
        for identity in identities {
            let item = identity.merging([kSecClass: kSecClassGenericPassword, kSecAttrService: service]) { $1 }
            // As a string, an unreadable account looks like a missing one.
            let similarAccount: [CFString: Any] = identity.isEmpty ? [kSecAttrAccount: "similar"] : [:]
            let similar = similarAccount.merging([kSecClass: kSecClassGenericPassword, kSecAttrService: service]) { $1 }
            try checkListedHandle(of: item, similar: similar) { try KeychainPassword.allGenericPassword(service: service) }
        }
    }

    @Test func `listed internet handle targets exactly its item`() throws {
        let identities: [[CFString: Any]] = [
            [kSecAttrAccount: Data([1, 0xFF, 2])],
            [kSecAttrServer: Data("example.invalid".utf8)],
            [kSecAttrPath: 7],
            [kSecAttrProtocol: 1234],
            [kSecAttrAuthenticationType: 5678],
            [kSecAttrAuthenticationType: Data([9])],
            [:]
        ]
        for identity in identities {
            let item = identity.merging([kSecClass: kSecClassInternetPassword, kSecAttrSecurityDomain: service]) { $1 }
            let similar = [
                kSecClass: kSecClassInternetPassword, kSecAttrSecurityDomain: service,
                kSecAttrAuthenticationType: kSecAttrAuthenticationTypeDefault, kSecAttrProtocol: kSecAttrProtocolHTTPS
            ] as [CFString: Any]
            try checkListedHandle(of: item, similar: similar) { try KeychainPassword.allInternetPassword(securityDomain: service) }
        }
    }

    private func checkListedHandle(
        of item: [CFString: Any],
        similar: [CFString: Any],
        list: () throws -> [KeychainPassword]
    ) throws {
        func add(_ attributes: [CFString: Any], _ value: String) throws {
            let status = SecItemAdd(attributes.merging([kSecValueData: Data(value.utf8)]) { $1 } as CFDictionary, nil)
            try #require(status == errSecSuccess)
        }
        func values() throws -> [String] {
            try list().map { try $0.getString() ?? "nil" }.sorted()
        }
        defer {
            // Matches both items: they share the class and the service or security domain.
            SecItemDelete(item.filter { [kSecClass, kSecAttrService, kSecAttrSecurityDomain].contains($0.key) } as CFDictionary)
        }
        try add(similar, "similar")
        try add(item, "original")
        #expect(try values() == ["original", "similar"])
        let handle = try #require(try list().first { try $0.getString() == "original" })

        try handle.set(string: "updated")
        #expect(try values() == ["similar", "updated"])

        try handle.remove()
        #expect(try values() == ["similar"])
        #expect(try handle.getString() == nil)

        try handle.set(string: "again")
        #expect(try values() == ["again", "similar"])
        #expect(try handle.getString() == "again")
    }
}
