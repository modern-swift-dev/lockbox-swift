import Foundation
import Lockbox
import Security
import Testing

/// Exercises arrays of `KeychainCriterion` against the iOS data protection keychain.
@Suite(.serialized) struct CriteriaIntegrationTests {

    private let service = "com.example.LockboxExampleTests.\(UUID().uuidString)"

    private var item: [KeychainCriterion] {
        [.securityClass(.genericPassword), .service(service), .account("user")]
    }

    /// An attribute Keychain Services stored for `item`.
    private func stored(_ attribute: CFString) throws -> Any? {
        var result: AnyObject?
        try #require(SecItemCopyMatching((item + [.limitOne, .returnAttributes(true)]).query, &result) == errSecSuccess)
        return (result as? [String: Any])?[attribute as String]
    }

    @Test func `create or update replaces attributes that don't identify the item`() throws {
        defer { try? item.delete() }
        try (item + [.accessible(.whenUnlockedThisDeviceOnly), .label("First")]).createOrUpdate(data: Data("first".utf8))

        let changed = item + [.accessible(.afterFirstUnlock), .label("Second"), .comment("Second"), .description("Second")]
        #expect(try !changed.exists())
        #expect(try changed.retrieve() == nil)
        try changed.createOrUpdate(data: Data("second".utf8))

        #expect(try changed.retrieve()?.data == Data("second".utf8))
        #expect(try stored(kSecAttrAccessible) as? String == kSecAttrAccessibleAfterFirstUnlock as String)
        #expect(try stored(kSecAttrLabel) as? String == "Second")
        #expect(try stored(kSecAttrComment) as? String == "Second")
        #expect(try stored(kSecAttrDescription) as? String == "Second")
    }

    @Test func `create or update replaces the access control`() throws {
        defer { try? item.delete() }
        try (item + [.accessible(.whenUnlocked)]).createOrUpdate(data: Data("first".utf8))
        let accessControl = try #require(
            SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [], nil)
        )

        try (item + [.accessControl(accessControl)]).createOrUpdate(data: Data("second".utf8))

        #expect(try item.retrieve()?.data == Data("second".utf8))
        #expect(try stored(kSecAttrAccessible) as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }

    @Test(arguments: [
        [.limitOne], [.limitAll], [.returnData(true)], [.returnAttributes(true)], [.limitAll, .returnData(true), .returnAttributes(true)]
    ] as [[KeychainCriterion]])
    func `result options don't change writes`(options: [KeychainCriterion]) throws {
        defer { try? item.delete() }
        let criteria = item + options

        try criteria.createOrUpdate(data: Data("first".utf8))
        #expect(try item.retrieve()?.data == Data("first".utf8))
        try criteria.createOrUpdate(data: Data("second".utf8))
        #expect(try item.retrieve()?.data == Data("second".utf8))
        try criteria.update(data: Data("third".utf8))
        #expect(try criteria.retrieve()?.data == Data("third".utf8))
        try criteria.delete()
        #expect(try !item.exists())
        try criteria.create(data: Data("fourth".utf8))
        #expect(try item.retrieve()?.data == Data("fourth".utf8))
    }

    @Test func `any synchronizability creates a device only item`() throws {
        defer { try? item.delete() }

        try (item + [.synchronizableAny]).create(data: Data("secret".utf8))

        #expect(try (item + [.synchronizable(false)]).retrieve()?.data == Data("secret".utf8))
    }

    /// Criteria that leave out identity attributes, next to items that differ only in those.
    static let incomplete: [(omitted: String, criteria: [KeychainCriterion], others: [[KeychainCriterion]])] = {
        let id = "lockbox-\(UUID().uuidString.lowercased())"
        let generic: [KeychainCriterion] = [.securityClass(.genericPassword), .service(id)]
        let account: [KeychainCriterion] = [.securityClass(.genericPassword), .account(id)]
        let server: [KeychainCriterion] = [.securityClass(.internetPassword), .urlHost("\(id).invalid")]
        return [
            ("account", generic, [generic + [.account("alice")], generic + [.account("bob")]]),
            ("service", account, [account + [.service("one")], account + [.service("two")]]),
            ("URL parts", server, [
                server + [.account("alice")],
                server + [.urlPath("/login")],
                server + [.urlPort(8443)],
                server + [.urlScheme(.https)],
                server + [.securityDomain("realm")],
                server + [.urlAuthenticationType(.httpBasic)]
            ]),
            ("host", [.securityClass(.internetPassword), .account(id)], [
                [.securityClass(.internetPassword), .account(id), .urlHost("\(id).invalid")]
            ])
        ]
    }()

    @Test(arguments: incomplete)
    func `incomplete criteria change only the item they create`(
        omitted: String,
        criteria: [KeychainCriterion],
        others: [[KeychainCriterion]]
    ) throws {
        defer {
            for item in others + [criteria] {
                while (try? item.delete()) != nil {}
            }
        }
        for other in others {
            try (other + [.label("Other")]).create(data: Data("other".utf8))
        }

        try criteria.createOrUpdate(data: Data("first".utf8))
        try (criteria + [.label("Mine")]).createOrUpdate(data: Data("second".utf8))

        #expect(try (criteria + [.label("Mine")]).retrieve()?.data == Data("second".utf8))
        for other in others {
            let record = try #require(try other.retrieve())
            #expect(record.data == Data("other".utf8), "omitted \(omitted)")
            #expect(record.label == "Other")
        }
    }

    @Test func `delete and update change every match`() throws {
        let all: [KeychainCriterion] = [.securityClass(.genericPassword), .service(service)]
        let other: [KeychainCriterion] = [.securityClass(.genericPassword), .service(service + ".other"), .account("one")]
        defer { try? other.delete() }
        for account in ["one", "two", "three"] {
            try (all + [.account(account)]).create(data: Data("first".utf8))
        }
        try other.create(data: Data("other".utf8))

        try all.update(data: Data("second".utf8), label: "Label")

        for account in ["one", "two", "three"] {
            let record = try #require(try (all + [.account(account)]).retrieve())
            #expect(record.data == Data("second".utf8))
            #expect(record.label == "Label")
        }
        try all.delete()
        #expect(try KeychainCriterion.findAll(service: service).isEmpty)
        #expect(try other.retrieve()?.data == Data("other".utf8))

        #expect(throws: KeychainError.itemNotFound) { try all.delete() }
        #expect(throws: KeychainError.itemNotFound) { try all.update(data: Data()) }
    }

    /// The other access group in the example app's entitlements.
    private func sharedAccessGroup() throws -> String {
        let probe = item + [.account("probe")]
        defer { try? probe.delete() }
        try probe.create(data: Data())
        return try #require(try probe.retrieve()?.accessGroup) + ".shared"
    }

    @Test func `criteria without an access group change only the default group's item`() throws {
        let shared = try item + [.accessGroup(sharedAccessGroup())]
        defer { try? item.delete() }
        try shared.create(data: Data("shared".utf8))

        try item.createOrUpdate(data: Data("first".utf8))
        try item.createOrUpdate(data: Data("second".utf8))

        #expect(try shared.retrieve()?.data == Data("shared".utf8))
        let stored = try KeychainPassword.allGenericPassword(service: service).compactMap { try $0.getString() }
        #expect(stored.sorted() == ["second", "shared"])
    }

    /// Lockbox can't tell keys apart, so it doesn't guess which one to replace.
    @Test func `create or update refuses to choose between keys`() throws {
        let key: [KeychainCriterion] = [.securityClass(.key), .accessible(.whenUnlockedThisDeviceOnly)]
        let tagged = [kSecClass: kSecClassKey, kSecAttrApplicationTag: Data(service.utf8)] as [CFString: Any]
        defer {
            SecItemDelete(tagged as CFDictionary)
            try? key.delete()
        }
        try key.createOrUpdate(data: Data("first".utf8))
        try key.createOrUpdate(data: Data("second".utf8))
        try #require(SecItemAdd(tagged.merging([kSecValueData: Data("tagged".utf8)]) { $1 } as CFDictionary, nil) == errSecSuccess)

        #expect(throws: KeychainError.duplicateItem) {
            try key.createOrUpdate(data: Data("third".utf8))
        }
    }
}
