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
}
