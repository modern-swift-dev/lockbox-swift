#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct KeychainCreateOrUpdateTests {

        private let service = "com.lockbox.create-or-update.\(UUID().uuidString)"

        private var item: [KeychainCriterion] {
            [.securityClass(.genericPassword), .service(service), .account("user")]
        }

        @Test(.requiresKeychain) func `replaces attributes that don't identify the item`() throws {
            defer { try? item.delete() }
            try (item + [.label("First"), .comment("First"), .description("First")]).createOrUpdate(data: Data("first".utf8))

            try (item + [.label("Second"), .comment("Second"), .description("Second")]).createOrUpdate(data: Data("second".utf8))

            let record = try #require(try item.retrieve())
            #expect(record.data == Data("second".utf8))
            #expect(record.label == "Second")
            #expect(record.comment == "Second")
            #expect(record.itemDescription == "Second")
            #expect(try KeychainCriterion.findAll(service: service).count == 1)
        }

        /// The example in the documentation of ``KeychainCriterion``.
        @Test(.requiresKeychain) func `saves again with another accessibility`() throws {
            defer { try? item.delete() }

            try (item + [.accessible(.whenUnlockedThisDeviceOnly)]).createOrUpdate(data: Data("first".utf8))
            try (item + [.accessible(.afterFirstUnlock)]).createOrUpdate(data: Data("second".utf8))

            #expect(try item.retrieve()?.data == Data("second".utf8))
        }

        @Test(.requiresKeychain, arguments: [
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

        @Test(.requiresKeychain) func `any synchronizability creates a device only item`() throws {
            defer { try? item.delete() }

            try (item + [.synchronizableAny]).create(data: Data("secret".utf8))

            #expect(try (item + [.synchronizable(false)]).retrieve()?.data == Data("secret".utf8))
        }
    }
#endif
