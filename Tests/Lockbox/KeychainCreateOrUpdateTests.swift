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

        @Test(.requiresKeychain, arguments: incomplete)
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

        @Test(.requiresKeychain) func `delete and update change every match`() throws {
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
    }
#endif
