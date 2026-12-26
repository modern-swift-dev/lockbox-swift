#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    struct KeychainFindAllCriteriaTests {

        @Test func `synchronizable any query value`() throws {
            let query = try #require([KeychainCriterion.synchronizableAny].query as? [String: AnyObject])
            #expect(query[kSecAttrSynchronizable as String] as? String == kSecAttrSynchronizableAny as String)
        }

        @Test func `find all matches synchronizable and device only items`() throws {
            let criteria = KeychainCriterion.findAllCriteria(
                type: .genericPassword,
                service: "com.example.findall",
                accessGroup: "group.example",
                accessibility: .afterFirstUnlock
            )
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrSynchronizable as String] as? String == kSecAttrSynchronizableAny as String)
            #expect(query[kSecAttrService as String] as? String == "com.example.findall")
            #expect(query[kSecAttrAccessGroup as String] as? String == "group.example")
            #expect(query[kSecAttrAccessible as String] as? String == kSecAttrAccessibleAfterFirstUnlock as String)
            #expect(query[kSecMatchLimit as String] as? String == kSecMatchLimitAll as String)
            #expect(query[kSecReturnData as String] as? Bool == false)
        }

        @Test func `find all without service omits service attribute`() throws {
            let criteria = KeychainCriterion.findAllCriteria(
                type: .internetPassword,
                service: nil,
                accessGroup: nil,
                accessibility: nil
            )
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrService as String] == nil)
            #expect(query[kSecClass as String] as? String == kSecClassInternetPassword as String)
        }

        @Test func `internet password search filters by server and security domain`() throws {
            let criteria = KeychainPassword.internetPasswordSearchCriteria(
                // Lockbox saves hosts in lowercase.
                server: "Example.COM",
                securityDomain: "realm",
                accessGroup: nil,
                useDataProtectionKeychain: true
            )
            let query = try #require(criteria.query as? [String: AnyObject])

            #expect(query[kSecClass as String] as? String == kSecClassInternetPassword as String)
            #expect(query[kSecAttrService as String] == nil)
            #expect(query[kSecAttrServer as String] as? String == "example.com")
            #expect(query[kSecAttrSecurityDomain as String] as? String == "realm")
            #expect(query[kSecAttrSynchronizable as String] as? String == kSecAttrSynchronizableAny as String)
            #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
        }

        @Test func `generic password handles keep record synchronizability`() throws {
            let records = [
                KeychainRecord([
                    kSecAttrAccount as String: "synced" as AnyObject,
                    kSecAttrSynchronizable as String: kCFBooleanTrue
                ]),
                KeychainRecord([
                    kSecAttrAccount as String: "local" as AnyObject,
                    kSecAttrSynchronizable as String: kCFBooleanFalse
                ])
            ]

            let handles = KeychainPassword.genericPasswords(
                from: records,
                service: "com.example.findall",
                useDataProtectionKeychain: false
            )
            let queries = try handles.map { try #require($0.criteria.query as? [String: AnyObject]) }

            #expect(queries.count == 2)
            #expect(queries[0][kSecAttrAccount as String] as? String == "synced")
            #expect(queries[0][kSecAttrSynchronizable as String] as? Bool == true)
            #expect(queries[1][kSecAttrAccount as String] as? String == "local")
            #expect(queries[1][kSecAttrSynchronizable as String] as? Bool == false)
        }

        @Test func `generic password handles target only their own access group`() throws {
            let records = ["group.example.one", "group.example.two"].map {
                KeychainRecord([
                    kSecAttrAccount as String: "shared-account" as AnyObject,
                    kSecAttrAccessGroup as String: $0 as AnyObject
                ])
            }

            let handles = KeychainPassword.genericPasswords(
                from: records,
                service: "com.example.findall",
                useDataProtectionKeychain: false
            )
            let queries = try handles.map { try #require($0.criteria.query as? [String: AnyObject]) }

            #expect(queries.count == 2)
            for query in queries {
                #expect(query[kSecAttrService as String] as? String == "com.example.findall")
                #expect(query[kSecAttrAccount as String] as? String == "shared-account")
            }
            #expect(queries[0][kSecAttrAccessGroup as String] as? String == "group.example.one")
            #expect(queries[1][kSecAttrAccessGroup as String] as? String == "group.example.two")
        }

        @Test func `generic password handle without record access group is unscoped`() throws {
            let records = [KeychainRecord([kSecAttrAccount as String: "user" as AnyObject])]

            let handles = KeychainPassword.genericPasswords(
                from: records,
                service: "com.example.findall",
                useDataProtectionKeychain: false
            )
            let query = try #require(handles.first?.criteria.query as? [String: AnyObject])

            #expect(query[kSecAttrAccessGroup as String] == nil)
        }

        @Test func `found handles keep data protection keychain choice`() throws {
            let records = [KeychainRecord([kSecAttrAccount as String: "user" as AnyObject])]
            let handles = KeychainPassword.genericPasswords(
                from: records,
                service: "com.example.findall",
                useDataProtectionKeychain: true
            ) + KeychainPassword.internetPasswords(from: records, useDataProtectionKeychain: true)

            for handle in handles {
                let query = try #require(handle.criteria.query as? [String: AnyObject])
                #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
            }
        }
    }
#endif
