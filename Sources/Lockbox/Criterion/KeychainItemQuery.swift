#if canImport(Security)
    import Foundation
    import Security

    /// A query for one exact item: the one that some criteria create, or one a search returned.
    ///
    /// Keychain Services matches any value for an attribute missing from a query, but stores
    /// an empty one when it's missing from a new item. This query names those empty values, so
    /// it can't match an item that merely shares the attributes the criteria do set.
    struct KeychainItemQuery {

        private var query: [CFString: Any]
        private let securityClass: KeychainCriterion.SecurityClass?
        private let usesLoginKeychain: Bool

        /// Whether the login keychain holds the item without an authentication type, which no
        /// query value matches there.
        private var lacksLoginAuthenticationType: Bool {
            usesLoginKeychain && securityClass == .internetPassword && query[kSecAttrAuthenticationType] == nil
        }

        /// - Parameter criteria: The criteria the item is created with.
        init(creating criteria: [KeychainCriterion]) throws(KeychainError) {
            let scoped = try criteria.scopedToAccessGroup()
            self.init(identity: try scoped.identityCriteria.checkedQuery() as? [CFString: Any] ?? [:], criteria: scoped)
        }

        /// - Parameters:
        ///   - item: The attributes of an item a search returned. Their stored values identify it
        ///     exactly, even when criteria can't express them.
        ///   - criteria: The criteria that give the item's class and configure its operations.
        init(listed item: [String: AnyObject], criteria: [KeychainCriterion]) {
            let identityAttributes = [
                kSecAttrAccessGroup, kSecAttrSynchronizable, kSecAttrAccount, kSecAttrService, kSecAttrSecurityDomain,
                kSecAttrServer, kSecAttrProtocol, kSecAttrAuthenticationType, kSecAttrPort, kSecAttrPath
            ]
            var identity = criteria.filter { $0.role == .operation }.query as? [CFString: Any] ?? [:]
            for attribute in identityAttributes {
                identity[attribute] = item[attribute as String]
            }
            self.init(identity: identity, criteria: criteria)
        }

        private init(identity: [CFString: Any], criteria: [KeychainCriterion]) {
            securityClass = criteria.reduce(nil) { current, criterion in
                if case let .securityClass(value) = criterion {
                    value
                } else {
                    current
                }
            }
            usesLoginKeychain = criteria.usesLoginKeychain

            var defaults: [CFString: Any] = [:]
            switch securityClass {
                case .genericPassword:
                    defaults = [kSecAttrService: "", kSecAttrAccount: ""]
                case .internetPassword:
                    defaults = [
                        kSecAttrAccount: "",
                        kSecAttrSecurityDomain: "",
                        kSecAttrServer: "",
                        kSecAttrPath: "",
                        kSecAttrPort: 0,
                        kSecAttrProtocol: 0
                    ]
                    if !usesLoginKeychain {
                        defaults[kSecAttrAuthenticationType] = ""
                    }
                case .certificate,
                     .key,
                     .identity,
                     nil:
                    break
            }
            query = defaults.merging(identity) { $1 }
            query[kSecClass] = securityClass?.queryValue
            // An item created with any synchronizability is device-only.
            if query[kSecAttrSynchronizable] as? Bool != true {
                query[kSecAttrSynchronizable] = false
            }
        }

        /// Adds the item.
        func create(data: Data) throws(KeychainError) {
            let status = KeychainServices.add(query.merging([kSecValueData: data]) { $1 } as CFDictionary)
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
        }

        /// Reads the item's attributes and data, or returns `nil` when it doesn't exist.
        func retrieve() throws(KeychainError) -> KeychainRecord? {
            let options: [CFString: Any] = [kSecMatchLimit: kSecMatchLimitOne, kSecReturnAttributes: true, kSecReturnData: true]
            do throws(KeychainError) {
                var result: AnyObject?
                let status = try KeychainServices.copyMatching(exactQuery().merging(options) { $1 } as CFDictionary, &result)
                if !status.isSuccessful {
                    throw KeychainError(status: status)
                }
                return (result as? [String: AnyObject]).map { KeychainRecord($0) }
            } catch .itemNotFound {
                return nil
            }
        }

        /// Deletes the item.
        func delete() throws(KeychainError) {
            let status = try KeychainServices.delete(exactQuery() as CFDictionary)
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
        }

        /// Replaces the given attributes of the item.
        ///
        /// - Throws: ``KeychainError/itemNotFound`` when the item doesn't exist, and
        ///   ``KeychainError/duplicateItem`` when several items match, because Lockbox can't
        ///   express everything that identifies a key, certificate, or identity.
        func update(_ attributes: [KeychainCriterion]) throws(KeychainError) {
            let status = try KeychainServices.update(exactQuery() as CFDictionary, attributes: attributes.attributeValues as CFDictionary)
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
        }

        /// The query, or a reference to the item when no query matches only that item.
        private func exactQuery() throws(KeychainError) -> [CFString: Any] {
            let isPassword = securityClass == .genericPassword || securityClass == .internetPassword
            guard lacksLoginAuthenticationType || !isPassword else {
                return query
            }

            let search = query.merging([
                kSecMatchLimit: kSecMatchLimitAll, kSecReturnAttributes: true, kSecReturnPersistentRef: true
            ]) { $1 }
            var result: AnyObject?
            let status = KeychainServices.copyMatching(search as CFDictionary, &result)
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
            let matches = (result as? [[CFString: Any]] ?? []).filter { $0[kSecAttrAuthenticationType] == nil }
            guard let reference = matches.first?[kSecValuePersistentRef] else {
                throw .itemNotFound
            }
            guard isPassword || matches.count == 1 else {
                throw .duplicateItem
            }
            var exactQuery = query.filter { [kSecUseDataProtectionKeychain, kSecUseAuthenticationContext].contains($0.key) }
            exactQuery[kSecValuePersistentRef] = reference
            return exactQuery
        }
    }

    extension [KeychainCriterion] {
        /// Whether these criteria select the macOS login keychain.
        var usesLoginKeychain: Bool {
            #if os(macOS)
                !contains {
                    if case .useDataProtectionKeychain = $0 {
                        true
                    } else {
                        false
                    }
                }
            #else
                false
            #endif
        }

        /// The criteria limited to the app's default access group, unless they name a group.
        ///
        /// Keychain Services searches every group of the app when a query names none, but adds
        /// items to the default one. The login keychain has no access groups.
        func scopedToAccessGroup() throws(KeychainError) -> [KeychainCriterion] {
            let namesAccessGroup = contains {
                if case .accessGroup = $0 {
                    true
                } else {
                    false
                }
            }
            guard !namesAccessGroup, !usesLoginKeychain else {
                return self
            }
            return try self + [.accessGroup(DefaultAccessGroup.name())]
        }
    }

    /// The access group Keychain Services adds items to when the query doesn't name one.
    private enum DefaultAccessGroup {
        private static let lock = NSLock()
        private nonisolated(unsafe) static var cachedName: String?

        /// Finds the group by adding an empty item without one, then removing the item.
        ///
        /// No API reports the group on every platform. It can't change while the app runs, so
        /// this happens once.
        static func name() throws(KeychainError) -> String {
            lock.lock()
            defer { lock.unlock() }
            if let cachedName {
                return cachedName
            }
            let probe: [CFString: Any] = [
                kSecClass: kSecClassGenericPassword,
                kSecAttrService: "com.lockbox.default-access-group",
                kSecUseDataProtectionKeychain: true
            ]
            let creation = probe.merging([
                kSecAttrAccount: UUID().uuidString,
                kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecValueData: Data(),
                kSecReturnAttributes: true
            ]) { $1 }
            var result: AnyObject?
            let status = KeychainServices.add(creation as CFDictionary, &result)
            guard status.isSuccessful, let name = (result as? [CFString: Any])?[kSecAttrAccessGroup] as? String else {
                throw KeychainError(status: status.isSuccessful ? errSecInternalError : status)
            }
            // Without the account, this also removes the item of a process that ended early.
            _ = KeychainServices.delete(probe.merging([kSecAttrAccessGroup: name]) { $1 } as CFDictionary)
            cachedName = name
            return name
        }
    }
#endif
