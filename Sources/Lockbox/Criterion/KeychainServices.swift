#if canImport(Security)
    import Foundation
    import Security

    /// The only place Lockbox calls Keychain Services' item functions.
    ///
    /// Debug builds on macOS can redirect the calls to a temporary keychain, so tests never
    /// read or change the user's login keychain.
    enum KeychainServices {

        #if os(macOS) && DEBUG
            /// The keychain that stands in for the login keychain in tests.
            ///
            /// Set it once, before the first keychain call. Queries for the data protection
            /// keychain aren't redirected.
            nonisolated(unsafe) static var testKeychain: SecKeychain?
        #endif

        static func add(_ query: CFDictionary) -> OSStatus {
            SecItemAdd(adding(query), nil)
        }

        static func add(_ query: CFDictionary, _ result: inout AnyObject?) -> OSStatus {
            SecItemAdd(adding(query), &result)
        }

        static func copyMatching(_ query: CFDictionary, _ result: inout AnyObject?) -> OSStatus {
            SecItemCopyMatching(searching(query), &result)
        }

        static func update(_ query: CFDictionary, attributes: CFDictionary) -> OSStatus {
            #if os(macOS)
                if let query = query as? [CFString: Any], query[kSecUseDataProtectionKeychain] as? Bool != true,
                   let attributes = attributes as? [CFString: Any], (attributes[kSecValueData] as? Data)?.isEmpty == true {
                    return replaceWithEmptyItem(query, attributes: attributes)
                }
            #endif
            return SecItemUpdate(searching(query), attributes)
        }

        #if os(macOS)
            /// Deletes the item and adds it again without data.
            ///
            /// Updating an item with empty data succeeds in the login keychain, but keeps the
            /// old data. Another process can add the item again between the two calls, so this
            /// then starts over, a bounded number of times.
            private static func replaceWithEmptyItem(_ query: [CFString: Any], attributes: [CFString: Any]) -> OSStatus {
                var status = errSecDuplicateItem
                for _ in 1 ... 5 where status == errSecDuplicateItem {
                    status = replaceWithEmptyItemOnce(query, attributes: attributes)
                }
                return status
            }

            private static func replaceWithEmptyItemOnce(_ query: [CFString: Any], attributes: [CFString: Any]) -> OSStatus {
                let search = query.merging([
                    kSecMatchLimit: kSecMatchLimitOne, kSecReturnAttributes: true, kSecReturnPersistentRef: true
                ]) { $1 }
                var result: AnyObject?
                var status = copyMatching(search as CFDictionary, &result)
                guard status.isSuccessful else {
                    return status
                }
                // Keychain Services accepts the attributes it returned when adding an item.
                guard var item = result as? [CFString: Any],
                      let reference = item.removeValue(forKey: kSecValuePersistentRef) else {
                    return errSecInternalError
                }
                status = delete([kSecValuePersistentRef: reference, kSecUseDataProtectionKeychain: false] as CFDictionary)
                guard status.isSuccessful else {
                    return status
                }
                item[kSecUseDataProtectionKeychain] = false
                return add(item.merging(attributes) { $1 } as CFDictionary)
            }
        #endif

        static func delete(_ query: CFDictionary) -> OSStatus {
            SecItemDelete(searching(query))
        }

        /// Updates every matching item.
        static func updateAll(_ query: CFDictionary, attributes: CFDictionary) -> OSStatus {
            forEachMatch(query) { update($0, attributes: attributes) }
        }

        /// Deletes every matching item.
        static func deleteAll(_ query: CFDictionary) -> OSStatus {
            forEachMatch(query, perform: delete)
        }

        /// Performs an operation that should reach every match of `query`.
        ///
        /// The data protection keychain does so by itself, and rejects a match limit. The login
        /// keychain changes only the first match, so this performs the operation on each one.
        private static func forEachMatch(_ query: CFDictionary, perform: (CFDictionary) -> OSStatus) -> OSStatus {
            #if os(macOS)
                guard var search = query as? [CFString: Any], search[kSecUseDataProtectionKeychain] as? Bool != true else {
                    return perform(query)
                }
                search[kSecMatchLimit] = kSecMatchLimitAll
                search[kSecReturnPersistentRef] = true
                var references: AnyObject?
                let status = copyMatching(search as CFDictionary, &references)
                guard status.isSuccessful else {
                    return status
                }
                for reference in references as? [Data] ?? [] {
                    let status = perform([kSecValuePersistentRef: reference, kSecUseDataProtectionKeychain: false] as CFDictionary)
                    // Another process can delete a match in the meantime.
                    guard status.isSuccessful || status.isNotFound else {
                        return status
                    }
                }
                return errSecSuccess
            #else
                return perform(query)
            #endif
        }

        private static func adding(_ query: CFDictionary) -> CFDictionary {
            #if os(macOS) && DEBUG
                redirected(query) { [kSecUseKeychain: $0] }
            #else
                query
            #endif
        }

        private static func searching(_ query: CFDictionary) -> CFDictionary {
            #if os(macOS) && DEBUG
                redirected(query) { [kSecMatchSearchList: [$0]] }
            #else
                query
            #endif
        }

        #if os(macOS) && DEBUG
            private static func redirected(
                _ query: CFDictionary,
                to selection: (SecKeychain) -> [CFString: Any]
            ) -> CFDictionary {
                let attributes = query as? [CFString: Any] ?? [:]
                // Without a choice, Keychain Services can use both keychains.
                guard let usesDataProtectionKeychain = attributes[kSecUseDataProtectionKeychain] as? Bool else {
                    preconditionFailure("The query doesn't choose a keychain")
                }
                guard let testKeychain, !usesDataProtectionKeychain else {
                    return query
                }
                return attributes.merging(selection(testKeychain)) { $1 } as CFDictionary
            }
        #endif
    }
#endif
