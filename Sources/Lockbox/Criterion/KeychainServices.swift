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
            SecItemUpdate(searching(query), attributes)
        }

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
                    let status = perform([kSecValuePersistentRef: reference] as CFDictionary)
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
                guard let testKeychain,
                      let attributes = query as? [CFString: Any],
                      attributes[kSecUseDataProtectionKeychain] as? Bool != true else {
                    return query
                }
                return attributes.merging(selection(testKeychain)) { $1 } as CFDictionary
            }
        #endif
    }
#endif
