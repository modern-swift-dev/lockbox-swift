#if canImport(Security)
    import Foundation
    #if canImport(LocalAuthentication)
        import LocalAuthentication
    #endif

    public extension KeychainPassword {

        #if canImport(LocalAuthentication) && !os(tvOS)
            /// Creates a handle for a generic-password keychain item.
            ///
            /// A generic password is identified by its service and account. The returned
            /// handle does not create a keychain item until data is stored with ``set(data:)``
            /// or ``set(string:)``.
            ///
            /// - Parameters:
            ///   - service: The namespace that identifies the password, typically a reverse-DNS
            ///     identifier owned by the app or service.
            ///   - account: The account identifier within `service`, such as a user name or email address.
            ///   - accessGroup: A shared keychain access group. The calling app must have the
            ///     corresponding entitlement. Pass `nil` for the item in the app's default access
            ///     group. The macOS login keychain ignores access groups.
            ///   - synchronizable: Whether the item participates in iCloud Keychain syncing.
            ///     Pass `nil` to omit this attribute from the query. On macOS, `true` needs the
            ///     data protection keychain.
            ///   - useDataProtectionKeychain: Whether macOS keeps the item in the data protection
            ///     keychain, which behaves like the iOS keychain. Requires a signed app with a
            ///     keychain access group. With `false`, macOS uses only the login keychain; see
            ///     ``KeychainCriterion/useDataProtectionKeychain`` for its limits. Other platforms
            ///     always use the data protection keychain.
            ///   - protection: How the item's data is protected: an accessibility policy, or an
            ///     access-control policy such as one requiring user presence or biometrics. It's
            ///     applied whenever the item is written. An item can't use both. With
            ///     `nil`, a new item gets the Security framework's default, and an existing item
            ///     keeps its protection. The macOS login keychain ignores an accessibility
            ///     policy. An access-control policy needs the data protection keychain.
            ///   - label: An optional user-visible label, applied when the item is written.
            ///   - comment: An optional comment, applied when the item is written.
            ///   - description: An optional kind description, applied when the item is written.
            ///   - contextProvider: An optional factory for the Local Authentication context
            ///     supplied to Security framework queries. It is useful with an access-control ``Protection``.
            /// - Returns: A handle for the generic-password item described by these attributes.
            static func generic(
                service: String,
                account: String,
                accessGroup: String? = nil,
                synchronizable: Bool? = nil,
                useDataProtectionKeychain: Bool = false,
                protection: Protection? = nil,
                label: String? = nil,
                comment: String? = nil,
                description: String? = nil,
                contextProvider: LAContextProvider? = nil
            ) -> KeychainPassword {
                makeGeneric(
                    service: service,
                    account: account,
                    accessGroup: accessGroup,
                    synchronizable: synchronizable,
                    attributes: writeAttributes(
                        protection: protection,
                        label: label,
                        comment: comment,
                        description: description
                    ),
                    options: options(
                        useDataProtectionKeychain: useDataProtectionKeychain,
                        contextProvider: contextProvider.map(KeychainCriterion.localAuthenticationContextProvider)
                    )
                )
            }
        #else
            /// Creates a handle for a generic-password keychain item.
            ///
            /// A generic password is identified by its service and account. The returned
            /// handle does not create a keychain item until data is stored with ``set(data:)``
            /// or ``set(string:)``.
            ///
            /// - Parameters:
            ///   - service: The namespace that identifies the password, typically a reverse-DNS
            ///     identifier owned by the app or service.
            ///   - account: The account identifier within `service`, such as a user name or email address.
            ///   - accessGroup: A shared keychain access group. The calling app must have the
            ///     corresponding entitlement. Pass `nil` for the item in the app's default access
            ///     group. The macOS login keychain ignores access groups.
            ///   - synchronizable: Whether the item participates in iCloud Keychain syncing.
            ///     Pass `nil` to omit this attribute from the query. On macOS, `true` needs the
            ///     data protection keychain.
            ///   - useDataProtectionKeychain: Whether macOS keeps the item in the data protection
            ///     keychain, which behaves like the iOS keychain. Requires a signed app with a
            ///     keychain access group. With `false`, macOS uses only the login keychain; see
            ///     ``KeychainCriterion/useDataProtectionKeychain`` for its limits. Other platforms
            ///     always use the data protection keychain.
            ///   - protection: How the item's data is protected: an accessibility policy, or an
            ///     access-control policy such as one requiring user presence or biometrics. It's
            ///     applied whenever the item is written. An item can't use both. With
            ///     `nil`, a new item gets the Security framework's default, and an existing item
            ///     keeps its protection. The macOS login keychain ignores an accessibility
            ///     policy. An access-control policy needs the data protection keychain.
            ///   - label: An optional user-visible label, applied when the item is written.
            ///   - comment: An optional comment, applied when the item is written.
            ///   - description: An optional kind description, applied when the item is written.
            /// - Returns: A handle for the generic-password item described by these attributes.
            static func generic(
                service: String,
                account: String,
                accessGroup: String? = nil,
                synchronizable: Bool? = nil,
                useDataProtectionKeychain: Bool = false,
                protection: Protection? = nil,
                label: String? = nil,
                comment: String? = nil,
                description: String? = nil
            ) -> KeychainPassword {
                makeGeneric(
                    service: service,
                    account: account,
                    accessGroup: accessGroup,
                    synchronizable: synchronizable,
                    attributes: writeAttributes(
                        protection: protection,
                        label: label,
                        comment: comment,
                        description: description
                    ),
                    options: options(useDataProtectionKeychain: useDataProtectionKeychain, contextProvider: nil)
                )
            }
        #endif

        /// Returns handles for all generic-password items in a service.
        ///
        /// The search includes synchronizable and device-only items. Each returned handle
        /// targets exactly the item it was listed for, even when the same account exists in
        /// several access groups or isn't text. Use the handles to retrieve, update, or delete
        /// individual items. After the item is deleted, reading its handle returns `nil`, and
        /// setting it creates the same item again.
        ///
        /// - Parameters:
        ///   - service: The service namespace whose generic-password items to find.
        ///   - accessGroup: An access group used to limit the search. Pass `nil` to search
        ///     every group of the app. The macOS login keychain ignores access groups.
        ///   - useDataProtectionKeychain: Whether macOS searches the data protection keychain
        ///     instead of the login keychain.
        ///     The returned handles use the same keychain.
        /// - Returns: Handles for every matching generic-password item. Returns an empty
        ///   array when no items match.
        /// - Throws: ``KeychainError`` when the Security framework cannot search the keychain.
        static func allGenericPassword(
            service: String,
            accessGroup: String? = nil,
            useDataProtectionKeychain: Bool = false
        ) throws(KeychainError) -> [KeychainPassword] {
            let criteria = KeychainCriterion.findAllCriteria(
                type: .genericPassword,
                service: service,
                accessGroup: accessGroup,
                accessibility: nil
            )
            return try genericPasswords(
                from: KeychainCriterion.items(
                    matching: criteria + options(useDataProtectionKeychain: useDataProtectionKeychain, contextProvider: nil)
                ),
                service: service,
                useDataProtectionKeychain: useDataProtectionKeychain
            )
        }
    }

    extension KeychainPassword {
        /// Builds handles that target exactly the listed items.
        static func genericPasswords(
            from items: [[String: AnyObject]],
            service: String,
            useDataProtectionKeychain: Bool
        ) -> [KeychainPassword] {
            items.map { item in
                let record = KeychainRecord(item)
                let handle = makeGeneric(
                    service: service,
                    account: record.account,
                    accessGroup: record.accessGroup,
                    synchronizable: record.synchronizable,
                    attributes: [],
                    options: options(useDataProtectionKeychain: useDataProtectionKeychain, contextProvider: nil)
                )
                return KeychainPassword(criteria: handle.criteria, listedItem: item)
            }
        }

        static func makeGeneric(
            service: String,
            account: String,
            accessGroup: String?,
            synchronizable: Bool?,
            attributes: [KeychainCriterion],
            options: [KeychainCriterion]
        ) -> KeychainPassword {

            var criteria: [KeychainCriterion] = [
                .securityClass(.genericPassword),
                .service(service),
                .account(account),
                .synchronizable(synchronizable)
            ]

            if let accessGroup {
                criteria.append(.accessGroup(accessGroup))
            }

            criteria.append(contentsOf: options)

            return .init(criteria: criteria, attributes: attributes)
        }
    }

#endif
