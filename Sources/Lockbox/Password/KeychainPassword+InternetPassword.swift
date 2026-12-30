#if canImport(Security)
    import Foundation
    #if canImport(LocalAuthentication)
        import LocalAuthentication
    #endif

    public extension KeychainPassword {

        #if canImport(LocalAuthentication) && !os(tvOS)
            /// Creates a handle for an internet-password keychain item.
            ///
            /// An internet password is identified by its URL attributes, authentication type,
            /// security domain, and account. The URL is mapped like ``KeychainCriterion/url(_:_:)``.
            /// Internet passwords have no service attribute; on iOS, the app's access groups
            /// already keep its items separate from other apps' items.
            /// The returned handle does not create a keychain item until data is stored with
            /// ``set(data:)`` or ``set(string:)``.
            ///
            /// - Parameters:
            ///   - url: The URL whose scheme, host, port, and path identify the internet password.
            ///     A URL without a scheme, such as `example.com:8443/login`, is treated as `https`.
            ///   - authenticationType: The authentication type associated with the password.
            ///     Defaults to ``KeychainCriterion/AuthenticationType/default``, the same default
            ///     as ``KeychainCriterion/url(_:_:)``. It's part of the item's identity.
            ///   - securityDomain: An optional security domain, such as an HTTP
            ///     authentication realm (`kSecAttrSecurityDomain`). It's part of the item's identity:
            ///     `nil` identifies the item stored without a security domain.
            ///   - account: The account identifier, such as a user name or email address.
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
            /// - Returns: A handle for the internet-password item described by these attributes.
            static func internet(
                url: URL,
                authenticationType: KeychainCriterion.AuthenticationType = .default,
                securityDomain: String? = nil,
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
                makeInternet(
                    url: url,
                    authenticationType: authenticationType,
                    securityDomain: securityDomain,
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
            /// Creates a handle for an internet-password keychain item.
            ///
            /// An internet password is identified by its URL attributes, authentication type,
            /// security domain, and account. The URL is mapped like ``KeychainCriterion/url(_:_:)``.
            /// Internet passwords have no service attribute; on iOS, the app's access groups
            /// already keep its items separate from other apps' items.
            /// The returned handle does not create a keychain item until data is stored with
            /// ``set(data:)`` or ``set(string:)``.
            ///
            /// - Parameters:
            ///   - url: The URL whose scheme, host, port, and path identify the internet password.
            ///     A URL without a scheme, such as `example.com:8443/login`, is treated as `https`.
            ///   - authenticationType: The authentication type associated with the password.
            ///     Defaults to ``KeychainCriterion/AuthenticationType/default``, the same default
            ///     as ``KeychainCriterion/url(_:_:)``. It's part of the item's identity.
            ///   - securityDomain: An optional security domain, such as an HTTP
            ///     authentication realm (`kSecAttrSecurityDomain`). It's part of the item's identity:
            ///     `nil` identifies the item stored without a security domain.
            ///   - account: The account identifier, such as a user name or email address.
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
            /// - Returns: A handle for the internet-password item described by these attributes.
            static func internet(
                url: URL,
                authenticationType: KeychainCriterion.AuthenticationType = .default,
                securityDomain: String? = nil,
                account: String,
                accessGroup: String? = nil,
                synchronizable: Bool? = nil,
                useDataProtectionKeychain: Bool = false,
                protection: Protection? = nil,
                label: String? = nil,
                comment: String? = nil,
                description: String? = nil
            ) -> KeychainPassword {
                makeInternet(
                    url: url,
                    authenticationType: authenticationType,
                    securityDomain: securityDomain,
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

        /// Returns handles for the internet-password items the app can access.
        ///
        /// Each returned handle targets exactly the item it was listed for, including items
        /// that a URL can't describe, such as ones other apps saved without an authentication
        /// type. After the item is deleted, reading its handle returns `nil`, and setting it
        /// creates the same item again. On macOS, the
        /// login keychain also contains internet passwords saved by other apps, so narrow
        /// the search with `server` or `securityDomain`.
        ///
        /// - Parameters:
        ///   - server: An optional server host to match. It's lowercased, and a Unicode host is
        ///     converted to Punycode, like the hosts Lockbox saves. To find an item whose stored
        ///     host has another form, such as one with uppercase letters saved by Lockbox 2, omit
        ///     `server` and filter the handles, or search with ``KeychainCriterion/urlHost(_:)``.
        ///   - securityDomain: An optional security domain to match.
        ///   - accessGroup: An access group used to limit the search. Pass `nil` to search
        ///     every group of the app. The macOS login keychain ignores access groups.
        ///   - useDataProtectionKeychain: Whether macOS searches the data protection keychain
        ///     instead of the login keychain.
        ///     The returned handles use the same keychain.
        /// - Returns: Handles for the matching internet-password items.
        ///   Returns an empty array when no items match.
        /// - Throws: ``KeychainError`` when the Security framework cannot search the keychain.
        static func allInternetPassword(
            server: String? = nil,
            securityDomain: String? = nil,
            accessGroup: String? = nil,
            useDataProtectionKeychain: Bool = false
        ) throws(KeychainError) -> [KeychainPassword] {
            let criteria = internetPasswordSearchCriteria(
                server: server,
                securityDomain: securityDomain,
                accessGroup: accessGroup,
                useDataProtectionKeychain: useDataProtectionKeychain
            )
            return try internetPasswords(
                from: KeychainCriterion.items(matching: criteria),
                useDataProtectionKeychain: useDataProtectionKeychain
            )
        }
    }

    extension KeychainPassword {
        /// The query used by ``allInternetPassword(server:securityDomain:accessGroup:useDataProtectionKeychain:)``.
        static func internetPasswordSearchCriteria(
            server: String?,
            securityDomain: String?,
            accessGroup: String?,
            useDataProtectionKeychain: Bool
        ) -> [KeychainCriterion] {
            var criteria = KeychainCriterion.findAllCriteria(
                type: .internetPassword,
                service: nil,
                accessGroup: accessGroup,
                accessibility: nil
            )
            if let server {
                criteria.append(.urlHost(KeychainCriterion.canonicalHost(server)))
            }
            if let securityDomain {
                criteria.append(.securityDomain(securityDomain))
            }
            return criteria + options(useDataProtectionKeychain: useDataProtectionKeychain, contextProvider: nil)
        }

        /// Builds handles that target exactly the listed items.
        static func internetPasswords(
            from items: [[String: AnyObject]],
            useDataProtectionKeychain: Bool
        ) -> [KeychainPassword] {
            items.map { item in
                let record = KeychainRecord(item)
                var criteria: [KeychainCriterion] = [
                    .securityClass(.internetPassword),
                    .securityDomain(record.securityDomain),
                    .account(record.account),
                    .urlHost(record.urlHost ?? ""),
                    .urlPort(record.urlPort ?? 0),
                    .urlPath(record.urlPath ?? ""),
                    .urlScheme(.from(record.urlScheme ?? "")),
                    .urlAuthenticationType(record.authenticationType ?? .other("")),
                    .synchronizable(record.synchronizable ?? false)
                ]
                if let accessGroup = record.accessGroup {
                    criteria.append(.accessGroup(accessGroup))
                }
                criteria += options(useDataProtectionKeychain: useDataProtectionKeychain, contextProvider: nil)
                return KeychainPassword(criteria: criteria, listedItem: item)
            }
        }

        static func makeInternet(
            url: URL,
            authenticationType: KeychainCriterion.AuthenticationType,
            securityDomain: String?,
            account: String,
            accessGroup: String?,
            synchronizable: Bool?,
            attributes: [KeychainCriterion],
            options: [KeychainCriterion]
        ) -> KeychainPassword {

            var criteria: [KeychainCriterion] = [
                .securityClass(.internetPassword),
                .account(account),
                // Without a security domain, the query would match the items of every domain.
                .securityDomain(securityDomain ?? ""),
                .synchronizable(synchronizable)
            ]

            if let accessGroup {
                criteria.append(.accessGroup(accessGroup))
            }

            criteria.append(contentsOf: options)

            criteria.append(contentsOf: KeychainCriterion.urlCriteria(url, authenticationType: authenticationType))
            return .init(criteria: criteria, attributes: attributes)
        }
    }

#endif
