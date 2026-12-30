#if canImport(Security)
    import Foundation
    #if canImport(LocalAuthentication)
        import LocalAuthentication
    #endif

    /// A type-safe attribute used to build a Keychain Services query.
    ///
    /// Combine criteria in an array, then use its operation helpers to create,
    /// update, retrieve, or delete matching items. The resulting query follows the
    /// constraints of the Security framework; provide the attributes required by
    /// the selected ``KeychainCriterion/SecurityClass``. Match limits and return options
    /// apply only to searches: creating, updating, and deleting ignore them.
    ///
    /// Example:
    /// ```swift
    /// let criteria: [KeychainCriterion] = [
    ///     .securityClass(.genericPassword),
    ///     .service("com.myapp"),
    ///     .account("user@example.com"),
    ///     .accessible(.whenUnlockedThisDeviceOnly)
    /// ]
    /// try criteria.createOrUpdate(data: myData)
    /// ```
    ///
    /// `KeychainCriterion` is `Sendable` so criteria can be stored in sendable handles.
    /// The `SecAccessControl` and `LAContext` payloads aren't marked `Sendable` by their
    /// frameworks; Lockbox never mutates them and only passes them to Keychain Services.
    public enum KeychainCriterion: @unchecked Sendable {

        /// Restricts the query to an item class (`kSecClass`).
        case securityClass(SecurityClass)

        /// Matches the service attribute (`kSecAttrService`).
        case service(String)

        /// Matches an internet-password security domain (`kSecAttrSecurityDomain`).
        case securityDomain(String)

        /// Matches the synchronizability attribute (`kSecAttrSynchronizable`).
        ///
        /// Pass `nil` to omit this attribute from the query. Like any later criterion,
        /// `nil` also removes a value set by an earlier `synchronizable` or
        /// ``synchronizableAny`` criterion in the same array.
        case synchronizable(Bool?)

        /// Matches both synchronizable and device-only items
        /// (`kSecAttrSynchronizableAny`).
        ///
        /// Use this case only in search, update, and delete queries. Creating an item with
        /// it creates a device-only item.
        case synchronizableAny

        /// Matches the account attribute (`kSecAttrAccount`).
        case account(String)

        #if !os(tvOS)
            #if canImport(LocalAuthentication)
                /// Supplies the authentication context used to authorize the operation
                /// (`kSecUseAuthenticationContext`).
                case localAuthenticationContext(LAContext)

                /// Supplies a fresh authentication context when the query is built
                /// (`kSecUseAuthenticationContext`).
                ///
                /// Use this case when an `LAContext` must not be reused across operations.
                case localAuthenticationContextProvider(@Sendable () -> LAContext)
            #endif
        #endif

        /// Uses the data protection keychain on macOS (`kSecUseDataProtectionKeychain`).
        ///
        /// Every query uses exactly one keychain: the data protection keychain with this
        /// criterion, and the file-based login keychain without it. The data protection
        /// keychain requires a signed app with a keychain access group. Other platforms
        /// always use it.
        ///
        /// The login keychain ignores accessibility, access groups, and criteria that don't
        /// apply to the item class, such as a service on an internet password. It can't
        /// store an item with an access-control policy or synchronize one, so queries that ask
        /// for that throw ``KeychainError/dataProtectionKeychainRequired``.
        case useDataProtectionKeychain

        /// Matches an access group (`kSecAttrAccessGroup`).
        ///
        /// The app must have the entitlement for the supplied group.
        ///
        /// Without this criterion, `create(data:)` and `createOrUpdate(data:)` use the app's
        /// default group, while `retrieve()`, `exists()`, `update(data:)`, and `delete()` cover
        /// every group of the app. A ``KeychainPassword`` always keeps to one group. The macOS
        /// login keychain ignores access groups, so there this criterion doesn't narrow a query.
        case accessGroup(String)

        /// Sets the access-control policy for an item (`kSecAttrAccessControl`).
        case accessControl(SecAccessControl)

        /// Limits a matching query to one item (`kSecMatchLimitOne`).
        case limitOne

        /// Requests all matching items (`kSecMatchLimitAll`).
        case limitAll

        /// Controls whether the result includes item attributes (`kSecReturnAttributes`).
        case returnAttributes(Bool)

        /// Controls whether the result includes secret data (`kSecReturnData`).
        case returnData(Bool)

        /// Sets internet-password attributes from a URL and its authentication type.
        ///
        /// - The `http`, `https`, `ftp`, `ftps`, `smb`, and `ssh` schemes set the
        ///   protocol. Other schemes, including `sftp`, match only items stored without a
        ///   protocol.
        /// - Input without a scheme is treated as `https`, with its first component as the
        ///   host: `example.com/login` is host `example.com` and path `/login`, and
        ///   `example.com:8443/login` also has port `8443`. Foundation reads the latter as
        ///   scheme `example.com`, so input counts as schemeless when it has no host, doesn't
        ///   start with `/` or `.`, and either has no scheme or has an unrecognised scheme
        ///   followed by a port number (`1` to `65535`, then the end or `/`, `?`, `#`). That
        ///   makes `localhost:8080` a host and port, while `ftp://files.example.com`,
        ///   `ssh:22`, `mailto:a@b.com` and `foo:99999` keep their scheme. An unrecognised
        ///   scheme followed only by digits, like `tel:5551`, is read as a host and port.
        ///   `URL(string:)` rejects some schemeless input, such as `192.0.2.1:80`.
        /// - An explicit port is always copied. Otherwise `http` uses port `80` and
        ///   `https` uses port `443`; other schemes match only items stored without a port.
        /// - The host is copied in lowercase, and a Unicode host as Punycode, so different
        ///   spellings of a host identify the same item. A URL without a host matches only
        ///   items stored without one.
        /// - The path is copied without percent-encoding or a trailing slash, and an empty path
        ///   as `/`. So `/login` and `/login/` share an item, as do `/a/b` and `/a%2Fb`. A path
        ///   that isn't valid UTF-8, or contains a NUL character, keeps its percent-encoding and
        ///   has an item of its own.
        /// - The port isn't validated: Foundation accepts ports above 65535, and an explicit
        ///   port `0` matches items stored without a port.
        /// - The authentication type defaults to ``AuthenticationType/default``
        ///   (`kSecAttrAuthenticationTypeDefault`). It's part of the item's identity.
        ///
        /// ``KeychainPassword/internet(url:authenticationType:securityDomain:account:accessGroup:synchronizable:useDataProtectionKeychain:protection:label:comment:description:contextProvider:)``
        /// uses the same mapping and the same default authentication type.
        case url(URL, AuthenticationType = .default)

        /// Matches an internet protocol (`kSecAttrProtocol`).
        case urlScheme(InternetProtocol)

        /// Matches an internet-password server host (`kSecAttrServer`).
        case urlHost(String)

        /// Matches an internet-password server port (`kSecAttrPort`).
        case urlPort(Int)

        /// Matches an internet-password path (`kSecAttrPath`).
        case urlPath(String)

        /// Matches an internet-password authentication type (`kSecAttrAuthenticationType`).
        case urlAuthenticationType(AuthenticationType)

        /// Sets the secret data value (`kSecValueData`).
        case data(Data)

        /// Sets the item comment (`kSecAttrComment`).
        case comment(String)

        /// Sets the item description (`kSecAttrDescription`).
        case description(String)

        /// Sets the item label (`kSecAttrLabel`).
        case label(String)

        /// Sets the item's accessibility policy (`kSecAttrAccessible`).
        case accessible(Accessibility)

    }

    public extension KeychainCriterion {

        /// Returns records for all matching items in a service and optional access group.
        ///
        /// Returned records contain attributes but not secret data. Both synchronizable
        /// and device-only items are returned. If no item matches, this method returns
        /// an empty array.
        ///
        /// - Parameters:
        ///   - type: The Security item class to search. Defaults to generic passwords.
        ///   - service: The service attribute to match, or `nil` to match any. Only
        ///     generic passwords have a service; pass `nil` for other item classes.
        ///   - accessGroup: An optional entitled access group to match.
        ///   - accessibility: An optional accessibility policy to match.
        ///   - useDataProtectionKeychain: Whether macOS searches the data protection keychain
        ///     instead of the login keychain.
        /// - Returns: Attribute-only records for all matching items.
        /// - Throws: ``KeychainError`` when the
        ///   Security framework cannot perform the query.
        static func findAll(
            type: KeychainCriterion.SecurityClass = .genericPassword,
            service: String?,
            accessGroup: String? = nil,
            accessibility: Accessibility? = nil,
            useDataProtectionKeychain: Bool = false
        ) throws(KeychainError) -> [KeychainRecord] {
            var criteria = findAllCriteria(
                type: type,
                service: service,
                accessGroup: accessGroup,
                accessibility: accessibility
            )
            if useDataProtectionKeychain {
                criteria.append(.useDataProtectionKeychain)
            }

            return try items(matching: criteria).map { KeychainRecord($0) }
        }
    }

    extension KeychainCriterion {
        /// Returns the attributes of every item matching a find-all query, as stored.
        static func items(matching criteria: [KeychainCriterion]) throws(KeychainError) -> [[String: AnyObject]] {
            // Fetch matching items from the keychain.
            var queryResult: AnyObject?
            let status = try KeychainServices.copyMatching(criteria.checkedQuery(), &queryResult)

            if status.isNotFound {
                return []
            }

            if !status.isSuccessful {
                throw KeychainError(status: status)
            }

            return queryResult as? [[String: AnyObject]] ?? []
        }

        /// The query used by ``findAll(type:service:accessGroup:accessibility:useDataProtectionKeychain:)``.
        static func findAllCriteria(
            type: SecurityClass,
            service: String?,
            accessGroup: String?,
            accessibility: Accessibility?
        ) -> [KeychainCriterion] {
            var criteria: [KeychainCriterion] = [
                .securityClass(type),
                .synchronizableAny,
                .limitAll,
                .returnAttributes(true),
                .returnData(false)
            ]

            if let service {
                criteria.append(.service(service))
            }

            if let accessibility {
                criteria.append(.accessible(accessibility))
            }

            if let accessGroup {
                criteria.append(.accessGroup(accessGroup))
            }

            return criteria
        }
    }

    public extension [KeychainCriterion] {

        /// The Core Foundation dictionary represented by these criteria.
        ///
        /// If multiple criteria set the same Security attribute, the later criterion
        /// in the array wins.
        ///
        /// On macOS the dictionary always names one keychain: the login keychain, unless the
        /// criteria include ``KeychainCriterion/useDataProtectionKeychain``. Without a choice,
        /// Keychain Services would add to the login keychain, but search, update, and delete in
        /// both.
        var query: CFDictionary {
            var query = attributeValues
            #if os(macOS)
                query[kSecUseDataProtectionKeychain as String] = usesLoginKeychain ? kCFBooleanFalse : kCFBooleanTrue
            #endif
            return query as CFDictionary
        }

        /// The Security attributes these criteria set, for the attributes of an update.
        internal var attributeValues: [String: AnyObject] {
            var values = [String: AnyObject]()
            for item in self {
                item.apply(to: &values)
            }
            return values
        }

        /// The ``query``, after checking that its keychain supports what the criteria ask for.
        ///
        /// - Throws: ``KeychainError/dataProtectionKeychainRequired``.
        internal func checkedQuery() throws(KeychainError) -> CFDictionary {
            try checkKeychainSupport()
            return query
        }

        /// Throws if the login keychain is selected and can't do what the criteria ask for.
        internal func checkKeychainSupport() throws(KeychainError) {
            // Leaves out the operation criteria, which can ask the app for an authentication context.
            let values = filter { $0.role != .operation }.attributeValues
            let needsDataProtection = values[kSecAttrAccessControl as String] != nil
                || values[kSecAttrSynchronizable as String] as? Bool == true
            if usesLoginKeychain, needsDataProtection {
                throw .dataProtectionKeychainRequired
            }
        }

        /// Creates a Keychain item from these criteria and the supplied secret data.
        ///
        /// - Parameter data: The bytes stored as `kSecValueData`.
        /// - Throws: ``KeychainError`` if creation
        ///   fails, including when an equivalent item already exists.
        func create(data: Data) throws(KeychainError) {
            let status = try KeychainServices.add((writeCriteria + [.data(data)]).checkedQuery())
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
        }

        /// Updates the secret data and optional metadata of every matching Keychain item.
        ///
        /// Without ``KeychainCriterion/accessGroup(_:)``, that includes items in groups your app
        /// shares with others. On macOS, the login keychain also holds other apps' items, so use
        /// criteria that match only your app's.
        ///
        /// - Parameters:
        ///   - data: Replacement bytes stored as `kSecValueData`.
        ///   - description: An optional replacement item description.
        ///   - comment: An optional replacement item comment.
        ///   - label: An optional replacement item label.
        /// - Throws: ``KeychainError`` if the
        ///   Security framework cannot update the matching item or items.
        func update(
            data: Data,
            description: String? = nil,
            comment: String? = nil,
            label: String? = nil
        ) throws(KeychainError) {
            var attributesToUpdate: [KeychainCriterion] = [.data(data)]

            if let description {
                attributesToUpdate.append(.description(description))
            }

            if let comment {
                attributesToUpdate.append(.comment(comment))
            }

            if let label {
                attributesToUpdate.append(.label(label))
            }

            try update(attributes: attributesToUpdate)
        }

        /// Replaces the given attributes on every item matching these criteria.
        internal func update(attributes: [KeychainCriterion]) throws(KeychainError) {
            let status = try KeychainServices.updateAll(writeCriteria.checkedQuery(), attributes: attributes.attributeValues as CFDictionary)
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
        }

        /// Deletes every Keychain item matching these criteria.
        ///
        /// Without ``KeychainCriterion/accessGroup(_:)``, that includes items in groups your app
        /// shares with others. On macOS, the login keychain also holds other apps' items, so
        /// name the item's service or server: broad criteria can delete passwords your app
        /// didn't save.
        ///
        /// - Throws: ``KeychainError`` if no matching
        ///   item exists or the Security framework cannot delete it.
        func delete() throws(KeychainError) {
            let status = try KeychainServices.deleteAll(writeCriteria.checkedQuery())
            if !status.isSuccessful {
                throw KeychainError(status: status)
            }
        }

        /// Creates the item these criteria describe, or updates it if it already exists.
        ///
        /// Attempts to add the item, then updates it if an equivalent item already exists.
        /// Criteria that don't identify the item, such as ``KeychainCriterion/accessible(_:)``,
        /// ``KeychainCriterion/accessControl(_:)``, or ``KeychainCriterion/label(_:)``, aren't
        /// used to find it: they're stored with the data, and replace the item's own.
        ///
        /// Only the item these criteria would create is updated. If they leave out an
        /// identifying attribute, that's the item stored without one: criteria without an
        /// account never change the items of `alice` or `bob`. Without an access group, it's
        /// the item in the app's default group. Lockbox can't express everything that
        /// identifies a key, certificate, or identity, so for those it throws
        /// ``KeychainError/duplicateItem`` when several items match.
        ///
        /// Concurrent writers can create or delete the same item without causing an error.
        /// - Parameter data: The bytes to create or use as replacement data.
        /// - Throws: ``KeychainError`` if the create
        ///   or update operation fails.
        func createOrUpdate(data: Data) throws(KeychainError) {
            let attributes = filter { $0.role == .attribute } + [.data(data)]
            try Self.upsert(
                create: { () throws(KeychainError) in try create(data: data) },
                update: { () throws(KeychainError) in try KeychainItemQuery(creating: self).update(attributes) }
            )
        }

        /// Creates an item, or updates it if it already exists.
        ///
        /// If another thread or process deletes the item between the two calls, it's created
        /// again. Retries are bounded, so endless interference surfaces as ``KeychainError/itemNotFound``.
        ///
        /// Keeps the recovery independently testable without Keychain entitlements.
        internal static func upsert(
            create: () throws(KeychainError) -> Void,
            update: () throws(KeychainError) -> Void
        ) throws(KeychainError) {
            var remainingRetries = 4
            while true {
                do throws(KeychainError) {
                    return try create()
                } catch .duplicateItem {
                    do throws(KeychainError) {
                        return try update()
                    } catch .itemNotFound where remainingRetries > 0 {
                        remainingRetries -= 1
                    }
                }
            }
        }

        /// Reports whether at least one Keychain item matches these criteria.
        ///
        /// An item must match every criterion, including ones that don't identify it, such as
        /// its label.
        ///
        /// - Returns: `true` when an item is found; otherwise, `false`.
        /// - Throws: ``KeychainError`` when the
        ///   Security framework cannot perform the lookup.
        func exists() throws(KeychainError) -> Bool {
            // Build a query to find the item that matches the service, account and
            // access group
            var items = [KeychainCriterion]()
            items.append(contentsOf: self)
            items.append(.limitOne)
            items.append(.returnAttributes(true))
            items.append(.returnData(false))

            // Try to fetch the existing keychain item that matches the query.
            var queryResult: AnyObject?
            let status = try KeychainServices.copyMatching(items.checkedQuery(), &queryResult)

            if status.isNotFound {
                return false
            }

            if !status.isSuccessful {
                throw KeychainError(status: status)
            }

            return true
        }

        /// Retrieves the first Keychain item matching these criteria.
        ///
        /// The returned record requests both attributes and secret data. An item must match
        /// every criterion, including ones that don't identify it, such as its label. Use
        /// criteria specific enough to identify the intended item: without
        /// ``KeychainCriterion/accessGroup(_:)``, it can come from any access group of the app.
        ///
        /// - Returns: The matching record, or `nil` when no item matches or the result
        ///   cannot be represented as item attributes.
        /// - Throws: ``KeychainError`` when the
        ///   Security framework cannot perform the lookup.
        func retrieve() throws(KeychainError) -> KeychainRecord? {

            // Build a query to find the item that matches the service, account and
            // access group
            var items = [KeychainCriterion]()
            items.append(contentsOf: self)
            items.append(.limitOne)
            items.append(.returnAttributes(true))
            items.append(.returnData(true))

            // Try to fetch the existing keychain item that matches the query.
            var queryResult: AnyObject?
            let status = try KeychainServices.copyMatching(items.checkedQuery(), &queryResult)

            if status.isNotFound {
                return nil
            }

            if !status.isSuccessful {
                throw KeychainError(status: status)
            }

            guard let existingItem = queryResult as? [String: AnyObject] else {
                return nil
            }

            return KeychainRecord(existingItem)
        }

    }

    extension KeychainCriterion {

        /// Writes this criterion's Security attribute into a query dictionary.
        func apply(to query: inout [String: AnyObject]) {
            switch self {
                case let .securityClass(value):
                    query[kSecClass as String] = value.queryValue as AnyObject?
                case let .service(value):
                    query[kSecAttrService as String] = value as AnyObject?
                case let .securityDomain(value):
                    query[kSecAttrSecurityDomain as String] = value as AnyObject?
                case let .synchronizable(value):
                    query[kSecAttrSynchronizable as String] = value.map { $0 ? kCFBooleanTrue : kCFBooleanFalse }
                case .synchronizableAny:
                    query[kSecAttrSynchronizable as String] = kSecAttrSynchronizableAny
                case let .account(value):
                    query[kSecAttrAccount as String] = value as AnyObject?
                case .useDataProtectionKeychain:
                    query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue
                case let .accessGroup(value):
                    query[kSecAttrAccessGroup as String] = value as AnyObject?
                case .limitOne:
                    query[kSecMatchLimit as String] = kSecMatchLimitOne
                case .limitAll:
                    query[kSecMatchLimit as String] = kSecMatchLimitAll
                case let .returnAttributes(value):
                    query[kSecReturnAttributes as String] = value ? kCFBooleanTrue : kCFBooleanFalse
                case let .returnData(value):
                    query[kSecReturnData as String] = value ? kCFBooleanTrue : kCFBooleanFalse
                case let .accessControl(value):
                    query[kSecAttrAccessControl as String] = value as AnyObject?
                case let .data(value):
                    query[kSecValueData as String] = value as AnyObject?
                case let .description(value):
                    query[kSecAttrDescription as String] = value as AnyObject?
                case let .label(value):
                    query[kSecAttrLabel as String] = value as AnyObject?
                case let .comment(value):
                    query[kSecAttrComment as String] = value as AnyObject?
                case let .urlAuthenticationType(value):
                    query[kSecAttrAuthenticationType as String] = value.queryValue as AnyObject?
                case let .accessible(value):
                    query[kSecAttrAccessible as String] = value.queryValue
                case let .urlHost(value):
                    query[kSecAttrServer as String] = value as AnyObject?
                case let .urlScheme(value):
                    // The keychain stores a missing protocol as the number 0. On iOS an empty string doesn't match it.
                    query[kSecAttrProtocol as String] = value.queryValue.isEmpty ? NSNumber(value: 0) : value.queryValue as AnyObject?
                case let .urlPort(value):
                    query[kSecAttrPort as String] = NSNumber(value: value) as AnyObject?
                case let .urlPath(value):
                    query[kSecAttrPath as String] = value as AnyObject?
                case let .url(url, type):
                    for criterion in Self.urlCriteria(url, authenticationType: type) {
                        criterion.apply(to: &query)
                    }
                    #if !os(tvOS)
                        #if canImport(LocalAuthentication)
                            case let .localAuthenticationContext(value):
                                query[kSecUseAuthenticationContext as String] = value as AnyObject?
                            case let .localAuthenticationContextProvider(callback):
                                query[kSecUseAuthenticationContext as String] = callback() as AnyObject?
                        #endif
                    #endif
            }
        }

        /// The internet-password criteria that represent a URL.
        ///
        /// Every URL attribute is set, even when the URL lacks it: Keychain Services matches any
        /// value for an attribute missing from a query, so leaving one out would read, update,
        /// or delete other items. The values used for missing attributes are the ones Keychain
        /// Services stores when an item is created without them.
        ///
        /// See ``KeychainCriterion/url(_:_:)`` for the mapping rules.
        static func urlCriteria(_ input: URL, authenticationType: AuthenticationType) -> [KeychainCriterion] {
            let url = schemelessURLAsHTTPS(input) ?? input
            let internetProtocol: InternetProtocol? = if let scheme = url.scheme {
                InternetProtocol(urlScheme: scheme)
            } else {
                .https
            }

            return [
                .urlScheme(internetProtocol ?? .other("")),
                .urlPort(url.port ?? internetProtocol?.defaultPort ?? 0),
                .urlHost(canonicalHost(url.host ?? "")),
                .urlPath(storedPath(of: url)),
                .urlAuthenticationType(authenticationType)
            ]
        }

        /// The form in which Lockbox stores a host: lowercase, with Unicode names as Punycode.
        ///
        /// Host names are case-insensitive, so `Example.COM` and `example.com` share an item.
        static func canonicalHost(_ host: String) -> String {
            // `URL` converts a Unicode host to Punycode, unless it's percent-encoded in the URL.
            let isASCII = host.utf8.allSatisfy { $0 < 0x80 }
            let punycode = isASCII ? nil : URL(string: "https://\(host)")?.host
            return (punycode ?? host).lowercased()
        }

        private static func storedPath(of url: URL) -> String {
            let encodedPath = url.path(percentEncoded: true)
            // `URL.path` is empty if the decoded path isn't valid UTF-8, and the login keychain cuts
            // text at a NUL character, so both would select the root item. The prefix keeps the
            // encoded path apart from a path that contains the same text.
            if url.path.isEmpty ? !encodedPath.isEmpty : url.path.contains("\0") {
                return "percent-encoded:" + encodedPath
            }
            return url.path.isEmpty ? "/" : url.path
        }

        /// Returns `url` with an `https://` prefix when it's schemeless input such as
        /// `example.com/login`, and `nil` when it isn't or the prefixed text isn't a URL with a host.
        ///
        /// Foundation parses `example.com` as a path and `example.com:8443/login` as scheme
        /// `example.com`, so a missing scheme can't be detected by `url.scheme == nil`. The input is
        /// schemeless when it has no host, doesn't start with `/` or `.` (a path, not a host),
        /// and either has no scheme or has a scheme that isn't one of the recognised protocols
        /// followed by a port number.
        private static func schemelessURLAsHTTPS(_ url: URL) -> URL? {
            let text = url.absoluteString
            guard url.host == nil, !text.hasPrefix("/"), !text.hasPrefix(".") else {
                return nil
            }
            if let scheme = url.scheme {
                guard InternetProtocol(urlScheme: scheme) == nil,
                      let colon = text.firstIndex(of: ":"),
                      isPortFollowedByPathOrEnd(text[text.index(after: colon)...]) else {
                    return nil
                }
                return urlWithHost("https://" + text)
            }

            let authority = text.prefix { !"/?#".contains($0) }
            guard authority.contains("%") else {
                return urlWithHost("https://" + text)
            }
            // Foundation percent-encodes all of the input if part of it, such as an IPv6 address or
            // a Unicode host, isn't valid in a path. Undo that if it's what happened.
            if let decoded = text.removingPercentEncoding, URL(string: decoded)?.absoluteString == text {
                return urlWithHost("https://" + decoded)
            }
            // Otherwise, the input itself has a percent-encoded host.
            guard let base = authority.removingPercentEncoding.flatMap({ urlWithHost("https://" + $0) }) else {
                return nil
            }
            return urlWithHost(base.absoluteString + text.dropFirst(authority.count))
        }

        private static func urlWithHost(_ text: String) -> URL? {
            guard let url = URL(string: text), url.host?.isEmpty == false else {
                return nil
            }
            return url
        }

        /// Whether `text` starts with a port number (`1` to `65535`) that is followed by the end of
        /// the text or one of `/`, `?`, `#`.
        private static func isPortFollowedByPathOrEnd(_ text: Substring) -> Bool {
            let digits = text.prefix { $0.isASCII && $0.isNumber }
            guard (1 ... 5).contains(digits.count), let port = Int(digits), (1 ... 65535).contains(port) else {
                return false
            }
            return text.dropFirst(digits.count).first.map { "/?#".contains($0) } ?? true
        }
    }

#endif
