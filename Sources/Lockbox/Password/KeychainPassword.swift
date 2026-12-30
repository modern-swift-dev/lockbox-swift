#if canImport(Security)
    import Foundation
    import Security

    /// A handle for a single generic or internet password item in the keychain.
    ///
    /// Create a handle with ``generic(service:account:accessGroup:synchronizable:useDataProtectionKeychain:protection:label:comment:description:contextProvider:)``
    /// or ``internet(url:authenticationType:securityDomain:account:accessGroup:synchronizable:useDataProtectionKeychain:protection:label:comment:description:contextProvider:)``,
    /// then use ``set(data:)``, ``set(string:)``, ``getData()``, ``getString()``, or
    /// ``remove()`` to operate on its matching item. A handle does not read or retain
    /// the item's secret until a retrieval method is called.
    ///
    /// Example:
    /// ```swift
    /// let password = KeychainPassword.generic(
    ///     service: "com.myapp",
    ///     account: "user@example.com"
    /// )
    /// try password.set(string: "mysecret")
    /// let value = try password.getString()
    /// ```
    public struct KeychainPassword: Sendable {

        /// How a keychain item's data is protected when the item is written.
        ///
        /// An item uses either an accessibility policy or an access-control policy,
        /// never both: Keychain Services rejects an item that sets both
        /// `kSecAttrAccessible` and `kSecAttrAccessControl` with `errSecParam`.
        ///
        /// `Protection` is `Sendable` for the same reason as ``KeychainCriterion``: Lockbox
        /// never mutates the `SecAccessControl` payload and only passes it to Keychain Services.
        public enum Protection: @unchecked Sendable {

            /// Makes the item's data available according to an accessibility policy
            /// (`kSecAttrAccessible`).
            ///
            /// The policy is applied whenever the item is written.
            case accessibility(KeychainCriterion.Accessibility)

            /// Protects the item with an access-control policy (`kSecAttrAccessControl`),
            /// such as one requiring user presence or biometrics.
            ///
            /// The policy carries its own accessibility level, set when you create it with
            /// `SecAccessControlCreateWithFlags`. The policy is applied whenever the item is
            /// written, so saving with a different policy replaces the item's protection.
            case accessControl(SecAccessControl)

            /// The criterion that applies this protection to an item.
            var criterion: KeychainCriterion {
                switch self {
                    case let .accessibility(accessibility):
                        .accessible(accessibility)
                    case let .accessControl(accessControl):
                        .accessControl(accessControl)
                }
            }
        }

        /// The criteria used to identify this keychain item and configure its operations.
        ///
        /// The criteria include the item's keychain class and identifying attributes,
        /// such as its service and account. They do not include the item's stored data
        /// or the write-only ``attributes``.
        ///
        /// For a handle returned by a search, they describe the item as closely as criteria
        /// can, but the handle always targets exactly the listed item. The two differ for
        /// unusual items, such as one whose account isn't text.
        ///
        /// A handle targets one item: the one ``set(data:)`` creates. If the criteria leave out
        /// an identifying attribute, such as the account, that's the item stored without one.
        /// If they name no access group, it's the item in the app's default access group. The macOS login keychain has no access
        /// groups, so there the handle targets the item in any case, even one saved by
        /// another app.
        public let criteria: [KeychainCriterion]

        /// Attributes applied when the item is written but never used to find it.
        ///
        /// They're applied when the item is created and replaced when it's updated.
        public let attributes: [KeychainCriterion]

        /// The item a search returned, for handles that come from one.
        private let listedItem: ListedItem?

        /// The stored attributes of an item found by a search.
        ///
        /// They're property list values that Lockbox never mutates, so sharing them is safe.
        private struct ListedItem: @unchecked Sendable {
            let attributes: [String: AnyObject]
        }

        /// The exact query for the listed item, or `nil` for handles described by criteria.
        private var listedItemQuery: KeychainItemQuery? {
            listedItem.map { KeychainItemQuery(listed: $0.attributes, criteria: criteria) }
        }

        /// Creates a handle from explicit keychain criteria.
        ///
        /// Use this initializer when the password factories don't express the item you
        /// need. Include the item's class and identifying attributes in `criteria`.
        ///
        /// - Parameters:
        ///   - criteria: Criteria that identify the item and configure its operations.
        ///   - attributes: Attributes applied when the item is written but not used to
        ///     find it, such as ``KeychainCriterion/accessible(_:)`` or
        ///     ``KeychainCriterion/accessControl(_:)``. Include at most one of those two:
        ///     Keychain Services rejects an item that sets both with `errSecParam`.
        public init(criteria: [KeychainCriterion], attributes: [KeychainCriterion] = []) {
            self.criteria = criteria
            self.attributes = attributes
            listedItem = nil
        }

        /// Creates a handle for an item found by a search.
        ///
        /// - Parameters:
        ///   - criteria: The closest description of the item that criteria can give.
        ///   - listedItem: The item's stored attributes, which identify it exactly.
        init(criteria: [KeychainCriterion], listedItem: [String: AnyObject]) {
            self.criteria = criteria
            attributes = []
            self.listedItem = ListedItem(attributes: listedItem)
        }

        /// Deletes the keychain item that ``criteria`` identify.
        ///
        /// Removing an item that doesn't exist succeeds, matching ``getData()``, which
        /// returns `nil` in that case.
        ///
        /// - Throws: ``KeychainError`` when the Security framework cannot delete the
        ///   matching item.
        public func remove() throws(KeychainError) {
            do throws(KeychainError) {
                try itemQuery().delete()
            } catch .itemNotFound {
                return
            }
        }

        func retrieve() throws(KeychainError) -> KeychainRecord? {
            try itemQuery().retrieve()
        }

        /// The exact query for the listed item, or for the item a write would create.
        private func itemQuery() throws(KeychainError) -> KeychainItemQuery {
            if let listedItemQuery {
                return listedItemQuery
            }
            // Checked together with the write-only attributes, so reading an item that can't be
            // saved throws instead of finding nothing.
            try createCriteria.checkKeychainSupport()
            return try KeychainItemQuery(creating: criteria)
        }

        /// The criteria used to create a new item.
        var createCriteria: [KeychainCriterion] {
            criteria + attributes
        }

        /// Builds the write-only attributes shared by the password factories.
        static func writeAttributes(
            protection: Protection?,
            label: String?,
            comment: String?,
            description: String?
        ) -> [KeychainCriterion] {
            var attributes: [KeychainCriterion] = []
            if let protection {
                attributes.append(protection.criterion)
            }
            if let label {
                attributes.append(.label(label))
            }
            if let comment {
                attributes.append(.comment(comment))
            }
            if let description {
                attributes.append(.description(description))
            }
            return attributes
        }

        /// Builds the operation criteria shared by the password factories.
        static func options(useDataProtectionKeychain: Bool, contextProvider: KeychainCriterion?) -> [KeychainCriterion] {
            var options: [KeychainCriterion] = []
            if useDataProtectionKeychain {
                options.append(.useDataProtectionKeychain)
            }
            if let contextProvider {
                options.append(contextProvider)
            }
            return options
        }

        /// Creates the item, or updates it when an equivalent item already exists.
        func write(data: Data) throws(KeychainError) {
            guard let listedItemQuery else {
                return try createCriteria.createOrUpdate(data: data)
            }
            try [KeychainCriterion].upsert(
                create: { () throws(KeychainError) in try listedItemQuery.create(data: data) },
                update: { () throws(KeychainError) in try listedItemQuery.update([.data(data)]) }
            )
        }
    }

#endif
