#if canImport(Security)
    import Foundation

    /// A value representation of attributes returned by a Keychain query.
    ///
    /// Construct records from the dictionary returned by the Security framework, or
    /// receive them from ``KeychainCriterion/findAll(type:service:accessGroup:accessibility:useDataProtectionKeychain:)``
    /// and `retrieve()`. Missing string attributes are represented as empty
    /// strings; optional values were absent from the result.
    public struct KeychainRecord: Sendable, Hashable {

        /// The item's service attribute (`kSecAttrService`), or an empty string when absent.
        public let service: String

        /// The internet-password security domain, or an empty string when absent.
        public let securityDomain: String

        /// The access group returned by Keychain Services, when present.
        public let accessGroup: String?

        /// Whether the returned item participates in iCloud Keychain synchronization.
        public let synchronizable: Bool?

        /// The item's account attribute (`kSecAttrAccount`), or an empty string when absent.
        public let account: String

        /// The item's creation date (`kSecAttrCreationDate`), when returned by Keychain Services.
        public let creation: Date?

        /// The item's last modification date (`kSecAttrModificationDate`), when available.
        public let lastUpdate: Date?

        /// The item's description (`kSecAttrDescription`), or an empty string when absent.
        public let itemDescription: String

        /// The item's comment (`kSecAttrComment`), or an empty string when absent.
        public let comment: String

        /// The item's label (`kSecAttrLabel`), or an empty string when absent.
        public let label: String

        /// The item's secret data (`kSecValueData`), when requested and returned.
        public let data: Data?

        /// The internet-password protocol value (`kSecAttrProtocol`), when present.
        public let urlScheme: String?

        /// The internet-password server host (`kSecAttrServer`), when present.
        public let urlHost: String?

        /// The internet-password server port (`kSecAttrPort`), when present.
        public let urlPort: Int?

        /// The internet-password path (`kSecAttrPath`), when present.
        public let urlPath: String?

        /// The typed internet-password authentication type, when present.
        public let authenticationType: KeychainCriterion.AuthenticationType?

        /// The URL that identifies this internet password.
        ///
        /// Pass it to ``KeychainPassword/internet(url:authenticationType:securityDomain:account:accessGroup:synchronizable:useDataProtectionKeychain:protection:label:comment:description:contextProvider:)``
        /// with the record's other attributes to get a handle for the same item. It's `nil` when no
        /// URL maps to the item's protocol, host, port, and path under the rules of
        /// ``KeychainCriterion/url(_:_:)``. That includes items stored without a protocol, such as
        /// ones for `sftp` URLs, and items other apps stored without a path, or without a port for
        /// `https`. To display such an item, use ``urlHost`` and the other attributes.
        public var url: URL? {
            let urlPort = urlPort ?? 0
            guard let urlHost, let urlScheme, (0 ... 65535).contains(urlPort) else {
                return nil
            }
            var components = URLComponents()
            components.scheme = KeychainCriterion.InternetProtocol.from(urlScheme).urlScheme
            // `URL.host` strips the brackets an IPv6 address needs in a URL.
            components.host = urlHost.contains(":") ? "[\(urlHost)]" : urlHost
            components.port = urlPort == 0 ? nil : urlPort
            components.path = urlPath ?? ""
            guard let url = components.url else {
                return nil
            }

            let mapping = KeychainRecord([KeychainCriterion.url(url)].query as? [String: AnyObject] ?? [:])
            let leadsBack = mapping.urlScheme == urlScheme
                && mapping.urlHost == urlHost
                && mapping.urlPort == urlPort
                && mapping.urlPath == urlPath ?? ""
            return leadsBack ? url : nil
        }

        /// Creates a record from a Security-framework attribute dictionary.
        ///
        /// - Parameter attributes: The dictionary returned by a Keychain query.
        public init(_ attributes: [String: AnyObject]) {
            service = (attributes[kSecAttrService as String] as? String) ?? ""
            securityDomain = (attributes[kSecAttrSecurityDomain as String] as? String) ?? ""
            accessGroup = attributes[kSecAttrAccessGroup as String] as? String
            synchronizable = attributes[kSecAttrSynchronizable as String] as? Bool
            account = (attributes[kSecAttrAccount as String] as? String) ?? ""
            creation = attributes[kSecAttrCreationDate as String] as? Date
            lastUpdate = attributes[kSecAttrModificationDate as String] as? Date
            itemDescription = (attributes[kSecAttrDescription as String] as? String) ?? ""
            comment = (attributes[kSecAttrComment as String] as? String) ?? ""
            label = (attributes[kSecAttrLabel as String] as? String) ?? ""
            data = (attributes[kSecValueData as String] as? Data)
            urlScheme = attributes[kSecAttrProtocol as String] as? String
            urlHost = attributes[kSecAttrServer as String] as? String
            urlPort = (attributes[kSecAttrPort as String] as? NSNumber)?.intValue
            urlPath = attributes[kSecAttrPath as String] as? String

            if let type = attributes[kSecAttrAuthenticationType as String] as? String {
                authenticationType = KeychainCriterion.AuthenticationType.from(type)
            } else {
                authenticationType = nil
            }
        }
    }

#endif
