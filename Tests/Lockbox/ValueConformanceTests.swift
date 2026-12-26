#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    struct ValueConformanceTests {

        private func requireSendable(_: (some Sendable).Type) {}

        @Test func `value types are sendable`() {
            requireSendable(KeychainRecord.self)
            requireSendable(KeychainError.self)
            requireSendable(KeychainCriterion.AuthenticationType.self)
            requireSendable(KeychainCriterion.InternetProtocol.self)
            requireSendable(KeychainCriterion.self)
            requireSendable(KeychainPassword.self)
            requireSendable(KeychainPassword.Protection.self)
        }

        /// `Data` prints as its size, so records and criteria don't leak secrets into logs.
        @Test func `printing records and criteria hides the data`() {
            let secret = Data("hunter2".utf8)
            let record = KeychainRecord([kSecValueData as String: secret as NSData])

            for text in ["\(record)", String(reflecting: record), "\([KeychainCriterion.data(secret)])"] {
                #expect(text.contains("7 bytes"))
                #expect(!text.contains("hunter2"))
            }
        }

        @Test func `records with same attributes are equal`() {
            let attributes: [String: AnyObject] = [
                kSecAttrService as String: "service" as NSString,
                kSecAttrAccount as String: "account" as NSString,
                kSecAttrAuthenticationType as String: kSecAttrAuthenticationTypeHTTPBasic,
                kSecValueData as String: Data("secret".utf8) as NSData
            ]

            #expect(KeychainRecord(attributes) == KeychainRecord(attributes))
            #expect(Set([KeychainRecord(attributes), KeychainRecord(attributes)]).count == 1)
        }

        @Test func `records with different attributes are not equal`() {
            let first = KeychainRecord([kSecAttrAccount as String: "first" as NSString])
            let second = KeychainRecord([kSecAttrAccount as String: "second" as NSString])

            #expect(first != second)
        }

        @Test func `criterion values compare by value`() {
            #expect(KeychainCriterion.AuthenticationType.other("custom") == .other("custom"))
            #expect(KeychainCriterion.AuthenticationType.httpBasic != .httpDigest)
            #expect(KeychainCriterion.InternetProtocol.other("imap") == .other("imap"))
            #expect(KeychainCriterion.InternetProtocol.https != .http)
        }
    }

    #if os(macOS) || os(iOS)
        extension ValueConformanceTests {
            @Test func `local authentication service is sendable`() {
                requireSendable(LocalAuthenticationService.self)
            }
        }
    #endif

    #if os(iOS) || os(macOS)
        extension ValueConformanceTests {
            @Test func `credentials are sendable and equatable`() {
                requireSendable(BiometricService.Credentials.self)
                let credentials = BiometricService.Credentials(username: "user", password: "secret")
                #expect(credentials == BiometricService.Credentials(username: "user", password: "secret"))
                #expect(credentials != BiometricService.Credentials(username: "user", password: "other"))
            }
        }
    #endif
#endif
