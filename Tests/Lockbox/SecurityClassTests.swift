#if os(macOS) || os(iOS)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct SecurityClassTests {

        @Test func `generic password query value`() {
            let value = KeychainCriterion.SecurityClass.genericPassword.queryValue
            #expect(value == (kSecClassGenericPassword as String))
        }

        @Test func `internet password query value`() {
            let value = KeychainCriterion.SecurityClass.internetPassword.queryValue
            #expect(value == (kSecClassInternetPassword as String))
        }

        @Test func `certificate query value`() {
            let value = KeychainCriterion.SecurityClass.certificate.queryValue
            #expect(value == (kSecClassCertificate as String))
        }

        @Test func `key query value`() {
            let value = KeychainCriterion.SecurityClass.key.queryValue
            #expect(value == (kSecClassKey as String))
        }

        @Test func `identity query value`() {
            let value = KeychainCriterion.SecurityClass.identity.queryValue
            #expect(value == (kSecClassIdentity as String))
        }
    }
#endif
