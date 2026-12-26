#if os(macOS) || os(iOS)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct AuthenticationTypeTests {

        @Test func `ntlm query value`() {
            let value = KeychainCriterion.AuthenticationType.ntlm.queryValue
            #expect(value == (kSecAttrAuthenticationTypeNTLM as String))
        }

        @Test func `msn query value`() {
            let value = KeychainCriterion.AuthenticationType.msn.queryValue
            #expect(value == (kSecAttrAuthenticationTypeMSN as String))
        }

        @Test func `dpa query value`() {
            let value = KeychainCriterion.AuthenticationType.dpa.queryValue
            #expect(value == (kSecAttrAuthenticationTypeDPA as String))
        }

        @Test func `rpa query value`() {
            let value = KeychainCriterion.AuthenticationType.rpa.queryValue
            #expect(value == (kSecAttrAuthenticationTypeRPA as String))
        }

        @Test func `http basic query value`() {
            let value = KeychainCriterion.AuthenticationType.httpBasic.queryValue
            #expect(value == (kSecAttrAuthenticationTypeHTTPBasic as String))
        }

        @Test func `http digest query value`() {
            let value = KeychainCriterion.AuthenticationType.httpDigest.queryValue
            #expect(value == (kSecAttrAuthenticationTypeHTTPDigest as String))
        }

        @Test func `html form query value`() {
            let value = KeychainCriterion.AuthenticationType.htmlForm.queryValue
            #expect(value == (kSecAttrAuthenticationTypeHTMLForm as String))
        }

        @Test func `default query value`() {
            let value = KeychainCriterion.AuthenticationType.default.queryValue
            #expect(value == (kSecAttrAuthenticationTypeDefault as String))
        }

        @Test func `from NTLM`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeNTLM as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.ntlm.queryValue)
        }

        @Test func `from MSN`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeMSN as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.msn.queryValue)
        }

        @Test func `from DPA`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeDPA as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.dpa.queryValue)
        }

        @Test func `from RPA`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeRPA as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.rpa.queryValue)
        }

        @Test func `from HTTP basic`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeHTTPBasic as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.httpBasic.queryValue)
        }

        @Test func `from HTTP digest`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeHTTPDigest as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.httpDigest.queryValue)
        }

        @Test func `from HTML form`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeHTMLForm as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.htmlForm.queryValue)
        }

        @Test func `from default`() {
            let result = KeychainCriterion.AuthenticationType.from(kSecAttrAuthenticationTypeDefault as String)
            #expect(result.queryValue == KeychainCriterion.AuthenticationType.default.queryValue)
        }

        @Test func `from unknown preserves value`() {
            let result = KeychainCriterion.AuthenticationType.from("unknown_type")
            #expect(result.queryValue == "unknown_type")
        }
    }
#endif
