#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct KeychainHandleIdentityTests {

        private let service = "com.lockbox.handle.\(UUID().uuidString)"

        @Test(.requiresKeychain) func `a handle without an account never touches the items of others`() throws {
            let alice = KeychainPassword.generic(service: service, account: "alice")
            let nobody = KeychainPassword(criteria: [.securityClass(.genericPassword), .service(service)])
            defer {
                try? alice.remove()
                try? nobody.remove()
            }
            try alice.set(string: "alice")

            #expect(try nobody.getString() == nil)
            try nobody.remove()
            #expect(try alice.getString() == "alice")

            try nobody.set(string: "nobody")
            #expect(try nobody.getString() == "nobody")
            #expect(try alice.getString() == "alice")
            try nobody.remove()
            #expect(try nobody.getString() == nil)
            #expect(try alice.getString() == "alice")
        }
    }
#endif
