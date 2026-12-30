import Foundation
import LocalAuthentication
@testable import Lockbox
import Security
import Testing

/// Exercises handles in an app with two access groups: its own, which is the default, and a
/// shared one.
@Suite(.serialized) struct AccessGroupIntegrationTests {

    private let service = "com.example.LockboxExampleTests.\(UUID().uuidString)"

    /// The other access group in the example app's entitlements.
    private func sharedAccessGroup() throws -> String {
        let probe: [KeychainCriterion] = [.securityClass(.genericPassword), .service(service), .account("probe")]
        defer { try? probe.delete() }
        try probe.create(data: Data())
        return try #require(try probe.retrieve()?.accessGroup) + ".shared"
    }

    /// Checks that `own`, which names no group, never touches `shared`.
    private func check(_ own: KeychainPassword, against shared: KeychainPassword) throws {
        defer {
            try? own.remove()
            try? shared.remove()
        }
        try shared.set(string: "shared")
        #expect(try own.getString() == nil)
        try own.remove()
        #expect(try shared.getString() == "shared")

        try own.set(string: "first")
        try own.set(string: "second")
        #expect(try own.getString() == "second")
        #expect(try shared.getString() == "shared")

        try own.remove()
        #expect(try own.getString() == nil)
        #expect(try shared.getString() == "shared")
    }

    @Test func `generic handles stay in the default group`() throws {
        try check(
            .generic(service: service, account: "user"),
            against: .generic(service: service, account: "user", accessGroup: sharedAccessGroup())
        )
    }

    @Test func `internet handles stay in the default group`() throws {
        let url = try #require(URL(string: "https://\(UUID().uuidString.lowercased()).example"))
        try check(
            .internet(url: url, account: "user"),
            against: .internet(url: url, account: "user", accessGroup: sharedAccessGroup())
        )
    }

    @Test func `handles from criteria stay in the default group`() throws {
        let criteria: [KeychainCriterion] = [.securityClass(.genericPassword), .service(service), .account("user")]
        try check(
            KeychainPassword(criteria: criteria),
            against: KeychainPassword(criteria: criteria + [.accessGroup(sharedAccessGroup())])
        )
    }

    @Test func `searches cover every group`() throws {
        let own = KeychainPassword.generic(service: service, account: "user")
        let shared = try KeychainPassword.generic(service: service, account: "user", accessGroup: sharedAccessGroup())
        try own.set(string: "own")
        try shared.set(string: "shared")

        let handles = try KeychainPassword.allGenericPassword(service: service)
        #expect(try handles.compactMap { try $0.getString() }.sorted() == ["own", "shared"])
        for handle in handles {
            try handle.remove()
        }
        #expect(try KeychainPassword.allGenericPassword(service: service).isEmpty)
    }

    /// The sample in the Lockbox 4 migration guide.
    @Test func `removing an account from every group keeps other accounts`() throws {
        let group = try sharedAccessGroup()
        let bob = KeychainPassword.generic(service: service, account: "bob", accessGroup: group)
        defer { try? bob.remove() }
        try bob.set(string: "bob")
        try KeychainPassword.generic(service: service, account: "alice").set(string: "own")
        try KeychainPassword.generic(service: service, account: "alice", accessGroup: group).set(string: "shared")

        let account = "alice"
        for record in try KeychainCriterion.findAll(service: service) where record.account == account {
            try KeychainPassword.generic(
                service: service,
                account: account,
                accessGroup: record.accessGroup,
                synchronizable: record.synchronizable
            ).remove()
        }

        #expect(try KeychainCriterion.findAll(service: service).map(\.account) == ["bob"])
        #expect(try bob.getString() == "bob")
    }

    @MainActor @Test func `biometric credentials stay in the default group`() async throws {
        let shared = try KeychainPassword.generic(service: service, account: "credentials", accessGroup: sharedAccessGroup())
        defer { try? shared.remove() }
        try shared.set(string: "shared")
        let credentials = BiometricService(
            service: service,
            localAuthenticationService: LocalAuthenticationService(reason: "Test")
        )
        let store = try #require(credentials.keychain as? KeychainBiometricCredentialStore)

        #expect(store.storedItem() == .missing)
        #expect(try store.getData(using: LAContext()) == nil)
        await credentials.forget()
        #expect(try shared.getString() == "shared")

        // Without the access control, which needs enrolled biometrics.
        let own = KeychainPassword.generic(service: service, account: "credentials")
        let ownStore = KeychainBiometricCredentialStore(password: own)
        try ownStore.add(data: Data("own".utf8), biometricState: Data([1]), using: LAContext())
        #expect(store.storedItem() == .stored(biometricState: Data([1])))
        #expect(try ownStore.getData(using: LAContext()) == Data("own".utf8))
        await credentials.forget()
        #expect(store.storedItem() == .missing)
        #expect(try shared.getString() == "shared")
    }

    @Test func `a PIN protected secret stays in the default group`() throws {
        let shared = try KeychainPassword.generic(service: service, account: "worker", accessGroup: sharedAccessGroup())
        defer { try? shared.remove() }
        try shared.set(string: "shared")
        let session = PINProtectedSecret(service: service, account: "worker")

        #expect(try !session.isSaved)
        try session.remove()
        #expect(try shared.getString() == "shared")
    }
}
