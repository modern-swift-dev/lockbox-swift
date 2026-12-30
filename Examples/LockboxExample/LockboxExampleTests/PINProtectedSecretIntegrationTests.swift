import Foundation
import Lockbox
import Security
import Testing

/// Exercises `PINProtectedSecret` against the iOS keychain and the Secure Enclave, which recent
/// simulators provide too.
@Suite(.serialized, .enabled(if: PINProtectedSecret.isAvailable)) struct PINProtectedSecretIntegrationTests {

    private let service = "com.example.LockboxExampleTests.\(UUID().uuidString)"
    private let secret = Data("session token".utf8)

    private var session: PINProtectedSecret {
        PINProtectedSecret(service: service, account: "worker")
    }

    private func isWrongPIN(_ pin: String) -> Bool {
        do {
            _ = try session.unlock(pin: pin)
            return false
        } catch .wrongPIN {
            return true
        } catch {
            return false
        }
    }

    @Test func `saves, unlocks, and changes the PIN`() throws {
        defer { try? session.remove() }
        try session.save(secret, pin: "123456")
        #expect(isWrongPIN("000000"))
        #expect(try session.unlock(pin: "123456") == secret)

        try session.changePIN(from: "123456", to: "654321")
        #expect(isWrongPIN("123456"))
        #expect(try session.unlock(pin: "654321") == secret)
    }

    @Test func `stores one device only item and removes it without the PIN`() throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrSynchronizable: kSecAttrSynchronizableAny,
            kSecMatchLimit: kSecMatchLimitAll,
            kSecReturnAttributes: true
        ]
        try session.save(secret, pin: "123456")

        var result: AnyObject?
        try #require(SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess)
        let items = try #require(result as? [[CFString: Any]])
        #expect(items.count == 1)
        #expect(items.first?[kSecAttrAccessible] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #expect(items.first?[kSecAttrSynchronizable] as? Bool == false)

        try session.remove()
        #expect(SecItemCopyMatching(query as CFDictionary, &result) == errSecItemNotFound)
    }
}
