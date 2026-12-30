#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    struct KeychainErrorTests {

        @Test func `description survives error erasure and NSError bridging`() {
            let error: any Error = KeychainError.underlyingError(status: -25300, message: "Item not found")
            #expect(error.localizedDescription == "-25300 - Item not found")
            #expect((error as NSError).localizedDescription == "-25300 - Item not found")
        }

        @Test func `underlying error with message localized description`() {
            let error = KeychainError.underlyingError(status: -25300, message: "Item not found")
            #expect(error.localizedDescription == "-25300 - Item not found")
        }

        @Test func `underlying error without message localized description`() {
            let error = KeychainError.underlyingError(status: -25300, message: nil)
            #expect(error.localizedDescription == "-25300 - unknown error")
        }

        @Test func `underlying error with empty message`() {
            let error = KeychainError.underlyingError(status: -12345, message: "")
            #expect(error.localizedDescription == "-12345 - ")
        }

        @Test(arguments: [
            (errSecItemNotFound, KeychainError.itemNotFound),
            (errSecDuplicateItem, .duplicateItem),
            (errSecInteractionNotAllowed, .interactionNotAllowed),
            (errSecMissingEntitlement, .missingEntitlement),
            (errSecAuthFailed, .authenticationFailed),
            (errSecUserCanceled, .userCanceled)
        ])
        func `known statuses map to typed cases`(status: OSStatus, expected: KeychainError) {
            let error = KeychainError(status: status)
            // Equality compares only the status, so it can't tell a typed case from an unmapped one.
            #expect(String(describing: error) == String(describing: expected))
            #expect(error.status == status)
        }

        @Test func `unknown status keeps status and system message`() {
            let error = KeychainError(status: errSecDecode)
            #expect(error == .underlyingError(status: errSecDecode, message: errSecDecode.errorMessage))
            #expect(error.status == errSecDecode)
        }

        @Test func `equality ignores the message`() {
            #expect(KeychainError.underlyingError(status: errSecDecode, message: nil) == KeychainError(status: errSecDecode))
            #expect(KeychainError.underlyingError(status: -1, message: "a") == .underlyingError(status: -1, message: "b"))
        }

        @Test func `equality compares the status`() {
            #expect(KeychainError.underlyingError(status: -1, message: "a") != .underlyingError(status: -2, message: "a"))
            #expect(KeychainError.itemNotFound != .duplicateItem)
            #expect(KeychainError.underlyingError(status: errSecItemNotFound, message: nil) == .itemNotFound)
        }

        @Test func `decode status is not reported as invalid UTF-8`() {
            guard case .underlyingError(errSecDecode, _) = KeychainError(status: errSecDecode) else {
                Issue.record("errSecDecode from Keychain Services isn't a UTF-8 failure")
                return
            }
        }

        @Test func `invalid UTF-8 reports decode status and its own message`() {
            let error: any Error = KeychainError.invalidUTF8
            #expect(KeychainError.invalidUTF8.status == errSecDecode)
            #expect(error.localizedDescription == "\(errSecDecode) - The stored data isn't valid UTF-8.")
        }

        @Test(arguments: [
            KeychainError.itemNotFound,
            .duplicateItem,
            .interactionNotAllowed,
            .missingEntitlement,
            .authenticationFailed,
            .userCanceled,
            .invalidUTF8,
            .underlyingError(status: errSecParam, message: nil)
        ])
        func `status round trips through initializer`(error: KeychainError) {
            #expect(KeychainError(status: error.status) == error)
        }

        @Test func `typed case description includes status and system message`() throws {
            let message = try #require(errSecDuplicateItem.errorMessage)
            #expect(KeychainError.duplicateItem.localizedDescription == "\(errSecDuplicateItem) - \(message)")
        }
    }
#endif
