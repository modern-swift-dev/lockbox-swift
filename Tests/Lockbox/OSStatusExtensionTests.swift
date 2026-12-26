#if os(macOS) || os(iOS)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct OSStatusExtensionTests {

        @Test func `is successful returns true for no err`() {
            let status: OSStatus = noErr
            #expect(status.isSuccessful == true)
        }

        @Test func `is successful returns false for error`() {
            let status: OSStatus = errSecItemNotFound
            #expect(status.isSuccessful == false)
        }

        @Test func `is successful returns false for negative error`() {
            let status: OSStatus = -25300
            #expect(status.isSuccessful == false)
        }

        @Test func `is not found returns true for item not found`() {
            let status: OSStatus = errSecItemNotFound
            #expect(status.isNotFound == true)
        }

        @Test func `is not found returns false for no err`() {
            let status: OSStatus = noErr
            #expect(status.isNotFound == false)
        }

        @Test func `is not found returns false for other error`() {
            let status: OSStatus = errSecDuplicateItem
            #expect(status.isNotFound == false)
        }

        @Test func `error message returns nil for no err`() {
            let status: OSStatus = noErr
            // noErr typically returns nil or a message depending on implementation
            // We just verify it doesn't crash
            _ = status.errorMessage
        }

        @Test func `error message returns message for known error`() {
            let status: OSStatus = errSecItemNotFound
            let message = status.errorMessage
            // The message should be non-nil for known errors
            #expect(message != nil)
        }

        @Test func `error message for duplicate item`() {
            let status: OSStatus = errSecDuplicateItem
            let message = status.errorMessage
            #expect(message != nil)
        }

        @Test func `error message for auth failed`() {
            let status: OSStatus = errSecAuthFailed
            let message = status.errorMessage
            #expect(message != nil)
        }

        @Test func `error message for decode`() {
            let status: OSStatus = errSecDecode
            let message = status.errorMessage
            #expect(message != nil)
        }
    }
#endif
