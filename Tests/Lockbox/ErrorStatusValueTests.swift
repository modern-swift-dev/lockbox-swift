#if os(macOS) || os(iOS)
    import Foundation
    import Testing

    @Suite(.serialized) struct ErrorStatusValueTests {

        @Test func `no err is zero`() {
            #expect(noErr == 0)
        }

        @Test func `err sec item not found value`() {
            #expect(errSecItemNotFound == -25300)
        }

        @Test func `err sec duplicate item value`() {
            #expect(errSecDuplicateItem == -25299)
        }

        @Test func `err sec auth failed value`() {
            #expect(errSecAuthFailed == -25293)
        }
    }
#endif
