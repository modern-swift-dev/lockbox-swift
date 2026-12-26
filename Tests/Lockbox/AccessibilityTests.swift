#if os(macOS) || os(iOS)
    import Foundation
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct AccessibilityTests {

        @Test func `when unlocked query value`() throws {
            let value = try #require(KeychainCriterion.Accessibility.whenUnlocked.queryValue as? String)
            #expect(value == kSecAttrAccessibleWhenUnlocked as String)
        }

        @Test func `when unlocked this device only query value`() throws {
            let value = try #require(KeychainCriterion.Accessibility.whenUnlockedThisDeviceOnly.queryValue as? String)
            #expect(value == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        }

        @Test func `when password set this device only query value`() throws {
            let value = try #require(KeychainCriterion.Accessibility.whenPasswordSetThisDeviceOnly.queryValue as? String)
            #expect(value == kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String)
        }

        @Test func `after first unlock query value`() throws {
            let value = try #require(KeychainCriterion.Accessibility.afterFirstUnlock.queryValue as? String)
            #expect(value == kSecAttrAccessibleAfterFirstUnlock as String)
        }

        @Test func `after first unlock this device only query value`() throws {
            let value = try #require(KeychainCriterion.Accessibility.afterFirstUnlockThisDeviceOnly.queryValue as? String)
            #expect(value == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        }

        @Test func `criterion property`() throws {
            let accessibility = KeychainCriterion.Accessibility.whenUnlocked
            let criterion = accessibility.criterion
            if case let .accessible(accessValue) = criterion {
                let value = try #require(accessValue.queryValue as? String)
                #expect(value == kSecAttrAccessibleWhenUnlocked as String)
            } else {
                Issue.record("Expected .accessible criterion")
            }
        }
    }
#endif
