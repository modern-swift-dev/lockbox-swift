#if canImport(Security)
    #if os(macOS) || os(iOS)
        import Foundation
        import LocalAuthentication
        @testable import Lockbox
        import Testing

        @Suite(.serialized) struct BiometricServiceErrorTests {

            @Test func `underlying case`() {
                let underlyingError = NSError(domain: "TestDomain", code: 123)
                let error = BiometricServiceError.underlying(underlyingError)
                if case let .underlying(wrapped) = error {
                    #expect((wrapped as NSError).code == 123)
                } else {
                    Issue.record("Expected .underlying")
                }
            }

            // MARK: - isLockedOut Property Tests

            @Test func `is locked out returns true for locked out`() {
                let error = BiometricServiceError.lockedOut
                #expect(error.isLockedOut == true)
            }

            @Test func `is locked out returns false for unsupported`() {
                let error = BiometricServiceError.unsupported
                #expect(error.isLockedOut == false)
            }

            @Test func `is locked out returns false for unconfigured`() {
                let error = BiometricServiceError.unconfigured
                #expect(error.isLockedOut == false)
            }

            @Test func `is locked out returns false for failed`() {
                let error = BiometricServiceError.failed
                #expect(error.isLockedOut == false)
            }

            @Test func `is locked out returns false for cancelled`() {
                let error = BiometricServiceError.cancelled
                #expect(error.isLockedOut == false)
            }

            @Test func `is locked out returns false for unavailable`() {
                let error = BiometricServiceError.unavailable
                #expect(error.isLockedOut == false)
            }

            @Test func `is locked out returns false for unknown`() {
                let error = BiometricServiceError.unknown
                #expect(error.isLockedOut == false)
            }

            @Test func `is locked out returns false for underlying`() {
                let error = BiometricServiceError.underlying(NSError(domain: "Test", code: 0))
                #expect(error.isLockedOut == false)
            }

            // MARK: - LAError Mapping Tests

            @Test func `from LAError biometry lockout`() {
                let laError = LAError(.biometryLockout)
                let error = BiometricServiceError.from(error: laError)
                #expect(error.isLockedOut == true)
            }

            @Test func `from LAError biometry not available`() {
                let laError = LAError(.biometryNotAvailable)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .unsupported = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError biometry not enrolled`() {
                let laError = LAError(.biometryNotEnrolled)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .unconfigured = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError passcode not set`() {
                let laError = LAError(.passcodeNotSet)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .unconfigured = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError user cancel`() {
                let laError = LAError(.userCancel)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .cancelled = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError app cancel`() {
                let laError = LAError(.appCancel)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .cancelled = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError system cancel`() {
                let laError = LAError(.systemCancel)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .cancelled = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError user fallback`() {
                let laError = LAError(.userFallback)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .userFallback = error {
                        return true
                    }; return false })())
            }

            @Test(arguments: [
                BiometricServiceError.unsupported,
                .unconfigured,
                .noCredentials,
                .biometricChanged,
                .failed,
                .userFallback,
                .lockedOut,
                .cancelled,
                .unavailable,
                .unknown
            ])
            func `every case has a description`(error: BiometricServiceError) throws {
                let description = try #require(error.errorDescription)
                #expect(!description.isEmpty)
                #expect((error as NSError).localizedDescription == description)
            }

            @Test func `underlying description comes from wrapped error`() {
                let wrapped = NSError(domain: "Test", code: 1, userInfo: [NSLocalizedDescriptionKey: "Disk full"])
                let error: any Error = BiometricServiceError.underlying(wrapped)
                #expect(error.localizedDescription == "Disk full")
            }

            @Test func `user fallback is not locked out`() {
                #expect(!BiometricServiceError.userFallback.isLockedOut)
            }

            @Test func `from LAError authentication failed`() {
                let laError = LAError(.authenticationFailed)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .failed = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError invalid context`() {
                let laError = LAError(.invalidContext)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .failed = error {
                        return true
                    }; return false })())
            }

            @Test func `from LAError not interactive`() {
                let laError = LAError(.notInteractive)
                let error = BiometricServiceError.from(error: laError)
                #expect(({
                    if case .unavailable = error {
                        return true
                    }; return false })())
            }

            #if !os(iOS)
                @Test func `from LAError biometry disconnected`() {
                    let laError = LAError(.biometryDisconnected)
                    let error = BiometricServiceError.from(error: laError)
                    #expect(({
                        if case .unavailable = error {
                            return true
                        }; return false })())
                }

                @Test func `from LAError biometry not paired`() {
                    let laError = LAError(.biometryNotPaired)
                    let error = BiometricServiceError.from(error: laError)
                    #expect(({
                        if case .unconfigured = error {
                            return true
                        }; return false })())
                }

                @Test func `from LAError invalid dimensions`() {
                    let laError = LAError(.invalidDimensions)
                    let error = BiometricServiceError.from(error: laError)
                    #expect(({
                        if case .failed = error {
                            return true
                        }; return false })())
                }

                @Test func `from LAError companion not available`() {
                    let laError = LAError(.companionNotAvailable)
                    let error = BiometricServiceError.from(error: laError)
                    #expect(({
                        if case .unavailable = error {
                            return true
                        }; return false })())
                }
            #endif

            // MARK: - Generic Error Mapping Tests

            @Test func `from generic error returns underlying`() {
                let nsError = NSError(domain: "TestDomain", code: 999, userInfo: nil)
                let error = BiometricServiceError.from(error: nsError)
                if case let .underlying(wrapped) = error {
                    #expect((wrapped as NSError).code == 999)
                } else {
                    Issue.record("Expected .underlying")
                }
            }

            @Test func `from LAError wrapped as generic error`() {
                let laError = LAError(.biometryLockout)
                let error = BiometricServiceError.from(error: laError as Error)
                #expect(error.isLockedOut == true)
            }
        }
    #endif

#endif
