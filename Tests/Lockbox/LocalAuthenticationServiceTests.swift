#if canImport(Security) && (os(macOS) || os(iOS))
    import Foundation
    import LocalAuthentication
    @testable import Lockbox
    import Testing

    @Suite(.serialized) struct LocalAuthenticationServiceTests {

        @Test func `configuration matches context before and after invalidation`() {
            let service = LocalAuthenticationService(reason: "Test biometric availability")
            let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
            let available = service.context.canEvaluatePolicy(policy, error: nil)
            #expect(service.isProperlyConfigured(for: policy) == available)

            let previous = service.context
            service.invalidate()
            #expect(!previous.canEvaluatePolicy(policy, error: nil))
            #expect(service.isProperlyConfigured(for: policy) == available)
            #expect(service.context.canEvaluatePolicy(policy, error: nil) == available)
        }

        @Test func `availability error is the one local authentication reports`() {
            let service = LocalAuthenticationService(reason: "Test biometric availability")
            let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
            var error: NSError?
            let available = service.context.canEvaluatePolicy(policy, error: &error)

            #expect((service.availabilityError(for: policy) == nil) == available)
            #expect(service.availabilityError(for: policy)?.errorCode == error?.code)
        }

        @Test func `availability error defaults to not enrolled`() {
            let service = ContextOnlyAuthenticationService(context: LAContext())
            #expect(service.availabilityError(for: .deviceOwnerAuthentication)?.code == .biometryNotEnrolled)
        }

        @Test func `invalidate replaces context with same configuration`() {
            let service = LocalAuthenticationService(reason: "Unlock", fallbackTitle: "Use Password", cancelTitle: "Not Now")
            let previous = service.context

            service.invalidate()
            let replacement = service.context

            #expect(replacement !== previous)
            #expect(replacement.localizedReason == "Unlock")
            #expect(replacement.localizedFallbackTitle == "Use Password")
            #expect(replacement.localizedCancelTitle == "Not Now")
            #expect(service.context === replacement)
        }

        @Test func `invalidated context reports invalid context`() {
            let service = LocalAuthenticationService(reason: "Unlock")
            let previous = service.context

            service.invalidate()

            var error: NSError?
            _ = previous.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
            #expect(error?.code == LAError.Code.invalidContext.rawValue)
        }

        @Test func `biometric state checks the biometric policy first`() {
            let context = PolicyCheckRecordingContext()
            let service = ContextOnlyAuthenticationService(context: context)

            #expect(service.biometricState == context.domainState.biometry.stateHash)
            #expect(context.checkedPolicies == [.deviceOwnerAuthenticationWithBiometrics])
        }

        @Test(.timeLimit(.minutes(1)), arguments: [LAContext.SecurityMode.highest, .normal])
        func `cancelling the task dismisses the prompt`(mode: LAContext.SecurityMode) async throws {
            let service = LocalAuthenticationService(reason: "Unlock", mode: mode, createContext: { PromptingContext() })
            let prompting = try #require(service.context as? PromptingContext)
            let accessControl = try #require(SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlocked, [], nil))

            let evaluation = Task { await service.evaluate(access: accessControl, reason: nil) }
            while !prompting.isPrompting {
                await Task.yield()
            }
            evaluation.cancel()

            guard case let .underlying(error) = await evaluation.value else {
                Issue.record("Expected cancellation")
                return
            }
            #expect((error as? LAError)?.code == .appCancel)
            #expect(service.context !== prompting)
        }

        @Test func `cancelled task does not prompt`() async throws {
            let service = LocalAuthenticationService(reason: "Unlock", createContext: { PromptingContext() })
            let context = try #require(service.context as? PromptingContext)

            let evaluation = Task {
                // Cancelled before it evaluates.
                withUnsafeCurrentTask { $0?.cancel() }
                return await service.evaluate(policy: .deviceOwnerAuthentication, reason: nil)
            }

            guard case let .underlying(error) = await evaluation.value else {
                Issue.record("Expected cancellation")
                return
            }
            #expect((error as? LAError)?.code == .appCancel)
            #expect(context.promptCount == 0)
        }

        /// The system raises an exception that Swift can't catch for an empty reason.
        @Test(arguments: [LAContext.SecurityMode.highest, .normal], ["", nil] as [String?])
        func `empty reason fails without prompting`(mode: LAContext.SecurityMode, reason: String?) async throws {
            // A `nil` reason uses the service's own, which is empty too.
            let service = LocalAuthenticationService(
                reason: reason == nil ? "" : "Unlock",
                mode: mode,
                createContext: { ApprovingContext() }
            )
            let accessControl = try #require(SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlocked, [], nil))

            let results = await [
                service.evaluate(access: accessControl, reason: reason),
                service.evaluate(policy: .deviceOwnerAuthentication, reason: reason)
            ]

            for result in results {
                guard case let .underlying(error) = result else {
                    Issue.record("Expected an error, got \(result)")
                    continue
                }
                #expect(error as? LAContext.PolicyEvaluationError == .emptyReason)
            }
        }

        #if !targetEnvironment(simulator)
            @Test func `supported type is initialized on first access`() {
                let service = LocalAuthenticationService(reason: "Test biometric availability")
                let initialType = service.supportedType
                _ = service.context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                #expect(initialType == service.context.biometryType)
            }
        #endif
    }

    /// Records which policies were checked, because a fresh context has no domain state
    /// until a biometric policy is checked.
    private final class PolicyCheckRecordingContext: LAContext, @unchecked Sendable {
        private(set) var checkedPolicies: [LAPolicy] = []

        override func canEvaluatePolicy(_ policy: LAPolicy, error: NSErrorPointer) -> Bool {
            checkedPolicies.append(policy)
            return super.canEvaluatePolicy(policy, error: error)
        }
    }

    /// Approves every evaluation without prompting.
    private final class ApprovingContext: LAContext, @unchecked Sendable {
        override func evaluatePolicy(_: LAPolicy, localizedReason _: String, reply: @escaping (Bool, any Error?) -> Void) {
            reply(true, nil)
        }

        override func evaluateAccessControl(
            _: SecAccessControl,
            operation _: LAAccessControlOperation,
            localizedReason _: String,
            reply: @escaping (Bool, any Error?) -> Void
        ) {
            reply(true, nil)
        }
    }

    /// Prompts until it's invalidated, without showing anything.
    private final class PromptingContext: LAContext, @unchecked Sendable {
        private let lock = NSLock()
        private var reply: ((Bool, any Error?) -> Void)?
        private var prompts = 0

        var isPrompting: Bool {
            lock.withLock { reply != nil }
        }

        var promptCount: Int {
            lock.withLock { prompts }
        }

        private func prompt(_ reply: @escaping (Bool, any Error?) -> Void) {
            lock.withLock {
                prompts += 1
                self.reply = reply
            }
        }

        override func evaluatePolicy(_: LAPolicy, localizedReason _: String, reply: @escaping (Bool, any Error?) -> Void) {
            prompt(reply)
        }

        override func evaluateAccessControl(
            _: SecAccessControl,
            operation _: LAAccessControlOperation,
            localizedReason _: String,
            reply: @escaping (Bool, any Error?) -> Void
        ) {
            prompt(reply)
        }

        override func invalidate() {
            let cancelled = lock.withLock {
                defer { reply = nil }
                return reply
            }
            cancelled?(false, LAError(.appCancel))
        }
    }

    /// Uses the protocol's default ``LocalAuthenticationServiceProtocol/biometricState``.
    private final class ContextOnlyAuthenticationService: LocalAuthenticationServiceProtocol, @unchecked Sendable {
        let context: LAContext

        init(context: LAContext) {
            self.context = context
        }

        var supportedType: LABiometryType {
            .none
        }

        func isProperlyConfigured(for _: LAPolicy) -> Bool {
            false
        }

        func evaluate(access _: SecAccessControl, operation _: LAAccessControlOperation, reason _: String?) async
            -> LAContext.PolicyEvaluationResult {
            .failed
        }

        func evaluate(policy _: LAPolicy, reason _: String?) async -> LAContext.PolicyEvaluationResult {
            .failed
        }

        func invalidate() {}
    }
#endif
