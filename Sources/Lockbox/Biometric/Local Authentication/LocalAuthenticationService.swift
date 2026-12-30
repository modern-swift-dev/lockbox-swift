#if canImport(Security)
    #if !os(watchOS) && !os(tvOS) && !os(visionOS)
        import Foundation
        import LocalAuthentication

        /// Evaluates Local Authentication policies and keychain access controls.
        ///
        /// The service owns an `LAContext` configured with localized prompt text. Reuse the
        /// instance when keychain operations must share the same authentication context.
        ///
        /// Example:
        /// ```swift
        /// let service = LocalAuthenticationService(
        ///     reason: "Unlock app",
        ///     fallbackTitle: "Use Passcode"
        /// )
        /// let result = await service.evaluate(
        ///     policy: .deviceOwnerAuthentication,
        ///     reason: nil
        /// )
        /// ```
        public final class LocalAuthenticationService: LocalAuthenticationServiceProtocol, @unchecked Sendable {

            /// The default localized explanation shown in authentication prompts.
            public let reason: String

            /// The localized title of the fallback button, or `nil` for the system default.
            public let fallbackTitle: String?

            /// The localized title of the cancel button, or `nil` for the system default.
            public let cancelTitle: String?

            /// The strategy used when evaluating keychain access.
            public let mode: LAContext.SecurityMode

            /// Guards `currentContext` and `evaluatingContexts`.
            private let lock = NSLock()

            private var currentContext: LAContext

            /// The contexts of the evaluations in progress. Each evaluation has its own, so
            /// cancelling one doesn't dismiss another's prompt.
            private var evaluatingContexts: [LAContext] = []

            /// Creates the contexts, so tests can supply ones that don't prompt.
            private let createContext: @Sendable () -> LAContext

            /// The context shared with Local Authentication and keychain operations.
            ///
            /// After an evaluation succeeds, this is the context the user authenticated.
            /// ``invalidate()`` and cancelled evaluations replace it, so read it for each
            /// operation instead of storing it.
            public var context: LAContext {
                lock.withLock { currentContext }
            }

            /// The biometric authentication technology supported by the device.
            ///
            /// The simulator reports Face ID to support development and testing.
            public var supportedType: LABiometryType {
                #if targetEnvironment(simulator)
                    return .faceID
                #else
                    let context = makeContext()
                    _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                    return context.biometryType
                #endif
            }

            /// Creates a service with a configured Local Authentication context.
            ///
            /// - Parameters:
            ///   - reason: The default localized explanation shown in authentication prompts. If
            ///     it's empty, evaluations fail with `LAContext.PolicyEvaluationError.emptyReason`.
            ///   - fallbackTitle: The localized fallback-button title, or `nil` for the system default.
            ///   - cancelTitle: The localized cancel-button title, or `nil` for the system default.
            ///   - mode: The strategy used when evaluating keychain access.
            public convenience init(
                reason: String,
                fallbackTitle: String? = nil,
                cancelTitle: String? = nil,
                mode: LAContext.SecurityMode = .adapt(.highest)
            ) {
                self.init(
                    reason: reason,
                    fallbackTitle: fallbackTitle,
                    cancelTitle: cancelTitle,
                    mode: mode,
                    createContext: { LAContext() }
                )
            }

            init(
                reason: String,
                fallbackTitle: String? = nil,
                cancelTitle: String? = nil,
                mode: LAContext.SecurityMode = .adapt(.highest),
                createContext: @escaping @Sendable () -> LAContext
            ) {
                self.reason = reason
                self.fallbackTitle = fallbackTitle
                self.cancelTitle = cancelTitle
                self.mode = mode
                self.createContext = createContext
                currentContext = Self.configure(
                    createContext(),
                    reason: reason,
                    fallbackTitle: fallbackTitle,
                    cancelTitle: cancelTitle
                )
            }

            /// A service with the same settings that shares no context with this one.
            func withOwnContexts() -> LocalAuthenticationService {
                LocalAuthenticationService(
                    reason: reason,
                    fallbackTitle: fallbackTitle,
                    cancelTitle: cancelTitle,
                    mode: mode,
                    createContext: createContext
                )
            }

            private static func configure(
                _ context: LAContext,
                reason: String,
                fallbackTitle: String?,
                cancelTitle: String?
            ) -> LAContext {
                context.localizedReason = reason
                context.localizedFallbackTitle = fallbackTitle
                context.localizedCancelTitle = cancelTitle
                return context
            }

            private func makeContext() -> LAContext {
                Self.configure(createContext(), reason: reason, fallbackTitle: fallbackTitle, cancelTitle: cancelTitle)
            }

            /// Determines whether the device can evaluate an authentication policy.
            ///
            /// The check uses its own context, so evaluations and ``invalidate()`` don't affect it.
            ///
            /// - Parameter policy: The policy whose availability should be checked.
            /// - Returns: `true` when the policy can be evaluated; otherwise, `false`.
            public func isProperlyConfigured(for policy: LAPolicy) -> Bool {
                makeContext().canEvaluatePolicy(policy, error: nil)
            }

            /// The biometric state hash of the device's enrolled biometrics, or `nil` when
            /// none are enrolled or the state isn't available.
            ///
            /// The check uses its own context, so evaluations and ``invalidate()`` don't affect it.
            public var biometricState: Data? {
                Self.biometricState(using: makeContext())
            }

            /// Finds why the device can't evaluate an authentication policy.
            ///
            /// The check uses its own context, so evaluations and ``invalidate()`` don't affect it.
            ///
            /// - Parameter policy: The policy whose availability should be checked.
            /// - Returns: The reason Local Authentication reports, such as
            ///   `LAError.biometryLockout`, or `nil` when the policy can be evaluated.
            public func availabilityError(for policy: LAPolicy) -> LAError? {
                var error: NSError?
                guard !makeContext().canEvaluatePolicy(policy, error: &error) else {
                    return nil
                }
                return error as? LAError ?? LAError(.biometryNotAvailable)
            }

            /// Evaluates the access control protecting a keychain item.
            ///
            /// - Parameters:
            ///   - access: The access-control object protecting the item.
            ///   - operation: The keychain operation to authorize. The system approves
            ///     `.createItem` without asking the user.
            ///   - reason: The localized explanation shown to the user, or `nil` to use ``reason``.
            /// - Returns: The outcome of the authentication evaluation. Cancelling the task dismisses
            ///   the prompt and returns `LAError.appCancel`.
            public func evaluate(
                access: SecAccessControl,
                operation: LAAccessControlOperation = .useItem,
                reason: String?
            ) async -> LAContext.PolicyEvaluationResult {
                await evaluateUnlessCancelled { context in
                    await context.evaluate(
                        accessControl: access,
                        operation: operation,
                        securityMode: self.mode,
                        localizedReason: reason ?? self.reason
                    )
                }
            }

            /// Evaluates a Local Authentication policy.
            ///
            /// - Parameters:
            ///   - policy: The policy to evaluate.
            ///   - reason: The localized explanation shown to the user, or `nil` to use ``reason``.
            /// - Returns: The outcome of the authentication evaluation. Cancelling the task dismisses
            ///   the prompt and returns `LAError.appCancel`.
            public func evaluate(
                policy: LAPolicy = .deviceOwnerAuthentication,
                reason: String?
            ) async -> LAContext.PolicyEvaluationResult {
                await evaluateUnlessCancelled { context in
                    await context.evaluate(
                        policy: policy,
                        reason: reason ?? self.reason
                    )
                }
            }

            /// Evaluates with a context no other evaluation uses, and dismisses the prompt if
            /// the task is cancelled.
            private func evaluateUnlessCancelled(
                _ evaluate: (LAContext) async -> LAContext.PolicyEvaluationResult
            ) async -> LAContext.PolicyEvaluationResult {
                // Cancellation invalidates the context from another thread, which `LAContext` supports.
                nonisolated(unsafe) let context = beginEvaluating()
                let result = await withTaskCancellationHandler {
                    // Cancelled before it started, so don't show a prompt.
                    Task.isCancelled ? .failed : await evaluate(context)
                } onCancel: {
                    cancelEvaluation(using: context)
                }
                // The task can be cancelled just before the prompt appears or just after the
                // user authenticates, when the context reports something else.
                guard !Task.isCancelled else {
                    cancelEvaluation(using: context)
                    return .underlying(LAError(.appCancel))
                }
                return finishEvaluating(using: context, result: result)
            }

            /// Reserves the current context, or a new one while another evaluation uses it.
            private func beginEvaluating() -> LAContext {
                lock.withLock {
                    let isInUse = evaluatingContexts.contains { $0 === currentContext }
                    let context = isInUse ? makeContext() : currentContext
                    evaluatingContexts.append(context)
                    return context
                }
            }

            /// Releases an evaluation's context, which becomes the current one if the user
            /// authenticated it.
            private func finishEvaluating(
                using context: LAContext,
                result: LAContext.PolicyEvaluationResult
            ) -> LAContext.PolicyEvaluationResult {
                lock.withLock {
                    guard let index = evaluatingContexts.firstIndex(where: { $0 === context }) else {
                        // `invalidate()` discarded the authentication.
                        if case .success = result {
                            return .underlying(LAError(.appCancel))
                        }
                        return result
                    }
                    evaluatingContexts.remove(at: index)
                    if case .success = result {
                        currentContext = context
                    }
                    return result
                }
            }

            /// Discards one evaluation's context, without affecting other evaluations.
            private func cancelEvaluation(using context: LAContext) {
                lock.withLock {
                    evaluatingContexts.removeAll { $0 === context }
                    if currentContext === context {
                        currentContext = makeContext()
                    }
                }
                context.invalidate()
            }

            /// Invalidates the current context and replaces it with a new one.
            ///
            /// Any authentication cached by the current context is discarded, and
            /// evaluations already in progress are cancelled. Later operations use
            /// the new context, so the service remains usable.
            public func invalidate() {
                let replacement = makeContext()
                let invalidated = lock.withLock {
                    defer {
                        currentContext = replacement
                        evaluatingContexts = []
                    }
                    return [currentContext] + evaluatingContexts
                }
                for context in invalidated {
                    context.invalidate()
                }
            }
        }
    #endif

#endif
