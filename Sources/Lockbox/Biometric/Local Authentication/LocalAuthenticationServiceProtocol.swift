#if canImport(Security)
    #if !os(watchOS) && !os(tvOS) && !os(visionOS)
        import Foundation
        import LocalAuthentication

        /// An interface for evaluating Local Authentication policies and keychain access controls.
        public protocol LocalAuthenticationServiceProtocol: Sendable {

            /// The context whose authentication state is shared with keychain operations.
            ///
            /// After an evaluation succeeds, it's the context the user authenticated.
            var context: LAContext { get }

            /// The biometric authentication technology supported by the device.
            var supportedType: LABiometryType { get }

            /// Determines whether the context can evaluate an authentication policy.
            ///
            /// - Parameter policy: The policy whose availability should be checked.
            /// - Returns: `true` when the policy can be evaluated; otherwise, `false`.
            func isProperlyConfigured(for policy: LAPolicy) -> Bool

            /// Finds why the context can't evaluate an authentication policy.
            ///
            /// ``BiometricService`` uses the error to tell a lockout from missing enrollment.
            /// The default implementation only knows ``isProperlyConfigured(for:)``, so it
            /// reports `LAError.biometryNotEnrolled` for every failure.
            ///
            /// - Parameter policy: The policy whose availability should be checked.
            /// - Returns: The reason, or `nil` when the policy can be evaluated.
            func availabilityError(for policy: LAPolicy) -> LAError?

            /// Evaluates the access control protecting a keychain item.
            ///
            /// - Parameters:
            ///   - access: The access-control object protecting the keychain item.
            ///   - operation: The keychain operation to authorize. The system approves
            ///     `.createItem` without asking the user.
            ///   - reason: The localized explanation shown to the user, or `nil` to use
            ///     the service's default reason.
            /// - Returns: The outcome of the authentication evaluation.
            func evaluate(
                access: SecAccessControl,
                operation: LAAccessControlOperation,
                reason: String?
            ) async -> LAContext.PolicyEvaluationResult

            /// Evaluates a Local Authentication policy independently of keychain access control.
            ///
            /// - Parameters:
            ///   - policy: The authentication policy to evaluate.
            ///   - reason: The localized explanation shown to the user, or `nil` to use
            ///     the service's default reason.
            /// - Returns: The outcome of the authentication evaluation.
            func evaluate(
                policy: LAPolicy,
                reason: String?
            ) async -> LAContext.PolicyEvaluationResult

            /// An opaque value that changes when the enrolled biometrics change, or `nil`
            /// when it isn't available.
            var biometricState: Data? { get }

            /// Discards the context's cached authentication state.
            ///
            /// After invalidation, ``context`` must return a context that can still evaluate
            /// authentication. ``BiometricService`` calls this before and after each save
            /// and retrieve, so every call prompts and no authenticated context is left behind.
            func invalidate()
        }

        public extension LocalAuthenticationServiceProtocol {
            /// Reports `LAError.biometryNotEnrolled` when ``isProperlyConfigured(for:)`` is `false`.
            func availabilityError(for policy: LAPolicy) -> LAError? {
                isProperlyConfigured(for: policy) ? nil : LAError(.biometryNotEnrolled)
            }

            /// The biometric state hash of the device's enrolled biometrics, or `nil` when
            /// none are enrolled or the state isn't available.
            ///
            /// The value is `domainState.biometry.stateHash`, which changes when the
            /// enrolled biometrics change, the same event that invalidates keychain items
            /// protected with `.biometryCurrentSet`. It ignores paired companion devices, such
            /// as an Apple Watch. Apple warns that a major OS update can, exceptionally, change
            /// the value even though the enrolled biometrics are the same. A biometric policy is checked first, because a fresh or
            /// invalidated context has no domain state until then.
            var biometricState: Data? {
                Self.biometricState(using: context)
            }
        }

        extension LocalAuthenticationServiceProtocol {
            static func biometricState(using context: LAContext) -> Data? {
                _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
                return context.domainState.biometry.stateHash
            }
        }

    #endif

#endif
