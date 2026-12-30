#if canImport(Security)
    #if !os(watchOS) && !os(tvOS) && !os(visionOS)
        import Combine
        import Foundation
        import LocalAuthentication

        /// An interface for storing and retrieving credentials protected by biometric authentication.
        @MainActor public protocol BiometricServiceProtocol {

            /// The biometric authentication technology supported by the device.
            var supportedType: LABiometryType { get }

            /// A Boolean value that indicates whether biometric authentication is configured
            /// and can be evaluated.
            var isProperlyConfigured: Bool { get }

            /// A Boolean value that indicates whether the device supports biometric authentication.
            var supportedByDevice: Bool { get }

            /// A Boolean value that indicates whether protected credentials are present and
            /// can still be retrieved.
            ///
            /// `false` when the enrolled biometrics changed since the credentials were saved.
            /// The keychain query runs off the main actor.
            var hasCredentials: Bool { get async }

            /// Authenticates the user and stores credentials protected by biometrics.
            ///
            /// Replaces any stored credentials, including ones a biometric change made unreadable.
            ///
            /// - Parameters:
            ///   - username: The username or email address to store.
            ///   - password: The password to store.
            /// - Throws: An error if biometric authentication or keychain storage fails.
            func save(username: String, password: String) async throws

            /// Authenticates the user and retrieves the protected credentials.
            ///
            /// - Returns: The stored username and password.
            /// - Throws: An error if biometric authentication or keychain access fails, or
            ///   ``BiometricServiceError/biometricChanged`` if the enrolled biometrics changed
            ///   since the credentials were saved.
            func retrieve() async throws -> BiometricService.Credentials

            /// Removes the protected credentials, off the main actor.
            ///
            /// Unfinished saves and retrievals are cancelled, so they can't store or return
            /// credentials afterward.
            func forget() async
        }
    #endif

#endif
