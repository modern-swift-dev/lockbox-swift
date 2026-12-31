#if canImport(Security)
    #if os(iOS) || os(macOS)
        import Foundation
        import LocalAuthentication
        import Synchronization

        /// Stores and retrieves credentials in the keychain using biometric access control.
        ///
        /// `BiometricService` protects a generic-password item with the device's current
        /// biometric set. Every call to ``save(username:password:)`` and ``retrieve()``
        /// prompts for local authentication. Overlapping calls run one at a time, in order,
        /// because the user can answer only one prompt. Services that share a
        /// ``LocalAuthenticationService`` don't affect each other: each keeps its own
        /// authentication contexts. Give each service its own instance if you wrote your own
        /// ``LocalAuthenticationServiceProtocol`` type. Cancelling the task that made a call dismisses its prompt, or ends its
        /// wait for an earlier call, and throws ``BiometricServiceError/cancelled``.
        ///
        /// The item records the biometric state it was saved with. When the enrolled
        /// biometrics change, the keychain makes the item permanently unreadable;
        /// ``retrieve()`` then throws ``BiometricServiceError/biometricChanged`` without
        /// prompting, ``hasCredentials`` is `false`, and ``save(username:password:)``
        /// replaces the item.
        ///
        /// On macOS the item is stored in the data protection keychain, which requires a
        /// signed app with a keychain access group.
        ///
        /// Example:
        /// ```swift
        /// let service = BiometricService(
        ///     service: "com.myapp",
        ///     localAuthenticationService: LocalAuthenticationService(reason: "Unlock credentials")
        /// )
        /// try await service.save(username: "user@example.com", password: "secret")
        /// let credentials = try await service.retrieve()
        /// ```
        public final class BiometricService: BiometricServiceProtocol, Sendable {

            /// The encoded representation of credentials stored in the keychain.
            public struct Credentials: Codable, Sendable, Equatable, CustomReflectable {
                /// The username associated with the stored credential.
                public let username: String

                /// The password associated with the stored credential.
                public let password: String

                /// Creates credentials, for example in a test double of ``BiometricServiceProtocol``.
                ///
                /// - Parameters:
                ///   - username: The username or email address.
                ///   - password: The password.
                public init(username: String, password: String) {
                    self.username = username
                    self.password = password
                }

                /// Hides the password when the credentials are printed, logged, or dumped.
                public var customMirror: Mirror {
                    Mirror(self, children: ["username": username, "password": "<redacted>"], displayStyle: .struct)
                }
            }

            /// The LocalAuthentication service for interacting with biometric hardware
            private let localAuthenticationService: any LocalAuthenticationServiceProtocol

            /// The service name
            private let service: String

            /// The account
            private let account: String

            /// The access group
            private let accessGroup: String?

            /// The Keychain Item that wraps the credentials
            let keychain: any BiometricCredentialStore

            /// Whether a ``save(username:password:)`` or ``retrieve()`` is using the
            /// authentication context.
            private var isAuthenticating = false

            /// The evaluation of the call that is authenticating.
            private var evaluation: Task<LAContext.PolicyEvaluationResult, Never>?

            /// Calls waiting to use the authentication context, in order. Each is resumed with
            /// whether it may use the context, or was cancelled.
            private var waitingCalls: [(id: UUID, continuation: CheckedContinuation<Bool, Never>)] = []

            /// How many times ``forget()`` was called. A call that started before the latest one
            /// must not store or return credentials.
            private var forgetCount = 0

            /// Runs one store change at a time, and holds the ``forgetCount`` of the latest
            /// removal, so a save can't store credentials after ``forget()`` removed them.
            private nonisolated let removedForgetCount = Mutex(0)

            /// The biometric authentication technology supported by the device.
            public var supportedType: LABiometryType {
                localAuthenticationService.supportedType
            }

            /// A Boolean value that indicates whether biometric authentication can be evaluated.
            ///
            /// It's also `false` while biometrics are locked out or the user has denied the app
            /// access to them. ``save(username:password:)`` and ``retrieve()`` throw an error
            /// that tells these cases apart.
            public var isProperlyConfigured: Bool {
                localAuthenticationService.isProperlyConfigured(for: .deviceOwnerAuthenticationWithBiometrics)
            }

            /// A Boolean value that indicates whether the device reports biometric hardware.
            public var supportedByDevice: Bool {
                supportedType != .none
            }

            /// A Boolean value that indicates whether stored credentials can be retrieved.
            ///
            /// `false` when no credentials are stored, or when ``retrieve()`` would throw
            /// ``BiometricServiceError/biometricChanged`` because the enrolled biometrics
            /// changed since they were saved. It agrees with ``retrieve()``'s checks before
            /// prompting.
            ///
            /// This property does not authenticate or decode the stored credentials; it reads
            /// only the item's attributes. Keychain errors other than a locked device are
            /// treated as an absence of credentials. The keychain query runs off the main actor.
            public var hasCredentials: Bool {
                get async {
                    let (keychain, authentication) = (keychain, localAuthenticationService)
                    return await Self.performOffMainActor {
                        do {
                            try Self.checkStoredItem(keychain.storedItem(), currentState: authentication.biometricState)
                            return true
                        } catch {
                            return false
                        }
                    }
                }
            }

            /// Creates a biometric credential service for a generic-password keychain item.
            ///
            /// - Parameters:
            ///   - service: The keychain service name, such as the app's bundle identifier.
            ///   - account: The account name used to identify the keychain item.
            ///   - accessGroup: The keychain access group, or `nil` to use the app's default access group.
            ///   - localAuthenticationService: The local-authentication service used for prompts
            ///     and as the keychain authentication context. The service invalidates its
            ///     context before and after each ``save(username:password:)`` and
            ///     ``retrieve()``, so an earlier authentication is never reused.
            public convenience init(
                service: String,
                account: String = "credentials",
                accessGroup: String? = nil,
                localAuthenticationService: any LocalAuthenticationServiceProtocol
            ) {
                self.init(
                    service: service,
                    account: account,
                    accessGroup: accessGroup,
                    localAuthenticationService: localAuthenticationService,
                    keychainOverride: nil
                )
            }

            init(
                service: String,
                account: String = "credentials",
                accessGroup: String? = nil,
                localAuthenticationService: any LocalAuthenticationServiceProtocol,
                keychainOverride: any BiometricCredentialStore?
            ) {
                self.service = service
                self.account = account
                self.accessGroup = accessGroup
                // Each call invalidates the context, which would dismiss another service's prompt.
                self.localAuthenticationService = (localAuthenticationService as? LocalAuthenticationService)?
                    .withOwnContexts() ?? localAuthenticationService

                keychain = keychainOverride ?? KeychainBiometricCredentialStore(
                    password: .generic(
                        service: service,
                        account: account,
                        accessGroup: accessGroup,
                        // Biometric items are device-only, so they never sync through iCloud Keychain.
                        synchronizable: false,
                        // Access-controlled items require the data protection keychain on macOS.
                        useDataProtectionKeychain: true,
                        protection: .accessControl(Self.makeAccessControl())
                    )
                )
            }

            /// Saves credentials after successfully evaluating biometric access control.
            ///
            /// The user authenticates on every call. Any credentials already stored for the
            /// configured service and account are deleted, then the new ones are added, so
            /// `save` also replaces credentials that a biometric change made unreadable
            /// (``BiometricServiceError/biometricChanged``) without a call to ``forget()``.
            /// The current biometric state is recorded with the new credentials.
            ///
            /// - Parameters:
            ///   - username: The username or email address to store.
            ///   - password: The password to store.
            /// - Throws: ``BiometricServiceError`` when biometrics are unsupported, not
            ///   configured, rejected, locked out, or unavailable, including when the device
            ///   doesn't report its biometric state. These errors leave stored credentials in
            ///   place; the system clears a lockout after the user enters the device passcode.
            ///   Encoding and keychain errors are wrapped in ``BiometricServiceError/underlying(_:)``.
            ///   If adding the new credentials fails, the old ones have already been deleted.
            ///   Cancelling the task leaves stored credentials in place, unless they're already
            ///   being replaced; the call then finishes normally.
            public func save(username: String, password: String) async throws {
                let startCount = forgetCount
                try await beginAuthenticating()
                defer { endAuthenticating() }
                try checkCancellation(since: startCount)
                try checkAvailability()

                let authentication = localAuthenticationService
                // A context that's already authenticated would let the keychain skip the prompt.
                authentication.invalidate()
                defer { authentication.invalidate() }
                let result = await evaluate()
                try checkCancellation(since: startCount)
                do {
                    switch result {
                        case .success:
                            let credentials = Credentials(username: username, password: password)
                            let data = try JSONEncoder().encode(credentials)
                            let keychain = keychain
                            // Only passed on to Keychain Services, like `KeychainCriterion`'s payload.
                            nonisolated(unsafe) let context = authentication.context
                            try await Self.performOffMainActor {
                                guard let state = authentication.biometricState else {
                                    throw BiometricServiceError.unavailable
                                }
                                try self.removedForgetCount.withLock { removedCount in
                                    guard removedCount <= startCount else {
                                        throw BiometricServiceError.cancelled
                                    }
                                    try Self.replaceItem(in: keychain, data: data, biometricState: state, context: context)
                                }
                            }
                            // ``forget()`` removes what was just stored.
                            guard forgetCount == startCount else {
                                throw BiometricServiceError.cancelled
                            }

                        case .failed:
                            throw BiometricServiceError.failed

                        case let .underlying(error):
                            throw BiometricServiceError.from(error: error)
                    }
                } catch {
                    // ``forget()`` invalidates the context, which can make the keychain call fail.
                    try checkCancellation(since: startCount)
                    if error is BiometricServiceError {
                        throw error
                    }
                    throw BiometricServiceError.underlying(error)
                }
            }

            /// Authenticates the user and retrieves the stored credentials.
            ///
            /// The user authenticates on every call; an earlier successful call doesn't
            /// unlock later ones.
            ///
            /// - Returns: The decoded username and password.
            /// - Throws: ``BiometricServiceError`` when biometrics are unsupported or not
            ///   configured, authentication fails or is locked out, or stored data cannot be
            ///   read or decoded. Keychain errors are wrapped in
            ///   ``BiometricServiceError/underlying(_:)``. Two cases are checked before prompting:
            ///   ``BiometricServiceError/noCredentials`` when nothing is stored, and
            ///   ``BiometricServiceError/biometricChanged`` when the biometric state changed
            ///   since the credentials were saved; call ``save(username:password:)`` to
            ///   replace them. A lockout leaves stored
            ///   credentials in place; call ``forget()`` if your app should discard them.
            ///   A cancelled task never receives the credentials, even if the user has
            ///   already authenticated.
            public func retrieve() async throws -> Credentials {
                let startCount = forgetCount
                try await beginAuthenticating()
                defer { endAuthenticating() }
                try checkCancellation(since: startCount)
                try checkAvailability()
                let (keychain, authentication) = (keychain, localAuthenticationService)
                let (storedItem, currentState) = await Self.performOffMainActor {
                    (keychain.storedItem(), authentication.biometricState)
                }
                try checkCancellation(since: startCount)
                // Don't ask the user to authenticate for credentials they can't read.
                try Self.checkStoredItem(storedItem, currentState: currentState)
                // A context that's already authenticated would let the keychain skip the prompt.
                // The read below uses the context evaluated here, so the user is asked once.
                authentication.invalidate()
                defer { authentication.invalidate() }
                let result = await evaluate()
                try checkCancellation(since: startCount)
                do {
                    switch result {
                        case .success:
                            // Only passed on to Keychain Services, like `KeychainCriterion`'s payload.
                            nonisolated(unsafe) let context = authentication.context
                            let data = try await Self.performOffMainActor { try keychain.getData(using: context) }
                            try checkCancellation(since: startCount)
                            guard let data else {
                                throw BiometricServiceError.noCredentials
                            }
                            return try JSONDecoder().decode(Credentials.self, from: data)
                        case .failed:
                            throw BiometricServiceError.failed
                        case let .underlying(error):
                            throw BiometricServiceError.from(error: error)
                    }
                } catch {
                    // ``forget()`` invalidates the context, which can make the keychain call fail.
                    try checkCancellation(since: startCount)
                    if error is BiometricServiceError {
                        throw error
                    }
                    throw BiometricServiceError.underlying(error)
                }
            }

            /// Removes the stored credentials and their recorded biometric state.
            ///
            /// Calls to ``save(username:password:)`` and ``retrieve()`` that haven't finished
            /// throw ``BiometricServiceError/cancelled``, and an open prompt is dismissed, so
            /// none of them stores or returns credentials afterward. `forget` doesn't wait for
            /// the prompt. This covers calls on this service, not on other services that use the
            /// same item.
            ///
            /// Removal errors are ignored. Call ``hasCredentials`` to inspect whether data
            /// remains accessible afterward. The keychain work runs off the main actor.
            public func forget() async {
                forgetCount += 1
                // Covers an evaluation that hasn't started its prompt, which invalidating misses.
                evaluation?.cancel()
                if isAuthenticating {
                    localAuthenticationService.invalidate()
                }
                let (keychain, count) = (keychain, forgetCount)
                await Self.performOffMainActor {
                    self.removedForgetCount.withLock { removedCount in
                        removedCount = max(removedCount, count)
                        try? keychain.remove()
                    }
                }
            }

            /// Replaces the stored item, if any.
            ///
            /// Never updates a biometric item: an update has to read it, which needs
            /// authentication and fails once a biometric change has invalidated it. Deleting
            /// needs neither.
            private nonisolated static func replaceItem(
                in keychain: any BiometricCredentialStore,
                data: Data,
                biometricState: Data,
                context: LAContext
            ) throws {
                // Another service or process can add the item between the two calls.
                for _ in 1 ... 4 {
                    try keychain.remove()
                    do {
                        return try keychain.add(data: data, biometricState: biometricState, using: context)
                    } catch KeychainError.duplicateItem {
                        continue
                    }
                }
                try keychain.remove()
                try keychain.add(data: data, biometricState: biometricState, using: context)
            }

            /// Asks the user to authenticate, unless the call is cancelled or ``forget()`` is called.
            private func evaluate() async -> LAContext.PolicyEvaluationResult {
                let authentication = localAuthenticationService
                let evaluation = Task {
                    if let service = authentication as? LocalAuthenticationService, case .normal = service.mode {
                        // `.normal` would also accept the passcode or an Apple Watch, which can't read the item.
                        return await service.evaluate(policy: .deviceOwnerAuthenticationWithBiometrics, reason: nil)
                    }
                    // `.createItem` is approved without asking the user.
                    return await authentication.evaluate(access: Self.makeAccessControl(), operation: .useItem, reason: nil)
                }
                self.evaluation = evaluation
                defer { self.evaluation = nil }
                return await withTaskCancellationHandler {
                    await evaluation.value
                } onCancel: {
                    evaluation.cancel()
                }
            }

            /// Throws if the call's task was cancelled, or ``forget()`` was called after the
            /// call started.
            private func checkCancellation(since startCount: Int) throws(BiometricServiceError) {
                if Task.isCancelled || forgetCount != startCount {
                    throw .cancelled
                }
            }

            /// Throws the reason biometric authentication can't be evaluated, if any.
            private func checkAvailability() throws(BiometricServiceError) {
                guard supportedByDevice else {
                    throw .unsupported
                }
                if let error = localAuthenticationService.availabilityError(for: .deviceOwnerAuthenticationWithBiometrics) {
                    throw .from(error: error)
                }
            }

            /// Waits until no other call is using the authentication context.
            ///
            /// Each call invalidates the context when it starts and finishes, which would
            /// cancel the prompt of a call that overlaps it. Throws if the task is cancelled
            /// while it waits.
            private func beginAuthenticating() async throws(BiometricServiceError) {
                guard isAuthenticating else {
                    isAuthenticating = true
                    return
                }
                let id = UUID()
                let mayAuthenticate = await withTaskCancellationHandler {
                    await withCheckedContinuation { continuation in
                        if Task.isCancelled {
                            continuation.resume(returning: false)
                        } else {
                            waitingCalls.append((id, continuation))
                        }
                    }
                } onCancel: {
                    Task { @MainActor in self.stopWaiting(id) }
                }
                guard mayAuthenticate else {
                    throw .cancelled
                }
            }

            /// Resumes a cancelled call, unless it has already stopped waiting.
            private func stopWaiting(_ id: UUID) {
                guard let index = waitingCalls.firstIndex(where: { $0.id == id }) else {
                    return
                }
                waitingCalls.remove(at: index).continuation.resume(returning: false)
            }

            /// Lets the next waiting call use the authentication context.
            private func endAuthenticating() {
                if waitingCalls.isEmpty {
                    isAuthenticating = false
                } else {
                    // `isAuthenticating` stays `true`, so no other call can start first.
                    waitingCalls.removeFirst().continuation.resume(returning: true)
                }
            }

            /// Creates the access control that protects the credentials.
            ///
            /// A new object is created for each use, so none is shared across concurrency domains.
            private nonisolated static func makeAccessControl() -> SecAccessControl {
                SecAccessControlCreateWithFlags(
                    kCFAllocatorDefault,
                    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                    .biometryCurrentSet,
                    nil
                    // swiftlint:disable:next force_unwrapping
                )!
            }

            /// Runs blocking keychain and file work away from the main actor.
            ///
            /// Keychain Services blocks the calling thread, which would hang the UI on the
            /// main thread. `@concurrent` always runs the function on the global concurrent
            /// executor. Without it, a nonisolated async function would run on the caller's
            /// actor when the `NonisolatedNonsendingByDefault` upcoming feature is enabled.
            @concurrent
            private static func performOffMainActor<T: Sendable>(
                _ work: @Sendable () throws -> T
            ) async rethrows -> T {
                try work()
            }

            /// Throws the error ``retrieve()`` reports before prompting, if any.
            ///
            /// ``hasCredentials`` uses the same check, so the two always agree.
            ///
            /// A missing recorded or current biometric state counts as a change: without
            /// both, Lockbox can't tell whether the keychain still lets the user read the
            /// item. An item whose attributes can't be read, for example while the device is
            /// locked, passes, and reading it reports the real error.
            private nonisolated static func checkStoredItem(
                _ item: StoredBiometricItem,
                currentState: Data?
            ) throws(BiometricServiceError) {
                switch item {
                    case .missing:
                        throw .noCredentials
                    case let .stored(recordedState):
                        guard let recordedState, recordedState == currentState else {
                            throw .biometricChanged
                        }
                    case .locked:
                        return
                    case let .failed(error):
                        throw .underlying(error)
                }
            }
        }

    #endif

#endif
