#if canImport(Security)
    #if os(iOS) || os(macOS)
        import Foundation
        import LocalAuthentication
        @testable import Lockbox
        import Synchronization
        import Testing

        @Suite(.serialized)
        @MainActor struct BiometricServiceTests {

            private func makeService(
                authentication: MockLocalAuthenticationService,
                keychain: MockBiometricCredentialStore? = nil
            ) -> BiometricService {
                BiometricService(
                    service: "BiometricServiceTests",
                    localAuthenticationService: authentication,
                    keychainOverride: keychain
                )
            }

            /// Waits for `condition`. A test's time limit cancels the wait, so it fails instead of hanging.
            private func waitUntil(_ condition: () -> Bool) async throws {
                while !condition() {
                    try Task.checkCancellation()
                    await Task.yield()
                }
            }

            private func encoded(username: String, password: String) throws -> Data {
                try JSONEncoder().encode(BiometricService.Credentials(username: username, password: password))
            }

            @Test func `properties reflect local authentication service`() {
                let localAuthentication = MockLocalAuthenticationService(
                    supportedType: .faceID,
                    isConfigured: true
                )
                let service = makeService(authentication: localAuthentication)

                #expect(service.supportedType == .faceID)
                #expect(service.supportedByDevice)
                #expect(service.isProperlyConfigured)
            }

            @Test func `unsupported device throws before evaluating authentication`() async throws {
                let localAuthentication = MockLocalAuthenticationService(
                    supportedType: .none,
                    isConfigured: true
                )
                let service = makeService(authentication: localAuthentication)

                let saveError = await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user@example.com", password: "secret")
                }
                let retrieveError = await #expect(throws: BiometricServiceError.self) {
                    _ = try await service.retrieve()
                }
                #expect(String(describing: try #require(saveError)) == "unsupported")
                #expect(String(describing: try #require(retrieveError)) == "unsupported")
                #expect(localAuthentication.evaluationCount == 0)
            }

            @Test func `unconfigured device throws before evaluating authentication`() async throws {
                let localAuthentication = MockLocalAuthenticationService(
                    supportedType: .faceID,
                    isConfigured: false
                )
                let service = makeService(authentication: localAuthentication)

                let saveError = await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user@example.com", password: "secret")
                }
                let retrieveError = await #expect(throws: BiometricServiceError.self) {
                    _ = try await service.retrieve()
                }
                #expect(String(describing: try #require(saveError)) == "unconfigured")
                #expect(String(describing: try #require(retrieveError)) == "unconfigured")
                #expect(localAuthentication.evaluationCount == 0)
            }

            /// Local Authentication reports these before showing a prompt.
            @Test(arguments: [
                (LAError.Code.biometryLockout, BiometricServiceError.lockedOut),
                (.biometryNotEnrolled, .unconfigured),
                (.passcodeNotSet, .unconfigured),
                // The device has Face ID, so the user denied the app access to it.
                (.biometryNotAvailable, .unavailable)
            ])
            func `unavailable biometrics report the reason`(code: LAError.Code, expected: BiometricServiceError) async throws {
                let authentication = MockLocalAuthenticationService(isConfigured: false, availabilityError: LAError(code))
                let service = makeService(authentication: authentication)

                let saveError = await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user@example.com", password: "secret")
                }
                let retrieveError = await #expect(throws: BiometricServiceError.self) {
                    _ = try await service.retrieve()
                }
                #expect(String(describing: try #require(saveError)) == String(describing: expected))
                #expect(String(describing: try #require(retrieveError)) == String(describing: expected))
                #expect(authentication.evaluationCount == 0)
            }

            /// The user can deny access to Face ID at the prompt, after the availability check passed.
            @Test func `denying biometrics at the prompt reports them unavailable`() async throws {
                let authentication = MockLocalAuthenticationService(result: .underlying(LAError(.biometryNotAvailable)))
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                let saveError = await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user", password: "new")
                }
                let retrieveError = await #expect(throws: BiometricServiceError.self) {
                    _ = try await service.retrieve()
                }
                #expect(String(describing: try #require(saveError)) == "unavailable")
                #expect(String(describing: try #require(retrieveError)) == "unavailable")
            }

            @Test func `printing credentials hides the password`() {
                let credentials = BiometricService.Credentials(username: "user", password: "hunter2")
                var dumped = ""
                dump(credentials, to: &dumped)

                for text in ["\(credentials)", String(reflecting: credentials), "\([credentials])", dumped] {
                    #expect(text.contains("user"))
                    #expect(!text.contains("hunter2"))
                }
            }

            @Test func `missing credentials throw no credentials before authentication`() async {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)

                #expect(await !service.hasCredentials)
                do {
                    _ = try await service.retrieve()
                    Issue.record("Expected missing credentials")
                } catch BiometricServiceError.noCredentials {
                    #expect(authentication.evaluationCount == 0)
                    #expect(keychain.operations.isEmpty)
                } catch {
                    Issue.record("Unexpected error: \(error)")
                }
            }

            @Test func `credentials removed during authentication throw no credentials`() async {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(
                    authentication: authentication,
                    storedItemOverride: .stored(biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                do {
                    _ = try await service.retrieve()
                    Issue.record("Expected missing credentials")
                } catch BiometricServiceError.noCredentials {
                    #expect(authentication.evaluationCount == 1)
                    #expect(keychain.operations == [.read(afterEvaluations: 1)])
                } catch {
                    Issue.record("Unexpected error: \(error)")
                }
            }

            @Test func `has credentials reflects store`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)

                #expect(await !service.hasCredentials)
                try await service.save(username: "user", password: "secret")
                #expect(await service.hasCredentials)
                await service.forget()
                #expect(await !service.hasCredentials)
            }

            @Test func `attribute query cannot request secrets or present authentication`() throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let store = KeychainBiometricCredentialStore(
                    password: .generic(
                        service: "BiometricServiceTests",
                        account: "credentials",
                        accessGroup: "group.example",
                        useDataProtectionKeychain: true
                    )
                )
                let query = try store.attributeQuery()
                #expect(query[kSecReturnData as String] == nil)
                #expect(query[kSecReturnAttributes as String] as? Bool == true)
                #expect(query[kSecAttrAccessGroup as String] as? String == "group.example")
                #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
                let context = try #require(query[kSecUseAuthenticationContext as String] as? LAContext)
                #expect(context.interactionNotAllowed)
                #expect(context !== authentication.context)
            }

            @Test func `credentials are device only in their access group`() throws {
                let service = BiometricService(
                    service: "BiometricServiceTests",
                    accessGroup: "group.example",
                    localAuthenticationService: MockLocalAuthenticationService(result: .success)
                )
                let store = try #require(service.keychain as? KeychainBiometricCredentialStore)

                let query = try #require(store.password.criteria.query as? [String: AnyObject])
                #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
                #expect(query[kSecAttrAccessGroup as String] as? String == "group.example")
                #expect(try store.attributeQuery()[kSecAttrSynchronizable as String] as? Bool == false)
                #expect(try store.attributeQuery()[kSecAttrAccessGroup as String] as? String == "group.example")
            }

            @Test func `credentials use the data protection keychain`() throws {
                let service = makeService(authentication: MockLocalAuthenticationService(result: .success))
                let store = try #require(service.keychain as? KeychainBiometricCredentialStore)

                let query = try #require(store.password.criteria.query as? [String: AnyObject])
                #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
                let createQuery = try #require(store.password.createCriteria.query as? [String: AnyObject])
                #expect(createQuery[kSecAttrAccessControl as String] != nil)
            }

            @Test func `cancellation is reported without reading credentials`() async throws {
                let authentication = MockLocalAuthenticationService(result: .underlying(LAError(.userCancel)))
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)
                do {
                    _ = try await service.retrieve()
                    Issue.record("Expected cancellation")
                } catch BiometricServiceError.cancelled {
                    #expect(authentication.evaluationCount == 1)
                    #expect(keychain.operations.isEmpty)
                } catch {
                    Issue.record("Unexpected error: \(error)")
                }
            }

            @Test func `cancelling just after authentication never returns or replaces credentials`() async throws {
                let cancelCall = Mutex<@Sendable () -> Void> {}
                let authentication = MockLocalAuthenticationService(
                    result: .success,
                    onApproval: { cancelCall.withLock { $0() } }
                )
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                let retrieve = Task { try await service.retrieve() }
                cancelCall.withLock { $0 = { retrieve.cancel() } }
                let retrieveError = await #expect(throws: BiometricServiceError.self) { _ = try await retrieve.value }
                let save = Task { try await service.save(username: "user", password: "new") }
                cancelCall.withLock { $0 = { save.cancel() } }
                let saveError = await #expect(throws: BiometricServiceError.self) { try await save.value }

                #expect(String(describing: try #require(retrieveError)) == "cancelled")
                #expect(String(describing: try #require(saveError)) == "cancelled")
                #expect(authentication.evaluationCount == 2)
                #expect(keychain.operations.isEmpty)
            }

            @Test func `lockout keeps stored credentials`() async throws {
                let lockedOut = MockLocalAuthenticationService(result: .underlying(LAError(.biometryLockout)))
                let keychain = try MockBiometricCredentialStore(
                    authentication: lockedOut,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: lockedOut, keychain: keychain)

                let retrieveError = await #expect(throws: BiometricServiceError.self) {
                    _ = try await service.retrieve()
                }
                let saveError = await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user", password: "new")
                }
                #expect(retrieveError?.isLockedOut == true)
                #expect(saveError?.isLockedOut == true)
                #expect(keychain.operations.isEmpty)
                #expect(await service.hasCredentials)
            }

            @Test func `retrieve returns the saved credentials`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let service: any BiometricServiceProtocol = makeService(
                    authentication: authentication,
                    keychain: MockBiometricCredentialStore(authentication: authentication)
                )

                try await service.save(username: "person@example.com", password: "secret")

                #expect(try await service.retrieve() == .init(username: "person@example.com", password: "secret"))
            }

            @Test func `keychain access runs off the main thread`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)

                _ = await service.hasCredentials
                #expect(keychain.mainThreadAccessCount == 0, "hasCredentials")
                try await service.save(username: "user", password: "secret")
                #expect(keychain.mainThreadAccessCount == 0, "save")
                _ = try await service.retrieve()
                #expect(keychain.mainThreadAccessCount == 0, "retrieve")
                await service.forget()
                #expect(keychain.mainThreadAccessCount == 0, "forget")

                #expect(keychain.operations == [
                    .remove,
                    .add(afterEvaluations: 1),
                    .read(afterEvaluations: 2),
                    .remove
                ])
                #expect(keychain.mainThreadAccessCount == 0)
            }

            @Test func `save records the biometric state with the item`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, biometricState: Data([7]))
                let keychain = MockBiometricCredentialStore(authentication: authentication)

                try await makeService(authentication: authentication, keychain: keychain)
                    .save(username: "user", password: "secret")

                #expect(keychain.recordedBiometricState == Data([7]))
                #expect(keychain.operations == [.remove, .add(afterEvaluations: 1)])
            }

            @Test func `save over an existing item deletes then adds`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)
                try await service.save(username: "user", password: "old")

                try await service.save(username: "user", password: "new")

                #expect(keychain.operations == [
                    .remove, .add(afterEvaluations: 1),
                    .remove, .add(afterEvaluations: 2)
                ])
                #expect(try await service.retrieve() == .init(username: "user", password: "new"))
            }

            @Test func `forget removes credentials`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)
                try await service.save(username: "user", password: "secret")

                await service.forget()

                #expect(keychain.operations.last == .remove)
                #expect(keychain.storedItem() == .missing)
            }

            /// A `dismissesPrompts` of `false` stands for a prompt that stays open after `forget()`.
            @Test(.timeLimit(.minutes(1)), arguments: [true, false])
            func `forget during a save leaves nothing stored`(dismissesPrompts: Bool) async throws {
                let authentication = MockLocalAuthenticationService(
                    result: .success,
                    holdsEvaluations: true,
                    dismissesPrompts: dismissesPrompts
                )
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "old"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)
                let save = Task { try await service.save(username: "user", password: "new") }
                try await waitUntil { authentication.isPrompting }
                let queued = Task { try await service.save(username: "user", password: "queued") }
                await Task.yield()

                await service.forget()
                #expect(keychain.storedItem() == .missing)
                #expect(authentication.isPrompting == !dismissesPrompts)
                authentication.answerPrompt()

                for call in [save, queued] {
                    let error = await #expect(throws: BiometricServiceError.self) { try await call.value }
                    #expect(String(describing: try #require(error)) == "cancelled")
                }
                #expect(keychain.storedItem() == .missing)
                #expect(authentication.evaluationCount == 1)
            }

            @Test func `credentials can be saved again after forget`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let service = makeService(
                    authentication: authentication,
                    keychain: MockBiometricCredentialStore(authentication: authentication)
                )
                await service.forget()

                try await service.save(username: "user", password: "secret")

                #expect(try await service.retrieve().password == "secret")
            }

            @Test(.timeLimit(.minutes(1))) func `cancelling a queued call leaves the others alone`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, holdsEvaluations: true)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)
                let active = Task { try await service.save(username: "user", password: "active") }
                try await waitUntil { authentication.isPrompting }
                let cancelled = Task { try await service.save(username: "user", password: "cancelled") }
                let last = Task { try await service.retrieve() }
                await Task.yield()

                cancelled.cancel()
                // Finishes while the active call still waits for the user.
                let error = await #expect(throws: BiometricServiceError.self) { try await cancelled.value }
                #expect(String(describing: try #require(error)) == "cancelled")
                try #require(authentication.isPrompting)

                authentication.answerPrompt()
                try await active.value
                try await waitUntil { authentication.isPrompting }
                authentication.answerPrompt()
                #expect(try await last.value.password == "active")
                #expect(authentication.evaluationCount == 2)
            }

            @Test(.timeLimit(.minutes(1))) func `a call queued behind forget is cancelled whatever is stored`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, holdsEvaluations: true)
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "old"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)
                let active = Task { try await service.retrieve() }
                try await waitUntil { authentication.isPrompting }
                let queued = Task { try await service.retrieve() }
                await Task.yield()

                await service.forget()

                for call in [active, queued] {
                    let error = await #expect(throws: BiometricServiceError.self) { _ = try await call.value }
                    #expect(String(describing: try #require(error)) == "cancelled")
                }
            }

            @Test(.timeLimit(.minutes(1))) func `forget before the prompt appears prevents it`() async throws {
                let authentication = MockLocalAuthenticationService(
                    result: .success,
                    holdsEvaluations: true,
                    promptsAfterInvalidation: true
                )
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)
                let save = Task { try await service.save(username: "user", password: "new") }
                try await waitUntil { authentication.isStarting }

                await service.forget()

                let error = await #expect(throws: BiometricServiceError.self) { try await save.value }
                #expect(String(describing: try #require(error)) == "cancelled")
                #expect(authentication.evaluationCount == 0)
            }

            @Test(.timeLimit(.minutes(1))) func `forget while a save is storing cancels the save`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)
                keychain.onAdd = {
                    let forgetting = DispatchSemaphore(value: 0)
                    Task { @MainActor in
                        forgetting.signal()
                        await service.forget()
                    }
                    forgetting.wait()
                }

                let error = await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user", password: "new")
                }

                #expect(String(describing: try #require(error)) == "cancelled")
                await service.forget()
                #expect(keychain.storedItem() == .missing)
            }

            @Test(.timeLimit(.minutes(1))) func `services that share authentication keep each other's prompts open`() async throws {
                let contexts = Mutex<[FaceIDContext]>([])
                let shared = LocalAuthenticationService(reason: "Test", mode: .normal, createContext: {
                    let context = FaceIDContext()
                    contexts.withLock { $0.append(context) }
                    return context
                })
                let store = MockBiometricCredentialStore(authentication: MockLocalAuthenticationService())
                let services = (1 ... 2).map { _ in
                    BiometricService(service: "Shared", localAuthenticationService: shared, keychainOverride: store)
                }
                let promptCount = { contexts.withLock { $0.count { $0.isPrompting } } }

                let first = Task { try await services[0].save(username: "user", password: "first") }
                try await waitUntil { promptCount() == 1 }
                let second = Task { try await services[1].save(username: "user", password: "second") }
                try await waitUntil { promptCount() == 2 }
                await services[1].forget()
                _ = await second.result
                #expect(promptCount() == 1)

                await services[0].forget()
                _ = await first.result
                #expect(promptCount() == 0)
            }

            @Test(.timeLimit(.minutes(1))) func `normal mode asks for biometrics only`() async throws {
                let contexts = Mutex<[FaceIDContext]>([])
                let authentication = LocalAuthenticationService(reason: "Test", mode: .normal, createContext: {
                    let context = FaceIDContext()
                    contexts.withLock { $0.append(context) }
                    return context
                })
                let store = MockBiometricCredentialStore(authentication: MockLocalAuthenticationService())
                let service = BiometricService(service: "Normal", localAuthenticationService: authentication, keychainOverride: store)

                let saving = Task { try await service.save(username: "user", password: "secret") }
                try await waitUntil { contexts.withLock { $0.contains { $0.isPrompting } } }

                #expect(contexts.withLock { $0.flatMap(\.evaluatedPolicies) } == [.deviceOwnerAuthenticationWithBiometrics])
                await service.forget()
                _ = await saving.result
            }

            @Test func `save succeeds when another service saves the same item`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication, competingAdds: 2)
                let service = makeService(authentication: authentication, keychain: keychain)

                try await service.save(username: "user", password: "mine")

                #expect(try await service.retrieve().password == "mine")
            }

            @Test func `failed add is reported`() async {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(authentication: authentication, failsAdds: true)
                let service = makeService(authentication: authentication, keychain: keychain)
                await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user", password: "secret")
                }
                #expect(authentication.evaluationCount == 1)
                #expect(keychain.operations == [.remove, .add(afterEvaluations: 1)])
                #expect(keychain.storedItem() == .missing)
                #expect(authentication.context !== authentication.evaluatedContexts.last)
            }

            @Test func `rejected authentication does not touch the keychain`() async throws {
                let authentication = MockLocalAuthenticationService(result: .failed)
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)
                await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user", password: "new")
                }
                #expect(keychain.operations.isEmpty)
            }

            @Test(arguments: [
                LAContext.PolicyEvaluationResult.failed,
                .underlying(LAError(.userCancel)),
                .underlying(LAError(.authenticationFailed))
            ])
            func `save keeps the stored credentials unless the user authenticates`(
                result: LAContext.PolicyEvaluationResult
            ) async throws {
                let authentication = MockLocalAuthenticationService(result: result)
                let stored = try encoded(username: "user", password: "secret")
                let keychain = MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: stored, biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                await #expect(throws: BiometricServiceError.self) {
                    try await service.save(username: "user", password: "new")
                }

                #expect(authentication.evaluationCount == 1)
                #expect(try keychain.getData(using: LAContext()) == stored)
            }

            @Test func `stored item reads the recorded biometric state`() {
                let state = [kSecAttrGeneric as String: Data([1])]
                #expect(KeychainBiometricCredentialStore.storedItem(status: errSecSuccess, attributes: state)
                    == .stored(biometricState: Data([1])))
                #expect(KeychainBiometricCredentialStore.storedItem(status: errSecSuccess, attributes: [:])
                    == .stored(biometricState: nil))
                #expect(KeychainBiometricCredentialStore.storedItem(status: errSecInteractionNotAllowed, attributes: nil)
                    == .locked)
                #expect(KeychainBiometricCredentialStore.storedItem(status: errSecItemNotFound, attributes: nil) == .missing)
                #expect(KeychainBiometricCredentialStore.storedItem(status: errSecMissingEntitlement, attributes: nil)
                    == .failed(.missingEntitlement))
            }

            @Test func `retrieve reports a keychain error before prompting`() async {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = MockBiometricCredentialStore(
                    authentication: authentication,
                    storedItemOverride: .failed(.missingEntitlement)
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                do {
                    _ = try await service.retrieve()
                    Issue.record("Expected a keychain error")
                } catch let BiometricServiceError.underlying(error) {
                    #expect(error as? KeychainError == .missingEntitlement)
                    #expect(authentication.evaluationCount == 0)
                } catch {
                    Issue.record("Unexpected error: \(error)")
                }
            }

            @Test func `add query records the biometric state with the protected data`() throws {
                let service = makeService(authentication: MockLocalAuthenticationService(result: .success))
                let store = try #require(service.keychain as? KeychainBiometricCredentialStore)

                let query = store.addQuery(data: Data([9]), biometricState: Data([1]), context: LAContext())

                #expect(query[kSecAttrGeneric as String] as? Data == Data([1]))
                #expect(query[kSecValueData as String] as? Data == Data([9]))
                #expect(query[kSecAttrAccessControl as String] != nil)
                #expect(query[kSecAttrService as String] as? String == "BiometricServiceTests")
                #expect(query[kSecAttrAccount as String] as? String == "credentials")
            }

            @Test func `changed biometrics are reported before prompting`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, biometricState: Data([2]))
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                #expect(await !service.hasCredentials)
                do {
                    _ = try await service.retrieve()
                    Issue.record("Expected a biometric change")
                } catch BiometricServiceError.biometricChanged {
                    #expect(authentication.evaluationCount == 0)
                    #expect(keychain.operations.isEmpty)
                } catch {
                    Issue.record("Unexpected error: \(error)")
                }
            }

            @Test func `save replaces credentials invalidated by a biometric change`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, biometricState: Data([2]))
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "old"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                try await service.save(username: "user", password: "new")

                #expect(keychain.operations == [.remove, .add(afterEvaluations: 1)])
                #expect(keychain.recordedBiometricState == Data([2]))
                #expect(await service.hasCredentials)
                #expect(try await service.retrieve() == .init(username: "user", password: "new"))
            }

            @Test func `save without a biometric state keeps the existing item`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, biometricState: nil)
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "old"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                do {
                    try await service.save(username: "user", password: "new")
                    Issue.record("Expected unavailable biometrics")
                } catch BiometricServiceError.unavailable {
                    #expect(keychain.operations.isEmpty)
                } catch {
                    Issue.record("Unexpected error: \(error)")
                }
            }

            /// Whether `hasCredentials` is `true`, and `retrieve()` therefore prompts, for a
            /// stored item and the device's current biometric state.
            @Test(arguments: [
                (StoredBiometricItem.missing, Data([1]), false),
                (.stored(biometricState: Data([1])), Data([1]), true),
                (.stored(biometricState: Data([2])), Data([1]), false),
                // Saved without a recorded state, such as by Lockbox 2.
                (.stored(biometricState: nil), Data([1]), false),
                // The device's current state isn't available.
                (.stored(biometricState: Data([1])), nil, false),
                (.locked, Data([1]), true),
                (.failed(.missingEntitlement), Data([1]), false)
            ] as [(StoredBiometricItem, Data?, Bool)])
            func `has credentials agrees with retrieve`(item: StoredBiometricItem, currentState: Data?, expected: Bool) async {
                let authentication = MockLocalAuthenticationService(result: .success, biometricState: currentState)
                let keychain = MockBiometricCredentialStore(authentication: authentication, storedItemOverride: item)
                let service = makeService(authentication: authentication, keychain: keychain)

                #expect(await service.hasCredentials == expected)
                _ = try? await service.retrieve()
                #expect((authentication.evaluationCount == 1) == expected)
            }

            @Test func `every retrieve authenticates with a fresh context`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success)
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)
                // The app may already have authenticated the shared context.
                let sharedContext = authentication.context

                _ = try await service.retrieve()
                _ = try await service.retrieve()

                let evaluated = authentication.evaluatedContexts
                try #require(evaluated.count == 2)
                #expect(evaluated[0] !== sharedContext)
                #expect(evaluated[1] !== evaluated[0])
                // Each read uses the context that was just authenticated, so it doesn't prompt again.
                try #require(keychain.readContexts.count == 2)
                #expect(keychain.readContexts[0] === evaluated[0])
                #expect(keychain.readContexts[1] === evaluated[1])
            }

            @Test(arguments: [
                LAContext.PolicyEvaluationResult.success,
                .failed,
                .underlying(LAError(.userCancel))
            ])
            func `no authenticated context outlives an operation`(result: LAContext.PolicyEvaluationResult) async throws {
                let authentication = MockLocalAuthenticationService(result: result)
                let keychain = try MockBiometricCredentialStore(
                    authentication: authentication,
                    item: .init(data: encoded(username: "user", password: "secret"), biometricState: Data([1]))
                )
                let service = makeService(authentication: authentication, keychain: keychain)

                let beforeRetrieve = authentication.context
                _ = try? await service.retrieve()
                let retrieveContext = try #require(authentication.evaluatedContexts.last)
                #expect(retrieveContext !== beforeRetrieve)
                #expect(authentication.context !== retrieveContext)

                let beforeSave = authentication.context
                try? await service.save(username: "user", password: "new")
                let saveContext = try #require(authentication.evaluatedContexts.last)
                #expect(saveContext !== beforeSave)
                #expect(authentication.context !== saveContext)
            }

            @Test(.timeLimit(.minutes(1))) func `overlapping calls run one at a time`() async throws {
                let authentication = MockLocalAuthenticationService(result: .success, holdsEvaluations: true)
                let keychain = MockBiometricCredentialStore(authentication: authentication)
                let service = makeService(authentication: authentication, keychain: keychain)

                let first = Task { try await service.save(username: "user", password: "first") }
                try await waitUntil { authentication.isPrompting }
                let second = Task { try await service.save(username: "user", password: "second") }
                let third = Task { try await service.retrieve() }
                // Give the later calls a chance to interfere with the first prompt.
                for _ in 0 ..< 100 {
                    await Task.yield()
                }
                #expect(authentication.evaluationCount == 1)
                #expect(authentication.isPrompting)

                for prompt in 1 ... 3 {
                    try await waitUntil { authentication.evaluationCount >= prompt && authentication.isPrompting }
                    authentication.answerPrompt()
                }

                try await first.value
                try await second.value
                #expect(try await third.value == .init(username: "user", password: "second"))
            }

        }

        private final class MockBiometricCredentialStore: BiometricCredentialStore, @unchecked Sendable {
            enum Operation: Equatable {
                case read(afterEvaluations: Int)
                case add(afterEvaluations: Int)
                case remove
            }

            enum StorageError: Error {
                case addFailed
                case invalidatedByBiometricChange
            }

            /// A stored item and the biometric state recorded with it.
            struct Item {
                let data: Data
                let biometricState: Data?
            }

            private let authentication: MockLocalAuthenticationService
            private let failsAdds: Bool
            private let storedItemOverride: StoredBiometricItem?
            private let lock = NSLock()
            private var item: Item?
            /// How many adds another service still gets in just before this one's.
            private var competingAdds: Int
            private var recordedOperations: [Operation] = []
            private var contextsUsedForReads: [LAContext] = []
            private var mainThreadAccesses = 0
            private var addHandler: @Sendable () -> Void = {}

            /// Runs before each add, on the thread that adds.
            var onAdd: @Sendable () -> Void {
                get { lock.withLock { addHandler } }
                set { lock.withLock { addHandler = newValue } }
            }

            var operations: [Operation] {
                lock.withLock { recordedOperations }
            }

            /// The authentication context each read would pass to the keychain.
            var readContexts: [LAContext] {
                lock.withLock { contextsUsedForReads }
            }

            /// The biometric state recorded with the stored item.
            var recordedBiometricState: Data? {
                lock.withLock { item?.biometricState }
            }

            /// How many store calls ran on the main thread.
            var mainThreadAccessCount: Int {
                lock.withLock { mainThreadAccesses }
            }

            private func noteThread() {
                if Thread.isMainThread {
                    mainThreadAccesses += 1
                }
            }

            init(
                authentication: MockLocalAuthenticationService,
                item: Item? = nil,
                failsAdds: Bool = false,
                competingAdds: Int = 0,
                storedItemOverride: StoredBiometricItem? = nil
            ) {
                self.authentication = authentication
                self.item = item
                self.failsAdds = failsAdds
                self.competingAdds = competingAdds
                self.storedItemOverride = storedItemOverride
            }

            func storedItem() -> StoredBiometricItem {
                lock.withLock {
                    noteThread()
                    if let storedItemOverride {
                        return storedItemOverride
                    }
                    guard let item else {
                        return .missing
                    }
                    return .stored(biometricState: item.biometricState)
                }
            }

            /// Reads like a `.biometryCurrentSet` item: unreadable once the biometrics change.
            func getData(using context: LAContext) throws -> Data? {
                let currentState = authentication.biometricState
                return try lock.withLock {
                    noteThread()
                    recordedOperations.append(.read(afterEvaluations: authentication.evaluationCount))
                    contextsUsedForReads.append(context)
                    guard let item else {
                        return nil
                    }
                    guard item.biometricState == currentState else {
                        throw StorageError.invalidatedByBiometricChange
                    }
                    return item.data
                }
            }

            /// Adds like `SecItemAdd`: fails when an item already exists.
            func add(data: Data, biometricState: Data, using _: LAContext) throws {
                onAdd()
                try lock.withLock {
                    noteThread()
                    recordedOperations.append(.add(afterEvaluations: authentication.evaluationCount))
                    if failsAdds {
                        throw StorageError.addFailed
                    }
                    if competingAdds > 0 {
                        competingAdds -= 1
                        item = Item(data: Data(), biometricState: biometricState)
                    }
                    if item != nil {
                        throw KeychainError.duplicateItem
                    }
                    item = Item(data: data, biometricState: biometricState)
                }
            }

            func remove() throws {
                lock.withLock {
                    noteThread()
                    recordedOperations.append(.remove)
                    item = nil
                }
            }
        }

        /// A Face ID context that prompts until it's invalidated, without showing anything.
        private final class FaceIDContext: LAContext, @unchecked Sendable {
            private let lock = NSLock()
            private var reply: ((Bool, any Error?) -> Void)?
            private var policies: [LAPolicy] = []

            var isPrompting: Bool {
                lock.withLock { reply != nil }
            }

            var evaluatedPolicies: [LAPolicy] {
                lock.withLock { policies }
            }

            override var biometryType: LABiometryType {
                .faceID
            }

            override func canEvaluatePolicy(_: LAPolicy, error _: NSErrorPointer) -> Bool {
                true
            }

            override func evaluatePolicy(_ policy: LAPolicy, localizedReason _: String, reply: @escaping (Bool, any Error?) -> Void) {
                lock.withLock {
                    policies.append(policy)
                    self.reply = reply
                }
            }

            override func invalidate() {
                let finished = lock.withLock {
                    defer { reply = nil }
                    return reply
                }
                finished?(false, LAError(.appCancel))
            }
        }

        private final class MockLocalAuthenticationService: LocalAuthenticationServiceProtocol, @unchecked Sendable {
            let supportedType: LABiometryType
            let isConfigured: Bool
            let result: LAContext.PolicyEvaluationResult
            private let lock = NSLock()
            private var currentContext = LAContext()
            private var contextsEvaluated: [LAContext] = []
            private var state: Data?
            private let reportedAvailabilityError: LAError?
            private let holdsEvaluations: Bool
            private let dismissesPrompts: Bool
            private let promptsAfterInvalidation: Bool
            private var invalidations = 0
            private var starting = false
            private let onApproval: @Sendable () -> Void
            private var prompt: CheckedContinuation<LAContext.PolicyEvaluationResult, Never>?

            /// Whether an evaluation waits for an invalidation before it prompts.
            var isStarting: Bool {
                lock.withLock { starting }
            }

            /// Whether an evaluation is waiting for ``answerPrompt()``.
            var isPrompting: Bool {
                lock.withLock { prompt != nil }
            }

            /// Finishes the evaluation in progress with ``result``.
            func answerPrompt() {
                finishPrompt(with: result)
            }

            private func finishPrompt(with result: LAContext.PolicyEvaluationResult) {
                let finished = lock.withLock {
                    defer { prompt = nil }
                    return prompt
                }
                finished?.resume(returning: result)
            }

            /// The context ``invalidate()`` replaced most recently, if any.
            var context: LAContext {
                lock.withLock { currentContext }
            }

            /// The context each prompt authenticated, in order.
            var evaluatedContexts: [LAContext] {
                lock.withLock { contextsEvaluated }
            }

            var evaluationCount: Int {
                lock.withLock { contextsEvaluated.count }
            }

            var biometricState: Data? {
                get { lock.withLock { state } }
                set { lock.withLock { state = newValue } }
            }

            init(
                supportedType: LABiometryType = .faceID,
                isConfigured: Bool = true,
                result: LAContext.PolicyEvaluationResult = .failed,
                biometricState: Data? = Data([1]),
                availabilityError: LAError? = nil,
                holdsEvaluations: Bool = false,
                dismissesPrompts: Bool = true,
                promptsAfterInvalidation: Bool = false,
                onApproval: @escaping @Sendable () -> Void = {}
            ) {
                reportedAvailabilityError = availabilityError
                self.onApproval = onApproval
                self.dismissesPrompts = dismissesPrompts
                self.promptsAfterInvalidation = promptsAfterInvalidation
                self.holdsEvaluations = holdsEvaluations
                self.supportedType = supportedType
                self.isConfigured = isConfigured
                self.result = result
                state = biometricState
            }

            func isProperlyConfigured(for _: LAPolicy) -> Bool {
                isConfigured
            }

            func availabilityError(for _: LAPolicy) -> LAError? {
                reportedAvailabilityError ?? (isConfigured ? nil : LAError(.biometryNotEnrolled))
            }

            func evaluate(
                access _: SecAccessControl,
                operation: LAAccessControlOperation,
                reason _: String?
            ) async -> LAContext.PolicyEvaluationResult {
                // The system approves creating an item without asking the user, so it isn't a prompt.
                guard operation != .createItem else {
                    return .success
                }
                if promptsAfterInvalidation {
                    let count = lock.withLock {
                        starting = true
                        return invalidations
                    }
                    while lock.withLock({ invalidations == count }) {
                        await Task.yield()
                    }
                    guard !Task.isCancelled else {
                        return .underlying(LAError(.appCancel))
                    }
                }
                lock.withLock { contextsEvaluated.append(currentContext) }
                guard holdsEvaluations else {
                    onApproval()
                    return result
                }
                return await withCheckedContinuation { continuation in
                    lock.withLock { prompt = continuation }
                }
            }

            func evaluate(
                policy _: LAPolicy,
                reason _: String?
            ) async -> LAContext.PolicyEvaluationResult {
                .failed
            }

            /// Like `LAContext`, cancels the evaluation in progress.
            func invalidate() {
                lock.withLock {
                    invalidations += 1
                    currentContext.invalidate()
                    currentContext = LAContext()
                }
                if dismissesPrompts {
                    finishPrompt(with: .underlying(LAError(.appCancel)))
                }
            }
        }
    #endif

#endif
