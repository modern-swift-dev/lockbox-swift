#if canImport(Security)
    import Foundation
    @testable import Lockbox
    import Testing

    /// Whether this test host can read and write the keychain.
    ///
    /// Test bundles without a host app can lack the keychain entitlement on some
    /// platforms and simulators, where every keychain call fails with
    /// `errSecMissingEntitlement`. On macOS, tests use a temporary keychain and are skipped
    /// if it can't be created, so they never touch the login keychain.
    let isKeychainAccessible: Bool = {
        #if os(macOS)
            guard TemporaryKeychain.install() else {
                return false
            }
        #endif
        let criteria: [KeychainCriterion] = [
            .securityClass(.genericPassword),
            .service("com.lockbox.tests.entitlement-check"),
            .account("probe")
        ]
        do throws(KeychainError) {
            _ = try criteria.exists()
            return true
        } catch {
            return error != .missingEntitlement
        }
    }()

    extension Trait where Self == ConditionTrait {
        /// Skips a test when the test host can't access the keychain.
        static var requiresKeychain: Self {
            .enabled(if: isKeychainAccessible, "Keychain access requires an entitlement this test host lacks")
        }
    }

    #if os(macOS)
        /// A keychain file that stands in for the login keychain while the tests run.
        ///
        /// Only Lockbox's own calls use it: the user's default keychain and search list stay
        /// as they are.
        private enum TemporaryKeychain {
            private static let directory = FileManager.default.temporaryDirectory
                .appending(path: "lockbox-tests-\(UUID().uuidString)", directoryHint: .isDirectory)

            /// Creates the keychain and redirects Lockbox to it.
            static func install() -> Bool {
                let path = directory.appending(path: "tests.keychain-db").path
                do {
                    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                    atexit { try? FileManager.default.removeItem(at: TemporaryKeychain.directory) }
                    // `set-keychain-settings` without options turns off locking.
                    for command in [["create-keychain", "-p", "tests"], ["unlock-keychain", "-p", "tests"], ["set-keychain-settings"]] {
                        let process = try Process.run(URL(filePath: "/usr/bin/security"), arguments: command + [path])
                        process.waitUntilExit()
                        guard process.terminationStatus == 0 else {
                            return false
                        }
                    }
                } catch {
                    return false
                }
                KeychainServices.testKeychain = open(path)
                return KeychainServices.testKeychain != nil
            }

            /// The file-based keychain API is deprecated without a replacement.
            @diagnose(DeprecatedDeclaration, as: ignored)
            private static func open(_ path: String) -> SecKeychain? {
                // A missing permission should fail a test, not show a prompt.
                SecKeychainSetUserInteractionAllowed(false)
                var keychain: SecKeychain?
                return SecKeychainOpen(path, &keychain) == errSecSuccess ? keychain : nil
            }
        }
    #endif
#endif
