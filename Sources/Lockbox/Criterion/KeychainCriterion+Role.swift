#if canImport(Security)
    extension KeychainCriterion {

        /// What a criterion contributes when an item is written.
        enum Role {
            /// Part of what makes the item different from others, such as its account.
            case identity

            /// A property of the item that can change without making it another item, such as
            /// its data or label.
            case attribute

            /// How Keychain Services performs the call.
            case operation

            /// What a search returns. Writes return nothing, and some fail or do nothing if it's set.
            case result
        }

        var role: Role {
            switch self {
                case .securityClass,
                     .service,
                     .securityDomain,
                     .synchronizable,
                     .synchronizableAny,
                     .account,
                     .accessGroup,
                     .url,
                     .urlScheme,
                     .urlHost,
                     .urlPort,
                     .urlPath,
                     .urlAuthenticationType:
                    return .identity
                case .accessControl,
                     .accessible,
                     .data,
                     .comment,
                     .description,
                     .label:
                    return .attribute
                case .useDataProtectionKeychain:
                    return .operation
                case .limitOne,
                     .limitAll,
                     .returnAttributes,
                     .returnData:
                    return .result
                #if canImport(LocalAuthentication) && !os(tvOS)
                    case .localAuthenticationContext,
                             .localAuthenticationContextProvider:
                        return .operation
                #endif
            }
        }
    }

    extension [KeychainCriterion] {
        /// The criteria without the ones that only apply to searches.
        var writeCriteria: [KeychainCriterion] {
            filter { $0.role != .result }
        }

        /// The criteria that identify the item, without its replaceable attributes.
        var identityCriteria: [KeychainCriterion] {
            filter { $0.role == .identity || $0.role == .operation }
        }
    }
#endif
