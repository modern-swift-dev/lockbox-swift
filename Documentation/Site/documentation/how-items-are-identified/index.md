---
title: "How an item is identified"
description: "Which keychain item a password handle reads, writes, and removes."
group: Learn
order: 1
---

# How an item is identified

A `KeychainPassword` is a handle: it names one item. It holds no secret. Each read and write asks the keychain again.

## What names an item

| | Generic password | Internet password |
| --- | --- | --- |
| You give | `service` and `account` | A URL, `account`, and optionally `authenticationType` and `securityDomain` |
| Also part of the identity | Access group, synchronization, and on macOS the keychain | The same |

Change one of these values and the handle names another item. The login keychain of macOS has no access groups, so the group changes nothing there.

```swift
import Lockbox

let local = KeychainPassword.generic(service: "com.example.account", account: "person@example.com")
let synced = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com",
    synchronizable: true,
    useDataProtectionKeychain: true
)
```

`local` and `synced` are two items. Without `synchronizable: true`, a handle names the item that is not synchronized. `useDataProtectionKeychain` changes nothing outside [macOS](/docs/lockbox-swift/documentation/macos-keychains/).

## What does not name an item

`protection`, `label`, `comment`, and `description` are stored with the secret. They are not used to find it.

```swift
let labelled = KeychainPassword.generic(
    service: "com.example.account",
    account: "person@example.com",
    label: "Account password"
)
```

`local` and `labelled` name the same item. Writing through `labelled` sets the label. Writing through `local` afterwards keeps it, because a handle changes only the attributes that you give.

## What you leave out

Keychain Services matches any value for most attributes that a query leaves out. A password handle does not: it names the item that was stored without that attribute. An internet password handle without a security domain does not find an item that has one.

## Access groups

Without `accessGroup`, a handle uses only the app's default access group, where new items go. The default is the first group in the Keychain Sharing entitlement or, without that entitlement, the app's own identifier. The macOS login keychain has no access groups. See [share items between apps](/docs/lockbox-swift/documentation/access-groups/).

No API reports the default group on every platform. To find it, Lockbox adds an empty item with the service `com.lockbox.default-access-group` and removes it. It does this once per launch, when it first needs the group.

## Handles from a search

`allGenericPassword` and `allInternetPassword` return one handle for each item that they find. Such a handle acts on exactly the listed item, even when the same account exists in several access groups, or an attribute of the item is not text. After you remove the item, reading the handle returns `nil`, and writing it creates the same item again.

## Criteria are different

The search, update, and delete methods of [`KeychainCriterion`](/docs/lockbox-swift/documentation/keychain-criteria/) work on every item that matches, but leave out [synchronized items](/docs/lockbox-swift/documentation/keychain-criteria/) unless you ask for them. Use a password handle to act on one item.
