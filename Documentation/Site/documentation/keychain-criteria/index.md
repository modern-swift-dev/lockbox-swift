---
title: "Search and change items with criteria"
description: "Build keychain queries from enum cases to find, read, write, and delete items."
group: Guides
order: 6
---

# Search and change items with criteria

Use `KeychainCriterion` when a password handle does not express what you need: another attribute, a search, or a change to several items. An array of criteria is one query. When two criteria set the same attribute, the later one wins.

```swift
import Foundation
import Lockbox

let criteria: [KeychainCriterion] = [
    .securityClass(.genericPassword),
    .service("com.example.account"),
    .account("person@example.com")
]
```

**An attribute that you leave out matches any value, except synchronization.** Without `.accessGroup`, a search, update, or delete covers every group of the app. On macOS, add `.useDataProtectionKeychain` to use the [data protection keychain](/docs/lockbox-swift/documentation/macos-keychains/); without it, the login keychain is used, which also holds other apps' items.

**Items that synchronize with iCloud Keychain are left out** unless you ask for them. Add `.synchronizableAny` to match them and the items of this device, or `.synchronizable(true)` to match only them. If your app ever saved a synchronized item, a sign-out that deletes without `.synchronizableAny` leaves that copy in the keychain. On macOS, synchronized items are always in the data protection keychain:

```swift
let everyCopy: [KeychainCriterion] = [
    .securityClass(.genericPassword),
    .service("com.example.account"),
    .synchronizableAny,
    .useDataProtectionKeychain
]
try everyCopy.delete()
```

## Write an item

```swift
try criteria.createOrUpdate(data: Data("a-secret".utf8))
```

`createOrUpdate` adds the item, or updates the one item that these criteria would create. Without an account, that is the item without an account, not the item of any account. `create(data:)` only adds, and throws `.duplicateItem` when the item exists. For keys, certificates, and identities, `createOrUpdate` throws `.duplicateItem` when several items match.

## Read an item

```swift
if try criteria.exists(), let record = try criteria.retrieve() {
    let value = record.data.flatMap { String(data: $0, encoding: .utf8) }
    print(record.account, value?.count ?? 0)
}
```

`retrieve()` returns the first match with its data, or `nil`. An item must match every criterion, also a label or comment.

## Find items

```swift
let records = try KeychainCriterion.findAll(service: "com.example.account")
for record in records {
    print(record.account, record.accessGroup ?? "none")
}
```

`findAll` includes synchronized items. A [`KeychainRecord`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/keychainrecord/) from `findAll` has attributes but no secret data. Pass `type:` for another item class, and `service: nil` for classes other than generic passwords.

## Change and delete every match

```swift
try criteria.update(data: Data("replacement-secret".utf8))
try criteria.delete()
```

Both act on **every** item that matches, except [synchronized ones](#search-and-change-items-with-criteria) that you did not ask for. Both throw `.itemNotFound` when none does. Name at least the service or the server, so that broad criteria do not change passwords that your app did not save.

## Use the query with Keychain Services

```swift
let query = criteria.query
```

`query` is the `CFDictionary` of the criteria. Pass it to Keychain Services for an operation that Lockbox does not have. On macOS it always names one keychain.

## See also

- [`KeychainCriterion`](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/keychaincriterion/): every case.
- [How an item is identified](/docs/lockbox-swift/documentation/how-items-are-identified/)
