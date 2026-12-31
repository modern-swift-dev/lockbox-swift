---
title: "Store internet passwords"
description: "Store a login for a URL, and know which URLs share an item."
group: Guides
order: 2
---

# Store internet passwords

Use an internet password for a login that belongs to a server. It has no service. The URL, the authentication type, the security domain, and the account identify it. The samples on this page use these values:

```swift
import Foundation
import Lockbox

let url = URL(string: "https://api.example.com/oauth/token")!
let account = "person@example.com"
```

## Save and read a login

```swift
let login = KeychainPassword.internet(url: url, account: account)

try login.set(string: "api-secret")
let secret = try login.getString()
```

## Set the authentication type and security domain

```swift
let basic = KeychainPassword.internet(
    url: url,
    authenticationType: .httpBasic,
    securityDomain: "admin",
    account: account
)
```

`login` and `basic` are two items. The authentication type is `.default` when you give none, both here and for the `.url` criterion. A handle without a security domain names the item stored without one.

## Which URLs share an item

Lockbox stores the protocol, host, port, and path of the URL. It does not store the query or the fragment.

| URL | Stored as |
| --- | --- |
| `https://Example.COM/login` | `https`, host `example.com`, port 443, path `/login` |
| `https://example.com/login/?next=home` | The same item as above |
| `https://example.com` | `https`, host `example.com`, port 443, path `/` |
| `example.com:8443/login` | `https`, host `example.com`, port 8443, path `/login` |
| `ssh://files.example.com` | `ssh`, host `files.example.com`, no port, path `/` |
| `sftp://files.example.com` | No protocol, host `files.example.com`, no port, path `/` |

- The `http`, `https`, `ftp`, `ftps`, `smb`, and `ssh` schemes set the protocol. Another scheme matches only items stored without a protocol, so **two URLs that differ only in such a scheme share an item**.
- Input without a scheme is read as `https`. `URL(string:)` rejects some of it, such as `192.0.2.1:80`.
- A host is stored in lowercase, and a Unicode host as Punycode.
- A path is stored without percent-encoding, so `/a/b` and `/a%2Fb` share an item. A path that is not valid UTF-8, or that contains `%00`, keeps its encoding and has an item of its own.

[The `.url` criterion](/docs/lockbox-swift/documentation/lockbox/documentation/lockbox/keychaincriterion/url(_:_:)) lists every rule.

## List logins

```swift
for handle in try KeychainPassword.allInternetPassword(server: "api.example.com") {
    let data = try handle.getData()
    print(data?.count ?? 0)
}
```

On macOS, the login keychain also holds internet passwords of other apps. Narrow the search with `server` or `securityDomain`.

To show the accounts, read records. `KeychainRecord.url` is `nil` when no URL leads back to the same item, so use `urlHost` then:

```swift
let records = try KeychainCriterion.findAll(type: .internetPassword, service: nil)
for record in records where record.urlHost == "api.example.com" {
    print(record.account, record.url?.absoluteString ?? record.urlHost ?? "")
}
```

## Remove a login

```swift
try login.remove()
```

## See also

- [How an item is identified](/docs/lockbox-swift/documentation/how-items-are-identified/)
- [Control when an item can be read](/docs/lockbox-swift/documentation/protecting-items/)
