#!/usr/bin/env bash
# Compiles the Swift samples of the README and the site's guides against this checkout, so they can't
# fall behind the API. The samples are never run: running them would change the user's keychain.
#
# The samples of a page form one program in Swift 6 mode, as if a reader pasted them into a main.swift
# in order. A sample can therefore use what the page showed before it. Two comments, on a line above a
# sample, change that:
#
#   <!-- separate example -->        The next sample starts a new program.
#   <!-- not compiled: <reason> -->  The next sample is skipped.
#
# Samples with the title "Package.swift" are parts of a manifest and are skipped too.
set -euo pipefail

cd "$(dirname "$0")/.."
programs="$(mktemp -d)"
trap 'rm -rf "$programs"' EXIT

swift build >/dev/null
products="$(swift build --show-bin-path)"

for page in README.md $(find Documentation/Site -name '*.md' | sort); do
    awk -v page="$page" -v prefix="$programs/$(tr '/' '-' <<< "${page%.md}")" '
        function start() { program = sprintf("%s-%d.swift", prefix, ++count) }
        BEGIN { start() }
        # A sample that the rules below would miss must not pass unnoticed.
        function fail(message) { printf "%s:%d: error: %s\n", page, NR, message > "/dev/stderr"; failed = 1; exit 1 }
        !inside && tolower($0) ~ /^[ \t]*```+[ \t]*swift/ && !/^```swift( title="[^"]+")?$/ {
            fail("write this fence as ```swift or ```swift title=\"…\", without indentation")
        }
        !inside && skip && NF && !/^```swift/ { fail("expected the sample that is not compiled") }
        /^<!-- separate example -->$/ { start(); next }
        /^<!-- not compiled: .+ -->$/ { skip = 1; next }
        /^```swift/ && !inside {
            inside = 1
            if (/title="Package\.swift"/) skip = 1
            if (!skip) printf "#sourceLocation(file: \"%s\", line: %d)\n", page, NR + 1 > program
            next
        }
        /^```$/ && inside { inside = 0; skip = 0; next }
        inside && !skip { print > program }
        END { if (!failed && inside) fail("this sample has no closing fence") }
    ' "$page"
done

compile() {
    # Emitting SIL, unlike type checking, also diagnoses data races.
    xcrun swiftc -swift-version 6 -warnings-as-errors -module-name Example \
        -sdk "$(xcrun --show-sdk-path)" -target "$(uname -m)-apple-macosx15.0" \
        -I "$1" -I "$1/Modules" -emit-sil -o /dev/null "$2"
}
export -f compile

find "$programs" -name '*.swift' -print0 | xargs -0 -n 1 -P 4 bash -c 'compile "$0" "$1"' "$products"
echo "Compiled the samples of $(find "$programs" -name '*.swift' | wc -l | tr -d ' ') programs."
