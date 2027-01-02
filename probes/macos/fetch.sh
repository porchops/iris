#!/usr/bin/env bash
# Download the pinned chrome-headless-shell, check it against the pin, and only then extract it.
#
#   fetch.sh <PIN.json> <platform> <new folder>
#
# The browser lands in <new folder>/tree/<top_dir>/<binary>, and that path is written to <new folder>/binary.
# Chrome for Testing publishes no checksum. The SHA-256 in PIN.json was computed by this project from an earlier download of the
# same URL, so it proves the bytes are unchanged since then, and not what the publisher built. The md5 in the server's
# `x-goog-hash` header comes from the same server as the bytes, so it only proves the transfer.
set -euo pipefail

pin=$1 platform=$2 out=$3
field() { jq -er --arg p "$platform" ".platforms[] | select(.platform == \$p) | .$1" "$pin"; }

version=$(jq -er .version "$pin")
url=$(field url)
want_sha=$(field archive_sha256)
want_bytes=$(field archive_bytes)
top=$(field top_dir)
binary=$(field binary)
case "$url" in
  "https://storage.googleapis.com/chrome-for-testing-public/$version/$platform/"*) ;;
  *) echo "FAIL: the pinned URL is not the official one for $version $platform: $url"; exit 1 ;;
esac

mkdir "$out"
echo "pinned version $version, $platform"
echo "url $url"
# no redirect is followed
curl --fail --silent --show-error --proto '=https' --max-time 600 --dump-header "$out/headers" --output "$out/browser.zip" "$url"

got_bytes=$(wc -c < "$out/browser.zip" | tr -d ' ')
got_sha=$(shasum -a 256 "$out/browser.zip" | cut -d' ' -f1)
got_md5=$(openssl dgst -md5 -binary "$out/browser.zip" | base64)
served_md5=$(tr -d '\r' < "$out/headers" | sed -n 's/^x-goog-hash: md5=//p')
echo "size $got_bytes, pinned $want_bytes"
echo "sha256 $got_sha, pinned $want_sha"
echo "md5 $got_md5, served in x-goog-hash: ${served_md5:-none}"
[ "$got_bytes" = "$want_bytes" ] || { echo "FAIL: size differs from the pin"; exit 1; }
[ "$got_sha" = "$want_sha" ] || { echo "FAIL: sha256 differs from the pin"; exit 1; }
[ "$got_md5" = "$served_md5" ] || { echo "FAIL: md5 differs from what the server says it sent"; exit 1; }
echo "no independent checksum exists: Chrome for Testing publishes none"

unzip -q "$out/browser.zip" -d "$out/tree"
[ -f "$out/tree/$top/$binary" ] || { echo "FAIL: the archive has no $top/$binary"; exit 1; }
printf '%s\n' "$out/tree/$top/$binary" > "$out/binary"
echo "extracted $top/$binary"
