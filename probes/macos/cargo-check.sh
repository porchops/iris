#!/usr/bin/env bash
# Record what `cargo check` says about the iris workspace on this machine. Compile errors are the finding, so they do not fail
# this script. It fails only when the check could not run: no error to show for a failed cargo, a build script that failed, or an
# error from cargo itself.
#
#   cargo-check.sh <folder holding the workspace> <output folder>
set -uo pipefail

workspace=$1
mkdir -p "$2" && out=$(cd "$2" && pwd) || exit 1
could_not() { echo "cargo check: could-not-run: $1"; tail -n 30 "$out/cargo-stderr.txt" 2>/dev/null; exit 1; }

cd "$workspace" || could_not "there is no folder $workspace"
rm -f "$out/cargo-errors.txt"
cargo check --workspace --locked --keep-going --message-format=json > "$out/cargo-messages.json" 2> "$out/cargo-stderr.txt"
status=$?
jq -r 'select(.reason == "compiler-message" and .message.level == "error")
  | select(.message.message | startswith("aborting due to") | not)
  | "\(.target.name): \(.message.spans[0].file_name // "-"):\(.message.spans[0].line_start // 0): \(.message.message)"' \
  "$out/cargo-messages.json" > "$out/cargo-errors.txt" || could_not "jq could not read cargo's messages"
count=$(wc -l < "$out/cargo-errors.txt" | tr -d ' ')
checked=$(jq -r 'select(.reason == "compiler-artifact" and (.package_id | contains("path+file"))) | .target.name' "$out/cargo-messages.json" | sort -u | tr '\n' ' ')

if [ "$status" -ne 0 ]; then
  [ "$count" -gt 0 ] || could_not "cargo exited $status and reported no compiler error"
  grep -q 'failed to run custom build command' "$out/cargo-stderr.txt" && could_not "a build script failed"
  other=$(grep -E '^error' "$out/cargo-stderr.txt" | grep -vE '^error: could not compile ')
  [ -z "$other" ] || could_not "cargo itself reported an error"
fi

echo "cargo check: exit $status, $count compiler errors"
cat "$out/cargo-errors.txt"
echo "iris targets that checked: ${checked:-none}"
[ "$status" -eq 0 ] || echo "a lower bound: a crate that depends on a failed one was never checked"
