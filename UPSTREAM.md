# The Linux release this started from

This repo started from the public Linux release of iris and is a separate project. Its history starts on 2027-01-02 with one commit, and it shares no commits with the Linux release. Last change copied in: `a36cbf2`.

## Bring in a change from the Linux release

Changes are copied in as a patch and committed here under a PorchOps account. Never add the Linux release as a remote of this repo, and never use `git merge`, `git cherry-pick` or `git am` for it: each of them brings its commits or authors along, and GitHub refuses the push.

With `LINUX` set to a separate clone of the Linux release, on a branch from `main` here:

```sh
NEW=$(git -C "$LINUX" rev-parse origin/main)
git -C "$LINUX" diff --binary --full-index a36cbf2 "$NEW" > /tmp/iris-linux.patch
git apply --reject --whitespace=nowarn /tmp/iris-linux.patch
```

Work through the `*.rej` files by hand and delete them. Then put the new commit in place of `a36cbf2` in this file, both times, run `bin/gate`, and commit with a message of your own that names no account outside PorchOps.

## Send a fix the other way

Copy the fix by hand into a separate clone of the Linux release and commit it there. Never push a branch from this repo anywhere else.

## What differs here

Add a row in the PR that makes the change. Keep changes in as few files as possible, and prefer a new file over edits spread through an existing one, so a copied change rarely conflicts.

| Change | Where | Why |
| --- | --- | --- |
| PorchOps clone URL and the note at the top | `README.md` | Points at this repo |
| This file | `UPSTREAM.md` | The Linux release has no need for it |
| Agent orientation | `CLAUDE.md` | The Linux release leaves it out |
| Process identity on Windows (start time, command line, held handle, the user's SID) and the script that runs a crate's tests on the Windows host | `rust/crates/iris-os/src/windows/`, `bin/windows-test`, `bin/windows-test-launch.rs`; small edits to `iris-os` `lib.rs` and `Cargo.toml`, `rust/Cargo.lock` and the `iris-os` row of `docs/development.md` | The first native Windows code |
| Starting a child on Windows (handle list, job object, argument quoting) and ending a confirmed process | `rust/crates/iris-os/src/windows/` (`spawn.rs`, `job.rs`, `cmdline.rs`, `pin.rs`); small edits to `iris-os` `lib.rs` and `Cargo.toml`, one line in `CLAUDE.md` | The one door every child of the Windows port goes through |
| The operator's interrupt on Windows (console control routines, the event that wakes the cleanup) | `rust/crates/iris-os/src/windows/` (`interrupt.rs`, `interrupt/tests.rs`); small edits to `iris-os` `lib.rs` and `Cargo.toml` | ctrl-C, ctrl-break and a closed console still run the teardown |
| The supervisor and the interrupt scope on Windows: a job for each child, a teardown that says when a tree was not seen gone | `rust/crates/iris-proc/src/supervise/windows.rs`, `rust/crates/iris-proc/tests/windows.rs`; `cfg` seams in `iris-proc` (`lib.rs`, `supervise.rs`, `interrupt.rs`, `Cargo.toml`, a line in each Linux-only test), the `Stdio` re-export in `iris-os` `linux/spawn.rs`, `rust/Cargo.lock` and `docs/development.md` | Windows has no process groups or signals |
| Windows browser-pipe probe and its transcript | `probes/windows-pipe/` | Shows how Chrome's pipe behaves on Windows, before the port is written |
| A question about a process can answer "could not look", and nothing is deleted, forgotten or signalled on that answer | `rust/crates/iris-state/src/` (`identity.rs` and its callers), `rust/crates/iris-ritual/src/servers.rs` and `sessions.rs`, `rust/crates/iris-media/src/cut/chrome.rs`, test floors in `bin/gate` | Windows and macOS can refuse to say anything about a process that exists. On Linux a missing answer means it is gone |
| Process identity on macOS (start time, owner, executable, command line, liveness, boot id), the table of listening TCP ports (where a read that fails answers "listening"), and the workflow that tests them on `mac-*` pushes | `rust/crates/iris-os/src/macos/`, `.github/workflows/mac-tests.yml`; small edits to `iris-os` `lib.rs` and `Cargo.toml` | The first native macOS code |
| A held-response test answers the page's `confirm` before it turns `Fetch` off | `rust/crates/iris-ritual/tests/sandbox_pin_real.rs` | The dialog could open before `Fetch.disable` was answered, which failed the test now and then |

Planned: native macOS and Windows support. The Linux release runs on Linux x86_64 only, WSL2 included.
