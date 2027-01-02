# Windows pipe probe

Can iris drive the pinned `chrome-headless-shell` 151.0.7922.34 (win64) over a CDP pipe on native Windows, and own the process tree it starts? On the one machine tried, yes.

**Verdict: use route A** (`--remote-debugging-pipe` with `--remote-debugging-io-pipes=<read>,<write>` and two inherited handles). Route B also works. Route A is preferred because Chrome's source reads those two handle values directly, while route B depends on the C runtime's private startup block.

Measured on Windows 11 (10.0.26300, x64), standard non-elevated user, Defender real-time protection on, probe started from WSL2 through interop. This is one machine, and `transcript.jsonl` is one run built from `probe.rs` as committed beside it. Other work was using the machine, so read the timings as rough.

## Answers

| check | question | answer | what was seen |
|---|---|---|---|
| 1 | Route A works | yes | getVersion, evaluate on a `data:` page, 800x600 PNG with the two expected colours |
| 2 | Route B works | yes | same checks |
| 3 | Closing the pipes ends the whole tree | yes | 7 processes gone in 594 ms (A) and 303 ms (B), exit code 0. Closing only the command pipe ended Chrome, closing only the answer pipe did not (5 s) |
| 4 | A kill-on-close job cleans up after a dead parent | yes | 0 survivors in 108 ms, and 99 ms with the pipe flags removed. With the pipe flags and no kill-on-close, 0 survivors in 383 ms |
| 5 | The profile can be deleted afterwards | yes | at once after a clean exit. After a parent kill, several files were still open (os error 32, `chrome_debug.log` among them), and the delete worked 102 to 297 ms after the kill |
| 6 | The sandbox runs | yes | renderers at untrusted integrity (0x0000) with a restricted token, no `--no-sandbox` anywhere |
| 7 | Another process can read exe, start time, command line | yes | `QueryFullProcessImageNameW`, `GetProcessTimes`, `NtQueryInformationProcess(60)`, all equal to what the parent knew |
| 8 | A second child without a handle list inherits a pipe end | yes, and a list on it stops that | see below |
| 9 | Chrome listens on TCP | no | no listener owned by any process in either tree |
| 10 | A message of about 1 MB crosses the 64 KB pipes intact, both ways (route A) | yes | see below |

Check 10, with a payload of 1,048,576 bytes and equal FNV-1a sums at both ends:

| direction | message size | time |
|---|---|---|
| Chrome to parent (an evaluate answer, also compared byte for byte) | 1,048,680 bytes | 223 ms from send to the whole answer |
| parent to Chrome (the text inside the command) | 1,048,828 bytes | write 3 ms, round trip 39 ms |

Controls, each of which failed as it should:

- Without the pipe flags, neither route got an answer to getVersion in 5 s, and the browser was still running.
- With the flag but no handles named, Chrome printed `Remote debugging pipe file descriptors are not open` and exited 1.
- A blank page's screenshot did not match the expected colour.
- Without the pipe flags, closing the pipes left the browser running.
- Without kill-on-close and without the pipe flags, 4 browser processes survived the parent.
- Deleting a running browser's profile left 19 files it could not remove, all with os error 32.
- With `--no-sandbox`, renderers ran at medium integrity (0x2000) with an unrestricted token.
- The TCP lookup did see a loopback listener the probe opened itself.
- A 1 MB write to a browser without the pipe flags, which never reads, was reported as stalled after 3 s.
- Reading a pid that does not exist failed.

## What the port should take from this

**A handle list on Chrome's spawn is not enough.** The leak happens through the *other* child. A plain `std::process::Command` child started while Chrome's pipe ends were inheritable inherited one: it wrote into Chrome's answer pipe. A child with a handle list, started at the same moment, could not.

What that shows is a leak for a spawn that overlaps a browser launch, the time during which Chrome's ends are inheritable in iris. The probe started the other child inside that window on purpose and started none after it. The safe design that follows is to send every spawn in iris through the wrapper with a handle list, so that nothing depends on knowing whether a launch is in progress.

What a leak breaks depends on which end leaks:

- Chrome's ends leak (the case above): Chrome still exits when iris closes its pipes, but after Chrome is killed iris saw no end of file in 3 s while the other child lived, and saw it once that child was ended.
- iris's ends leak (only if they were made inheritable by mistake): Chrome did not see end of file and was still running after 4 s, and it exited once the other child was ended.

Other things seen:

- With `CREATE_NO_WINDOW` the job also holds a `conhost.exe`. Count the job, not only the browser image.
- The network service process was not sandboxed (medium integrity, unrestricted). Renderers and the GPU process were.
- After a kill, the files still open were in `Default\`: `chrome_debug.log`, `DIPS` and its WAL, `declarative_performance_observer.db` and its journal, and LevelDB files under `Local Storage` and `shared_proto_db`. Which of them varied between the three kills (12, 5 and 3 files). Moving one log elsewhere would not be enough, so retry the delete against a deadline.
- A blocking `WriteFile` to a browser that is not reading does not return. Ending the browser released it.

## Not measured

- Windows 10, Windows Server, ARM, an elevated or service account, and a profile or browser outside `%TEMP%`.
- A native Windows parent. The probe was started through WSL interop.
- Overlapped I/O. The probe polls anonymous pipes with `PeekNamedPipe` and writes with a blocking `WriteFile` on a thread it can give up on. The product needs named pipes with real deadlines on its own end. From Chromium's source (not tested here), Chrome's ends must stay synchronous.
- Large messages beyond check 10: only about 1 MB, only route A, one direction at a time. A large screenshot, events arriving while a large command is being written, and larger sizes were not tried.
- What Chrome does when it next writes to a closed answer pipe. The answer pipe was closed only on an idle browser with no session attached, so there was nothing for it to write.
- UDP sockets. The TCP table was read once per route.
- Whether any dialog appeared on the desktop: nobody was watching it.

Looked at by hand after the run, with read-only PowerShell, and therefore not in the transcript: `Get-NetFirewallApplicationFilter` listed 917 program filters and none named the browser or a probe directory, `Get-MpComputerStatus` showed real-time protection on, and `Get-MpThreatDetection` listed no detection. It ran without elevation, and whether that hides detections was not checked.

## How to run it

One file, no dependencies, so it needs no `Cargo.toml`. Cross-compiled in WSL with a private toolchain under `/tmp`. Nothing is installed on Windows.

```sh
export RUSTUP_HOME=/tmp/iris-win-probe/rustup CARGO_HOME=/tmp/iris-win-probe/cargo
rustup toolchain install 1.100.0 --profile minimal --target x86_64-pc-windows-gnu --no-self-update
T=$RUSTUP_HOME/toolchains/1.100.0-x86_64-unknown-linux-gnu
```

The target ships no import libraries for a Linux host. Take them from the official `rust-mingw` 1.100.0 archive (URL and `xz_hash` under `[pkg.rust-mingw.target.x86_64-pc-windows-gnu]` in `https://static.rust-lang.org/dist/channel-rust-1.100.0.toml`), check the hash, and copy the files in its `lib/rustlib/x86_64-pc-windows-gnu/lib/self-contained/` into `$T/lib/rustlib/x86_64-pc-windows-gnu/lib/self-contained/`. Then:

```sh
$T/bin/rustc --edition 2021 -O --target x86_64-pc-windows-gnu \
  -C linker=$T/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld -C linker-flavor=ld.lld \
  -C link-self-contained=yes -o /tmp/iris-win-probe/probe.exe probes/windows-pipe/probe.rs
```

Download the win64 archive pinned in `rust/crates/iris-browser/src/pin.rs`, check its size and SHA-256, and unpack it into a new directory under the Windows `%TEMP%`. Copy `probe.exe` there, make an empty `work` directory, and run from a directory under `/mnt/c`:

```sh
"$DIR/probe.exe" run 'C:\...\chrome-headless-shell-win64\chrome-headless-shell.exe' 'C:\...\work'
```

It takes about 50 s and shows no window. Every process it starts is in a kill-on-close job. The two plain `Command` children of check 8 are added to it just after they start, and one that cannot be added is ended and leaves check 8 not measured.

| exit code | meaning |
|---|---|
| 0 | every check gave the answer that lets the port go ahead |
| 1 | at least one did not, or a result contradicted what this page states |
| 2 | nothing contradicted, but something could not be measured |
| 3 | the watchdog stopped the run after 200 s; there are no `check` lines and no `exit_code` line |

A panic exits with Rust's own nonzero code (101), also without those lines. A browser that cannot be launched for check 1 or 2 reads as "no" (exit 1), not as "not measured", and for check 1 no check 7 line is printed.

The functions that turn results into answers have tests in `probe.rs`. Add `--test` to the `rustc` command, give it another output name, and run that program on Windows.

## The transcript

It is the probe's standard output, one JSON object per line: `detail` lines as they happen, then one `check` line per question, then `exit_code`. Checks 1 to 10 are in the `check` lines. Before committing I replaced the Windows home path with `<home>` (and removed carriage returns). Nothing else was edited.
