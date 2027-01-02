# iris (PorchOps)

PorchOps' version of iris, a visual-verification tool for AI coding agents: one Rust binary (command line and MCP server) that opens an app in a headless Chrome and returns `pass`, `fail:<why>` or `unverified:<why>`. It started from the public Linux release and adds macOS and Windows support.

This repo is public: keep private product, company, customer and host names, personal paths and secrets out of code, commits and pull requests.

**Only PorchOps accounts appear here.** Every commit is authored and committed with a PorchOps GitHub address, and GitHub refuses a push that has any other. Never add the Linux release as a git remote, and never merge, cherry-pick or `git am` from it: that brings its commits and authors along. [UPSTREAM.md](UPSTREAM.md) has the way to copy its changes in, and the table of what differs here (add a row in the PR that makes a change).

## Commands

Cargo commands run from inside `rust/`: rustup reads the toolchain pin there, and `--manifest-path` does not count.

```sh
(cd rust && cargo build --release --locked)
(cd rust && cargo test --locked -p iris-verdict)   # one crate at a time
(cd rust && cargo deny check)
python3 -m unittest discover -s bin/tests -t .     # the gate's own tests
bin/windows-test iris-os                           # one crate's tests on the Windows host, from WSL
bin/gate                                           # the merge gate
bin/gate --fast                                    # sampled; exits 5 when green, never 0
bin/gate --docs-only                               # only for a diff inside docs/ and *.md
git config core.hooksPath .githooks                # once per clone: pre-push runs the fast gate
```

There is no CI. Run `bin/gate` on the committed tree, quote its last line in the PR, and merge with a merge commit.

## Layout

| Path | What is there |
| --- | --- |
| `rust/crates/` | The workspace. `iris` is the front binary; [docs/development.md](docs/development.md#the-workspace) has the table of crates. |
| `rust/crates/iris-js/assets/` | The only JavaScript allowed, each file pinned by hash in `MANIFEST.json`. |
| `bin/` | `gate` and the Python it calls (standard library only). |
| `conformance/` | Recorded cases, goldens and the replay harness. |

## Rules the code holds

- `unverified` is never a pass, and nothing may turn "I could not look" into "it looks fine".
- A tool that changes anything claims nothing: an MCP tool that writes a file or leaves a process carries no `readOnlyHint` (`conformance/tests/test_mcp_safety_contract.py`).
- The browser is chosen before any call and never changes after a failure, in this order: `IRIS_CHROME` (run as it is, not hash-checked), the build from `iris browser install` (hashed against its install receipt at each use), then on Linux the last `chromium_headless_shell-*` in `~/.cache/ms-playwright` by string order (not hash-checked). The last two are also refused when somebody else could have written them, or a directory above them (`rust/crates/iris-browser/src/trust.rs`). A missing `IRIS_CHROME` path or a broken installed tree is refused, never replaced. So two machines can judge with different builds: compare `chrome_version` in `iris doctor`. The one other program iris can drive is the Electron app an app profile names (Linux only, in a real window), for that profile only: [docs/profiles.md](docs/profiles.md#a-desktop-app-iris-launches).
- iris never opens a debugging port (DevTools runs over a pipe).
- A settle budget is twice the worst measured mount (`settle_budget` in `rust/crates/iris-ritual/src/learn.rs`).
- Dependencies are well-known crates only, pinned by the one `rust/Cargo.lock`. iris authors no video encoder or muxer.

## Gotchas

- Commit before gating: the tree under test, the test floors and the tool version pins come from a `git archive` of HEAD. The gate's own scripts (`bin/gate`, `bin/gate_*.py`, `vendor-check`, `rust-metadata-check`, `reap-builds`) run from the checkout, so keep `bin/` clean, or the stamp names a commit that did not produce the verdict.
- The gate refuses any package manifest or lockfile other than `rust/**/Cargo.toml` and `rust/Cargo.lock`, and any `*.js`, `*.mjs`, `*.cjs` or `*.wasm` outside the assets directory.
- A cargo config file (in `$CARGO_HOME`, or a `.cargo/` above the archived `rust/`) fails the Rust leg.
- The gate's browser is the build `rust/crates/iris-browser/PIN.json` names, found under `~/.cache/ms-playwright/chromium_headless_shell-*`. It ignores `IRIS_CHROME`, and the copy from `iris browser install` does not count.
- `cargo-deny` and `cargo-nextest` must be the versions at the top of `bin/gate`. The test-count floors are there too: a change that adds tests raises them.
- One gate per user at a time: the lock (`~/.cache/iris/gate.lock`) is shared with every other iris checkout on the machine, the public one included.
- `~/.local/bin/iris` is one link per user. The README's `ln -sf` repoints whatever iris the machine and its MCP clients were running.
- `record` never overwrites an existing golden. A new case is recorded with `record --oracle rust --reviewed-by ...`, and a case leaves only through `census --write --retire ID --reason TEXT`.
- Labels in comments (P8-46, D-14, C-10) and paths under `docs/gotchas/` point into a design record that is not in this repo.

## Deeper docs

- [docs/how-it-works.md](docs/how-it-works.md): design rules.
- [docs/development.md](docs/development.md): building, testing, the gate.
- [docs/cli.md](docs/cli.md), [docs/mcp.md](docs/mcp.md), [docs/verdicts.md](docs/verdicts.md): the interface.
- [docs/profiles.md](docs/profiles.md), [docs/sessions.md](docs/sessions.md): describing an app and driving it.
- [docs/recording.md](docs/recording.md), [docs/screenplay.md](docs/screenplay.md): films.
- [conformance/README.md](conformance/README.md): the contract suite.
