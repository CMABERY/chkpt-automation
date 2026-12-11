# CHKPT file checkpoints for OMP

In an enrolled OMP main session, run `/checkpoint optional label`. One action captures the eligible files, records a binding in the real session journal, and publishes a private archive and SHA-256 receipt. No model turn or package-specific build script is needed. If OMP's optional model-facing `checkpoint` tool is enabled, its successful checkpoints use the same capture path. This does not turn `rewind` into a filesystem rollback.

## Choose the boundary once

```sh
# No project root: keep the journal, with no implicit project files.
chkpt enroll SESSION_UUID

# Bind one absolute project directory; exact artifacts are optional.
chkpt enroll SESSION_UUID --root /absolute/project \
  --artifact release.tgz /absolute/path/to/release.tgz FULL_SHA256
```

Enrollment **replaces** the session's entire scope. Omit `--root` to return to rootless mode. An artifact is pinned to a regular file at one absolute locator: if it changes or disappears, capture must fail, not silently use new bytes. A project root is pinned by canonical path and filesystem identity. A moved or replaced root requires re-enrollment. The working directory is never a fallback. Do not enroll a shared scratch parent.

Bind the actual root, not a symlink alias. Re-enroll if its filesystem identity or Git selector changes. The state store is not project input; if you retain explicit artifacts there, put them directly in its private `inputs/` directory. Store receipts separately from the archives when you need an independent integrity check.

Within a bound root, capture reads the current working files, not Git's staged versions. Tracked files and non-ignored untracked files are eligible, including shell-generated files. A removed file stays absent from the new snapshot. Safe symlinks retain their link text, not the referent's bytes. Git metadata, nested repositories, dependency/cache/build directories, secret-pattern names and files whose permissions would be widened are excluded. A regular file above 10 MiB is omitted and listed in `selection.json` under `skipped_large_files`. This is not a filesystem-wide atomic snapshot, a backup of databases, or a guarantee against secrets in otherwise eligible source files.

## Recover without touching live state

```sh
chkpt restore /path/to/checkpoint.tar INDEPENDENT_SHA256 /new/recovered
omp render /new/recovered/session.jsonl --quiet --timing
```

The destination must not already exist. Inspect `manifest.json` for the saved session UUID, binding entry ID and parent. The original session prefix ends at that **file checkpoint**; later edits, file saves and verification notes are separate. Project files and explicitly pinned artifacts are in separate path namespaces. Restore does not execute them or move a live session pointer.

Keep the digest apart from the archive when it must detect replacement. A matching digest does not authenticate the sender or prove a backup is the newest. **The journal may contain private prompts and tool output** regardless of the file exclusions. Keep the store private and back it up off-device if disk loss is in scope.

## Install

Install the four runtime files together with `make install`. Add the absolute installed `extension.js` path to the intended profile's OMP `extensions` list, preserving existing entries. Enroll the session before activation. The CLI is installed beside the extension; it does not need to be on OMP's PATH. State defaults to `$XDG_STATE_HOME/chkpt-automation` (or `~/.local/state/chkpt-automation`). Use the same absolute `CHKPT_STORE` for the CLI and OMP when overriding it. Checkpoints live in `checkpoints/<session-id>/<event-id>/` under that store.

`make check` exercises file selection, archive validation and native tool routing. On Linux with OMP and Bubblewrap installed, `python3 tests/omp_smoke.py` opens an actual offline OMP process, issues two `/checkpoint` commands across a deletion and a shell-created executable, and restores both independently.
