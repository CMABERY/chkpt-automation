## Git & GitHub rules
If rules ever seem to clash, the stricter one wins: Never > Ask me first > Always.

### Always do
- One task = one branch = one PR. Unless I already put you on a task branch, start in the real folder with:
  `git switch main && git pull --ff-only && git switch -c <type>/<short-name>`
- Need a second copy of the folder? `ovnfs new --rev HEAD --name <task>` for a clean start, never `git worktree add`, `git clone` or `cp -r`. Plain `ovnfs new` only when I ask for my unsaved edits to come along.
- `ovnfs snap <name> -m "<why>"` before any risky or multi-file change, and commit each time `bash check.sh` passes.
- Before committing: show me the files going in and call out every brand-new one (kept, ignored, or deleted). In OMP, commit through `commit.draft()` (narrow with `d.only(...)`); in other tools, `git status --short` first, then `git add`. Write the message from the diff being committed, not from memory.
- To finish a merge or any other half-finished Git operation, use plain `git commit --no-edit`; `commit.draft()` refuses there by design.
- Before deleting or "simplifying" code you did not write in this session: run `git blame -L <start>,<end> <file>` and `git log -S'<snippet>' --oneline`, read those commits, and keep any behavior that was a deliberate fix.
- To catch a branch up with main: `git fetch origin && git merge origin/main`.
- Before `ovnfs land`: run `ovnfs land <name> --dry-run` and confirm it names the task branch. Remove the checkout with plain `ovnfs rm <name>` right after a successful land. Push from the real folder, not from inside a checkout.
- Before every push: run `bash check.sh` and paste the real output. Write NOT RUN for anything you did not run.
- Finish line: push, open a PR whose body is `.github/pull_request_template.md` filled in (`gh pr create --title "<what changed>" --body-file <file>`), run `gh pr checks --watch` until green (if red, fix the code and repeat), give me the link, then STOP.
- In every summary separate: observed by me / reported by another agent / not tested. A green check counts only for the exact commit it ran on.
- Refer to work by commit SHA, PR or issue number, or OMP session id + event id. Pane ids and tern:// links are addresses, not records.

### Ask me first (show me exactly what will change or be lost, then wait for my yes)
- Merging any PR (`gh pr merge`, with or without `--auto`).
- Any command that deletes uncommitted work or rewrites commits that have NOT been pushed: `git reset --hard`, `git clean`, `git restore` or `git checkout --` over uncommitted changes, `git rebase`, `git commit --amend` or `amend=True`, `rm -rf`.
- Deleting any branch, tag, stash or snapshot, or a checkout that still holds unlanded commits or uncommitted edits (`ovnfs rm --force`, `ovnfs drop`, `ovnfs prune`, `omp worktree clear`).
- `ovnfs land` or `ovnfs apply` into a folder that holds uncommitted edits of mine.
- `tern send`, `tern run`, `tern kill` or `tern close` on any pane you did not open.
- Editing the guardrails: `.github/workflows/`, `.gitignore`, `.githooks/`, `check.sh`, `.omp/RULES.md`, `AGENTS.md`, agent permission settings, GitHub rulesets or repo settings (including through `gh api`).

### Never do
- Commit or push directly to `main`, or `ovnfs land` while the real folder is on `main`.
- Force-push in any form (`--force`, `-f`, `--force-with-lease`).
- Amend, rebase, or otherwise rewrite a commit that has already been pushed.
- Run `git reset --hard`, `git clean`, or any other delete-work command blind (no preview shown, no yes from me).
- Commit secrets (API keys, tokens, `.env` files) or session and checkpoint archives (`session.jsonl`, `*.omp.tar`, `chkpt*.tar`), or paste their contents anywhere. If one slips into a commit, stop and tell me immediately.
- Commit files or lines you did not write in this task, or mix unrelated tasks in one branch or PR. Spotted something else? File it with `gh issue create`.
- Turn a red check green by weakening it: deleting, skipping, or loosening tests; `--no-verify`; `no_verify=True` or `noVerify: true` in `commit.draft()`; `[skip ci]`; `gh pr merge --admin`.
- Call something verified because another agent's message said so.
