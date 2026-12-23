<!--
sdd_spec_id: docs/openspec/specs/tech/components/fix/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Fix Component Design: Patch One Finding (`cm-runner fix`)

## Context

`find-diff` ([Find-Diff](../find-diff/spec.md)) writes the findings for a pull request as one
SARIF document. Given a
repository and one finding, `cm-runner fix` runs `cm fix` and emits a unified diff.

`cm fix` does not take a file. It takes the ID of a finding already in `cm`'s
local database (`~/.codemender/state.db`). So `fix` has to get the finding into
that database first, run `cm fix`, check that it worked, and collect the patch.

Governed by [Fix Specification](spec.md),
[CodeMender Runner System Design](../../systems/codemender-runner/design.md),
[Security and Trust Zones System Design](../../systems/security-and-trust-zones/design.md),
[ADR-0002](../../../../../adr/ADR-0002.md),
[ADR-0005](../../../../../adr/ADR-0005.md), and
[ADR-0003](../../../../../adr/ADR-0003.md).

### Verified `cm` Behaviour

Checked on 2026-09-30 with `cm` 0.11.0 (the current `stable`) on a test VM,
using throwaway `HOME`s and a 10-line Python file with an `os.system` command
injection. Two runs: one finding imported from `cm`'s JSON format, one imported
from `cm`'s SARIF.

| # | Fact | Consequence for `fix` |
| :- | :--- | :--- |
| 1 | `cm fix` accepts only a finding ID. `cm report import -f FILE -p REPO` accepts JSON or SARIF and assigns a **new** ID on every import, but does not print it. | Import, then compare `cm report --format json` before and after to find the new ID. |
| 2 | A finding imported from **SARIF fixed as well as one imported from JSON**, even though the SARIF import loses the title (it becomes `"CWE-78"`) and lowers severity from CRITICAL to HIGH. | SARIF, the format `find-diff` writes, is a sound input. |
| 3 | The default model (`gemini-3.8-flash`) produced a correct patch in both runs, marking the finding `FIXED`. (It failed with server error 13 on `cm` 0.9.0.) | No `--model` flag. |
| 4 | **Each run took 8–9 minutes** (545 s and 479 s, about 40 agent steps), even for a 10-line file. On 0.9.0 it took 19–65 s. | Generous per-fix Layer 1 timeout ([Timeouts](../timeouts/spec.md)). |
| 5 | **`cm fix` first runs `git checkout HEAD -- . && git clean -fd`.** An uncommitted edit was reverted and an untracked file deleted. | Refuse to run on a repository with uncommitted work. |
| 6 | `cm fix` exits `0` either way. The result is the finding's `status` in `cm report --format json`. | Confirm `FIXED` before collecting the patch. |
| 7 | The patch appeared in three identical forms: `git diff HEAD` (minus `.cm_project`), `cm report --patches` (display format), and `cm fix`'s `stdout` (mixed with progress text). It was not staged. `cm fix --export` prints "not yet implemented". | Collect the patch with Git. |
| 8 | `cm` leaves `.cm_project` untracked in the repository. `verify` also leaves `.exploit/`. | Exclude both from the dirty check and from the diff. |
| 9 | `cm report --format sarif` does not include the patch (no `fixes` list) or the `FIXED` status. | `cm` has no SARIF output for a fix to pass through (see Decision 2). |

## Goals / Non-Goals

### Goals

- Fix exactly one finding per run, given as a SARIF file or on `stdin`.
- Use only `cm`'s own commands (`report`, `report import`, `fix`) through
  `CmAdapter`, with `env=None` (ADR-0003).
- Write the patch to `stdout` in a form the caller can apply directly, and
  optionally to `--out DIR`.
- Never destroy uncommitted work in the caller's repository.

### Non-Goals

- Fixing several findings in one run. The caller loops across single-finding SARIF slices.
- Retrying a failed fix, choosing a model, or passing extra context to the
  agent, until a caller needs it.
- Verifying the patch (`cm-runner verify`), committing it, pushing it, or
  posting it to a pull request (the CI job, per ADR-0005).
- Writing into `cm`'s SQLite database directly.

## Decisions

### Decision 1: Import the Finding with `cm report import`

**Implements:** [REQ-0002](spec.md#req-0002), [REQ-0004](spec.md#req-0004)

- **Choice:** Validate that the SARIF holds exactly one result, import it with
  `cm report import` under the Layer 1 `report` timeout ([Timeouts](../timeouts/spec.md)), and find its new ID by comparing
  `cm report --format json` before and after (when reading from `stdin`, stage a temporary file outside `--repo` and exit `3` if `TMPDIR` resolves inside `--repo`).
- **Alternatives Considered:**
  - *Take a finding ID on the command line:* only works on the machine and in
    the `HOME` where `find-diff` ran, and `find-diff`'s SARIF carries no ID.
  - *Insert the finding into `state.db` with SQL:* ties us to `cm`'s private
    table layout, which can change in any release.
  - *Take `cm`'s JSON format instead of SARIF:* lossless (keeps title and
    severity), but `find-diff` writes SARIF, and fact 2 shows the loss does not
    affect the fix.
- **Rationale:** `cm report import` is `cm`'s supported way in, and the
  before/after comparison works even when the database already holds findings
  from earlier runs.

### Decision 2: Raw Unified Diff on `stdout` {#decision-2}

**Implements:** [REQ-0005](spec.md#req-0005), [REQ-0006](spec.md#req-0006)

- **Choice:** Write the patch to `stdout` exactly as `git diff --binary HEAD`
  produced it, and nothing else. Per [ADR-0002](../../../../../adr/ADR-0002.md), any
  parsing or converting a caller needs belongs outside this wrapper.
- **Alternatives Considered:**
  - **A. SARIF with a `fixes` list:** return the input finding with SARIF's
    standard `fixes[].artifactChanges[].replacements[]` filled in. It keeps the
    same format as `find-diff`, but `cm` does not produce it (fact 9), so we
    would have to convert the diff into SARIF edits in Python, which
    [Find-Diff](../find-diff/design.md)'s design rejects for reports. Whether GitHub code scanning
    uses `fixes` has not been checked.
  - **C. A JSON event:** `{"ts": ..., "event": "fix", "status": "FIXED", "diff": "..."}`.
    Keeps [ADR-0002](../../../../../adr/ADR-0002.md)'s NDJSON event shape, but wraps the result in an envelope, which
    `find-diff` moved away from.
- **Rationale:** [Find-Diff](../find-diff/spec.md) writes each result in its standard format with
  no wrapper. For findings that format is SARIF. For a patch it is a unified
  diff, which every caller can apply with `git apply` and which `cm` itself
  prints. It needs no conversion code.
- **Consequence:** `stdout` carries raw bytes rather than JSON for this command, codified in [ADR-0002](../../../../../adr/ADR-0002.md) rule 1: *stdout carries the command's result
  in its standard format, and nothing else.*

### Decision 3: Refuse to Run on Uncommitted Work

**Implements:** [REQ-0003](spec.md#req-0003)

- **Choice:** Exit `3` before calling `cm` if `--repo` has any modified, staged,
  or untracked file other than `.cm_project` and `.exploit/`.
- **Alternatives Considered:**
  - *Warn and carry on:* the warning would scroll past in CI logs, and on a
    laptop the work is gone before anyone reads it (fact 5).
  - *Work in a throwaway `git worktree` copy:* protects the caller's folder
    completely, but adds setup and clean-up code that CI does not need, because
    CI checkouts are always clean.
- **Rationale:** One check prevents silent data loss. CI is unaffected, and a
  developer gets a clear message instead of lost work.

### Decision 4: Collect the Patch with Git, After Confirming `FIXED`

**Implements:** [REQ-0005](spec.md#req-0005), [REQ-0007](spec.md#req-0007)

- **Choice:** After `cm report --format json` shows `FIXED`, mark untracked
  files intent-to-add (`git add --intent-to-add`), then run
  `git diff --binary --no-color --no-ext-diff --no-textconv --no-relative --src-prefix=a/ --dst-prefix=b/ HEAD -- . ':(exclude).cm_project' ':(exclude).exploit'`.
- **Alternatives Considered:**
  - *Parse the diff out of `cm fix`'s `stdout`:* it is mixed with progress text
    and emoji banners.
  - *`cm report --patches`:* a display format, indented and framed.
  - *`cm fix --export`:* not implemented in 0.11.0 (fact 7).
- **Rationale:** Git gives a diff that `git apply` accepts, including new files
  and binary changes, and it matched `cm`'s own patch exactly in both runs.

### Decision 5: One Attempt with a Bounded Layer 1 Timeout

**Implements:** [REQ-0004](spec.md#req-0004), [REQ-0007](spec.md#req-0007)

- **Choice:** Bound `cm fix` and `cm report` / `cm report import` by their
  shared Layer 1 budgets ([Timeouts](../timeouts/spec.md)); no retries.
- **Rationale:** A 10-line file took 8–9 minutes (fact 4), so real repositories
  need a generous Layer 1 `fix` budget that still preserves an overhead buffer
  below the enclosing Layer 2 container ceiling
  ([Timeouts](../timeouts/spec.md#req-0002)). Both test runs succeeded first
  time. A caller that wants retries can rerun the command, and CI systems
  already have retry settings.

### Decision 6: Structured Dispatch Classification (`DispatchResult` & `dispatch_with_result()`)

**Implements:** [REQ-0004](spec.md#req-0004), [REQ-0005](spec.md#req-0005), [REQ-0007](spec.md#req-0007)

- **Choice:** Introduce a frozen `DispatchResult(exit_code: int, error: str | None = None)`
  dataclass in `codemender.runner` (re-exported alongside
  `dispatch_with_result()` in `codemender.runner.__main__` and lazily in
  `codemender.runner`), `run_with_result()` on the repository command handlers
  (`init`, `find_diff`, `fix`, `verify`), and thread-safe `*_with_error()`
  methods plus `classify_cm_result()` on `codemender.cm`. Existing `dispatch()`
  and `run()` entrypoints delegate to `dispatch_with_result().exit_code` and
  `run_with_result().exit_code`.
- **Classification boundary:**
  - Every non-`None` `DispatchResult.error` is strictly runner-authored,
    single-line, and formatted via `codemender.log_format.format_source_error`
    with source `cm`, `runner`, or `timeout` (never embedding raw `cm` `stdout`
    or `stderr`, which stay in `stderr` / `runner.log`).
  - `fix.run_with_result()` returns `DispatchResult(exit_codes.FAILED, None)`
    **only** when `cm fix` exited `0` and `get_finding_with_error()` returned a
    `Finding` with `not finding.is_fixed` (genuine clean `no_fix`).
  - Contradictory `cm` marked `FIXED` with an empty working-tree diff returns
    `DispatchResult(exit_codes.FAILED, "cm: ...")`.
- **Alternatives Considered:**
  - *Add a new numeric CLI exit code for clean `no_fix`:* breaks the published
    3-code CLI contract (`0`/`2`/`3` in [ADR-0002](../../../../../adr/ADR-0002.md))
    and existing callers that branch on exit code `3`.
  - *Store the last error on `CmAdapter` instance state:* breaks thread safety
    if an adapter is shared across calls and risks stale errors leaking between
    invocations.
- **Rationale:** Returning `(value, error)` tuples from `CmAdapter` and
  `DispatchResult` from `dispatch_with_result()` keeps `cm-runner`'s CLI exit
  codes and `stdout` purity unchanged while giving `cm-worker` an exact,
  thread-safe, wire-schema-free signal to distinguish clean `no_fix` from
  failures (and leaves `DispatchResult` cleanly extensible for future
  structured error codes).

## Architecture

### Execution Flow

```mermaid
flowchart TD
    validate["FixConfig.validate()
(--repo is dir, --finding readable, --out not file)"]
    parse["Read finding
(valid SARIF, exactly 1 result)"]
    git["codemender.vcs.git: is_git_repository
+ no uncommitted work (ignoring .cm_project, .exploit)"]
    before["cm report --format json
(IDs before)"]
    import["cm report import -f FILE -p REPO"]
    after["cm report --format json
(exactly 1 new ID)"]
    fix["cm fix -y --bypass-warning ID
(bounded by Layer 1 fix timeout)"]
    status["cm report --format json
(status == FIXED)"]
    diff["git add -N + git diff --binary HEAD
(minus .cm_project, .exploit; non-empty)"]
    out["Write --out/NAME.diff (if --out)"]
    emit["Write diff to stdout"]
    exit0["Exit 0 (error=None)"]
    exit2["Exit 2 (zero stdout, runner:)"]
    exit3nofix["Exit 3 clean no_fix (zero stdout, error=None)"]
    exit3err["Exit 3 failure (zero stdout, cm:/timeout:/runner:)"]

    validate -->|"bad flag"| exit2
    validate --> parse
    parse -->|"not SARIF / not 1 result"| exit2
    parse --> git
    git -->|"not a repo / uncommitted work"| exit3err
    git --> before --> import --> after
    import -->|"import failed / timeout"| exit3err
    after -->|"no single new ID / timeout"| exit3err
    after --> fix
    fix -->|"cm error or timeout"| exit3err
    fix --> status
    status -->|"cm report error / missing ID"| exit3err
    status -->|"status != FIXED"| exit3nofix
    status --> diff
    diff -->|"empty diff (cm:) or git error (runner:)"| exit3err
    diff --> out
    out -->|"write error (runner:)"| exit3err
    out --> emit --> exit0
```

### Module Structure & Boundaries

| Module | Responsibility | Boundary Constraints |
| :--- | :--- | :--- |
| `packages/codemender/src/codemender/runner/__init__.py` | Defines frozen `DispatchResult(exit_code, error=None)` and lazily re-exports `dispatch()` / `dispatch_with_result()`. | Standard library only; avoids eager `__main__` import so `python -m codemender.runner` emits no `RuntimeWarning`. |
| `packages/codemender/src/codemender/runner/__main__.py` | Registers `fix` (`--finding`, `--repo`, `--out`), builds `FixConfig`, exposes `dispatch_with_result()` (propagating auto-init failures with their source tag) and `dispatch()` delegating to `.exit_code`. | Already redirects stray `stdout` writes to `stderr` while a command runs. |
| `packages/codemender/src/codemender/runner/commands/fix.py` | `FixConfig`, `validate()`, `run_with_result()` returning `DispatchResult` (with `run()` delegating to `.exit_code`), the steps above, clean `no_fix` vs. classified `cm:`/`timeout:`/`runner:` failure handling, writing the diff. | Does not import `subprocess`, `repohost`, or environment-scrubbing helpers. `cm` only through `CmAdapter` (`env=None`). Never embeds raw `cm` `stdout`/`stderr` in `DispatchResult.error`. |
| `packages/codemender/src/codemender/cm.py` | `CmResult` (with `timed_out`), `classify_cm_result()`, `Finding`, and thread-safe `CmAdapter` methods (`list_findings_with_error()`, `import_finding_with_error()`, `get_finding_with_error()`, plus backward-compatible wrappers) executed with `cwd=repo`. | Shared with `cm-runner verify`, running `report`/`report import` in `--repo` so `cm` `0.23.0+` project-config overlays never read an unrelated working directory. |
| `packages/codemender/src/codemender/vcs/git.py` | `is_git_repository` (shared with [Find-Diff](../find-diff/spec.md)), `list_uncommitted_paths()` (with exclusions), and `diff_working_tree()` (returns the patch as bytes). | Git subprocesses stay here, run directly with `subprocess` (closed `stdin`, separate `stdout`/`stderr`). Diagnostics go to `stderr`. |

## Risks / Trade-offs

- **Slow runs** → 8–9 minutes for a trivial file. Running one `fix` per
  finding one after another can make a CI job take a long time.
  - *Mitigation:* each `fix` is independent, so orchestrators can fan them out in
    parallel isolated containers (see [Launcher](../launcher/spec.md)), or reset the working tree between sequential runs (see `packages/codemender/README.md`).
- **Different patch each run** → two runs on the same finding gave different,
  equally correct patches (`shlex.quote` vs `subprocess.run([...])`).
  - *Mitigation:* none needed in `fix`. Callers avoid comparing patches by
    text; `cm-runner verify` is the check that a patch works.
- **`stdout` is not JSON** (Decision 2) → any tool that assumes every
  `cm-runner` command writes JSON will break on `fix`.
  - *Mitigation:* Codified in [ADR-0002](../../../../../adr/ADR-0002.md) so callers read `fix` output as raw binary unified diff bytes rather than JSON.
- **The responsibility warning is accepted automatically** (`--bypass-warning`),
  as the existing pipeline does.
  - *Mitigation:* listed under Open Questions for a product decision.

## Deployment & Rollback

- **Deployment:** add
  `packages/codemender/src/codemender/runner/commands/fix.py`, register it in
  `packages/codemender/src/codemender/runner/__main__.py`, add the helpers to
  `packages/codemender/src/codemender/cm.py` and
  `packages/codemender/src/codemender/vcs/git.py`, update
  `packages/codemender/README.md`, and add unit tests in
  `packages/codemender/src/codemender/runner/commands/test_fix.py` using stub
  `cm` binaries.
- **`cm` version:** production container images default to `cm` `0.23.0+`
  for native `.codemender/config.yaml` and `.codemender/command_policy.yaml`
  support (core `report import` / `fix` mechanics originally verified on `cm`
  0.11.0).
- **Verification:** `make test`, plus one live run on the test VM.
- **Rollback:** revert the `fix` commit(s).

## Open Questions

1. ~~**Output format (Decision 2)**~~ — **Resolved** ([ADR-0002](../../../../../adr/ADR-0002.md)): raw unified diff.
1. ~~**Shared finding import with `verify`**~~ — **Resolved:** both commands use `import_finding()` in `codemender/cm.py`.
1. **Responsibility warning:** is it acceptable for `cm-runner` to pass
   `--bypass-warning` on every run, as the existing pipeline does, or should the
   caller have to opt in? Product decision.
1. ~~**Sandbox network**~~ — **Resolved:** `cm-runner init` configures `permissive-closed` (outbound network disabled in Zone 3 per [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md#req-0001)), matching the isolated test runs.
