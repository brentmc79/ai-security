<!--
sdd_spec_id: docs/openspec/specs/tech/components/fix/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Fix Component Specification: Patch One Finding (`cm-runner fix`)

**Implements Spec:** [CodeMender Runner](../../systems/codemender-runner/spec.md), [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)

**Extends Spec:** NONE

**Governing Journeys:**
- **Pull Request / Merge Request Contributor (`pr-author`)**: See [User Journeys](../../../index.md#user-journeys) (`docs/openspec/specs/journeys/pr-automated-remediation/spec.md`) for automated candidate patch generation from single-finding SARIF inputs.
- **Platform & Security Operator (`ci-operator`)**: As an operator invoking `cm-runner fix` inside sandboxed workers or standalone CLI runs, I want uncommitted repository changes protected from loss and raw binary unified diffs emitted deterministically to `stdout` and `--out`.

## Overview

This specification defines the command-line interface, input contract,
`stdout` output contract, and `--out` artifact contract for the
`cm-runner fix` subcommand.

`cm-runner fix` takes **one finding as a SARIF file** (the format
`cm-runner find-diff` produces, see [Find-Diff](../find-diff/spec.md)), imports it into `cm` with
`cm report import`, runs `cm fix` on it, and writes the resulting patch to
`stdout` as a **unified diff**, exactly as `git diff` produced it.

It leaves the `cm` sandbox intact and relies on `cm`'s defaults, global
`~/.codemender/config.yaml`, and project-scoped `<repo>/.codemender/` configs
([Security and Trust Zones REQ-0008](../../systems/security-and-trust-zones/spec.md#req-0008)).

The `stdout` format, a raw unified diff (REQ-0005), is specified below; the
alternatives considered are in
[design.md](design.md#decision-2).

The core `cm report import` and `cm fix` behaviour this spec builds on was
originally checked against `cm` 0.11.0 on 2026-09-30 (see
[design.md](design.md#verified-cm-behaviour)), while project-scoped
configuration relies on **`cm` `0.23.0` or newer**
([Security and Trust Zones REQ-0008](../../systems/security-and-trust-zones/spec.md#req-0008)).

This specification is governed by and references:

- [Find-Diff Component Specification](../find-diff/spec.md) — produces the SARIF this command
  consumes.
- [CodeMender Runner System Specification](../../systems/codemender-runner/spec.md) and [Security and Trust Zones](../../systems/security-and-trust-zones/spec.md)
- [ADR-0002: Machine-Readable Output Contract](../../../../../adr/ADR-0002.md)
- [ADR-0005: Single Multi-Platform Repository with Independently Installable Packages](../../../../../adr/ADR-0005.md)
- [ADR-0003: Environment Variable Scrubbing When Running `cm`](../../../../../adr/ADR-0003.md)
- [Timeouts Component Specification](../timeouts/spec.md) — Layer 1 `fix` and `report` timeout budgets.

## Requirements

### REQ-0001: CLI Subcommand Registration & Minimal Argument Surface {#req-0001}

The `cm-runner` CLI MUST provide the `fix` subcommand (running automatic
`init` beforehand unless `--no-init` is passed).

`fix` MUST accept only the following command-specific flags:

- `--finding FILE`: **Required.** Path to a SARIF 2.1.0 file holding exactly
  one finding. `-` reads the SARIF document from standard input instead.
- `--repo PATH`: Path to the Git repository to fix (default: `.`).
- `--out DIR`: Optional directory where the diff file is written.

All user-supplied filesystem paths (`--finding` unless `-`, `--repo`, `--out`)
MUST be normalised to resolved absolute paths with user home expansion.

`fix` MUST NOT expose `--model`, `--context`, or retry flags. The model comes
from `cm`'s default model catalog.

#### Scenario: Fixing a Finding File in the Current Directory

- **GIVEN** a Git repository in the current working directory and a finding
  file `findings/cwe-78.sarif`
- **WHEN** `cm-runner fix --finding findings/cwe-78.sarif` is invoked
- **THEN** `--repo` resolves to the current working directory and `--out` is
  unset.

#### Scenario: Reading the Finding from Standard Input

- **GIVEN** a caller pipes one SARIF document into the command
- **WHEN** `cm-runner fix --finding - --repo /workspace` is invoked
- **THEN** the finding is read from `stdin`, and the command otherwise behaves
  as if it had been given a file.

______________________________________________________________________

### REQ-0002: Input Validation (Exit Code `2`) {#req-0002}

`cm-runner fix` MUST check the command line before running Git or `cm fix`. On
any failure it MUST log the reason to `stderr`, write nothing to `stdout`, and
return exit code `2`:

1. `--repo` does not exist or is not a directory.
1. `--finding` is not `-` and is not a readable file.
1. `--out` points to an existing regular file.

The finding itself MUST then be read and checked, also exiting `2` on failure:

4. The content is not valid JSON, or is not a SARIF document (no `runs`
   list).
1. The document does not hold **exactly one** result across all `runs`.

A finding file with several results is rejected rather than fixed in part, so
one `fix` run always means one finding and one patch.

#### Scenario: Rejecting a SARIF File with Two Findings

- **GIVEN** `report.sarif` from `find-diff` holds two results
- **WHEN** `cm-runner fix --finding report.sarif` is invoked
- **THEN** the command logs that exactly one finding is required, suggests
  splitting the report into per-finding files, emits zero bytes on `stdout`, and exits `2`
  without running Git or `cm fix`.

#### Scenario: Rejecting a Non-SARIF File

- **GIVEN** `finding.json` is valid JSON but has no `runs` list
- **WHEN** `cm-runner fix --finding finding.json` is invoked
- **THEN** the command emits zero bytes on `stdout`, and exits `2`.

______________________________________________________________________

### REQ-0003: Repository Pre-Flight Checks (Exit Code `3`) {#req-0003}

Before calling `cm fix`, `fix` MUST check repository state. On failure it MUST
log the reason to `stderr`, write nothing to `stdout`, and exit `3`:

1. `--repo` is not inside a Git working tree (shared with
   [Find-Diff](../find-diff/spec.md)).
1. `--repo` has uncommitted changes: modified, staged, or untracked files.
   The files `cm` itself writes into a repository, **`.cm_project` and
   `.exploit/`, MUST be ignored** by this check.

The second check exists because **`cm fix` discards uncommitted work before it
starts** (`git checkout HEAD -- . && git clean -fd`). Refusing to run protects
work that would otherwise be lost without warning. Ignoring `cm`'s own files
lets `fix` run straight after `find-diff`, which leaves `.cm_project` behind.

#### Scenario: Refusing to Run with Uncommitted Work

- **GIVEN** `util.py` has an uncommitted edit and `notes.txt` is untracked
- **WHEN** `cm-runner fix --finding f.sarif` is invoked
- **THEN** the command lists the uncommitted files on `stderr`, does not call
  `cm`, emits zero bytes on `stdout`, and exits `3`. Both files are unchanged.

#### Scenario: Running After `find-diff` Left `.cm_project`

- **GIVEN** the only untracked entry in the repository is `.cm_project`
- **WHEN** `cm-runner fix --finding f.sarif` is invoked
- **THEN** the pre-flight check passes and the fix proceeds.

______________________________________________________________________

### REQ-0004: Single-Finding Import, Fix Execution, and Status Confirmation {#req-0004}

In accordance with [ADR-0005](../../../../../adr/ADR-0005.md),
`cm-runner fix` MUST operate strictly against the local Git repository and `cm`
CLI without communicating with repository hosting APIs, invoking `cm` with
closed `stdin`, separate `stdout`/`stderr` capture, and explicit
timeouts.

`fix` MUST run these steps in order, stopping at the first failure:

1. **List existing findings:** `cm report --format json` in working directory `--repo`
   (under the Layer 1 `report` timeout in
   [Timeouts](../timeouts/spec.md#req-0001)) and record their `finding_id`s.
1. **Import the finding:** `cm report import -f <file> -p <repo>` in working directory `--repo`
   (under the Layer 1 `report` timeout in
   [Timeouts](../timeouts/spec.md#req-0001)). When the finding came from `stdin`, it MUST first
   be written to a temporary file **outside** `--repo` (deleted afterwards); if
   the temporary directory resolves inside `--repo`, `fix` MUST refuse to dirty
   `--repo` and exit `3` without calling `cm`.
1. **Find the new ID:** run `cm report --format json` in working directory `--repo`
   (under the Layer 1 `report` timeout in
   [Timeouts](../timeouts/spec.md#req-0001)) again. There MUST be
   exactly one `finding_id` that was not there in step 1. `cm report import`
   does not print the ID it assigns, and every import assigns a new one.
1. **Fix:** `cm fix -y --bypass-warning <finding_id>` in working directory `--repo`
   (under the Layer 1 `fix` timeout in
   [Timeouts](../timeouts/spec.md#req-0001)). `fix` MUST log a line to `stderr` before
   `cm fix` starts, saying it usually takes 10 minutes or more, and MUST forward
   all captured `cm` `stdout` and `stderr` to `cm-runner`'s `stderr` when `cm fix`
   exits, whatever the outcome.
1. **Confirm:** run `cm report --format json` in working directory `--repo`
   (under the Layer 1 `report` timeout in
   [Timeouts](../timeouts/spec.md#req-0001)) and read the finding's `status`.
   It MUST be `FIXED`. `cm fix` exits `0` whether or not it produced a patch,
   so its exit code alone is not trusted. When `cm fix` exits `0` and
   `cm report --format json` confirms the imported finding exists with a status
   other than `FIXED`, the run MUST be classified as a clean `no_fix` (exit `3`
   with no structured error summary). When any `cm` invocation times out, fails
   to start, exits non-zero, returns malformed output, or omits the imported
   finding from `cm`'s database, the run MUST be classified as a `timeout:` or
   `cm:` failure rather than a clean `no_fix`.

`--bypass-warning` accepts `cm`'s responsibility warning on the caller's behalf,
as the existing pipeline does. `fix` MUST NOT make more than one `cm fix`
attempt. Retrying is left to the caller.

#### Scenario: Successful Fix

- **GIVEN** a clean repository at `/workspace` and a one-finding SARIF file
- **WHEN** `cm-runner fix --repo /workspace --finding f.sarif` executes
- **THEN** `cm` is invoked in working directory `/workspace` with, in order:
  `["report", "--format", "json"]`,
  `["report", "import", "-f", "<abs path of f.sarif>", "-p", "/workspace"]`,
  `["report", "--format", "json"]`,
  `["fix", "-y", "--bypass-warning", "<new id>"]` (under the Layer 1 `fix` timeout; each `report` / `report import` call bounded by the Layer 1 `report` timeout, [Timeouts](../timeouts/spec.md#req-0001)),
  and `["report", "--format", "json"]`.

#### Scenario: `cm fix` Finishes Without Fixing (Clean `no_fix`)

- **GIVEN** `cm fix` exits `0` and `cm report --format json` confirms the
  imported finding exists with status `OPEN`
- **WHEN** `cm-runner fix` reads the status
- **THEN** it logs the status and `cm`'s output to `stderr`, emits zero bytes on
  `stdout`, exits `3`, and reports no structured error summary (clean `no_fix`).

#### Scenario: `cm fix` Times Out

- **GIVEN** `cm fix` runs past its Layer 1 `fix` timeout
  ([Timeouts](../timeouts/spec.md#req-0001))
- **WHEN** the `cm fix` invocation times out
- **THEN** the command logs the timeout, does not read the status or the diff,
  emits zero bytes on `stdout`, exits `3`, and classifies the failure with a
  single-line `timeout:` error summary.

______________________________________________________________________

### REQ-0005: Unified Diff on `stdout` {#req-0005}

See [design.md, Decision 2](design.md#decision-2) for the alternatives
considered.

When the finding is `FIXED`, `fix` MUST capture the patch with Git and write it
to `stdout` **unchanged**:

1. The patch is `git diff --binary HEAD` over the whole working tree,
   **excluding `.cm_project` and `.exploit/`**, and **including files the fix
   created** (untracked files are marked intent-to-add, `git add --intent-to-add`, before
   diffing).
1. Git's output MUST be read as **raw bytes**, with Git's `stderr` kept
   separate, and written to `stdout` byte for byte. Reading it as text would
   turn Windows line endings (`\r\n`) into `\n`, and the patch would then fail
   `git apply`. Mixing in `stderr` would put Git's warnings inside the patch.
1. The diff command MUST set colour, prefixes, external diff tools, text
   conversion and relative paths explicitly (`--no-color`, `--src-prefix=a/`,
   `--dst-prefix=b/`, `--no-ext-diff`, `--no-textconv`, `--no-relative`), so a
   caller's Git configuration cannot change the format.
1. `stdout` MUST contain the diff and nothing else, so that
   `cm-runner fix ... > fix.diff && git apply fix.diff` works.
1. An empty diff when `cm` reports `FIXED` MUST be treated as a contradictory
   `cm:` failure (exit `3`, zero bytes on `stdout`, with a runner-authored
   `cm:` error summary), NOT as a clean `no_fix`. A Git diff collection error
   MUST be treated as a `runner:` failure (exit `3`, zero bytes on `stdout`).

The patch is taken from Git rather than from `cm`, because `cm`'s own copies are
either mixed with progress text (`cm fix`'s `stdout`), printed in a display
format (`cm report --patches`), or not available (`cm fix --export` is not
implemented in 0.11.0).

#### Concrete `stdout` Example

```diff
diff --git a/app.py b/app.py
index 49e349b..71e5662 100644
--- a/app.py
+++ b/app.py
@@ -1,10 +1,11 @@
 import os
+import shlex
 import sys


 def ping(host):
     """Pings a host once and returns the exit status."""
-    return os.system("ping -c 1 " + host)
+    return os.system("ping -c 1 " + shlex.quote(str(host)))
```

#### Scenario: Patch Excludes `cm`'s Own Files

- **GIVEN** after `cm fix` the working tree shows `M app.py` and an untracked
  `.cm_project`
- **WHEN** `fix` captures the diff
- **THEN** `stdout` holds the change to `app.py` only.

#### Scenario: Patch Includes a File the Fix Created

- **GIVEN** the fix adds a new file `sanitize.py` and edits `app.py`
- **WHEN** `fix` captures the diff
- **THEN** `stdout` holds both the new file and the edit.

#### Scenario: Contradictory `FIXED` Status With Empty Diff

- **GIVEN** `cm fix` exits `0` and `cm report --format json` marks the finding
  `FIXED`, yet the repository working tree has no changes outside `.cm_project`
  and `.exploit/`
- **WHEN** `fix` captures the diff
- **THEN** `fix` logs the discrepancy to `stderr`, emits zero bytes on
  `stdout`, exits `3`, and classifies the failure as a `cm:` error rather than
  a clean `no_fix`.

______________________________________________________________________

### REQ-0006: Diff File (`--out`) {#req-0006}

When `--out DIR` is given, `fix` MUST create `DIR` if needed and write the same
diff to `DIR/<name>.diff` **before** writing to `stdout`, where `<name>` is the
finding file's name without its extension, or `finding` when the finding came
from `stdin`. A write failure MUST exit `3` with zero bytes on `stdout`.

When `--out` is omitted, `fix` MUST NOT write any file other than those `cm`
itself writes.

#### Scenario: Diff File Named After the Finding File

- **GIVEN** `--finding findings/cwe-78-app-py.sarif --out /tmp/out`
- **WHEN** the fix succeeds
- **THEN** `/tmp/out/cwe-78-app-py.diff` holds the same bytes as `stdout`.

______________________________________________________________________

### REQ-0007: Environment, Working Tree, Exit Codes, and Failure Classification {#req-0007}

In accordance with [ADR-0003](../../../../../adr/ADR-0003.md),
`fix` MUST pass the caller's environment unmodified to `cm` without denylist
scrubbing or creating `.codemender_cache/`.

After a successful run, `fix` MUST leave the patch applied in `--repo` and MUST
NOT commit it. `.cm_project` remains as `cm` left it.

Exit codes, per [ADR-0002](../../../../../adr/ADR-0002.md), MUST remain
unchanged:

- `0`: the finding is `FIXED` and a non-empty diff was
  written.
- `2`: bad flags or a bad finding file (REQ-0002).
- `3`: anything else, including a missing or broken `cm`,
  a failed pre-flight check, a failed import, no new finding ID, a `cm` error
  or timeout, a status other than `FIXED`, an empty diff, or a failed `--out`
  write.

On exit `2` or `3`, `fix` MUST NOT write any bytes to `stdout`.

When invoked programmatically (for example by an in-process container worker),
the runner MUST pair the exit code with an optional, strictly runner-authored,
single-line, source-prefixed error summary (`cm:`, `runner:`, or `timeout:`)
that MUST NOT embed raw `cm` `stdout` or `stderr`:

- **Exit `0` (success):** no error summary (`None`).
- **Exit `2` (usage):** `runner:` error summary.
- **Exit `3` (clean `no_fix`):** no error summary (`None`) **only** when
  `cm fix` exited `0` and `cm report --format json` confirmed the imported
  finding exists with a status other than `FIXED`.
- **Exit `3` (classified failure):**
  - `timeout:` when `cm report`, `cm report import`, or `cm fix` exceeds its
    timeout;
  - `cm:` when `cm report`, `cm report import`, or `cm fix` fails to start,
    exits non-zero, returns malformed output, adds `!= 1` findings, omits the
    imported finding from `cm`'s database, or marks the finding `FIXED` with an
    empty working-tree diff;
  - `runner:` when repository pre-flight checks, temporary file staging, Git
    diff collection, or `--out` file writes fail.

#### Scenario: Patch Left Uncommitted Under Inherited Environment

- **GIVEN** a clean repository and a single-finding SARIF file that `cm fix` successfully fixes
- **WHEN** `cm-runner fix` completes
- **THEN** `cm` ran with the inherited environment (no `.codemender_cache/`), the patch remains applied and uncommitted in `--repo` alongside `.cm_project`, and `fix` exits `0` with no error summary.

#### Scenario: Programmatic Failure Classification Excludes Raw `cm` Output

- **GIVEN** `cm fix` exits non-zero while writing multi-line diagnostic text to
  `stdout` and `stderr`
- **WHEN** `fix` completes
- **THEN** `cm`'s `stdout` and `stderr` are forwarded to `cm-runner`'s
  `stderr`, zero bytes are written to `stdout`, the exit code is `3`, and the
  structured error summary is a single-line `cm:` summary containing none of
  `cm`'s raw `stdout` or `stderr`.
