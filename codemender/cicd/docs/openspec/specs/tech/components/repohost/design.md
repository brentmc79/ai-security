<!--
sdd_spec_id: docs/openspec/specs/tech/components/repohost/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: NONE
-->

# Design: RepoHost Adapter Contract & Generic CI Workflow Engine

## Context

Governed by the [RepoHost Component Specification](spec.md), host-side CI orchestration historically lived in a monolithic script ([`gha_runner.py`](../../../../../../packages/repohost/src/repohost/github/gha_runner.py)). This script conflated multiple distinct responsibilities:
1. Parsing GitHub Actions environment variables (`GITHUB_EVENT_PATH`, `GITHUB_OUTPUT`, `RUNNER_TEMP`) and deserializing webhook payloads.
2. Rendering GitHub-flavored Markdown strings with collapsible `<details><summary>` blocks and GitHub Action run links.
3. Orchestrating the core CodeMender lifecycle: change context resolution, differential scanning via `Launcher.find()`, fix deduplication, bounded parallel remediation via `Launcher.fix()`, in-flight comment updates, on-demand verification via `Launcher.verify()`, and security gate evaluation.

The [CodeMender Runner System Design](../../systems/codemender-runner/design.md) establishes the foundational three-tier abstraction:
- `ArtifactCache` for data transit between host and sandbox container.
- `Launcher` as the host-side client managing container execution.
- `RepoHost` as the host-side client managing PR/MR interactions and commit statuses.

### Architectural Alignment with CodeMender Runner System Design (Decisions 3 & 4)
In [CodeMender Runner System Design](../../systems/codemender-runner/design.md) Decision 3, the architecture rejects per-operation wrapper classes or an in-memory DAG / workgraph engine inside `packages/launcher`, keeping `Launcher` as the focused domain execution client (`find`, `fix`, `verify`, `stop`) per the [Launcher Component Specification](../launcher/spec.md). Meanwhile, PR review deduplication, in-flight table updates, and commit status checks require an outer-host orchestrator coordinating between `RepoHost` and `Launcher`.

[CodeMender Runner System Design](../../systems/codemender-runner/design.md) Decision 4 reflects this separation, specifying that dedicated per-host CLI binaries (`cm-github`, `cm-gitlab`) wire `RepoHost` and `Launcher` to:
> *"shared CLI orchestration helpers in `repohost.cli` [now `repohost.workflow`]"*.

This design extracts that coordination state machine out of `gha_runner.py` and into `packages/repohost/src/repohost/workflow.py`. `Workflow` serves as the host-side orchestrator that wires `RepoHost` and `Launcher` together via composition, without wrapping `Launcher`'s execution methods or creating a DAG engine.

---

## Goals / Non-Goals

### Goals
- **100% Platform Independence:** The core `Workflow` engine has zero dependencies on GitHub or GitLab SDKs, environment variables, or proprietary CLI annotations.
- **Dependency Injection Seams:** Wire `RepoHost` and `Launcher` at the composition root (`cm-github` or `cm-gitlab`), passing them cleanly into `Workflow`.
- **Decoupled Pure Functional Formatting:** Extract table and comment generation into pure functional helpers (`repohost.formatting`) with thin composition-root callbacks (e.g., GitHub Actions run-log links in `repohost.github.gha_runner`), keeping the orchestrator focused on task coordination.
- **Verify Semantic Alignment:** Align verification outcomes with [Verify](../verify/spec.md) and [Launcher REQ-0005](../launcher/spec.md#req-0005) (`DISMISSED` = remediated, `VERIFIED` = exploitable).
- **Fail-Closed Security Gate Semantics:** Enforce deterministic post-publication merge gating (`SecurityGateState` with `exit 0`, or exit-code gating on hosts without commit-status writes) per [ADR-0004](../../../../../adr/ADR-0004.md) and [Security and Trust Zones](../../systems/security-and-trust-zones/design.md).
- **Process-Level Signal Safety:** Trap signals at the CLI process boundary (`main()`) and provide safe cancellation in `Workflow.cancel()`.

### Non-Goals
- **In-Memory DAG / Workgraph Engine:** Explicitly rejected in [CodeMender Runner System Design](../../systems/codemender-runner/design.md) Decision 3; CI workflows execute in separate OS processes and CI stages rather than complex in-memory DAGs.
- **Owning `packages/artifactstore` or `packages/launcher`:** `RepoHost` and `Launcher` ABCs keep strict package boundaries ([ADR-0005](../../../../../adr/ADR-0005.md)); `repohost` consumes `packages/artifactstore` via `repohost.store` without owning it.

---

## Decisions

### Decision 1: Composition-First `Workflow` Engine in `repohost.workflow`

**Implements:** [REQ-0001](spec.md#req-0001), [REQ-0002](spec.md#req-0002), [REQ-0005](spec.md#req-0005), [REQ-0006](spec.md#req-0006), [REQ-0008](spec.md#req-0008), [REQ-0010](spec.md#req-0010)

- **Choice:** Implement `Workflow` as a concrete class (now implemented in [`packages/repohost/src/repohost/workflow.py`](../../../../../../packages/repohost/src/repohost/workflow.py)) composed with injected collaborators and typed configuration, trigger, and outcome dataclasses:
  ```python
  class Workflow:
    def __init__(
        self,
        host: RepoHost,
        launcher: Launcher,
        config: WorkflowConfig,
        artifact_store: ArtifactStore | None = None,
        render_summary: SummaryRenderer | None = None,
        render_verify_reply: VerifyReplyRenderer | None = None,
    ): ...

    def run_find(self) -> WorkflowFindOutcome: ...
    def run_verify(self, comment_id: str, finding_id: str, ...) -> WorkflowVerifyOutcome: ...
    def run_preflight(self, event: TriggerEvent) -> PreflightOutcome: ...
    def cancel(self) -> None: ...
  ```
  *(Rough conceptual sketch; see [`workflow.py`](../../../../../../packages/repohost/src/repohost/workflow.py) for authoritative fields and signatures.)*
- **Rationale:**
  1. Passing collaborators (`host`, `launcher`, and optional `artifact_store`) into `Workflow` makes it trivial to test using hermetic `InMemoryRepoHost`, `InMemoryArtifactStore`, and mock `Launcher` instances.
  2. Typed trigger and outcome objects (`TriggerEvent`, `PreflightOutcome`, `WorkflowFindOutcome`, `WorkflowVerifyOutcome`) preserve clean separation between webhook preflight checks, domain outcomes, and process exit codes, leaving exit-code mapping to `main()` and threading `verify_reply_id` from `run_preflight()` into `run_verify()`. Return types are named `WorkflowFindOutcome` and `WorkflowVerifyOutcome` to avoid name collisions with `launcher.base.FindOutcome` and `VerifyOutcome`.
  3. Signal trapping is handled in `main()` via try/finally and signal handlers that invoke `workflow.cancel()`, preventing process-global signal mutations inside library code.
  4. `emit_ci_outputs` enforces `^[a-zA-Z0-9_.-]+$` key names with collision-safe multiline delimiters, while `fail_on_findings=False` and exit-code gating modes skip commit-status writes cleanly.
- **Alternatives Considered:**
  - *Template Method Pattern (`BaseWorkflow` subclassed by `GitHubWorkflow`):* Rejected because subclassing binds event parsing and lifecycle execution into the same inheritance tree, making unit testing more cumbersome than pure composition.

### Decision 2: Verify Exploitability Semantics Alignment

**Implements:** [REQ-0004](spec.md#req-0004), [REQ-0008](spec.md#req-0008)

- **Choice:** Align two-phase `run_preflight` / `run_verify` (`eyes` reaction, `⏳` `in-progress` acknowledgment carried via `verify_reply_id`, bounded per-change concurrency & TTL lock recovery, and thread verdict reply) directly with [Verify](../verify/spec.md):
  - When `status == "DISMISSED"`, `cm verify` demonstrated that the finding is not exploitable (refuted). Post `DISMISSED` confirmation reply (updating sticky `🚫 Dismissed` cell when supported) and emit `dismissed=true`.
  - When `status == "VERIFIED"`, `cm verify` confirmed that the finding is still exploitable. Post `VERIFIED` warning reply advising review and application of the proposed fix and emit `dismissed=false`.
  - When `status == "OPEN"`, verification is inconclusive. Post `OPEN` notification reply advising manual review and emit `dismissed=false`.
- **Rationale:** Corrects the inverted logic present in early drafts and aligns with CodeMender core domain definitions.
- **Alternatives Considered:**
  - *Custom boolean verify return:* Rejected because `cm verify` outputs rich triage states (`DISMISSED`, `VERIFIED`, `OPEN`) that must be communicated clearly to the developer.

### Decision 3: Functional Formatting Modules over OOP Presenter Hierarchy

**Implements:** [REQ-0007](spec.md#req-0007), [REQ-0009](spec.md#req-0009)

- **Choice:** Decouple Markdown comment and summary generation into pure functional modules:
  - `repohost.formatting`: Portable functional helpers (`default_render_summary`, `default_render_verify_reply`, `format_failure_gate_description`, `format_summary_error`, `format_verify_failure_reason`, `format_verify_failure_reply`, `format_patch_comment`, `format_suggestion_block`, `sanitize_markdown_cell`, `finding_tag`, `verify_tag`, `same_lines_note`, and `code_fence`) covering sticky summary tables (`<!-- codemender-summary -->`), verification replies, closed-map failure and cancellation templates across commit statuses, sticky summaries, and verify replies, fallback patch comments, cell state representations, dynamic backtick code fences, and content sanitization (escaping pipe characters `\|`, raw HTML angle brackets, Markdown image syntax, and leading `/` or `@` tokens).
  - Single-layer closed-map templating in `Workflow`: `Workflow` is the sole production caller mapping failure sources (`cm`, `runner`, `timeout`, `transit`) and cancellations once through the closed-map helpers in `repohost.formatting` (which take `source` and `cancelled` directly) before passing safe human-readable strings to the security gate and summary/verify renderers, eliminating two-layer templating and reverse-lookup idempotency sets. `default_render_summary` and `default_render_verify_reply` render the templated `error` or `reason` passed by `Workflow` (sanitized for Markdown safety, with fixed cancellation prose for `CANCELLED`). Meanwhile, `WorkflowFindOutcome.error`, `WorkflowVerifyOutcome.error`, and recorded run error metadata stay unsanitized so `cm-logs/summary.json` enforces [REQ-0012](spec.md#req-0012)'s `4,096`-character cap and `truncated: true` flag truthfully, while CI console logs are neutralized centrally at the formatter boundary ([Decision 8](#decision-8)).
  - `repohost.github.gha_runner` renderer callbacks (`_build_summary_renderer`, `_build_verify_reply_renderer`): Thin GitHub Actions wrappers around `repohost.formatting.default_render_summary` and `default_render_verify_reply` that append validated `[Workflow run logs](...)` links without duplicating formatting logic.
- **Rationale:** Over 450 lines of `gha_runner.py` are pure string manipulation. Converting these into pure functions allows 100% test coverage without mocking containers or API clients. A full OOP `Presenter` class hierarchy is unnecessary overhead (YAGNI) when simple pure functions passed as defaults or callbacks fulfill the requirement.
- **Alternatives Considered:**
  - *Inlining formatting inside `Workflow`:* Violates Single Responsibility Principle and pollutes the orchestrator with HTML/Markdown parsing.
  - *OOP `WorkflowPresenter` abstract base class:* Introduces excessive boilerplate and class hierarchies for simple string generation functions.

### Decision 4: `RepoHost` Adapter Contract, Config Protection & Two-Tier `ArtifactStore` Hydration

**Implements:** [REQ-0003](spec.md#req-0003), [REQ-0009](spec.md#req-0009), [REQ-0010](spec.md#req-0010)

- **Choice:** Standardize host operations via `RepoHost` (`repohost/base.py`), typed models/errors (`repohost/models.py`), `InMemoryRepoHost` (`repohost/testing.py`), lightweight protected CI/CodeMender config path checks (`codemender.vcs.git.is_protected_config_path` / `parse_patch_to_suggestions`), bot-only `<!-- codemender-finding:<id> -->` reconciliation (push-rescan comment pruning or active diff reuse), try-inline-then-fallback two-tier delivery in `RepoHost.post_suggestion()` with collapsible `<details>` patches and overlapping-line warnings ([ADR-0004](../../../../../adr/ADR-0004.md)), and two-tier `verify` SARIF hydration via `ArtifactStore.get_finding_sarif()` (`repohost.store`) falling back to 1-result SARIF 2.1.0 reconstruction from trusted bot comments on `None` or `ArtifactStoreError`.
- **Rationale:** Enables hermetic unit testing without network calls, avoids exhaustive custom diff-safety plumbing since human reviewers remain the arbiter and repository hosts enforce diff-hunk placement directly via try-inline-then-fallback, and keeps delayed `verify` resilient when CI run artifacts expire.

### Decision 5: Domain-Level Launcher Dispatch (Launcher Component Alignment)

**Implements:** [REQ-0002](spec.md#req-0002), [REQ-0003](spec.md#req-0003), [REQ-0004](spec.md#req-0004)

- **Choice:** `Workflow` delegates container dispatch, workspace snapshotting, SARIF splitting, and parallel worker management directly to `Launcher`'s domain methods:
  - Differential scan: `Launcher.find(repo_dir=config.workspace_dir, base_ref=base_sha, diff_workers=config.diff_workers)` returning `FindOutcome`.
  - Parallel remediation: `Launcher.fix(finding_ids=novel_ids, max_workers=config.max_parallel)` yielding `FixOutcome`. When no non-empty diff is produced, `Workflow` delegates exit-`3` classification to `launcher.base.is_clean_no_fix_receipt` (treating exit code `3` as clean `no_fix` only when `receipt.error is None`, while preserving the existing `status == "SUCCESS"` empty/missing patch branch as an explicit compatibility boundary for legacy or custom `Launcher` implementations).
  - On-demand verification: `Launcher.verify(repo_dir=config.workspace_dir, finding_ids=[finding_id], max_workers=1)` yielding `VerifyOutcome`.
- **Rationale:** Aligns with the [Launcher Component Specification](../launcher/spec.md). `Launcher` internally encapsulates archive transit (`ArtifactCache`), worker staging (`tasks/{task_id}/input/manifest.json`), container execution (`run_parallel`), and receipt processing. By relying on high-level `Launcher` methods, `Workflow` eliminates duplicated SARIF parsing, diff extraction, and directory copying logic.
- **Alternatives Considered:**
  - *Invoking low-level `Launcher.run()` or `run_parallel()`:* Rejected for `Workflow` as `Launcher.run()` and legacy `ParallelTask` are deprecated in the [Launcher Component Design](../launcher/design.md).


### Decision 6: Result-Only Severity Labels via CodeMender's Severity Bands

**Implements:** [REQ-0011](spec.md#req-0011)

- **Choice:** `SarifReport.to_findings()` decodes each result's own `properties.security-severity` into `Finding.severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or empty when no valid score exists) using bands that track CodeMender's severity-to-score mapping (currently ≥ 9.0, ≥ 7.0, ≥ 4.0, > 0.0), while `Finding.level` keeps the raw SARIF level. `repohost.formatting` renders only `Finding.severity`, title-cased, and renders `Not reported` when it is empty.
- **Rationale:** SARIF 2.1.0 restricts `level` to `none`, `note`, `warning`, and `error`, so `cm` writes Critical and High findings as `error` and carries the real severity only as a numeric `security-severity` (Critical 9.0, High 7.5, Medium 5.0, Low 2.0) on both the result and its rule. The bands exist to recover CodeMender's own label, so CodeMender's mapping is the source of truth (REQ-0011.2): the current bands are an exact inverse of those scores (and happen to coincide with GitHub Code Scanning's CVSS bands), and they MUST be updated whenever CodeMender changes its scores. `cm` deduplicates rules by vulnerability type and keeps the highest score across results sharing a rule, so the rule-level score MAY belong to a different finding; reading it would turn an unscored finding into a sibling's severity. Comment-based SARIF reconstruction (REQ-0010) still parses the new labels back into `level` (`Critical`/`High` → `error`, `Medium` → `warning`, `Low` → `note`) without changes.
- **Alternatives Considered:**
  - *Displaying the SARIF `level`:* Rejected because `error` reads as a scan failure and cannot distinguish Critical from High.
  - *Falling back to the rule-level score or to `level`:* Rejected because both can misstate a finding's severity; `Not reported` is explicit.
  - *Joining `cm report --format json` by finding ID:* Rejected because it needs a second report artifact on every find path for information the SARIF already carries.

### Decision 7: Unified Artifact Export and Bounded `cm-logs/` Bundle {#decision-7}

**Implements:** [REQ-0012](spec.md#req-0012)

- **Choice:** House artifact and log-bundle packaging in a dedicated `repohost.export` module invoked by one shared export entrypoint on `Workflow`. `Workflow` records each attempted task (`task_id`, `command`, `finding_id`, `fingerprint`) immediately before dispatch and gates both mode outputs (`report.sarif`, `report.md`, and `findings/*.sarif` on `find`; non-blank `fixes/<finding_id>.diff` on attempted `fix-<finding_id>` tasks; `verified/finding-<cache_id>.sarif` on attempted `verify-<cache_id>` tasks, with the verify SARIF cache key resolved once in `repohost.export` via `ArtifactCache.get_receipt`) and `cm-logs/` (`summary.json` and `tasks/<task_id>/{receipt.json,runner.log}`) strictly on those recorded tasks. Packaging copies `receipt.json` as raw bytes while parsing it leniently for `summary.json` (preserving corrupt or mismatched-`task_id` receipts verbatim for debugging while marking them invalid/untrusted rather than attributing status or artifact paths), preserves empty `runner.log` files, trims oversized `runner.log` tails on an interior newline boundary (stripping leading UTF-8 continuation bytes `0x80`–`0xBF` when no interior newline is present via `align_truncated_tail`), rejects symlinked roots and targets without raising, and enforces the `1 MiB` `summary.json` hard cap (`min(1 MiB, total bundle cap)`), `4,096`-character upfront error-string cap (`LOG_BUNDLE_MAX_ERROR_CHARS`), `5 MiB` per-log, `1 MiB` per-receipt, `50 MiB` total uncompressed, and `100`-file bounds. Export reserves `summary.json` upfront (`min(LOG_BUNDLE_MAX_SUMMARY_BYTES, LOG_BUNDLE_MAX_TOTAL_BYTES)` and `1` file slot) and applies a task-priority-first order: failed or missing-receipt tasks first, then `find`, then remaining tasks sorted by `task_id`, writing each task's `receipt.json` followed immediately by its `runner.log`. `summary.json` reports `exported_files` and `exported_bytes` for exported task files under `cm-logs/tasks/` (excluding `summary.json` itself), caps run and task `error` strings once upfront to `4,096` characters (setting `truncated: true` when shortened), and only if serialized output still exceeds the `1 MiB` cap runs a single prioritized task-trim pass keeping failed or missing-receipt entries first and omitting excess lower-priority entries (`task_count`, `omitted_tasks`, `truncated: true`) rather than evicting already-exported diagnostic files from disk.
- **Rationale:**
  - *Dedicated `repohost.export` module:* Keeps file-packaging, budget accounting, and symlink-safe I/O separated from `Workflow` lifecycle orchestration, with callers importing export helpers directly from `repohost.export`.
  - *Invocation-scoped mode artifacts and `cm-logs/`:* Recording each attempted task right before dispatch keeps export independent of `shared/scan-meta.json` (so failed scans still export `find` logs), prevents stale pre-dispatch or cross-task artifacts on a shared `<pr>/<head-sha>` prefix from leaking into reports or `cm-logs/`, and excludes untrusted Zone 2 directories. Two known caveats remain: retrying the same task ID on a shared prefix before it overwrites its output can still read the prior attempt's output until per-run prefixes exist; and export writes only the invocation's own files without deleting or counting pre-existing files under `cm-logs/` (when exporting directly into a repository checkout such as GitLab CI, pre-existing or committed files under `cm-logs/` remain alongside the bundle outside its task-selection, size, and file-count bounds, matching `findings/` and `fixes/`).
  - *Task-priority-first export and hard-capped `summary.json`:* Exporting each failed task's `receipt.json` and `runner.log` together ahead of `find` and passing tasks ensures failure logs needed for triage are never crowded out by passing tasks' receipts under tight file-count or byte caps. Capping run and task `error` strings once upfront to `4,096` characters (full receipts and `runner.log` files sit alongside `summary.json`), excluding `summary.json` from `exported_files` and `exported_bytes`, and reserving `1 MiB` upfront eliminates self-referential byte-size convergence loops and multi-tier error-shrinking ladders while preserving the `1 MiB` summary cap and zero-eviction guarantee via a single prioritized task-trim fallback.
  - *Raw receipts with `task_id` integrity checks:* Copying `receipt.json` as raw bytes preserves unknown additive fields from newer workers and leaves corrupt or mismatched receipts intact for debugging, while marking mismatched-`task_id` receipts invalid/untrusted prevents cross-task metadata from steering status or artifact lookups.
- **Alternatives Considered:**
  - *Adding a `list` primitive to `ArtifactCache` to scan `tasks/`:* Rejected because it widens the storage contract across local and GCS backends, sweeps stale cross-task outputs on shared prefixes, and lets untrusted Zone 2 directory names drive host-side export.
  - *Exporting all `receipt.json` files before any `runner.log` files:* Rejected because under the 100-file or 50 MiB cap, passing tasks' receipts could consume the remaining budget and drop a failing task's `runner.log`.
  - *Evicting already-exported task files from disk when `summary.json` exceeds its reserve:* Rejected because oversized error strings or large task counts in `summary.json` would delete the diagnostic logs operators need.
  - *Re-serializing parsed `ExecutionReceipt` objects when exporting `receipt.json`:* Rejected because strict validation drops unknown additive fields and fails on malformed receipts, erasing the evidence needed to diagnose a worker failure.

### Decision 8: Shared Plain-Text Logging and Package-Scoped `DEBUG` {#decision-8}

**Implements:** [REQ-0013](spec.md#req-0013)

- **Choice:** Share a single plain-text formatter (`CodeMenderFormatter`: UTC ISO-8601 `Z` timestamp, level, logger name, optional `[task_id]`, and message), canonical verbosity controls (`debug`, `info`, `warning`, `error`, default `info`), a handler-level third-party `DEBUG` filter, and stdlib-only single-line error sanitization helpers (`sanitize_log_error`, `log_sanitized_exception`, `extract_error_source`, `format_source_error`) across Layer 1 host CLIs and Layer 2 workers via `codemender.log_format`, propagating verbosity through `RunManifest.log_level` without passing flags to `cm`. Modules acquire loggers via `logging.getLogger(__name__)`. When `debug` is active, only the repository's package logger roots (`codemender`, `launcher`, `repohost`, `artifactstore`) are set to `DEBUG` while the root logger remains at `INFO`, and CodeMender-managed log handlers attach a filter suppressing third-party records below the root logger's level even if a third-party logger explicitly sets its own level to `DEBUG`. `CodeMenderFormatter` neutralizes Layer 1 host CI log lines centrally by default (collapsing newlines and ASCII control characters and neutralizing `::` and `##[` without imposing the short summary length cap, so `DEBUG` tracebacks are not clipped), eliminating repetitive per-call-site `sanitize_log_error()` logger wraps across `launcher`, `Workflow`, `export`, and host runners, while Layer 2 worker handlers (`runner.log` and `cm-runner` stderr) opt out so raw native multi-line `cm` diagnostics (such as `std::`) and line-bounded failure tails remain intact. Explicit `sanitize_log_error()` calls remain only at non-logging boundaries—GitHub Actions stdout workflow annotations (preserving host-authored leading `::error::`/`::warning::`/`::notice::` markers) and `LauncherError` messages (plus inside `log_sanitized_exception()`, whereas synthesized fallback receipt errors use `format_source_error()` to bound single-line text without neutralizing `::`/`##[` inside JSON receipts)—while both `cm-github` (`gha_runner.main()`) and `cm-gitlab` catch unexpected top-level exceptions via `log_sanitized_exception` to log a single-line sanitized `ERROR` record (with a `DEBUG`-only single-line sanitized traceback) and return exit code `1` (with `cm-github` also emitting a sanitized `::error::` annotation and, in preflight mode, `should_run=false`). Source classification uses a single `<source>:` message-prefix convention extracted via `extract_error_source` rather than exception sideband attributes.
- **Rationale:**
  - *Module-scoped `__name__` loggers:* Using `__name__` replaces legacy host-specific logger names (such as `codemender-workflow` and `codemender-orchestrator`), identifies the exact emitting module in CI logs, and follows Python's standard logger hierarchy without extra registration boilerplate.
  - *Package-scoped `DEBUG` with handler-level filtering:* Raising only the repository's package logger roots to `DEBUG` while filtering below-root non-package records at the handler suppresses verbose HTTP and transport logs from third-party libraries (such as `urllib3`, `aiohttp`, `gcsfs`, and `google.auth`) even when a dependency explicitly configures `DEBUG` on its own logger, keeping CI logs readable and avoiding premature `runner.log` truncation.
  - *Centralized formatter-level CI log sanitization:* Neutralizing newlines, control characters, `::`, and `##[` by default in `CodeMenderFormatter` closes every current and future Layer 1 host CI `logger.*` call site across packages without per-call-site wrapping, prevents untrusted exception payloads from forging CI workflow commands or spilling multi-line tracebacks into default logs, keeps `cm-logs/summary.json` decoupled from short log-line summary caps ([Decision 7](#decision-7)), and lets Layer 2 worker `runner.log` / `cm-runner` handlers opt out so raw multi-line build diagnostics, C++/Rust symbols (`std::`), and bounded failure tails remain intact.
- **Alternatives Considered:**
  - *Custom logger hierarchy:* Rejected because every module would have to use a non-standard logger name and it diverges from Python's package layout without adding filtering benefit over package logger roots.
  - *Setting the root logger to `DEBUG`:* Rejected because third-party dependency chatter overwhelms `runner.log` and host `stderr` output during debugging.
  - *Relying solely on root logger level inheritance without a handler filter:* Rejected because any third-party logger that explicitly sets its own level to `DEBUG` bypasses root inheritance and leaks `DEBUG` chatter into host `stderr` and `runner.log`.
  - *Wrapping every `logger.*` call site individually with `sanitize_log_error()`:* Rejected because per-call-site wrapping adds noise across dozens of call sites and easily misses log statements across backends and helpers, whereas enforcing neutralization in `CodeMenderFormatter` covers all configured loggers by construction.

---

## Architecture

### Component & Class Diagram

```mermaid
classDiagram
    direction TB

    namespace repohost_core {
        class RepoHost {
            <<abstract>>
            +get_change_context()* ChangeContext
            +list_existing_comments()* Sequence~Comment~
            +post_suggestion(suggestion)* Comment
            +reply_to_comment(comment_id, body)* Comment
            +upsert_summary(body)* Comment
            +set_security_gate(gate)* None
            +emit_ci_outputs(outputs)* None
            +add_reaction(comment_id, reaction)* None
        }

        class WorkflowConfig
        class TriggerEvent
        class PreflightOutcome

        class Workflow {
            +run_find() WorkflowFindOutcome
            +run_verify(...) WorkflowVerifyOutcome
            +run_preflight(event) PreflightOutcome
            +cancel() None
        }
    }

    namespace artifactstore_core {
        class ArtifactStore {
            <<abstract>>
            +get_finding_sarif(finding_id, change_id)*
        }
    }

    namespace launcher_core {
        class Launcher {
            +find(...) FindOutcome
            +fix(...) Iterator~FixOutcome~
            +verify(...) Iterator~VerifyOutcome~
            +stop() None
        }
    }

    namespace repohost_formatting {
        class SharedFormatting["repohost.formatting"] {
            +default_render_summary(...) str
            +default_render_verify_reply(...) str
            +format_failure_gate_description(...) str
            +format_summary_error(...) str
            +format_verify_failure_reason(...) str
            +format_verify_failure_reply(...) str
        }
    }

    namespace github_specialization {
        class GitHubRunner["repohost.github.gha_runner"] {
            +main(env, argv, host, store, launcher) int
            -_build_summary_renderer(env) Callable
            -_build_verify_reply_renderer(env) Callable
        }

        class cm_github_cli["cm-github (__main__.py)"]
    }

    Workflow --> RepoHost : calls
    Workflow --> Launcher : dispatches tasks to
    Workflow --> ArtifactStore : hydrates SARIF via
    Workflow --> WorkflowConfig : configured by
    Workflow --> TriggerEvent : evaluates
    Workflow --> PreflightOutcome : returns
    Workflow --> SharedFormatting : uses
    GitHubRunner --> Workflow : instantiates & invokes
    GitHubRunner --> SharedFormatting : wraps renderers from
    cm_github_cli --> GitHubRunner : dispatches to
```

### Find & Parallel Fix Sequence Flow

```mermaid
sequenceDiagram
    autonumber
    participant CLI as cm-github (gha_runner)
    participant WF as Workflow
    participant RH as GitHubRepoHost (RepoHost)
    participant L as Launcher (Local / CloudRun)

    CLI->>WF: run_find()
    WF->>RH: get_change_context()
    RH-->>WF: ChangeContext(base_sha, head_sha, change_id)

    opt config.fail_on_findings is True
        WF->>RH: set_security_gate(PENDING)
    end

    WF->>L: find(workspace_dir, base_sha, diff_workers=diff_workers)
    L-->>WF: FindOutcome(finding_ids, sarif_report, scan_meta)

    WF->>RH: upsert_summary(initial_table)

    alt Findings present and config.fix_enabled
        WF->>RH: list_existing_comments()
        RH-->>WF: Sequence of trusted bot comments
        WF->>WF: filter novel finding_ids
        WF->>L: fix(finding_ids=novel_ids, max_workers=max_parallel)
        loop As each FixOutcome is yielded
            L-->>WF: FixOutcome(finding_id, diff, receipt)
            WF->>RH: post_suggestion(suggested_edit)
            WF->>RH: upsert_summary(updated_table)
        end
    end

    opt config.fail_on_findings is True
        WF->>RH: set_security_gate(SUCCESS | FAILURE | ERROR)
    end
    WF-->>CLI: WorkflowFindOutcome(status, findings, gate_state)
```

---

## Security Architecture & Defense in Depth

1. **Strict Hex SHA Validation:** Both `base_sha` and `head_sha` are strictly validated against `^[0-9a-fA-F]{40,64}$`, completely mitigating Git argument injection attacks (e.g. `--upload-pack`).
2. **Bot-Only Deduplication:** Finding deduplication checks author identity to ensure third-party comments containing fingerprint tokens cannot suppress vulnerability remediation.
3. **Protected CI & CodeMender Config Downgrade:** Remediation patches affecting `.github/`, `.gitlab/`, `.gitlab-ci.y(a)ml`, `.codemender/`, `.codemender.y(a)ml`, `codemender.y(a)ml`, or containing Markdown code fences are downgraded to non-committable plain patch comments, while host adapters enforce inline diff-hunk placement via try-inline-then-fallback.
4. **Content Sanitization & Failure Templating:** Markdown output escapes unescaped table delimiter pipes (`\|`) without breaking existing `\|` escapes, idempotently neutralizes leading `/` quick actions and `@` mentions (`&#47;`, `&#64;`), escapes raw HTML angle brackets (`&lt;`, `&gt;`), strips/neutralizes inline, reference, shortcut, and consecutive-`!` Markdown image syntax (`![`, `!![`) in linear time against 0-click image proxy exfiltration, uses dynamic backtick fences longer than embedded diff backtick runs, and validates `^[a-zA-Z0-9_.-]+$` output keys. Failure and cancellation messages on PR/MR review surfaces (commit statuses, sticky summary banners, verify replies) are mapped once in `Workflow` through closed-map templates so raw error strings, stack traces, and `runner.log` excerpts are never echoed on review surfaces, while `CodeMenderFormatter` centrally neutralizes newlines, control characters, `::`, and `##[` across CI log lines and GitHub annotations apply the same neutralization explicitly at stdout emission boundaries.
5. **Three-Zone Credential Isolation ([Security and Trust Zones](../../systems/security-and-trust-zones/design.md)):** Zone 1 host tokens (`$GITHUB_TOKEN`, `$CI_JOB_TOKEN`, GitLab API tokens) remain in Zone 1 (host runner process) and are never passed into `Launcher` methods or placed inside the staged repository workspace. Archive sanitization and Zone 2 WIF credentials are governed exclusively by [Launcher REQ-0002](../launcher/spec.md#req-0002) and [REQ-0008](../launcher/spec.md#req-0008).
