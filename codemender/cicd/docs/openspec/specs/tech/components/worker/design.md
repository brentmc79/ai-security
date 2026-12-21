<!--
sdd_spec_id: docs/openspec/specs/tech/components/worker/spec.md
sdd_level: COMPONENT
sdd_implements:
  - docs/openspec/specs/tech/systems/codemender-runner/spec.md
  - docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md
  - docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md
sdd_extends: docs/openspec/specs/tech/components/runner-container-packaging/spec.md
-->

# Worker Component Design: Unified Sandbox Container Worker (`launcher.worker` / `cm-worker`)

## Context

CodeMender executes untrusted target repository code, build systems, and exploit
verification harnesses inside sandboxed containers, either locally on a CI runner
VM via Docker + gVisor (`runsc`) or remotely on Google Cloud Run Jobs. Earlier
iterations maintained divergent container entrypoints and ad-hoc transit helpers
across local Docker bind mounts and Cloud Run GCS scripts, risking behavioral
drift, UID/GID permission collisions on bind-mounted host repositories, and
duplicated manifest/receipt handling.

Governed by [Worker Component Specification](spec.md),
[Runner Container Packaging](../runner-container-packaging/spec.md),
the [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
(Decision 2 and Runtime Contracts),
[ADR-0005](../../../../../adr/ADR-0005.md),
the [Distributed Execution and Transit System Design](../../systems/distributed-execution-and-transit/design.md),
the [Security and Trust Zones System Design](../../systems/security-and-trust-zones/design.md),
[ADR-0003](../../../../../adr/ADR-0003.md),
[ADR-0002](../../../../../adr/ADR-0002.md),
and the [Launcher Component Specification](../launcher/spec.md) ([Design](../launcher/design.md)),
this design specifies `launcher.worker.Worker` and its console script entrypoint
`cm-worker = "launcher.worker:main"` in `packages/launcher`. `Worker` acts as
the inside-container server counterpart to the host-side `Launcher` client,
communicating exclusively through `ArtifactCache` ([ArtifactCache](../artifact-cache/spec.md):
`launcher.cache.ArtifactCache`, `open_artifact_cache`, and
`launcher.cache.errors.ArtifactCacheError`).

## Goals / Non-Goals

### Goals

- Provide a single, runtime-agnostic inside-container worker (`Worker` /
  `cm-worker`) that executes identically under `LocalDockerLauncher`
  (`file:///cache`) and `CloudRunLauncher` (`gs://<bucket>/<prefix>`).
- Co-locate `Worker` (`launcher.worker`) with `Launcher` and `ArtifactCache`
  (`launcher.cache`) inside `packages/launcher` in a clean hub-and-spoke
  dependency hierarchy (`Launcher --> ArtifactCache <-- Worker`), where
  `launcher.cache` owns the shared wire models (`RunManifest`,
  `ExecutionReceipt`) and typed protocol methods so neither
  `Launcher` nor `Worker` imports the other.
- Enforce strict security isolation: zero `packages/repohost` imports,
  safe Git bundle rehydration into container-private ephemeral scratch disk
  (`/tmp/work`), and clean preemption handling on `SIGTERM` (`143`) and `SIGINT`
  (`130`).
- Preserve the Two-Way Door lazy-import invariant so `cm-worker` with a
  `file://` cache URI never imports `gcsfs` or `google.cloud`.

### Non-Goals

- Implementing host-side container/job dispatch (`LocalDockerLauncher` and
  `CloudRunLauncher` are governed by the [Launcher Component Specification](../launcher/spec.md)).
- Implementing `ArtifactCache` storage drivers (`LocalArtifactCache` and
  `GcsArtifactCache` are governed by [ArtifactCache](../artifact-cache/spec.md)).
- Maintaining separate standalone bootstrapper scripts outside
  `packages/launcher`.
- Interacting with GitHub or GitLab PR/MR APIs (`packages/repohost` is never
  installed or imported inside the sandbox container).

## Decisions

### Decision 1: Co-Locate `Worker` (`cm-worker`) in `packages/launcher` With Acyclic `Launcher --> ArtifactCache <-- Worker` Dependencies

**Implements:** [REQ-0001](spec.md#req-0001), [REQ-0002](spec.md#req-0002)

- **Choice**: Implement `Worker` and the `cm-worker` CLI entrypoint
  (`cm-worker = "launcher.worker:main"`) inside
  `packages/launcher/src/launcher/worker.py`, while placing the shared wire
  models (`RunManifest`, `ExecutionReceipt`) and typed protocol
  methods in `launcher.cache` ([ArtifactCache](../artifact-cache/spec.md)).
- **Rationale**:
  1. `Launcher` (host-side client) and `Worker` (inside-container server)
     implement the two halves of the same container execution protocol over
     `ArtifactCache`. Having both depend downward on `launcher.cache`
     (`Launcher --> ArtifactCache <-- Worker`) prevents the host-side `Launcher`
     from having to import the inside-container `launcher.worker` module while
     keeping client, server, and protocol verified together in one package.
  2. `docker/runner.Dockerfile`
     ([Runner Container Packaging](../runner-container-packaging/spec.md)) installs
     `packages/codemender` and `packages/launcher[cloudrun]` into
     `/opt/codemender/venv` with `ENTRYPOINT ["cm-worker"]`, while omitting
     `packages/repohost`. The same worker container image speaks the
     file/object-based `ArtifactCache` protocol everywhere (local Docker/gVisor,
     Cloud Run Jobs, and GKE), while standalone local runs outside of a CI/CD
     pipeline can still invoke `cm-runner` directly on the same image by
     overriding the entrypoint (`docker run --entrypoint cm-runner`).
- **Alternatives Considered**:
  - *Standalone script outside `packages/launcher`*: Duplicates manifest,
    receipt, and storage code and cannot share typed dataclasses with
    `Launcher`.
  - *Placing `RunManifest` and `ExecutionReceipt` only in `launcher.worker`*:
    Forces the host-side `Launcher` client to import the inside-container server
    module (`from launcher.worker import ...`), inverting the peer boundary.
  - *Placing `Worker` inside `packages/codemender`*: Violates
    [ADR-0005](../../../../../adr/ADR-0005.md)
    by coupling the dependency-free inner `cm-runner` package to `ArtifactCache`
    and optional cloud storage dependencies.

### Decision 2: Pure `ArtifactCache` Protocol DI & Two-Way Door Lazy Cloud Imports

**Implements:** [REQ-0001](spec.md#req-0001), [REQ-0002](spec.md#req-0002), [REQ-0003](spec.md#req-0003), [REQ-0006](spec.md#req-0006)

- **Choice**: `Worker.__init__` accepts an `ArtifactCache` instance and an
  optional `CmAdapter` (`Worker(cache, work_dir=Path("/tmp/work"), adapter=None)`)
  rather than raw `fsspec` filesystems or ad-hoc cloud SDK clients, and
  `cm-worker` resolves `--cache-uri` via
  `launcher.cache.open_artifact_cache(uri)`.
- **Rationale & Boundary Between `fsspec`, `ArtifactCache`, and `Worker`**:
  1. **`fsspec` (Storage Transport Layer):** Handles scheme-specific byte I/O
     (`file://` for local Docker/gVisor, `gs://` via `gcsfs` for Cloud Run/GKE,
     and extensible to `s3://` or `az://`).
  2. **`ArtifactCache` ([ArtifactCache](../artifact-cache/spec.md) - Typed `vcs-cloudrun-comms`
     Protocol & Security Seam over `fsspec`):** Scopes all reads and writes to
     the commit/run `--cache-uri` root prefix; enforces path-traversal (`..`),
     absolute-path, and symlink-escape confinement inside `<cache_root>`;
     provides atomic local file replacement and uncached GCS listing visibility
     (`use_listings_cache=False` with built-in transient HTTP retry handling); translates low-level `fsspec`/`gcsfs`
     errors into typed `ArtifactCacheError` domain exceptions; and exposes the
     typed `vcs-cloudrun-comms` protocol models (`RunManifest`,
     `ExecutionReceipt`) and domain methods (`get_manifest` /
     `put_manifest`, `get_repo_archive` / `put_repo_archive`,
     `get_finding` / `put_finding`, `get_task_output` /
     `put_task_output`, `get_receipt` / `put_receipt`) built on top of the
     low-level `get_*` / `put_*` primitives.
  3. **`Worker` ([Worker](spec.md) - Container Execution & Protocol Server):** Owns
     the 4-step inside-container execution lifecycle: cleaning and initializing
     `/tmp/work/{repo,inputs,out}`, reading `RunManifest` via `ArtifactCache`,
     rehydrating `shared/repo.bundle` into `/tmp/work/repo` via `git clone`,
     POSIX mode restoration, and detached `HEAD` checkout, calling
     `codemender.runner.__main__.dispatch_with_result` (which delegates to
     `init.run_with_result`, `find_diff.run_with_result`,
     `fix.run_with_result`, and `verify.run_with_result` returning
     `DispatchResult`) in-process using `CmAdapter`
     with `logging.FileHandler` log capture and stream isolation, trapping
     `SIGTERM`/`SIGINT` preemption signals, and publishing `ExecutionReceipt`
     (with canonical `<source>: <summary>` error tags on all non-clean
     failures), `runner.log`, and output artifacts with fallback `stderr` log
     spill.
  4. **Two-Way Door Lazy Cloud Imports:** Because `open_artifact_cache(uri)`
     lazily imports `GcsArtifactCache` (`gcsfs` and `google.cloud`) only when
     `uri.startswith("gs://")`, local Docker/gVisor runs (`file:///cache`) and
     hermetic unit tests execute with zero `gcsfs` or `google.cloud` imports.

### Decision 3: Scratch Rehydration (`/tmp/work`) & Git Bundle Mechanics

**Implements:** [REQ-0003](spec.md#req-0003), [REQ-0004](spec.md#req-0004)

- **Choice**: Clean and initialize `/tmp/work/{repo,inputs,out}` at the very
  start of `Worker.run_task(task_id)` (before Step 1 reads `manifest.json`),
  rehydrate `shared/repo.bundle` into `/tmp/work/repo` via `git clone`, keep
  `/tmp/work/inputs` and `/tmp/work/out` strictly outside `/tmp/work/repo`, and
  check out `HEAD` in detached mode.
- **Rationale**:
  1. Initializing `/tmp/work/out` and `/tmp/work/out/runner.log` before Step 1
     reads `manifest.json` guarantees that even a Step 1 manifest lookup or
     validation error can write to `/tmp/work/out/runner.log` and upload it
     cleanly without hitting `FileNotFoundError` or uploading stale files from a
     prior run.
  2. Keeping `/tmp/work/inputs` and `/tmp/work/out` strictly outside
     `/tmp/work/repo` preserves the clean working tree invariant mandated by
     [Fix](../fix/spec.md) (`REQ-0003`) and
     [Verify](../verify/spec.md) (`REQ-0003`), which abort with exit code
     `3` if `git status --porcelain` detects any untracked files inside `--repo`
     outside `.cm_project` and `.exploit/`.
  3. Cloning `shared/repo.bundle` into `/tmp/work/repo` inside each container
     eliminates host-side `shutil.copytree` overhead during parallel
     `fix`/`verify` fan-out and prevents UID/GID permission mismatches between
     the host CI user and the gVisor container user.
  4. Cloning via scrubbed Git subprocesses validates packfile integrity,
     creates a clean `.git/config` with inactive hooks, preserves executable
     modes (`0o755`), and places bounded Git history at `/tmp/work/repo/.git`
     ([Find-Diff `REQ-0002`](../find-diff/spec.md#req-0002)).

### Decision 4: Direct In-Process `codemender.runner.__main__.dispatch_with_result` Execution, Source-Prefixed Receipt Classification, Stream Isolation & Preemption Receipt Flush

**Implements:** [REQ-0005](spec.md#req-0005), [REQ-0006](spec.md#req-0006), [REQ-0007](spec.md#req-0007)

- **Choice**: Invoke `codemender.runner.__main__.dispatch_with_result` (which
  delegates to `init.run_with_result`, `find_diff.run_with_result`,
  `fix.run_with_result`, and `verify.run_with_result` in
  `codemender.runner.commands`, returning frozen
  `DispatchResult(exit_code, error)`) directly in-process using `CmAdapter`
  (caching the resolved adapter on `self.adapter` rather than spawning a
  redundant `cm-runner` Python subprocess), normalize and publish canonical
  single-line `<source>: <summary>` error tags (`cm`, `runner`, `timeout`,
  `transit`) via `codemender.log_format.format_source_error` on all non-clean
  failures (leaving `receipt.error = None` on exit `3` exclusively when
  `command == "fix"` and `DispatchResult.error is None`), attach a
  `logging.FileHandler` for `/tmp/work/out/runner.log` on the root logger, use a
  discard `EventEmitter(stream=io.StringIO())` for artifact-producing commands
  (`find-diff`, `fix`, `verify`; `emitter=None` for `init`) while emitting zero
  bytes to `cm-worker`'s own `sys.stdout`, and trap `SIGTERM` (`143`) and
  `SIGINT` (`130`) via an internal preemption exception to unwind execution and
  flush a `runner:`-tagged failure `ExecutionReceipt` before exit. Both
  `sys.stderr` and the `runner.log` `FileHandler` are configured via
  `codemender.log_format.configure_handler` with the shared plain-text formatter
  carrying `task_id` and `PackageScopedDebugFilter`
  ([RepoHost REQ-0013](../repohost/spec.md#req-0013)). `RunManifest`
  deserialization rejects non-canonical `log_level` values at the wire layer
  with `ArtifactIntegrityError` (exit `2`, tagged `transit:`) before execution
  starts. `Worker` then resolves `manifest.log_level` via
  `codemender.log_format.apply_log_level`'s fixed allowlist (without
  `getattr(logging, ...)`, whose `critical` to `error` clamp and `info` fallback
  remain strictly as defense-in-depth when the helper is called directly) with
  package-scoped `DEBUG` (keeping the root logger at `INFO`), then restores the
  prior logger levels on exit; this takes effect when `docker/runner.Dockerfile`
  is rebuilt.
- **Rationale**:
  1. Both `packages/launcher` and `packages/codemender` are installed in the same
     Python virtual environment inside the sandbox container. Calling
     `codemender.runner.__main__.dispatch_with_result` (which constructs
     `InitConfig`, `FindDiffConfig`, `FixConfig`, and `VerifyConfig` and calls
     `init.run_with_result`, `find_diff.run_with_result`,
     `fix.run_with_result`, and `verify.run_with_result`) shares command
     dispatch logic with the CLI and preserves coarse CLI exit codes
     (`0`/`2`/`3`) while returning a structured `DispatchResult` so `Worker`
     can distinguish clean `fix` `no_fix` (`exit_code=3, error=None`) from
     classified `cm:`, `timeout:`, and `runner:` failures without parsing raw
     logs or spawning a redundant Python subprocess.
  2. Splitting staging and publication exception handling by exception origin
     ensures `ArtifactCacheError` subclasses (`ArtifactNotFoundError`,
     `ArtifactIntegrityError`, `InvalidCacheKeyError` on exit `2`;
     `CacheConfigurationError`, `CachePermissionError`, `CacheTransientError`,
     and Step 4 upload failures on exit `3`) are tagged `transit:`, whereas
     local validation errors (`ValidationError`, `ValueError`,
     `tarfile.TarError`), missing `cm` (`FileNotFoundError`), local `OSError`,
     preemption signals, and fail-closed non-`fix` fallbacks are tagged
     `runner:`. Normalizing every non-clean `receipt.error` through
     `format_source_error` guarantees single-line, length-bounded summaries
     without raw `cm` `stdout`/`stderr`.
  3. When `SIGTERM` or `SIGINT` raises the internal preemption exception on the main thread, Python unwinds the
     call stack through `CmAdapter.run`, whose `subprocess.run` context
     automatically kills (`process.kill()`) and reaps (`process.wait()`) any
     active child `cm` binary process without needing custom process-group
     locks or `os.killpg` escalation in `Worker`.
  4. Per [ADR-0002](../../../../../adr/ADR-0002.md),
     [Find-Diff](../find-diff/spec.md) (`REQ-0005`),
     [Fix](../fix/spec.md) (`REQ-0005`), and
     [Verify](../verify/spec.md) (`REQ-0006`), `find-diff`, `fix`, and
     `verify` write their primary payloads (full SARIF JSON or raw binary
     `git diff --binary HEAD` bytes) to `emitter.stream` even when
     `out=Path("/tmp/work/out")` is passed, while auto-`init` (`emitter=None`)
     and command diagnostics go through Python `logging`. Calling
     `dispatch_with_result` with `emitter=None` uses
     `EventEmitter(stream=io.StringIO())` for artifact-producing commands to
     discard duplicate `stdout` payloads while the `logging.FileHandler`
     captures all `codemender` log records into `/tmp/work/out/runner.log`
     alongside `sys.stderr`.
  5. Flushing `receipt.json` and `runner.log` to `ArtifactCache` when
     the preemption exception is caught (with a `sys.stderr` fallback log spill if
     cache upload fails) ensures the outer `Launcher` always observes a
     deterministic failure receipt and diagnostic log.

## Architecture & Execution Flow

### Component Class Diagram

```mermaid
classDiagram
    direction TB

    namespace launcher_cache {
        class ArtifactCache {
            <<abstract>>
            +get_manifest(task_id: str) RunManifest
            +put_manifest(task_id: str, manifest: RunManifest) None
            +get_repo_archive(dest: Path) Path
            +put_repo_archive(src: Path) None
            +get_finding(finding_key: str, dest: Path) Path
            +put_finding(finding_id: str, src: Path) str
            +get_task_output(task_id: str, filename: str, dest: Path) Path
            +put_task_output(task_id: str, filename: str, src: Path) str
            +get_receipt(task_id: str) ExecutionReceipt
            +put_receipt(task_id: str, receipt: ExecutionReceipt) None
            +get_json(key: str) dict
            +put_json(key: str, data: dict) None
            +get_file(key: str, dest: Path) Path
            +put_file(key: str, src: Path) None
        }
        class LocalArtifactCache
        class GcsArtifactCache

        class RunManifest {
            +command: str
            +task_id: str
            +base_ref: str | None
            +finding_key: str | None
            +diff_workers: int | None
            +log_level: str | None
            +extra_args: tuple[str, ...]
            +from_dict(data: Mapping)$ RunManifest
            +to_dict() dict
        }

        class ExecutionReceipt {
            +status: str
            +exit_code: int
            +command: str
            +task_id: str
            +started_at: str
            +completed_at: str
            +duration_seconds: float
            +finding_count: int
            +artifacts: dict[str, str]
            +error: str | None
            +from_dict(data: Mapping)$ ExecutionReceipt
            +to_dict() dict
        }
    }

    namespace launcher_worker {
        class Worker {
            +cache: ArtifactCache
            +work_dir: Path
            +adapter: CmAdapter | None
            +run_task(task_id: str) int
        }
    }

    namespace codemender {
        class DispatchResult {
            +exit_code: int
            +error: str | None
        }
        class runner_commands["codemender.runner.__main__.dispatch_with_result -> commands"] {
            +dispatch_with_result() DispatchResult
            +init.run_with_result() DispatchResult
            +find_diff.run_with_result() DispatchResult
            +fix.run_with_result() DispatchResult
            +verify.run_with_result() DispatchResult
        }
        class CmAdapter
    }

    ArtifactCache <|-- LocalArtifactCache
    ArtifactCache <|-- GcsArtifactCache
    ArtifactCache ..> RunManifest : owns wire schema
    ArtifactCache ..> ExecutionReceipt : owns wire schema
    Worker --> ArtifactCache : calls typed protocol methods
    Worker --> runner_commands : calls dispatch_with_result() in-process
    runner_commands ..> DispatchResult : returns
    Worker --> CmAdapter : locates & caches or injects
    runner_commands --> CmAdapter : invokes cm binary
```

### Sequence Diagram (`Launcher` <-> `ArtifactCache` <-> `Worker` <-> `codemender` <-> `cm`)

```mermaid
sequenceDiagram
    autonumber
    participant L as Launcher Client<br/>(LocalDocker / CloudRun)
    participant C as ArtifactCache<br/>(file:// or gs://)
    participant W as Worker Server<br/>(cm-worker / Worker.run_task)
    participant R as codemender.runner.__main__.dispatch_with_result<br/>(init / find_diff / fix / verify)
    participant CM as CmAdapter -> cm Binary<br/>(Inside Sandbox)

    L->>C: put_repo_archive(...) & put_finding(...)
    L->>C: put_manifest(task_id, RunManifest)
    L->>W: Spawn container (ENTRYPOINT ["cm-worker"])<br/>--cache-uri <URI> --task-id <task_id>

    Note over W,C: Step 1: Clean/Create /tmp/work/{repo,inputs,out} & Read RunManifest
    W->>W: Clean /tmp/work & mkdir repo/, inputs/, out/ (init runner.log)
    W->>C: open_artifact_cache(uri) & get_manifest(task_id)
    C-->>W: RunManifest

    Note over W,C: Step 2: Materialize Ephemeral Scratch (/tmp/work)
    W->>C: get_repo_archive("/tmp/work/inputs/repo.bundle")
    W->>W: git clone repo.bundle /tmp/work/repo && git checkout --detach HEAD
    W->>W: git config safe.directory
    opt command in ("fix", "verify")
        W->>C: get_finding(manifest.finding_key, "/tmp/work/inputs/<stem>.sarif")
    end

    Note over W,CM: Step 3: Execute dispatch_with_result() In-Process (Stream-Isolated)
    W->>R: Attach FileHandler(runner.log) & call dispatch_with_result(command, adapter, ...)
    R->>CM: Invoke cm via CmAdapter
    CM-->>R: Exit code + SARIF / Diff artifacts written to /tmp/work/out
    R-->>W: DispatchResult(exit_code, error) + logs -> sys.stderr & runner.log

    Note over W,C: Step 4: Publish Raw-Byte Artifacts & Source-Tagged ExecutionReceipt
    W->>C: put_task_output(task_id, "runner.log", ...)
    W->>C: put_task_output(task_id, "<artifact>", ...)
    W->>C: put_receipt(task_id, ExecutionReceipt)
    W->>W: Clean /tmp/work scratch directory
    W-->>L: Exit with mapped code (0, 2, 3, 130, 143)
    L->>C: get_receipt(task_id) & get_task_output(task_id, ...)
```

### Realization of the 5-Phase `vcs-cloudrun-comms` Protocol & Proposal Supersessions

Together, `Launcher`, `ArtifactCache`, and `Worker` realize the 5-phase
communication architecture established in the
[Distributed Execution and Transit System Specification](../../systems/distributed-execution-and-transit/spec.md)
and the
[Launcher Component Specification](../launcher/spec.md),
as refined in
the [CodeMender Runner System Design](../../systems/codemender-runner/design.md)
Runtime Contracts:

1. **`Launcher` Owns Host-Side Phases 1, 2, & 5 (Staging, Dispatch, and
   Retrieval):** `Launcher` resolves the multi-tenant, commit-scoped cache root
   URI in Cloud Run
   (`gs://<bucket>/<owner>/<repo>/[prs/<pr_number>|branches/<sanitized_branch>]/<commit_sha>/`)
   or `file:///cache` in local Docker/gVisor, stages `shared/repo.bundle` and
   `tasks/<task_id>/input/manifest.json` via `ArtifactCache` (Phase 1),
   dispatches the container with `--cache-uri <URI> --task-id <task_id>` passed
   to `cm-worker` (Phase 2), and reads back `ExecutionReceipt` and output
   artifacts upon completion (Phase 5).
2. **`ArtifactCache` Owns the Typed Protocol & Relative Key Layout
   ([ArtifactCache](../artifact-cache/spec.md)):** Encapsulates the relative cache paths
   (`shared/repo.bundle`, `findings/<id>.sarif`,
   `tasks/<task_id>/input/manifest.json`, and
   `tasks/<task_id>/output/{receipt.json, runner.log, ...}`) and wire schemas
   (`RunManifest`, `ExecutionReceipt`) on top of `fsspec`.
3. **`Worker` Owns Inside-Container Phases 3 & 4 (Workspace Ingestion, Local
   Execution, and Output/Receipt Persistence):** `Worker` consumes
   `ArtifactCache`'s typed protocol methods within `--cache-uri`, keeping
   `Worker` 100% agnostic of `<owner>/<repo>`, PR numbers, branch sanitization
   (`sanitize_branch_name`), or bucket prefixes across GitHub Actions
   ([GitHub](../github/spec.md)), GitLab CI
   ([GitLab](../gitlab/spec.md)), and future [RepoHost](../repohost/spec.md) integrations.
4. **Supersession of Draft Proposal Paths & Legacy Bootstrapper Mechanics:**
   - **Unified Per-Task Key Layout (`vcs-cloudrun-comms`):** The earlier draft
     paths (`shared/manifest.json` and `find-diff/output/findings.json`) are
     superseded by the conflict-free per-task layout
     (`tasks/<task_id>/input/manifest.json` and
     `tasks/<task_id>/output/report.sarif`).
   - **Consolidation of `cloudrun-job-bootstrapper`:** The earlier draft
     bootstrapper proposal (`cloud-run-jobs/entrypoint.py`, `/workspace` paths,
     `version` subcommand, dual `findings.json` staging, and 4-tier
     `gcloud`/`gsutil` CLI fallbacks) is superseded by `launcher.worker`
     (`cm-worker`), `/tmp/work/{repo,inputs,out}`, and `ArtifactCache` over
     `fsspec`.
   - **Verification Output Extension ([CodeMender Runner System Design](../../systems/codemender-runner/design.md)):** Per
     [Verify](../verify/spec.md) (`REQ-0006`), `cm-runner verify` writes
     `<finding-stem>.sarif` (e.g.,
     `tasks/verify-finding-001/output/finding-001.sarif` mapped to
     `receipt.artifacts["sarif"]`), matching the Runtime Contracts directory tree
     in the [CodeMender Runner System Design](../../systems/codemender-runner/design.md).

## Data Models & JSON Schemas

**Implements:** [REQ-0003](spec.md#req-0003), [REQ-0006](spec.md#req-0006)

`Worker` consumes `RunManifest` (`tasks/<task_id>/input/manifest.json`) in Step 1 and publishes `ExecutionReceipt` (`tasks/<task_id>/output/receipt.json`) in Step 4 using the shared frozen wire models exported by `launcher.cache.models`. To maintain a single source of truth without schema drift, the canonical field definitions and validation invariants are specified in the [ArtifactCache Component Specification (`REQ-0006`)](../artifact-cache/spec.md#req-0006) and [ArtifactCache Component Design - Section 5.1 (`RunManifest`)](../artifact-cache/design.md#51-runmanifest-taskstask_idinputmanifestjson) and [Section 5.2 (`ExecutionReceipt`)](../artifact-cache/design.md#52-executionreceipt-taskstask_idoutputreceiptjson).

## Error & Exit-Code Mapping Table

**Implements:** [REQ-0001](spec.md#req-0001), [REQ-0003](spec.md#req-0003), [REQ-0004](spec.md#req-0004), [REQ-0006](spec.md#req-0006), [REQ-0007](spec.md#req-0007)

In compliance with
[ADR-0002](../../../../../adr/ADR-0002.md),
the [Distributed Execution and Transit System Specification](../../systems/distributed-execution-and-transit/spec.md#req-0004),
and [ArtifactCache](../artifact-cache/spec.md) (`launcher.cache.errors.ArtifactCacheError`),
`Worker.run_task` and `cm-worker` map all outcomes to five deterministic exit
codes:

| Exit Code | Constant / Signal | Receipt `status` | Receipt `error` (`<source>: <summary>`) | Triggering Conditions & `ArtifactCacheError` Mapping |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `exit_codes.OK` | `"SUCCESS"` | `None` | `codemender` command completed with exit code `0` (regardless of whether `finding_count` is `0` or `> 0`) and required output artifacts were published to `ArtifactCache`. |
| `2` | `exit_codes.USAGE` | `"FAILURE"` (or no receipt if CLI flags are missing/invalid) | `transit: ...` or `runner: ...` (single-line) | **CLI flags (no receipt):** `--cache-uri`, `--task-id`, or `--work-dir` missing/invalid, including unschemed `--cache-uri` strings rejected by `open_artifact_cache`. **`transit:`:** `ArtifactNotFoundError`, `ArtifactIntegrityError`, or `InvalidCacheKeyError` when reading `tasks/<task_id>/input/manifest.json`, `shared/repo.bundle`, or `finding_key` in Steps 1–2. **`runner:`:** local `ValidationError`, `ValueError`, or `tarfile.TarError` (including `git clone` failure on a corrupted bundle), or `codemender` returning exit code `2` (propagating `DispatchResult.error` or falling back to `runner:`). |
| `3` | `exit_codes.FAILED` | `"FAILURE"` | `None` (clean `fix` `no_fix` only) or `cm:` / `timeout:` / `runner:` / `transit:` (single-line) | **Clean `fix` `no_fix` (`error = None`):** `command == "fix"` completed with `DispatchResult(3, None)` and Step 4 upload succeeded. **Classified command failure (`cm:` / `timeout:` / `runner:`):** `DispatchResult.error` propagated from `dispatch_with_result()` (including auto-`init` failures and contradictory `fix` `FIXED`-with-empty-diff `cm:` failures), or fail-closed `runner:` when a non-`fix` command omits `error` or returns an unexpected non-zero exit code (`!= 2` and `!= 3`). **`transit:`:** `CacheConfigurationError`, `CachePermissionError`, `CacheTransientError`, or other `ArtifactCacheError` when opening `--cache-uri`, staging inputs, or uploading Step 4 outputs. **`runner:`:** `cm` binary not found (`FileNotFoundError`) or non-cache `OSError` during staging, execution, or Step 4 output publication. |
| `130` | `EXIT_SIGINT` (`SIGINT`, `128 + 2`) | `"FAILURE"` | `runner: ...` (single-line) | Worker received `SIGINT`; active task interrupted and preemption receipt flushed. |
| `143` | `EXIT_SIGTERM` (`SIGTERM`, `128 + 15`) | `"FAILURE"` | `runner: ...` (single-line) | Worker received `SIGTERM` (e.g., Cloud Run Job task timeout/preemption or `docker stop`); active task interrupted and preemption receipt flushed. |

## Security, Signal Handling & Failure-Spill Details

### Git Bundle Rehydration Mechanics

**Implements:** [REQ-0004](spec.md#req-0004)

In Step 2, `Worker` stages `shared/repo.bundle` to `/tmp/work/inputs/repo.bundle`
and materializes the target repository into `/tmp/work/repo` by running `git clone`:
1. **Object Validation & Isolation:** Rehydrating via `git clone` verifies the Git packfile
   integrity and ref tips natively. Because bundles contain only Git objects, no host
   `.git/config`, hooks, or untracked sensitive files are transferred.
2. **Clean Configuration & Inactive Hooks:** Git initializes a pristine local `.git/config`
   and default inactive sample hooks in `/tmp/work/repo/.git/hooks`.
3. **Detached HEAD Checkout:** `Worker` executes `git checkout --detach HEAD` so the
   repository working tree is on the candidate commit with a clean git index.
4. **POSIX Permission Preservation:** Git restores permissions from commit tree objects
   (including `0o755` executable bits for scripts).

### Preemption Signal Handling & Child `cm` Cleanup

**Implements:** [REQ-0007](spec.md#req-0007)

When `Worker.run_task(task_id)` executes on the main thread, it registers handlers for
`signal.SIGTERM` and `signal.SIGINT` (skipping registration when invoked from a
non-main thread and restoring previous signal handlers in a `finally` block when
`run_task` returns):
- On `SIGTERM` (`exit_code = 143`) or `SIGINT` (`exit_code = 130`), the signal
  handler raises an internal preemption exception carrying the mapped exit code.
- As the preemption exception unwinds the call stack through `CmAdapter.run`,
  `subprocess.run`'s built-in exception handler automatically kills and reaps any
  active child `cm` process.
- The command-staging helper catches the preemption exception, appends the signal
  notice to `runner.log`, and returns `(command_name, exit_code, format_source_error("runner", str(sig_exc)))` so
  the result-publication helper uploads `tasks/<task_id>/output/runner.log` and
  `tasks/<task_id>/output/receipt.json` (`status="FAILURE"`, `exit_code=143` or
  `130`, single-line `runner:`-prefixed `error`) to `ArtifactCache` before returning `exit_code`.

### Fallback `stderr` Log Spill

**Implements:** [REQ-0006](spec.md#req-0006)

If a task finishes with `exit_code != 0` (including preemption `130`/`143`) and
uploading `runner.log` or `receipt.json` to `ArtifactCache` raises
`CacheConfigurationError`, `CachePermissionError`, `CacheTransientError`, or any
`ArtifactCacheError` / `OSError` (for example, due to transient network loss or
revoked credentials during preemption), `Worker` writes the captured
`runner.log` content directly to `sys.stderr`:

```text
=== [FALLBACK LOG SPILL: ArtifactCache sync failed (<reason>)] ===
<contents of /tmp/work/out/runner.log>
=== [END FALLBACK LOG SPILL] ===
```

This guarantees that operators inspecting container `stderr` streams in Cloud
Logging or CI job logs always see the underlying `codemender` failure output.

## Verification Strategy (`packages/launcher/src/launcher/test_worker.py`)

Compliance with [Worker Component Specification](spec.md) and this design is verified via hermetic
co-located unit tests in `packages/launcher/src/launcher/test_worker.py` (alongside
`packages/launcher/src/launcher/cache/{test_archive,test_models}.py`)
executed by `make test`:

1. **CLI & Argument Validation Tests:**
   - Test `WorkerConfig`, `WorkerConfig.from_cli()`, and `main()` with valid flags,
     missing `--cache-uri` / `--task-id`, and path-traversal `--task-id ../bad`
     (asserting exit code `2` and empty `stdout`).
2. **Package Boundary & Lazy-Import Tests:**
   - Block `repohost`, `gcsfs`, and `google.cloud` in `sys.modules`
     (`sys.modules["repohost"] = None`, `sys.modules["gcsfs"] = None`, and
     `sys.modules["google.cloud"] = None`) during task execution to verify
     runtime package isolation and Two-Way Door lazy-import compliance.
3. **`RunManifest`, `ExecutionReceipt` & `ArtifactCacheError` Mapping Tests:**
   - Test `from_dict` / `to_dict` and `from_json` / `to_json` round-trips and
     validation failures (missing `base_ref` for `find-diff`, missing or unsafe
     `finding_key` for `fix`/`verify`, unknown command) producing exit code `2`
     and failure receipts.
   - Verify that `ArtifactNotFoundError`, `ArtifactIntegrityError`, and
     `InvalidCacheKeyError` during input staging map to exit code `2` with
     `transit:`-prefixed `receipt.error`, local `ValidationError`/`ValueError`/
     `TarError` map to exit code `2` with `runner:`-prefixed `receipt.error`,
     `CacheConfigurationError`, `CachePermissionError`, and
     `CacheTransientError` (during staging or Step 4 upload) map to exit code
     `3` with `transit:`-prefixed `receipt.error`, and missing `cm` or local
     `OSError` map to exit code `3` with `runner:`-prefixed `receipt.error`.
4. **Git Bundle Rehydration, Corrupt-Bundle Rejection & Permission Preservation Tests:**
   - Stage missing or corrupted `shared/repo.bundle` payloads in `ArtifactCache`
     and assert `Worker` rejects `git clone` failure cleanly and records a
     failure receipt with exit code `2` (`transit:` for missing bundle,
     `runner:` for corrupt bundle).
   - Verify `0o755` executable mode preservation and detached `HEAD` checkout
     upon `git clone` from `shared/repo.bundle`.
5. **End-to-End 4-Step Task Execution & Error Classification Tests (`find-diff`, `fix`, `verify`):**
   - Using `LocalArtifactCache(self.cache_dir)`, an injected
     `CmAdapter`, and mocked
     `codemender.runner.commands.{init,find_diff,fix,verify}.run_with_result`
     handlers returning `DispatchResult`, verify that `Worker.run_task` stages
     `shared/repo.bundle` and `findings/finding-001.sarif`, invokes the command
     handlers with the expected typed config objects, uploads `report.sarif` /
     `finding-001.diff` / `finding-001.sarif`, `runner.log`, and `receipt.json`
     (with accurate `finding_count`, `error=None` only for success and clean
     `fix` `no_fix`, and single-line `<source>: <summary>` tags for all
     classified failures), and cleans `work_dir`.
   - In `packages/launcher/src/launcher/test_cm_worker_e2e.py`, verify real
     subprocess `cm-worker` + `Launcher` end-to-end behavior across clean `fix`
     `no_fix` vs. non-clean `fix`/`find-diff`/`verify` exit-3 failures,
     older-worker `exit_code=3, error=None` receipts, and forward-compatible
     `error_code` receipts.
6. **Preemption Signal (`SIGTERM` / `SIGINT`) & Fallback Log Spill Tests:**
   - Run `Worker.run_task` with a slow mocked command handler, send `SIGTERM` /
     `SIGINT`, and verify task interruption and `receipt.json` publication with
     exit codes `143` and `130` and single-line `runner:`-prefixed `error`.
   - Simulate `ArtifactCache` upload failure on a non-zero exit and assert
     that `FALLBACK LOG SPILL` is written to `sys.stderr`.
