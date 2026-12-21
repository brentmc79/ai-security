# CodeMender CI/CD: Troubleshooting Guide

Use this guide to diagnose why a CodeMender CI/CD run failed, did not run, or returned unexpected output, then fix it or gather the right details to escalate. For how the components fit together, see the [Component Overview](../../README.md#component-overview).

## Quick Triage

| What you see | First check | Jump to |
| :--- | :--- | :--- |
| Green GitHub job, red `CodeMender / Security Gate` | Open the PR summary comment; findings fail the gate, not the job. | [Green job with a red Security Gate](#green-job-with-a-red-security-gate-or-failed-gitlab-job) |
| Failed GitLab `codemender-scan` job (exit `1`) | Match the error line: findings detected, `cm-gitlab ...` startup error, or `scan failed`. | [Green job with a red Security Gate](#green-job-with-a-red-security-gate-or-failed-gitlab-job) |
| No run started, job `Skipped`, or green job with no PR comment | Check the trigger event, target branch, job filter, and `::notice::` lines. | [Scan did not run or posted no comment](#scan-did-not-run-or-posted-no-comment) |
| GitLab job ran, but no MR comment | Search the job log for `[WARNING]` (usually `CODEMENDER_GITLAB_TOKEN`); fixes and artifacts still run. | [Scan did not run or posted no comment](#scan-did-not-run-or-posted-no-comment) |
| Failed GitHub job, templated PR error summary, or `409` / `exit code 1` | Download `codemender-logs-pr-<pr-or-run-id>` (when created) or open the raw job log; match any `cm:`, `runner:`, `timeout:`, or `transit:` error prefix (PR/MR surfaces show short templated summaries without raw logs). | [Scan failed or shows a templated PR/MR summary](#scan-failed-or-shows-a-templated-prmr-summary) · [Error source tags](#error-source-tags-cm-runner-timeout-transit) |
| Fix row shows `❌ No fix` or `⚠️ Failed` | Confirm fixes are enabled first; then check `tasks/fix-finding-NNN/runner.log` in `cm-logs/` or the job log. | [Fix shows `No fix` or `Failed`](#fix-shows-no-fix-or-failed) |
| `@codemender verify` got no reply or said `Verification failed` | Check whether a run started, was `Skipped`, or printed `::notice::Pre-flight skip:`. | [`@codemender verify` gave no reply or failed](#codemender-verify-gave-no-reply-or-failed) |
| Job cancelled at 60 min, `PR delta scan incomplete`, or exit `124` / `143` | Match the log line to find whether `cm`, the worker container, or CI timed out. | [Scan, fix, or job timed out](#scan-fix-or-job-timed-out-or-was-cancelled) |
| Auth, WIF, `401`, or `403` error | Check which step failed: WIF exchange, GCP/registry call, or GitHub/GitLab API. | [Auth, WIF, or `401`/`403` error](#auth-wif-or-401403-permission-error) |
| Missing merge-base, shallow clone, or rejected repository bundle | Check `fetch-depth` / `git_depth` and unsupported repo contents (`.gitmodules`, partial clones, symlinks). | [Checkout or bundle rejected](#checkout-shallow-clone-or-repository-bundle-rejected) |
| `Can't find 'action.yml'` or worker crashes immediately at startup | Check the `uses:` path and match the action/template ref to the runner image. | [Missing `action.yml` or image skew](#missing-actionyml-or-runner-image-version-skew) |
| Need full logs, `gcloud` commands, or handoff steps | Jump to the reference tools below. | [Find logs](#find-logs-and-artifacts) · [Operators](#inspect-cloud-run-logs-and-gcs-files-operators) · [Escalate](#escalate-an-issue) |

Each section below starts with checks inside your CI job log, then tells you when to ask a Google Cloud operator for Cloud Run logs or GCS files.

## Diagnose by Symptom

### Green job with a red Security Gate (or failed GitLab job)

Actionable findings are reported differently from tool errors, and differently on GitHub and GitLab:

- **GitHub Actions:** When the scan finds vulnerabilities and `CODEMENDER_FAIL_ON_FINDINGS` is enabled (the default), the workflow job exits `0` (green) and sets the `CodeMender / Security Gate` commit status to failed. Review the findings in the PR summary comment rather than debugging the workflow, then fix them and push a new commit to re-run the scan. (Replying `@codemender verify` on an inline finding thread marks a false positive dismissed in the summary table, but does not clear the `CodeMender / Security Gate` commit status.) To report without failing the gate, set `CODEMENDER_FAIL_ON_FINDINGS: 'false'` in workflow or job `env:` (it is not an action input).
- **GitLab CI:** `cm-gitlab` gates merge requests by job exit code, not commit status, so check the exact error line in the job log:
  - `CodeMender detected <N> actionable security finding(s)`: findings gate (not a tool error). Fix the findings and push a new commit, or set `CODEMENDER_FAIL_ON_FINDINGS: "false"` to report without failing the pipeline.
  - `cm-gitlab configuration error:`: missing or invalid CI/CD variable (such as `GCP_OIDC_TOKEN`, `GCP_WIF_PROVIDER`, or disallowed `CODEMENDER_BACKEND` / `CODEMENDER_SANDBOX_*`). See [Auth, WIF, or `401`/`403` permission error](#auth-wif-or-401403-permission-error) and [GitLab CI Setup](gitlab-setup.md#reference-template-inputs-and-ci-variables).
  - `cm-gitlab transit cache error:` or `cm-gitlab launcher error:`: GCS bucket or Cloud Run Job configuration or IAM failure. See [Auth, WIF, or `401`/`403` permission error](#auth-wif-or-401403-permission-error).
  - `cm-gitlab: <message>`: repository checkout, shallow clone, fork/MR validation, or GitLab API error. See [Checkout, shallow clone, or repository bundle rejected](#checkout-shallow-clone-or-repository-bundle-rejected).
  - `CodeMender scan failed:`: worker or scan failure. See [Scan failed or shows a templated PR/MR summary](#scan-failed-or-shows-a-templated-prmr-summary).

Per-finding `fix` failures mark that row `⚠️ Failed` in the summary table, but they do not fail the CI job on their own.

### Scan did not run or posted no comment

- **GitHub Actions: no workflow run started.** Check that the PR targets a branch listed under `pull_request.branches` (the sample workflow defaults to `[main, master]`) and that the event is `opened`, `synchronize`, or `reopened`.
- **GitHub Actions: job shows `Skipped`.** In the sample workflow, the job-level `if:` skips fork PRs even if fork write tokens are enabled in repository settings. See [Permissions & Fork Pull Request Security](../../.github/SETUP.md#permissions--fork-pull-request-security).
- **GitHub Actions: green job, no scan and no comment.**
  - Check for `::notice::CodeMender is not configured for this repository` in the `Check CodeMender configuration` step. Set `CODEMENDER_GCP_PROJECT_ID` (variable), `CODEMENDER_WORKLOAD_IDENTITY_PROVIDER` (secret), and `CODEMENDER_SERVICE_ACCOUNT` (secret).
  - Check the triggering event. If you invoke the action on an unsupported event (`push`, `workflow_dispatch`, `pull_request_target`, or `issue_comment`), preflight exits `0` silently with no notice.
- **GitLab CI: no `codemender-scan` job in the pipeline.** The template skips runs when `CODEMENDER_SCAN_ON_MR` is `"false"`, when the pipeline is a merge train or a fork MR, or when the pipeline source is not `merge_request_event`.
- **GitLab CI: no MR comment.** Because `cm-gitlab` posts MR summaries as best effort, a missing, expired, or unauthorized (`401`/`403`) `CODEMENDER_GITLAB_TOKEN` logs `[WARNING]` lines and skips only merge request comments without failing the job on its own (though the job still fails if findings exist and `CODEMENDER_FAIL_ON_FINDINGS` is enabled). Cloud Run fix workers still run when `CODEMENDER_FIX_ENABLED` is enabled, and reports, `fixes/` patch artifacts, and `cm-logs/` still appear in job artifacts. Verify the token settings in [Auth, WIF, or `401`/`403` permission error](#auth-wif-or-401403-permission-error).
- **Either platform: failed scan left no comment (or an old one).** When `find-diff` fails, CodeMender does not create or update the PR/MR summary comment. Check the failed CI job log or download the `cm-logs/` CI artifact instead.

### Scan failed or shows a templated PR/MR summary

- **Download `cm-logs/` or open the raw CI job log, not the PR/MR status or comment.** PR/MR review surfaces—the `CodeMender / Security Gate` commit status, sticky summary error banner, and `@codemender verify` failure or cancellation replies—deliberately show short, category-templated summaries (such as `CodeMender: Scan timed out (see CI logs)` or `CodeMender: Scan execution failed (see CI logs)`) and never echo raw exception strings, stack traces, or `runner.log` excerpts. For diagnostics, open the CI job log (which shows the single-line sanitized error and, on non-zero worker exits, the framed bounded `runner.log` tail) or download the `cm-logs/` CI artifact (`codemender-logs-pr-<pr-or-run-id>` on GitHub Actions, `cm-logs/` on GitLab CI), which exports `summary.json`, `tasks/find/receipt.json`, and `tasks/find/runner.log` whenever the scan step started running (earlier failures during auth, image pull, gVisor setup, or startup validation leave only the job log).
- **Search from the bottom of `runner.log`.** Search for `Error:` or `[ERROR]` near the end of the block. Skip these routine, non-fatal lines unless nothing else failed:
  - `Sandbox violations detected during session:` for `/root/.codemender/config.yaml`, `/root/.codemender/audit.log`, or `<repo>/.git/index.lock`.
  - `No build command configured (running in headless environment). Post-fix verification will be skipped.`
  - `No artifacts will be uploaded.` on runs that exited before writing reports.
- **No `runner.log` in `cm-logs/` or the CI log (or `[WARNING] launcher.cloudrun.client [<task-id>] Cloud Run Job execution failed: 409 ...`).** The worker exited before uploading `runner.log`, or the upload failed.
  - Note the `409 Task <execution>-task0 failed with exit code: <N>` line if present. `409` is Cloud Run's status for a non-zero container exit, not a lock conflict, and `<N>` is the real exit code (CI logs `exit code 1` whenever `receipt.json` is missing).
  - Have a GCP operator check Cloud Logging and GCS using [Inspect Cloud Run Logs and GCS Files (Operators)](#inspect-cloud-run-logs-and-gcs-files-operators) (including `137` for OOM kills and `FALLBACK LOG SPILL` for failed uploads).

#### Error source tags (`cm:`, `runner:`, `timeout:`, `transit:`)

In CI job logs, `cm-logs/summary.json`, and `tasks/<task-id>/receipt.json`, classified failures carry a single-line `<source>: <summary>` prefix (never raw `cm` stdout/stderr). Match the prefix to jump straight to the failing layer:

| Source prefix | PR/MR template | What failed | First check |
| :--- | :--- | :--- | :--- |
| `cm:` | `Scan failed during analysis` / `CodeMender analysis or remediation failed` / `CodeMender verification encountered an error` | Upstream `cm` CLI (`init`, `find`, `report`, `fix`, or `verify`) exited non-zero, failed to start, produced invalid SARIF/JSON, failed verification checks, or reported `FIXED` with an empty diff. | Read the framed `runner.log` tail in the CI job log or `tasks/<task-id>/runner.log` in `cm-logs/` from the bottom for `cm` stderr, auth/quota errors, or build/toolchain failures. |
| `runner:` | `Scan runner failed` / `verification runner encountered an error` | `cm-runner` or `cm-worker` failed outside `cm` itself (invalid CLI/finding input, missing `cm` binary, non-Git or dirty workspace, filesystem/temp-dir error, `SIGTERM`/`SIGINT` preemption `130`/`143`, OOM kill `137`, or missing/invalid receipt). | Inspect the `runner:` summary in CI logs or `receipt.json`, check for image version skew ([Missing `action.yml` or runner image version skew](#missing-actionyml-or-runner-image-version-skew)), or check Cloud Run exit codes/memory (`137`). |
| `timeout:` | `Scan timed out` / `verification timed out` | Inner `cm` command exceeded its timeout or worker dispatch hit the container ceiling (`124`). | Match which ceiling fired in [Scan, fix, or job timed out (or was cancelled)](#scan-fix-or-job-timed-out-or-was-cancelled). |
| `transit:` | `Scan failed during artifact transit` / `Artifact transit failed` / `artifact transit failed` | `ArtifactCache` / GCS download, upload, integrity check, or receipt read failed (missing archive/finding, checksum mismatch, GCS IAM `403`, or transient `503`). | Check transit bucket name and IAM permissions ([Auth, WIF, or `401`/`403` permission error](#auth-wif-or-401403-permission-error)), or retry if transient. |

> [!NOTE]
> **Mixed-version compatibility (older runner images):** If your host action/template has been upgraded but the `cm-worker` container image (`runner_image` or the Cloud Run Job image) has not been rebuilt yet, the older worker still emits `receipt.error: null` on exit code `3`. Until the runner image is rebuilt and deployed, `fix` exit-`3` failures continue to appear as `❌ No fix` without a failure tail, and `find-diff`/`verify` exit-`3` failures render the generic PR/MR failure template.

### Fix shows `No fix` or `Failed`

- **`⚠️ Failed`:** Happens whenever a fix worker fails with a classified error (`cm:`, `runner:`, `timeout:`, or `transit:`, including exit-`3` `cm` errors, inner `cm fix` timeouts, and contradictory `FIXED` reports with an empty diff), exits abnormally (such as OOM `137` or a 55-minute container timeout), or fails on the CI host after a successful worker run:
  - Check the CI job log first for `Failed to process remediation for finding ...` (an exception while posting the suggestion or patch comment to GitHub or GitLab; the worker's `runner.log` shows success) or a patch artifact exceeding the 10 MiB limit.
  - Otherwise, inspect the framed `runner.log` tail in the CI job log (up to 64 KiB / 100 lines, automatically spilled for classified `fix` exit-`3` failures and abnormal exits) or download the `cm-logs/` CI artifact (`codemender-logs-pr-<pr-or-run-id>` on GitHub Actions, or `cm-logs/` in GitLab CI artifacts) to inspect `summary.json`, `tasks/fix-finding-NNN/receipt.json` (including its source-prefixed `error`), and `tasks/fix-finding-NNN/runner.log`. Host logs inside worker execution carry `[fix-finding-NNN]`.
- **`❌ No fix`:**
  - **Check whether fixes are enabled first.** When fixes are disabled (`fix: 'false'` on GitHub Actions; `CODEMENDER_FIX_ENABLED: "false"` on GitLab CI), every finding starts and stays `❌ No fix`. No fix worker runs, and no `tasks/fix-finding-NNN/` directory is created in GCS or `cm-logs/`.
  - **When fixes are enabled (`cm-runner fix` exited `3` with `receipt.error: null`):** A rebuilt `cm-worker` leaves `receipt.error` unset on exit `3` **only** for a genuine clean "no fix" (`cm fix` exited `0` and confirmed the finding remained non-`FIXED` without producing a patch), and the CI step suppresses the `runner.log` tail spill to keep CI logs quiet. Real failures (build errors, auth/quota errors, 50-minute `cm` timeouts, contradictory `FIXED` with an empty diff, or runner/transit errors) populate a source-prefixed `receipt.error`, show `⚠️ Failed`, and spill the bounded `runner.log` tail. (An empty or missing patch artifact on a `SUCCESS` receipt also maps to `❌ No fix` for backward compatibility with custom launchers.)
  - **Older runner images:** If the `cm-worker` container image has not been rebuilt yet, it still emits `receipt.error: null` on all exit-`3` outcomes, so real `fix` failures appear as `❌ No fix` without a failure tail until the image is rebuilt and deployed.

**How to inspect an `❌ No fix` result (when fixes are enabled):**

1. **Download the `cm-logs/` CI artifact (all backends, no GCP access needed):** Download `codemender-logs-pr-<pr-or-run-id>` on GitHub Actions (both Cloud Run and local Docker + gVisor modes) or `cm-logs/` from GitLab CI job artifacts. Open `summary.json` to map the PR/MR finding fingerprint to its sequential `task_id` (`fix-finding-001`, `fix-finding-002`, ...), then open `tasks/fix-finding-NNN/runner.log` to review why `cm fix` did not produce a patch:
   - **Genuine no fix:** `cm fix finished, but finding <id> is <status>, not FIXED. No patch was produced.`
   - **If you are still running an older runner image:** Also search `runner.log` for `[ERROR]`, `'cm fix <id>' failed (exit <code>, error <err>).`, or `cm marked the finding FIXED, but the working tree has no changes.` (rebuilt workers classify all of those as `⚠️ Failed` with a `cm:` or `timeout:` tag and spill the tail automatically).
2. **If `tasks/fix-finding-NNN/runner.log` is truncated or missing from `cm-logs/`:**
   - **Cloud Run mode (GCP operator):** If the log exceeded the 5 MiB per-file cap, was omitted under the 50 MiB / 100-file bundle caps, or was not uploaded before exit, read `tasks/fix-finding-NNN/output/runner.log` in GCS or check Cloud Logging (see [Inspect Cloud Run Logs and GCS Files (Operators)](#inspect-cloud-run-logs-and-gcs-files-operators)).
   - **Local Docker + gVisor mode:** If the container crashed or was killed with `SIGKILL` before `cm-worker` wrote `runner.log` (the temporary cache is deleted on step exit and container stderr is discarded), download the single-finding SARIF (for example, `findings/finding-001.sarif`) from `codemender-report-pr-<pr-or-run-id>` (default 3-day retention) and reproduce the fix directly with the `cm` CLI (see the [CodeMender documentation](https://docs.cloud.google.com/gemini-enterprise-agent-platform/agents/codemender/set-up-environment)), or re-run in Cloud Run mode if you already have a Cloud Run deployment.

**If `runner.log` shows a build, missing-tool, or network error during `fix` (or `verify`):**
`cm`'s inner sandbox defaults to `permissive-closed` (no network access for agent commands), and the base [runner.Dockerfile](../../docker/runner.Dockerfile) includes only Python, Node.js (`npm`, `yarn`, and `pnpm`), Java (Maven and Gradle), and Go (check the Dockerfile for pinned versions). Build a custom image `FROM` `runner.Dockerfile` with your extra toolchains and dependencies pre-installed (see [Container Packaging](../../docker/README.md)). Neither GitHub Actions backend (`codemender` Cloud Run nor `codemender-local` Docker) forwards `CODEMENDER_SANDBOX_NETWORK_PROFILE`, and `cm-gitlab` rejects `CODEMENDER_SANDBOX_*` variables.

### `@codemender verify` gave no reply or failed

On-demand verification applies to **GitHub Actions** only. On GitLab CI, `codemender-verify` is unavailable in this release and exits with an error even when `CODEMENDER_GITLAB_TOKEN` is set.

On GitHub Actions, match what happened in the **Actions** tab first:

- **No workflow run started:**
  - Top-level PR timeline comments fire `issue_comment`. The sample workflow subscribes only to `pull_request` and `pull_request_review_comment`. Reply directly inside a CodeMender inline finding review thread instead. (Even if a custom workflow subscribes to `issue_comment`, preflight exits `0` silently with no notice.)
  - Organization Repository Ruleset workflows do not trigger on `pull_request_review_comment`. See [Organization-Wide Rollout](../../.github/SETUP.md#organization-wide-rollout-fork--repository-rulesets).
- **Job shows `Skipped` (no step logs):** The sample workflow's job-level `if:` skips fork PRs, top-level review comments that are not replies (`in_reply_to_id == null`), comments that do not contain `@codemender verify`, and callers whose association is not `OWNER`, `MEMBER`, or `COLLABORATOR`. (Direct composite-action callers without that `if:` run preflight and log `::notice::Pre-flight skip:` for those cases instead.)
- **Job ran and exited `0` with no reply:** Search the `Pre-flight check` step for `::notice::Pre-flight skip:`. Common reasons that pass the job `if:` are:
  - A bot author triggered the comment.
  - The parent comment is not a trusted CodeMender finding thread (for example, a human comment or the summary comment).
  - `@codemender verify` is inside inline backticks, a fenced code block, or an HTML comment.
  - A verification is already locked in progress (see below).
  - *(Note: already-verified findings and hitting the 4-concurrent-verification limit per PR do post a thread reply.)*
- **Stuck `in-progress` reply (45-minute lock):** Preflight posts an `in-progress` reply before WIF auth, gVisor setup, Docker pull, or worker execution. If the job fails before the verify step updates it to `done` or `failed`, retries silently skip with `Verification already in-progress for finding <id>` for **45 minutes**, after which a new `@codemender verify` reply recovers the stale lock automatically.
- **Green job, thread reply says `Verification failed`:** Whenever `verify` posts a failure or cancellation reply, the workflow exits `0` with only a `::warning::` annotation. The thread reply uses a short category template mapped from the worker's error source tag (`cm:`, `runner:`, `timeout:`, or `transit:`, without raw logs or stack traces), falling back to the generic template on older runner images where `receipt.error` is empty on exit `3`. `verify` always spills the framed `runner.log` tail (up to 64 KiB / 100 lines) to the CI job log on failure, and also exports `summary.json` and `tasks/verify-<id>/{receipt.json,runner.log}` in `codemender-logs-pr-<pr-or-run-id>`. Check the job log or download `codemender-logs-pr-<pr-or-run-id>` first (or GCS if the log exceeded the 5 MiB export tail cap; note the [verify task ID and commit SHA rules](#task-ids-and-gcs-paths)).
- **Warning about falling back to bot comments:** If the original scan artifact expired (default 3 days) or `actions: read` is missing, `verify` logs a warning and reconstructs minimal SARIF from the CodeMender comment instead of failing with `403`. Grant `actions: read` or adjust `artifact_retention_days` if you want full SARIF retained longer.

### Scan, fix, or job timed out (or was cancelled)

Check which ceiling fired:

| Symptom in CI log | Limit hit | Result / status |
| :--- | :--- | :--- |
| Job cancelled before 60 min (GitHub Actions or GitLab CI) | On GitHub Actions, a newer push to the same PR cancelled the prior run via the workflow's `concurrency` group. On GitLab CI, `codemender-scan` sets `interruptible: true`, so a newer MR pipeline cancels it when **Auto-cancel redundant pipelines** is enabled. | Check the newer run. |
| Job cancelled at 60 min | Shared CI job ceiling (`timeout-minutes: 60` on GitHub; `timeout: 60 minutes` on GitLab) covering `find-diff` **and** all `fix` jobs combined. | Scan or fixes aborted mid-run. |
| `Error: PR delta scan incomplete: X/Y diff audit job(s) timed out (<file>): context deadline exceeded` | Per-file `cm` audit limit (10 min default, up to 20 min for files over 32 KB). One timed-out file fails the whole `find-diff`. | Exit `3`; `runner.log` is present. |
| `'cm find --diff=<base>' failed (exit None, error timed out after 1800.0 s)` | Whole-`find-diff` `cm` limit (30 min). | Exit `3`; `runner.log` is present. |
| `timed out after 3000.0 s` inside `fix` or `verify` `runner.log` | Inner `cm fix` or `cm verify` limit (50 min). | Exit `3` with `timeout:` (`⚠️ Failed` + tail spill on `fix`; `verification timed out` reply + tail spill on `verify`; older runner images still leave `receipt.error: null`). |
| Worker exit `124` (or `143` on Cloud Run) | Container ceiling: 35 min for `find-diff`, 55 min for `fix` / `verify`. | `find-diff` fails; `fix` shows `⚠️ Failed`; `verify` fails with tail spill if uploaded. |

**Understanding Cloud Run `124` vs. `143`:** When the CI step's polling timeout expires (35 min or 55 min), it calls Cloud Run `cancel_execution()` and returns `124` immediately without waiting for the container to handle `SIGTERM`, then checks GCS once right away. CI therefore normally logs `124` on Cloud Run timeouts even if the worker catches `SIGTERM` seconds later and uploads `runner.log` (and a `143` receipt) to GCS. Always wait a few seconds and check GCS on a Cloud Run `124`. Exit `143` reaches CI reliably only when Cloud Run stops the job itself first (for example, `runner_timeout` lowered below the container ceiling, or a manual cancel), or in the narrow race where the worker uploads `143` before CI reads GCS. Note that the CI launcher does not override the Cloud Run Job's own `timeout` (controlled by `runner_timeout` in Terraform, default `3600s`). In local Docker mode, timed-out containers are killed with `SIGKILL` (`124`), so `runner.log` is usually lost.

**How to fix or work around timeouts:**

- **Per-file or whole-`find-diff` timeout:** Check which file timed out and retry once if it looks transient. Split large PRs or MRs into smaller diffs (1-hop neighbor files also spawn audit jobs). On GitHub Actions, `diff_workers` (`1` to `16`, default `8`) increases concurrency across files, not the per-file limit (`cm-runner` does not expose `--diff-job-timeout` yet). On GitLab CI, `cm-gitlab` does not read `CODEMENDER_DIFF_WORKERS`, so concurrency stays at `8`.
- **Job cancelled at 60 minutes:** `fix` runs by default and each finding takes 10 minutes or more, sharing the 60-minute job budget with `find-diff`. Do not simply raise `timeout-minutes` past 60 minutes, because GCP WIF credentials expire after 1 hour. Instead:
  - Disable automatic fixes when scanning large changes (`fix: 'false'` on GitHub Actions; `CODEMENDER_FIX_ENABLED: "false"` on GitLab CI).
  - Or raise fix concurrency when more than 4 findings queue into waves (`max_parallel_fixes` on GitHub Actions; `CODEMENDER_MAX_WORKERS` on GitLab CI; watch CPU, memory, and disk when raising it in local Docker mode).

### Auth, WIF, or `401`/`403` permission error

Check which step failed in the CI job log: WIF token exchange, a GCP or registry call, or a repository-host API call.

- **GitHub Actions WIF exchange fails:**
  - Confirm `id-token: write` is set under `permissions:`.
  - Confirm `gcp_workload_identity_provider` is the full resource name (`projects/<num>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`) and `gcp_service_account` is the WIF caller service account email.
  - Confirm the WIF pool `principalSet` is granted `roles/iam.workloadIdentityUser` **on** the WIF caller service account (required in both Cloud Run and local Docker modes), and confirm the provider's `attribute_condition` permits the calling repository or owner.
  - For fork PRs, GitHub withholds secrets and write tokens by default; see [Permissions & Fork Pull Request Security](../../.github/SETUP.md#permissions--fork-pull-request-security).
- **GitLab CI WIF exchange fails:**
  - Confirm all six Terraform-managed CI/CD variables (`GCP_PROJECT_ID`, `GCP_WIF_PROVIDER`, `GCP_SERVICE_ACCOUNT`, `CODEMENDER_GCS_TRANSIT_BUCKET`, `CODEMENDER_CLOUD_RUN_JOB_NAME`, `CODEMENDER_GCP_REGION`) are marked **Unprotected** so feature branches can read them.
  - Confirm `CODEMENDER_GCS_TRANSIT_BUCKET` is a bare bucket name with no `gs://` prefix or `/`.
  - For nested subgroups, `allowed_group_ids` matches only the **immediate parent group**, not higher ancestors. Use the immediate subgroup's numeric ID or list the project ID in `allowed_project_ids`.
- **GCP permission denied after WIF succeeds:**
  - First check for a Terraform `execution_mode` mismatch (`"cloud_run"` vs. `"local"`), because Terraform grants mutually exclusive IAM roles for the two modes.
  - **Cloud Run mode, WIF caller SA** (`codemender-wif-sa` or `codemender-gitlab-wif-sa`): verify job-scoped `roles/run.jobsExecutorWithOverrides` on the target Cloud Run Job, project-level `roles/run.viewer`, `roles/storage.objectUser` on the transit bucket, and `roles/iam.serviceAccountUser` (`iam.serviceAccounts.actAs`) scoped strictly to `codemender-runner-sa` (see [Cloud Run Setup](cloud-run.md)). Also verify you are targeting the intended bucket, job, and region (see [Locating bucket, job, and region](#locating-bucket-job-and-region)).
  - **Cloud Run mode, runtime SA** (`codemender-runner-sa`): verify `roles/aiplatform.user`, `roles/logging.logWriter`, and `roles/storage.objectUser` on the transit bucket.
  - **Local Docker + gVisor mode:** verify `codemender-wif-sa` has `roles/aiplatform.user` (see [Local Docker + gVisor](local-gvisor.md)).
- **Container registry permission denied (local Docker mode):** For private GHCR `runner_image` pulls, grant `packages: read` or pass `registry_token`. For other private registries, authenticate Docker before calling the action.
- **Repository-host API errors (`401`/`403`):**
  - **GitHub Actions:** confirm `contents: read`, `pull-requests: write`, `statuses: write`, and `actions: read` (for `@codemender verify` artifact downloads). When `CODEMENDER_FAIL_ON_FINDINGS` is enabled, missing `statuses: write` fails the job before `find-diff` starts.
  - **GitLab CI:** check `CODEMENDER_GITLAB_TOKEN` (Reporter role, `api` scope, **Masked**, **Hidden**, **Unprotected**, and **Raw**; see [GitLab CI Setup](gitlab-setup.md#22-add-the-bot-token-in-gitlab)).

### Checkout, shallow clone, or repository bundle rejected

Before starting a worker container, the CI step validates the checkout and builds a Git bundle.

- **Shallow clone or missing merge-base (`find-diff`):**
  - *Errors:*
    - GitHub preflight: `Base commit <sha> not in shallow clone; attempting git fetch...` followed by `Base commit <sha> is not present in the local checkout. Set 'fetch-depth: 0' on actions/checkout.`
    - GitLab checkout: `The <label> <sha> (...) is missing from the local Git clone because the clone is too shallow.` or `Cannot find a common ancestor between merge request diff-base <sha> and source commit <sha> in the local Git clone...`
    - Bundling: `Base ref '<ref>' has no common merge-base with HEAD (shallow clone missing history).` (This can still happen on GitHub Actions if preflight fetches the base commit with `--depth=1` without enough history to reach `HEAD`.)
  - *Fix:* Set `fetch-depth: 0` on `actions/checkout` (GitHub), or keep `git_depth: "0"` and `GIT_STRATEGY: "clone"` (GitLab).
- **Other repository layouts rejected unconditionally during bundling:**
  - **Submodules** (`Submodules detected in repository snapshot.`): triggered whenever `.gitmodules` or `.git/modules` exists, even when `submodules: false` is set on `actions/checkout` or `GIT_SUBMODULE_STRATEGY: "none"` is set in GitLab's template.
  - **Partial clones** (`Partial clone detected in repository snapshot.`): remove partial-clone flags such as `filter: blob:none` or `promisor` settings so the checkout is a full clone.
  - **Git worktrees** (`Git worktree pointer files are not supported.`): triggered when `.git` is a file instead of a directory. Use a normal clone.
  - **Unsafe symlinks or special files** (`Absolute symlink target rejected`, `Symlink ... escapes repository root`, `Symlink loop detected`, or `Special device or FIFO file rejected in repository`): remove or replace absolute, backslash-containing, escaping, or looping symlinks, and any device nodes, FIFOs, or sockets in the checkout.

### Missing `action.yml` or runner image version skew

- **`Can't find 'action.yml', 'action.yaml' or 'Dockerfile'`:**
  - Verify `uses:` points to `GoogleCloudPlatform/ai-security/codemender/cicd/.github/actions/codemender@<commit-sha>` (or `.../codemender-local@<commit-sha>` for local gVisor).
  - For a local `./...` path, run `actions/checkout` first. Do not copy an action directory alone into another repository; both actions install sibling packages from `../../../packages`.
  - If you use a **Private** or **Internal** fork, enable **Settings → Actions → General → Access → Accessible from repositories in the organization** on the fork.
- **Worker exits immediately at startup (for example, Cloud Run exit `2` masked as `exit code 1`):**
  - The CI action or template ref is likely out of sync with the runner container image. Match the pinned GitHub action ref with the Cloud Run Job image or `runner_image` (or the GitLab template `image` with the Cloud Run Job image).
  - **Cloud Run image did not update after `terraform apply`:** Terraform sets `ignore_changes` on the Cloud Run Job container image after initial bootstrap. Update the image with `make deploy-cloudrun`, Cloud Build, or `gcloud run jobs update` (see [Container Packaging](../../docker/README.md#2-google-cloud-build--cloud-run-deployment-make-deploy-cloudrun)).
  - **Fork still tracking upstream `@main`:** If you forked `ai-security` without running `make init-fork` (or pinning a tag/SHA), your workflow still resolves actions from upstream `GoogleCloudPlatform/ai-security@main`. See [Organization-Wide Rollout](../../.github/SETUP.md#organization-wide-rollout-fork--repository-rulesets).
  - **Verify a runner image's default entrypoint:** Run `docker run --rm <runner-image> --help` without `--entrypoint` and confirm it prints `cm-worker` help accepting `--cache-uri` and `--task-id`.

## Find Logs and Artifacts

Once the CodeMender step begins a scan or verify run, CodeMender exports bounded per-task logs and receipts as CI job artifacts on both success and failure. Earlier failures (WIF authentication, `codemender-local` image validation, gVisor installation, Docker pull, GitLab checkout/config, or startup launcher validation) exit before export runs, leaving only the CI job log. Where you look depends on your environment and whether you need untruncated logs or container crash stderr beyond the artifact limits.

| Environment | Audience | Where to look | What is available |
| :--- | :--- | :--- | :--- |
| **GitHub Actions + Cloud Run** | Repo user | Workflow job log, `codemender-report-pr-<pr-or-run-id>`, and `codemender-logs-pr-<pr-or-run-id>` (both default 3-day retention, `if: always()`) | CI logs (controlled by `log_level`), single-line sanitized annotations, and framed bounded `runner.log` failure tails (except `fix` exit `3` with empty `receipt.error`). `codemender-report-pr-*` holds only `report.sarif`, `report.md`, `findings/*.sarif`, `fixes/*.diff`, and `verified/*.sarif`. `codemender-logs-pr-*` unzips directly to `summary.json` and `tasks/<task-id>/{receipt.json,runner.log}` (bounded). |
| **GitHub Actions + Cloud Run** | GCP operator | Cloud Logging (`cloud_run_job`) and GCS transit bucket (default 7-day TTL) | `cm-worker` and `cm-runner` stderr logs (plus `cm` output after `cm` exits). Full untruncated `tasks/<task-id>/output/runner.log` and `receipt.json` under `gs://<bucket>/<owner>/<repo>/prs/<pr-number>/<head-sha>/`. |
| **GitHub Actions + Local Docker** | Repo user | Workflow job log, `codemender-report-pr-<pr-or-run-id>`, and `codemender-logs-pr-<pr-or-run-id>` (both default 3-day retention, `if: always()`) | Same CI logs, tails, report artifact, and `cm-logs/` bundle (exported before `RUNNER_TEMP/codemender-cache-*` is deleted on step exit). Container stdout/stderr pipes are discarded and containers run with `--rm`, so crashes or `SIGKILL` timeouts before `cm-worker` writes `runner.log` still lose container output. |
| **GitLab CI + Cloud Run** | Project user | Job log (`codemender-scan` / `codemender-verify`) and artifacts (`access: developer`, `when: always`, 7-day expiry) | CI logs (controlled by `CODEMENDER_LOG_LEVEL`) and framed bounded tails (except `fix` exit `3` with empty `receipt.error`). `codemender-scan` artifacts hold `report.sarif`, `report.md`, `findings/`, `fixes/`, and `cm-logs/` (`summary.json` and `tasks/<task-id>/{receipt.json,runner.log}`; requires a `docker/gitlab.Dockerfile` job image rebuilt with log-bundle export); `codemender-verify` artifacts include only `verified/` while `cm-gitlab verify` is unavailable in this release. |
| **GitLab CI + Cloud Run** | GCP operator | Cloud Logging (`cloud_run_job`) and GCS transit bucket (default 7-day TTL) | `cm-worker` and `cm-runner` stderr logs. Full untruncated `tasks/<task-id>/output/runner.log` and `receipt.json` under `gs://<bucket>/gitlab/<numeric-project-id>/prs/<mr-iid>/<head-sha>/`. |

### Log Bundle Layout and Bounds (`cm-logs/`)

- **Download paths:**
  - **GitHub Actions:** Download the separate `codemender-logs-pr-<pr-or-run-id>` artifact from the workflow run summary (retained for `artifact_retention_days`, default `3` days). The upload step runs on success and failure whenever preflight passes (`if: always()`), and uploads the artifact whenever the `Run CodeMender` step reached scan or verify execution (if the job fails earlier during WIF auth, `codemender-local` image/gVisor setup, or startup validation, no `cm-logs/` directory is written and the upload step skips with `if-no-files-found: ignore`). The zip extracts directly to `summary.json` and `tasks/...` with no extra `cm-logs/` wrapper directory, keeping `codemender-report-pr-<pr-or-run-id>` free of logs.
  - **GitLab CI:** Download job artifacts from `codemender-scan` and open `cm-logs/` (`access: developer`, `when: always`, 7-day expiry). As on GitHub, `cm-logs/` is created only after `cm-gitlab` passes configuration, checkout, and cache setup and enters the workflow. Because `cm-gitlab` exports into the repository checkout, any pre-existing or committed files under `cm-logs/` remain alongside exported files and are outside the bundle's task-selection, size, and file-count bounds.
- **Bundle contents:**
  - `summary.json`: deterministic JSON (`schema_version: 1`) with `mode` (`"scan"` or `"verify"`), `generated_at`, `status`, `error`, `limits` (including `max_error_chars: 4096`), `truncated`, `exported_files` and `exported_bytes` (counting exported task files under `cm-logs/tasks/`, excluding `summary.json` itself), `task_count`, `omitted_tasks`, and `tasks[]` mapping each attempted `task_id` to `command`, `finding_id`, SARIF `fingerprint`, receipt fields, and per-file `receipt` and `log` export status. Run-level `error` and per-task `error` strings are capped upfront at `4,096` characters (setting `"truncated": true` while leaving raw `receipt.json` files verbatim on disk). Bounded to a `1 MiB` hard cap (`min(1 MiB, total bundle cap)`) without evicting exported diagnostic files; if serialized output still exceeds the cap, excess lower-priority entries are omitted from `tasks[]` (keeping failed or missing-receipt tasks first) with `omitted_tasks` incremented and `"truncated": true`.
  - `tasks/<task-id>/receipt.json`: raw verbatim execution receipt (parsed leniently for `summary.json` so corrupt receipts, mismatched `task_id` receipts, or additive worker fields stay intact; receipts whose `task_id` disagrees with the requested task are marked invalid rather than attributed to the task).
  - `tasks/<task-id>/runner.log`: per-task worker log (0-byte files are preserved as empty files so they stay distinct from missing logs).
  - Export scopes both `cm-logs/` and mode artifacts (`report.sarif`, `report.md`, `findings/*.sarif`, `fixes/*.diff`, and `verified/finding-<cache_id>.sarif`) to tasks attempted during that run, and omits `manifest.json` and raw `scan-meta.json`. If a scan or verify run exits before dispatching any task, export still writes `summary.json` with `"tasks": []`, `"task_count": 0`, and `"omitted_tasks": 0` (without exporting stale mode artifacts).
- **Bounds and priority:**
  - **`summary.json`:** `1 MiB` hard cap (`min(1 MiB, total bundle cap)`). Run-level and per-task `error` strings are capped upfront at `4,096` characters (setting `"truncated": true`). If serialized output still exceeds the cap, core metadata is preserved and excess lower-priority entries are omitted from `tasks[]` (`omitted_tasks` incremented, `"truncated": true`) rather than evicting already-exported diagnostic files.
  - **Per `runner.log`:** `5 MiB` tail. Oversized logs are trimmed to an interior newline boundary (stripping leading UTF-8 continuation bytes if no interior newline exists), prefixed with a `[cm-logs] truncated: ...` banner line, and marked `"truncated": true`.
  - **Per `receipt.json`:** `1 MiB`. Oversized receipts are skipped with status `"oversized"` rather than truncated mid-JSON.
  - **Total bundle:** `50 MiB` uncompressed and `100` files maximum across `cm-logs/` (including `summary.json`'s reserved `1 MiB` / `1`-file budget; `exported_files` and `exported_bytes` in `summary.json` count only exported task files under `cm-logs/tasks/`).
  - **Priority order:** `summary.json` is reserved first, then tasks are ordered with failed or missing-receipt tasks first, then `find`, then remaining tasks sorted by `task_id`, exporting each task's `receipt.json` and `runner.log` in that order so failed or missing-receipt tasks' `runner.log` files always outrank `find` and passing tasks' `receipt.json` files.

### Task IDs and GCS paths

- **`find`:** always `find`.
- **`fix`:** sequential IDs (`fix-finding-001`, `fix-finding-002`, ...), **not** the SARIF fingerprint shown in the PR/MR summary table or comment tags. Read `summary.json` inside `cm-logs/` (or `gs://<bucket>/<prefix>/shared/scan-meta.json` in GCS) to map `finding-001` to its fingerprint.
- **`verify`:** `verify-<fingerprint>` whenever the finding ID matches `^[a-zA-Z0-9_-]+$`. If it contains other allowed characters such as `.` or `:`, the task ID falls back to `verify-verify_<16-hex-sha256>` (first 16 lowercase hex chars of the SHA-256 of the finding ID).
- **GitHub `verify` commit SHA:** on `pull_request_review_comment` runs, `<head-sha>` in the GCS prefix comes from `comment.commit_id` first, falling back to `pull_request.head.sha` (and then `GITHUB_SHA`).

### Locating Bucket, Job, and Region

- **GitHub Actions:** `cm-github` checks the action inputs `gcs_transit_bucket`, `cloud_run_job_name`, and `cloud_run_region` first (passed as `GCS_TRANSIT_BUCKET`, `CLOUD_RUN_JOB_NAME`, `CLOUD_RUN_REGION`), then the fallback **environment variables** `CODEMENDER_GCS_TRANSIT_BUCKET`, `CODEMENDER_CLOUD_RUN_JOB_NAME`, and `CODEMENDER_GCP_REGION`, and finally defaults to `codemender-reports-<project>`, `codemender-runner`, and `us-central1`. Note that the composite action does **not** auto-load `vars.CODEMENDER_*` repository variables into `env:`; if you invoke the action directly instead of copying the sample workflow, pass those values via `with:` or `env:`.
- **GitLab CI:** check `CODEMENDER_GCS_TRANSIT_BUCKET`, `CODEMENDER_CLOUD_RUN_JOB_NAME`, and `CODEMENDER_GCP_REGION` in CI/CD variables or Terraform outputs.

### Bounded failure tails and `FALLBACK LOG SPILL`

On non-zero worker exit, the CI step reads at most the trailing **64 KiB** (65,536 bytes, aligned on an interior newline when truncated), caps it at the last **100 lines**, and writes it atomically to `stderr` wrapped in task-identified markers:

```text
=== [runner.log tail: <task-id> (last <N> lines)] ===
...
=== [end runner.log tail: <task-id>] ===
```

No tail appears when:

- The task is a clean `fix` no-fix (exited `3` with `receipt.error` unset; download `cm-logs/` to inspect `tasks/fix-finding-NNN/runner.log` instead). Classified `fix` exit-`3` failures carrying a source-prefixed `receipt.error` do spill the bounded tail.
- The worker terminated before uploading `runner.log` (OOM kill, startup crash, or local Docker `SIGKILL` timeout).
- The upload failed inside the worker. In that case, `cm-worker` dumps `runner.log` to container stderr between these markers:

  ```text
  === [FALLBACK LOG SPILL: ArtifactCache sync failed (<reason>)] ===
  ...
  === [END FALLBACK LOG SPILL] ===
  ```

  In Cloud Run mode, search Cloud Logging for `FALLBACK LOG SPILL`. In local Docker mode, container stderr is discarded so that spill is lost.

### Log Verbosity (`CODEMENDER_LOG_LEVEL`)

Canonical log levels are `debug`, `info` (default), `warning`, and `error`.

- **GitHub Actions:** Set `log_level: debug` in the `with:` block of `codemender` or `codemender-local` (passed as `CODEMENDER_LOG_LEVEL` to both `Pre-flight check` and `Run CodeMender`). Unset or empty values default to `info`. Invalid values fail fast in `Pre-flight check` with exit `1` and skip GCP authentication, scanning, and artifact uploads.
- **GitLab CI:** Set `CODEMENDER_LOG_LEVEL` as a CI/CD variable (`debug`, `info`, `warning`, `error`, or legacy `critical`). Unset or empty values default to `info`, and `critical` is clamped to `error` on both host logging and `RunManifest.log_level` so `ERROR` diagnostics stay visible. Invalid values fail fast with exit `1`.
- **Host runner and worker propagation and package-scoped `DEBUG`:** The configured level applies to CI host runner logging and propagates to orchestrated worker containers via `RunManifest.log_level`. At `debug`, only repository package loggers (`codemender`, `launcher`, `repohost`, and `artifactstore`) run at `DEBUG`, while the root logger stays at `INFO` and third-party `DEBUG` records are suppressed (even if a dependency sets its own logger to `DEBUG`) so third-party libraries (`urllib3`, `google.auth`, `gcsfs`, `fsspec`, `aiohttp`) do not flood logs.
- **Log format and `[task-id]` prefix:** CI host runner logs and rebuilt worker container images emit `YYYY-MM-DDTHH:MM:SSZ [LEVEL] <module.logger> [<task-id>] <message>` (`[<task-id>]` appears during worker execution and is omitted outside task context; relayed `cm` stdout and stderr keep `cm`'s native format). Older `cm-worker` images still honor `RunManifest.log_level` (applying `DEBUG` to the root logger in the older timestamp format) until rebuilt from `docker/runner.Dockerfile`.
- **`cm` CLI:** Verbosity stops at the worker container; `cm-runner` passes no extra verbosity flags to `cm`.

## Inspect Cloud Run Logs and GCS Files (Operators)

> [!IMPORTANT]
> **Save GCS logs before retrying the same commit.** GCS prefixes are keyed by `<pr>/<head-sha>` without a run ID, and Terraform disables bucket versioning. Re-running a job on the same commit overwrites `runner.log` and `receipt.json` in place.

**Required operator IAM roles:** `roles/storage.objectViewer` on the GCS transit bucket (Step 1), `roles/run.viewer` (Steps 2–3), and `roles/logging.viewer` (Step 4).

Check GCS first for completed tasks (including when `cm-logs/` was truncated or omitted under bundle caps); that skips Cloud Run execution lookup altogether. Move to Steps 2–4 when `runner.log` is missing, a worker crashed or timed out, or CI logged `Worker exited with code 1 but receipt unreadable` or a `409` error.

1. Read `scan-meta.json`, list task outputs, and inspect `receipt.json` and `runner.log` in GCS (within the bucket TTL, default 7 days):

   ```bash
   # GitHub <prefix>: <owner>/<repo>/prs/<pr-number>/<head-sha>
   # GitLab <prefix>: gitlab/<numeric-project-id>/prs/<mr-iid>/<head-sha>
   # Optional: present after a successful scan (maps finding-001 to SARIF fingerprint)
   gcloud storage cat 'gs://<bucket>/<prefix>/shared/scan-meta.json'
   gcloud storage ls -r 'gs://<bucket>/<prefix>/tasks/'
   gcloud storage cat 'gs://<bucket>/<prefix>/tasks/<task-id>/output/receipt.json'
   gcloud storage cat 'gs://<bucket>/<prefix>/tasks/<task-id>/output/runner.log'
   ```

   **Synthesized `receipt.json` caveat:** If a container exits without writing `receipt.json`, the CI step logs `Worker exited with code 1 but receipt unreadable` and writes a synthesized fallback `receipt.json` (`exit_code: 1` with `runner: Worker process terminated abnormally with exit code 1.`, or `timeout:` on `124`, or `transit:` on receipt cache read errors) back into GCS. `gcloud storage cat .../receipt.json` will therefore return a file rather than a 404. On missing-receipt crashes or `409` failures, continue to Steps 2–4 to check the real exit code and container logs.

2. Find `<execution-name>` for a crash, OOM kill, timeout, or `FALLBACK LOG SPILL`:
   - On a non-zero container exit, check CI logs for `[WARNING] launcher.cloudrun.client [<task-id>] Cloud Run Job execution failed: 409 Task <execution>-task0 failed with exit code: <N> ...` and drop the trailing `-task0`.
   - Otherwise (CI does not hold `roles/logging.viewer` and omits the execution ID at dispatch and on timeout), list recent executions with their container override args and match by UTC start time, `--cache-uri`, and `--task-id <task-id>`:

     ```bash
     gcloud run jobs executions list \
       --job=<job-name> \
       --region=<region> \
       --project=<project-id> \
       --limit=10 \
       --format='table(metadata.name,status.startTime,spec.template.spec.containers[0].args)'
     ```

3. Inspect the execution's container args (`--task-id`), exit code, and terminal condition (such as OOM or timeout). If the real exit code `<N>` is `137` (`SIGKILL` / OOM), confirm the terminal condition here and increase `runner_memory` in Terraform (default `8Gi`):

   ```bash
   gcloud run jobs executions describe <execution-name> \
     --region=<region> \
     --project=<project-id>
   ```

4. Read the latest worker logs in Cloud Logging (newest-first so `--freshness` applies and `--limit` keeps trailing failure lines; pipe to `tac` on Linux or `tail -r` on macOS to read in order, or replace `--freshness` with `timestamp>="..."` for older logs or `--order=asc`). Include `jsonPayload` alongside `textPayload` so structured platform or runtime log entries are not dropped (rebuilt worker lines also carry `[<task-id>]`):

   ```bash
   gcloud logging read \
     'resource.type="cloud_run_job" AND resource.labels.job_name="<job-name>" AND resource.labels.location="<region>" AND labels."run.googleapis.com/execution_name"="<execution-name>"' \
     --project=<project-id> \
     --freshness=2h \
     --limit=200 \
     --order=desc \
     --format='value(timestamp,severity,textPayload,jsonPayload)'
   ```

## Known Diagnostic Limitations

- **Ephemeral local Docker crash diagnostics:** `cm-logs/` is exported before `RUNNER_TEMP/codemender-cache-*` is deleted on exit, so completed runs (including `fix` exit `3`) preserve `runner.log` and `receipt.json`. However, container stdout/stderr pipes (including `FALLBACK LOG SPILL`) are still discarded, and timeouts send `SIGKILL` before `runner.log` or `receipt.json` can flush.
- **Limited Cloud Run context in CI logs:** execution IDs are omitted at dispatch and on timeout, Logs Explorer links and progress heartbeats are absent, and missing-receipt crashes report `exit code 1`.
- **Buffered `cm` output:** the worker buffers `cm` stdout and stderr until `cm` exits; an OOM kill or hard kill mid-run loses in-flight `cm` output even in Cloud Logging.
- **Late `runner.log` attachment:** `cm-worker` attaches the `runner.log` file handler after workspace setup (manifest fetch, bundle download, `git clone`, and finding fetch), so early setup failures append only the caught exception summary line.
- **No `cm` CLI verbosity flags:** `CODEMENDER_LOG_LEVEL` configures CI host runner logs and worker containers via `RunManifest.log_level`, but stops at the worker container and passes no extra verbosity flags to `cm` ([Log Verbosity](#log-verbosity-codemender_log_level)).
- **No GCS history across retries:** re-running on the same commit overwrites `runner.log` and `receipt.json` in place, and if a retry runs the same task ID and fails before overwriting its output, `cm-logs/` can export the prior attempt's output.

## Escalate an Issue

### What to Include

- **Environment and command:** CI host and backend (GitHub Actions + Cloud Run, GitHub Actions + local gVisor, or GitLab CI + Cloud Run), plus command (`find-diff`, `fix`, or `verify`).
- **Symptom and failing step:** where the run failed (CI step, worker container, or `cm`) and the exact error message, `cm-logs/summary.json`, or bounded failure tail (including any `FALLBACK LOG SPILL` header).
- **Run identifiers:** CI run or job URL (for internal escalation), approximate UTC timestamp, PR or MR number, target commit SHA (or `comment.commit_id` for GitHub `verify`), and task ID (`find`, `fix-finding-NNN`, or `verify-<id>`).
- **Configuration versions:** pinned action or template ref, `runner_image` tag or `@sha256:` digest, `container_runtime`, `fetch-depth` or `git_depth`, and whether `.codemender/config.yaml` or `.codemender/command_policy.yaml` is present.
- **Operator details (Cloud Run):** Cloud Run Job execution name, `cm --version` (if available), and redacted `receipt.json` and `runner.log` excerpts.
- **Reproducibility:** whether retrying reproduces the same failure.

### What to Redact or Never Share

- **Credentials and tokens:** `GITHUB_TOKEN`, `CODEMENDER_GITLAB_TOKEN`, `GITLAB_TOKEN`, `registry_token`, OIDC JWTs, Google Cloud ADC JSON files, API keys, and proxy credentials.
- **Bearer headers and signed URLs:** strip `Authorization` headers and any temporary pre-signed storage links.
- **Sensitive repository data:** source code snippets, diffs, proprietary file paths, and unpatched vulnerability details. Because `cm-logs/` artifacts (`tasks/<task-id>/runner.log`), GCS `runner.log`, and Cloud Logging can contain `cm` output, build logs, and code paths, inspect and redact them before sharing. On failed runs, the raw CI job log can also include the framed bounded `runner.log` failure tail, so inspect and redact CI job logs before sharing.
- **Private identifiers (for public issues):** internal GCP project IDs or numbers, internal hostnames, internal URLs, internal issue tracker IDs, email addresses, and customer names.

### Where to Send It

- **Internal teams (no GCP access):** send the non-secret run details (UTC timestamp, repo, PR or MR number, commit SHA, task ID, CI job link, and redacted `cm-logs/summary.json` or failure tail) to your team's GCP or platform operator so they can inspect Cloud Logging and GCS.
- **Public bug reports:** open a GitHub issue on `GoogleCloudPlatform/ai-security` after removing all secrets, private identifiers, and sensitive repository content.
- **Security vulnerabilities:** do not open a public GitHub issue. Follow the repository [Security Policy](../../../../SECURITY.md).
