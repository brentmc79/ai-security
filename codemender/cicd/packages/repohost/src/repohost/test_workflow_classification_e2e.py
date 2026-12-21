# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007

"""Cross-package mixed-version E2E matrix tests (Worker + Launcher + Workflow)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any
import unittest
from unittest.mock import patch

from artifactstore.testing import InMemoryArtifactStore
import attrs
from codemender.cm import CmAdapter, CmResult, TokenUsage
from codemender.log_format import extract_error_source
from launcher.base import Launcher
from launcher.cache import (
    CacheTransientError,
    ExecutionReceipt,
    LocalArtifactCache,
)
from launcher.worker import Worker
from repohost.formatting import CELL_FAILED, CELL_NO_FIX
from repohost.models import SecurityGateState
from repohost.test_workflow_helpers import (
    make_change_context,
    make_sarif,
    summary_cell,
)
from repohost.testing import InMemoryRepoHost
from repohost.workflow import (
    FindStatus,
    VerifyStatus,
    Workflow,
    WorkflowConfig,
)


def _init_git_repo(repo_dir: Path) -> tuple[str, str]:
  """Creates a 2-commit Git repository and returns `(base_sha, head_sha)`."""
  repo_dir.mkdir(parents=True, exist_ok=True)
  env = {
      **os.environ,
      "GIT_CONFIG_GLOBAL": os.devnull,
      "GIT_CONFIG_NOSYSTEM": "1",
  }

  def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()

  _git("init", "-b", "main")
  _git("config", "user.name", "Matrix Tester")
  _git("config", "user.email", "tester@example.com")
  (repo_dir / "src").mkdir(parents=True, exist_ok=True)
  (repo_dir / "src" / "app.py").write_text(
      "def run(cmd):\n    return cmd\n", encoding="utf-8"
  )
  _git("add", ".")
  _git("commit", "-m", "base commit")
  base_sha = _git("rev-parse", "HEAD")

  (repo_dir / "src" / "app.py").write_text(
      "import os\n\ndef run(cmd):\n    return os.system(cmd)\n",
      encoding="utf-8",
  )
  _git("add", ".")
  _git("commit", "-m", "head commit")
  head_sha = _git("rev-parse", "HEAD")
  return base_sha, head_sha


@attrs.define(frozen=True)
class _TelemetryReceipt(ExecutionReceipt):
  """Forward-compatible receipt carrying an optional Telemetry `error_code`."""

  error_code: str | None = None


class _FakeCmAdapter(CmAdapter):
  """In-process `CmAdapter` exercising real runner commands without `cm`."""

  def __init__(
      self,
      *,
      home_dir: Path,
      find_sarif: dict[str, Any] | None = None,
      find_mode: str = "success",
      fix_mode: str = "no_fix",
      verify_mode: str = "success",
  ) -> None:
    super().__init__("cm")
    self._home_dir = home_dir
    self._find_sarif = find_sarif or make_sarif([
        {"path": "src/app.py", "line": 4, "fingerprint": "fp_default"}
    ])
    self._find_mode = find_mode
    self._fix_mode = fix_mode
    self._verify_mode = verify_mode
    self._findings: list[dict[str, Any]] = []

  def run(
      self,
      args: Sequence[str],
      cwd: str | None = None,
      env: dict[str, str] | None = None,
      timeout_sec: float | None = None,
  ) -> CmResult:
    del cwd, env, timeout_sec
    args_tuple = tuple(args)
    full_args = (self.binary, *args_tuple)
    if args_tuple == ("--version",):
      return CmResult(full_args, 0, "cm version 0.23.0\n", "", TokenUsage())

    cmd = args_tuple[0] if args_tuple else ""
    if cmd == "init":
      if "--verify" in args:
        return CmResult(
            full_args, 0, "  Results: 4 passed, 0 failed\n", "", TokenUsage()
        )
      cfg_dir = self._home_dir / ".codemender"
      cfg_dir.mkdir(parents=True, exist_ok=True)
      (cfg_dir / "config.yaml").write_text(
          "stock_default: true\n", encoding="utf-8"
      )
      return CmResult(full_args, 0, "initialized\n", "", TokenUsage())

    if cmd == "find":
      if self._find_mode == "cm_error":
        return CmResult(
            full_args,
            1,
            "",
            "RAW_FIND_STDERR_SECRET\n::error::inject\n",
            TokenUsage(),
        )
      if self._find_mode == "timeout":
        return CmResult(
            full_args,
            None,
            "",
            "RAW_FIND_TIMEOUT_TRACE\n",
            TokenUsage(),
            error="timed out after 1800.0 s",
            timed_out=True,
        )
      return CmResult(full_args, 0, "find ok\n", "", TokenUsage())

    if cmd == "report":
      if len(args) >= 2 and args[1] == "import":
        fid = f"cm-f-{len(self._findings) + 1}"
        self._findings.append({"finding_id": fid, "status": "OPEN"})
        return CmResult(
            full_args, 0, "Successfully imported 1 findings.\n", "", TokenUsage()
        )
      if "--format" in args:
        fmt = args[args.index("--format") + 1]
        if fmt == "sarif":
          return CmResult(
              full_args,
              0,
              json.dumps(self._find_sarif),
              "",
              TokenUsage(),
          )
        if fmt == "md":
          return CmResult(full_args, 0, "# Report\n", "", TokenUsage())
        if fmt == "json":
          return CmResult(
              full_args, 0, json.dumps(self._findings), "", TokenUsage()
          )
      return CmResult(full_args, 0, "", "", TokenUsage())

    if cmd == "fix":
      target_id = args[-1]
      if self._fix_mode == "no_fix":
        return CmResult(
            full_args, 0, f"No fix synthesized for {target_id}\n", "", TokenUsage()
        )
      if self._fix_mode == "cm_error":
        return CmResult(
            full_args,
            1,
            "",
            "RAW_CM_FIX_STDERR_SECRET\n::error::inject\n",
            TokenUsage(),
        )
      if self._fix_mode == "fixed_empty_diff":
        for item in self._findings:
          if item["finding_id"] == target_id:
            item["status"] = "FIXED"
        return CmResult(
            full_args, 0, "Marked FIXED without modifying files\n", "", TokenUsage()
        )
      if self._fix_mode == "timeout":
        return CmResult(
            full_args,
            None,
            "",
            "RAW_CM_FIX_TIMEOUT_TRACE\n",
            TokenUsage(),
            error="timed out after 3000.0 s",
            timed_out=True,
        )
      raise AssertionError(f"Unexpected fix_mode: {self._fix_mode!r}")

    if cmd == "verify":
      if self._verify_mode == "cm_error":
        return CmResult(
            full_args,
            1,
            "",
            "RAW_CM_VERIFY_STDERR_SECRET\n##[error]inject\n",
            TokenUsage(),
        )
      if self._verify_mode == "timeout":
        return CmResult(
            full_args,
            None,
            "",
            "RAW_CM_VERIFY_TIMEOUT_TRACE\n",
            TokenUsage(),
            error="timed out after 3000.0 s",
            timed_out=True,
        )
      return CmResult(full_args, 0, "verified\n", "", TokenUsage())

    raise AssertionError(f"Unexpected cm args: {args!r}")


class _InProcessWorkerLauncher(Launcher):
  """Concrete `Launcher` running real `Worker.run_task()` in-process."""

  def __init__(
      self,
      cache: LocalArtifactCache,
      work_root: Path,
      worker_factory: Callable[[str, LocalArtifactCache, Path], int],
  ) -> None:
    super().__init__(cache=cache)
    self._work_root = work_root
    self._worker_factory = worker_factory

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: int | None = None
  ) -> int:
    del timeout_seconds
    assert isinstance(self.cache, LocalArtifactCache)
    return self._worker_factory(task_id, self.cache, self._work_root / task_id)


class TestMixedVersionWorkerLauncherWorkflowMatrix(unittest.TestCase):
  """Mixed-version E2E matrix across `Worker`, `Launcher`, and `Workflow`."""

  def setUp(self) -> None:
    self.temp_dir = tempfile.TemporaryDirectory()
    self.root = Path(self.temp_dir.name)
    self.repo_dir = self.root / "repo"
    self.base_sha, self.head_sha = _init_git_repo(self.repo_dir)
    self.home_dir = self.root / "home"
    self.home_dir.mkdir(parents=True, exist_ok=True)
    self.change_ctx = make_change_context(
        change_id="77",
        base_sha=self.base_sha,
        head_sha=self.head_sha,
    )
    self.config = WorkflowConfig(
        workspace_dir=self.repo_dir,
        max_parallel=1,
    )

  def tearDown(self) -> None:
    self.temp_dir.cleanup()

  def _run_worker_with_mode(
      self,
      task_id: str,
      cache: LocalArtifactCache,
      work_dir: Path,
      *,
      find_sarif: dict[str, Any] | None = None,
      find_mode: str = "success",
      fix_mode: str = "no_fix",
      verify_mode: str = "success",
      missing_cm: bool = False,
      transit_error_on: str | None = None,
  ) -> int:
    """Executes real `Worker.run_task()` under isolated `HOME`."""
    adapter: CmAdapter | None = (
        None
        if missing_cm
        else _FakeCmAdapter(
            home_dir=self.home_dir,
            find_sarif=find_sarif,
            find_mode=find_mode,
            fix_mode=fix_mode,
            verify_mode=verify_mode,
        )
    )
    worker = Worker(cache=cache, work_dir=work_dir, adapter=adapter)
    with patch.dict(os.environ, {"HOME": str(self.home_dir)}, clear=False):
      if missing_cm:
        with patch.object(CmAdapter, "locate", return_value=None):
          return worker.run_task(task_id)
      if transit_error_on == "repo_archive":
        with patch.object(
            cache,
            "get_repo_archive",
            side_effect=CacheTransientError("GCS 503 fetching repo.bundle"),
        ):
          return worker.run_task(task_id)
      if transit_error_on == "finding":
        with patch.object(
            cache,
            "get_finding",
            side_effect=CacheTransientError("GCS 503 fetching finding SARIF"),
        ):
          return worker.run_task(task_id)
      return worker.run_task(task_id)

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_old_worker_exit3_null_error_compatibility_matrix(self) -> None:
    """Old Worker (`exit_code=3, error=None`) on fix, find-diff, and verify."""
    # 1. Old Worker `fix` exit 3 with error=None -> CELL_NO_FIX, spill suppressed.
    sarif = make_sarif([
        {"path": "src/app.py", "line": 4, "fingerprint": "fp_old_fix"}
    ])
    fix_cache = LocalArtifactCache(self.root / "old_fix_cache")

    def _old_fix_dispatch(
        task_id: str, cache: LocalArtifactCache, work_dir: Path
    ) -> int:
      if task_id == "find":
        return self._run_worker_with_mode(
            task_id, cache, work_dir, find_sarif=sarif
        )
      cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          b"OLD_WORKER_FIX_LOG_LINE\n",
      )
      cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="FAILURE",
              exit_code=3,
              command="fix",
              task_id=task_id,
              started_at="2026-01-01T00:00:00Z",
              completed_at="2026-01-01T00:00:05Z",
              duration_seconds=5.0,
              artifacts={"log": f"tasks/{task_id}/output/runner.log"},
              error=None,
          ),
      )
      return 3

    fix_host = InMemoryRepoHost(change_context=self.change_ctx)
    fix_launcher = _InProcessWorkerLauncher(
        fix_cache, self.root / "old_fix_work", _old_fix_dispatch
    )
    stderr_buf = io.StringIO()
    with patch("sys.stderr", stderr_buf):
      fix_out = Workflow(fix_host, fix_launcher, self.config).run_find()
    self.assertEqual(fix_out.status, FindStatus.ACTIONABLE)
    self.assertEqual(
        summary_cell(fix_host.current_summary or "", "fp_old_fix"), CELL_NO_FIX
    )
    self.assertNotIn("OLD_WORKER_FIX_LOG_LINE", stderr_buf.getvalue())

    # 2. Old Worker `find-diff` exit 3 with error=None -> generic gate, no raw log.
    find_cache = LocalArtifactCache(self.root / "old_find_cache")

    def _old_find_dispatch(
        task_id: str, cache: LocalArtifactCache, work_dir: Path
    ) -> int:
      del work_dir
      cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          b"OLD_WORKER_FIND_RAW_SECRET\nTraceback (most recent call last):\n",
      )
      cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="FAILURE",
              exit_code=3,
              command="find-diff",
              task_id=task_id,
              started_at="2026-01-01T00:00:00Z",
              completed_at="2026-01-01T00:00:05Z",
              duration_seconds=5.0,
              artifacts={"log": f"tasks/{task_id}/output/runner.log"},
              error=None,
          ),
      )
      return 3

    find_host = InMemoryRepoHost(change_context=self.change_ctx)
    find_launcher = _InProcessWorkerLauncher(
        find_cache, self.root / "old_find_work", _old_find_dispatch
    )
    find_wf = Workflow(find_host, find_launcher, self.config)
    stderr_buf = io.StringIO()
    with patch("sys.stderr", stderr_buf):
      find_out = find_wf.run_find()
    self.assertEqual(find_out.status, FindStatus.ERROR)
    self.assertEqual(
        find_host.latest_security_gate.state, SecurityGateState.ERROR
    )
    self.assertEqual(
        find_host.latest_security_gate.description,
        "CodeMender: Scan execution failed (see CI logs)",
    )
    self.assertNotIn("OLD_WORKER_FIND_RAW_SECRET", find_out.error or "")
    self.assertIn("no error details recorded in receipt", find_out.error or "")
    self.assertIn("OLD_WORKER_FIND_RAW_SECRET", stderr_buf.getvalue())

    # 3. Old Worker `verify` exit 3 with error=None -> generic reply, tail spilled.
    verify_cache = LocalArtifactCache(self.root / "old_verify_cache")

    def _old_verify_dispatch(
        task_id: str, cache: LocalArtifactCache, work_dir: Path
    ) -> int:
      del work_dir
      cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          b"OLD_WORKER_VERIFY_RAW_SECRET\n",
      )
      cache.put_receipt(
          task_id,
          ExecutionReceipt(
              status="FAILURE",
              exit_code=3,
              command="verify",
              task_id=task_id,
              started_at="2026-01-01T00:00:00Z",
              completed_at="2026-01-01T00:00:05Z",
              duration_seconds=5.0,
              artifacts={"log": f"tasks/{task_id}/output/runner.log"},
              error=None,
          ),
      )
      return 3

    verify_host = InMemoryRepoHost(change_context=self.change_ctx)
    verify_launcher = _InProcessWorkerLauncher(
        verify_cache, self.root / "old_verify_work", _old_verify_dispatch
    )
    store = InMemoryArtifactStore(
        {
            "finding_001": make_sarif([
                {"path": "src/app.py", "line": 4, "fingerprint": "finding_001"}
            ])
        },
        default_change_id="77",
    )
    stderr_buf = io.StringIO()
    with patch("sys.stderr", stderr_buf):
      verify_out = Workflow(
          verify_host, verify_launcher, self.config, artifact_store=store
      ).run_verify("c100", "finding_001", verify_reply_id="lock-1")
    self.assertEqual(verify_out.status, VerifyStatus.ERROR)
    self.assertIn("Verification worker failed", verify_out.error or "")
    reply = verify_host.replies[-1][1]
    self.assertIn("⚠️ **Verification failed** for finding finding_001.", reply)
    self.assertNotIn("OLD_WORKER_VERIFY_RAW_SECRET", reply)
    self.assertIn("OLD_WORKER_VERIFY_RAW_SECRET", stderr_buf.getvalue())

  # Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  def test_new_worker_fix_exit3_classification_matrix(self) -> None:
    """New Worker `fix` exit 3: clean no-fix vs cm/timeout/runner/transit."""
    sarif = make_sarif([
        {"path": "src/app.py", "line": 1, "fingerprint": "fp_clean_nofix"},
        {"path": "src/app.py", "line": 2, "fingerprint": "fp_cm_error"},
        {"path": "src/app.py", "line": 3, "fingerprint": "fp_cm_empty_diff"},
        {"path": "src/app.py", "line": 4, "fingerprint": "fp_timeout"},
        {"path": "src/app.py", "line": 5, "fingerprint": "fp_runner"},
        {"path": "src/app.py", "line": 6, "fingerprint": "fp_transit"},
    ])
    task_modes: Mapping[str, dict[str, Any]] = {
        "fix-finding-001": {"fix_mode": "no_fix"},
        "fix-finding-002": {"fix_mode": "cm_error"},
        "fix-finding-003": {"fix_mode": "fixed_empty_diff"},
        "fix-finding-004": {"fix_mode": "timeout"},
        "fix-finding-005": {"missing_cm": True},
        "fix-finding-006": {"transit_error_on": "finding"},
    }
    cache = LocalArtifactCache(self.root / "new_fix_cache")

    def _dispatch(
        task_id: str, target_cache: LocalArtifactCache, work_dir: Path
    ) -> int:
      if task_id == "find":
        return self._run_worker_with_mode(
            task_id, target_cache, work_dir, find_sarif=sarif
        )
      return self._run_worker_with_mode(
          task_id, target_cache, work_dir, **task_modes[task_id]
      )

    host = InMemoryRepoHost(change_context=self.change_ctx)
    launcher = _InProcessWorkerLauncher(
        cache, self.root / "new_fix_work", _dispatch
    )
    stderr_buf = io.StringIO()
    with patch("sys.stderr", stderr_buf):
      outcome = Workflow(host, launcher, self.config).run_find()

    self.assertEqual(outcome.status, FindStatus.ACTIONABLE)
    summary = host.current_summary or ""
    self.assertEqual(summary_cell(summary, "fp_clean_nofix"), CELL_NO_FIX)
    for failed_fp in (
        "fp_cm_error",
        "fp_cm_empty_diff",
        "fp_timeout",
        "fp_runner",
        "fp_transit",
    ):
      self.assertEqual(summary_cell(summary, failed_fp), CELL_FAILED)

    expected_sources = {
        "fix-finding-001": None,
        "fix-finding-002": "cm",
        "fix-finding-003": "cm",
        "fix-finding-004": "timeout",
        "fix-finding-005": "runner",
        "fix-finding-006": "transit",
    }
    spilled = stderr_buf.getvalue()
    self.assertNotIn("=== [runner.log tail: fix-finding-001", spilled)
    self.assertIn("RAW_CM_FIX_STDERR_SECRET", spilled)
    for task_id, expected_source in expected_sources.items():
      receipt = cache.get_receipt(task_id)
      self.assertEqual(receipt.exit_code, 3)
      self.assertEqual(extract_error_source(receipt.error), expected_source)
      if expected_source is None:
        self.assertIsNone(receipt.error)
      else:
        self.assertIsNotNone(receipt.error)
        self.assertNotIn("\n", receipt.error or "")
        self.assertNotIn("RAW_CM_FIX_STDERR_SECRET", receipt.error or "")
        self.assertIn(f"=== [runner.log tail: {task_id}", spilled)

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_new_worker_find_diff_exit3_templated_gate_matrix(self) -> None:
    """New Worker `find-diff` exit 3 across all four error source tags."""
    cases = (
        (
            "cm",
            {"find_mode": "cm_error"},
            "CodeMender: Scan failed during analysis (see CI logs)",
        ),
        (
            "timeout",
            {"find_mode": "timeout"},
            "CodeMender: Scan timed out (see CI logs)",
        ),
        (
            "runner",
            {"missing_cm": True},
            "CodeMender: Scan runner failed (see CI logs)",
        ),
        (
            "transit",
            {"transit_error_on": "repo_archive"},
            "CodeMender: Scan failed during artifact transit (see CI logs)",
        ),
    )
    for expected_source, kwargs, expected_gate_desc in cases:
      with self.subTest(source=expected_source):
        cache = LocalArtifactCache(self.root / f"find_cache_{expected_source}")
        launcher = _InProcessWorkerLauncher(
            cache,
            self.root / f"find_work_{expected_source}",
            lambda tid, c, wd, kw=kwargs: self._run_worker_with_mode(
                tid, c, wd, **kw
            ),
        )
        host = InMemoryRepoHost(change_context=self.change_ctx)
        wf = Workflow(host, launcher, self.config)
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
          outcome = wf.run_find()

        self.assertEqual(outcome.status, FindStatus.ERROR)
        self.assertEqual(
            host.latest_security_gate.state, SecurityGateState.ERROR
        )
        self.assertEqual(
            host.latest_security_gate.description, expected_gate_desc
        )
        self.assertIn(f"{expected_source}:", outcome.error or "")
        self.assertNotIn("RAW_FIND_STDERR_SECRET", outcome.error or "")
        self.assertNotIn("RAW_FIND_TIMEOUT_TRACE", outcome.error or "")
        self.assertNotIn("\n", outcome.error or "")
        self.assertIn("=== [runner.log tail: find", stderr_buf.getvalue())
        if expected_source == "cm":
          self.assertIn("RAW_FIND_STDERR_SECRET", stderr_buf.getvalue())

        receipt = cache.get_receipt("find")
        self.assertEqual(receipt.exit_code, 3)
        self.assertEqual(extract_error_source(receipt.error), expected_source)

        out_dir = self.root / f"find_out_{expected_source}"
        wf.export_artifacts(out_dir)
        summary = json.loads(
            (out_dir / "cm-logs/summary.json").read_text(encoding="utf-8")
        )
        self.assertEqual(summary["status"], "ERROR")
        self.assertIn(f"{expected_source}:", summary["error"])
        self.assertNotIn("RAW_FIND_STDERR_SECRET", summary["error"])

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_new_worker_verify_exit3_templated_reply_matrix(self) -> None:
    """New Worker `verify` exit 3 across all four error source tags."""
    store = InMemoryArtifactStore(
        {
            "finding_001": make_sarif([
                {"path": "src/app.py", "line": 4, "fingerprint": "finding_001"}
            ])
        },
        default_change_id="77",
    )
    cases = (
        (
            "cm",
            {"verify_mode": "cm_error"},
            "CodeMender verification encountered an error",
        ),
        (
            "timeout",
            {"verify_mode": "timeout"},
            "verification timed out",
        ),
        (
            "runner",
            {"missing_cm": True},
            "verification runner encountered an error",
        ),
        (
            "transit",
            {"transit_error_on": "finding"},
            "artifact transit failed",
        ),
    )
    for expected_source, kwargs, expected_clause in cases:
      with self.subTest(source=expected_source):
        cache = LocalArtifactCache(
            self.root / f"verify_cache_{expected_source}"
        )
        launcher = _InProcessWorkerLauncher(
            cache,
            self.root / f"verify_work_{expected_source}",
            lambda tid, c, wd, kw=kwargs: self._run_worker_with_mode(
                tid, c, wd, **kw
            ),
        )
        host = InMemoryRepoHost(change_context=self.change_ctx)
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
          outcome = Workflow(
              host, launcher, self.config, artifact_store=store
          ).run_verify("c100", "finding_001", verify_reply_id="lock-1")

        self.assertEqual(outcome.status, VerifyStatus.ERROR)
        self.assertEqual(extract_error_source(outcome.error), expected_source)
        self.assertNotIn("RAW_CM_VERIFY_STDERR_SECRET", outcome.error or "")
        self.assertNotIn("RAW_CM_VERIFY_TIMEOUT_TRACE", outcome.error or "")
        self.assertNotIn("\n", outcome.error or "")
        reply = host.replies[-1][1]
        self.assertIn(expected_clause, reply)
        self.assertNotIn("RAW_CM_VERIFY_STDERR_SECRET", reply)
        self.assertNotIn("##[error]", reply)
        self.assertIn(
            "=== [runner.log tail: verify-finding_001", stderr_buf.getvalue()
        )
        if expected_source == "cm":
          self.assertIn("RAW_CM_VERIFY_STDERR_SECRET", stderr_buf.getvalue())

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  def test_telemetry_error_code_receipt_fails_closed_through_workflow(
      self,
  ) -> None:
    """Telemetry-style `error_code` on exit 3 -> `CELL_FAILED` + tail spill."""
    sarif = make_sarif([
        {"path": "src/app.py", "line": 4, "fingerprint": "fp_telemetry"}
    ])
    cache = LocalArtifactCache(self.root / "telemetry_cache")
    telemetry_receipt = _TelemetryReceipt(
        status="FAILURE",
        exit_code=3,
        command="fix",
        task_id="fix-finding-001",
        started_at="2026-01-01T00:00:00Z",
        completed_at="2026-01-01T00:00:05Z",
        duration_seconds=5.0,
        artifacts={"log": "tasks/fix-finding-001/output/runner.log"},
        error=None,
        error_code="CM_TIMEOUT",
    )

    def _dispatch(
        task_id: str, target_cache: LocalArtifactCache, work_dir: Path
    ) -> int:
      if task_id == "find":
        return self._run_worker_with_mode(
            task_id, target_cache, work_dir, find_sarif=sarif
        )
      target_cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          b"TELEMETRY_ERROR_CODE_TAIL_LINE\n",
      )
      return 3

    orig_get_receipt = cache.get_receipt

    def _get_receipt(task_id: str) -> ExecutionReceipt:
      if task_id == "fix-finding-001":
        return telemetry_receipt
      return orig_get_receipt(task_id)

    host = InMemoryRepoHost(change_context=self.change_ctx)
    launcher = _InProcessWorkerLauncher(
        cache, self.root / "telemetry_work", _dispatch
    )
    stderr_buf = io.StringIO()
    with (
        patch.object(cache, "get_receipt", side_effect=_get_receipt),
        patch("sys.stderr", stderr_buf),
    ):
      outcome = Workflow(host, launcher, self.config).run_find()

    self.assertEqual(outcome.status, FindStatus.ACTIONABLE)
    self.assertEqual(
        summary_cell(host.current_summary or "", "fp_telemetry"), CELL_FAILED
    )
    self.assertIn("=== [runner.log tail: fix-finding-001", stderr_buf.getvalue())
    self.assertIn("TELEMETRY_ERROR_CODE_TAIL_LINE", stderr_buf.getvalue())


if __name__ == "__main__":
  unittest.main()
