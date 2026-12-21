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

# Governing: docs/openspec/specs/tech/components/artifact-cache/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/artifact-cache/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/artifact-cache/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/artifact-cache/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0005
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0006
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0007
# ADR: docs/adr/ADR-0002.md
"""Unit tests for Worker (`launcher.worker`) and `cm-worker` CLI entrypoint."""

import io
import json
import logging
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

from codemender.cm import CmAdapter
from codemender.log_format import (
    MAX_ERROR_SUMMARY_LENGTH,
    PACKAGE_LOGGERS,
    PackageScopedDebugFilter,
    extract_error_source,
    get_task_id,
    restore_log_levels,
    snapshot_log_levels,
)
from codemender.runner import DispatchResult
from codemender.runner.commands import find_diff
from codemender.runner.commands import fix
from codemender.runner.commands import init
from codemender.runner.commands import verify
from launcher.base import EXIT_EXECUTION_FAILURE
from launcher.base import EXIT_OK
from launcher.base import EXIT_USAGE_ERROR
from launcher.cache import ArtifactIntegrityError
from launcher.cache import ArtifactNotFoundError
from launcher.cache import CacheConfigurationError
from launcher.cache import CachePermissionError
from launcher.cache import CacheTransientError
from launcher.cache import InvalidCacheKeyError
from launcher.cache import LocalArtifactCache
from launcher.cache import RunManifest
from launcher.cache import ValidationError
from launcher.worker import DEFAULT_WORK_DIR
from launcher.worker import EXIT_SIGINT
from launcher.worker import EXIT_SIGTERM
from launcher.worker import main
from launcher.worker import Worker
from launcher.worker import WorkerConfig


def _create_repo_bundle(bundle_path: Path) -> Path:
  """Creates a synthetic repository `.bundle` archive for testing."""
  with tempfile.TemporaryDirectory() as td:
    repo = Path(td) / "repo"
    repo.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True
    )
    (repo / "scripts").mkdir()
    build_sh = repo / "scripts" / "build.sh"
    build_sh.write_text("#!/bin/sh\necho build-ok\n")
    build_sh.chmod(0o755)
    subprocess.run(
        ["git", "add", "."], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "init",
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "update-ref", "refs/remotes/origin/main", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "git",
            "bundle",
            "create",
            str(bundle_path),
            "HEAD",
            "origin/main",
            "main",
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )
  return bundle_path


class TestWorkerCliAndConfig(unittest.TestCase):
  """Tests for WorkerConfig.from_cli and cm-worker CLI entrypoint."""

  def test_from_cli_and_validators(self):
    cfg = WorkerConfig.from_cli(
        ["--cache-uri", "  file:///tmp/cache  ", "--task-id", "  find  "]
    )
    self.assertEqual(cfg.cache_uri, "file:///tmp/cache")
    self.assertEqual(cfg.task_id, "find")
    self.assertEqual(cfg.work_dir, DEFAULT_WORK_DIR)

    with tempfile.TemporaryDirectory() as tmp:
      tmp_path = Path(tmp)
      real_dir = tmp_path / "real_work"
      real_dir.mkdir()
      sym_dir = tmp_path / "sym_work"
      sym_dir.symlink_to(real_dir)
      regular_file = tmp_path / "regular_file"
      regular_file.write_text("file", encoding="utf-8")
      cache = LocalArtifactCache(tmp_path / "cache")

      w = Path("/tmp/work")
      u = "file:///cache"
      invalid_kwargs = [
          {"cache_uri": "", "task_id": "find", "work_dir": w},
          {"cache_uri": 123, "task_id": "find", "work_dir": w},
          {"cache_uri": None, "task_id": "find", "work_dir": w},
          {"cache_uri": True, "task_id": "find", "work_dir": w},
          {"cache_uri": u, "task_id": "", "work_dir": w},
          {"cache_uri": u, "task_id": 123, "work_dir": w},
          {"cache_uri": u, "task_id": None, "work_dir": w},
          {"cache_uri": u, "task_id": True, "work_dir": w},
          {"cache_uri": u, "task_id": ".", "work_dir": w},
          {"cache_uri": u, "task_id": "..", "work_dir": w},
          {"cache_uri": u, "task_id": "../escape", "work_dir": w},
          {"cache_uri": u, "task_id": "a/b", "work_dir": w},
          {"cache_uri": u, "task_id": "a\\b", "work_dir": w},
          {"cache_uri": u, "task_id": ".tmp.staging", "work_dir": w},
          {"cache_uri": u, "task_id": "find", "work_dir": sym_dir},
          {"cache_uri": u, "task_id": "find", "work_dir": regular_file},
          {"cache_uri": u, "task_id": "find", "work_dir": ""},
          {"cache_uri": u, "task_id": "find", "work_dir": "   "},
          {"cache_uri": u, "task_id": "find", "work_dir": "/tmp/work\x00bad"},
          {"cache_uri": u, "task_id": "find", "work_dir": 123},
      ]
      for kwargs in invalid_kwargs:
        with self.subTest(kwargs=kwargs), self.assertRaises(ValidationError):
          WorkerConfig(**kwargs)  # type: ignore[arg-type]

      for bad_work_dir in (
          "",
          "   ",
          "/tmp/work\x00bad",
          sym_dir,
          regular_file,
          123,
      ):
        with (
            self.subTest(bad_work_dir=bad_work_dir),
            self.assertRaises(ValidationError),
        ):
          Worker(cache, work_dir=bad_work_dir)  # type: ignore[arg-type]

  def test_cli_missing_or_invalid_args_return_2_with_clean_stdout(self):
    bad_argvs = [
        [],
        ["--cache-uri", "file:///tmp/cache"],
        ["--task-id", "find"],
        ["--cache-uri", "file:///tmp/cache", "--task-id", "../escape"],
        ["--cache-uri", "file://remotehost/tmp/cache", "--task-id", "find"],
        ["--cache-uri", "file:///tmp/cache", "--task-id", "find", "--unknown"],
    ]
    for argv in bad_argvs:
      with self.subTest(argv=argv):
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdout", stdout_buf),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
          rc = main(argv)
        self.assertEqual(rc, EXIT_USAGE_ERROR)
        self.assertEqual(stdout_buf.getvalue(), "")
        self.assertNotEqual(stderr_buf.getvalue().strip(), "")

  def test_cli_cache_open_errors_map_to_exit_codes(self):
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stdout", stdout_buf),
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.dict(sys.modules, {"gcsfs": None}),
    ):
      rc = main(
          ["--cache-uri", "gs://missing-gcsfs/prefix", "--task-id", "find"]
      )
    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    self.assertEqual(stdout_buf.getvalue(), "")

  def test_cli_end_to_end_local_file_uri_execution(self):
    with tempfile.TemporaryDirectory() as tmp:
      cache_dir, work_dir = Path(tmp) / "cache", Path(tmp) / "work"
      cache = LocalArtifactCache(cache_dir)
      cache.put_repo_archive(_create_repo_bundle(Path(tmp) / "repo.bundle"))
      cache.put_manifest(
          "find",
          RunManifest(
              command="find-diff",
              task_id="find",
              base_ref="origin/main",
              extra_args=("--no-init",),
          ),
      )
      adapter = CmAdapter("/fake/bin/cm")
      adapter._version = "0.9.0"

      def _fake_find(cfg, cm, emitter=None) -> DispatchResult:
        del emitter
        self.assertIs(cm, adapter)
        assert cfg.out is not None
        sarif = '{"version":"2.1.0","runs":[{"results":[{"ruleId":"R1"}]}]}'
        (cfg.out / "report.sarif").write_text(sarif, encoding="utf-8")
        (cfg.out / "report.md").write_text("# Summary\n", encoding="utf-8")
        return DispatchResult(EXIT_OK, None)

      stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
      argv = [
          "--cache-uri",
          cache_dir.as_uri(),
          "--task-id",
          "find",
          "--work-dir",
          str(work_dir),
      ]
      with (
          mock.patch.object(sys, "stdout", stdout_buf),
          mock.patch.object(sys, "stderr", stderr_buf),
          mock.patch.object(CmAdapter, "locate", return_value=adapter),
          mock.patch.object(
              find_diff, "run_with_result", side_effect=_fake_find
          ),
      ):
        self.assertEqual(main(argv), EXIT_OK)
      self.assertEqual(stdout_buf.getvalue(), "")
      receipt = cache.get_receipt("find")
      self.assertEqual((receipt.status, receipt.finding_count), ("SUCCESS", 1))
      self.assertEqual(
          receipt.artifacts,
          {
              "log": "tasks/find/output/runner.log",
              "sarif": "tasks/find/output/report.sarif",
              "report": "tasks/find/output/report.md",
          },
      )


class TestWorkerTaskExecution(unittest.TestCase):
  """Behavioral tests for Worker 4-step execution, stream isolation, signals."""

  def setUp(self):
    super().setUp()
    self._tmp = tempfile.TemporaryDirectory()
    self.addCleanup(self._tmp.cleanup)
    self.tmp_path = Path(self._tmp.name)
    self.cache_dir = self.tmp_path / "cache"
    self.work_dir = self.tmp_path / "work"
    self.cache = LocalArtifactCache(self.cache_dir)
    self.adapter = CmAdapter("/fake/bin/cm")

    self.archive_src = _create_repo_bundle(self.tmp_path / "repo.bundle")
    self.cache.put_repo_archive(self.archive_src)

  def test_local_file_execution_without_cloud_or_repohost_imports(self):
    self.cache.put_manifest("init", RunManifest(command="init", task_id="init"))
    self.adapter._version = "0.9.0"

    def _fake_init(
        cfg: init.InitConfig, adapter: CmAdapter, emitter=None
    ) -> DispatchResult:
      self.assertIs(adapter, self.adapter)
      self.assertIsNone(emitter)
      self.assertTrue((cfg.repo / ".git" / "HEAD").is_file())
      logging.getLogger("codemender.runner.commands.init").info(
          "init check [cm_binary] pass: init diagnostics"
      )
      return DispatchResult(EXIT_OK, None)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with (
        mock.patch.dict(
            sys.modules,
            {"gcsfs": None, "google.cloud": None, "repohost": None},
        ),
        mock.patch.object(sys, "stdout", stdout_buf),
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.object(
            CmAdapter, "locate", return_value=self.adapter
        ) as mock_locate,
        mock.patch.object(
            init, "run_with_result", side_effect=_fake_init
        ) as mock_init_run,
    ):
      worker = Worker(self.cache, work_dir=self.work_dir)
      rc = worker.run_task("init")
      self.assertIs(worker.adapter, self.adapter)
      rc2 = worker.run_task("init")

    mock_locate.assert_called_once()
    self.assertEqual(mock_init_run.call_count, 2)
    self.assertEqual(rc, EXIT_OK)
    self.assertEqual(rc2, EXIT_OK)
    self.assertEqual(stdout_buf.getvalue(), "")
    receipt = self.cache.get_receipt("init")
    self.assertEqual(receipt.status, "SUCCESS")
    self.assertEqual(receipt.exit_code, EXIT_OK)
    self.assertIsNone(receipt.error)
    log_text = self.cache.get_bytes(receipt.artifacts["log"]).decode("utf-8")
    self.assertIn("init check [cm_binary] pass", log_text)
    self.assertIn("init diagnostics", log_text)
    self.assertFalse(self.work_dir.exists())

  def test_find_diff_command_construction_and_stream_isolation(self):
    manifest = RunManifest(
        command="find-diff",
        task_id="find",
        base_ref="origin/main",
        diff_workers=4,
        log_level="debug",
        extra_args=("--no-init",),
    )
    self.cache.put_manifest("find", manifest)

    # Pre-populate stale file in work_dir to verify Step 1 cleanup.
    self.work_dir.mkdir(parents=True, exist_ok=True)
    (self.work_dir / "stale.txt").write_text("stale", encoding="utf-8")

    observed_workers: list[int] = []

    def _fake_find_diff(
        cfg: find_diff.FindDiffConfig, adapter: CmAdapter, emitter=None
    ) -> DispatchResult:
      self.assertIs(adapter, self.adapter)
      self.assertEqual(cfg.base, "origin/main")
      assert cfg.diff_workers is not None
      observed_workers.append(cfg.diff_workers)
      self.assertIsNotNone(cfg.out)
      assert cfg.out is not None
      self.assertTrue((cfg.repo / ".git" / "HEAD").is_file())
      build_sh = cfg.repo / "scripts" / "build.sh"
      self.assertEqual(build_sh.stat().st_mode & 0o777, 0o755)
      self.assertFalse((cfg.repo / "inputs").exists())
      self.assertFalse((cfg.repo / "out").exists())

      sarif_doc = {
          "version": "2.1.0",
          "runs": [{
              "results": [
                  {"ruleId": "R1", "message": {"text": "active 1"}},
                  {"ruleId": "R2", "message": {"text": "active 2"}},
                  {"ruleId": "R3", "properties": {"status": "DISMISSED"}},
              ]
          }],
      }
      (cfg.out / "report.sarif").write_text(
          json.dumps(sarif_doc), encoding="utf-8"
      )
      (cfg.out / "report.md").write_text("# Scan Summary\n", encoding="utf-8")
      if emitter is not None:
        emitter.stream.write("DUPLICATE_STDOUT_SARIF_PAYLOAD\n")
        emitter.stream.flush()
      logging.getLogger("codemender.runner.commands.find_diff").debug(
          "find-diff base=%s diff_workers=%d", cfg.base, cfg.diff_workers
      )
      return DispatchResult(EXIT_OK, None)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stdout", stdout_buf),
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.object(init, "run_with_result") as mock_init_run,
        mock.patch.object(
            find_diff, "run_with_result", side_effect=_fake_find_diff
        ) as mock_find_run,
    ):
      worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
      rc = worker.run_task("find")
      self.cache.put_manifest(
          "find-default",
          RunManifest(
              command="find-diff",
              task_id="find-default",
              base_ref="origin/main",
              diff_workers=None,
              extra_args=("--no-init",),
          ),
      )
      rc_default = worker.run_task("find-default")

    mock_init_run.assert_not_called()
    self.assertEqual(mock_find_run.call_count, 2)
    self.assertEqual(observed_workers, [4, find_diff.DEFAULT_DIFF_WORKERS])
    self.assertEqual(rc, EXIT_OK)
    self.assertEqual(rc_default, EXIT_OK)
    self.assertEqual(stdout_buf.getvalue(), "")
    receipt = self.cache.get_receipt("find")
    self.assertEqual(receipt.status, "SUCCESS")
    self.assertEqual(receipt.finding_count, 2)
    self.assertEqual(
        receipt.artifacts,
        {
            "log": "tasks/find/output/runner.log",
            "sarif": "tasks/find/output/report.sarif",
            "report": "tasks/find/output/report.md",
        },
    )
    log_text = self.cache.get_bytes(receipt.artifacts["log"]).decode("utf-8")
    self.assertIn("find-diff base=origin/main diff_workers=4", log_text)
    self.assertNotIn("DUPLICATE_STDOUT_SARIF_PAYLOAD", log_text)

  def test_fix_and_verify_tasks_and_no_fix_exit_3_disambiguation(self):
    sarif_file = self.tmp_path / "finding-001.sarif"
    sarif_file.write_text(
        '{"version": "2.1.0", "runs": [{"results": [{"ruleId": "R1"}]}]}',
        encoding="utf-8",
    )
    finding_key = self.cache.put_finding("finding-001", sarif_file)

    # 1. Successful fix task with CRLF binary diff bytes.
    raw_diff = b"diff --git a/a.c b/a.c\r\n--- a/a.c\r\n+++ b/a.c\r\n"

    def _fake_fix(
        cfg: fix.FixConfig, adapter: CmAdapter, emitter=None
    ) -> DispatchResult:
      self.assertIs(adapter, self.adapter)
      self.assertIsNotNone(cfg.finding)
      self.assertIsNotNone(cfg.out)
      assert cfg.finding is not None and cfg.out is not None
      self.assertEqual(cfg.finding.name, "finding-001.sarif")
      (cfg.out / f"{cfg.finding.stem}.diff").write_bytes(raw_diff)
      logging.getLogger("codemender.runner.commands.fix").info("fix succeeded")
      return DispatchResult(EXIT_OK, None)

    self.cache.put_manifest(
        "fix-001",
        RunManifest(command="fix", task_id="fix-001", finding_key=finding_key),
    )
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    with (
        mock.patch.object(
            init, "run_with_result", return_value=DispatchResult(EXIT_OK, None)
        ),
        mock.patch.object(fix, "run_with_result", side_effect=_fake_fix),
    ):
      self.assertEqual(worker.run_task("fix-001"), EXIT_OK)
    fix_receipt = self.cache.get_receipt("fix-001")
    self.assertEqual(fix_receipt.status, "SUCCESS")
    self.assertIsNone(fix_receipt.error)
    self.assertEqual(
        self.cache.get_bytes(fix_receipt.artifacts["patch"]), raw_diff
    )

    # 2. Clean `no_fix` (fix.run_with_result returns exit 3, error=None):
    # status="FAILURE", error=None.
    def _fake_nofix(
        cfg: fix.FixConfig, adapter: CmAdapter, emitter=None
    ) -> DispatchResult:
      del cfg, adapter, emitter
      logging.getLogger("codemender.runner.commands.fix").error(
          "No patch could be synthesized."
      )
      return DispatchResult(EXIT_EXECUTION_FAILURE, None)

    self.cache.put_manifest(
        "fix-002",
        RunManifest(command="fix", task_id="fix-002", finding_key=finding_key),
    )
    with (
        mock.patch.object(
            init, "run_with_result", return_value=DispatchResult(EXIT_OK, None)
        ),
        mock.patch.object(fix, "run_with_result", side_effect=_fake_nofix),
    ):
      self.assertEqual(worker.run_task("fix-002"), EXIT_EXECUTION_FAILURE)
    nofix_receipt = self.cache.get_receipt("fix-002")
    self.assertEqual(nofix_receipt.status, "FAILURE")
    self.assertEqual(nofix_receipt.exit_code, EXIT_EXECUTION_FAILURE)
    self.assertIsNone(nofix_receipt.error)
    self.assertEqual(
        nofix_receipt.artifacts, {"log": "tasks/fix-002/output/runner.log"}
    )

    # 3. Verify task dismissing a finding sets finding_count == 0.
    def _fake_verify(
        cfg: verify.VerifyConfig, adapter: CmAdapter, emitter=None
    ) -> DispatchResult:
      self.assertIs(adapter, self.adapter)
      assert cfg.finding is not None and cfg.out is not None
      dismissed = {
          "version": "2.1.0",
          "runs": [{
              "results": [
                  {"ruleId": "R1", "properties": {"status": "DISMISSED"}}
              ]
          }],
      }
      (cfg.out / cfg.sarif_file_name).write_text(
          json.dumps(dismissed), encoding="utf-8"
      )
      return DispatchResult(EXIT_OK, None)

    self.cache.put_manifest(
        "verify-001",
        RunManifest(
            command="verify", task_id="verify-001", finding_key=finding_key
        ),
    )
    with (
        mock.patch.object(
            init, "run_with_result", return_value=DispatchResult(EXIT_OK, None)
        ),
        mock.patch.object(verify, "run_with_result", side_effect=_fake_verify),
    ):
      self.assertEqual(worker.run_task("verify-001"), EXIT_OK)
    verify_receipt = self.cache.get_receipt("verify-001")
    self.assertEqual(verify_receipt.finding_count, 0)
    self.assertEqual(
        verify_receipt.artifacts["sarif"],
        "tasks/verify-001/output/finding-001.sarif",
    )

  def test_validation_and_tar_slip_errors_publish_exit_2_receipt(self):
    # Case 1: Invalid manifest missing finding_key for fix -> transit exit 2.
    self.cache.put_json(
        "tasks/bad-fix/input/manifest.json",
        {"command": "fix", "task_id": "bad-fix"},
    )
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    self.assertEqual(worker.run_task("bad-fix"), EXIT_USAGE_ERROR)
    receipt = self.cache.get_receipt("bad-fix")
    self.assertEqual(receipt.status, "FAILURE")
    self.assertEqual(receipt.exit_code, EXIT_USAGE_ERROR)
    self.assertTrue(receipt.error)
    self.assertEqual(extract_error_source(receipt.error), "transit")
    self.assertNotIn("\n", receipt.error or "")

    # Case 2: Non-canonical log_level in manifest.json fails with exit code 2.
    for idx, bad_level in enumerate(("getLogger", "trace", "critical")):
      task_id = f"bad-log-level-{idx}"
      with self.subTest(log_level=bad_level):
        self.cache.put_json(
            f"tasks/{task_id}/input/manifest.json",
            {"command": "init", "task_id": task_id, "log_level": bad_level},
        )
        self.assertEqual(worker.run_task(task_id), EXIT_USAGE_ERROR)
        bad_level_receipt = self.cache.get_receipt(task_id)
        self.assertEqual(bad_level_receipt.status, "FAILURE")
        self.assertEqual(bad_level_receipt.exit_code, EXIT_USAGE_ERROR)
        self.assertTrue(bad_level_receipt.error)
        self.assertEqual(extract_error_source(bad_level_receipt.error), "transit")
        self.assertNotIn("\n", bad_level_receipt.error or "")

    # Case 3: Corrupted repository bundle fails git clone -> runner exit 2.
    bad_bundle = self.tmp_path / "bad.bundle"
    bad_bundle.write_bytes(b"corrupted bundle data")
    self.cache.put_repo_archive(bad_bundle)
    self.cache.put_manifest("init", RunManifest(command="init", task_id="init"))
    self.assertEqual(worker.run_task("init"), EXIT_USAGE_ERROR)
    bundle_receipt = self.cache.get_receipt("init")
    self.assertEqual(bundle_receipt.status, "FAILURE")
    self.assertEqual(bundle_receipt.exit_code, EXIT_USAGE_ERROR)
    self.assertTrue(bundle_receipt.error)
    self.assertEqual(extract_error_source(bundle_receipt.error), "runner")
    self.assertNotIn("\n", bundle_receipt.error or "")

  def test_infrastructure_errors_and_fallback_log_spill(self):
    self.cache.put_manifest("init", RunManifest(command="init", task_id="init"))
    # Missing cm binary -> exit code 3 with runner:-tagged error (non-main thread).
    worker = Worker(self.cache, work_dir=self.work_dir)
    thread_rc: list[int] = []
    with mock.patch.object(CmAdapter, "locate", return_value=None):
      bg = threading.Thread(
          target=lambda: thread_rc.append(worker.run_task("init"))
      )
      bg.start()
      bg.join(timeout=5.0)
    self.assertEqual(thread_rc, [EXIT_EXECUTION_FAILURE])
    receipt = self.cache.get_receipt("init")
    self.assertEqual(receipt.exit_code, EXIT_EXECUTION_FAILURE)
    self.assertTrue(receipt.error)
    self.assertEqual(extract_error_source(receipt.error), "runner")
    self.assertNotIn("\n", receipt.error or "")

    # Cache error on Step 1 + output/receipt upload failure -> single log spill.
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.object(
            self.cache,
            "get_manifest",
            side_effect=CachePermissionError("403 forbidden"),
        ),
        mock.patch.object(
            self.cache,
            "put_task_output",
            side_effect=CacheTransientError("503 output"),
        ),
        mock.patch.object(
            self.cache,
            "put_receipt",
            side_effect=CacheTransientError("503 receipt"),
        ),
    ):
      rc = worker.run_task("init")

    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    self.assertEqual(stderr_buf.getvalue().count("=== [FALLBACK LOG SPILL:"), 1)
    self.assertIn("=== [END FALLBACK LOG SPILL] ===", stderr_buf.getvalue())

  def test_invalid_task_id_returns_2_and_spills_unpublishable_receipt(self):
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    for bad_task_id in ("", "../escape", "nested/task", ".tmp.staging"):
      with self.subTest(task_id=bad_task_id):
        stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(sys, "stdout", stdout_buf),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
          rc = worker.run_task(bad_task_id)
        self.assertEqual(rc, EXIT_USAGE_ERROR)
        self.assertEqual(stdout_buf.getvalue(), "")
        stderr_text = stderr_buf.getvalue()
        self.assertEqual(stderr_text.count("=== [FALLBACK LOG SPILL:"), 1)
        self.assertIn("Validation error:", stderr_text)
        self.assertIn("=== [END FALLBACK LOG SPILL] ===", stderr_text)
        self.assertFalse(self.work_dir.exists())

  def test_preemption_signals_terminate_child_group_and_flush_receipt(self):
    for sig, expected_rc in (
        (signal.SIGTERM, EXIT_SIGTERM),
        (signal.SIGINT, EXIT_SIGINT),
    ):
      task_id = f"sig-{sig.value}"
      with self.subTest(signal=sig, expected_rc=expected_rc):
        ready_event = threading.Event()

        def _slow_init(
            cfg: init.InitConfig,
            adapter: CmAdapter,
            emitter=None,
            *,
            event: threading.Event = ready_event,
        ) -> DispatchResult:
          del cfg, adapter, emitter
          logging.getLogger("codemender.runner.commands.init").info(
              "starting slow task"
          )
          event.set()
          time.sleep(30)
          return DispatchResult(EXIT_OK, None)

        self.cache.put_manifest(
            task_id, RunManifest(command="init", task_id=task_id)
        )
        worker = Worker(
            self.cache, work_dir=self.work_dir, adapter=self.adapter
        )

        def _trigger_signal(
            event: threading.Event = ready_event,
            signum: signal.Signals = sig,
        ) -> None:
          event.wait(timeout=5.0)
          os.kill(os.getpid(), signum)

        sender = threading.Thread(target=_trigger_signal, daemon=True)
        with mock.patch.object(init, "run_with_result", side_effect=_slow_init):
          sender.start()
          rc = worker.run_task(task_id)
          sender.join(timeout=2.0)

        self.assertEqual(rc, expected_rc)
        receipt = self.cache.get_receipt(task_id)
        self.assertEqual(receipt.status, "FAILURE")
        self.assertEqual(receipt.exit_code, expected_rc)
        self.assertTrue(receipt.error)
        self.assertEqual(extract_error_source(receipt.error), "runner")
        self.assertIn(sig.name, receipt.error or "")
        self.assertNotIn("\n", receipt.error or "")
        self.assertFalse(self.work_dir.exists())

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0005
  def test_run_task_formats_logs_with_task_id_and_scopes_debug_to_packages(
      self,
  ):
    before = snapshot_log_levels()
    self.addCleanup(restore_log_levels, before)
    logging.getLogger().setLevel(logging.WARNING)
    for pkg in PACKAGE_LOGGERS:
      logging.getLogger(pkg).setLevel(logging.ERROR)

    task_id = "find-ctx-1"
    self.cache.put_manifest(
        task_id,
        RunManifest(command="init", task_id=task_id, log_level="debug"),
    )
    explicit_third = logging.getLogger("thirdparty.http")
    orig_third_level = explicit_third.level
    self.addCleanup(explicit_third.setLevel, orig_third_level)
    explicit_third.setLevel(logging.DEBUG)
    observed: dict[str, object] = {}

    def _fake_init(cfg, adapter, emitter=None) -> DispatchResult:
      del cfg, adapter, emitter
      observed["task_id"] = get_task_id()
      observed["root_level"] = logging.getLogger().level
      observed["pkg_levels"] = {
          pkg: logging.getLogger(pkg).level for pkg in PACKAGE_LOGGERS
      }
      logging.getLogger("codemender.runner.commands.init").debug(
          "pkg-debug-msg"
      )
      logging.getLogger("third_party.noisy").debug("third-party-debug")
      logging.getLogger("third_party.noisy").info("third-party-info")
      explicit_third.debug("explicit-third-party-debug")
      explicit_third.info("explicit-third-party-info")
      return DispatchResult(EXIT_OK, None)

    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    with mock.patch.object(init, "run_with_result", side_effect=_fake_init):
      rc = worker.run_task(task_id)

    self.assertEqual(rc, EXIT_OK)
    self.assertEqual(observed["task_id"], task_id)
    self.assertEqual(observed["root_level"], logging.INFO)
    self.assertEqual(
        observed["pkg_levels"], {pkg: logging.DEBUG for pkg in PACKAGE_LOGGERS}
    )
    # Context and all logger levels are restored after run_task exits.
    self.assertIsNone(get_task_id())
    self.assertEqual(logging.getLogger().level, logging.WARNING)
    for pkg in PACKAGE_LOGGERS:
      self.assertEqual(logging.getLogger(pkg).level, logging.ERROR)

    log_text = self.cache.get_bytes(
        f"tasks/{task_id}/output/runner.log"
    ).decode("utf-8")
    self.assertRegex(
        log_text,
        re.compile(
            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z \[DEBUG\] "
            r"codemender\.runner\.commands\.init \[find-ctx-1\] pkg-debug-msg$",
            re.MULTILINE,
        ),
    )
    self.assertNotIn("third-party-debug", log_text)
    self.assertIn(
        "[INFO] third_party.noisy [find-ctx-1] third-party-info", log_text
    )
    self.assertNotIn("explicit-third-party-debug", log_text)
    self.assertIn(
        "[INFO] thirdparty.http [find-ctx-1] explicit-third-party-info",
        log_text,
    )

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0005
  def test_capture_runner_log_scoping_filter_and_restore_on_error(self):
    before = snapshot_log_levels()
    self.addCleanup(restore_log_levels, before)
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    log_path = self.tmp_path / "runner.log"
    root = logging.getLogger()

    # Valid non-debug level sets root level, resets package loggers to NOTSET,
    # and restores prior levels on exit.
    root.setLevel(logging.NOTSET)
    for pkg in PACKAGE_LOGGERS:
      logging.getLogger(pkg).setLevel(logging.ERROR)
    with worker._capture_runner_log(log_path, "warning"):
      self.assertEqual(root.level, logging.WARNING)
      for pkg in PACKAGE_LOGGERS:
        self.assertEqual(logging.getLogger(pkg).level, logging.NOTSET)
    self.assertEqual(root.level, logging.NOTSET)
    for pkg in PACKAGE_LOGGERS:
      self.assertEqual(logging.getLogger(pkg).level, logging.ERROR)

    # Debug mode attaches PackageScopedDebugFilter to suppress third-party
    # loggers that explicitly set DEBUG while keeping INFO and package DEBUG.
    third = logging.getLogger("thirdparty.http")
    orig_third_level = third.level
    self.addCleanup(third.setLevel, orig_third_level)
    third.setLevel(logging.DEBUG)
    handlers_before = list(root.handlers)
    with worker._capture_runner_log(log_path, "debug"):
      added = [h for h in root.handlers if h not in handlers_before]
      self.assertEqual(len(added), 1)
      self.assertTrue(
          any(isinstance(f, PackageScopedDebugFilter) for f in added[0].filters)
      )
      self.assertEqual(root.level, logging.INFO)
      for pkg in PACKAGE_LOGGERS:
        self.assertEqual(logging.getLogger(pkg).level, logging.DEBUG)
      third.debug("unexpected-third-debug")
      third.info("expected-third-info")
      logging.getLogger("codemender.worker_probe").debug("expected-pkg-debug")

    captured = log_path.read_text(encoding="utf-8")
    self.assertNotIn("unexpected-third-debug", captured)
    self.assertIn("[INFO] thirdparty.http expected-third-info", captured)
    self.assertIn("[DEBUG] codemender.worker_probe expected-pkg-debug", captured)

    # log_level=None leaves prior levels untouched.
    root.setLevel(logging.ERROR)
    logging.getLogger("launcher").setLevel(logging.DEBUG)
    with worker._capture_runner_log(log_path, None):
      self.assertEqual(root.level, logging.ERROR)
      self.assertEqual(logging.getLogger("launcher").level, logging.DEBUG)

    # Levels and handlers are restored even when the body raises.
    handlers_before = list(root.handlers)
    with self.assertRaisesRegex(RuntimeError, "boom"):
      with worker._capture_runner_log(log_path, "debug"):
        self.assertEqual(logging.getLogger("codemender").level, logging.DEBUG)
        raise RuntimeError("boom")
    self.assertEqual(root.level, logging.ERROR)
    self.assertEqual(logging.getLogger("launcher").level, logging.DEBUG)
    self.assertEqual(logging.getLogger("codemender").level, logging.ERROR)
    self.assertEqual(root.handlers, handlers_before)

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  def test_capture_runner_log_preserves_raw_multiline_diagnostics(self):
    before = snapshot_log_levels()
    self.addCleanup(restore_log_levels, before)
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    log_path = self.tmp_path / "runner_raw.log"
    raw_payload = "line1\nstd::vector<int>\n::error::x"

    with worker._capture_runner_log(log_path, "info"):
      logging.getLogger("codemender.runner.commands.find_diff").info(
          "%s", raw_payload
      )

    captured = log_path.read_text(encoding="utf-8")
    lines = captured.splitlines()
    self.assertEqual(len(lines), 3)
    self.assertTrue(lines[0].endswith("line1"))
    self.assertEqual(lines[1], "std::vector<int>")
    self.assertEqual(lines[2], "::error::x")

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  def test_fix_exit_3_source_prefixed_failures_and_clean_no_fix(self):
    sarif_file = self.tmp_path / "finding-001.sarif"
    sarif_file.write_text(
        '{"version": "2.1.0", "runs": [{"results": [{"ruleId": "R1"}]}]}',
        encoding="utf-8",
    )
    finding_key = self.cache.put_finding("finding-001", sarif_file)
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)

    cases = (
        ("clean-no-fix", DispatchResult(EXIT_EXECUTION_FAILURE, None), None),
        (
            "cm-failure",
            DispatchResult(
                EXIT_EXECUTION_FAILURE, "cm: 'cm fix' exited with code 1"
            ),
            "cm",
        ),
        (
            "timeout-failure",
            DispatchResult(
                EXIT_EXECUTION_FAILURE, "timeout: 'cm fix' timed out"
            ),
            "timeout",
        ),
        (
            "runner-failure",
            DispatchResult(
                EXIT_EXECUTION_FAILURE,
                "runner: repository has uncommitted changes",
            ),
            "runner",
        ),
        (
            "blank-error-fails-closed",
            DispatchResult(EXIT_EXECUTION_FAILURE, "   "),
            "runner",
        ),
    )
    for label, dispatch_res, expected_source in cases:
      with self.subTest(case=label):
        task_id = f"fix-{label}"
        self.cache.put_manifest(
            task_id,
            RunManifest(
                command="fix",
                task_id=task_id,
                finding_key=finding_key,
                extra_args=("--no-init",),
            ),
        )
        with mock.patch.object(
            fix, "run_with_result", return_value=dispatch_res
        ):
          rc = worker.run_task(task_id)
        self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
        receipt = self.cache.get_receipt(task_id)
        self.assertEqual(receipt.status, "FAILURE")
        self.assertEqual(receipt.exit_code, EXIT_EXECUTION_FAILURE)
        if expected_source is None:
          self.assertIsNone(receipt.error)
        else:
          self.assertIsNotNone(receipt.error)
          self.assertEqual(extract_error_source(receipt.error), expected_source)
          self.assertNotIn("\n", receipt.error or "")

    # Auto-init failure before fix propagates init's source tag directly.
    self.cache.put_manifest(
        "fix-init-timeout",
        RunManifest(
            command="fix", task_id="fix-init-timeout", finding_key=finding_key
        ),
    )
    with (
        mock.patch.object(
            init,
            "run_with_result",
            return_value=DispatchResult(
                EXIT_EXECUTION_FAILURE, "timeout: 'cm init --verify' timed out"
            ),
        ),
        mock.patch.object(fix, "run_with_result") as mock_fix,
    ):
      rc = worker.run_task("fix-init-timeout")
    mock_fix.assert_not_called()
    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    init_receipt = self.cache.get_receipt("fix-init-timeout")
    self.assertEqual(init_receipt.error, "timeout: 'cm init --verify' timed out")

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  def test_non_fix_exit_3_usage_and_unexpected_exit_codes_fail_closed(self):
    sarif_file = self.tmp_path / "finding-001.sarif"
    sarif_file.write_text(
        '{"version": "2.1.0", "runs": [{"results": [{"ruleId": "R1"}]}]}',
        encoding="utf-8",
    )
    finding_key = self.cache.put_finding("finding-001", sarif_file)
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)

    # 1. find-diff exit 3 with explicit error vs None (fail-closed runner:).
    for label, dispatch_res, expected_source, expected_rc in (
        (
            "find-cm-err",
            DispatchResult(
                EXIT_EXECUTION_FAILURE, "cm: 'cm find --diff' exited with code 1"
            ),
            "cm",
            EXIT_EXECUTION_FAILURE,
        ),
        (
            "find-none-fail-closed",
            DispatchResult(EXIT_EXECUTION_FAILURE, None),
            "runner",
            EXIT_EXECUTION_FAILURE,
        ),
        (
            "find-usage-explicit",
            DispatchResult(
                EXIT_USAGE_ERROR, "runner: --base must be a non-empty Git reference"
            ),
            "runner",
            EXIT_USAGE_ERROR,
        ),
        (
            "find-usage-fallback",
            DispatchResult(EXIT_USAGE_ERROR, None),
            "runner",
            EXIT_USAGE_ERROR,
        ),
        (
            "find-unexpected-rc",
            DispatchResult(42, None),
            "runner",
            EXIT_EXECUTION_FAILURE,
        ),
        (
            "find-unexpected-rc-with-error",
            DispatchResult(42, "cm: unexpected failure"),
            "cm",
            EXIT_EXECUTION_FAILURE,
        ),
    ):
      with self.subTest(case=label):
        self.cache.put_manifest(
            label,
            RunManifest(
                command="find-diff",
                task_id=label,
                base_ref="origin/main",
                extra_args=("--no-init",),
            ),
        )
        with mock.patch.object(
            find_diff, "run_with_result", return_value=dispatch_res
        ):
          rc = worker.run_task(label)
        self.assertEqual(rc, expected_rc)
        receipt = self.cache.get_receipt(label)
        self.assertEqual(receipt.status, "FAILURE")
        self.assertEqual(receipt.exit_code, expected_rc)
        self.assertIsNotNone(receipt.error)
        self.assertEqual(extract_error_source(receipt.error), expected_source)
        self.assertNotIn("\n", receipt.error or "")

    # 2. verify exit 3 with explicit error and None (fail-closed runner:).
    for label, dispatch_res, expected_source in (
        (
            "verify-timeout",
            DispatchResult(
                EXIT_EXECUTION_FAILURE, "timeout: 'cm verify' timed out"
            ),
            "timeout",
        ),
        (
            "verify-none-fail-closed",
            DispatchResult(EXIT_EXECUTION_FAILURE, None),
            "runner",
        ),
    ):
      with self.subTest(case=label):
        self.cache.put_manifest(
            label,
            RunManifest(
                command="verify",
                task_id=label,
                finding_key=finding_key,
                extra_args=("--no-init",),
            ),
        )
        with mock.patch.object(
            verify, "run_with_result", return_value=dispatch_res
        ):
          rc = worker.run_task(label)
        self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
        receipt = self.cache.get_receipt(label)
        self.assertEqual(receipt.status, "FAILURE")
        self.assertEqual(receipt.exit_code, EXIT_EXECUTION_FAILURE)
        self.assertIsNotNone(receipt.error)
        self.assertEqual(extract_error_source(receipt.error), expected_source)
        self.assertNotIn("\n", receipt.error or "")

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  def test_transit_and_runner_staging_errors_and_upload_failures(self):
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)

    # Staging validation errors split into transit (exit 2) vs runner (exit 2).
    staging_cases = (
        (
            "transit-not-found",
            ArtifactNotFoundError("missing manifest\nline 2"),
            EXIT_USAGE_ERROR,
            "transit",
        ),
        (
            "transit-integrity",
            ArtifactIntegrityError("bad json\r\ndetail"),
            EXIT_USAGE_ERROR,
            "transit",
        ),
        (
            "transit-invalid-key",
            InvalidCacheKeyError("bad key"),
            EXIT_USAGE_ERROR,
            "transit",
        ),
        (
            "runner-validation",
            ValidationError("bad manifest field\nline 2"),
            EXIT_USAGE_ERROR,
            "runner",
        ),
        (
            "runner-value-error",
            ValueError("bad value"),
            EXIT_USAGE_ERROR,
            "runner",
        ),
        (
            "runner-tar-error",
            tarfile.TarError("corrupt tar"),
            EXIT_USAGE_ERROR,
            "runner",
        ),
        (
            "transit-config-err",
            CacheConfigurationError("missing credentials"),
            EXIT_EXECUTION_FAILURE,
            "transit",
        ),
        (
            "transit-perm-err",
            CachePermissionError("403 forbidden"),
            EXIT_EXECUTION_FAILURE,
            "transit",
        ),
        (
            "transit-transient-err",
            CacheTransientError("503 unavailable"),
            EXIT_EXECUTION_FAILURE,
            "transit",
        ),
        (
            "runner-os-error",
            OSError("disk full\ndetail"),
            EXIT_EXECUTION_FAILURE,
            "runner",
        ),
    )
    for label, exc, expected_rc, expected_source in staging_cases:
      with self.subTest(case=label):
        with mock.patch.object(self.cache, "get_manifest", side_effect=exc):
          rc = worker.run_task(label)
        self.assertEqual(rc, expected_rc)
        receipt = self.cache.get_receipt(label)
        self.assertEqual(receipt.status, "FAILURE")
        self.assertEqual(receipt.exit_code, expected_rc)
        self.assertIsNotNone(receipt.error)
        self.assertEqual(extract_error_source(receipt.error), expected_source)
        self.assertNotIn("\n", receipt.error or "")
        self.assertNotIn("\r", receipt.error or "")

    # Step 4 output upload failure: ArtifactCacheError -> transit:, OSError -> runner:.
    for label, upload_exc, expected_source in (
        (
            "upload-transit",
            CacheTransientError("503 during upload\nretry exhausted"),
            "transit",
        ),
        (
            "upload-oserror",
            OSError("local read failure\nline 2"),
            "runner",
        ),
    ):
      with self.subTest(case=label):
        self.cache.put_manifest(
            label, RunManifest(command="init", task_id=label)
        )
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(sys, "stderr", stderr_buf),
            mock.patch.object(
                init,
                "run_with_result",
                return_value=DispatchResult(EXIT_OK, None),
            ),
            mock.patch.object(
                worker, "_upload_outputs", side_effect=upload_exc
            ),
        ):
          rc = worker.run_task(label)
        self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
        receipt = self.cache.get_receipt(label)
        self.assertEqual(receipt.status, "FAILURE")
        self.assertEqual(receipt.exit_code, EXIT_EXECUTION_FAILURE)
        self.assertEqual(extract_error_source(receipt.error), expected_source)
        self.assertIn("Output artifact upload failed:", receipt.error or "")
        self.assertNotIn("\n", receipt.error or "")
        self.assertIn("=== [FALLBACK LOG SPILL:", stderr_buf.getvalue())

    # Clean fix no-fix whose runner.log upload fails becomes a transit: error.
    sarif_file = self.tmp_path / "finding-upload.sarif"
    sarif_file.write_text(
        '{"version": "2.1.0", "runs": [{"results": [{"ruleId": "R1"}]}]}',
        encoding="utf-8",
    )
    finding_key = self.cache.put_finding("finding-upload", sarif_file)
    self.cache.put_manifest(
        "fix-upload-fail",
        RunManifest(
            command="fix",
            task_id="fix-upload-fail",
            finding_key=finding_key,
            extra_args=("--no-init",),
        ),
    )
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.object(
            fix,
            "run_with_result",
            return_value=DispatchResult(EXIT_EXECUTION_FAILURE, None),
        ),
        mock.patch.object(
            worker,
            "_upload_outputs",
            side_effect=CacheTransientError("503 on log upload"),
        ),
    ):
      rc = worker.run_task("fix-upload-fail")
    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    upload_fail_receipt = self.cache.get_receipt("fix-upload-fail")
    self.assertEqual(extract_error_source(upload_fail_receipt.error), "transit")
    self.assertIn("Output artifact upload failed:", upload_fail_receipt.error or "")

    # Upload failure after a classified command failure preserves the primary
    # cm: error rather than overwriting it with transit:.
    self.cache.put_manifest(
        "fix-cm-then-upload-fail",
        RunManifest(
            command="fix",
            task_id="fix-cm-then-upload-fail",
            finding_key=finding_key,
            extra_args=("--no-init",),
        ),
    )
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.object(
            fix,
            "run_with_result",
            return_value=DispatchResult(
                EXIT_EXECUTION_FAILURE, "cm: 'cm fix' exited with code 1"
            ),
        ),
        mock.patch.object(
            worker,
            "_upload_outputs",
            side_effect=CacheTransientError("503 on log upload"),
        ),
    ):
      rc = worker.run_task("fix-cm-then-upload-fail")
    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    preserved_receipt = self.cache.get_receipt("fix-cm-then-upload-fail")
    self.assertEqual(
        preserved_receipt.error, "cm: 'cm fix' exited with code 1"
    )
    self.assertIn("=== [FALLBACK LOG SPILL:", stderr_buf.getvalue())

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  def test_receipt_error_single_line_and_length_bounded_guarantee(self):
    worker = Worker(self.cache, work_dir=self.work_dir, adapter=self.adapter)
    self.cache.put_manifest(
        "multiline-err",
        RunManifest(
            command="find-diff",
            task_id="multiline-err",
            base_ref="origin/main",
            extra_args=("--no-init",),
        ),
    )
    noisy_error = "cm: line 1\nline 2\r\n" + ("x" * 700)
    with mock.patch.object(
        find_diff,
        "run_with_result",
        return_value=DispatchResult(EXIT_EXECUTION_FAILURE, noisy_error),
    ):
      rc = worker.run_task("multiline-err")
    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    receipt = self.cache.get_receipt("multiline-err")
    self.assertIsNotNone(receipt.error)
    assert receipt.error is not None
    self.assertEqual(extract_error_source(receipt.error), "cm")
    self.assertNotIn("\n", receipt.error)
    self.assertNotIn("\r", receipt.error)
    self.assertLessEqual(len(receipt.error), MAX_ERROR_SUMMARY_LENGTH)
    self.assertTrue(receipt.error.endswith("..."))

    # Unprefixed multi-line dispatch error falls back to single-line runner:.
    self.cache.put_manifest(
        "unprefixed-err",
        RunManifest(
            command="find-diff",
            task_id="unprefixed-err",
            base_ref="origin/main",
            extra_args=("--no-init",),
        ),
    )
    with mock.patch.object(
        find_diff,
        "run_with_result",
        return_value=DispatchResult(
            EXIT_EXECUTION_FAILURE, "unprefixed failure\nsecond line"
        ),
    ):
      rc = worker.run_task("unprefixed-err")
    self.assertEqual(rc, EXIT_EXECUTION_FAILURE)
    unprefixed_receipt = self.cache.get_receipt("unprefixed-err")
    self.assertEqual(
        unprefixed_receipt.error, "runner: unprefixed failure second line"
    )


if __name__ == "__main__":
  unittest.main()
