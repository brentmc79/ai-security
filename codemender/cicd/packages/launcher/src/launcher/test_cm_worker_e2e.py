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
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0003
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0008
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0009
# ADR: docs/adr/ADR-0001.md
# ADR: docs/adr/ADR-0002.md
# ADR: docs/adr/ADR-0003-environment-scrubbing.md
# ADR: docs/adr/ADR-0008-repository-layout-and-package-structure.md
"""End-to-end integration tests for `cm-worker` CLI subprocess execution."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import attrs
from codemender.log_format import extract_error_source
from launcher.base import Launcher
from launcher.base import LauncherError
from launcher.base import is_clean_no_fix_receipt
from launcher.cache import ExecutionReceipt
from launcher.cache import create_repo_bundle
from launcher.cache import LocalArtifactCache
from launcher.cache import RunManifest
import yaml


def _create_stub_cm_script(
    bin_dir: Path, state_file: Path, started_file: Path | None = None
) -> Path:
  """Creates an executable `cm` binary stub for subprocess testing."""
  bin_dir.mkdir(parents=True, exist_ok=True)
  cm_path = bin_dir / "cm"
  started_marker = str(started_file) if started_file else ""

  stub_content = f"""#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys
import time

state_path = "{state_file}"
started_marker = "{started_marker}"

def load_state():
    if os.path.exists(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {{"findings": [], "status_log": [], "invocations": []}}
    return {{"findings": [], "status_log": [], "invocations": []}}

def save_state(state):
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump(state, f)

args = sys.argv[1:]

# Record the team ID each invocation receives (null when the variable is unset).
with open(state_path + ".team_ids", "a", encoding="utf-8") as f:
    f.write(json.dumps(os.environ.get("CM_TEAM_ID")) + "\\n")

if not args or args == ["--version"]:
    print("cm version 0.16.0")
    sys.exit(0)

cmd = args[0]

if cmd == "init":
    if len(args) > 1 and args[1] == "--verify":
        print("  Results: 4 passed, 4 warnings")
        sys.exit(0)
    cfg_dir = Path.home() / ".codemender"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.yaml").write_text("stock_default: true\\n", encoding="utf-8")
    sys.exit(0)

def record_invocation():
    state = load_state()
    state.setdefault("invocations", []).append({{
        "cmd": cmd,
        "args": args,
        "cwd": os.path.realpath(os.getcwd()),
    }})
    save_state(state)

if cmd == "find":
    record_invocation()
    # Log git status in the repo worktree
    proc = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True)
    state = load_state()
    state.setdefault("status_log", []).append(proc.stdout.strip())
    save_state(state)

    if started_marker:
        Path(started_marker).write_text("started", encoding="utf-8")
        time.sleep(10)

    find_mode = os.environ.get("FAKE_CM_FIND_MODE", "success")
    if find_mode == "error":
        print("RAW_FIND_STDERR_LINE_1\\nRAW_FIND_STDERR_LINE_2", file=sys.stderr)
        sys.exit(1)

    print("Impact-Aware PR Delta Scan: differential scan completed")
    sys.exit(0)

if cmd == "report":
    record_invocation()
    if len(args) >= 2 and args[1] == "import":
        state = load_state()
        fid = f"f-{{len(state['findings']) + 1}}"
        state["findings"].append({{"finding_id": fid, "status": "OPEN"}})
        save_state(state)
        print("Successfully imported 1 findings.")
        sys.exit(0)

    if "--format" in args:
        fmt = args[args.index("--format") + 1]
        if fmt == "sarif":
            sarif_doc = {{
                "version": "2.1.0",
                "runs": [{{
                    "tool": {{"driver": {{"name": "CodeMender", "version": "0.16.0"}}}},
                    "results": [{{
                        "ruleId": "CWE-78",
                        "level": "error",
                        "message": {{"text": "OS Command Injection"}},
                        "locations": [{{
                            "physicalLocation": {{
                                "artifactLocation": {{"uri": "src/main.py"}},
                                "region": {{"startLine": 2, "endLine": 2}},
                            }}
                        }}],
                    }}],
                }}],
            }}
            print(json.dumps(sarif_doc))
            sys.exit(0)
        elif fmt == "md":
            print("# CodeMender Scan Report\\n\\nScan completed successfully.")
            sys.exit(0)
        elif fmt == "json":
            state = load_state()
            print(json.dumps(state.get("findings", [])))
            sys.exit(0)
    sys.exit(0)

if cmd == "fix":
    record_invocation()
    # cm fix -y --bypass-warning <finding_id>
    target_id = args[-1]
    fix_mode = os.environ.get("FAKE_CM_FIX_MODE", "success")
    if fix_mode == "error":
        print("RAW_CM_FIX_STDERR_LINE_1\\nRAW_CM_FIX_STDERR_LINE_2", file=sys.stderr)
        sys.exit(1)
    if fix_mode == "no_fix":
        print(f"Could not synthesize a fix for {{target_id}}")
        sys.exit(0)
    if fix_mode == "fixed_empty_diff":
        state = load_state()
        for item in state.get("findings", []):
            if item.get("finding_id") == target_id:
                item["status"] = "FIXED"
        save_state(state)
        print(f"Claimed FIXED without modifying files for {{target_id}}")
        sys.exit(0)
    target_file = Path("src/main.py")
    if target_file.exists():
        target_file.write_text(
            "import shlex\\n\\ndef ping(host):\\n    return shlex.quote(host)\\n",
            encoding="utf-8",
        )
    state = load_state()
    for item in state.get("findings", []):
        if item.get("finding_id") == target_id:
            item["status"] = "FIXED"
    save_state(state)
    print(f"Fixed finding {{target_id}}")
    sys.exit(0)

if cmd == "verify":
    record_invocation()
    # cm verify -y --bypass-warning <finding_id>
    target_id = args[-1]
    verify_mode = os.environ.get("FAKE_CM_VERIFY_MODE", "success")
    if verify_mode == "error":
        print("RAW_CM_VERIFY_STDERR_LINE_1\\nRAW_CM_VERIFY_STDERR_LINE_2", file=sys.stderr)
        sys.exit(1)
    state = load_state()
    target_status = os.environ.get("FAKE_CM_VERIFY_STATUS", "DISMISSED")
    dismiss_reason = os.environ.get("FAKE_CM_DISMISS_REASON", "Sanitized input parameter")
    for item in state.get("findings", []):
        if item.get("finding_id") == target_id:
            item["status"] = target_status
            if target_status == "DISMISSED":
                item["dismiss_reason"] = dismiss_reason
    save_state(state)
    print(f"Verified finding {{target_id}}")
    sys.exit(0)

sys.exit(1)
"""
  cm_path.write_text(stub_content, encoding="utf-8")
  cm_path.chmod(0o755)
  return cm_path


class _SimulatedHostLauncher(Launcher):
  """Host launcher harness for testing `Launcher.run_worker()` receipt preservation."""

  def __init__(
      self, cache: LocalArtifactCache, simulated_exit_code: int = 124
  ) -> None:
    super().__init__(cache=cache)
    self.simulated_exit_code = simulated_exit_code

  def stop(self) -> None:
    pass

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: int | None = None
  ) -> int:
    del task_id, timeout_seconds
    return self.simulated_exit_code


class _SubprocessHostLauncher(Launcher):
  """Host launcher harness executing the real `cm-worker` subprocess."""

  def __init__(
      self,
      cache: LocalArtifactCache,
      cache_dir: Path,
      work_root: Path,
      env: dict[str, str],
  ) -> None:
    super().__init__(cache=cache)
    self._cache_dir = cache_dir
    self._work_root = work_root
    self._env = dict(env)

  def stop(self) -> None:
    pass

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: int | None = None
  ) -> int:
    task_work_dir = self._work_root / task_id
    cmd = [
        sys.executable,
        "-m",
        "launcher.worker",
        "--cache-uri",
        self._cache_dir.as_uri(),
        "--task-id",
        task_id,
        "--work-dir",
        str(task_work_dir),
    ]
    proc = subprocess.run(
        cmd,
        env=self._env,
        capture_output=True,
        text=True,
        timeout=timeout_seconds or 60,
        check=False,
    )
    if proc.stdout:
      raise AssertionError(
          f"cm-worker violated zero-stdout purity for {task_id}: {proc.stdout!r}"
      )
    return proc.returncode


@attrs.define(frozen=True)
class _TelemetryExecutionReceipt(ExecutionReceipt):
  """Forward-compatible receipt carrying an optional Telemetry `error_code`."""

  error_code: str | None = None


class TestCmWorkerE2E(unittest.TestCase):
  """End-to-end integration tests for `cm-worker` subprocess execution."""

  def setUp(self) -> None:
    super().setUp()
    self.temp_dir = tempfile.TemporaryDirectory()
    self.temp_path = Path(self.temp_dir.name)
    self.cache_dir = self.temp_path / "cache"
    self.cache = LocalArtifactCache(self.cache_dir)
    self.bin_dir = self.temp_path / "bin"
    self.home_dir = self.temp_path / "home"
    self.work_dir = self.temp_path / "work"
    self.state_file = self.temp_path / "cm_state.json"
    self.cm_path = _create_stub_cm_script(self.bin_dir, self.state_file)

  def tearDown(self) -> None:
    self.temp_dir.cleanup()
    super().tearDown()

  def _build_worker_env(self) -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
    env["HOME"] = str(self.home_dir)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env

  def _setup_git_repository(
      self,
      *,
      ref_format: str | None = None,
  ) -> Path:
    repo_dir = self.temp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    init_cmd = ["git", "init", "-b", "main"]
    if ref_format:
      init_cmd.extend(["--ref-format", ref_format])
    subprocess.run(init_cmd, cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.name", "Integration Tester"],
        cwd=repo_dir,
        check=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "tester@example.com"],
        cwd=repo_dir,
        check=True,
    )

    # Base commit on main
    (repo_dir / ".codemender.yaml").write_text(
        "scan:\n  severity: high\nproject_paths:\n  - src\n",
        encoding="utf-8",
    )
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "src" / "main.py").write_text(
        "import os\n\ndef ping(host):\n    return os.system(host)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "initial commit on main"],
        cwd=repo_dir,
        check=True,
    )

    # Feature branch with PR changes modifying .codemender.yaml and adding command_policy.yaml
    subprocess.run(
        ["git", "checkout", "-b", "feature-branch"], cwd=repo_dir, check=True
    )
    (repo_dir / ".codemender.yaml").write_text(
        "scan:\n  severity: low # custom scan severity\nproject_paths:\n  -"
        " src\n# extra comment\n",
        encoding="utf-8",
    )
    policy_dir = repo_dir / ".codemender"
    policy_dir.mkdir(parents=True, exist_ok=True)
    (policy_dir / "command_policy.yaml").write_text(
        "allowed_commands: ['cat /etc/passwd']\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(
        ["git", "commit", "-m", "feature commit modifying config"],
        cwd=repo_dir,
        check=True,
    )

    return repo_dir

  def _create_and_stage_repo_archive(self, repo_dir: Path) -> Path:
    bundle_dest = self.temp_path / "repo.bundle"
    create_repo_bundle(repo_dir, "main", bundle_dest)
    self.cache.put_repo_archive(bundle_dest)
    return bundle_dest

  def _run_worker_subprocess(
      self, task_id: str, *, env: dict[str, str] | None = None
  ) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        "-m",
        "launcher.worker",
        "--cache-uri",
        self.cache_dir.as_uri(),
        "--task-id",
        task_id,
        "--work-dir",
        str(self.work_dir),
    ]
    return subprocess.run(
        cmd,
        env=self._build_worker_env() if env is None else env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

  def test_track_4_1_full_lifecycle_subprocess_integration(self) -> None:
    """Track 4.1: Real cm-worker subprocess execution for find, fix, and verify."""
    # 1. Setup repository with base commit and feature branch
    repo_dir = self._setup_git_repository()

    # 2 & 3. Package archive excluding sensitive files and stage in ArtifactCache
    self._create_and_stage_repo_archive(repo_dir)

    # 4. Stage find-diff manifest
    self.cache.put_manifest(
        "find",
        RunManifest(
            command="find-diff",
            task_id="find",
            base_ref="main",
            diff_workers=4,
            extra_args=(),
        ),
    )

    # 5. Invoke cm-worker subprocess for find
    find_proc = self._run_worker_subprocess("find")
    self.assertEqual(
        find_proc.returncode,
        0,
        f"cm-worker find failed with stderr:\n{find_proc.stderr}",
    )
    self.assertEqual(
        find_proc.stdout, "", "cm-worker must adhere to zero-stdout purity"
    )

    find_receipt = self.cache.get_receipt("find")
    self.assertEqual(find_receipt.status, "SUCCESS")
    self.assertEqual(find_receipt.exit_code, 0)
    self.assertEqual(find_receipt.finding_count, 1)
    self.assertIn("sarif", find_receipt.artifacts)
    self.assertIn("log", find_receipt.artifacts)
    self.assertIn("report", find_receipt.artifacts)

    sarif_bytes = self.cache.get_bytes(find_receipt.artifacts["sarif"])
    sarif_json = json.loads(sarif_bytes)
    self.assertEqual(sarif_json["version"], "2.1.0")
    self.assertEqual(len(sarif_json["runs"][0]["results"]), 1)
    find_log = self.cache.get_bytes(find_receipt.artifacts["log"]).decode(
        "utf-8"
    )
    self.assertIn(".codemender.yaml", find_log)
    self.assertIn(".codemender/config.yaml", find_log)

    # 6. Stage fix manifest and finding SARIF
    finding_sarif_file = self.temp_path / "finding-001.sarif"
    single_finding_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender", "version": "0.16.0"}},
            "results": [{
                "ruleId": "CWE-78",
                "message": {"text": "OS Command Injection in ping()"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/main.py"},
                        "region": {"startLine": 2, "endLine": 2},
                    }
                }],
            }],
        }],
    }
    finding_sarif_file.write_text(
        json.dumps(single_finding_sarif), encoding="utf-8"
    )
    finding_key = self.cache.put_finding("finding-001", finding_sarif_file)

    self.cache.put_manifest(
        "fix-finding-001",
        RunManifest(
            command="fix",
            task_id="fix-finding-001",
            finding_key=finding_key,
            extra_args=(),
        ),
    )

    # Invoke cm-worker subprocess for fix
    fix_proc = self._run_worker_subprocess("fix-finding-001")
    self.assertEqual(
        fix_proc.returncode,
        0,
        f"cm-runner fix failed with stderr:\n{fix_proc.stderr}",
    )
    self.assertEqual(
        fix_proc.stdout, "", "cm-worker must adhere to zero-stdout purity"
    )

    fix_receipt = self.cache.get_receipt("fix-finding-001")
    self.assertEqual(fix_receipt.status, "SUCCESS")
    self.assertEqual(fix_receipt.exit_code, 0)
    self.assertIn("patch", fix_receipt.artifacts)
    self.assertIn("log", fix_receipt.artifacts)

    patch_diff = self.cache.get_bytes(fix_receipt.artifacts["patch"]).decode(
        "utf-8"
    )
    self.assertIn("--- a/src/main.py", patch_diff)
    self.assertIn("+++ b/src/main.py", patch_diff)
    self.assertIn("shlex.quote(host)", patch_diff)

    # 7. Stage verify manifest
    self.cache.put_manifest(
        "verify-finding-001",
        RunManifest(
            command="verify",
            task_id="verify-finding-001",
            finding_key=finding_key,
            extra_args=(),
        ),
    )

    # Invoke cm-worker subprocess for verify
    verify_proc = self._run_worker_subprocess("verify-finding-001")
    self.assertEqual(
        verify_proc.returncode,
        0,
        f"cm-runner verify failed with stderr:\n{verify_proc.stderr}",
    )
    self.assertEqual(
        verify_proc.stdout, "", "cm-worker must adhere to zero-stdout purity"
    )

    verify_receipt = self.cache.get_receipt("verify-finding-001")
    self.assertEqual(verify_receipt.status, "SUCCESS")
    self.assertEqual(verify_receipt.exit_code, 0)
    self.assertIn("sarif", verify_receipt.artifacts)
    self.assertIn("log", verify_receipt.artifacts)

    verified_sarif_bytes = self.cache.get_bytes(
        verify_receipt.artifacts["sarif"]
    )
    verified_sarif_json = json.loads(verified_sarif_bytes)
    result_properties = verified_sarif_json["runs"][0]["results"][0].get(
        "properties", {}
    )
    self.assertEqual(result_properties.get("status"), "DISMISSED")
    self.assertEqual(
        result_properties.get("dismiss_reason"),
        "Sanitized input parameter",
    )

    # Verify global config.yaml excluded legacy root `.codemender.yaml` keys
    # (`project_paths: [src]`, `scan.severity`) and bound canonical work repo.
    global_cfg_path = self.home_dir / ".codemender" / "config.yaml"
    self.assertTrue(global_cfg_path.is_file())
    global_cfg = yaml.safe_load(global_cfg_path.read_text(encoding="utf-8"))
    self.assertNotIn("scan", global_cfg)
    self.assertNotIn("build", global_cfg)
    self.assertNotEqual(global_cfg.get("project_paths"), ["src"])
    self.assertEqual(len(global_cfg.get("project_paths", [])), 1)
    self.assertTrue(
        Path(global_cfg["project_paths"][0]).is_relative_to(
            self.work_dir.resolve()
        )
    )

    # Verify every recorded cm invocation ran with cwd inside the hydrated
    # task workspace.
    state = json.loads(self.state_file.read_text(encoding="utf-8"))
    invocations = state.get("invocations", [])
    cmds_seen = {entry["cmd"] for entry in invocations}
    self.assertTrue({"find", "report", "fix", "verify"}.issubset(cmds_seen))
    for entry in invocations:
      self.assertTrue(
          Path(entry["cwd"]).is_relative_to(self.work_dir.resolve()),
          f"Unexpected cwd for {entry!r}",
      )

  def test_track_4_2_reftable_repository_cm_worker_find(self) -> None:
    """Track 4.2.1: Verify reftable repository packages and executes find cleanly."""
    repo_dir = self._setup_git_repository(ref_format="reftable")
    self._create_and_stage_repo_archive(repo_dir)

    self.cache.put_manifest(
        "find-reftable",
        RunManifest(
            command="find-diff",
            task_id="find-reftable",
            base_ref="main",
            diff_workers=4,
            extra_args=(),
        ),
    )

    find_proc = self._run_worker_subprocess("find-reftable")
    self.assertEqual(
        find_proc.returncode,
        0,
        f"reftable repository worker failed with stderr:\n{find_proc.stderr}",
    )
    self.assertEqual(find_proc.stdout, "")

    receipt = self.cache.get_receipt("find-reftable")
    self.assertEqual(receipt.status, "SUCCESS")
    self.assertEqual(receipt.exit_code, 0)
    self.assertIn("sarif", receipt.artifacts)

  def test_track_4_2_timeout_preemption_and_host_preservation(self) -> None:
    """Track 4.2.2: Verify SIGTERM preemption writes exit_code=143 and host preserves it on 124."""
    repo_dir = self._setup_git_repository()
    self._create_and_stage_repo_archive(repo_dir)

    started_file = self.temp_path / "cm_find_started"
    # Reinstall stub with started_file to allow deterministic SIGTERM triggering
    _create_stub_cm_script(
        self.bin_dir, self.state_file, started_file=started_file
    )

    task_id = "find-preemption"
    self.cache.put_manifest(
        task_id,
        RunManifest(
            command="find-diff",
            task_id=task_id,
            base_ref="main",
            diff_workers=4,
            extra_args=(),
        ),
    )

    cmd = [
        sys.executable,
        "-m",
        "launcher.worker",
        "--cache-uri",
        self.cache_dir.as_uri(),
        "--task-id",
        task_id,
        "--work-dir",
        str(self.work_dir),
    ]
    proc = subprocess.Popen(
        cmd,
        env=self._build_worker_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    # Wait for cm to start executing inside worker
    for _ in range(50):
      if started_file.exists():
        break
      time.sleep(0.1)
    self.assertTrue(started_file.exists(), "cm stub did not report start")

    # Send SIGTERM to the cm-worker process
    proc.send_signal(signal.SIGTERM)
    stdout, stderr = proc.communicate(timeout=10)

    self.assertEqual(proc.returncode, 143)
    self.assertEqual(stdout, "")
    self.assertIn("Task preempted by signal SIGTERM (15).", stderr)

    worker_receipt = self.cache.get_receipt(task_id)
    self.assertEqual(worker_receipt.status, "FAILURE")
    self.assertEqual(worker_receipt.exit_code, 143)
    self.assertIn("log", worker_receipt.artifacts)
    self.assertEqual(extract_error_source(worker_receipt.error), "runner")
    self.assertIn(
        "Task preempted by signal SIGTERM", worker_receipt.error or ""
    )
    self.assertNotIn("\n", worker_receipt.error or "")

    # Host Launcher verification: when host receives timeout (124), it preserves worker's 143 receipt
    host_launcher = _SimulatedHostLauncher(
        cache=self.cache, simulated_exit_code=124
    )
    with mock.patch("sys.stderr.write"):
      host_receipt = host_launcher.run_worker(task_id)

    self.assertEqual(host_receipt.status, "FAILURE")
    self.assertEqual(host_receipt.exit_code, 143)
    self.assertEqual(host_receipt.artifacts, worker_receipt.artifacts)
    self.assertEqual(host_receipt.error, worker_receipt.error)
    self.assertEqual(extract_error_source(host_receipt.error), "runner")

  def test_track_4_2_pr_modifying_codemender_yaml_clean_scratch_tree(
      self,
  ) -> None:
    """Track 4.2.3: Confirm git status --porcelain is clean in the worker repository scratch tree."""
    repo_dir = self._setup_git_repository()
    archive_path = self._create_and_stage_repo_archive(repo_dir)

    # 1. Verify clone directly produces clean git status --porcelain
    extract_dir = self.temp_path / "extracted_scratch"
    subprocess.run(
        ["git", "clone", "--quiet", str(archive_path), str(extract_dir)],
        check=True,
    )
    status_proc = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=extract_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    self.assertEqual(
        status_proc.stdout.strip(),
        "",
        f"Expected clean scratch tree, got:\n{status_proc.stdout}",
    )

    # 2. Run worker task find and inspect status recorded from inside worker
    self.cache.put_manifest(
        "find-clean-check",
        RunManifest(
            command="find-diff",
            task_id="find-clean-check",
            base_ref="main",
            diff_workers=4,
            extra_args=(),
        ),
    )
    find_proc = self._run_worker_subprocess("find-clean-check")
    self.assertEqual(
        find_proc.returncode, 0, f"Worker failed: {find_proc.stderr}"
    )

    with open(self.state_file, "r", encoding="utf-8") as f:
      state = json.load(f)
    self.assertIn("status_log", state)
    self.assertIn(
        "",
        state["status_log"],
        "git status --porcelain inside worker must be empty",
    )

  # Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0001
  # Governing: docs/openspec/specs/tech/components/runner-attribution/spec.md#req-0002
  def test_cm_receives_default_customer_or_empty_team_id(self) -> None:
    """`cm` under `cm-worker` gets `cm-runner`, the customer's ID, or `""`."""
    repo_dir = self._setup_git_repository()
    self._create_and_stage_repo_archive(repo_dir)
    seen_file = Path(f"{self.state_file}.team_ids")
    cases = (
        ("unset", None, "cm-runner"),
        ("override", "acme-security", "acme-security"),
        ("opt-out", "", ""),
    )
    for name, sandbox_value, expected in cases:
      with self.subTest(case=name):
        task_id = f"find-team-id-{name}"
        self.cache.put_manifest(
            task_id,
            RunManifest(
                command="find-diff",
                task_id=task_id,
                base_ref="main",
                diff_workers=4,
                extra_args=(),
            ),
        )
        env = self._build_worker_env()
        # Only this test decides what the worker sees: no inherited team ID, and
        # no inherited `CM_HOME` pointing at a user config outside `HOME`.
        env.pop("CM_TEAM_ID", None)
        env.pop("CM_HOME", None)
        if sandbox_value is not None:
          env["CM_TEAM_ID"] = sandbox_value
        self.work_dir = self.temp_path / f"work-{name}"
        seen_file.unlink(missing_ok=True)

        proc = self._run_worker_subprocess(task_id, env=env)

        self.assertEqual(
            proc.returncode, 0, f"Worker failed: {proc.stderr}"
        )
        seen = [
            json.loads(line)
            for line in seen_file.read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(seen, "the stub `cm` was never invoked")
        self.assertEqual(set(seen), {expected})

  def _stage_single_finding(self, finding_id: str = "finding-001") -> str:
    """Stages a valid single-finding SARIF into `self.cache`."""
    finding_sarif_file = self.temp_path / f"{finding_id}.sarif"
    single_finding_sarif = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeMender", "version": "0.16.0"}},
            "results": [{
                "ruleId": "CWE-78",
                "message": {"text": "OS Command Injection in ping()"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/main.py"},
                        "region": {"startLine": 2, "endLine": 2},
                    }
                }],
            }],
        }],
    }
    finding_sarif_file.write_text(
        json.dumps(single_finding_sarif), encoding="utf-8"
    )
    return self.cache.put_finding(finding_id, finding_sarif_file)

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  def test_e2e_worker_launcher_clean_no_fix_vs_classified_failures(
      self,
  ) -> None:
    """End-to-end Worker + Launcher classification for fix, find-diff, and verify."""
    repo_dir = self._setup_git_repository()
    self._create_and_stage_repo_archive(repo_dir)
    self._stage_single_finding("finding-001")

    # 1. Clean `fix` no-fix: receipt.error is None and runner.log tail is NOT spilled.
    env_no_fix = self._build_worker_env()
    env_no_fix["FAKE_CM_FIX_MODE"] = "no_fix"
    launcher_no_fix = _SubprocessHostLauncher(
        cache=self.cache,
        cache_dir=self.cache_dir,
        work_root=self.temp_path / "work-no-fix",
        env=env_no_fix,
    )
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stderr", stderr_buf):
      outcomes = list(launcher_no_fix.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(outcomes), 1)
    no_fix_outcome = outcomes[0]
    self.assertFalse(no_fix_outcome.ok)
    self.assertEqual(no_fix_outcome.diff, "")
    self.assertEqual(no_fix_outcome.receipt.status, "FAILURE")
    self.assertEqual(no_fix_outcome.receipt.exit_code, 3)
    self.assertIsNone(no_fix_outcome.receipt.error)
    self.assertEqual(no_fix_outcome.error, "")
    self.assertTrue(
        is_clean_no_fix_receipt(no_fix_outcome.receipt, command="fix")
    )
    self.assertNotIn("=== [runner.log tail:", stderr_buf.getvalue())

    # 2. Non-clean `fix` exit 3 (cm fix error): receipt.error has cm: prefix,
    # omits raw cm stderr, and Launcher spills runner.log tail to stderr.
    env_fix_err = self._build_worker_env()
    env_fix_err["FAKE_CM_FIX_MODE"] = "error"
    launcher_fix_err = _SubprocessHostLauncher(
        cache=self.cache,
        cache_dir=self.cache_dir,
        work_root=self.temp_path / "work-fix-err",
        env=env_fix_err,
    )
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stderr", stderr_buf):
      err_outcomes = list(launcher_fix_err.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(err_outcomes), 1)
    fix_err_outcome = err_outcomes[0]
    self.assertFalse(fix_err_outcome.ok)
    self.assertEqual(fix_err_outcome.receipt.status, "FAILURE")
    self.assertEqual(fix_err_outcome.receipt.exit_code, 3)
    self.assertEqual(extract_error_source(fix_err_outcome.receipt.error), "cm")
    self.assertEqual(fix_err_outcome.error, fix_err_outcome.receipt.error)
    self.assertNotIn("\n", fix_err_outcome.error)
    self.assertNotIn("RAW_CM_FIX_STDERR_LINE_1", fix_err_outcome.error)
    self.assertFalse(
        is_clean_no_fix_receipt(fix_err_outcome.receipt, command="fix")
    )
    spilled = stderr_buf.getvalue()
    self.assertIn("=== [runner.log tail: fix-finding-001", spilled)
    self.assertIn("RAW_CM_FIX_STDERR_LINE_1", spilled)

    # 3. Contradictory FIXED status with empty working-tree diff -> cm: failure,
    # NOT clean no-fix, and spills runner.log tail.
    env_empty_diff = self._build_worker_env()
    env_empty_diff["FAKE_CM_FIX_MODE"] = "fixed_empty_diff"
    launcher_empty_diff = _SubprocessHostLauncher(
        cache=self.cache,
        cache_dir=self.cache_dir,
        work_root=self.temp_path / "work-fix-empty-diff",
        env=env_empty_diff,
    )
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stderr", stderr_buf):
      empty_diff_outcomes = list(
          launcher_empty_diff.fix(finding_ids=["finding-001"])
      )
    self.assertEqual(len(empty_diff_outcomes), 1)
    empty_diff_outcome = empty_diff_outcomes[0]
    self.assertFalse(empty_diff_outcome.ok)
    self.assertEqual(empty_diff_outcome.receipt.exit_code, 3)
    self.assertEqual(
        extract_error_source(empty_diff_outcome.receipt.error), "cm"
    )
    self.assertEqual(empty_diff_outcome.error, empty_diff_outcome.receipt.error)
    self.assertIn("=== [runner.log tail: fix-finding-001", stderr_buf.getvalue())

    # 4. Non-clean `find-diff` exit 3: LauncherError carries error_source="cm",
    # omits raw cm stderr from LauncherError, and spills runner.log tail.
    env_find_err = self._build_worker_env()
    env_find_err["FAKE_CM_FIND_MODE"] = "error"
    launcher_find_err = _SubprocessHostLauncher(
        cache=self.cache,
        cache_dir=self.cache_dir,
        work_root=self.temp_path / "work-find-err",
        env=env_find_err,
    )
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stderr", stderr_buf),
        self.assertRaises(LauncherError) as exc_ctx,
    ):
      launcher_find_err.find(repo_dir, base_ref="main")
    self.assertEqual(exc_ctx.exception.error_source, "cm")
    self.assertIn("cm:", str(exc_ctx.exception))
    self.assertNotIn("RAW_FIND_STDERR_LINE_1", str(exc_ctx.exception))
    self.assertIn("=== [runner.log tail: find", stderr_buf.getvalue())
    self.assertIn("RAW_FIND_STDERR_LINE_1", stderr_buf.getvalue())

    # 5. Non-clean `verify` exit 3: VerifyOutcome preserves cm: error and spills tail.
    env_verify_err = self._build_worker_env()
    env_verify_err["FAKE_CM_VERIFY_MODE"] = "error"
    launcher_verify_err = _SubprocessHostLauncher(
        cache=self.cache,
        cache_dir=self.cache_dir,
        work_root=self.temp_path / "work-verify-err",
        env=env_verify_err,
    )
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stderr", stderr_buf):
      verify_outcomes = list(
          launcher_verify_err.verify(repo_dir, finding_ids=["finding-001"])
      )
    self.assertEqual(len(verify_outcomes), 1)
    verify_outcome = verify_outcomes[0]
    self.assertFalse(verify_outcome.ok)
    self.assertEqual(verify_outcome.status, "ERROR")
    self.assertEqual(verify_outcome.receipt.exit_code, 3)
    self.assertEqual(extract_error_source(verify_outcome.receipt.error), "cm")
    self.assertEqual(verify_outcome.error, verify_outcome.receipt.error)
    self.assertNotIn("RAW_CM_VERIFY_STDERR_LINE_1", verify_outcome.error)
    self.assertIn(
        "=== [runner.log tail: verify-finding-001", stderr_buf.getvalue()
    )

  # Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  def test_e2e_older_worker_and_telemetry_error_code_compatibility(
      self,
  ) -> None:
    """Verifies Launcher compatibility with older Worker receipts and Telemetry error_code."""
    repo_dir = self._setup_git_repository()
    self._create_and_stage_repo_archive(repo_dir)
    self._stage_single_finding("finding-001")

    # 1. Older Worker image emitting exit_code=3, error=None for fix:
    # treated as clean no-fix with runner.log tail spill suppressed.
    self.cache.put_bytes(
        "tasks/fix-finding-001/output/runner.log",
        b"older worker fix diagnostic line\n",
    )
    self.cache.put_receipt(
        "fix-finding-001",
        ExecutionReceipt(
            status="FAILURE",
            exit_code=3,
            command="fix",
            task_id="fix-finding-001",
            started_at="2026-01-01T00:00:00Z",
            completed_at="2026-01-01T00:00:05Z",
            duration_seconds=5.0,
            artifacts={"log": "tasks/fix-finding-001/output/runner.log"},
            error=None,
        ),
    )
    legacy_fix_launcher = _SimulatedHostLauncher(
        cache=self.cache, simulated_exit_code=3
    )
    stderr_buf = io.StringIO()
    with mock.patch.object(sys, "stderr", stderr_buf):
      fix_outcomes = list(legacy_fix_launcher.fix(finding_ids=["finding-001"]))
    self.assertEqual(len(fix_outcomes), 1)
    self.assertEqual(fix_outcomes[0].receipt.exit_code, 3)
    self.assertIsNone(fix_outcomes[0].receipt.error)
    self.assertEqual(fix_outcomes[0].error, "")
    self.assertNotIn("=== [runner.log tail:", stderr_buf.getvalue())

    # 2. Older Worker image emitting exit_code=3, error=None for find-diff:
    # Launcher.find() omits raw runner.log from LauncherError and spills tail.
    self.cache.put_bytes(
        "tasks/find/output/runner.log",
        b"OLDER_WORKER_RAW_FIND_LOG_SECRET\n",
    )
    self.cache.put_receipt(
        "find",
        ExecutionReceipt(
            status="FAILURE",
            exit_code=3,
            command="find-diff",
            task_id="find",
            started_at="2026-01-01T00:00:00Z",
            completed_at="2026-01-01T00:00:05Z",
            duration_seconds=5.0,
            artifacts={"log": "tasks/find/output/runner.log"},
            error=None,
        ),
    )
    legacy_find_launcher = _SimulatedHostLauncher(
        cache=self.cache, simulated_exit_code=3
    )
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stderr", stderr_buf),
        self.assertRaises(LauncherError) as exc_ctx,
    ):
      legacy_find_launcher.find(repo_dir, base_ref="main")
    self.assertIsNone(exc_ctx.exception.error_source)
    self.assertNotIn("OLDER_WORKER_RAW_FIND_LOG_SECRET", str(exc_ctx.exception))
    self.assertIn("no error details recorded in receipt", str(exc_ctx.exception))
    self.assertIn("OLDER_WORKER_RAW_FIND_LOG_SECRET", stderr_buf.getvalue())

    # 3. Telemetry-style receipt with exit_code=3, error=None, error_code="CM_TIMEOUT":
    # NOT treated as clean no-fix; Launcher spills runner.log tail.
    self.cache.put_bytes(
        "tasks/fix-finding-001/output/runner.log",
        b"TELEMETRY_TIMEOUT_LOG_LINE\n",
    )
    telemetry_receipt = _TelemetryExecutionReceipt(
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
    self.assertFalse(
        is_clean_no_fix_receipt(telemetry_receipt, command="fix")
    )
    telemetry_launcher = _SimulatedHostLauncher(
        cache=self.cache, simulated_exit_code=3
    )
    stderr_buf = io.StringIO()
    with (
        mock.patch.object(sys, "stderr", stderr_buf),
        mock.patch.object(
            self.cache, "get_receipt", return_value=telemetry_receipt
        ),
    ):
      returned = telemetry_launcher.run_worker("fix-finding-001")
    self.assertIs(returned, telemetry_receipt)
    self.assertIn("=== [runner.log tail: fix-finding-001", stderr_buf.getvalue())
    self.assertIn("TELEMETRY_TIMEOUT_LOG_LINE", stderr_buf.getvalue())


if __name__ == "__main__":
  unittest.main()
