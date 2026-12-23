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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005

"""Unit tests for Workflow.run_verify hydration, staging, and replies."""

from collections.abc import Sequence
import hashlib
import io
import json
from pathlib import Path
import tempfile
from typing import Any, Optional
import unittest
from unittest.mock import MagicMock, patch

from artifactstore.testing import InMemoryArtifactStore
from codemender.cm import Finding
from codemender.log_format import scoped_stderr_logging
from codemender.sarif import SarifDocument
from launcher import validators
from launcher.base import Launcher, LauncherError
from launcher.cache import safe_git_run
from launcher.cache.local import LocalArtifactCache
from launcher.cache.models import ExecutionReceipt
from repohost import export as export_mod
from repohost.formatting import (
    CELL_DISMISSED,
    CELL_PATCH,
    CELL_SUGGESTED,
    STICKY_SUMMARY_MARKER,
    VERIFY_TAG_RE,
    default_render_summary,
    verify_tag,
)
from repohost.models import Comment, RepoHostError
from repohost.store import ArtifactStoreError
from repohost.test_workflow_helpers import (
    RecordingLauncher,
    make_change_context,
    make_comment,
    make_sarif,
    make_verify_outcome,
)
from repohost.testing import InMemoryRepoHost
from repohost.workflow import (
    VerifyStatus,
    Workflow,
    WorkflowConfig,
    WorkflowVerifyOutcome,
)


def sample_sarif(finding_id: str = "finding_001") -> dict[str, Any]:
  """Builds a canonical single-result SARIF dict for verify tests."""
  return make_sarif(
      [{
          "fingerprint": finding_id,
          "path": "src/archive/unpack.py",
          "line": 18,
          "end_line": 19,
          "rule_id": "CWE-78",
          "level": "error",
          "message": "OS Command Injection in unpack.py",
      }],
      include_rules=True,
  )


def init_git_repo(repo_dir: Path) -> tuple[str, str]:
  """Creates a 2-commit Git repository and returns ``(base_sha, head_sha)``."""
  repo_dir.mkdir(parents=True, exist_ok=True)
  safe_git_run(["init", "-b", "main"], cwd=repo_dir, check=True)
  (repo_dir / "README.md").write_text("base\n", encoding="utf-8")
  safe_git_run(["add", "."], cwd=repo_dir, check=True)
  safe_git_run(["commit", "-m", "base commit"], cwd=repo_dir, check=True)
  base_sha = (
      safe_git_run(["rev-parse", "HEAD"], cwd=repo_dir, check=True)
      .stdout.decode("utf-8")
      .strip()
  )

  safe_git_run(["checkout", "-b", "feature"], cwd=repo_dir, check=True)
  target = repo_dir / "src" / "archive" / "unpack.py"
  target.parent.mkdir(parents=True, exist_ok=True)
  target.write_text("import os\nos.system('id')\n", encoding="utf-8")
  safe_git_run(["add", "."], cwd=repo_dir, check=True)
  safe_git_run(["commit", "-m", "feature commit"], cwd=repo_dir, check=True)
  head_sha = (
      safe_git_run(["rev-parse", "HEAD"], cwd=repo_dir, check=True)
      .stdout.decode("utf-8")
      .strip()
  )
  return base_sha, head_sha


def clone_staged_bundle(
    cache: LocalArtifactCache, work_root: Path
) -> tuple[str, Path]:
  """Clones ``shared/repo.bundle`` via ``Worker._prepare_workspace`` steps."""
  bundle_dest = work_root / "repo.bundle"
  clone_dir = work_root / "cloned"
  cache.get_repo_archive(bundle_dest)
  safe_git_run(
      ["clone", "--quiet", str(bundle_dest), str(clone_dir)],
      cwd=work_root,
      check=True,
  )
  safe_git_run(
      ["fetch", "--quiet", "origin", "+refs/*:refs/*"],
      cwd=clone_dir,
      check=True,
  )
  safe_git_run(
      ["checkout", "--quiet", "--detach", "HEAD"],
      cwd=clone_dir,
      check=True,
  )
  cloned_head = (
      safe_git_run(["rev-parse", "HEAD"], cwd=clone_dir, check=True)
      .stdout.decode("utf-8")
      .strip()
  )
  return cloned_head, clone_dir


class _RealVerifyLauncher(Launcher):
  """Concrete Launcher subclass simulating a verify worker over real cache."""

  def __init__(
      self,
      cache: LocalArtifactCache,
      *,
      clone_root: Path | None = None,
      dismiss_reason: str = "Patched upstream",
  ) -> None:
    super().__init__(cache=cache)
    self.clone_root = clone_root
    self.dismiss_reason = dismiss_reason
    self.dispatched_tasks: list[str] = []
    self.staged_sarifs: list[dict[str, Any]] = []
    self.cloned_heads: list[str] = []
    self.stop_called = False

  def stop(self) -> None:
    self.stop_called = True

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: Optional[int] = None
  ) -> int:
    del timeout_seconds
    assert isinstance(self.cache, LocalArtifactCache)
    self.dispatched_tasks.append(task_id)
    assert self.cache.exists("shared/repo.bundle")
    if self.clone_root is not None:
      cloned_head, cloned_dir = clone_staged_bundle(
          self.cache, self.clone_root
      )
      assert (cloned_dir / "src" / "archive" / "unpack.py").is_file()
      self.cloned_heads.append(cloned_head)
    manifest = self.cache.get_manifest(task_id)
    assert manifest.finding_key is not None
    raw = self.cache.get_bytes(manifest.finding_key)
    staged_doc = json.loads(raw.decode("utf-8"))
    self.staged_sarifs.append(staged_doc)
    staged_doc["runs"][0]["results"][0]["properties"] = {
        "status": "DISMISSED",
        "dismiss_reason": self.dismiss_reason,
    }
    out_key = f"tasks/{task_id}/output/verified.sarif"
    self.cache.put_bytes(out_key, json.dumps(staged_doc).encode("utf-8"))
    self.cache.put_receipt(
        task_id,
        ExecutionReceipt(
            status="SUCCESS",
            exit_code=0,
            command="verify",
            task_id=task_id,
            started_at="2026-01-01T00:00:00Z",
            completed_at="2026-01-01T00:00:01Z",
            duration_seconds=1.0,
            finding_count=1,
            artifacts={"sarif": out_key},
        ),
    )
    return 0


class TestWorkflowVerifyHydrationAndReplies(unittest.TestCase):
  """Tests for SARIF hydration/staging (REQ-0010) and verify UX (REQ-0004)."""

  def setUp(self) -> None:
    self.temp_dir = tempfile.TemporaryDirectory()
    self.workspace = Path(self.temp_dir.name) / "repo"
    self.workspace.mkdir(parents=True, exist_ok=True)
    self.cache = LocalArtifactCache(Path(self.temp_dir.name) / "cache")
    self.change_ctx = make_change_context(change_id="123")
    self.config = WorkflowConfig(workspace_dir=self.workspace)

  def tearDown(self) -> None:
    self.temp_dir.cleanup()

  def load_staged_finding(self, cache_id: str) -> Finding:
    staged = json.loads(
        self.cache.get_bytes(f"findings/{cache_id}.sarif").decode("utf-8")
    )
    parsed = SarifDocument.from_dict(staged).to_findings()
    self.assertEqual(len(parsed), 1)
    return parsed[0]

  def make_store(
      self, finding_id: str = "finding_001"
  ) -> InMemoryArtifactStore:
    return InMemoryArtifactStore(
        {finding_id: sample_sarif(finding_id)}, default_change_id="123"
    )

  def run_verify_case(
      self,
      finding_id: str = "finding_001",
      *,
      comment_id: str = "c100",
      status: str = "DISMISSED",
      dismiss_reason: str = "",
      existing: Sequence[Comment] = (),
      store: Any = None,
      use_default_store: bool = False,
      verify_reply_id: Optional[str] = None,
      wrap_host: bool = False,
      cache: Any = "DEFAULT",
  ) -> tuple[Any, RecordingLauncher, WorkflowVerifyOutcome]:
    raw_host = InMemoryRepoHost(
        change_context=self.change_ctx, existing_comments=list(existing)
    )
    host: Any = MagicMock(wraps=raw_host) if wrap_host else raw_host
    resolved_cache = self.cache if cache == "DEFAULT" else cache
    launcher = RecordingLauncher(
        cache=resolved_cache,
        outcomes=[
            make_verify_outcome(
                finding_id, status=status, dismiss_reason=dismiss_reason
            )
        ],
    )
    resolved_store = (
        self.make_store(finding_id) if use_default_store else store
    )
    wf = Workflow(host, launcher, self.config, artifact_store=resolved_store)
    outcome = wf.run_verify(
        comment_id, finding_id, verify_reply_id=verify_reply_id
    )
    return host, launcher, outcome

  # -------------------------------------------------------------------------
  # REQ-0010: Two-Tier SARIF Hydration & Cache Staging
  # -------------------------------------------------------------------------

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_primary_artifact_store_hit_stages_sarif_in_cache(self) -> None:
    sarif = sample_sarif("finding_001")
    store = InMemoryArtifactStore(
        {"finding_001": sarif}, default_change_id="123"
    )
    with self.assertNoLogs("repohost.workflow", level="WARNING"):
      host, launcher, outcome = self.run_verify_case(
          status="VERIFIED", store=store, wrap_host=True
      )

    self.assertTrue(outcome.ok)
    self.assertFalse(outcome.dismissed)
    self.assertEqual(outcome.status, VerifyStatus.VERIFIED)
    host.list_existing_comments.assert_not_called()
    self.assertEqual(
        launcher.verify_calls,
        [{
            "repo_dir": self.workspace,
            "finding_ids": ["finding_001"],
            "shard": None,
            "max_workers": 1,
            "timeout_seconds": None,
        }],
    )
    staged_bytes = self.cache.get_bytes("findings/finding_001.sarif")
    self.assertEqual(json.loads(staged_bytes.decode("utf-8")), sarif)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_artifact_store_none_result_logs_warning_and_reconstructs(
      self,
  ) -> None:
    finding = Finding(
        finding_id="finding_001", file_path="src/archive/unpack.py",
        start_line=18, end_line=18, rule_id="CWE-78", level="error",
        severity="HIGH", message="OS Command Injection",
    )
    existing = [
        make_comment(
            "c100", finding_id="finding_001", kind="suggestion",
            body=(
                "<!-- codemender-finding:finding_001 -->\n"
                "Fix for CWE-78: OS Command Injection"
            ),
        ),
        make_comment(
            "c_sum", kind="summary",
            body=default_render_summary([finding], {"finding_001": "Fixed"}),
        ),
    ]
    with self.assertLogs("repohost.workflow", level="WARNING") as cm:
      _, _, outcome = self.run_verify_case(
          existing=existing, store=InMemoryArtifactStore()
      )

    self.assertTrue(outcome.ok)
    self.assertTrue(
        any("fallback" in m.lower() or "falling back" in m.lower()
            for m in cm.output)
    )
    parsed = self.load_staged_finding("finding_001")
    self.assertEqual(
        (parsed.finding_id, parsed.rule_id, parsed.level, parsed.file_path,
         parsed.start_line, parsed.end_line),
        ("finding_001", "CWE-78", "error", "src/archive/unpack.py", 18, 18),
    )
    self.assertIn("OS Command Injection", parsed.message)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_artifact_store_error_logs_warning_and_falls_back(self) -> None:
    store = MagicMock()
    store.get_finding_sarif.side_effect = ArtifactStoreError("store timeout")
    with self.assertLogs("repohost.workflow", level="WARNING") as cm:
      host, _, outcome = self.run_verify_case(store=store)

    self.assertTrue(outcome.ok)
    store.get_finding_sarif.assert_called_once_with(
        "finding_001", change_id="123"
    )
    self.assertIn(("c100", "eyes"), host.reactions)
    self.assertTrue(any("store timeout" in m for m in cm.output))
    parsed = self.load_staged_finding("finding_001")
    self.assertEqual(
        (parsed.finding_id, parsed.rule_id, parsed.level),
        ("finding_001", "unknown", "warning"),
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_artifact_store_unexpected_exception_releases_lock_and_reraises(
      self,
  ) -> None:
    host = InMemoryRepoHost(change_context=self.change_ctx)
    store = MagicMock()
    store.get_finding_sarif.side_effect = RuntimeError("unexpected bug")
    launcher = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome("finding_001")]
    )
    wf = Workflow(host, launcher, self.config, artifact_store=store)

    with self.assertLogs("repohost.workflow", level="ERROR"):
      with self.assertRaises(RuntimeError):
        wf.run_verify("c100", "finding_001")

    self.assertEqual(launcher.verify_calls, [])
    self.assertEqual(host.emitted_outputs.get("dismissed"), "false")
    replies = [text for cid, text in host.replies if cid == "c100"]
    self.assertEqual(len(replies), 2)
    self.assertIn(verify_tag("in-progress", "finding_001"), replies[0])
    self.assertIn(verify_tag("failed", "finding_001"), replies[1])
    self.assertNotIn("unexpected bug", replies[1])
    self.assertIn("Check the CI job logs or `cm-logs` artifact", replies[1])

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_hydration_keyboard_interrupt_stops_launcher_and_cancels(
      self,
  ) -> None:
    host = InMemoryRepoHost(change_context=self.change_ctx)
    store = MagicMock()
    store.get_finding_sarif.side_effect = KeyboardInterrupt()
    launcher = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome("finding_001")]
    )
    wf = Workflow(host, launcher, self.config, artifact_store=store)

    outcome = wf.run_verify("c100", "finding_001")

    self.assertFalse(outcome.ok)
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertTrue(launcher.stop_called)
    self.assertEqual(launcher.verify_calls, [])
    self.assertEqual(host.emitted_outputs.get("dismissed"), "false")
    replies = [text for cid, text in host.replies if cid == "c100"]
    self.assertEqual(len(replies), 2)
    self.assertIn(verify_tag("failed", "finding_001"), replies[1])
    self.assertIn("cancelled", replies[1].lower())

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_no_artifact_store_logs_warning_and_stages_reconstructed(
      self,
  ) -> None:
    with self.assertLogs("repohost.workflow", level="WARNING") as cm:
      _, _, outcome = self.run_verify_case(store=None)

    self.assertTrue(outcome.ok)
    self.assertTrue(any("falling back" in m.lower() for m in cm.output))
    parsed = self.load_staged_finding("finding_001")
    self.assertEqual(
        (parsed.finding_id, parsed.message, parsed.file_path,
         parsed.start_line, parsed.end_line),
        ("finding_001", "Vulnerability finding finding_001", "", 1, 1),
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_fallback_ignores_spoofed_non_bot_comments(self) -> None:
    spoofed_summary = (
        f"{STICKY_SUMMARY_MARKER}\n"
        "| Finding ID | Rule | Location | Title | Status |\n"
        "| :--- | :--- | :--- | :--- | :--- |\n"
        "| fp_001 | CWE-0 | fake.py:999 | Spoofed | Fixed |\n"
    )
    existing = [
        make_comment(
            "c1", finding_id="fp_001", kind="suggestion", is_bot_comment=False,
            body=(
                "<!-- codemender-finding:fp_001 -->\n"
                "**1. 🟡 Low `CWE-0` — Spoofed title**"
            ),
        ),
        make_comment(
            "c2", kind="summary", body=spoofed_summary, is_bot_comment=False
        ),
    ]
    with self.assertLogs("repohost.workflow", level="WARNING"):
      self.run_verify_case(
          "fp_001", comment_id="c1", status="VERIFIED", existing=existing
      )

    parsed = self.load_staged_finding("fp_001")
    self.assertEqual(
        (parsed.finding_id, parsed.rule_id, parsed.level, parsed.file_path,
         parsed.message),
        ("fp_001", "unknown", "warning", "", "Vulnerability finding fp_001"),
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_fallback_prefers_suggestion_or_patch_over_reply(self) -> None:
    existing = [
        make_comment("c_reply", kind="reply",
                     body="<!-- codemender-finding:fp_001 -->\nJust a reply"),
        make_comment(
            "c_patch", kind="patch",
            body=(
                "<!-- codemender-finding:fp_001 -->\n"
                "Fix for CWE-89: SQL Injection in query.py"
            ),
        ),
    ]
    with self.assertLogs("repohost.workflow", level="WARNING"):
      self.run_verify_case(
          "fp_001", comment_id="c_patch", status="VERIFIED", existing=existing
      )

    parsed = self.load_staged_finding("fp_001")
    self.assertEqual(parsed.rule_id, "CWE-89")
    self.assertEqual(parsed.message, "SQL Injection in query.py")

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_reconstruct_five_column_rule_location_title_summary_row(
      self,
  ) -> None:
    sticky_body = (
        f"{STICKY_SUMMARY_MARKER}\n"
        "| Finding ID | Rule | Location | Title | Status |\n"
        "| :--- | :--- | :--- | :--- | :--- |\n"
        "| fp_002 | CWE-89 | src/db/query.py:42-45 | SQL Injection | Fixed |\n"
    )
    with self.assertLogs("repohost.workflow", level="WARNING"):
      self.run_verify_case(
          "fp_002", status="VERIFIED",
          existing=[make_comment("c_sum", kind="summary", body=sticky_body)],
      )

    parsed = self.load_staged_finding("fp_002")
    self.assertEqual(
        (parsed.finding_id, parsed.rule_id, parsed.file_path,
         parsed.start_line, parsed.end_line, parsed.message),
        ("fp_002", "CWE-89", "src/db/query.py", 42, 45, "SQL Injection"),
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_reconstruct_gha_parent_header_and_details_section(self) -> None:
    sticky_body = (
        f"{STICKY_SUMMARY_MARKER}\n"
        "### CodeMender Security Scan\n\n"
        "| # | Severity | Rule | Location | Finding | Fix |\n"
        "| :--- | :--- | :--- | :--- | :--- | :--- |\n"
        "| 1 | 🔴 High / Critical | `CWE-78` |"
        " [`src/archive/unpack.py:18-20`](https://example.com/unpack.py#L18) |"
        " Cmd Inj | ✅ Suggested |\n\n"
        "<details>\n"
        "<summary><strong>Finding details (1)</strong></summary>\n\n"
        "#### 1. `CWE-78` — Cmd Inj\n"
        "- **Severity:** 🔴 High / Critical (`error`)\n"
        "- **Location:** [`src/archive/unpack.py:18-20`]"
        "(https://example.com/unpack.py#L18)\n"
        "- **Details:** Untrusted archive name passed to shell.\n\n"
        "</details>\n"
    )
    for header in (
        "**1. 🔴 High / Critical `CWE-78` — Cmd Inj**",
        "**CodeMender fix for finding 1:**"
        " 🔴 High / Critical · `CWE-78` · `Cmd Inj`",
    ):
      with self.subTest(header=header):
        existing = [
            make_comment(
                "c100", kind="suggestion",
                body=f"<!-- codemender-finding:aabbcc112233 -->\n{header}",
            ),
            make_comment("c_sum", kind="summary", body=sticky_body),
        ]
        with self.assertLogs("repohost.workflow", level="WARNING"):
          self.run_verify_case(
              "aabbcc112233", status="VERIFIED", existing=existing
          )

        parsed = self.load_staged_finding("aabbcc112233")
        self.assertEqual(
            (parsed.finding_id, parsed.rule_id, parsed.level, parsed.file_path,
             parsed.start_line, parsed.end_line, parsed.message),
            ("aabbcc112233", "CWE-78", "error", "src/archive/unpack.py", 18,
             20, "Cmd Inj: Untrusted archive name passed to shell."),
        )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_fallback_list_comments_error_degrades_gracefully(self) -> None:
    host = MagicMock(wraps=InMemoryRepoHost(change_context=self.change_ctx))
    host.list_existing_comments.side_effect = RepoHostError("API 503")
    launcher = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome("finding_001")]
    )
    wf = Workflow(host, launcher, self.config, artifact_store=None)

    with self.assertLogs("repohost.workflow", level="WARNING") as cm:
      outcome = wf.run_verify("c100", "finding_001")

    self.assertTrue(outcome.ok)
    self.assertTrue(any("API 503" in m for m in cm.output))
    self.assertEqual(
        self.load_staged_finding("finding_001").finding_id, "finding_001"
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  def test_cache_staging_hashes_dot_and_colon_finding_ids(self) -> None:
    fid = "sha256:abc123.def456"
    expected_digest = hashlib.sha256(fid.encode("utf-8")).hexdigest()[:16]
    expected_cache_id = f"verify_{expected_digest}"
    validators.check_finding_id(expected_cache_id)

    host = InMemoryRepoHost(change_context=self.change_ctx)
    launcher = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome(expected_cache_id)]
    )
    outcome = Workflow(
        host, launcher, self.config, artifact_store=self.make_store(fid)
    ).run_verify("c100", fid)

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.finding_id, fid)
    self.assertEqual(
        launcher.verify_calls[0]["finding_ids"], [expected_cache_id]
    )
    staged_finding = self.load_staged_finding(expected_cache_id)
    self.assertEqual(staged_finding.finding_id, fid)
    replies = [text for cid, text in host.replies if cid == "c100"]
    self.assertIn(verify_tag("in-progress", fid), replies[0])
    self.assertIn(verify_tag("done", fid, "DISMISSED"), replies[1])

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_launcher_without_cache_skips_staging_cleanly(self) -> None:
    _, launcher, outcome = self.run_verify_case(
        use_default_store=True, cache=None
    )
    self.assertTrue(outcome.ok)
    self.assertEqual(launcher.verify_calls[0]["finding_ids"], ["finding_001"])

  # -------------------------------------------------------------------------
  # REQ-0004 / REQ-0009: verify_reply_id, Verdicts, Reasons & Sticky Summary
  # -------------------------------------------------------------------------

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_finding_id_validation_accepts_hyphen_and_rejects_unsafe(
      self,
  ) -> None:
    host, launcher, outcome = self.run_verify_case(
        "finding-001", use_default_store=True
    )
    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.status, VerifyStatus.DISMISSED)
    self.assertEqual(launcher.verify_calls[0]["finding_ids"], ["finding-001"])
    self.assertIn(
        verify_tag("done", "finding-001", "DISMISSED"), host.replies[-1][1]
    )

    for bad_id in (
        "", "finding--001", "a..b", "..", "../evil/path",
        "finding_001\n", "bad id",
    ):
      with self.subTest(bad_id=bad_id):
        store = MagicMock()
        host, launcher, outcome = self.run_verify_case(bad_id, store=store)
        self.assertFalse(outcome.ok)
        self.assertFalse(outcome.dismissed)
        self.assertEqual(outcome.status, VerifyStatus.ERROR)
        self.assertEqual(launcher.verify_calls, [])
        store.get_finding_sarif.assert_not_called()
        self.assertEqual(host.reactions, ())
        self.assertEqual(host.emitted_outputs.get("dismissed"), "false")

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_verify_reply_id_controls_duplicate_eyes_and_in_progress(
      self,
  ) -> None:
    store = self.make_store()
    cases = [
        ("non-empty-skips-dup", "reply-42", (), 1, False),
        ("empty-posts-ack", "", (("c100", "eyes"),), 2, True),
    ]
    for label, reply_id, expected_reactions, reply_count, has_in_prog in cases:
      with self.subTest(label=label):
        host, _, outcome = self.run_verify_case(
            store=store, verify_reply_id=reply_id
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(host.reactions, expected_reactions)
        replies = [text for cid, text in host.replies if cid == "c100"]
        self.assertEqual(len(replies), reply_count)
        if has_in_prog:
          self.assertIn(verify_tag("in-progress", "finding_001"), replies[0])
        else:
          self.assertIn(
              verify_tag("done", "finding_001", "DISMISSED"), replies[0]
          )
          self.assertNotIn("in-progress", replies[0])

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_verify_outcomes_tags_replies_and_ci_outputs(self) -> None:
    store = self.make_store()
    ok_cases = [
        ("dismissed", "DISMISSED", True, True, VerifyStatus.DISMISSED, "true",
         verify_tag("done", "finding_001", "DISMISSED"),
         "refuted finding finding_001 as not exploitable"),
        ("verified", "VERIFIED", True, False, VerifyStatus.VERIFIED, "false",
         verify_tag("done", "finding_001", "VERIFIED"),
         "confirmed finding finding_001 is exploitable"),
        ("open", "OPEN", True, False, VerifyStatus.OPEN, "false",
         verify_tag("done", "finding_001", "OPEN"),
         "neither confirm nor refute"),
    ]
    cases = [
        (
            label,
            RecordingLauncher(
                cache=self.cache,
                outcomes=[make_verify_outcome("finding_001", status=status)],
            ),
            expect_ok, expect_dismissed, expect_status, expect_out, expect_tag,
            expect_prose, None,
        )
        for (
            label, status, expect_ok, expect_dismissed, expect_status,
            expect_out, expect_tag, expect_prose,
        ) in ok_cases
    ] + [
        (
            "launcher_error",
            RecordingLauncher(
                cache=self.cache,
                verify_error=LauncherError("Worker crashed with SIGKILL"),
            ),
            False, False, VerifyStatus.ERROR, "false",
            verify_tag("failed", "finding_001"),
            "Verification failed** for finding finding_001. Check the CI job"
            " logs or `cm-logs` artifact for details.",
            "Worker crashed with SIGKILL",
            "Worker crashed",
        ),
        (
            "launcher_error_timeout_source",
            RecordingLauncher(
                cache=self.cache,
                verify_error=LauncherError(
                    "timeout: verify exceeded 55m\nTraceback raw"
                ),
            ),
            False, False, VerifyStatus.ERROR, "false",
            verify_tag("failed", "finding_001"),
            "Verification failed** for finding finding_001: verification timed"
            " out. Check the CI job logs or `cm-logs` artifact for details.",
            "Traceback raw",
            "timeout: verify exceeded 55m\nTraceback raw",
        ),
        (
            "cancelled",
            RecordingLauncher(
                cache=self.cache, verify_error=KeyboardInterrupt()
            ),
            False, False, VerifyStatus.ERROR, "false",
            verify_tag("failed", "finding_001"),
            "Verification cancelled** for finding finding_001. You can retry",
            None,
            "cancelled",
        ),
        (
            "worker_not_ok",
            RecordingLauncher(
                cache=self.cache,
                outcomes=[
                    make_verify_outcome(
                        "finding_001", status="ERROR",
                        receipt_status="FAILURE", error="OOM",
                    )
                ],
            ),
            False, False, VerifyStatus.ERROR, "false",
            verify_tag("failed", "finding_001"),
            "Verification failed** for finding finding_001. Check the CI job"
            " logs or `cm-logs` artifact for details.",
            "OOM",
            "OOM",
        ),
        (
            "worker_not_ok_cm_source",
            RecordingLauncher(
                cache=self.cache,
                outcomes=[
                    make_verify_outcome(
                        "finding_001", status="ERROR",
                        receipt_status="FAILURE",
                        error="cm: verify exited with code 3\nraw stderr",
                    )
                ],
            ),
            False, False, VerifyStatus.ERROR, "false",
            verify_tag("failed", "finding_001"),
            "Verification failed** for finding finding_001: CodeMender"
            " verification encountered an error. Check the CI job logs or"
            " `cm-logs` artifact for details.",
            "raw stderr",
            "cm: verify exited with code 3\nraw stderr",
        ),
    ]
    for case in cases:
      if len(case) == 9:
        (
            label, launcher, expect_ok, expect_dismissed, expect_status,
            expect_out, expect_tag, expect_prose, expect_err,
        ) = case
        forbidden_in_reply = None
      else:
        (
            label, launcher, expect_ok, expect_dismissed, expect_status,
            expect_out, expect_tag, expect_prose, forbidden_in_reply,
            expect_err,
        ) = case
      with self.subTest(case=label):
        host = InMemoryRepoHost(change_context=self.change_ctx)
        outcome = Workflow(
            host, launcher, self.config, artifact_store=store
        ).run_verify("c100", "finding_001")

        self.assertEqual(outcome.ok, expect_ok)
        self.assertEqual(outcome.status, expect_status)
        self.assertEqual(outcome.dismissed, expect_dismissed)
        self.assertEqual(host.emitted_outputs.get("dismissed"), expect_out)
        self.assertIn(("c100", "eyes"), host.reactions)
        self.assertEqual(
            launcher.verify_calls[0]["finding_ids"], ["finding_001"]
        )
        self.assertEqual(launcher.verify_calls[0]["max_workers"], 1)
        if expect_err is not None:
          err_text = outcome.error or ""
          self.assertIn(
              expect_err, err_text.lower() if expect_err.islower() else err_text
          )
        if label == "cancelled":
          self.assertTrue(launcher.stop_called)
        replies = [text for cid, text in host.replies if cid == "c100"]
        self.assertEqual(len(replies), 2)
        self.assertIn("is verifying finding finding_001", replies[0])
        self.assertIn(verify_tag("in-progress", "finding_001"), replies[0])
        self.assertIn(expect_tag, replies[1])
        self.assertIn(
            expect_prose,
            replies[1].lower() if expect_prose.islower() else replies[1],
        )
        if forbidden_in_reply is not None:
          self.assertNotIn(forbidden_in_reply, replies[1])
        self.assertIsNotNone(VERIFY_TAG_RE.search(replies[0]))
        self.assertIsNotNone(VERIFY_TAG_RE.search(replies[1]))

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_fail_verify_passes_closed_set_phrase_to_custom_renderer(
      self,
  ) -> None:
    store = self.make_store()
    cases = [
        ("transit", "artifact transit failed"),
        ("runner", "verification runner encountered an error"),
        ("timeout", "verification timed out"),
        ("cm", "CodeMender verification encountered an error"),
        (None, None),
    ]
    for source, expected_clause in cases:
      with self.subTest(source=source):
        raw_err = (
            f"{source}: raw internal detail\nTraceback\n::error::bad"
            if source
            else "raw internal detail\nTraceback\n::error::bad"
        )
        err = LauncherError(raw_err)
        seen_reasons: list[str | None] = []

        def _custom_reply(fid, status, reason=None):
          del fid, status
          seen_reasons.append(reason)
          return f"CUSTOM REPLY: {reason}"

        host = InMemoryRepoHost(change_context=self.change_ctx)
        launcher = RecordingLauncher(cache=self.cache, verify_error=err)
        outcome = Workflow(
            host,
            launcher,
            self.config,
            artifact_store=store,
            render_verify_reply=_custom_reply,
        ).run_verify("c100", "finding_001", verify_reply_id="lock-1")
        self.assertEqual(outcome.status, VerifyStatus.ERROR)
        self.assertEqual(outcome.error, raw_err)
        self.assertEqual(seen_reasons, [expected_clause])
        self.assertNotIn("raw internal detail", host.replies[-1][1])
        self.assertNotIn("Traceback", host.replies[-1][1])

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_dismiss_reason_forwarded_for_all_verify_statuses(self) -> None:
    store = self.make_store()
    cases = [
        ("DISMISSED", "Input is validated with shlex.quote",
         VerifyStatus.DISMISSED, "Input is validated with shlex.quote"),
        ("DISMISSED", "", VerifyStatus.DISMISSED, None),
        ("VERIFIED", "Exploit PoC succeeded on /unpack",
         VerifyStatus.VERIFIED, "Exploit PoC succeeded on /unpack"),
        ("VERIFIED", "", VerifyStatus.VERIFIED,
         "Exploit reproduced on head"),
        ("OPEN", "Sandbox build timed out", VerifyStatus.OPEN,
         "Sandbox build timed out"),
        ("OPEN", "", VerifyStatus.OPEN, "Could not verify exploit"),
    ]
    for raw_status, raw_reason, expected_status, expected_reason in cases:
      with self.subTest(raw_status=raw_status, raw_reason=raw_reason):
        host, _, outcome = self.run_verify_case(
            status=raw_status, dismiss_reason=raw_reason, store=store
        )
        self.assertEqual(outcome.status, expected_status)
        self.assertEqual(outcome.reason, expected_reason)
        final_reply = host.replies[-1][1]
        if expected_reason:
          self.assertIn(expected_reason, final_reply)
        else:
          self.assertNotIn("Reason:", final_reply)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_dismiss_reason_sanitizes_markdown_image_and_html(self) -> None:
    host, _, _ = self.run_verify_case(
        dismiss_reason="Fixed ![exfil](https://evil.example/a) <img src=x>",
        use_default_store=True,
    )
    final_reply = host.replies[-1][1]
    self.assertNotIn("![exfil]", final_reply)
    self.assertNotIn("<img", final_reply)
    self.assertIn("&lt;img", final_reply)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_dismissed_updates_default_render_summary_cell(self) -> None:
    findings = [
        Finding(
            finding_id="finding_001", file_path="src/archive/unpack.py",
            start_line=18, rule_id="CWE-78", level="error", severity="HIGH",
            title="Cmd | Injection",
        ),
        Finding(
            finding_id="finding_002", file_path="src/db/query.py",
            start_line=42, rule_id="CWE-89", level="warning", severity="MEDIUM",
            title="SQL Injection",
        ),
    ]
    initial_summary = default_render_summary(
        findings, {"finding_001": CELL_SUGGESTED, "finding_002": CELL_PATCH}
    )
    host, _, outcome = self.run_verify_case(
        existing=[make_comment("c_sum", kind="summary", body=initial_summary)],
        use_default_store=True,
    )

    self.assertTrue(outcome.ok)
    updated = host.current_summary or ""
    self.assertIn(
        "| finding_001 | High | CWE-78 | Cmd \\| Injection |"
        f" src/archive/unpack.py:18 | {CELL_DISMISSED} |",
        updated,
    )
    self.assertIn(
        "| finding_002 | Medium | CWE-89 | SQL Injection |"
        f" src/db/query.py:42 | {CELL_PATCH} |",
        updated,
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_dismissed_updates_gha_style_sticky_summary_row_by_index(
      self,
  ) -> None:
    gha_summary = (
        f"{STICKY_SUMMARY_MARKER}\n"
        "### CodeMender Security Scan\n\n"
        "| # | Severity | Rule | Location | Finding | Fix |\n"
        "| :--- | :--- | :--- | :--- | :--- | :--- |\n"
        f"| 1 | 🔴 High / Critical | `CWE-78` | `a.py:1` | Cmd |"
        f" {CELL_SUGGESTED} |\n"
        f"| 2 | 🟠 Medium | `CWE-89` | `b.py:2` | SQLi | {CELL_PATCH} |\n"
    )
    for header in (
        "**2. 🟠 Medium `CWE-89` — SQLi**",
        "**CodeMender fix for finding 2:** 🟠 Medium · `CWE-89` · `SQLi`",
    ):
      with self.subTest(header=header):
        host, _, outcome = self.run_verify_case(
            "fp_002",
            comment_id="c200",
            existing=[
                make_comment(
                    "c200", kind="suggestion",
                    body=f"<!-- codemender-finding:fp_002 -->\n{header}",
                ),
                make_comment("c_sum", kind="summary", body=gha_summary),
            ],
            use_default_store=True,
        )
        self.assertTrue(outcome.ok)
        updated = host.current_summary or ""
        self.assertIn(
            f"| 1 | 🔴 High / Critical | `CWE-78` | `a.py:1` | Cmd |"
            f" {CELL_SUGGESTED} |",
            updated,
        )
        self.assertIn(
            f"| 2 | 🟠 Medium | `CWE-89` | `b.py:2` | SQLi |"
            f" {CELL_DISMISSED} |",
            updated,
        )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_dismissed_ignores_spoofed_non_bot_sticky_summary(self) -> None:
    spoofed_summary = (
        f"{STICKY_SUMMARY_MARKER}\n"
        "| Finding ID | Severity | Rule | Location | Fix Status |\n"
        "| :--- | :--- | :--- | :--- | :--- |\n"
        "| finding_001 | error | CWE-78 | a.py:1 | Pending |\n"
    )
    host, _, outcome = self.run_verify_case(
        existing=[
            make_comment(
                "c_spoof", kind="summary", body=spoofed_summary,
                is_bot_comment=False,
            )
        ],
        use_default_store=True,
        wrap_host=True,
    )
    self.assertTrue(outcome.ok)
    host.upsert_summary.assert_not_called()

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_dismissed_upsert_summary_error_does_not_fail_verify(self) -> None:
    finding = Finding(
        finding_id="finding_001", file_path="src/archive/unpack.py",
        start_line=18, rule_id="CWE-78", level="error",
    )
    initial_summary = default_render_summary(
        [finding], {"finding_001": CELL_SUGGESTED}
    )
    host = MagicMock(
        wraps=InMemoryRepoHost(
            change_context=self.change_ctx,
            existing_comments=[
                make_comment("c_sum", kind="summary", body=initial_summary)
            ],
        )
    )
    host.upsert_summary.side_effect = RepoHostError("rate limit")
    launcher = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome("finding_001")]
    )
    wf = Workflow(host, launcher, self.config, artifact_store=self.make_store())

    with self.assertLogs("repohost.workflow", level="WARNING") as cm:
      outcome = wf.run_verify("c100", "finding_001")

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.status, VerifyStatus.DISMISSED)
    self.assertEqual(host.emitted_outputs.get("dismissed"), "true")
    self.assertTrue(any("rate limit" in m for m in cm.output))

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_verified_and_open_do_not_update_sticky_summary(self) -> None:
    finding = Finding(
        finding_id="finding_001", file_path="src/archive/unpack.py",
        start_line=18, rule_id="CWE-78", level="error",
    )
    initial_summary = default_render_summary(
        [finding], {"finding_001": CELL_SUGGESTED}
    )
    store = self.make_store()
    for status in ("VERIFIED", "OPEN"):
      with self.subTest(status=status):
        host, _, _ = self.run_verify_case(
            status=status,
            existing=[
                make_comment("c_sum", kind="summary", body=initial_summary)
            ],
            store=store,
            wrap_host=True,
        )
        host.upsert_summary.assert_not_called()

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0002
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  def test_end_to_end_inherited_launcher_verify_with_colon_id(self) -> None:
    fid = "sha256:abc.123"
    repo_dir = Path(self.temp_dir.name) / "git_repo"
    base_sha, head_sha = init_git_repo(repo_dir)
    finding = Finding(
        finding_id=fid, file_path="src/archive/unpack.py",
        start_line=18, rule_id="CWE-78", level="error", severity="HIGH",
    )
    host = InMemoryRepoHost(
        change_context=make_change_context(
            change_id="123", base_sha=base_sha, head_sha=head_sha
        ),
        existing_comments=[
            make_comment(
                "c100", finding_id=fid, kind="suggestion",
                body=(
                    f"<!-- codemender-finding:{fid} -->\n"
                    "Fix for CWE-78: Command Injection"
                ),
            ),
            make_comment(
                "c_sum", kind="summary",
                body=default_render_summary([finding], {fid: CELL_SUGGESTED}),
            ),
        ],
    )
    clone_root = Path(self.temp_dir.name) / "worker_clone"
    clone_root.mkdir(parents=True, exist_ok=True)
    launcher = _RealVerifyLauncher(cache=self.cache, clone_root=clone_root)

    wf = Workflow(
        host,
        launcher,
        WorkflowConfig(workspace_dir=repo_dir),
        artifact_store=InMemoryArtifactStore(),
    )

    with self.assertLogs("repohost.workflow", level="WARNING"):
      outcome = wf.run_verify("c100", fid, verify_reply_id="reply-1")

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.finding_id, fid)
    self.assertEqual(outcome.reason, "Patched upstream")
    self.assertEqual(launcher.cloned_heads, [head_sha])
    self.assertEqual(
        self.cache.get_bytes("shared/commit.sha").decode("utf-8"), head_sha
    )
    self.assertEqual(len(launcher.staged_sarifs), 1)
    parsed = SarifDocument.from_dict(launcher.staged_sarifs[0]).to_findings()
    self.assertEqual(
        (parsed[0].finding_id, parsed[0].rule_id, parsed[0].file_path),
        (fid, "CWE-78", "src/archive/unpack.py"),
    )
    self.assertEqual(host.reactions, ())
    self.assertEqual(len(host.replies), 1)
    self.assertIn(verify_tag("done", fid, "DISMISSED"), host.replies[0][1])
    self.assertIn("Patched upstream", host.replies[0][1])
    self.assertIn(
        f"| {fid} | High | CWE-78 | — | src/archive/unpack.py:18 |"
        f" {CELL_DISMISSED} |",
        host.current_summary or "",
    )

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0002
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_standalone_verify_shallow_detached_checkout_stages_cloneable_bundle(
      self,
  ) -> None:
    origin_dir = Path(self.temp_dir.name) / "origin_repo"
    base_sha, head_sha = init_git_repo(origin_dir)
    shallow_dir = Path(self.temp_dir.name) / "shallow_repo"
    safe_git_run(
        ["clone", "--depth", "1", f"file://{origin_dir}", str(shallow_dir)],
        cwd=self.temp_dir.name,
        check=True,
    )
    safe_git_run(["checkout", "--detach", "HEAD"], cwd=shallow_dir, check=True)
    base_check = safe_git_run(
        ["cat-file", "-e", f"{base_sha}^{{commit}}"], cwd=shallow_dir
    )
    self.assertNotEqual(base_check.returncode, 0)

    clone_root = Path(self.temp_dir.name) / "shallow_worker_clone"
    clone_root.mkdir(parents=True, exist_ok=True)
    launcher = _RealVerifyLauncher(cache=self.cache, clone_root=clone_root)
    host = InMemoryRepoHost(
        change_context=make_change_context(
            change_id="123", base_sha=base_sha, head_sha=head_sha
        )
    )
    wf = Workflow(
        host,
        launcher,
        WorkflowConfig(workspace_dir=shallow_dir),
        artifact_store=self.make_store(),
    )

    outcome = wf.run_verify("c100", "finding_001")

    self.assertTrue(outcome.ok)
    self.assertEqual(launcher.cloned_heads, [head_sha])
    snap_meta = json.loads(
        self.cache.get_bytes("shared/snapshot.meta").decode("utf-8")
    )
    self.assertEqual(
        snap_meta, {"head_sha": head_sha, "base_ref": "", "base_sha": ""}
    )

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0002
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_snapshot_failure_on_non_git_workspace_releases_lock_and_fails(
      self,
  ) -> None:
    host = InMemoryRepoHost(change_context=self.change_ctx)
    launcher = _RealVerifyLauncher(cache=self.cache)
    wf = Workflow(
        host, launcher, self.config, artifact_store=self.make_store()
    )

    outcome = wf.run_verify("c100", "finding_001")

    self.assertFalse(outcome.ok)
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertEqual(launcher.dispatched_tasks, [])
    self.assertFalse(self.cache.exists("shared/repo.bundle"))
    self.assertEqual(host.emitted_outputs.get("dismissed"), "false")
    replies = [text for cid, text in host.replies if cid == "c100"]
    self.assertEqual(len(replies), 2)
    self.assertIn(verify_tag("failed", "finding_001"), replies[1])

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_snapshot_keyboard_interrupt_stops_launcher_and_cancels(self) -> None:
    class InterruptingSnapshotLauncher(_RealVerifyLauncher):
      def ensure_repo_snapshot(
          self, repo_dir, base_ref="main", force=False
      ) -> str:
        del repo_dir, base_ref, force
        raise KeyboardInterrupt()

    host = InMemoryRepoHost(change_context=self.change_ctx)
    launcher = InterruptingSnapshotLauncher(cache=self.cache)
    wf = Workflow(
        host, launcher, self.config, artifact_store=self.make_store()
    )

    outcome = wf.run_verify("c100", "finding_001")

    self.assertFalse(outcome.ok)
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertTrue(launcher.stop_called)
    self.assertEqual(launcher.dispatched_tasks, [])
    self.assertEqual(host.emitted_outputs.get("dismissed"), "false")
    replies = [text for cid, text in host.replies if cid == "c100"]
    self.assertEqual(len(replies), 2)
    self.assertIn(verify_tag("failed", "finding_001"), replies[1])
    self.assertIn("cancelled", replies[1].lower())

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_cache_staging_failure_releases_lock_and_returns_error(self) -> None:
    bad_cache = MagicMock()
    bad_cache.put_finding.side_effect = OSError("disk full")
    host, launcher, outcome = self.run_verify_case(
        use_default_store=True, cache=bad_cache
    )
    self.assertFalse(outcome.ok)
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertIn("disk full", outcome.error or "")
    self.assertEqual(launcher.verify_calls, [])
    self.assertEqual(host.emitted_outputs.get("dismissed"), "false")
    replies = [text for cid, text in host.replies if cid == "c100"]
    self.assertEqual(len(replies), 2)
    self.assertIn(verify_tag("failed", "finding_001"), replies[1])

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_missing_comment_id_emits_dismissed_false_and_returns_error(
      self,
  ) -> None:
    host, launcher, outcome = self.run_verify_case(
        comment_id="", use_default_store=True
    )
    self.assertFalse(outcome.ok)
    self.assertFalse(outcome.dismissed)
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertIn("comment_id", outcome.error or "")
    self.assertEqual(launcher.verify_calls, [])
    self.assertEqual(host.emitted_outputs.get("dismissed"), "false")

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
  def test_multiple_bot_summaries_target_first_summary_consistently(
      self,
  ) -> None:
    first_finding = Finding(
        finding_id="finding_001", file_path="src/first.py",
        start_line=10, rule_id="CWE-78", level="error", title="First Summary",
    )
    second_finding = Finding(
        finding_id="finding_001", file_path="src/second.py",
        start_line=99, rule_id="CWE-89", level="warning",
        title="Second Summary",
    )
    first_summary = default_render_summary(
        [first_finding], {"finding_001": CELL_SUGGESTED}
    )
    second_summary = default_render_summary(
        [second_finding], {"finding_001": CELL_PATCH}
    )
    existing = [
        make_comment("c_sum_1", kind="summary", body=first_summary),
        make_comment("c_sum_2", kind="summary", body=second_summary),
    ]
    with self.assertLogs("repohost.workflow", level="WARNING"):
      host, _, outcome = self.run_verify_case(existing=existing, store=None)

    self.assertTrue(outcome.ok)
    self.assertTrue(outcome.dismissed)
    parsed = self.load_staged_finding("finding_001")
    self.assertEqual(parsed.file_path, "src/first.py")
    self.assertEqual(parsed.rule_id, "CWE-78")
    updated = host.current_summary or ""
    self.assertIn("First Summary", updated)
    self.assertIn(CELL_DISMISSED, updated)
    self.assertNotIn("Second Summary", updated)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  def test_reply_to_comment_host_error_returns_error_and_emits_false(
      self,
  ) -> None:
    # 1. Host error posting final verdict reply
    raw_host = InMemoryRepoHost(change_context=self.change_ctx)
    host = MagicMock(wraps=raw_host)
    call_count = 0

    def fail_on_second_reply(comment_id: str, body: str) -> Comment:
      nonlocal call_count
      call_count += 1
      if call_count == 2:
        raise RepoHostError("API 503 on verdict reply")
      return raw_host.reply_to_comment(comment_id, body)

    host.reply_to_comment.side_effect = fail_on_second_reply
    launcher = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome("finding_001")]
    )
    wf = Workflow(
        host, launcher, self.config, artifact_store=self.make_store()
    )
    with self.assertLogs("repohost.workflow", level="ERROR"):
      outcome = wf.run_verify("c100", "finding_001")

    self.assertFalse(outcome.ok)
    self.assertFalse(outcome.dismissed)
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertIn("API 503 on verdict reply", outcome.error or "")
    self.assertEqual(raw_host.emitted_outputs.get("dismissed"), "false")
    host.upsert_summary.assert_not_called()

    # 2. Host error posting initial in-progress reply
    raw_host2 = InMemoryRepoHost(change_context=self.change_ctx)
    host2 = MagicMock(wraps=raw_host2)
    host2.reply_to_comment.side_effect = RepoHostError("API 502 on ack")
    launcher2 = RecordingLauncher(
        cache=self.cache, outcomes=[make_verify_outcome("finding_001")]
    )
    wf2 = Workflow(
        host2, launcher2, self.config, artifact_store=self.make_store()
    )
    with self.assertLogs("repohost.workflow", level="ERROR"):
      outcome2 = wf2.run_verify("c100", "finding_001")

    self.assertFalse(outcome2.ok)
    self.assertEqual(outcome2.status, VerifyStatus.ERROR)
    self.assertIn("API 502 on ack", outcome2.error or "")
    self.assertEqual(launcher2.verify_calls, [])
    self.assertEqual(raw_host2.emitted_outputs.get("dismissed"), "false")

    # 3. Host error posting failure reply inside _fail_verify
    raw_host3 = InMemoryRepoHost(change_context=self.change_ctx)
    host3 = MagicMock(wraps=raw_host3)
    host3.reply_to_comment.side_effect = RepoHostError("API 503 on fail")
    launcher3 = RecordingLauncher(
        cache=self.cache, verify_error=LauncherError("worker crash")
    )
    wf3 = Workflow(
        host3, launcher3, self.config, artifact_store=self.make_store()
    )
    with self.assertLogs("repohost.workflow", level="WARNING"):
      outcome3 = wf3.run_verify(
          "c100", "finding_001", verify_reply_id="reply-1"
      )

    self.assertFalse(outcome3.ok)
    self.assertEqual(outcome3.status, VerifyStatus.ERROR)
    self.assertIn("worker crash", outcome3.error or "")
    self.assertEqual(raw_host3.emitted_outputs.get("dismissed"), "false")

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_real_launcher_verify_failures_flow_to_templated_replies(
      self,
  ) -> None:
    store = self.make_store()
    cases = [
        (
            "dispatch-timeout",
            "verification timed out",
            ("timeout:", "Worker dispatch timed out: worker hung"),
            lambda task_id, cache: (_ for _ in ()).throw(
                TimeoutError("worker hung\n::error::inject")
            ),
        ),
        (
            "cm-exit3-receipt",
            "CodeMender verification encountered an error",
            ("cm: verifier crashed\n##[error]bad",),
            lambda task_id, cache: (
                cache.put_receipt(
                    task_id,
                    ExecutionReceipt(
                        status="FAILURE",
                        exit_code=3,
                        command="verify",
                        task_id=task_id,
                        started_at="2026-01-01T00:00:00Z",
                        completed_at="2026-01-01T00:00:01Z",
                        duration_seconds=1.0,
                        finding_count=0,
                        error="cm: verifier crashed\n##[error]bad",
                    ),
                ),
                3,
            )[-1],
        ),
    ]
    for label, expected_clause, expected_fragments, dispatch_fn in cases:
      with self.subTest(case=label):
        cache = LocalArtifactCache(Path(self.temp_dir.name) / f"cache_{label}")

        class _FailingVerifyLauncher(Launcher):

          def ensure_repo_snapshot(
              self, repo_dir: Path | str, base_ref: str | None = None
          ) -> None:
            del repo_dir, base_ref

          def _dispatch_worker(
              self, task_id: str, timeout_seconds: Optional[int] = None
          ) -> int:
            del timeout_seconds
            return dispatch_fn(task_id, self.cache)

        host = InMemoryRepoHost(change_context=self.change_ctx)
        wf = Workflow(
            host,
            _FailingVerifyLauncher(cache=cache),
            self.config,
            artifact_store=store,
        )
        with patch("sys.stderr", new_callable=io.StringIO):
          outcome = wf.run_verify(
              "c100", "finding_001", verify_reply_id="lock-1"
          )

        self.assertEqual(outcome.status, VerifyStatus.ERROR)
        for fragment in expected_fragments:
          self.assertIn(fragment, outcome.error or "")
        final_reply = host.replies[-1][1]
        self.assertIn(expected_clause, final_reply)
        self.assertNotIn("worker hung", final_reply)
        self.assertNotIn("verifier crashed", final_reply)
        self.assertNotIn("::error::", final_reply)
        self.assertNotIn("##[error]", final_reply)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
  def test_verify_summary_json_enforces_4096_char_cap_and_truncated_flag(
      self,
  ) -> None:
    store = self.make_store()
    oversized_err = "cm: " + ("V" * (export_mod.LOG_BUNDLE_MAX_ERROR_CHARS + 500))
    host = InMemoryRepoHost(change_context=self.change_ctx)
    launcher = RecordingLauncher(
        cache=self.cache, verify_error=LauncherError(oversized_err)
    )
    wf = Workflow(host, launcher, self.config, artifact_store=store)
    outcome = wf.run_verify("c100", "finding_001", verify_reply_id="lock-1")
    self.assertEqual(outcome.status, VerifyStatus.ERROR)
    self.assertEqual(outcome.error, oversized_err)

    out_dir = Path(self.temp_dir.name) / "verify_long_err"
    wf.export_artifacts(out_dir)
    summary = json.loads(
        (out_dir / "cm-logs/summary.json").read_text(encoding="utf-8")
    )
    self.assertEqual(summary["status"], "ERROR")
    self.assertTrue(summary["truncated"])
    self.assertEqual(
        len(summary["error"]), export_mod.LOG_BUNDLE_MAX_ERROR_CHARS
    )
    self.assertTrue(summary["error"].endswith("... [truncated]"))

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
  def test_export_unsafe_verify_sarif_candidate_neutralized_by_formatter(
      self,
  ) -> None:
    fake_cache = MagicMock()
    fake_cache.get_receipt.return_value = MagicMock(
        artifacts={
            "sarif": "../escape\n::error::injected\n##[error]forged",
        }
    )
    stderr_buf = io.StringIO()
    with patch("sys.stderr", stderr_buf), scoped_stderr_logging("warning"):
      resolved = export_mod._resolve_verify_sarif_key(
          fake_cache, "finding_001", "verify-finding_001"
      )
    self.assertEqual(
        resolved, "tasks/verify-finding_001/output/finding_001.sarif"
    )
    lines = [ln for ln in stderr_buf.getvalue().splitlines() if ln.strip()]
    self.assertEqual(len(lines), 1)
    self.assertIn("repohost.export", lines[0])
    self.assertNotIn("::error::", lines[0])
    self.assertNotIn("##[error]", lines[0])


if __name__ == "__main__":
  unittest.main()
