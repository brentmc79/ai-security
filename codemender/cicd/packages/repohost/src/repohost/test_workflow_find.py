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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/adr/ADR-0004.md

"""Unit tests for Workflow.run_find reconciliation, isolation, and Tier 1/2."""

import io
import json
from pathlib import Path
import signal
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

from launcher.base import Launcher, LauncherError
from launcher.cache import CacheTransientError, LocalArtifactCache, ScanMetadata
from repohost import export as export_mod
from repohost import workflow as wf_mod
from repohost.formatting import (
    CELL_FAILED,
    CELL_NO_FIX,
    CELL_PATCH,
    CELL_SUGGESTED,
    CELL_WORKING,
    STICKY_SUMMARY_MARKER,
    UNTESTED_NOTE,
    format_summary_error,
    same_lines_note,
)
from repohost.github import gha_runner
from repohost.models import RepoHostError, SecurityGateState
from repohost.test_workflow_helpers import (
    SARIF_CLEAN,
    SARIF_WITH_FINDINGS,
    WorkflowCaseBase,
    make_change_context,
    make_comment,
    make_find_outcome,
    make_fix_outcome,
    make_receipt,
    make_sarif,
    single_hunk_diff,
    summary_cell,
)
from repohost.testing import InMemoryRepoHost
from repohost.workflow import FindStatus, Workflow, WorkflowConfig


class TestWorkflowFindLifecycleAndReconciliation(WorkflowCaseBase):
  """Find lifecycle, task-key reconciliation, dedup, and fault isolation."""

  change_id = "42"

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_req_0002_clean_find_publishes_success_gate_and_sticky_marker(
      self,
  ) -> None:
    self.launcher.find.return_value = make_find_outcome(SARIF_CLEAN)
    outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.status, FindStatus.CLEAN)
    self.assertEqual(outcome.gate_state, SecurityGateState.SUCCESS)
    self.assertEqual(
        [g.state for g in self.host.security_gates],
        [SecurityGateState.PENDING, SecurityGateState.SUCCESS],
    )
    self.assertIn("No security findings detected", self.host.current_summary)
    self.assertIn(STICKY_SUMMARY_MARKER, self.host.current_summary)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0002
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  def test_req_0002_find_launcher_error_and_failed_receipt_publish_error(
      self,
  ) -> None:
    failed_outcome = make_find_outcome(
        {}, receipt=make_receipt(
            "FAILURE", 1, "Scan failed", command="find-diff", task_id="find"
        ),
    )
    cm_failed_outcome = make_find_outcome(
        {}, receipt=make_receipt(
            "FAILURE", 3, "cm: analysis crashed",
            command="find-diff", task_id="find",
        ),
    )
    cases = [
        (
            "launcher-error",
            LauncherError("Worker timed out"),
            None,
            "Worker timed out",
            "CodeMender: Scan execution failed (see CI logs)",
        ),
        (
            "failed-receipt",
            None,
            failed_outcome,
            "Scan failed",
            "CodeMender: Scan execution failed (see CI logs)",
        ),
        (
            "failed-receipt-cm-source",
            None,
            cm_failed_outcome,
            "cm: analysis crashed",
            "CodeMender: Scan failed during analysis (see CI logs)",
        ),
    ]
    for (
        label, side_effect, return_value, expected_err, expected_gate_desc
    ) in cases:
      with self.subTest(label=label):
        host = InMemoryRepoHost(change_context=self.change_ctx)
        self.launcher.find.side_effect = side_effect
        self.launcher.find.return_value = return_value
        outcome = Workflow(host, self.launcher, self.config).run_find()

        self.assertFalse(outcome.ok)
        self.assertEqual(outcome.status, FindStatus.ERROR)
        self.assertEqual(outcome.gate_state, SecurityGateState.ERROR)
        self.assertEqual(
            host.latest_security_gate.state, SecurityGateState.ERROR
        )
        self.assertEqual(
            host.latest_security_gate.description, expected_gate_desc
        )
        self.assertNotIn(expected_err, host.latest_security_gate.description)
        self.assertIn(expected_err, outcome.error or "")

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  def test_req_0003_findings_detected_fixes_disabled(self) -> None:
    self.launcher.find.return_value = make_find_outcome(
        SARIF_WITH_FINDINGS, ("finding-001", "finding-002")
    )
    cfg = WorkflowConfig(workspace_dir=self.workspace, fix_enabled=False)
    outcome = Workflow(self.host, self.launcher, cfg).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.status, FindStatus.ACTIONABLE)
    self.assertEqual(outcome.gate_state, SecurityGateState.FAILURE)
    self.launcher.fix.assert_not_called()
    self.assertEqual(len(self.host.posted_suggestions), 0)
    for finding in outcome.findings:
      self.assertEqual(
          summary_cell(self.host.current_summary, finding.finding_id),
          CELL_NO_FIX,
      )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_req_0003_all_findings_already_commented_exits_cleanly(self) -> None:
    self.launcher.find.return_value = make_find_outcome(
        SARIF_WITH_FINDINGS, ("finding-001", "finding-002")
    )
    host = InMemoryRepoHost(
        change_context=self.change_ctx,
        existing_comments=[
            make_comment("c1", finding_id="finding-001", kind="suggestion"),
            make_comment("c2", finding_id="finding-002", kind="suggestion"),
        ],
    )
    outcome = Workflow(host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.launcher.fix.assert_not_called()
    self.assertEqual(len(host.posted_suggestions), 0)
    self.assertEqual(outcome.gate_state, SecurityGateState.FAILURE)
    self.assertEqual(
        host.latest_security_gate.description,
        "CodeMender: 2 security finding(s) detected (remediations suggested)",
    )
    for fid, cid in (("finding-001", "c1"), ("finding-002", "c2")):
      self.assertEqual(
          summary_cell(host.current_summary, fid),
          f"[{CELL_SUGGESTED}](https://inmemory.repo/{cid})",
      )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  def test_req_0005_fail_on_findings_false_skips_security_gates(self) -> None:
    self.launcher.find.return_value = make_find_outcome(SARIF_CLEAN)
    cfg = WorkflowConfig(workspace_dir=self.workspace, fail_on_findings=False)
    outcome = Workflow(self.host, self.launcher, cfg).run_find()

    self.assertTrue(outcome.ok)
    self.assertIsNone(outcome.gate_state)
    self.assertEqual(len(self.host.security_gates), 0)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  # Governing: docs/adr/ADR-0004.md
  def test_reconciles_scan_meta_task_ids_and_sarif_fingerprints(self) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "aabbcc112233"},
        {"path": "src/db.py", "line": 12, "fingerprint": "ddeeff445566"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif, ("finding-001", "finding-002"),
        {"finding-001": "aabbcc112233", "finding-002": "ddeeff445566"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10)),
        make_fix_outcome("finding-002", single_hunk_diff("src/db.py", 12)),
    ])

    outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.finding_ids, ["aabbcc112233", "ddeeff445566"])
    self.launcher.fix.assert_called_once_with(
        finding_ids=["finding-001", "finding-002"], max_workers=4
    )
    self.assertEqual(
        [s.finding_id for s in self.host.posted_suggestions],
        ["aabbcc112233", "ddeeff445566"],
    )
    comments_by_fp = {
        c.finding_id: c for c in self.host.list_existing_comments()
        if c.finding_id
    }
    for fp in ("aabbcc112233", "ddeeff445566"):
      self.assertEqual(summary_cell(self.host.summaries[0], fp), CELL_WORKING)
      self.assertEqual(
          summary_cell(self.host.current_summary, fp),
          f"[{CELL_SUGGESTED}]({comments_by_fp[fp].url})",
      )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/adr/ADR-0004.md
  def test_positional_fallback_maps_task_ids_when_scan_meta_empty(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_alpha"},
        {"path": "src/db.py", "line": 12, "fingerprint": "fp_beta"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif, ("finding-001", "finding-002")
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10)),
        make_fix_outcome("finding-002", single_hunk_diff("src/db.py", 12)),
    ])

    outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.finding_ids, ["fp_alpha", "fp_beta"])
    self.launcher.fix.assert_called_once_with(
        finding_ids=["finding-001", "finding-002"], max_workers=4
    )
    self.assertEqual(
        [s.finding_id for s in self.host.posted_suggestions],
        ["fp_alpha", "fp_beta"],
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  def test_intra_run_dedup_dispatches_first_task_id_per_fingerprint(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "message": "First dup",
         "fingerprint": "fp_dup"},
        {"path": "src/app.py", "line": 10, "message": "Second dup",
         "fingerprint": "fp_dup"},
        {"path": "src/db.py", "line": 12, "message": "Unique",
         "fingerprint": "fp_unique"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif,
        ("finding-001", "finding-002", "finding-003"),
        {"finding-001": "fp_dup", "finding-002": "fp_dup",
         "finding-003": "fp_unique"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10)),
        make_fix_outcome("finding-003", single_hunk_diff("src/db.py", 12)),
    ])

    outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(len(outcome.findings), 2)
    self.assertEqual(outcome.findings[0].message, "First dup")
    self.assertEqual(outcome.finding_ids, ["fp_dup", "fp_unique"])
    self.launcher.fix.assert_called_once_with(
        finding_ids=["finding-001", "finding-003"], max_workers=4
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_bot_dedup_filters_comment_kind_trust_and_preserves_cell_status(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 1, "fingerprint": "fp_sugg"},
        {"path": "src/app.py", "line": 2, "fingerprint": "fp_patch"},
        {"path": "src/app.py", "line": 3, "fingerprint": "fp_both"},
        {"path": "src/db.py", "line": 4, "fingerprint": "fp_novel"},
    ])
    host = InMemoryRepoHost(
        change_context=self.change_ctx,
        existing_comments=[
            make_comment("c1", finding_id="fp_sugg", kind="suggestion"),
            make_comment("c2", finding_id="fp_patch", kind="patch"),
            make_comment("c3a", finding_id="fp_both", kind="patch"),
            make_comment("c3b", finding_id="fp_both", kind="suggestion"),
            # Non-fix, untrusted, or outdated comments MUST NOT suppress fix.
            make_comment("c4a", finding_id="fp_novel", kind="reply"),
            make_comment("c4b", finding_id="fp_novel", kind="summary"),
            make_comment("c4c", finding_id="fp_novel", kind="suggestion",
                         is_bot_comment=False),
            make_comment("c4d", finding_id="fp_novel", kind="suggestion",
                         outdated=True),
            make_comment("c4e", finding_id="fp_novel", kind="comment",
                         is_bot_comment=False),
        ],
    )
    self.launcher.find.return_value = make_find_outcome(
        sarif,
        ("finding-001", "finding-002", "finding-003", "finding-004"),
        {"finding-001": "fp_sugg", "finding-002": "fp_patch",
         "finding-003": "fp_both", "finding-004": "fp_novel"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-004", single_hunk_diff("src/db.py", 4))
    ])

    outcome = Workflow(host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.status, FindStatus.ACTIONABLE)
    self.launcher.fix.assert_called_once_with(
        finding_ids=["finding-004"], max_workers=4
    )
    self.assertEqual(len(host.posted_suggestions), 1)
    self.assertEqual(host.posted_suggestions[0].finding_id, "fp_novel")

    expected_initial = {
        "fp_sugg": f"[{CELL_SUGGESTED}](https://inmemory.repo/c1)",
        "fp_patch": f"[{CELL_PATCH}](https://inmemory.repo/c2)",
        "fp_both": f"[{CELL_SUGGESTED}](https://inmemory.repo/c3b)",
        "fp_novel": CELL_WORKING,
    }
    for fp, cell in expected_initial.items():
      self.assertEqual(summary_cell(host.summaries[0], fp), cell)
    novel_comment = [
        c for c in host.list_existing_comments()
        if c.finding_id == "fp_novel" and c.kind == "suggestion"
        and c.is_bot_comment and not c.outdated
    ][0]
    expected_final = {
        **expected_initial,
        "fp_novel": f"[{CELL_SUGGESTED}]({novel_comment.url})",
    }
    for fp, cell in expected_final.items():
      self.assertEqual(summary_cell(host.current_summary, fp), cell)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_per_fix_failure_isolation_continues_sibling_fixes(self) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_fail"},
        {"path": "src/db.py", "line": 12, "fingerprint": "fp_ok"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif, ("finding-001", "finding-002"),
        {"finding-001": "fp_fail", "finding-002": "fp_ok"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10)),
        make_fix_outcome("finding-002", single_hunk_diff("src/db.py", 12)),
    ])

    orig_post = self.host.post_suggestion

    def flaky_post(suggestion):
      if suggestion.finding_id == "fp_fail":
        raise RepoHostError("Transient API 500")
      return orig_post(suggestion)

    with patch.object(self.host, "post_suggestion", side_effect=flaky_post):
      outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(outcome.status, FindStatus.ACTIONABLE)
    self.assertEqual(
        summary_cell(self.host.current_summary, "fp_fail"), CELL_FAILED
    )
    ok_comment = [
        c for c in self.host.list_existing_comments()
        if c.finding_id == "fp_ok"
    ][0]
    self.assertEqual(
        summary_cell(self.host.current_summary, "fp_ok"),
        f"[{CELL_SUGGESTED}]({ok_comment.url})",
    )
    self.assertEqual(len(self.host.posted_suggestions), 1)
    self.assertEqual(self.host.posted_suggestions[0].finding_id, "fp_ok")
    self.assertEqual(
        self.host.latest_security_gate.description,
        "CodeMender: 2 security finding(s) detected (remediations suggested)",
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_clean_no_fix_vs_failed_classification(self) -> None:
    cases = [
        (
            "old_worker_exit_code_3_clean",
            make_receipt("FAILURE", 3, None),
            "",
            "",
            CELL_NO_FIX,
        ),
        (
            "new_worker_exit_code_3_cm_error",
            make_receipt("FAILURE", 3, "cm: build failed"),
            "",
            "cm: build failed",
            CELL_FAILED,
        ),
        (
            "new_worker_exit_code_3_timeout_error",
            make_receipt("FAILURE", 3, "timeout: cm fix timed out"),
            "",
            "timeout: cm fix timed out",
            CELL_FAILED,
        ),
        (
            "new_worker_exit_code_3_runner_error",
            make_receipt("FAILURE", 3, "runner: git diff failed"),
            "",
            "runner: git diff failed",
            CELL_FAILED,
        ),
        (
            "new_worker_exit_code_3_transit_error",
            make_receipt("FAILURE", 3, "transit: upload failed"),
            "",
            "transit: upload failed",
            CELL_FAILED,
        ),
        (
            "non_fix_command_exit_code_3",
            make_receipt("FAILURE", 3, None, command="verify"),
            "",
            "",
            CELL_FAILED,
        ),
        (
            "success_empty_patch_msg",
            make_receipt("SUCCESS", 0, None),
            "",
            "Empty patch produced for finding f1",
            CELL_NO_FIX,
        ),
        (
            "success_not_found_msg",
            make_receipt("SUCCESS", 0, None),
            "",
            "Patch artifact not found for finding f1",
            CELL_NO_FIX,
        ),
        (
            "success_blank_diff",
            make_receipt("SUCCESS", 0, None),
            "  \n",
            "",
            CELL_NO_FIX,
        ),
        (
            "exit_code_1_crash",
            make_receipt("FAILURE", 1, "boom"),
            "",
            "boom",
            CELL_FAILED,
        ),
        (
            "exit_code_124_timeout",
            make_receipt("FAILURE", 124, "timeout"),
            "",
            "timeout",
            CELL_FAILED,
        ),
        (
            "oversized_patch_error",
            make_receipt("SUCCESS", 0, None),
            "",
            "Patch for finding f1 exceeded maximum size",
            CELL_FAILED,
        ),
    ]
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_one"}
    ])
    for label, receipt, diff, error, expected_cell in cases:
      with self.subTest(label=label):
        host = InMemoryRepoHost(change_context=self.change_ctx)
        self.launcher.find.return_value = make_find_outcome(
            sarif, ("finding-001",)
        )
        self.launcher.fix.return_value = iter([
            make_fix_outcome("finding-001", diff, receipt=receipt, error=error)
        ])
        outcome = Workflow(host, self.launcher, self.config).run_find()

        self.assertTrue(outcome.ok)
        self.assertEqual(
            summary_cell(host.current_summary, "fp_one"), expected_cell
        )
        self.assertEqual(len(host.posted_suggestions), 0)
        self.assertEqual(
            host.latest_security_gate.state, SecurityGateState.FAILURE
        )
        self.assertEqual(
            host.latest_security_gate.description,
            "CodeMender: 1 security finding(s) detected",
        )


class TestWorkflowFindDeliveryOverlapAndGates(WorkflowCaseBase):
  """Tier 1/2 suggestion delivery, overlap notices, and REQ-0005 gates."""

  change_id = "42"

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_tier1_single_and_multiline_hunks_populate_replacement_and_lines(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_single"},
        {"path": "src/db.py", "line": 4, "fingerprint": "fp_multi"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif, ("finding-001", "finding-002"),
        {"finding-001": "fp_single", "finding-002": "fp_multi"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome(
            "finding-001",
            single_hunk_diff(
                "src/app.py", 10, ("bad()",), ("safe()",),
                include_git_header=False,
            ),
        ),
        make_fix_outcome(
            "finding-002",
            single_hunk_diff(
                "src/db.py", 4, ("old4", "old5", "old6"), ("new4", "new5"),
                include_git_header=True,
            ),
        ),
    ])

    outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(len(self.host.posted_suggestions), 2)
    s1, s2 = self.host.posted_suggestions
    self.assertEqual(
        (s1.finding_id, s1.file_path, s1.start_line, s1.line, s1.replacement),
        ("fp_single", "src/app.py", None, 10, "safe()\n"),
    )
    self.assertEqual(
        (s2.finding_id, s2.file_path, s2.start_line, s2.line, s2.replacement),
        ("fp_multi", "src/db.py", 4, 6, "new4\nnew5\n"),
    )
    comments_by_fp = {
        c.finding_id: c for c in self.host.list_existing_comments()
        if c.finding_id
    }
    for sugg, fp in ((s1, "fp_single"), (s2, "fp_multi")):
      self.assertIn(UNTESTED_NOTE, sugg.summary)
      self.assertEqual(
          summary_cell(self.host.current_summary, fp),
          f"[{CELL_SUGGESTED}]({comments_by_fp[fp].url})",
      )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_cell_status_uses_returned_comment_kind_on_host_downgrade(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_host_422"}
    ])
    self.launcher.find.return_value = make_find_outcome(sarif, ("finding-001",))
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10))
    ])
    fallback_comment = make_comment(
        "c99", finding_id="fp_host_422", kind="patch"
    )
    with patch.object(
        self.host, "post_suggestion", return_value=fallback_comment
    ) as mock_post:
      outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    mock_post.assert_called_once()
    self.assertEqual(mock_post.call_args.args[0].replacement, "safe()\n")
    self.assertEqual(
        summary_cell(self.host.current_summary, "fp_host_422"),
        f"[{CELL_PATCH}]({fallback_comment.url})",
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_multi_file_and_multi_hunk_downgrade_to_clean_tier2_summary(
      self,
  ) -> None:
    cases = [
        ("multi_file",
         single_hunk_diff("src/app.py", 10) + single_hunk_diff("src/db.py", 12),
         "src/app.py", 10, "multiple files"),
        ("multi_hunk",
         "diff --git a/src/app.py b/src/app.py\n"
         "--- a/src/app.py\n+++ b/src/app.py\n"
         "@@ -2,1 +2,1 @@\n-bad()\n+safe1()\n"
         "@@ -10,1 +10,1 @@\n-bad()\n+safe2()\n",
         "src/app.py", 10, "multiple diff hunks"),
        ("new_file",
         "--- /dev/null\n+++ b/src/new_helper.py\n"
         "@@ -0,0 +1,1 @@\n+def safe(): pass\n",
         "src/app.py", 10, "creates a new file"),
    ]
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_t2"}
    ])
    for (
        label,
        diff_text,
        expected_path,
        expected_line,
        reason_fragment,
    ) in cases:
      with self.subTest(label=label):
        host = InMemoryRepoHost(change_context=self.change_ctx)
        self.launcher.find.return_value = make_find_outcome(
            sarif, ("finding-001",)
        )
        self.launcher.fix.return_value = iter([
            make_fix_outcome("finding-001", diff_text)
        ])
        outcome = Workflow(host, self.launcher, self.config).run_find()

        self.assertTrue(outcome.ok)
        self.assertEqual(len(host.posted_suggestions), 1)
        sugg = host.posted_suggestions[0]
        self.assertIsNone(sugg.replacement)
        self.assertEqual(sugg.line, expected_line)
        self.assertIsNone(sugg.start_line)
        self.assertEqual(sugg.file_path, expected_path)
        self.assertEqual(sugg.patch, diff_text)
        self.assertIn("Fix for CWE-78:", sugg.summary)
        self.assertIn(reason_fragment, sugg.summary)
        self.assertIn(UNTESTED_NOTE, sugg.summary)
        self.assertNotIn("```diff", sugg.summary)
        self.assertNotIn("````diff", sugg.summary)
        posted_comment = [
            c for c in host.list_existing_comments() if c.finding_id == "fp_t2"
        ][0]
        self.assertEqual(
            summary_cell(host.current_summary, "fp_t2"),
            f"[{CELL_PATCH}]({posted_comment.url})",
        )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_overlapping_sibling_fixes_append_note_and_reply_to_prior(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_1"},
        {"path": "src/app.py", "line": 11, "fingerprint": "fp_2"},
        {"path": "src/app.py", "line": 18, "fingerprint": "fp_disjoint"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif, ("finding-001", "finding-002", "finding-003"),
        {"finding-001": "fp_1", "finding-002": "fp_2",
         "finding-003": "fp_disjoint"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome(
            "finding-001",
            single_hunk_diff("src/app.py", 10, ("a", "b"), ("a1", "b1")),
        ),
        make_fix_outcome(
            "finding-002",
            single_hunk_diff("src/app.py", 11, ("b", "c"), ("b2", "c2")),
        ),
        make_fix_outcome(
            "finding-003",
            single_hunk_diff("src/app.py", 18, ("z",), ("z1",)),
        ),
    ])

    outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    self.assertEqual(len(self.host.posted_suggestions), 3)
    s1, s2, s3 = self.host.posted_suggestions
    self.assertNotIn("changes the same lines", s1.summary)
    self.assertNotIn("changes the same lines", s3.summary)

    sugg_comments = [
        c for c in self.host.list_existing_comments() if c.kind == "suggestion"
    ]
    c1, c2 = sugg_comments[0], sugg_comments[1]
    self.assertIn(same_lines_note([(1, c1.url)]), s2.summary)
    self.assertEqual(
        self.host.replies, ((c1.comment_id, same_lines_note([(2, c2.url)])),)
    )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  def test_overlap_reply_error_is_best_effort_and_non_fatal(self) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_1"},
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_2"},
    ])
    self.launcher.find.return_value = make_find_outcome(
        sarif, ("finding-001", "finding-002"),
        {"finding-001": "fp_1", "finding-002": "fp_2"},
    )
    self.launcher.fix.return_value = iter([
        make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10)),
        make_fix_outcome("finding-002", single_hunk_diff("src/app.py", 10)),
    ])

    with patch.object(
        self.host, "reply_to_comment", side_effect=RepoHostError("reply 403")
    ):
      outcome = Workflow(self.host, self.launcher, self.config).run_find()

    self.assertTrue(outcome.ok)
    comments_by_fp = {
        c.finding_id: c for c in self.host.list_existing_comments()
        if c.finding_id
    }
    for fp in ("fp_1", "fp_2"):
      self.assertEqual(
          summary_cell(self.host.current_summary, fp),
          f"[{CELL_SUGGESTED}]({comments_by_fp[fp].url})",
      )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
  def test_summary_cell_links_artifacts_fallback_and_rejects_unsafe_urls(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_url"}
    ])
    self.launcher.find.return_value = make_find_outcome(sarif, ("finding-001",))
    cases = [
        (
            "artifacts_url",
            "https://github.com/org/repo/actions/runs/99#artifacts",
            f"[{CELL_PATCH}]"
            "(https://github.com/org/repo/actions/runs/99#artifacts)",
        ),
        ("empty_url", "", CELL_PATCH),
        ("javascript_scheme", "javascript:alert(1)", CELL_PATCH),
        ("paren_breakout", "https://example.com/a)b", CELL_PATCH),
        ("pipe_breakout", "https://example.com/a|b", CELL_PATCH),
        ("mention_at", "https://user@example.com/p", CELL_PATCH),
    ]
    for label, returned_url, expected_cell in cases:
      with self.subTest(label=label):
        host = InMemoryRepoHost(change_context=self.change_ctx)
        self.launcher.fix.return_value = iter([
            make_fix_outcome("finding-001", single_hunk_diff("src/app.py", 10))
        ])
        fallback = make_comment("", finding_id="fp_url", kind="patch")
        fallback = type(fallback)(
            comment_id="",
            url=returned_url,
            finding_id="fp_url",
            kind="patch",
            body="patch",
            is_bot_comment=True,
        )
        with patch.object(host, "post_suggestion", return_value=fallback):
          outcome = Workflow(host, self.launcher, self.config).run_find()
        self.assertTrue(outcome.ok)
        self.assertEqual(
            summary_cell(host.current_summary, "fp_url"), expected_cell
        )

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_req_0005_exact_security_gate_descriptions(self) -> None:
    host_bad = InMemoryRepoHost(
        change_context=make_change_context(change_id="42", base_sha="invalid")
    )
    out_bad = Workflow(host_bad, self.launcher, self.config).run_find()
    self.assertEqual(out_bad.status, FindStatus.ERROR)
    self.assertEqual(
        host_bad.latest_security_gate.description,
        "CodeMender: Scan execution failed (see CI logs)",
    )
    self.assertIn("Invalid or missing change context", out_bad.error or "")

    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_crash"}
    ])
    self.launcher.find.return_value = make_find_outcome(sarif, ("finding-001",))

    for label, exc, expected_desc, expected_outcome_fragment in (
        (
            "launcher-error-generic",
            LauncherError("Docker daemon died\n::error::bad"),
            "CodeMender: Scan execution failed (see CI logs)",
            "Docker daemon died\n::error::bad",
        ),
        (
            "launcher-error-timeout",
            LauncherError("timeout: find-diff failed: raw detail"),
            "CodeMender: Scan timed out (see CI logs)",
            "timeout: find-diff failed: raw detail",
        ),
        (
            "launcher-error-cm-prefix",
            LauncherError("cm: analysis crashed"),
            "CodeMender: Scan failed during analysis (see CI logs)",
            "cm: analysis crashed",
        ),
        (
            "launcher-error-transit",
            LauncherError("transit: GCS 503"),
            "CodeMender: Scan failed during artifact transit (see CI logs)",
            "transit: GCS 503",
        ),
        (
            "launcher-error-runner",
            LauncherError("runner: dispatch error"),
            "CodeMender: Scan runner failed (see CI logs)",
            "runner: dispatch error",
        ),
        (
            "keyboard-interrupt",
            KeyboardInterrupt(),
            "CodeMender: Scan interrupted or cancelled",
            "cancelled",
        ),
    ):
      with self.subTest(label=label):
        self.launcher.fix.side_effect = exc
        self.launcher.stop.reset_mock()
        host = InMemoryRepoHost(change_context=self.change_ctx)
        outcome = Workflow(host, self.launcher, self.config).run_find()
        self.assertEqual(outcome.status, FindStatus.ERROR)
        self.assertEqual(
            host.latest_security_gate.state, SecurityGateState.ERROR
        )
        self.assertEqual(host.latest_security_gate.description, expected_desc)
        self.assertIn(expected_outcome_fragment, outcome.error or "")
        self.launcher.stop.assert_called_once()

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_abort_fixes_timeout_renders_templated_summary(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/app.py", "line": 10, "fingerprint": "fp_abort"}
    ])
    self.launcher.find.return_value = make_find_outcome(sarif, ("finding-001",))
    err = LauncherError("timeout: raw\ntraceback\n::error::injected")
    expected_summary_err = format_summary_error("timeout")

    gha_renderer = gha_runner._build_summary_renderer({
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": "org/repo",
        "GITHUB_RUN_ID": "999",
    })
    seen_custom_errors: list[str | None] = []

    def _custom_renderer(findings, cell_statuses=None, error=None):
      del findings, cell_statuses
      seen_custom_errors.append(error)
      return f"{STICKY_SUMMARY_MARKER}\nCUSTOM: {error}"

    for label, renderer in (
        ("default_render_summary", None),
        ("gha_build_summary_renderer", gha_renderer),
        ("custom_renderer", _custom_renderer),
    ):
      with self.subTest(renderer=label):
        self.launcher.fix.side_effect = err
        host = InMemoryRepoHost(change_context=self.change_ctx)
        outcome = Workflow(
            host, self.launcher, self.config, render_summary=renderer
        ).run_find()
        self.assertEqual(outcome.status, FindStatus.ERROR)
        self.assertEqual(
            outcome.error, "timeout: raw\ntraceback\n::error::injected"
        )
        self.assertEqual(
            host.latest_security_gate.description,
            "CodeMender: Scan timed out (see CI logs)",
        )
        summary = host.current_summary or ""
        self.assertIn(expected_summary_err, summary)
        self.assertNotIn("Scan execution failed.", summary)
        for leaked in ("raw", "traceback", "::error::", "injected"):
          self.assertNotIn(leaked, summary)
        if label == "gha_build_summary_renderer":
          self.assertIn(
              "[Workflow run logs](https://github.com/org/repo/actions/runs/999)",
              summary,
          )
    self.assertEqual(seen_custom_errors[-1], expected_summary_err)


class TestSharedWorkflowCompositionHelpers(unittest.TestCase):
  """Tests shared Cloud Run launcher, artifact export, and signal helpers."""

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0001
  def test_create_cloudrun_launcher_wires_4_field_config(
      self,
  ) -> None:
    fake_mod = types.ModuleType("launcher.cloudrun")
    fake_mod.CloudRunConfig = lambda **kw: types.SimpleNamespace(**kw)
    fake_mod.CloudRunClient = MagicMock(name="CloudRunClient")
    fake_mod.CloudRunLauncher = lambda **kw: types.SimpleNamespace(**kw)
    with tempfile.TemporaryDirectory() as tmp_str:
      cache = LocalArtifactCache(Path(tmp_str) / "cache")
      with patch.dict(sys.modules, {"launcher.cloudrun": fake_mod}):
        built = wf_mod.create_cloudrun_launcher(
            project="demo-proj-01",
            bucket="demo-bucket",
            job_name="cm-job",
            region="us-central1",
            cache=cache,
            log_level="warning",
            max_parallel=3,
        )
    cfg = fake_mod.CloudRunClient.call_args.args[0]
    self.assertEqual(
        (cfg.project, cfg.bucket, cfg.job_name, cfg.region),
        ("demo-proj-01", "demo-bucket", "cm-job", "us-central1"),
    )
    self.assertIs(built.cache, cache)
    self.assertEqual(built.log_level, "warning")
    self.assertEqual(built.config.max_parallel, 3)

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
  def test_export_artifacts_exports_reports_and_blocks_symlinks(
      self,
  ) -> None:
    with tempfile.TemporaryDirectory() as tmp_str:
      root = Path(tmp_str)
      cache = LocalArtifactCache(root / "cache")
      cache.put_bytes("tasks/find/output/report.sarif", b'{"runs":[{}]}')
      cache.put_bytes("tasks/find/output/report.md", b"# Summary\n")
      cache.put_scan_meta(
          ScanMetadata(
              base_ref="a" * 40,
              head_sha="b" * 40,
              finding_ids=("finding-001", "finding-002"),
              fingerprints={"finding-001": "fp1", "finding-002": "fp2"},
          )
      )
      cache.put_bytes("findings/finding-001.sarif", b'{"finding":1}')
      cache.put_bytes("tasks/fix-finding-001/output/finding-001.diff", b"+ok\n")
      cache.put_bytes("findings/finding-002.sarif", b'{"finding":2}')
      cache.put_bytes(
          "tasks/fix-finding-002/output/finding-002.diff", b"   \n\t\n"
      )

      real_parent = root / "real_var"
      real_parent.mkdir()
      symlink_parent = root / "var_alias"
      symlink_parent.symlink_to(real_parent)
      out_dir = symlink_parent / "out"

      attempted = (
          export_mod.AttemptedTask("find", "find-diff"),
          export_mod.AttemptedTask(
              "fix-finding-001",
              "fix",
              finding_id="finding-001",
              fingerprint="fp1",
          ),
          export_mod.AttemptedTask(
              "fix-finding-002",
              "fix",
              finding_id="finding-002",
              fingerprint="fp2",
          ),
      )
      export_mod.export_artifacts(cache, out_dir, attempted_tasks=attempted)
      self.assertEqual(
          (out_dir / "report.sarif").read_bytes(), b'{"runs":[{}]}'
      )
      self.assertEqual((out_dir / "report.md").read_bytes(), b"# Summary\n")
      self.assertEqual(
          (out_dir / "findings/finding-001.sarif").read_bytes(),
          b'{"finding":1}',
      )
      self.assertEqual(
          (out_dir / "fixes/finding-001.diff").read_bytes(), b"+ok\n"
      )
      self.assertEqual(
          (out_dir / "findings/finding-002.sarif").read_bytes(),
          b'{"finding":2}',
      )
      self.assertFalse((out_dir / "fixes/finding-002.diff").exists())
      self.assertTrue((out_dir / "cm-logs/summary.json").is_file())

      outside = root / "outside"
      outside.mkdir()
      sym_out = root / "sym_out"
      sym_out.symlink_to(outside)
      export_mod.export_artifacts(cache, sym_out, attempted_tasks=attempted)
      self.assertFalse((outside / "report.sarif").exists())
      self.assertFalse((outside / "cm-logs").exists())
      with self.assertRaisesRegex(ValueError, "symlink"):
        export_mod.write_artifact_bytes(sym_out, "report.sarif", b"bad")

      (out_dir / "link").symlink_to(outside)
      with self.assertRaisesRegex(ValueError, "symlink"):
        export_mod.write_artifact_bytes(out_dir, "link/escape.txt", b"bad")
      with self.assertRaisesRegex(ValueError, "Unsafe"):
        export_mod.write_artifact_bytes(out_dir, "../escape.txt", b"bad")
      with self.assertRaisesRegex(ValueError, "Unsafe"):
        export_mod.write_artifact_bytes(out_dir, "", b"bad")

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0006
  def test_stop_on_signal_raises_once_without_side_effects_and_restores(
      self,
  ) -> None:
    prev = signal.getsignal(signal.SIGTERM)
    with wf_mod.stop_on_signal():
      handler = signal.getsignal(signal.SIGTERM)
      with self.assertRaises(KeyboardInterrupt):
        handler(signal.SIGTERM, None)
      handler(signal.SIGTERM, None)
    self.assertEqual(signal.getsignal(signal.SIGTERM), prev)
    with self.assertRaises(TypeError):
      wf_mod.stop_on_signal(object())  # type: ignore[call-arg]


class _RealLayer1Launcher(Launcher):
  """Concrete Launcher exercising base.py find()/fix()/run_worker() paths."""

  def __init__(self, cache: LocalArtifactCache, dispatch_fn) -> None:
    super().__init__(cache=cache)
    self._dispatch_fn = dispatch_fn

  def ensure_repo_snapshot(
      self, repo_dir: Path | str, base_ref: str | None = None
  ) -> None:
    del repo_dir, base_ref

  def _dispatch_worker(
      self, task_id: str, timeout_seconds: int | None = None
  ) -> int:
    del timeout_seconds
    return self._dispatch_fn(task_id, self.cache)


class TestLauncherWorkflowCrossPackageIntegration(unittest.TestCase):
  """Cross-package integration across codemender, launcher, and repohost."""

  def setUp(self) -> None:
    self.temp_dir = tempfile.TemporaryDirectory()
    self.root = Path(self.temp_dir.name)
    self.workspace = self.root / "repo"
    self.workspace.mkdir()
    self.change_ctx = make_change_context(change_id="99")
    self.config = WorkflowConfig(workspace_dir=self.workspace)

  def tearDown(self) -> None:
    self.temp_dir.cleanup()

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0003
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
  def test_real_launcher_find_failure_flows_error_source_without_runner_log(
      self,
  ) -> None:
    secret_log = (
        "SECRET_RAW_RUNNER_LOG_LINE\nTraceback (most recent call last):\n"
    )
    cases = [
        (
            "cm-receipt-error",
            "CodeMender: Scan failed during analysis (see CI logs)",
            ("cm:", "analysis crashed"),
            lambda task_id, cache: (
                cache.put_bytes(
                    f"tasks/{task_id}/output/runner.log",
                    secret_log.encode("utf-8"),
                ),
                cache.put_receipt(
                    task_id,
                    make_receipt(
                        status="FAILURE",
                        exit_code=3,
                        command="find-diff",
                        task_id=task_id,
                        error="cm: analysis crashed\n::error::inject",
                    ),
                ),
                3,
            )[-1],
        ),
        (
            "dispatch-timeout-fallback",
            "CodeMender: Scan timed out (see CI logs)",
            ("timeout:", "Worker dispatch timed out: deadline"),
            lambda task_id, cache: (_ for _ in ()).throw(
                TimeoutError("deadline\n##[error]x")
            ),
        ),
    ]
    for label, expected_gate_desc, expected_fragments, dispatch_fn in cases:
      with self.subTest(case=label):
        cache = LocalArtifactCache(self.root / f"cache_{label}")
        launcher = _RealLayer1Launcher(cache, dispatch_fn)
        host = InMemoryRepoHost(change_context=self.change_ctx)
        wf = Workflow(host, launcher, self.config)
        with (
            patch(
                "launcher.base._resolve_head_sha",
                return_value=self.change_ctx.head_sha,
            ),
            patch("sys.stderr", new_callable=io.StringIO),
        ):
          outcome = wf.run_find()
        self.assertEqual(outcome.status, FindStatus.ERROR)
        self.assertEqual(
            host.latest_security_gate.state, SecurityGateState.ERROR
        )
        self.assertEqual(
            host.latest_security_gate.description, expected_gate_desc
        )
        for fragment in expected_fragments:
          self.assertIn(fragment, outcome.error or "")
        self.assertNotIn("SECRET_RAW_RUNNER_LOG_LINE", outcome.error or "")

        out_dir = self.root / f"out_{label}"
        wf.export_artifacts(out_dir)
        summary = json.loads(
            (out_dir / "cm-logs/summary.json").read_text(encoding="utf-8")
        )
        self.assertEqual(summary["status"], "ERROR")
        self.assertFalse(summary["truncated"])
        for fragment in expected_fragments:
          self.assertIn(fragment, summary["error"])
        self.assertNotIn("SECRET_RAW_RUNNER_LOG_LINE", summary["error"])

  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0005
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
  def test_summary_json_enforces_4096_char_cap_and_truncated_flag(
      self,
  ) -> None:
    # 1. Receipt repr exceeding 500 chars keeps trailing cm: error intact in
    # summary.json without premature truncation (truncated remains False).
    cache_mid = LocalArtifactCache(self.root / "cache_mid_err")
    long_artifact_map = {f"artifact_{i:02d}": f"tasks/find/output/file_{i:02d}.sarif" for i in range(15)}
    mid_receipt = make_receipt(
        "FAILURE",
        3,
        "cm: root cause preserved past char 500\n##[error]raw-json-detail",
        command="find-diff",
        task_id="find",
    )
    mid_receipt = mid_receipt.__class__(
        status=mid_receipt.status,
        exit_code=mid_receipt.exit_code,
        command=mid_receipt.command,
        task_id=mid_receipt.task_id,
        started_at=mid_receipt.started_at,
        completed_at=mid_receipt.completed_at,
        duration_seconds=mid_receipt.duration_seconds,
        finding_count=mid_receipt.finding_count,
        artifacts=long_artifact_map,
        error=mid_receipt.error,
    )
    launcher_mid = MagicMock()
    launcher_mid.cache = cache_mid
    launcher_mid.find.return_value = make_find_outcome({}, receipt=mid_receipt)
    host_mid = InMemoryRepoHost(change_context=self.change_ctx)
    wf_mid = Workflow(host_mid, launcher_mid, self.config)
    outcome_mid = wf_mid.run_find()
    self.assertEqual(outcome_mid.status, FindStatus.ERROR)
    self.assertGreater(len(outcome_mid.error or ""), 600)
    self.assertIn(
        "cm: root cause preserved past char 500", outcome_mid.error or ""
    )
    self.assertEqual(
        host_mid.latest_security_gate.description,
        "CodeMender: Scan failed during analysis (see CI logs)",
    )
    out_mid = self.root / "out_mid_err"
    wf_mid.export_artifacts(out_mid)
    summary_mid = json.loads(
        (out_mid / "cm-logs/summary.json").read_text(encoding="utf-8")
    )
    self.assertEqual(summary_mid["status"], "ERROR")
    self.assertFalse(summary_mid["truncated"])
    self.assertEqual(summary_mid["error"], outcome_mid.error)
    self.assertIn(
        "cm: root cause preserved past char 500", summary_mid["error"]
    )

    # 2. Run error exceeding LOG_BUNDLE_MAX_ERROR_CHARS (4,096) is capped by
    # export.py with truncation suffix and sets truncated: True.
    cache_long = LocalArtifactCache(self.root / "cache_long_err")
    oversized_err = "cm: " + ("E" * (export_mod.LOG_BUNDLE_MAX_ERROR_CHARS + 500))
    launcher_long = MagicMock()
    launcher_long.cache = cache_long
    launcher_long.find.side_effect = LauncherError(oversized_err)
    host_long = InMemoryRepoHost(change_context=self.change_ctx)
    wf_long = Workflow(host_long, launcher_long, self.config)
    outcome_long = wf_long.run_find()
    self.assertEqual(outcome_long.status, FindStatus.ERROR)
    self.assertEqual(outcome_long.error, oversized_err)
    self.assertEqual(
        host_long.latest_security_gate.description,
        "CodeMender: Scan failed during analysis (see CI logs)",
    )
    out_long = self.root / "out_long_err"
    wf_long.export_artifacts(out_long)
    summary_long = json.loads(
        (out_long / "cm-logs/summary.json").read_text(encoding="utf-8")
    )
    self.assertEqual(summary_long["status"], "ERROR")
    self.assertTrue(summary_long["truncated"])
    self.assertEqual(
        len(summary_long["error"]), export_mod.LOG_BUNDLE_MAX_ERROR_CHARS
    )
    self.assertTrue(summary_long["error"].endswith("... [truncated]"))

  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0006
  # Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
  # Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0003
  def test_real_launcher_fix_exit3_and_transit_fallback_flow_to_summary(
      self,
  ) -> None:
    sarif = make_sarif([
        {"path": "src/a.py", "line": 10, "fingerprint": "fp_clean_nofix"},
        {"path": "src/b.py", "line": 20, "fingerprint": "fp_cm_exit3"},
        {"path": "src/c.py", "line": 30, "fingerprint": "fp_transit_fail"},
    ])
    cache = LocalArtifactCache(self.root / "cache_fix_matrix")

    def _dispatch(task_id: str, target_cache: LocalArtifactCache) -> int:
      if task_id == "find":
        target_cache.put_bytes(
            "tasks/find/output/report.sarif",
            json.dumps(sarif).encode("utf-8"),
        )
        target_cache.put_receipt(
            task_id,
            make_receipt(
                status="SUCCESS",
                exit_code=0,
                command="find-diff",
                task_id=task_id,
            ),
        )
        return 0
      target_cache.put_bytes(
          f"tasks/{task_id}/output/runner.log",
          f"log-marker-{task_id}\n".encode("utf-8"),
      )
      if task_id == "fix-finding-001":
        target_cache.put_receipt(
            task_id,
            make_receipt(
                status="FAILURE",
                exit_code=3,
                command="fix",
                task_id=task_id,
                error=None,
            ),
        )
        return 3
      if task_id == "fix-finding-002":
        target_cache.put_receipt(
            task_id,
            make_receipt(
                status="FAILURE",
                exit_code=3,
                command="fix",
                task_id=task_id,
                error="cm: contradictory FIXED with empty diff",
            ),
        )
        return 3
      return 3

    orig_get_receipt = cache.get_receipt

    def _get_receipt_with_transit_error(task_id: str):
      if task_id == "fix-finding-003":
        raise CacheTransientError("GCS 503 reading receipt")
      return orig_get_receipt(task_id)

    launcher = _RealLayer1Launcher(cache, _dispatch)
    host = InMemoryRepoHost(change_context=self.change_ctx)
    stderr_buf = io.StringIO()
    with (
        patch.object(
            cache, "get_receipt", side_effect=_get_receipt_with_transit_error
        ),
        patch(
            "launcher.base._resolve_head_sha",
            return_value=self.change_ctx.head_sha,
        ),
        patch("sys.stderr", stderr_buf),
    ):
      outcome = Workflow(host, launcher, self.config).run_find()

    self.assertEqual(outcome.status, FindStatus.ACTIONABLE)
    summary = host.current_summary or ""
    self.assertEqual(summary_cell(summary, "fp_clean_nofix"), CELL_NO_FIX)
    self.assertEqual(summary_cell(summary, "fp_cm_exit3"), CELL_FAILED)
    self.assertEqual(summary_cell(summary, "fp_transit_fail"), CELL_FAILED)
    spilled = stderr_buf.getvalue()
    self.assertNotIn("log-marker-fix-finding-001", spilled)
    self.assertIn("log-marker-fix-finding-002", spilled)
    self.assertIn("log-marker-fix-finding-003", spilled)
    rec3 = orig_get_receipt("fix-finding-003")
    self.assertTrue((rec3.error or "").startswith("transit: "))


if __name__ == "__main__":
  unittest.main()
