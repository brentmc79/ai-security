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

# Governing: docs/openspec/specs/tech/components/find-diff/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/verify/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0007
"""Unit tests for `codemender.runner.__main__`."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import logging
from pathlib import Path
import unittest
from unittest import mock

from codemender.cm import CmAdapter
from codemender.log_format import CodeMenderFormatter
from codemender.log_format import DEFAULT_LOG_LEVEL
from codemender.log_format import LOG_LEVELS
from codemender.log_format import PACKAGE_LOGGERS
from codemender.log_format import PackageScopedDebugFilter
from codemender.log_format import restore_log_levels
from codemender.log_format import snapshot_log_levels
from codemender.runner import DispatchResult
from codemender.runner import __main__ as cli_main
from codemender.runner import dispatch
from codemender.runner import dispatch_with_result
from codemender.runner import exit_codes
from codemender.runner.commands import find_diff
from codemender.runner.commands import fix
from codemender.runner.commands import init
from codemender.runner.commands import verify
from codemender.runner.events import EventEmitter


class TestDispatch(unittest.TestCase):
  """Unit tests for `codemender.runner.__main__.dispatch` and `dispatch_with_result`."""

  def setUp(self) -> None:
    super().setUp()
    self.adapter = CmAdapter("/fake/bin/cm")
    self.repo_dir = Path("/tmp/fake-repo")
    self.out_dir = Path("/tmp/fake-out")
    self.finding_path = Path("/tmp/finding-001.sarif")

  def test_reexports_and_frozen_dispatch_result(self) -> None:
    self.assertIs(cli_main.DispatchResult, DispatchResult)
    self.assertIs(cli_main.dispatch_with_result, dispatch_with_result)
    self.assertIs(cli_main.dispatch, dispatch)

    res = DispatchResult(exit_codes.OK)
    self.assertEqual(res.exit_code, exit_codes.OK)
    self.assertIsNone(res.error)
    with self.assertRaises(dataclasses.FrozenInstanceError):
      res.exit_code = exit_codes.FAILED  # type: ignore[misc]

  def test_init_skips_auto_init_and_forwards_emitter(self) -> None:
    emitter = EventEmitter(stream=io.StringIO())
    with mock.patch.object(
        init, "run_with_result", return_value=DispatchResult(exit_codes.OK)
    ) as mock_init:
      self.assertEqual(
          cli_main.dispatch(
              "init", self.adapter, repo=self.repo_dir, emitter=emitter
          ),
          exit_codes.OK,
      )
      mock_init.assert_called_once_with(
          init.InitConfig(repo=self.repo_dir.resolve()),
          self.adapter,
          emitter,
      )

  def test_find_diff_runs_auto_init_and_defaults_diff_workers(self) -> None:
    with (
        mock.patch.object(
            init, "run_with_result", return_value=DispatchResult(exit_codes.OK)
        ) as mock_init,
        mock.patch.object(
            find_diff,
            "run_with_result",
            return_value=DispatchResult(exit_codes.OK),
        ) as mock_find_diff,
    ):
      rc = cli_main.dispatch(
          "find-diff",
          self.adapter,
          repo=self.repo_dir,
          base="origin/main",
          out=self.out_dir,
          diff_workers=None,
      )
      self.assertEqual(rc, exit_codes.OK)
      mock_init.assert_called_once()
      self.assertIsNone(mock_init.call_args.kwargs.get("emitter"))
      mock_find_diff.assert_called_once()
      find_cfg = mock_find_diff.call_args.args[0]
      self.assertEqual(find_cfg.repo, self.repo_dir.resolve())
      self.assertEqual(find_cfg.base, "origin/main")
      self.assertEqual(find_cfg.out, self.out_dir.resolve())
      self.assertEqual(find_cfg.diff_workers, find_diff.DEFAULT_DIFF_WORKERS)

  def test_fix_and_verify_respect_auto_init_flag(self) -> None:
    with (
        mock.patch.object(
            init, "run_with_result", return_value=DispatchResult(exit_codes.OK)
        ) as mock_init,
        mock.patch.object(
            fix, "run_with_result", return_value=DispatchResult(exit_codes.OK)
        ) as mock_fix,
        mock.patch.object(
            verify,
            "run_with_result",
            return_value=DispatchResult(exit_codes.OK),
        ) as mock_verify,
    ):
      rc_no_init = cli_main.dispatch(
          "fix",
          self.adapter,
          repo=self.repo_dir,
          out=self.out_dir,
          finding=self.finding_path,
          auto_init=False,
      )
      self.assertEqual(rc_no_init, exit_codes.OK)
      mock_init.assert_not_called()
      mock_fix.assert_called_once()

      rc_verify = cli_main.dispatch(
          "verify",
          self.adapter,
          repo=self.repo_dir,
          out=self.out_dir,
          finding=self.finding_path,
      )
      self.assertEqual(rc_verify, exit_codes.OK)
      mock_init.assert_called_once()
      mock_verify.assert_called_once()

  def test_auto_init_failure_and_unknown_command_skip_command_execution(
      self,
  ) -> None:
    for init_err in (
        "timeout: 'cm init' timed out",
        "cm: 'cm init --verify' reported 1 failed check(s)",
        "runner: failed to write ~/.codemender/config.yaml",
    ):
      with self.subTest(init_error=init_err):
        expected = DispatchResult(exit_codes.FAILED, init_err)
        with (
            mock.patch.object(
                init, "run_with_result", return_value=expected
            ) as mock_init,
            mock.patch.object(
                find_diff,
                "run_with_result",
                return_value=DispatchResult(exit_codes.OK),
            ) as mock_find_diff,
        ):
          res = cli_main.dispatch_with_result(
              "find-diff", self.adapter, repo=self.repo_dir
          )
          self.assertEqual(res, expected)
          self.assertEqual(
              cli_main.dispatch("find-diff", self.adapter, repo=self.repo_dir),
              exit_codes.FAILED,
          )
          self.assertEqual(mock_init.call_count, 2)
          mock_find_diff.assert_not_called()

    with mock.patch.object(
        init, "run_with_result", return_value=DispatchResult(exit_codes.OK)
    ) as mock_init:
      unknown_res = cli_main.dispatch_with_result("unknown-cmd", self.adapter)
      self.assertEqual(unknown_res.exit_code, exit_codes.USAGE)
      self.assertEqual(
          unknown_res.error, "runner: unsupported command 'unknown-cmd'"
      )
      self.assertEqual(
          cli_main.dispatch("unknown-cmd", self.adapter),
          exit_codes.USAGE,
      )
      mock_init.assert_not_called()

  def test_dispatch_with_result_propagates_command_result(self) -> None:
    clean_no_fix = DispatchResult(exit_codes.FAILED, None)
    with mock.patch.object(fix, "run_with_result", return_value=clean_no_fix):
      self.assertEqual(
          cli_main.dispatch_with_result(
              "fix",
              self.adapter,
              repo=self.repo_dir,
              finding=self.finding_path,
              auto_init=False,
          ),
          clean_no_fix,
      )
      self.assertEqual(
          cli_main.dispatch(
              "fix",
              self.adapter,
              repo=self.repo_dir,
              finding=self.finding_path,
              auto_init=False,
          ),
          exit_codes.FAILED,
      )

    verify_failure = DispatchResult(
        exit_codes.FAILED, "timeout: 'cm verify' timed out"
    )
    with mock.patch.object(
        verify, "run_with_result", return_value=verify_failure
    ):
      self.assertEqual(
          cli_main.dispatch_with_result(
              "verify",
              self.adapter,
              repo=self.repo_dir,
              finding=self.finding_path,
              auto_init=False,
          ),
          verify_failure,
      )


class TestConfigureLogging(unittest.TestCase):
  """Unit tests for `codemender.runner.__main__.configure_logging`."""

  def setUp(self) -> None:
    super().setUp()
    self._root = logging.getLogger()
    self._orig_handlers = list(self._root.handlers)
    self._orig_levels = snapshot_log_levels()
    self._root.handlers.clear()
    self.addCleanup(self._restore_logging)

  def _restore_logging(self) -> None:
    for handler in list(self._root.handlers):
      self._root.removeHandler(handler)
      handler.close()
    self._root.handlers[:] = self._orig_handlers
    restore_log_levels(self._orig_levels)

  def test_replaces_handlers_with_formatted_stderr_and_scopes_debug(
      self,
  ) -> None:
    stray_stdout = io.StringIO()
    stderr = io.StringIO()
    stray_handler = logging.StreamHandler(stray_stdout)
    self._root.addHandler(stray_handler)

    explicit_third = logging.getLogger("thirdparty.http")
    orig_third_level = explicit_third.level
    self.addCleanup(explicit_third.setLevel, orig_third_level)
    explicit_third.setLevel(logging.DEBUG)

    with contextlib.redirect_stderr(stderr):
      cli_main.configure_logging("debug")
      self.assertEqual(len(self._root.handlers), 1)
      self.assertIsNot(self._root.handlers[0], stray_handler)
      self.assertIsInstance(
          self._root.handlers[0].formatter, CodeMenderFormatter
      )
      self.assertTrue(
          any(
              isinstance(f, PackageScopedDebugFilter)
              for f in self._root.handlers[0].filters
          )
      )
      self.assertEqual(self._root.level, logging.INFO)
      for name in PACKAGE_LOGGERS:
        self.assertEqual(logging.getLogger(name).level, logging.DEBUG)

      logging.getLogger("codemender.runner.probe").debug("pkg debug")
      logging.getLogger("thirdparty.probe").debug("third-party debug")
      logging.getLogger("thirdparty.probe").info("third-party info")
      explicit_third.debug("explicit third-party debug")
      explicit_third.info("explicit third-party info")

    self.assertEqual(stray_stdout.getvalue(), "")
    output = stderr.getvalue()
    self.assertIn("[DEBUG] codemender.runner.probe pkg debug", output)
    self.assertNotIn("third-party debug", output)
    self.assertIn("[INFO] thirdparty.probe third-party info", output)
    self.assertNotIn("explicit third-party debug", output)
    self.assertIn(
        "[INFO] thirdparty.http explicit third-party info", output
    )

    cli_main.configure_logging(DEFAULT_LOG_LEVEL)
    self.assertEqual(self._root.level, logging.INFO)
    for name in PACKAGE_LOGGERS:
      self.assertEqual(logging.getLogger(name).level, logging.NOTSET)

  def test_configure_logging_preserves_multiline_cm_diagnostics(self) -> None:
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
      cli_main.configure_logging("info")
      self.assertEqual(len(self._root.handlers), 1)
      formatter = self._root.handlers[0].formatter
      self.assertIsInstance(formatter, CodeMenderFormatter)
      assert isinstance(formatter, CodeMenderFormatter)
      self.assertFalse(formatter.sanitize)

      logging.getLogger("codemender.cm").error(
          "line1\nstd::vector<int>\n::error::x\n##[error]y"
      )

    lines = stderr.getvalue().splitlines()
    self.assertEqual(len(lines), 4)
    self.assertTrue(lines[0].endswith("[ERROR] codemender.cm line1"))
    self.assertEqual(lines[1], "std::vector<int>")
    self.assertEqual(lines[2], "::error::x")
    self.assertEqual(lines[3], "##[error]y")

  def test_parser_reuses_shared_log_levels_and_default(self) -> None:
    parser = cli_main.build_parser()
    for level in LOG_LEVELS:
      with self.subTest(level=level):
        args = cli_main._apply_defaults(  # pylint: disable=protected-access
            parser.parse_args(["version", "--log-level", level])
        )
        self.assertEqual(args.log_level, level)
    args = cli_main._apply_defaults(parser.parse_args(["version"]))  # pylint: disable=protected-access
    self.assertEqual(args.log_level, DEFAULT_LOG_LEVEL)


if __name__ == "__main__":
  unittest.main()
