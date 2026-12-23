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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
"""Unit tests for `codemender.log_format`."""

from __future__ import annotations

import contextlib
from datetime import datetime
from datetime import timezone
import io
import logging
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest

from codemender.log_format import CodeMenderFormatter
from codemender.log_format import DEFAULT_LOG_LEVEL
from codemender.log_format import ERROR_SOURCES
from codemender.log_format import LOG_LEVELS
from codemender.log_format import MAX_ERROR_SUMMARY_LENGTH
from codemender.log_format import PACKAGE_LOGGERS
from codemender.log_format import PackageScopedDebugFilter
from codemender.log_format import align_truncated_tail
from codemender.log_format import apply_log_level
from codemender.log_format import configure_handler
from codemender.log_format import extract_error_source
from codemender.log_format import format_source_error
from codemender.log_format import get_task_id
from codemender.log_format import log_level_to_int
from codemender.log_format import log_sanitized_exception
from codemender.log_format import parse_log_level
from codemender.log_format import restore_log_levels
from codemender.log_format import sanitize_log_error
from codemender.log_format import scoped_stderr_logging
from codemender.log_format import snapshot_log_levels
from codemender.log_format import task_log_context

_PKG_DIR = Path(__file__).resolve().parents[1]


def _make_record(
    name: str = "codemender.sample",
    level: int = logging.INFO,
    msg: str = "hello",
    args: tuple[object, ...] = (),
    created: float = 0.0,
    exc_info=None,
    sinfo: str | None = None,
    extra: dict[str, object] | None = None,
) -> logging.LogRecord:
  """Builds a deterministic `LogRecord` for formatter tests."""
  record = logging.LogRecord(
      name=name,
      level=level,
      pathname="sample.py",
      lineno=1,
      msg=msg,
      args=args,
      exc_info=exc_info,
      sinfo=sinfo,
  )
  record.created = created
  if extra:
    for key, value in extra.items():
      setattr(record, key, value)
  return record


class _ListHandler(logging.Handler):
  """Collects formatted log records and tracks whether `close` was called."""

  def __init__(self) -> None:
    super().__init__()
    self.messages: list[str] = []
    self.closed = False

  def emit(self, record: logging.LogRecord) -> None:
    self.messages.append(self.format(record))

  def close(self) -> None:
    self.closed = True
    super().close()


class TestLogLevelParsing(unittest.TestCase):
  """Tests for constants, `parse_log_level`, and level-to-int mapping."""

  def test_exported_constants(self) -> None:
    self.assertEqual(DEFAULT_LOG_LEVEL, "info")
    self.assertEqual(LOG_LEVELS, ("debug", "info", "warning", "error"))
    self.assertEqual(
        PACKAGE_LOGGERS,
        ("codemender", "launcher", "repohost", "artifactstore"),
    )

  def test_parse_log_level_valid_and_normalized(self) -> None:
    for raw, expected in (
        ("debug", "debug"),
        ("info", "info"),
        ("warning", "warning"),
        ("error", "error"),
        ("DEBUG", "debug"),
        ("  Warning\t\n", "warning"),
        (" ErRoR ", "error"),
    ):
      with self.subTest(raw=raw):
        self.assertEqual(parse_log_level(raw), expected)

  def test_parse_log_level_defaults_on_none_or_blank(self) -> None:
    for raw in (None, "", "   ", "\t\n"):
      with self.subTest(raw=raw):
        self.assertEqual(parse_log_level(raw), "info")
        self.assertEqual(parse_log_level(raw, default="warning"), "warning")

  def test_parse_log_level_allow_critical(self) -> None:
    with self.assertRaisesRegex(ValueError, "debug, info, warning, error"):
      parse_log_level("critical")
    self.assertEqual(
        parse_log_level("critical", allow_critical=True), "critical"
    )
    self.assertEqual(
        parse_log_level("  CRITICAL ", allow_critical=True), "critical"
    )
    with self.assertRaisesRegex(
        ValueError, "debug, info, warning, error, critical"
    ):
      parse_log_level("fatal", allow_critical=True)

  def test_parse_log_level_rejects_invalid_nul_and_non_string(self) -> None:
    for bad in ("trace", "loud", "warn", "getLogger"):
      with self.subTest(bad=bad):
        with self.assertRaisesRegex(ValueError, "debug, info, warning, error"):
          parse_log_level(bad)

    for bad in ("\x00", "info\x00", " \x00debug ", 123, ["info"], b"info", True):
      with self.subTest(bad=bad):
        with self.assertRaises(ValueError):
          parse_log_level(bad)  # type: ignore[arg-type]

  def test_log_level_to_int_uses_fixed_allowlist(self) -> None:
    for raw, expected in (
        ("debug", logging.DEBUG),
        (" DEBUG ", logging.DEBUG),
        ("info", logging.INFO),
        ("warning", logging.WARNING),
        ("error", logging.ERROR),
        ("critical", logging.ERROR),
        ("CRITICAL", logging.ERROR),
    ):
      with self.subTest(raw=raw):
        self.assertEqual(log_level_to_int(raw), expected)

    for unknown in (
        None,
        "",
        "   ",
        "getLogger",
        "Logger",
        "BASIC_FORMAT",
        "notset",
        "info\x00",
        "fatal",
        42,
        object(),
    ):
      with self.subTest(unknown=unknown):
        self.assertEqual(log_level_to_int(unknown), logging.INFO)  # type: ignore[arg-type]
        self.assertEqual(
            log_level_to_int(unknown, default=logging.WARNING),  # type: ignore[arg-type]
            logging.WARNING,
        )


class TestCodeMenderFormatter(unittest.TestCase):
  """Tests for `CodeMenderFormatter` and `task_log_context`."""

  def test_formats_utc_z_without_and_with_task_id(self) -> None:
    formatter = CodeMenderFormatter()
    created = datetime(2026, 3, 15, 12, 34, 56, 789000, tzinfo=timezone.utc).timestamp()
    record = _make_record(
        name="codemender.cm",
        level=logging.WARNING,
        msg="count=%d",
        args=(3,),
        created=created,
    )
    self.assertIsNone(get_task_id())
    self.assertEqual(
        formatter.format(record),
        "2026-03-15T12:34:56Z [WARNING] codemender.cm count=3",
    )

    with task_log_context("task-outer"):
      self.assertEqual(get_task_id(), "task-outer")
      self.assertEqual(
          formatter.format(_make_record(created=created)),
          "2026-03-15T12:34:56Z [INFO] codemender.sample [task-outer] hello",
      )
      with task_log_context("task-inner"):
        self.assertEqual(
            formatter.format(_make_record(created=created)),
            "2026-03-15T12:34:56Z [INFO] codemender.sample [task-inner] hello",
        )
      self.assertEqual(get_task_id(), "task-outer")

    self.assertIsNone(get_task_id())

  def test_task_log_context_resets_on_exception(self) -> None:
    with self.assertRaises(RuntimeError):
      with task_log_context("task-boom"):
        self.assertEqual(get_task_id(), "task-boom")
        raise RuntimeError("boom")
    self.assertIsNone(get_task_id())

  def test_record_task_id_precedence_and_empty_fallback(self) -> None:
    formatter = CodeMenderFormatter()
    with task_log_context("ctx-task"):
      override = _make_record(extra={"task_id": "rec-task"})
      self.assertEqual(
          formatter.format(override),
          "1970-01-01T00:00:00Z [INFO] codemender.sample [rec-task] hello",
      )
      empty_extra = _make_record(extra={"task_id": ""})
      self.assertEqual(
          formatter.format(empty_extra),
          "1970-01-01T00:00:00Z [INFO] codemender.sample [ctx-task] hello",
      )

    no_task = _make_record(extra={"task_id": ""})
    self.assertEqual(
        formatter.format(no_task),
        "1970-01-01T00:00:00Z [INFO] codemender.sample hello",
    )

  def test_format_time_supports_epoch_and_custom_datefmt(self) -> None:
    formatter = CodeMenderFormatter()
    self.assertTrue(formatter.usesTime())
    record = _make_record(created=0.0)
    self.assertEqual(formatter.formatTime(record), "1970-01-01T00:00:00Z")
    self.assertEqual(formatter.formatTime(record, "%Y-%m-%d"), "1970-01-01")
    custom = CodeMenderFormatter(datefmt="%Y-%m-%d")
    self.assertEqual(
        custom.format(_make_record(created=0.0)),
        "1970-01-01 [INFO] codemender.sample hello",
    )

  def test_sanitizes_exc_info_cached_exc_text_and_stack_info(self) -> None:
    formatter = CodeMenderFormatter()
    try:
      raise ValueError("bad\r\n::error::input\n##[error]ado\x00\x1b[31mred\x7f")
    except ValueError:
      exc_info = sys.exc_info()

    record = _make_record(
        level=logging.ERROR,
        msg="failed",
        exc_info=exc_info,
        sinfo="Stack (most recent call last):\n  frame ::warning::spoof\n##[warning]x",
    )
    rendered = formatter.format(record)
    self.assertNotIn("\n", rendered)
    self.assertNotIn("\r", rendered)
    self.assertNotIn("::", rendered)
    self.assertNotIn("##[", rendered)
    self.assertTrue(
        all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in rendered)
    )
    self.assertTrue(
        rendered.startswith(
            "1970-01-01T00:00:00Z [ERROR] codemender.sample failed | "
        )
    )
    self.assertIn(
        "ValueError: bad : :error: :input # #[error]ado[31mred", rendered
    )
    self.assertIn(
        "| Stack (most recent call last): frame : :warning: :spoof"
        " # #[warning]x",
        rendered,
    )
    # Direct formatException/formatStack calls also return single-line safe text.
    exc_line = formatter.formatException(exc_info)
    self.assertNotIn("\n", exc_line)
    self.assertNotIn("::", exc_line)
    self.assertNotIn("##[", exc_line)
    stack_line = formatter.formatStack("line1\n::error::s\n##[error]t")
    self.assertEqual(stack_line, "line1 : :error: :s # #[error]t")

    # Pre-cached multi-line exc_text (e.g., cached by another handler) is also
    # collapsed and neutralized without trusting the cached text.
    cached_exc_record = _make_record(level=logging.ERROR, msg="cached")
    cached_exc_record.exc_text = (
        "Traceback (cached):\nRuntimeError: cached\n::add-mask::secret\n"
        "##[setvariable]x"
    )
    rendered_cached = formatter.format(cached_exc_record)
    self.assertEqual(
        rendered_cached,
        "1970-01-01T00:00:00Z [ERROR] codemender.sample cached | "
        "Traceback (cached): RuntimeError: cached : :add-mask: :secret"
        " # #[setvariable]x",
    )

  def test_neutralizes_messages_controls_and_preserves_long_debug_payloads(
      self,
  ) -> None:
    formatter = CodeMenderFormatter()
    poisoned = _make_record(
        level=logging.ERROR,
        msg="failed: %s",
        args=(
            "line1\r\nline2\u2028line3\u2029\x00:\x07:error::inj\n"
            "#\x1b#[error]ado\x7f https://example.com:8443/v1",
        ),
        extra={"task_id": "fix-1\n::notice::bad\r##[section]x"},
    )
    rendered = formatter.format(poisoned)
    self.assertNotIn("\n", rendered)
    self.assertNotIn("\r", rendered)
    self.assertNotIn("::", rendered)
    self.assertNotIn("##[", rendered)
    self.assertTrue(
        all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in rendered)
    )
    self.assertEqual(
        rendered,
        "1970-01-01T00:00:00Z [ERROR] codemender.sample"
        " [fix-1 : :notice: :bad # #[section]x]"
        " failed: line1 line2 line3 : :error: :inj"
        " # #[error]ado https://example.com:8443/v1",
    )

    # Empty/whitespace-only messages omit trailing whitespace cleanly.
    blank_record = _make_record(msg="   \r\n\t  ")
    self.assertEqual(
        formatter.format(blank_record),
        "1970-01-01T00:00:00Z [INFO] codemender.sample",
    )

    # Formatter MUST NOT apply the 500-char summary cap so long DEBUG
    # tracebacks (up to 2,000+ chars) pass through intact.
    long_tb = "Traceback (most recent call last):\n" + ("frame_detail " * 155)
    self.assertGreater(len(long_tb), 2000)
    debug_record = _make_record(
        level=logging.DEBUG,
        msg="Worker dispatch traceback: %s",
        args=(sanitize_log_error(long_tb, max_length=2000),),
    )
    rendered_debug = formatter.format(debug_record)
    self.assertNotIn("\n", rendered_debug)
    self.assertGreater(len(rendered_debug), 2000)
    self.assertIn(sanitize_log_error(long_tb, max_length=2000), rendered_debug)

    # Direct formatMessage() call also neutralizes without truncating.
    direct = _make_record(msg="x" * 1800 + "\n::error::end")
    direct.message = direct.getMessage()
    direct.asctime = formatter.formatTime(direct)
    rendered_direct = formatter.formatMessage(direct)
    self.assertNotIn("\n", rendered_direct)
    self.assertNotIn("::", rendered_direct)
    self.assertIn("x" * 1800 + " : :error: :end", rendered_direct)

  def test_sanitize_false_preserves_multiline_and_raw_tokens(self) -> None:
    default_fmt = CodeMenderFormatter()
    raw_fmt = CodeMenderFormatter(sanitize=False)
    self.assertTrue(default_fmt.sanitize)
    self.assertFalse(raw_fmt.sanitize)

    payload = "line1\nstd::vector<int>\n::error::x\n##[error]y"
    with task_log_context("fix-001"):
      raw_rendered = raw_fmt.format(_make_record(msg=payload))
      sanitized_rendered = default_fmt.format(_make_record(msg=payload))

    self.assertEqual(
        raw_rendered,
        "1970-01-01T00:00:00Z [INFO] codemender.sample [fix-001]"
        " line1\nstd::vector<int>\n::error::x\n##[error]y",
    )
    self.assertEqual(len(raw_rendered.splitlines()), 4)
    self.assertIn("std::vector<int>", raw_rendered)
    self.assertIn("::error::x", raw_rendered)
    self.assertIn("##[error]y", raw_rendered)

    # Default sanitize=True collapses and neutralizes the same record.
    self.assertEqual(len(sanitized_rendered.splitlines()), 1)
    self.assertNotIn("::", sanitized_rendered)
    self.assertNotIn("##[", sanitized_rendered)
    self.assertIn("std: :vector<int>", sanitized_rendered)

    # Without task_id, and with exc_info / cached exc_text / stack_info.
    try:
      raise ValueError("std::bad_alloc\n::error::boom")
    except ValueError:
      exc_info = sys.exc_info()

    exc_record = _make_record(
        level=logging.ERROR,
        msg="failed",
        exc_info=exc_info,
        sinfo="Stack (most recent call last):\n  frame ::warning::raw",
    )
    raw_exc_rendered = raw_fmt.format(exc_record)
    self.assertGreater(len(raw_exc_rendered.splitlines()), 2)
    self.assertTrue(
        raw_exc_rendered.startswith(
            "1970-01-01T00:00:00Z [ERROR] codemender.sample failed\n"
        )
    )
    self.assertIn("ValueError: std::bad_alloc\n::error::boom", raw_exc_rendered)
    self.assertIn(
        "Stack (most recent call last):\n  frame ::warning::raw",
        raw_exc_rendered,
    )

    cached_record = _make_record(level=logging.ERROR, msg="cached")
    cached_record.exc_text = "Traceback (cached):\nRuntimeError: ::error::raw"
    self.assertEqual(
        raw_fmt.format(cached_record),
        "1970-01-01T00:00:00Z [ERROR] codemender.sample cached\n"
        "Traceback (cached):\n"
        "RuntimeError: ::error::raw",
    )

  def test_configured_handler_neutralizes_unwrapped_logger_calls(self) -> None:
    stream = io.StringIO()
    handler = configure_handler(logging.StreamHandler(stream))
    logger = logging.getLogger("launcher.cloudrun.test_unwrapped")
    orig_handlers = list(logger.handlers)
    orig_propagate = logger.propagate
    orig_level = logger.level
    self.addCleanup(self._restore_logger, logger, orig_handlers, orig_propagate, orig_level)
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)

    raw_exc = RuntimeError("timeout\r\n::error::injected\n##[error]ado\x00\x1b[31m")
    logger.warning("Operation failed for %s: %s", "candidate\n::warning::x", raw_exc)
    logger.error("Crash with exc_info", exc_info=(type(raw_exc), raw_exc, None))

    lines = stream.getvalue().splitlines()
    self.assertEqual(len(lines), 2)
    for line in lines:
      self.assertNotIn("::", line)
      self.assertNotIn("##[", line)
      self.assertTrue(all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in line))
    self.assertIn(
        "Operation failed for candidate : :warning: :x: timeout : :error: :injected # #[error]ado[31m",
        lines[0],
    )
    self.assertIn(
        "Crash with exc_info | RuntimeError: timeout : :error: :injected # #[error]ado[31m",
        lines[1],
    )

  @staticmethod
  def _restore_logger(
      logger: logging.Logger,
      handlers: list[logging.Handler],
      propagate: bool,
      level: int,
  ) -> None:
    for h in list(logger.handlers):
      if h not in handlers:
        h.close()
    logger.handlers = handlers
    logger.propagate = propagate
    logger.setLevel(level)

  def test_concurrent_threads_isolate_task_context(self) -> None:
    formatter = CodeMenderFormatter()
    task_ids = [f"task-{i}" for i in range(6)] + [None]
    barrier = threading.Barrier(len(task_ids))
    results: dict[int, list[str]] = {}
    errors: list[BaseException] = []

    def _worker(idx: int, task_id: str | None) -> None:
      try:
        with task_log_context(task_id):
          barrier.wait(timeout=5)
          rendered = [
              formatter.format(_make_record(msg=f"w{idx}-{step}"))
              for step in range(25)
          ]
          results[idx] = rendered
      except BaseException as exc:  # pylint: disable=broad-exception-caught
        errors.append(exc)

    threads = [
        threading.Thread(target=_worker, args=(idx, tid))
        for idx, tid in enumerate(task_ids)
    ]
    for thread in threads:
      thread.start()
    for thread in threads:
      thread.join(timeout=10)

    self.assertEqual(errors, [])
    for idx, task_id in enumerate(task_ids):
      prefix = f"[{task_id}] " if task_id else ""
      for step, line in enumerate(results[idx]):
        self.assertEqual(
            line,
            f"1970-01-01T00:00:00Z [INFO] codemender.sample {prefix}w{idx}-{step}",
        )


class TestLogLevelScoping(unittest.TestCase):
  """Tests for package-scoped DEBUG, snapshot/restore, and scoped stderr."""

  def setUp(self) -> None:
    super().setUp()
    self._root = logging.getLogger()
    self._orig_handlers = list(self._root.handlers)
    self._orig_levels = snapshot_log_levels()
    self.addCleanup(self._restore)

  def _restore(self) -> None:
    for handler in list(self._root.handlers):
      if handler not in self._orig_handlers:
        self._root.removeHandler(handler)
        handler.close()
    self._root.handlers[:] = self._orig_handlers
    restore_log_levels(self._orig_levels)

  def test_package_scoped_debug_and_warning_inheritance(self) -> None:
    capture = _ListHandler()
    capture.setFormatter(CodeMenderFormatter())
    self._root.addHandler(capture)

    self.assertEqual(apply_log_level("debug"), logging.DEBUG)
    self.assertEqual(self._root.level, logging.INFO)
    for name in PACKAGE_LOGGERS:
      self.assertEqual(logging.getLogger(name).level, logging.DEBUG)
      logging.getLogger(f"{name}.sub").debug("dbg-%s", name)
    logging.getLogger("thirdparty.http").debug("dbg-thirdparty")
    logging.getLogger("thirdparty.http").info("info-thirdparty")

    joined = "\n".join(capture.messages)
    for name in PACKAGE_LOGGERS:
      self.assertIn(f"[DEBUG] {name}.sub dbg-{name}", joined)
    self.assertNotIn("dbg-thirdparty", joined)
    self.assertIn("[INFO] thirdparty.http info-thirdparty", joined)

    capture.messages.clear()
    self.assertEqual(apply_log_level("warning"), logging.WARNING)
    self.assertEqual(self._root.level, logging.WARNING)
    for name in PACKAGE_LOGGERS:
      self.assertEqual(logging.getLogger(name).level, logging.NOTSET)
    logging.getLogger("codemender.sub").info("suppressed-info")
    logging.getLogger("codemender.sub").warning("visible-warning")
    self.assertEqual(len(capture.messages), 1)
    self.assertIn("[WARNING] codemender.sub visible-warning", capture.messages[0])

    self.assertEqual(apply_log_level("critical"), logging.ERROR)
    self.assertEqual(self._root.level, logging.ERROR)

  def test_snapshot_and_restore_log_levels(self) -> None:
    self._root.setLevel(logging.ERROR)
    logging.getLogger("codemender").setLevel(logging.DEBUG)
    logging.getLogger("launcher").setLevel(logging.WARNING)
    logging.getLogger("repohost").setLevel(logging.NOTSET)
    logging.getLogger("artifactstore").setLevel(logging.INFO)

    snap = snapshot_log_levels()
    apply_log_level("debug")
    restore_log_levels(snap)

    self.assertEqual(self._root.level, logging.ERROR)
    self.assertEqual(logging.getLogger("codemender").level, logging.DEBUG)
    self.assertEqual(logging.getLogger("launcher").level, logging.WARNING)
    self.assertEqual(logging.getLogger("repohost").level, logging.NOTSET)
    self.assertEqual(logging.getLogger("artifactstore").level, logging.INFO)

  def test_scoped_stderr_logging_restores_state_and_preserves_other_handlers(
      self,
  ) -> None:
    self._root.setLevel(logging.WARNING)
    logging.getLogger("codemender").setLevel(logging.ERROR)
    unrelated = _ListHandler()
    self._root.addHandler(unrelated)
    stderr_buf = io.StringIO()

    with contextlib.redirect_stderr(stderr_buf):
      with self.assertRaises(RuntimeError):
        with scoped_stderr_logging("debug"):
          self.assertIn(unrelated, self._root.handlers)
          self.assertEqual(self._root.level, logging.INFO)
          self.assertEqual(
              logging.getLogger("codemender").level, logging.DEBUG
          )
          logging.getLogger("codemender.scoped").debug("inside debug")
          logging.getLogger("thirdparty.scoped").debug("hidden debug")
          raise RuntimeError("abort")

    self.assertFalse(stderr_buf.closed)
    self.assertFalse(unrelated.closed)
    self.assertIn(unrelated, self._root.handlers)
    self.assertEqual(self._root.level, logging.WARNING)
    self.assertEqual(logging.getLogger("codemender").level, logging.ERROR)
    self.assertIn(
        "[DEBUG] codemender.scoped inside debug", stderr_buf.getvalue()
    )
    self.assertNotIn("hidden debug", stderr_buf.getvalue())
    self.assertTrue(any("inside debug" in line for line in unrelated.messages))
    # Verify only the scoped handler was added and subsequently removed.
    self.assertEqual(
        len(self._root.handlers), len(self._orig_handlers) + 1
    )

    with self.assertLogs(level="INFO") as captured:
      with contextlib.redirect_stderr(io.StringIO()):
        with scoped_stderr_logging("info"):
          logging.getLogger("codemender.scoped").info("kept for assertLogs")
    self.assertTrue(
        any("kept for assertLogs" in line for line in captured.output)
    )

  def test_package_scoped_debug_filter_direct(self) -> None:
    log_filter = PackageScopedDebugFilter()
    self._root.setLevel(logging.INFO)

    for pkg in PACKAGE_LOGGERS:
      with self.subTest(pkg=pkg):
        self.assertTrue(
            log_filter.filter(_make_record(name=pkg, level=logging.DEBUG))
        )
        self.assertTrue(
            log_filter.filter(
                _make_record(name=f"{pkg}.child", level=logging.DEBUG)
            )
        )

    for third_party in (
        "thirdparty",
        "thirdparty.http",
        "codemender_extra",
        "launcher2.sub",
        "repohostx",
        "artifactstore_alt",
    ):
      with self.subTest(third_party=third_party):
        self.assertFalse(
            log_filter.filter(
                _make_record(name=third_party, level=logging.DEBUG)
            )
        )
        self.assertTrue(
            log_filter.filter(
                _make_record(name=third_party, level=logging.INFO)
            )
        )

    self._root.setLevel(logging.WARNING)
    self.assertFalse(
        log_filter.filter(
            _make_record(name="thirdparty.http", level=logging.INFO)
        )
    )
    self.assertTrue(
        log_filter.filter(
            _make_record(name="thirdparty.http", level=logging.WARNING)
        )
    )

  def test_configure_handler_applies_formatter_and_filter(self) -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    self.assertIs(configure_handler(handler), handler)
    self.assertIsInstance(handler.formatter, CodeMenderFormatter)
    debug_filters = [
        f for f in handler.filters if isinstance(f, PackageScopedDebugFilter)
    ]
    self.assertEqual(len(debug_filters), 1)

    # Calling configure_handler a second time does not stack duplicate filters.
    self.assertIs(configure_handler(handler), handler)
    debug_filters_after = [
        f for f in handler.filters if isinstance(f, PackageScopedDebugFilter)
    ]
    self.assertEqual(len(debug_filters_after), 1)

    self._root.addHandler(handler)
    third = logging.getLogger("thirdparty.configure_handler")
    orig_third_level = third.level
    self.addCleanup(third.setLevel, orig_third_level)
    third.setLevel(logging.DEBUG)

    apply_log_level("debug")
    with task_log_context("task-cfg"):
      third.debug("suppressed-third-debug")
      third.info("visible-third-info")
      logging.getLogger("codemender.configure_handler").debug("visible-pkg-dbg")

    output = stream.getvalue()
    self.assertNotIn("suppressed-third-debug", output)
    self.assertIn(
        "[INFO] thirdparty.configure_handler [task-cfg] visible-third-info",
        output,
    )
    self.assertIn(
        "[DEBUG] codemender.configure_handler [task-cfg] visible-pkg-dbg",
        output,
    )

  def test_configure_handler_sanitize_option_and_scoped_stderr_default(
      self,
  ) -> None:
    payload = "line1\nstd::vector<int>\n::error::x\n##[error]y"

    # Default configure_handler(handler) is fail-closed (sanitize=True).
    default_stream = io.StringIO()
    default_handler = configure_handler(logging.StreamHandler(default_stream))
    self.assertIsInstance(default_handler.formatter, CodeMenderFormatter)
    assert isinstance(default_handler.formatter, CodeMenderFormatter)
    self.assertTrue(default_handler.formatter.sanitize)

    # Opt-out configure_handler(handler, sanitize=False) preserves raw lines
    # while keeping PackageScopedDebugFilter attached.
    raw_stream = io.StringIO()
    raw_handler = configure_handler(
        logging.StreamHandler(raw_stream), sanitize=False
    )
    self.assertIsInstance(raw_handler.formatter, CodeMenderFormatter)
    assert isinstance(raw_handler.formatter, CodeMenderFormatter)
    self.assertFalse(raw_handler.formatter.sanitize)
    self.assertTrue(
        any(isinstance(f, PackageScopedDebugFilter) for f in raw_handler.filters)
    )

    self._root.addHandler(default_handler)
    self._root.addHandler(raw_handler)
    apply_log_level("info")
    logging.getLogger("codemender.sanitize_opt").info("%s", payload)

    default_out = default_stream.getvalue()
    self.assertEqual(len(default_out.splitlines()), 1)
    self.assertNotIn("::", default_out)
    self.assertNotIn("##[", default_out)

    raw_out = raw_stream.getvalue()
    self.assertEqual(len(raw_out.splitlines()), 4)
    self.assertIn("std::vector<int>", raw_out)
    self.assertIn("::error::x", raw_out)
    self.assertIn("##[error]y", raw_out)

    # scoped_stderr_logging always uses fail-closed sanitization by default.
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
      with scoped_stderr_logging("info"):
        logging.getLogger("codemender.scoped_sanitize").info("%s", payload)
    scoped_out = stderr_buf.getvalue()
    self.assertEqual(len(scoped_out.splitlines()), 1)
    self.assertNotIn("::", scoped_out)
    self.assertNotIn("##[", scoped_out)

  def test_scoped_stderr_logging_suppresses_explicit_third_party_debug(
      self,
  ) -> None:
    third = logging.getLogger("thirdparty.http")
    orig_third_level = third.level
    self.addCleanup(third.setLevel, orig_third_level)
    third.setLevel(logging.DEBUG)
    stderr_buf = io.StringIO()

    with contextlib.redirect_stderr(stderr_buf):
      with scoped_stderr_logging("debug"):
        scoped_handlers = [
            h for h in self._root.handlers if h not in self._orig_handlers
        ]
        self.assertEqual(len(scoped_handlers), 1)
        self.assertTrue(
            any(
                isinstance(f, PackageScopedDebugFilter)
                for f in scoped_handlers[0].filters
            )
        )
        third.debug("unexpected")
        third.info("expected-thirdparty-info")
        logging.getLogger("codemender.pkg").debug("expected-package-debug")
        logging.getLogger("codemender").debug("expected-root-package-debug")

    output = stderr_buf.getvalue()
    self.assertNotIn("unexpected", output)
    self.assertIn("[INFO] thirdparty.http expected-thirdparty-info", output)
    self.assertIn("[DEBUG] codemender.pkg expected-package-debug", output)
    self.assertIn("[DEBUG] codemender expected-root-package-debug", output)

  def test_module_imports_only_stdlib(self) -> None:
    probe = (
        "import sys;"
        "import codemender.log_format;"
        "print(sorted(m for m in sys.modules"
        " if m.split('.')[0] in"
        " ('yaml', 'requests', 'google', 'launcher', 'repohost',"
        " 'artifactstore', 'utils')))"
    )
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(_PKG_DIR),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertEqual(result.returncode, 0, result.stderr)
    self.assertEqual(result.stdout.strip(), "[]")


class TestAlignTruncatedTail(unittest.TestCase):
  """Tests for `align_truncated_tail`."""

  def test_drops_partial_leading_line_at_interior_newline(self) -> None:
    for raw, expected in (
        (b"partial\nline-2\nline-3\n", b"line-2\nline-3\n"),
        (b"\nline-2", b"line-2"),
        (b"\x80\xbfpartial\nline-2\n", b"line-2\n"),
    ):
      with self.subTest(raw=raw):
        self.assertEqual(align_truncated_tail(raw), expected)

  def test_strips_leading_utf8_continuation_bytes_without_interior_newline(
      self,
  ) -> None:
    for raw, expected in (
        (b"\x98\x80tail-ok", b"tail-ok"),
        (b"\x80\xbf\xa0tail-ok\n", b"tail-ok\n"),
        ("🎉hello".encode("utf-8")[1:], b"hello"),
        ("é!".encode("utf-8")[1:], b"!"),
        (b"\x80\x9f\xbf", b""),
    ):
      with self.subTest(raw=raw):
        self.assertEqual(align_truncated_tail(raw), expected)

  def test_preserves_clean_single_line_and_edge_cases(self) -> None:
    for raw in (
        b"",
        b"\n",
        b"single-line",
        b"single-line\n",
        "🎉hello\n".encode("utf-8"),
    ):
      with self.subTest(raw=raw):
        self.assertEqual(align_truncated_tail(raw), raw)


class TestErrorSourceAndLogSanitization(unittest.TestCase):
  """Tests for `sanitize_log_error`, `format_source_error`, and `extract_error_source`."""

  def test_exported_error_constants(self) -> None:
    self.assertEqual(ERROR_SOURCES, ("cm", "runner", "timeout", "transit"))
    self.assertEqual(MAX_ERROR_SUMMARY_LENGTH, 500)

  def test_sanitize_log_error_handles_none_empty_and_whitespace(self) -> None:
    for raw in (None, "", "   ", "\r\n\t\x0b\x0c", "\x00\x07\x1b\x7f"):
      with self.subTest(raw=raw):
        self.assertEqual(sanitize_log_error(raw), "")

  def test_sanitize_log_error_strips_newlines_crs_and_control_chars(
      self,
  ) -> None:
    raw = (
        "  line1\r\nline2\n\tline3\u2028line4\u2029"
        "line5\x00with\x07bell\x1b[31mred\x7fend  "
    )
    sanitized = sanitize_log_error(raw)
    self.assertEqual(
        sanitized, "line1 line2 line3 line4 line5withbell[31mredend"
    )
    self.assertNotIn("\n", sanitized)
    self.assertNotIn("\r", sanitized)
    self.assertTrue(
        all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in sanitized)
    )

  def test_sanitize_log_error_collapses_control_separated_spaces(self) -> None:
    self.assertEqual(
        sanitize_log_error("foo \x00 bar\x1b \x7f baz"), "foo bar baz"
    )

  def test_sanitize_log_error_neutralizes_ci_command_markers(self) -> None:
    cases = (
        ("::error::boom", ": :error: :boom"),
        (":::triple:::", ": : :triple: : :"),
        ("::::quad", ": : : :quad"),
        ("##[error]ado command", "# #[error]ado command"),
        ("###[warning]triple hash", "# # #[warning]triple hash"),
        ("####[section]quad hash", "# # # #[section]quad hash"),
        (
            "prefix\n::add-mask::secret\r\n##[setvariable]x",
            "prefix : :add-mask: :secret # #[setvariable]x",
        ),
        # Control-char evasion inside command delimiters must be caught.
        (
            ":\x00:error:\x07:spoof #\x1b#[error]spoof",
            ": :error: :spoof # #[error]spoof",
        ),
        # Plain hashes not followed by `[` are preserved.
        ("### heading ##123 #not-cmd", "### heading ##123 #not-cmd"),
    )
    for raw, expected in cases:
      with self.subTest(raw=raw):
        actual = sanitize_log_error(raw)
        self.assertEqual(actual, expected)
        self.assertNotIn("::", actual)
        self.assertNotIn("##[", actual)
        # Sanitization must be idempotent.
        self.assertEqual(sanitize_log_error(actual), actual)

  def test_sanitize_log_error_preserves_single_colons(self) -> None:
    sample = (
        "cm: fetch https://example.com:8443/api/v1 failed at"
        " 2026-03-15T12:34:56Z (reason: exit 1)"
    )
    self.assertEqual(sanitize_log_error(sample), sample)

  def test_sanitize_log_error_truncation_bounds(self) -> None:
    exact = "a" * MAX_ERROR_SUMMARY_LENGTH
    self.assertEqual(sanitize_log_error(exact), exact)

    over = "a" * (MAX_ERROR_SUMMARY_LENGTH + 25)
    trimmed = sanitize_log_error(over)
    self.assertEqual(len(trimmed), MAX_ERROR_SUMMARY_LENGTH)
    self.assertTrue(trimmed.endswith("..."))
    self.assertEqual(trimmed, ("a" * (MAX_ERROR_SUMMARY_LENGTH - 3)) + "...")

    # Custom max_length bounds, including trailing-space cleanup and small caps.
    self.assertEqual(sanitize_log_error("abcdef", max_length=6), "abcdef")
    self.assertEqual(sanitize_log_error("abcdefg", max_length=6), "abc...")
    self.assertEqual(sanitize_log_error("hello world", max_length=9), "hello...")
    self.assertEqual(sanitize_log_error("abcdef", max_length=4), "a...")
    self.assertEqual(sanitize_log_error("abcdef", max_length=3), "abc")
    self.assertEqual(sanitize_log_error("abcdef", max_length=1), "a")
    self.assertEqual(sanitize_log_error("abcdef", max_length=0), "")
    self.assertEqual(sanitize_log_error("abcdef", max_length=-5), "")

    # Neutralization expansion must still respect max_length with zero `::`.
    expanded = sanitize_log_error("::" * 20, max_length=15)
    self.assertLessEqual(len(expanded), 15)
    self.assertTrue(expanded.endswith("..."))
    self.assertNotIn("::", expanded)

    # max_length=None disables truncation while still neutralizing.
    unbounded_raw = ("a" * 2100) + "\r\n::error::tail\n##[warning]end"
    unbounded = sanitize_log_error(unbounded_raw, max_length=None)
    self.assertGreater(len(unbounded), 2100)
    self.assertEqual(
        unbounded, ("a" * 2100) + " : :error: :tail # #[warning]end"
    )
    self.assertEqual(sanitize_log_error(None, max_length=None), "")
    self.assertEqual(sanitize_log_error("   ", max_length=None), "")

  def test_format_source_error_validates_source(self) -> None:
    for valid in ERROR_SOURCES:
      with self.subTest(valid=valid):
        formatted = format_source_error(valid, "something failed")
        self.assertEqual(formatted, f"{valid}: something failed")
        self.assertEqual(extract_error_source(formatted), valid)

    for invalid in ("", "CM", "Timeout", "unknown", "cm:", " runner ", None, 42):
      with self.subTest(invalid=invalid):
        with self.assertRaisesRegex(
            ValueError, "cm, runner, timeout, transit"
        ):
          format_source_error(invalid, "msg")  # type: ignore[arg-type]

  def test_format_source_error_normalizes_multiline_controls_and_blank(
      self,
  ) -> None:
    self.assertEqual(
        format_source_error("cm", "  line1\r\nline2\t\x00\x1b\x7f line3  "),
        "cm: line1 line2 line3",
    )
    for blank in ("", "   ", "\r\n\t", "\x00\x1f\x7f", "cm:", "cm:   \n\t"):
      with self.subTest(blank=blank):
        formatted = format_source_error("cm", blank)
        self.assertTrue(formatted.startswith("cm: "))
        self.assertGreater(len(formatted), len("cm: "))
        self.assertEqual(extract_error_source(formatted), "cm")
        self.assertEqual(format_source_error("cm", formatted), formatted)

  def test_format_source_error_is_idempotent_and_avoids_double_prefix(
      self,
  ) -> None:
    once = format_source_error("timeout", "worker timed out after 300s")
    self.assertEqual(once, "timeout: worker timed out after 300s")
    self.assertEqual(format_source_error("timeout", once), once)
    self.assertEqual(
        format_source_error("timeout", "  TIMEOUT:\n  worker timed out  "),
        "timeout: worker timed out",
    )
    # Different source prefixes and non-delimited tokens (e.g. Docker tags)
    # are preserved under the outer source tag.
    self.assertEqual(
        format_source_error("runner", "runner:latest pull failed"),
        "runner: runner:latest pull failed",
    )
    self.assertEqual(
        format_source_error("timeout", "runner: killed"),
        "timeout: runner: killed",
    )

  def test_format_source_error_respects_max_length(self) -> None:
    long_msg = "x" * (MAX_ERROR_SUMMARY_LENGTH + 50)
    bounded = format_source_error("transit", long_msg)
    self.assertEqual(len(bounded), MAX_ERROR_SUMMARY_LENGTH)
    self.assertTrue(bounded.startswith("transit: "))
    self.assertTrue(bounded.endswith("..."))
    self.assertEqual(extract_error_source(bounded), "transit")

    short = format_source_error("cm", "abcdefghijklmnop", max_length=12)
    self.assertEqual(short, "cm: abcde...")
    self.assertEqual(len(short), 12)
    self.assertEqual(format_source_error("cm", "boom", max_length=3), "cm:")
    self.assertEqual(format_source_error("cm", "boom", max_length=0), "")

    # max_length=None skips truncation while keeping single-line & prefix rules.
    unbounded_detail = "cm: " + ("x" * 600) + "\nROOT_CAUSE"
    unbounded = format_source_error("cm", unbounded_detail, max_length=None)
    self.assertEqual(unbounded, "cm: " + ("x" * 600) + " ROOT_CAUSE")
    self.assertGreater(len(unbounded), MAX_ERROR_SUMMARY_LENGTH)
    self.assertEqual(extract_error_source(unbounded), "cm")
    self.assertEqual(
        format_source_error("cm", "", max_length=None), "cm: unknown error"
    )

  def test_format_source_error_composes_with_sanitize_log_error(self) -> None:
    tagged = format_source_error("cm", "bad ::error::\n##[error]x")
    sanitized = sanitize_log_error(tagged)
    self.assertEqual(sanitized, "cm: bad : :error: : # #[error]x")
    self.assertEqual(extract_error_source(sanitized), "cm")

  def test_extract_error_source_strict_prefix_matching(self) -> None:
    for text, expected in (
        ("cm: analysis failed", "cm"),
        ("runner: unexpected crash", "runner"),
        ("timeout: exceeded 600s", "timeout"),
        ("transit: cache write failed", "transit"),
        ("cm:", "cm"),
        ("runner:   ", "runner"),
        ("   \t\n timeout:\tdeadline exceeded", "timeout"),
        ("CM: uppercase tag", "cm"),
        ("Transit: mixed case", "transit"),
        ("cm:\nnewline after colon", "cm"),
    ):
      with self.subTest(text=text):
        self.assertEqual(extract_error_source(text), expected)

    for non_match in (
        None,
        "",
        "   ",
        "cm",
        "cm:no-space",
        "cm:: double colon",
        "runner:latest image",
        "cms: unknown prefix",
        "timeout_error: unknown prefix",
        "unknown: not canonical",
        "find-diff failed: cm: mid-string",
        "prefix runner: mid-string",
        "https://example.com:8443",
        "\x00cm: hidden control prefix",
        123,
    ):
      with self.subTest(non_match=non_match):
        self.assertIsNone(extract_error_source(non_match))  # type: ignore[arg-type]


class TestLogSanitizedException(unittest.TestCase):
  """Tests for `log_sanitized_exception`."""

  def setUp(self) -> None:
    super().setUp()
    self._root = logging.getLogger()
    self._orig_handlers = list(self._root.handlers)
    self._orig_levels = snapshot_log_levels()
    self.addCleanup(self._restore)

  def _restore(self) -> None:
    for handler in list(self._root.handlers):
      if handler not in self._orig_handlers:
        self._root.removeHandler(handler)
        handler.close()
    self._root.handlers[:] = self._orig_handlers
    restore_log_levels(self._orig_levels)

  def test_logs_only_sanitized_error_at_info_and_debug_traceback_at_debug(
      self,
  ) -> None:
    poisoned_msg = "boom\r\n::error::inject\n##[error]ado\x00\x1b[31mred\x7f"
    log = logging.getLogger("codemender.test_log_sanitized_exception")

    # At INFO: single-line sanitized ERROR, no DEBUG / traceback line.
    info_buf = io.StringIO()
    with contextlib.redirect_stderr(info_buf):
      with scoped_stderr_logging("info"):
        try:
          raise RuntimeError(poisoned_msg)
        except RuntimeError as exc:
          log_sanitized_exception(log, "Worker dispatch failed", exc)

    info_lines = info_buf.getvalue().splitlines()
    self.assertEqual(len(info_lines), 1)
    self.assertIn("[ERROR]", info_lines[0])
    self.assertIn(
        "Worker dispatch failed: boom : :error: :inject # #[error]ado[31mred",
        info_lines[0],
    )
    self.assertNotIn("::error::", info_lines[0])
    self.assertNotIn("##[", info_lines[0])
    self.assertNotIn("Traceback", info_lines[0])

    # At DEBUG: ERROR line + single-line sanitized DEBUG traceback line.
    debug_buf = io.StringIO()
    with contextlib.redirect_stderr(debug_buf):
      with scoped_stderr_logging("debug"):
        try:
          raise RuntimeError(poisoned_msg)
        except RuntimeError as exc:
          log_sanitized_exception(log, "Worker dispatch failed", exc)

    debug_lines = debug_buf.getvalue().splitlines()
    self.assertEqual(len(debug_lines), 2)
    self.assertIn("[ERROR]", debug_lines[0])
    self.assertIn("[DEBUG]", debug_lines[1])
    self.assertIn("Worker dispatch failed traceback:", debug_lines[1])
    self.assertIn("Traceback (most recent call last):", debug_lines[1])
    self.assertIn(
        "RuntimeError: boom : :error: :inject # #[error]ado[31mred",
        debug_lines[1],
    )
    for line in debug_lines:
      self.assertNotIn("::error::", line)
      self.assertNotIn("##[", line)
      self.assertTrue(all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in line))

  def test_preserves_2000_char_debug_traceback_and_respects_custom_cap(
      self,
  ) -> None:
    log = logging.getLogger("codemender.test_log_sanitized_exception_len")
    # Build an exception whose traceback exceeds 2,000 characters.
    huge_payload = "detail-" * 400
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
      with scoped_stderr_logging("debug"):
        try:
          raise ValueError(huge_payload)
        except ValueError as exc:
          log_sanitized_exception(log, "Long failure", exc)

    lines = buf.getvalue().splitlines()
    self.assertEqual(len(lines), 2)
    # ERROR summary is capped at MAX_ERROR_SUMMARY_LENGTH (500).
    error_payload = lines[0].split("Long failure: ", 1)[1]
    self.assertEqual(len(error_payload), MAX_ERROR_SUMMARY_LENGTH)
    self.assertTrue(error_payload.endswith("..."))
    # DEBUG traceback preserves up to 2,000 chars (not clipped to 500!).
    tb_payload = lines[1].split("Long failure traceback: ", 1)[1]
    self.assertEqual(len(tb_payload), 2000)
    self.assertTrue(tb_payload.endswith("..."))

    # Custom max_traceback_length is honored.
    custom_buf = io.StringIO()
    with contextlib.redirect_stderr(custom_buf):
      with scoped_stderr_logging("debug"):
        try:
          raise ValueError(huge_payload)
        except ValueError as exc:
          log_sanitized_exception(
              log, "Custom cap", exc, max_traceback_length=120
          )

    custom_lines = custom_buf.getvalue().splitlines()
    self.assertEqual(len(custom_lines), 2)
    custom_tb = custom_lines[1].split("Custom cap traceback: ", 1)[1]
    self.assertEqual(len(custom_tb), 120)
    self.assertTrue(custom_tb.endswith("..."))

  def test_formats_exception_outside_active_except_and_sanitizes_context(
      self,
  ) -> None:
    log = logging.getLogger("codemender.test_log_sanitized_exception_outside")
    caught: RuntimeError | None = None
    try:
      raise RuntimeError("stored failure")
    except RuntimeError as exc:
      caught = exc
    assert caught is not None

    # Use a plain handler (without CodeMenderFormatter) to verify
    # log_sanitized_exception sanitizes context and exception itself too.
    plain_handler = _ListHandler()
    plain_handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    self._root.addHandler(plain_handler)
    apply_log_level("debug")

    log_sanitized_exception(
        log, "Context\n::error::ctx\n##[error]x", caught
    )
    log_sanitized_exception(
        log, "Fresh exc", ValueError("no traceback yet")
    )

    self.assertEqual(len(plain_handler.messages), 4)
    self.assertEqual(
        plain_handler.messages[0],
        "ERROR Context : :error: :ctx # #[error]x: stored failure",
    )
    self.assertNotIn("NoneType: None", plain_handler.messages[1])
    self.assertIn("RuntimeError: stored failure", plain_handler.messages[1])
    self.assertIn(
        "Traceback (most recent call last):", plain_handler.messages[1]
    )
    self.assertEqual(
        plain_handler.messages[2],
        "ERROR Fresh exc: no traceback yet",
    )
    self.assertEqual(
        plain_handler.messages[3],
        "DEBUG Fresh exc traceback: ValueError: no traceback yet",
    )
    for msg in plain_handler.messages:
      self.assertNotIn("\n", msg)
      self.assertNotIn("::", msg)
      self.assertNotIn("##[", msg)


if __name__ == "__main__":
  unittest.main()
