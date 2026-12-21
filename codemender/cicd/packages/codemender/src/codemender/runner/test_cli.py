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

# Governing: docs/openspec/specs/tech/components/cloud-build/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/cloud-build/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0004
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0002
"""Unit tests for the cm-runner command-line and container packaging contract.

Most CLI tests assert the output contract rather than any single command's
domain behavior:

  1. stdout carries NDJSON and nothing else.
  2. Everything human-readable goes to stderr.
  3. Exit codes are 0 / 2 / 3.

The CLI contract tests run `python -m codemender.runner` in a subprocess rather
than calling `main()` in-process so C-level writes or child-process chatter on
file descriptor 1 are caught reliably.
"""

from __future__ import annotations

import ast
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

import setuptools
import yaml

from codemender.runner import __main__ as cli_main
from codemender.runner import exit_codes
from codemender.runner.events import EventEmitter

# Directory containing `codemender`, used as cwd for `-m codemender.runner`.
_PKG_DIR = Path(__file__).resolve().parents[2]
_REPO_ROOT = Path(__file__).resolve().parents[5]

# A stub cm that only answers `--version`, which is all `main` needs from it.
_WORKING_CM_BODY = '#!/bin/sh\necho "cm version 0.9.0"\n'

_MAKE_ENV_VARS = (
    "GCP_PROJECT_ID",
    "GCP_REGION",
    "RESOURCE_PREFIX",
    "CLOUDRUN_JOB",
    "CLOUDBUILD_SA",
    "IMAGE_TAG",
    "CM_VERSION",
    "RUNNER_IMAGE",
    "CLOUDRUN_IMAGE",
    "GITLAB_IMAGE",
    "TFVARS_FILE",
    "MAKEFLAGS",
    "MAKELEVEL",
    "MFLAGS",
)


def _write_stub_cm(directory: Path, body: str = _WORKING_CM_BODY) -> Path:
  """Writes an executable `cm` stub into `directory` and returns its path."""
  stub_path = directory / "cm"
  stub_path.write_text(body, encoding="utf-8")
  stub_path.chmod(0o755)
  return stub_path


def _temp_dir(test: unittest.TestCase) -> Path:
  """Creates a temporary folder that is removed when `test` finishes."""
  directory = Path(tempfile.mkdtemp(prefix="cm_runner_test_"))
  test.addCleanup(lambda: shutil.rmtree(directory, ignore_errors=True))
  return directory


def _clean_make_env() -> dict[str, str]:
  """Returns a copy of `os.environ` with Makefile override vars removed."""
  clean_env = dict(os.environ)
  for var_name in _MAKE_ENV_VARS:
    clean_env.pop(var_name, None)
  return clean_env


class CLIContractTestBase(unittest.TestCase):
  """Runs the CLI in a subprocess with a controlled PATH."""

  def setUp(self) -> None:
    super().setUp()
    # PATH only holds directories created here so a host `cm` binary cannot
    # leak into test results.
    self._empty_dir = _temp_dir(self)
    self._stub_dir = _temp_dir(self)
    _write_stub_cm(self._stub_dir)

  def run_cli(
      self, *args: str, path: str | None = None
  ) -> subprocess.CompletedProcess[str]:
    """Invokes `python -m codemender.runner` and captures stdout and stderr.

    Args:
      *args: Arguments passed after `-m codemender.runner`.
      path: Value for `PATH` in the child process. Defaults to a directory
        holding only a working stub `cm`.

    Returns:
      The completed subprocess with text-mode `stdout` and `stderr`.
    """
    env = dict(os.environ)
    env["PATH"] = str(self._stub_dir) if path is None else path
    # Keep the child from writing .pyc files into the source tree and prevent
    # inherited PYTHONPATH from changing what `codemender.runner` resolves to.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("PYTHONPATH", None)

    return subprocess.run(
        [sys.executable, "-m", "codemender.runner", *args],
        cwd=_PKG_DIR,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

  def assert_stdout_is_one_json_object(
      self, completed: subprocess.CompletedProcess[str]
  ) -> dict[str, Any]:
    """Asserts stdout is one line containing a JSON object."""
    lines = completed.stdout.splitlines()
    self.assertEqual(
        len(lines),
        1,
        f"stdout must be exactly one line, got {len(lines)}:\n"
        f"{completed.stdout}",
    )
    payload = json.loads(lines[0])
    self.assertIsInstance(payload, dict)
    return payload


class TestStdoutPurity(CLIContractTestBase):
  """The output contract: stdout is machine-readable and nothing else."""

  def test_version_emits_exactly_one_json_object(self) -> None:
    result = self.run_cli("version")

    self.assertEqual(result.returncode, exit_codes.OK, result.stderr)
    payload = self.assert_stdout_is_one_json_object(result)
    self.assertEqual(payload["event"], "version")
    self.assertIn("ts", payload)
    self.assertIn("orchestrator", payload)
    self.assertIn("cm", payload)
    self.assertNotIn("contract", payload)

  def test_missing_cm_fails_with_empty_stdout(self) -> None:
    commands = (
        ["version"],
        ["init"],
        ["find-diff"],
        ["fix", "--finding", "f.sarif"],
    )
    for command in commands:
      with self.subTest(command=command[0]):
        result = self.run_cli(*command, path=str(self._empty_dir))

        self.assertEqual(result.returncode, exit_codes.FAILED, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("cm not found", result.stderr)

  def test_usage_error_exits_two_and_leaves_stdout_empty(self) -> None:
    cases = {
        "no subcommand": [],
        "unknown subcommand": ["nonsuch"],
        "unknown flag": ["version", "--nonsuch"],
        "invalid flag value": ["version", "--log-level", "loud"],
        "--output flag": ["version", "--output", "text"],
    }

    for label, argv in cases.items():
      with self.subTest(case=label):
        result = self.run_cli(*argv)

        self.assertEqual(result.returncode, exit_codes.USAGE)
        self.assertEqual(
            result.stdout,
            "",
            f"{label}: stdout must stay empty, got: {result.stdout!r}",
        )
        self.assertTrue(result.stderr.strip())

  def test_debug_logging_goes_to_stderr_not_stdout(self) -> None:
    result = self.run_cli("--log-level", "debug", "version")

    self.assertEqual(result.returncode, exit_codes.OK, result.stderr)
    self.assert_stdout_is_one_json_object(result)

  def test_global_flags_accepted_before_and_after_subcommand(self) -> None:
    stub = _write_stub_cm(
        _temp_dir(self), '#!/bin/sh\necho "cm version 7.7.7"\n'
    )

    before = self.run_cli("--cm-binary", str(stub), "version")
    after = self.run_cli("version", "--cm-binary", str(stub))

    for result in (before, after):
      self.assertEqual(result.returncode, exit_codes.OK, result.stderr)
      payload = self.assert_stdout_is_one_json_object(result)
      self.assertEqual(payload["cm"]["version"], "7.7.7")

  def test_no_init_sets_auto_init_false_before_and_after_subcommand(
      self,
  ) -> None:
    parser = cli_main.build_parser()
    default_args = cli_main._apply_defaults(parser.parse_args(["find-diff"]))
    self.assertTrue(default_args.auto_init)

    before_args = cli_main._apply_defaults(
        parser.parse_args(["--no-init", "find-diff"])
    )
    self.assertFalse(before_args.auto_init)

    after_args = cli_main._apply_defaults(
        parser.parse_args(["find-diff", "--no-init"])
    )
    self.assertFalse(after_args.auto_init)


class TestCmDetection(CLIContractTestBase):
  """Locating cm and reading its version."""

  def test_reports_version_from_explicit_binary(self) -> None:
    fake = _write_stub_cm(
        _temp_dir(self), '#!/bin/bash\necho "cm version 1.2.3"\n'
    )

    result = self.run_cli("version", "--cm-binary", str(fake))

    payload = self.assert_stdout_is_one_json_object(result)
    self.assertTrue(payload["cm"]["found"])
    self.assertEqual(payload["cm"]["version"], "1.2.3")
    self.assertEqual(payload["cm"]["path"], str(fake))

  def test_finds_cm_on_path(self) -> None:
    fake = _write_stub_cm(
        _temp_dir(self), '#!/bin/bash\necho "cm version 4.5.6"\n'
    )

    result = self.run_cli("version", path=str(fake.parent))

    payload = self.assert_stdout_is_one_json_object(result)
    self.assertTrue(payload["cm"]["found"])
    self.assertEqual(payload["cm"]["version"], "4.5.6")

  def test_binary_present_but_version_unreadable_fails(self) -> None:
    fake = _write_stub_cm(
        _temp_dir(self),
        "#!/bin/sh\necho 'unrecognized option' >&2\nexit 1\n",
    )
    result = self.run_cli("version", "--cm-binary", str(fake))

    self.assertEqual(result.returncode, exit_codes.FAILED, result.stderr)
    self.assertEqual(result.stdout, "")
    self.assertIn("did not run 'cm --version'", result.stderr)

  def test_cm_binary_that_does_not_exist_fails(self) -> None:
    missing = self._empty_dir / "no_such_cm"

    result = self.run_cli("version", "--cm-binary", str(missing))

    self.assertEqual(result.returncode, exit_codes.FAILED, result.stderr)
    self.assertEqual(result.stdout, "")

  def test_noisy_cm_cannot_pollute_stdout(self) -> None:
    fake = _write_stub_cm(
        _temp_dir(self),
        "#!/bin/bash\n"
        'echo "banner line one"\n'
        'echo "banner line two"\n'
        'echo "cm version 9.9.9"\n',
    )

    result = self.run_cli("version", "--cm-binary", str(fake))

    payload = self.assert_stdout_is_one_json_object(result)
    self.assertEqual(payload["cm"]["version"], "9.9.9")


class TestImportIsolation(unittest.TestCase):
  """Verifies codemender.runner stays independent of third-party modules."""

  def test_importing_cli_does_not_import_main(self) -> None:
    probe = (
        "import sys;"
        "import codemender.runner, codemender.runner.__main__,"
        " codemender.runner.events, codemender.runner.exit_codes,"
        " codemender.runner.commands.version,"
        " codemender.runner.commands.find_diff,"
        " codemender.runner.commands.fix;"
        "print('main' in sys.modules)"
    )
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=_PKG_DIR,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    self.assertEqual(result.returncode, 0, result.stderr)
    self.assertEqual(
        result.stdout.strip(),
        "False",
        "codemender.runner must not import main.py; it configures logging on "
        "stdout at import time.",
    )

  def test_version_command_needs_no_utils_or_third_party_packages(self) -> None:
    probe = (
        "import sys;"
        "before = set(sys.modules);"
        "import codemender.runner, codemender.runner.__main__,"
        " codemender.runner.events, codemender.runner.exit_codes,"
        " codemender.runner.commands.version;"
        "loaded = set(sys.modules) - before;"
        "print(sorted(m for m in loaded"
        " if m.split('.')[0] in ('utils', 'requests', 'yaml', 'google')))"
    )
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=_PKG_DIR,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    self.assertEqual(result.returncode, 0, result.stderr)
    self.assertEqual(result.stdout.strip(), "[]")

  def test_module_execution_emits_no_runpy_warning_with_dispatch_reexports(
      self,
  ) -> None:
    stub = _write_stub_cm(_temp_dir(self))
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    result = subprocess.run(
        [
            sys.executable,
            "-W",
            "error::RuntimeWarning",
            "-m",
            "codemender.runner",
            "version",
            "--cm-binary",
            str(stub),
        ],
        cwd=_PKG_DIR,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    self.assertEqual(result.returncode, exit_codes.OK, result.stderr)
    self.assertNotIn("RuntimeWarning", result.stderr)

  def test_runner_package_exports_dispatch_result_and_dispatch_with_result(
      self,
  ) -> None:
    import codemender.runner as runner_pkg

    self.assertIs(runner_pkg.DispatchResult, cli_main.DispatchResult)
    self.assertIs(
        runner_pkg.dispatch_with_result, cli_main.dispatch_with_result
    )
    self.assertIs(runner_pkg.dispatch, cli_main.dispatch)
    with self.assertRaises(AttributeError):
      _ = getattr(runner_pkg, "nonexistent_runner_attr")


class TestEventEmitter(unittest.TestCase):
  """The emitter itself, exercised in-process against a StringIO."""

  def test_emit_writes_one_json_line_per_event(self) -> None:
    stream = io.StringIO()
    emitter = EventEmitter(stream=stream)

    emitter.emit("first", value=1)
    emitter.emit("second", value=2)

    lines = stream.getvalue().splitlines()
    self.assertEqual(len(lines), 2)
    self.assertEqual(json.loads(lines[0])["event"], "first")
    self.assertEqual(json.loads(lines[1])["value"], 2)

  def test_emit_returns_payload_including_timestamp(self) -> None:
    emitter = EventEmitter(stream=io.StringIO())

    payload = emitter.emit("version", orchestrator="0.1.0")

    self.assertEqual(payload["event"], "version")
    self.assertEqual(payload["orchestrator"], "0.1.0")
    self.assertRegex(payload["ts"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class TestExitCodes(unittest.TestCase):
  """The exit codes are a published contract; pin their values."""

  def test_values_are_stable(self) -> None:
    self.assertEqual(exit_codes.OK, 0)
    self.assertEqual(exit_codes.USAGE, 2)
    self.assertEqual(exit_codes.FAILED, 3)


# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
class TestLegacyRunnerDirectoryRemoved(unittest.TestCase):
  """Verifies legacy codemender-runner/ directory is removed."""

  def test_legacy_runner_directory_does_not_exist(self) -> None:
    self.assertFalse(
        (_REPO_ROOT / "codemender-runner").exists(),
        "Legacy codemender-runner/ directory must be removed per ADR-0005",
    )

  def test_module_execution_runs_version(self) -> None:
    stub = _write_stub_cm(_temp_dir(self))
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "codemender.runner",
            "version",
            "--cm-binary",
            str(stub),
        ],
        cwd=_PKG_DIR,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertEqual(result.returncode, exit_codes.OK, result.stderr)
    payload = json.loads(result.stdout.strip())
    self.assertEqual(payload["event"], "version")

  def test_module_execution_usage_on_missing_command(self) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "codemender.runner"],
        cwd=_PKG_DIR,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertEqual(result.returncode, exit_codes.USAGE)


class TestCliArchitectureRules(unittest.TestCase):
  """ADR-0005 and ADR-0003 boundary enforcement via AST inspection."""

  # Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
  # Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0002
  def test_cli_and_codemender_do_not_reference_env_scrubbing(self) -> None:
    target_files = self._get_codemender_python_files()
    self.assertGreater(len(target_files), 0)
    for py_file in target_files:
      rel_label = py_file.relative_to(_PKG_DIR).as_posix()
      with self.subTest(file=rel_label):
        tree = ast.parse(
            py_file.read_text(encoding="utf-8"), filename=str(py_file)
        )
        self._assert_no_env_scrubbing_in_tree(tree, rel_label)

    synthetic_violations = {
        "import_from": (
            "from config import get_scrubbed_env, SENSITIVE_ENV_VARS\n"
        ),
        "attribute_access": "config.get_scrubbed_env(repo)\n",
        "name_reference": "_ = SENSITIVE_ENV_VARS\n",
    }
    for label, snippet in synthetic_violations.items():
      with self.subTest(synthetic=label), self.assertRaises(AssertionError):
        self._assert_no_env_scrubbing_in_tree(
            ast.parse(snippet, filename="<synthetic>"), "<synthetic>"
        )

  def test_cli_modules_do_not_import_subprocess(self) -> None:
    for py_file in self._get_cli_python_files():
      rel_label = py_file.relative_to(_PKG_DIR).as_posix()
      with self.subTest(file=rel_label):
        tree = ast.parse(
            py_file.read_text(encoding="utf-8"), filename=str(py_file)
        )
        for node in ast.walk(tree):
          if isinstance(node, ast.Import):
            for alias in node.names:
              self.assertNotEqual(
                  alias.name,
                  "subprocess",
                  f"{rel_label}:{node.lineno} imports 'subprocess'",
              )
          elif isinstance(node, ast.ImportFrom):
            self.assertNotEqual(
                node.module,
                "subprocess",
                f"{rel_label}:{node.lineno} imports from 'subprocess'",
            )

  def test_cli_modules_do_not_import_vcs_github(self) -> None:
    banned_roots = {"launcher", "repohost"}
    for py_file in self._get_codemender_python_files():
      rel_label = py_file.relative_to(_PKG_DIR).as_posix()
      with self.subTest(file=rel_label):
        tree = ast.parse(
            py_file.read_text(encoding="utf-8"), filename=str(py_file)
        )
        self._assert_no_banned_imports_in_tree(tree, rel_label, banned_roots)

  def test_cli_modules_do_not_call_banned_functions_directly(self) -> None:
    banned_calls = {"run_command", "build_cm_command", "push_branch_to_remote"}
    for py_file in self._get_cli_python_files():
      rel_label = py_file.relative_to(_PKG_DIR).as_posix()
      with self.subTest(file=rel_label):
        tree = ast.parse(
            py_file.read_text(encoding="utf-8"), filename=str(py_file)
        )
        for node in ast.walk(tree):
          if isinstance(node, ast.Call):
            func_name = None
            if isinstance(node.func, ast.Name):
              func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
              func_name = node.func.attr
            self.assertNotIn(
                func_name,
                banned_calls,
                f"{rel_label}:{node.lineno} calls banned '{func_name}'",
            )

  def _discover_non_test_py_files(self, root_dir: Path) -> list[Path]:
    py_files: list[Path] = []
    for candidate in sorted(root_dir.rglob("*.py")):
      name = candidate.name
      if not name.startswith("test_") and not name.endswith("_test.py"):
        py_files.append(candidate)
    return py_files

  def _get_cli_python_files(self) -> list[Path]:
    return self._discover_non_test_py_files(_PKG_DIR / "codemender" / "runner")

  def _get_codemender_python_files(self) -> list[Path]:
    return self._discover_non_test_py_files(_PKG_DIR / "codemender")

  def _assert_no_env_scrubbing_in_tree(
      self, tree: ast.AST, source_label: str
  ) -> None:
    banned_symbols = {"get_scrubbed_env", "SENSITIVE_ENV_VARS"}
    for node in ast.walk(tree):
      if isinstance(node, ast.ImportFrom):
        for alias in node.names:
          self.assertNotIn(
              alias.name,
              banned_symbols,
              f"{source_label}:{node.lineno} imports banned symbol"
              f" '{alias.name}'",
          )
      elif isinstance(node, ast.Attribute):
        self.assertNotIn(
            node.attr,
            banned_symbols,
            f"{source_label}:{node.lineno} accesses banned attribute"
            f" '{node.attr}'",
        )
      elif isinstance(node, ast.Name):
        self.assertNotIn(
            node.id,
            banned_symbols,
            f"{source_label}:{node.lineno} references banned symbol"
            f" '{node.id}'",
        )

  def _assert_no_banned_imports_in_tree(
      self, tree: ast.AST, rel_label: str, banned_roots: set[str]
  ) -> None:
    for node in ast.walk(tree):
      if isinstance(node, ast.Import):
        for alias in node.names:
          self.assertNotIn(
              "vcs.github",
              alias.name,
              f"{rel_label}:{node.lineno} imports banned 'vcs.github'",
          )
          self.assertNotIn(
              alias.name.split(".")[0],
              banned_roots,
              f"{rel_label}:{node.lineno} imports '{alias.name}'",
          )
      elif isinstance(node, ast.ImportFrom):
        mod = node.module or ""
        self.assertFalse(
            mod == "vcs.github" or mod.startswith("vcs.github"),
            f"{rel_label}:{node.lineno} imports from 'vcs.github'",
        )
        self.assertNotIn(
            mod.split(".")[0],
            banned_roots,
            f"{rel_label}:{node.lineno} imports from '{mod}'",
        )
        if mod in ("vcs", "codemender.vcs"):
          for alias in node.names:
            self.assertNotEqual(
                alias.name,
                "github",
                f"{rel_label}:{node.lineno} imports 'github' from '{mod}'",
            )


class TestStdoutRedirectDuringCommand(unittest.TestCase):
  """Verifies stray stdout writes inside a command land on stderr."""

  def test_git_helper_inside_command_leaves_stdout_clean(self) -> None:
    stub_dir = _temp_dir(self)
    _write_stub_cm(stub_dir)
    probe = (
        "import sys\n"
        "import codemender.runner.commands.version as version_cmd\n"
        "from codemender.runner.__main__ import main\n"
        "def noisy_detect_cm(adapter):\n"
        "  print('stray print from a helper')\n"
        "  return {'found': True, 'version': '0.9.0', 'path': adapter.binary}\n"
        "version_cmd.detect_cm = noisy_detect_cm\n"
        "rc = main(['version'])\n"
        "sys.stderr.write(f'restored={sys.stdout is sys.__stdout__}\\n')\n"
        "sys.exit(rc)\n"
    )
    env = dict(os.environ)
    env["PATH"] = str(stub_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("PYTHONPATH", None)

    completed = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=_PKG_DIR,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertEqual(completed.returncode, exit_codes.OK, completed.stderr)
    lines = completed.stdout.splitlines()
    self.assertEqual(len(lines), 1, completed.stdout)
    self.assertEqual(json.loads(lines[0])["event"], "version")
    self.assertIn("stray print from a helper", completed.stderr)
    self.assertIn("restored=True", completed.stderr)


# Governing: docs/openspec/specs/tech/components/cloud-build/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/cloud-build/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/runner-container-packaging/spec.md#req-0004
class TestPackagingAndDockerContract(unittest.TestCase):
  """ADR-0005 and unified cm-worker container packaging contracts."""

  def test_pyproject_toml_package_exclusions_and_entrypoints(self) -> None:
    cm_pyproject = _REPO_ROOT / "packages" / "codemender" / "pyproject.toml"
    self.assertTrue(cm_pyproject.is_file(), f"Missing {cm_pyproject}")
    cm_cfg = tomllib.loads(cm_pyproject.read_text(encoding="utf-8"))

    self.assertEqual(
        cm_cfg["project"]["scripts"]["cm-runner"],
        "codemender.runner.__main__:main",
    )
    find_cfg = cm_cfg["tool"]["setuptools"]["packages"]["find"]
    self.assertEqual(find_cfg["where"], ["src"])
    self.assertEqual(find_cfg["include"], ["codemender*"])
    for pattern in ("test_*", "*_test", "testdata*"):
      self.assertIn(pattern, find_cfg["exclude"])

    exclude_pkg_data = cm_cfg["tool"]["setuptools"]["exclude-package-data"]["*"]
    for pattern in ("**/test_*.py", "**/*_test.py", "**/testdata/**"):
      self.assertIn(pattern, exclude_pkg_data)

    launcher_pyproject = _REPO_ROOT / "packages" / "launcher" / "pyproject.toml"
    launcher_cfg = tomllib.loads(launcher_pyproject.read_text(encoding="utf-8"))
    self.assertEqual(
        launcher_cfg["project"]["scripts"]["cm-worker"],
        "launcher.worker:main",
    )
    self.assertIn("cloudrun", launcher_cfg["project"]["optional-dependencies"])

  def test_setuptools_package_finder_discovers_only_codemender_subpackages(
      self,
  ) -> None:
    discovered = setuptools.PackageFinder.find(
        where=str(_PKG_DIR),
        include=["codemender*"],
        exclude=["test_*", "*_test", "testdata*"],
    )
    self.assertEqual(
        set(discovered),
        {
            "codemender",
            "codemender.runner",
            "codemender.runner.commands",
            "codemender.sarif",
            "codemender.vcs",
        },
    )

  def test_root_dockerignore_excludes_non_runner_dirs_and_tests(self) -> None:
    dockerignore_path = _REPO_ROOT / ".dockerignore"
    self.assertTrue(dockerignore_path.is_file(), f"Missing {dockerignore_path}")
    entries = {
        line.strip()
        for line in dockerignore_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    expected_entries = {
        ".git/",
        "docs/",
        "scripts/",
        "dist/",
        "terraform/",
        ".venv/",
        "**/__pycache__/",
        "**/*.pyc",
        "**/test_*.py",
        "**/*_test.py",
        "**/testdata/",
    }
    for entry in expected_entries:
      self.assertIn(entry, entries, f"Missing {entry!r} in root .dockerignore")
    self.assertNotIn("packages/", entries)
    for pkg in ("codemender", "launcher", "repohost", "artifactstore"):
      self.assertFalse(
          any(f"packages/{pkg}" in entry for entry in entries),
          f".dockerignore must not exclude packages/{pkg}",
      )

  def test_runner_dockerfile_contract(self) -> None:
    dockerfile_path = _REPO_ROOT / "docker" / "runner.Dockerfile"
    self.assertTrue(dockerfile_path.is_file(), f"Missing {dockerfile_path}")
    content = dockerfile_path.read_text(encoding="utf-8")

    self.assertIn("FROM ubuntu:22.04@sha256:", content)
    self.assertIn("ARG GO_SHA256=", content)
    self.assertIn("ARG CM_DEFAULT_SHA256=", content)
    self.assertIn("sha256sum -c -", content)
    self.assertIn("VIRTUAL_ENV=/opt/codemender/venv", content)
    self.assertIn("/opt/codemender/venv/bin", content)
    self.assertIn("ARG CM_DEFAULT_VERSION=0.23.0", content)
    self.assertIn("ARG CM_VERSION", content)
    self.assertIn("COPY packages/codemender ./packages/codemender/", content)
    self.assertIn("COPY packages/launcher ./packages/launcher/", content)
    self.assertIn(
        "/opt/codemender/venv/bin/pip install --no-cache-dir "
        './packages/codemender "./packages/launcher[cloudrun]"',
        content,
    )
    cm_install_idx = content.index("/usr/local/bin/cm")
    self.assertLess(cm_install_idx, content.index("COPY packages/codemender"))
    self.assertLess(cm_install_idx, content.index("COPY packages/launcher"))

    active_lines = [
        line.strip()
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    self.assertIn('ENTRYPOINT ["cm-worker"]', active_lines)
    self.assertFalse(
        any(line.upper().startswith("CMD ") for line in active_lines),
        "runner.Dockerfile must not define a default CMD",
    )
    self.assertNotIn("repohost", content.lower())
    self.assertNotIn("artifactstore", content.lower())

  def test_cloudbuild_yaml_substitutions_and_shell_syntax(self) -> None:
    cloudbuild_path = _REPO_ROOT / "cloudbuild.yaml"
    self.assertTrue(cloudbuild_path.is_file(), f"Missing {cloudbuild_path}")
    cb_cfg = yaml.safe_load(cloudbuild_path.read_text(encoding="utf-8"))

    self.assertEqual(
        cb_cfg["substitutions"],
        {"_IMAGE_TAG": "", "_JOB_NAME": "", "_CM_VERSION": ""},
    )
    self.assertEqual(cb_cfg["options"], {"logging": "CLOUD_LOGGING_ONLY"})

    steps = cb_cfg["steps"]
    self.assertGreaterEqual(len(steps), 1)
    for step in steps:
      if step.get("entrypoint") == "bash":
        syntax_check = subprocess.run(
            ["bash", "-n", "-c", step["args"][1]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(
            syntax_check.returncode, 0, msg=syntax_check.stderr
        )

  def test_makefile_container_build_targets(self) -> None:
    clean_env = _clean_make_env()
    cases = {
        "build-runner": (
            "docker build -f docker/runner.Dockerfile"
            " -t codemender-runner:local ."
        ),
        "build-cloudrun": (
            "docker build -f docker/runner.Dockerfile"
            " -t codemender-cloudrun:local ."
        ),
        "build-gitlab": (
            "docker build -f docker/gitlab.Dockerfile"
            " -t codemender-gitlab:local ."
        ),
    }
    for target, expected_cmd in cases.items():
      with self.subTest(target=target):
        completed = subprocess.run(
            ["make", "-n", target],
            cwd=_REPO_ROOT,
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        self.assertEqual(completed.stdout.strip(), expected_cmd)

  def test_makefile_deploy_cloudrun_targets(self) -> None:
    clean_env = _clean_make_env()
    short_sha = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        cwd=_REPO_ROOT,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout.strip()

    tfvars_dir = _temp_dir(self)
    tfvars = tfvars_dir / "terraform.tfvars"
    tfvars.write_text(
        '# comment\ngcp_project_id = "my-gcp-proj" # inline\n'
        'gcp_region = "us-west1"\n'
        '# resource_prefix = "ignored"\n'
        'resource_prefix = "custom-prefix"\n',
        encoding="utf-8",
    )
    deploy_default = subprocess.run(
        ["make", "-n", "deploy-cloudrun", f"TFVARS_FILE={tfvars}"],
        cwd=_REPO_ROOT,
        env=clean_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertEqual(deploy_default.returncode, 0, msg=deploy_default.stderr)
    self.assertIn(
        "gcloud builds submit --config=cloudbuild.yaml --project=my-gcp-proj"
        " --service-account=projects/my-gcp-proj/serviceAccounts/"
        "custom-prefix-cloudbuild-sa@my-gcp-proj.iam.gserviceaccount.com"
        " --substitutions=_REGION=us-west1,_REPO_NAME=custom-prefix-runner,"
        f"_IMAGE_TAG={short_sha},_JOB_NAME=custom-prefix-runner,"
        "_CM_VERSION= .",
        deploy_default.stdout,
    )
    self.assertNotIn("custom-prefix-worker", deploy_default.stdout)

  def test_makefile_deploy_cloudrun_image_tag_override(self) -> None:
    tfvars = _temp_dir(self) / "terraform.tfvars"
    tfvars.write_text(
        'gcp_project_id = "my-gcp-proj"\n'
        'gcp_region = "us-west1"\n'
        'resource_prefix = "custom-prefix"\n',
        encoding="utf-8",
    )
    deploy_override = subprocess.run(
        [
            "make",
            "-n",
            "deploy-cloudrun",
            f"TFVARS_FILE={tfvars}",
            "IMAGE_TAG=custom-tag",
        ],
        cwd=_REPO_ROOT,
        env=_clean_make_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertEqual(deploy_override.returncode, 0, msg=deploy_override.stderr)
    self.assertIn(
        "_IMAGE_TAG=custom-tag,_JOB_NAME=custom-prefix-runner,_CM_VERSION= .",
        deploy_override.stdout,
    )

  def test_makefile_check_gcp_project_rejects_missing_region(self) -> None:
    missing_region = _temp_dir(self) / "missing_region.tfvars"
    missing_region.write_text('gcp_project_id = "my-gcp-proj"\n', "utf-8")
    failed_check = subprocess.run(
        ["make", "check-gcp-project", f"TFVARS_FILE={missing_region}"],
        cwd=_REPO_ROOT,
        env=_clean_make_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    self.assertNotEqual(failed_check.returncode, 0)
    self.assertIn("Error: GCP_REGION is not set", failed_check.stderr)

  def _cloudbuild_runner_step_script(self) -> str:
    """Returns Step 1's bash script with Cloud Build substitutions expanded."""
    cloudbuild_path = _REPO_ROOT / "cloudbuild.yaml"
    cb_cfg = yaml.safe_load(cloudbuild_path.read_text(encoding="utf-8"))
    build_steps = [
        step
        for step in cb_cfg["steps"]
        if step.get("id") == "build-and-push-runner-image"
    ]
    self.assertEqual(
        len(build_steps),
        1,
        "Expected single build-and-push-runner-image step in cloudbuild.yaml",
    )
    build_step = build_steps[0]
    self.assertEqual(
        build_step.get("env"),
        ["CM_VERSION_OVERRIDE=${_CM_VERSION}"],
    )
    return (
        build_step["args"][1]
        .replace("${_IMAGE_TAG}", "")
        .replace("${SHORT_SHA}", "abc1234")
        .replace("${_REGION}", "us-central1")
        .replace("${PROJECT_ID}", "my-proj")
        .replace("${_REPO_NAME}", "codemender-runner")
        .replace("$$", "$")
    )

  def _make_recording_tool_bin(self, *tools: str) -> tuple[Path, Path]:
    """Creates executable stub tools that record argv calls as JSON lines."""
    tmp_path = _temp_dir(self)
    bin_dir = tmp_path / "fake_bin"
    bin_dir.mkdir()
    tool_log = tmp_path / "tool_calls.jsonl"
    for tool in tools:
      stub = bin_dir / tool
      stub.write_text(
          f"#!{sys.executable}\n"
          "import json, os, sys\n"
          "log_path = os.environ['FAKE_TOOL_LOG']\n"
          "with open(log_path, 'a', encoding='utf-8') as f:\n"
          f"  f.write(json.dumps([{tool!r}, *sys.argv[1:]]) + '\\n')\n"
          "sys.exit(0)\n",
          encoding="utf-8",
      )
      stub.chmod(0o755)
    return bin_dir, tool_log

  @staticmethod
  def _read_recorded_calls(log_path: Path) -> list[list[str]]:
    """Reads recorded JSON-line argv lists from `log_path`."""
    if not log_path.is_file():
      return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

  def _run_make(
      self,
      *args: str,
      env: dict[str, str] | None = None,
      timeout: int = 30,
  ) -> subprocess.CompletedProcess[str]:
    """Runs `make` in the repository root with a clean override environment."""
    return subprocess.run(
        ["make", *args],
        cwd=_REPO_ROOT,
        env=_clean_make_env() if env is None else env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

  def _write_sample_tfvars(self) -> Path:
    """Writes a temporary tfvars file including an unused cm_version key."""
    tfvars = _temp_dir(self) / "terraform.tfvars"
    tfvars.write_text(
        'gcp_project_id = "my-gcp-proj"\n'
        'gcp_region = "us-west1"\n'
        'resource_prefix = "custom-prefix"\n'
        'cm_version = "0.99.0"\n',
        encoding="utf-8",
    )
    return tfvars

  def _run_cloudbuild_runner_step(
      self,
      script: str,
      bin_dir: Path,
      tool_log: Path,
      cm_ver: str,
      cwd: Path | None = None,
  ) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    """Executes Step 1's bash script with a stubbed `docker` binary."""
    tool_log.unlink(missing_ok=True)
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}"
    env["FAKE_TOOL_LOG"] = str(tool_log)
    env["CM_VERSION_OVERRIDE"] = cm_ver
    res = subprocess.run(
        ["bash", "-c", script],
        cwd=bin_dir.parent if cwd is None else cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return res, self._read_recorded_calls(tool_log)

  def test_cloudbuild_yaml_cm_version_accepts_valid_overrides(self) -> None:
    """cloudbuild.yaml forwards valid _CM_VERSION values to docker build."""
    script = self._cloudbuild_runner_step_script()
    bin_dir, tool_log = self._make_recording_tool_bin("docker")
    expected_repo = (
        "us-central1-docker.pkg.dev/my-proj/codemender-runner/codemender-runner"
    )
    for valid_ver in ("", "0.21.0", "0.22.0-rc.1", "v1_2.3"):
      with self.subTest(valid_cm_version=valid_ver):
        res, calls = self._run_cloudbuild_runner_step(
            script, bin_dir, tool_log, valid_ver
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            calls,
            [
                [
                    "docker",
                    "build",
                    "-f",
                    "docker/runner.Dockerfile",
                    "--build-arg",
                    f"CM_VERSION={valid_ver}",
                    "-t",
                    f"{expected_repo}:abc1234",
                    "-t",
                    f"{expected_repo}:latest",
                    ".",
                ],
                ["docker", "push", "--all-tags", expected_repo],
            ],
        )

  def test_cloudbuild_yaml_resolves_repo_root_and_toolkit_contexts(
      self,
  ) -> None:
    """cloudbuild.yaml builds from toolkit dir or repository root."""
    script = self._cloudbuild_runner_step_script()
    bin_dir, tool_log = self._make_recording_tool_bin("docker")
    repo = (
        "us-central1-docker.pkg.dev/my-proj/codemender-runner/codemender-runner"
    )
    cases = (
        ("toolkit_dir", "docker/runner.Dockerfile", "."),
        (
            "repo_root",
            "codemender/cicd/docker/runner.Dockerfile",
            "codemender/cicd",
        ),
    )
    for layout, dockerfile, context in cases:
      with self.subTest(layout=layout):
        workspace = _temp_dir(self)
        target = workspace / dockerfile
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("FROM scratch\n", encoding="utf-8")

        res, calls = self._run_cloudbuild_runner_step(
            script, bin_dir, tool_log, "", cwd=workspace
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        expected_build = [
            "docker", "build", "-f", dockerfile,
            "--build-arg", "CM_VERSION=",
            "-t", f"{repo}:abc1234", "-t", f"{repo}:latest", context,
        ]
        self.assertEqual(
            calls, [expected_build, ["docker", "push", "--all-tags", repo]]
        )

  def test_cloudbuild_yaml_cm_version_rejects_invalid_values(self) -> None:
    """cloudbuild.yaml fails closed before docker on unsafe _CM_VERSION."""
    script = self._cloudbuild_runner_step_script()
    bin_dir, tool_log = self._make_recording_tool_bin("docker")
    for invalid_ver in (
        "../0.22.0",
        " 0.22.0 ",
        "   ",
        "0.22.0,_JOB_NAME=other",
        "0.22.0;id",
        "$(id)",
        "0.22.0\n0.21.0",
    ):
      with self.subTest(invalid_cm_version=invalid_ver):
        res, calls = self._run_cloudbuild_runner_step(
            script, bin_dir, tool_log, invalid_ver
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("^[A-Za-z0-9._-]+$.", res.stderr)
        self.assertEqual(
            calls,
            [],
            f"Invalid _CM_VERSION {invalid_ver!r} must fail before docker",
        )

  def test_makefile_cm_version_defaults_ignore_tfvars(self) -> None:
    """Makefile defaults CM_VERSION to empty and ignores tfvars cm_version."""
    tfvars = self._write_sample_tfvars()
    res_deploy = self._run_make(
        "-n", "deploy-cloudrun", f"TFVARS_FILE={tfvars}"
    )
    self.assertEqual(res_deploy.returncode, 0, msg=res_deploy.stderr)
    self.assertIn("_CM_VERSION= .", res_deploy.stdout)
    self.assertNotIn("0.99.0", res_deploy.stdout)

    for target, expected_tag in (
        ("build-runner", "codemender-runner:local"),
        ("build-cloudrun", "codemender-cloudrun:local"),
    ):
      with self.subTest(default_target=target):
        res_build = self._run_make("-n", target, f"TFVARS_FILE={tfvars}")
        self.assertEqual(res_build.returncode, 0, msg=res_build.stderr)
        self.assertEqual(
            res_build.stdout.strip(),
            f"docker build -f docker/runner.Dockerfile -t {expected_tag} .",
        )

  def test_makefile_cm_version_accepts_valid_overrides(self) -> None:
    """Real make targets accept valid CM_VERSION overrides and invoke stubs."""
    tfvars = self._write_sample_tfvars()
    bin_dir, tool_log = self._make_recording_tool_bin("docker", "gcloud")
    exec_env = _clean_make_env()
    exec_env["PATH"] = f"{bin_dir}:{exec_env.get('PATH', '/usr/bin:/bin')}"
    exec_env["FAKE_TOOL_LOG"] = str(tool_log)

    for target, expected_tag in (
        ("build-runner", "codemender-runner:local"),
        ("build-cloudrun", "codemender-cloudrun:local"),
    ):
      with self.subTest(cli_target=target):
        tool_log.unlink(missing_ok=True)
        res = self._run_make(
            target,
            f"TFVARS_FILE={tfvars}",
            "CM_VERSION=0.21.0",
            env=exec_env,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            self._read_recorded_calls(tool_log),
            [[
                "docker",
                "build",
                "-f",
                "docker/runner.Dockerfile",
                "--build-arg",
                "CM_VERSION=0.21.0",
                "-t",
                expected_tag,
                ".",
            ]],
        )

    for label, extra_args, env_override, expected_ver in (
        ("cli", ("CM_VERSION=0.21.0",), {}, "0.21.0"),
        ("env", (), {"CM_VERSION": "0.20.0"}, "0.20.0"),
    ):
      with self.subTest(deploy_source=label):
        tool_log.unlink(missing_ok=True)
        res = self._run_make(
            "deploy-cloudrun",
            f"TFVARS_FILE={tfvars}",
            "IMAGE_TAG=test-tag",
            *extra_args,
            env=dict(exec_env, **env_override),
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            self._read_recorded_calls(tool_log),
            [[
                "gcloud",
                "builds",
                "submit",
                "--config=cloudbuild.yaml",
                "--project=my-gcp-proj",
                "--service-account=projects/my-gcp-proj/serviceAccounts/"
                "custom-prefix-cloudbuild-sa@my-gcp-proj.iam.gserviceaccount.com",
                "--substitutions=_REGION=us-west1,"
                "_REPO_NAME=custom-prefix-runner,_IMAGE_TAG=test-tag,"
                f"_JOB_NAME=custom-prefix-runner,_CM_VERSION={expected_ver}",
                ".",
            ]],
        )

  def test_makefile_cm_version_rejects_invalid_values(self) -> None:
    """Makefile fails closed before invoking docker/gcloud on bad CM_VERSION."""
    tfvars = self._write_sample_tfvars()
    bin_dir, tool_log = self._make_recording_tool_bin("docker", "gcloud")
    exec_env = _clean_make_env()
    exec_env["PATH"] = f"{bin_dir}:{exec_env.get('PATH', '/usr/bin:/bin')}"
    exec_env["FAKE_TOOL_LOG"] = str(tool_log)

    for target in ("build-runner", "build-cloudrun", "deploy-cloudrun"):
      for bad_ver in (
          "0.22.0,_JOB_NAME=other",
          "../0.22.0",
          " 0.22.0 ",
          "0.22.0 1",
          "0.22.0;echo pwned",
          "$(id)",
          "0.22.0$rc",
          "$(shell echo pwned)",
      ):
        with self.subTest(target=target, invalid_cm_version=bad_ver):
          tool_log.unlink(missing_ok=True)
          res = self._run_make(
              target,
              f"TFVARS_FILE={tfvars}",
              f"CM_VERSION={bad_ver}",
              env=exec_env,
              timeout=15,
          )
          self.assertNotEqual(res.returncode, 0)
          self.assertIn("^[A-Za-z0-9._-]+$.", res.stderr)
          self.assertEqual(self._read_recorded_calls(tool_log), [])

      with self.subTest(target=target, invalid_env_cm_version="   "):
        tool_log.unlink(missing_ok=True)
        res = self._run_make(
            target,
            f"TFVARS_FILE={tfvars}",
            env=dict(exec_env, CM_VERSION="   "),
            timeout=15,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("^[A-Za-z0-9._-]+$.", res.stderr)
        self.assertEqual(self._read_recorded_calls(tool_log), [])


if __name__ == "__main__":
  unittest.main()
