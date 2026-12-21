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

# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0008
"""`cm-runner fix` -- patch one finding and print the patch.

`main` has already checked that `cm` runs. `fix` then runs these steps in
order and stops at the first failure:

  1. Check the command line, then read the finding: a file, or stdin with
     `--finding -`. It must be a SARIF document holding exactly one result.
  2. Check the repository. It must be a Git working tree with no uncommitted
     work other than the files `cm` itself writes. `cm fix` starts with
     `git checkout HEAD -- . && git clean -fd`, which would otherwise throw
     that work away without warning.
  3. Import the finding into `cm`'s database and find the ID `cm` gave it.
  4. Run `cm fix` on that ID. This usually takes 10 minutes or more.
  5. Confirm the finding's status is `FIXED`. `cm fix` exits 0 whether or not
     it produced a patch.
  6. Collect the patch with Git, write it to `--out` if given, then write it
     to stdout.

stdout carries the patch as a unified diff, byte for byte as `git diff` wrote
it, and nothing else, so `cm-runner fix ... > fix.diff && git apply fix.diff`
works. On exit 2 or 3 nothing is written to stdout. The patch is left applied
in the repository and is not committed.

`cm` runs through `CmAdapter` with the runner's own environment (ADR-0003).
Git runs through `codemender.vcs.git`.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import logging
import os
from pathlib import Path
import sys
import tempfile
from typing import Optional, TextIO

from codemender import sarif
from codemender import timeouts
from codemender.cm import CmAdapter
from codemender.cm import Finding
from codemender.cm import classify_cm_result
from codemender.log_format import format_source_error
from codemender.runner import DispatchResult
from codemender.runner import exit_codes
from codemender.runner.events import EventEmitter
from codemender.vcs import git

logger = logging.getLogger(__name__)

# Files `cm` writes into the repository it works on. They are not the caller's
# work, so they don't block a run, and they are never part of the patch.
_CM_OWN_PATHS = (".cm_project", ".exploit")

# The status `cm report --format json` shows once `cm fix` has patched a finding.
_FIXED = "FIXED"

# Name of the `--out` diff file when the finding came from stdin.
_STDIN_DIFF_NAME = "finding"


@dataclasses.dataclass(frozen=True)
class FixConfig:
  """Everything `fix` takes from the command line.

  Attributes:
    finding: The finding file, as an absolute path, or None to read the
      finding from stdin (`--finding -`).
    repo: The repository to fix, as an absolute path.
    out: Folder to write the diff file into, or None for no file.
  """

  finding: Optional[Path]
  repo: Path
  out: Optional[Path] = None

  def __post_init__(self) -> None:
    if self.finding is None or str(self.finding) == "-":
      object.__setattr__(self, "finding", None)
    else:
      object.__setattr__(
          self, "finding", Path(self.finding).expanduser().resolve()
      )
    object.__setattr__(self, "repo", Path(self.repo).expanduser().resolve())
    if self.out is not None:
      object.__setattr__(self, "out", Path(self.out).expanduser().resolve())

  def _validate_with_result(self) -> DispatchResult:
    """Checks CLI inputs before running Git or `cm`, returning `DispatchResult`."""
    if not self.repo.is_dir():
      logger.error("--repo %s is not a directory.", self.repo)
      return DispatchResult(
          exit_codes.USAGE,
          format_source_error("runner", "--repo is not a directory"),
      )
    if self.finding is not None and not (
        self.finding.is_file() and os.access(self.finding, os.R_OK)
    ):
      logger.error("--finding %s is not a readable file.", self.finding)
      return DispatchResult(
          exit_codes.USAGE,
          format_source_error("runner", "--finding is not a readable file"),
      )
    if self.out is not None and self.out.exists() and not self.out.is_dir():
      logger.error("--out %s exists and is not a directory.", self.out)
      return DispatchResult(
          exit_codes.USAGE,
          format_source_error("runner", "--out exists and is not a directory"),
      )
    return DispatchResult(exit_codes.OK, None)

  def validate(self) -> int:
    """Checks the command-line input before anything is run.

    Returns:
      `exit_codes.OK`, or `exit_codes.USAGE` (with the reason logged) when
      `repo` is not a directory, `finding` is not a readable file, or `out`
      is an existing file.
    """
    return self._validate_with_result().exit_code

  @property
  def diff_file_name(self) -> str:
    """Name of the `--out` diff file: the finding file's name, as `.diff`."""
    stem = self.finding.stem if self.finding is not None else _STDIN_DIFF_NAME
    return f"{stem}.diff"


def config_from_args(args: argparse.Namespace) -> FixConfig:
  """Builds a FixConfig from the parsed command line."""
  return FixConfig(finding=args.finding, repo=args.repo, out=args.out)


# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0008
def run_with_result(
    cfg: FixConfig,
    adapter: CmAdapter,
    emitter: EventEmitter,
) -> DispatchResult:
  """Fixes one finding, writes the patch to stdout, and returns `DispatchResult`.

  Args:
    cfg: What to fix.
    adapter: The cm found and checked by `main`.
    emitter: Holds the real stdout, which receives the patch.

  Returns:
    `DispatchResult(exit_codes.OK, None)` on success;
    `DispatchResult(exit_codes.FAILED, None)` ONLY for a genuine clean no-fix
    (`cm fix` exited 0 and `cm report --format json` confirms the finding exists
    with status != `FIXED`); and a `DispatchResult` with a runner-authored,
    source-prefixed error summary for every other usage or execution failure.
  """
  validation = cfg._validate_with_result()  # pylint: disable=protected-access
  if validation.exit_code != exit_codes.OK:
    return validation
  finding_text, read_err = _read_finding(cfg)
  if finding_text is None:
    return DispatchResult(
        exit_codes.USAGE,
        read_err or format_source_error("runner", "invalid finding input"),
    )

  repo_err = _check_repository(cfg.repo)
  if repo_err is not None:
    return DispatchResult(exit_codes.FAILED, repo_err)
  finding, import_err = _import(cfg, finding_text, adapter)
  if finding is None:
    return DispatchResult(
        exit_codes.FAILED,
        import_err or format_source_error("cm", "failed to import finding"),
    )
  fix_err = _run_fix(cfg.repo, finding.finding_id, adapter)
  if fix_err is not None:
    return DispatchResult(exit_codes.FAILED, fix_err)
  is_fixed, confirm_err = _confirm_fixed(
      finding.finding_id, adapter, repo=cfg.repo
  )
  if not is_fixed:
    return DispatchResult(exit_codes.FAILED, confirm_err)
  patch, patch_err = _collect_patch(cfg.repo)
  if patch is None:
    return DispatchResult(
        exit_codes.FAILED,
        patch_err or format_source_error("runner", "failed to collect patch"),
    )
  if cfg.out is not None:
    write_err = _write_diff_file(cfg, patch)
    if write_err is not None:
      return DispatchResult(exit_codes.FAILED, write_err)

  _write_patch(emitter.stream, patch)
  logger.info(
      "Fixed finding %s; wrote a %d-byte patch.",
      finding.finding_id,
      len(patch),
  )
  return DispatchResult(exit_codes.OK, None)


# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0008
def run(
    cfg: FixConfig,
    adapter: CmAdapter,
    emitter: EventEmitter,
) -> int:
  """Fixes one finding and writes the patch to stdout.

  Args:
    cfg: What to fix.
    adapter: The cm found and checked by `main`.
    emitter: Holds the real stdout, which receives the patch.

  Returns:
    `exit_codes.OK` when the finding was fixed and the patch written,
    `exit_codes.USAGE` for a bad command line or finding, and
    `exit_codes.FAILED` for anything else.
  """
  return run_with_result(cfg, adapter, emitter).exit_code


def _read_finding(
    cfg: FixConfig, command: str = "fix"
) -> tuple[Optional[str], Optional[str]]:
  """Reads the finding and checks that it is SARIF holding exactly one result.

  A file with several results is rejected rather than fixed in part, so one
  run always means one finding and one patch.

  Returns:
    `(text, None)` on success, or `(None, error)` with the detail logged.
  """
  source = "stdin" if cfg.finding is None else str(cfg.finding)
  try:
    if cfg.finding is not None:
      text = cfg.finding.read_text(encoding="utf-8")
    elif sys.stdin is not None:
      text = sys.stdin.read()
    else:
      text = ""
  except (OSError, UnicodeDecodeError) as exc:
    logger.error("Could not read the finding from %s: %s", source, exc)
    return None, format_source_error("runner", "failed to read finding input")

  try:
    doc = sarif.SarifDocument.from_json(text)
  except sarif.SarifJsonError as exc:
    logger.error("The finding from %s is not valid JSON: %s", source, exc)
    return None, format_source_error(
        "runner", "finding input is not valid JSON"
    )
  except sarif.SarifSchemaError as exc:
    logger.error("The finding from %s is not a SARIF document: %s", source, exc)
    return None, format_source_error(
        "runner", "finding input is not a valid SARIF document"
    )

  count = doc.result_count
  if count != 1:
    logger.error(
        "The finding from %s holds %d results; %s takes exactly one. Split a"
        " find-diff report into one file per finding first (see"
        " packages/codemender/README.md).",
        source,
        count,
        command,
    )
    return None, format_source_error(
        "runner",
        f"finding input holds {count} result(s); {command} requires exactly 1",
    )
  return text, None


def _check_repository(repo: Path, command: str = "fix") -> Optional[str]:
  """Checks that `repo` is a Git working tree with no uncommitted work.

  Returns:
    `None` when clean, or a source-prefixed error summary on failure.
  """
  if not git.is_git_repository(repo.as_posix()):
    logger.error("--repo %s is not inside a Git working tree.", repo)
    return format_source_error(
        "runner", "--repo is not inside a Git working tree"
    )
  uncommitted = git.list_uncommitted_paths(repo.as_posix(), exclude=_CM_OWN_PATHS)
  if uncommitted is None:
    logger.error("Could not check %s for uncommitted work.", repo)
    return format_source_error(
        "runner", "failed to check repository for uncommitted work"
    )
  if uncommitted:
    logger.error(
        "--repo %s has uncommitted work. 'cm %s' would discard it, because it"
        " starts with 'git checkout HEAD -- . && git clean -fd'. Commit or"
        " stash these files first:\n  %s",
        repo,
        command,
        "\n  ".join(uncommitted),
    )
    return format_source_error("runner", "--repo has uncommitted work")
  return None


def _import(
    cfg: FixConfig, finding_text: str, adapter: CmAdapter
) -> tuple[Optional[Finding], Optional[str]]:
  """Imports the finding into `cm` and returns `(finding, error)`."""
  if cfg.finding is not None:
    return adapter.import_finding_with_error(
        cfg.finding.as_posix(),
        cfg.repo.as_posix(),
        timeout_sec=timeouts.CM_REPORT_TIMEOUT_SEC,
    )

  # `cm report import` only reads files, so a finding from stdin goes into a
  # temporary file first. It must sit outside the repository, or it would end
  # up in the patch.
  try:
    handle, path = tempfile.mkstemp(
        prefix="cm-runner-finding-", suffix=".sarif"
    )
  except OSError as exc:
    logger.error("Could not create a temporary file for the finding: %s", exc)
    return None, format_source_error(
        "runner", "failed to create temporary finding file"
    )
  try:
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
      stream.write(finding_text)
    if Path(path).resolve().is_relative_to(cfg.repo):
      logger.error(
          "The temporary folder %s is inside --repo %s. Set TMPDIR to a folder"
          " outside the repository.",
          Path(path).parent,
          cfg.repo,
      )
      return None, format_source_error(
          "runner",
          "temporary directory is inside --repo; set TMPDIR outside the"
          " repository",
      )
    return adapter.import_finding_with_error(
        path, cfg.repo.as_posix(), timeout_sec=timeouts.CM_REPORT_TIMEOUT_SEC
    )
  except OSError as exc:
    logger.error("Could not write the finding to %s: %s", path, exc)
    return None, format_source_error(
        "runner", "failed to write temporary finding file"
    )
  finally:
    with contextlib.suppress(OSError):
      os.unlink(path)


# Governing: docs/openspec/specs/tech/components/timeouts/spec.md#req-0001
def _run_fix(
    repo: Path, finding_id: str, adapter: CmAdapter
) -> Optional[str]:
  """Runs `cm fix` once on `finding_id`. Retrying is left to the caller.

  Returns:
    `None` when `cm fix` exited 0, or a source-prefixed error summary.
  """
  logger.info(
      "Running 'cm fix' on finding %s. This usually takes 10 minutes or more;"
      " cm's output is logged when it finishes.",
      finding_id,
  )
  # `--bypass-warning` accepts `cm`'s responsibility warning on the caller's
  # behalf, as the existing pipeline does. There is no terminal to ask in CI.
  result = adapter.run(
      ["fix", "-y", "--bypass-warning", finding_id],
      cwd=repo.as_posix(),
      timeout_sec=timeouts.FIX_TIMEOUT_SEC,
  )
  logger.info("cm fix stdout:\n%s", result.stdout.rstrip())
  logger.info("cm fix stderr:\n%s", result.stderr.rstrip())
  if not result.ok:
    logger.error(
        "'cm fix %s' failed (exit %s, error %s).",
        finding_id,
        result.exit_code,
        result.error,
    )
    return classify_cm_result(result, "cm fix")
  return None


def _confirm_fixed(
    finding_id: str, adapter: CmAdapter, *, repo: Optional[Path] = None
) -> tuple[bool, Optional[str]]:
  """Checks whether `cm` marked the finding `FIXED`.

  Returns:
    `(True, None)` when the finding is `FIXED`;
    `(False, None)` ONLY when `cm` reported the finding exists with a status
    other than `FIXED` (genuine clean no-fix);
    `(False, error)` when reading the finding status failed or the finding is
    missing from `cm`'s database.
  """
  finding, err = adapter.get_finding_with_error(
      finding_id,
      timeout_sec=timeouts.CM_REPORT_TIMEOUT_SEC,
      cwd=repo.as_posix() if repo is not None else None,
  )
  if finding is None:
    return False, err or format_source_error(
        "cm", "failed to read finding status from cm"
    )
  if not finding.is_fixed:
    logger.error(
        "cm fix finished, but finding %s is %s, not %s. No patch was produced.",
        finding_id,
        finding.status or "without a status",
        _FIXED,
    )
    return False, None
  return True, None


def _collect_patch(repo: Path) -> tuple[Optional[bytes], Optional[str]]:
  """Returns `(patch_bytes, None)` or `(None, error)` for the working tree."""
  patch = git.diff_working_tree(repo.as_posix(), exclude=_CM_OWN_PATHS)
  if patch is None:
    logger.error("Could not collect the patch from %s with git.", repo)
    return None, format_source_error(
        "runner", "failed to collect patch with git diff"
    )
  if not patch.strip():
    logger.error(
        "cm marked the finding %s, but the working tree has no changes.", _FIXED
    )
    return None, format_source_error(
        "cm", "cm marked finding FIXED but produced an empty diff"
    )
  return patch, None


def _write_diff_file(cfg: FixConfig, patch: bytes) -> Optional[str]:
  """Writes the patch to `--out`, before anything goes to stdout."""
  assert cfg.out is not None
  target = cfg.out / cfg.diff_file_name
  try:
    cfg.out.mkdir(parents=True, exist_ok=True)
    target.write_bytes(patch)
  except OSError as exc:
    logger.error("Could not write the patch to %s: %s", target, exc)
    return format_source_error("runner", "failed to write patch file to --out")
  logger.info("Wrote the patch to %s.", target)
  return None


def _write_patch(stream: TextIO, patch: bytes) -> None:
  """Writes the patch to `stream` byte for byte.

  Writing to the stream's underlying binary buffer keeps Windows line endings
  and bytes that are not valid UTF-8 exactly as Git wrote them. A stream with
  no buffer, such as a test's `StringIO`, gets the decoded text instead.
  """
  stream.flush()
  buffer = getattr(stream, "buffer", None)
  if buffer is not None:
    buffer.write(patch)
    buffer.flush()
  else:
    stream.write(patch.decode("utf-8", errors="replace"))
    stream.flush()
