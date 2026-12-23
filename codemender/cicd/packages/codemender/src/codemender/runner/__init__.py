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

# Governing: docs/openspec/specs/tech/components/fix/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0007
"""cm-runner: the command-line interface of the CodeMender sandbox runner.

Wraps the native `cm` binary with pre-flight checks (`init`) and structured
NDJSON event emission on `stdout` (ADR-0002).
"""

from __future__ import annotations

import dataclasses

__version__ = "0.1.0"


@dataclasses.dataclass(frozen=True)
class DispatchResult:
  """Structured outcome returned by `cm-runner` commands and dispatch.

  Attributes:
    exit_code: Process exit code from `codemender.runner.exit_codes`.
    error: Runner-authored, single-line, source-prefixed error summary on
      failure, or `None` on success or clean `fix` no-fix.
  """

  exit_code: int
  error: str | None = None


def __getattr__(name: str) -> object:
  """Lazily re-exports dispatch helpers without eager `__main__` import."""
  if name in ("dispatch", "dispatch_with_result"):
    # Imported lazily so `python -m codemender.runner` does not emit a
    # runpy RuntimeWarning for pre-importing `__main__`.
    # pylint: disable-next=import-outside-toplevel
    from codemender.runner import __main__ as _cli_main

    return getattr(_cli_main, name)
  raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
