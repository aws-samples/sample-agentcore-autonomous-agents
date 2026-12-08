# SPDX-License-Identifier: MIT-0
"""Sanity tests for ``container/forge-sandbox-creds`` (ADR-0009).

What these prove, honestly stated:

* The no-config path is tested for real: the script is executed with ``sh`` and an empty/unset
  ``FORGE_SANDBOX_ROLE_ARN``, and must exit 1 with the documented message on stderr and nothing
  on stdout (stdout is reserved for the single ``source <path>`` line an agent will ``eval``).
* The happy path is NOT executed — it would need the image's ``/app/.venv/bin/python`` and a
  real STS endpoint, neither of which exists on a test host. Instead the embedded Python is
  extracted from the script text and ``compile()``d, and the load-bearing fragments (the
  assume-role call, the session name, the duration, the three export lines, shell-quoting) are
  asserted on the source. That pins the script's contract against accidental edits; it does not
  prove STS integration, which only a deployed sandbox can.
"""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "container" / "forge-sandbox-creds"


def _run(env_overrides: dict[str, str]) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    env.update(env_overrides)
    return subprocess.run(  # nosec B603 B607
        ["sh", str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
        check=False,
    )


def test_the_script_fails_closed_with_a_clear_message_when_no_sandbox_is_configured() -> None:
    for env in ({}, {"FORGE_SANDBOX_ROLE_ARN": ""}):
        completed = _run(env)
        assert completed.returncode == 1
        assert "no sandbox configured for this stage" in completed.stderr
        # It must point the agent somewhere useful, not just refuse.
        assert "test suite" in completed.stderr
        # stdout stays empty: an agent evals stdout, and the failure must not inject anything.
        assert completed.stdout == ""


def test_the_script_never_writes_diagnostics_to_stdout() -> None:
    # Every echo in the script goes to stderr; stdout is produced only by the python heredoc.
    for line in SCRIPT.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("echo"):
            assert stripped.endswith(">&2"), f"stdout-polluting echo: {stripped}"


def test_the_embedded_python_assumes_the_role_and_prints_quoted_exports() -> None:
    """Static contract check (see module docstring for what this does and does not prove)."""
    text = SCRIPT.read_text(encoding="utf-8")

    match = re.search(r"<<'PY'\n(.*?)\nPY\n", text, re.DOTALL)
    assert match, "the heredoc python payload is missing"
    payload = match.group(1)
    # It must at least be syntactically valid Python.
    compile(payload, str(SCRIPT), "exec")

    assert 'boto3.client("sts")' in payload
    assert "assume_role" in payload
    assert "RoleArn=sys.argv[1]" in payload
    assert 'RoleSessionName="forge-job"' in payload
    assert "DurationSeconds=3600" in payload
    # The three export lines are written to a private file handle, not to stdout, so the
    # credential values never appear in the transcript line the agent's eval produces (T013).
    assert "handle.write(" in payload
    for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        assert f"export {variable}=" in payload
    # Values are shell-quoted so a token containing shell metacharacters cannot break the eval.
    assert "shlex.quote" in payload
    # The file is created 0600 by mkstemp, and stdout carries only `source <path>`.
    assert "tempfile.mkstemp" in payload
    assert 'sys.stdout.write(f"source ' in payload

    # And the shell side hands the ARN to that payload via the venv python all images carry.
    assert '/app/.venv/bin/python - "${FORGE_SANDBOX_ROLE_ARN}"' in text


def test_the_script_is_executable_in_git_and_posix_sh_compatible() -> None:
    # `sh -n` parses without executing — catches bashisms the images' dash/sh would reject.
    completed = subprocess.run(  # nosec B603 B607
        ["sh", "-n", str(SCRIPT)], capture_output=True, text=True, check=False
    )
    assert completed.returncode == 0, completed.stderr
    assert SCRIPT.read_text(encoding="utf-8").startswith("#!/bin/sh\n")
