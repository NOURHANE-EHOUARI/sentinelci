"""The nightly replay's "Find the previous corpus" step (B4, SPEC section 6.5).

The corpus artifact is kept 14 days. When the last successful night was older, every night failed at the
download, before it recorded a corpus of its own, so the job could never turn green again (from 25 November).
The step now runs the download only when the last successful night's corpus is still there, says so when it
has expired, and fails on an API error. These tests run the step's own script against a stub `gh`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "replay-nightly.yml"
LAST = '{"workflow_runs":[{"id":42467327577,"created_at":"2026-11-08T09:28:31Z"}]}'

# A stub of `gh api URL --jq FILTER`: the answer for each URL comes from the environment, and "fail" exits 1.
STUB = """#!/usr/bin/env bash
url=$2; filter=$4
case "$url" in
  *workflows/replay-nightly.yml/runs*) answer=$STUB_RUNS ;;
  *artifacts*) answer=$STUB_ARTIFACTS ;;
  *) exit 2 ;;
esac
[ "$answer" = fail ] && exit 1
printf '%s' "$answer" | jq -r "$filter"
"""

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not (shutil.which("bash") and shutil.which("jq")),
    reason="the step is a bash script run with jq, as on the ubuntu runner",
)


def _script() -> str:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    (step,) = [s for s in workflow["jobs"]["replay"]["steps"] if s.get("name") == "Find the previous corpus"]
    return str(step["run"])


def _run(tmp_path: Path, runs: str, artifacts: str) -> tuple[int, str, str, str]:
    stub = tmp_path / "bin" / "gh"
    stub.parent.mkdir()
    stub.write_text(STUB, encoding="utf-8")
    stub.chmod(0o755)
    output, summary = tmp_path / "output", tmp_path / "summary"
    output.touch()
    summary.touch()
    env = {
        **os.environ,
        "PATH": f"{stub.parent}{os.pathsep}{os.environ['PATH']}",
        "REPO": "owner/repo",
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
        "STUB_RUNS": runs,
        "STUB_ARTIFACTS": artifacts,
    }
    # As the workflow's default shell runs it: bash -e.
    done = subprocess.run(
        ["bash", "-e", "-c", _script()],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return (
        done.returncode,
        output.read_text(encoding="utf-8"),
        summary.read_text(encoding="utf-8"),
        done.stdout,
    )


def test_an_available_corpus_is_downloaded(tmp_path: Path) -> None:
    code, output, summary, stdout = _run(tmp_path, LAST, '{"artifacts":[{"expired":false}]}')
    assert code == 0
    assert output == "run_id=42467327577\n"
    assert summary == ""
    assert "::warning" not in stdout


@pytest.mark.parametrize("artifacts", ['{"artifacts":[{"expired":true}]}', '{"artifacts":[]}'])
def test_an_expired_corpus_is_said_and_the_night_goes_on(tmp_path: Path, artifacts: str) -> None:
    code, output, summary, stdout = _run(tmp_path, LAST, artifacts)
    assert code == 0
    assert output == "run_id=\n"  # the download and the previous night's replay are skipped
    assert "run 42467327577, 2026-11-08T09:28:31Z" in summary
    assert "no previous night's decision is replayed tonight" in summary
    assert "::warning title=No previous corpus::" in stdout


def test_no_successful_night_yet(tmp_path: Path) -> None:
    code, output, summary, _ = _run(tmp_path, '{"workflow_runs":[]}', "unused")
    assert code == 0
    assert output == "run_id=\n"
    assert "No successful nightly yet" in summary


@pytest.mark.parametrize(("runs", "artifacts"), [("fail", "unused"), (LAST, "fail")])
def test_an_api_error_fails_the_night(tmp_path: Path, runs: str, artifacts: str) -> None:
    code, output, _, _ = _run(tmp_path, runs, artifacts)
    assert code != 0
    assert "run_id=" not in output
