"""Unit tests for Sandbox MCP URL validation, Lizard static analysis, and Python test execution."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import Settings
from app.schemas import RepoToolArgs
from app.services.static_analyzer import analyze_repository
from app.services.test_runner import run_tests_in_repository


def test_repo_url_validation() -> None:
    valid = RepoToolArgs(repo_url="https://github.com/octocat/Hello-World.git", branch="main")
    assert valid.repo_url == "https://github.com/octocat/Hello-World"

    with pytest.raises(ValueError, match="Invalid GitHub repository URL"):
        RepoToolArgs(repo_url="http://evil.local/foo/bar")

    with pytest.raises(ValueError, match="Invalid git branch"):
        RepoToolArgs(repo_url="https://github.com/octocat/Hello-World", branch="--upload-pack=sh")


def test_static_analysis_computes_complexity_and_ruff(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import os\n\ndef branchy(x):\n    if x == 1:\n        return 1\n    elif x == 2:\n        return 2\n    return 0\n",
        encoding="utf-8",
    )

    result = analyze_repository(tmp_path, Settings(semgrep_enabled=False))
    assert result["complexity"]["files_analyzed"] == 1
    assert result["complexity"]["total_functions"] == 1
    assert result["complexity"]["max_ccn"] >= 3
    # Unused `import os` should be caught by ruff when installed
    if result["ruff"]["status"] == "completed":
        assert result["ruff"]["findings_count"] >= 1


def test_python_test_runner_executes_pytest_suite(tmp_path: Path) -> None:
    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (tmp_path / "test_calc.py").write_text(
        "from calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )

    result = run_tests_in_repository(tmp_path, Settings())
    assert result["detected_stack"] == "python"
    assert result["status"] == "passed"
    assert result["exit_code"] == 0


def test_no_tests_detected_returns_clean_status(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    result = run_tests_in_repository(tmp_path, Settings())
    assert result["status"] == "no_tests_found"
