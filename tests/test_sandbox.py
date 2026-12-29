"""Unit tests for Sandbox MCP URL validation, Lizard static analysis, tests, coverage & patches."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import Settings
from app.schemas import PatchFile, RepoToolArgs
from app.services.static_analyzer import analyze_repository
from app.services.test_runner import apply_patch_and_run_tests, run_tests_in_repository


def test_repo_url_and_patch_path_validation() -> None:
    valid = RepoToolArgs(repo_url="https://github.com/octocat/Hello-World.git", branch="main")
    assert valid.repo_url == "https://github.com/octocat/Hello-World"

    with pytest.raises(ValueError, match="Invalid GitHub repository URL"):
        RepoToolArgs(repo_url="http://evil.local/foo/bar")

    with pytest.raises(ValueError, match="Invalid git branch"):
        RepoToolArgs(repo_url="https://github.com/octocat/Hello-World", branch="--upload-pack=sh")

    for bad_path in ("../escape.py", ".github/workflows/ci.yml", ".env", "keys/id.pem"):
        with pytest.raises(ValueError):
            PatchFile(path=bad_path, content="x")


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
    if result["ruff"]["status"] == "completed":
        assert result["ruff"]["findings_count"] >= 1


def test_apply_patch_fixes_failing_test_and_improves_coverage(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    tests_dir = tmp_path / "tests"
    src_dir.mkdir()
    tests_dir.mkdir()
    (src_dir / "__init__.py").write_text("", encoding="utf-8")
    (src_dir / "math_ops.py").write_text(
        "def discount(price, pct):\n    return price * (1 + pct / 100.0)\n\n"
        "def divide(a, b):\n    if b == 0:\n        raise ValueError('zero')\n    return a / b\n",
        encoding="utf-8",
    )
    (tests_dir / "test_math.py").write_text(
        "from src.math_ops import discount\n\ndef test_discount():\n    assert discount(100, 20) == 80\n",
        encoding="utf-8",
    )

    # Baseline fails
    baseline = run_tests_in_repository(tmp_path, Settings(), with_coverage=True)
    assert baseline["status"] == "failed"

    # Overlay fix + new test for divide()
    patched = apply_patch_and_run_tests(
        tmp_path,
        [
            PatchFile(
                path="src/math_ops.py",
                content=(
                    "def discount(price, pct):\n    return price * (1 - pct / 100.0)\n\n"
                    "def divide(a, b):\n    if b == 0:\n        raise ValueError('zero')\n    return a / b\n"
                ),
            ),
            PatchFile(
                path="tests/test_math.py",
                content=(
                    "import pytest\nfrom src.math_ops import discount, divide\n\n"
                    "def test_discount():\n    assert discount(100, 20) == 80\n\n"
                    "def test_divide():\n    assert divide(10, 2) == 5\n"
                    "    with pytest.raises(ValueError):\n        divide(10, 0)\n"
                ),
            ),
        ],
        Settings(),
        with_coverage=True,
    )
    assert patched["status"] == "passed"
    assert patched["exit_code"] == 0
    assert patched["applied_files"] == ["src/math_ops.py", "tests/test_math.py"]
    if "coverage" in patched:
        assert patched["coverage"]["percent_covered"] == 100.0


def test_no_tests_detected_returns_clean_status(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    result = run_tests_in_repository(tmp_path, Settings())
    assert result["status"] == "no_tests_found"
