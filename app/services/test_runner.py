"""Auto-detecting, sandboxed multi-language repository test runner with coverage & patch verification."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from app.config import Settings
from app.schemas import PatchFile
from app.services.git_clone import sanitized_env

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
_PYTEST_SUMMARY_RE = re.compile(
    r"(?:(?P<failed>\d+)\s+failed)?[,\s]*(?:(?P<passed>\d+)\s+passed)?[,\s]*(?:(?P<errors>\d+)\s+error)?"
)


def apply_patch_and_run_tests(
    repo_dir: Path,
    patch_files: list[PatchFile],
    settings: Settings,
    *,
    with_coverage: bool = True,
) -> dict[str, Any]:
    """
    Overlay proposed test files and/or bug-fix files onto the ephemeral cloned repo,
    then run the test suite (with coverage when supported) to verify everything passes.
    """
    repo_root = repo_dir.resolve()
    applied_paths: list[str] = []

    for pf in patch_files:
        target = (repo_root / pf.path).resolve()
        if not target.is_relative_to(repo_root):
            raise ValueError(f"Patch path escapes repository root: '{pf.path}'")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(pf.content, encoding="utf-8")
        applied_paths.append(pf.path)

    test_result = run_tests_in_repository(repo_dir, settings, with_coverage=with_coverage)
    return {
        "applied_files": applied_paths,
        **test_result,
    }


def run_tests_in_repository(
    repo_dir: Path,
    settings: Settings,
    *,
    with_coverage: bool = True,
) -> dict[str, Any]:
    """Detect the repository's primary test stack and run its test suite safely."""
    env = sanitized_env(str(repo_dir.parent))

    if _is_python_repo_with_tests(repo_dir):
        return _run_python_tests(repo_dir, env, settings, with_coverage=with_coverage)

    if _is_node_repo_with_tests(repo_dir):
        return _run_node_tests(repo_dir, env, settings)

    if (repo_dir / "go.mod").exists():
        return _run_go_tests(repo_dir, env, settings)

    if _is_cpp_repo_with_tests(repo_dir):
        return _run_cpp_tests(repo_dir, env, settings)

    if (repo_dir / "pom.xml").exists() or (repo_dir / "build.gradle").exists():
        return {
            "status": "runtime_unavailable",
            "detected_stack": "java",
            "message": "Detected Java test project (Maven/Gradle), which is not installed in this slim sandbox.",
        }

    if (repo_dir / "Cargo.toml").exists():
        return {
            "status": "runtime_unavailable",
            "detected_stack": "rust",
            "message": "Detected Rust project (Cargo.toml), which is not installed in this slim sandbox.",
        }

    return {
        "status": "no_tests_found",
        "detected_stack": _guess_primary_stack(repo_dir),
        "message": "No automated test suite was detected in this repository.",
    }


def _truncate(text: str, limit: int) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return "... [output truncated] ...\n" + cleaned[-limit:]


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
) -> tuple[int, str, bool]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
        return proc.returncode, combined, False
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        err = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        return -1, f"Timed out after {timeout}s.\n{out}\n{err}", True


def _is_python_repo_with_tests(repo_dir: Path) -> bool:
    for path in repo_dir.rglob("*.py"):
        rel = path.relative_to(repo_dir)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        name = path.name.lower()
        if name.startswith("test_") or name.endswith("_test.py") or "tests" in rel.parts:
            return True
    return False


def _detect_python_cov_targets(repo_dir: Path) -> list[str]:
    """Choose sensible source targets for pytest-cov (avoid measuring tests/ or .venv/)."""
    for candidate in ("src", "app"):
        if (repo_dir / candidate).is_dir():
            return [candidate]
    return ["."]


def _parse_coverage_json(cov_json_path: Path, repo_dir: Path) -> dict[str, Any] | None:
    if not cov_json_path.exists():
        return None
    try:
        raw = json.loads(cov_json_path.read_text(encoding="utf-8"))
        totals = raw.get("totals", {})
        files_summary: list[dict[str, Any]] = []
        for fname, fdata in raw.get("files", {}).items():
            # Skip test files from coverage breakdown
            norm = fname.replace("\\", "/")
            if "/tests/" in f"/{norm}" or Path(norm).name.startswith("test_"):
                continue
            summary = fdata.get("summary", {})
            files_summary.append(
                {
                    "file": norm,
                    "percent_covered": round(float(summary.get("percent_covered", 0.0)), 1),
                    "covered_lines": int(summary.get("covered_lines", 0)),
                    "num_statements": int(summary.get("num_statements", 0)),
                    "missing_lines": fdata.get("missing_lines", [])[:30],
                }
            )
        files_summary.sort(key=lambda item: item["percent_covered"])
        return {
            "percent_covered": round(float(totals.get("percent_covered", 0.0)), 1),
            "covered_lines": int(totals.get("covered_lines", 0)),
            "num_statements": int(totals.get("num_statements", 0)),
            "files": files_summary[:15],
        }
    except Exception:
        return None


def _run_python_tests(
    repo_dir: Path,
    env: dict[str, str],
    settings: Settings,
    *,
    with_coverage: bool = True,
) -> dict[str, Any]:
    venv_dir = repo_dir.parent / "test_venv"
    python_bin = sys.executable

    req_file = repo_dir / "requirements.txt"
    req_dev = repo_dir / "requirements-dev.txt"
    install_note = ""

    if req_dev.exists() or req_file.exists():
        rc, _, _ = _run_cmd(
            [sys.executable, "-m", "venv", "--system-site-packages", str(venv_dir)],
            cwd=repo_dir,
            env=env,
            timeout=30,
        )
        if rc == 0:
            venv_python = venv_dir / "bin" / "python"
            target_req = req_dev if req_dev.exists() else req_file
            inst_rc, inst_out, timed_out = _run_cmd(
                [str(venv_python), "-m", "pip", "install", "--no-cache-dir", "-q", "-r", str(target_req)],
                cwd=repo_dir,
                env=env,
                timeout=settings.test_install_timeout_seconds,
            )
            if inst_rc == 0:
                python_bin = str(venv_python)
            else:
                install_note = (
                    "Dependency installation timed out; ran with base Python environment."
                    if timed_out
                    else f"Dependency install failed (exit {inst_rc}); ran with base Python environment. "
                    f"Details: {_truncate(inst_out, 500)}"
                )

    test_env = {**env, "PYTHONPATH": str(repo_dir)}
    cov_json_path = repo_dir.parent / "coverage.json"

    pytest_cmd = [python_bin, "-m", "pytest", "-q", "--tb=short", "--maxfail=10"]
    cov_enabled = False
    if with_coverage:
        # Check whether pytest-cov is importable in python_bin before passing --cov flags
        chk_rc, _, _ = _run_cmd(
            [python_bin, "-c", "import pytest_cov"],
            cwd=repo_dir,
            env=test_env,
            timeout=10,
        )
        if chk_rc == 0:
            cov_enabled = True
            for target in _detect_python_cov_targets(repo_dir):
                pytest_cmd.append(f"--cov={target}")
            pytest_cmd.extend(
                [
                    f"--cov-report=json:{cov_json_path}",
                    "--cov-report=term-missing",
                ]
            )

    rc, output, timed_out = _run_cmd(
        pytest_cmd,
        cwd=repo_dir,
        env=test_env,
        timeout=settings.test_run_timeout_seconds,
    )

    if rc == 5:
        rc, output, timed_out = _run_cmd(
            [python_bin, "-m", "unittest", "discover", "-v"],
            cwd=repo_dir,
            env=test_env,
            timeout=settings.test_run_timeout_seconds,
        )
        cov_enabled = False

    coverage_data = _parse_coverage_json(cov_json_path, repo_dir) if cov_enabled else None

    result: dict[str, Any] = {
        "status": "timeout" if timed_out else ("passed" if rc == 0 else "failed"),
        "detected_stack": "python",
        "command": "pytest -q --tb=short --cov" if cov_enabled else "pytest -q --tb=short",
        "exit_code": rc,
        "install_note": install_note or None,
        "output": _truncate(output, settings.max_output_chars),
    }
    if coverage_data is not None:
        result["coverage"] = coverage_data
    return result


def _is_node_repo_with_tests(repo_dir: Path) -> bool:
    pkg = repo_dir / "package.json"
    if not pkg.exists():
        return False
    try:
        data = json.loads(pkg.read_text(encoding="utf-8"))
        test_script = str(data.get("scripts", {}).get("test", "")).strip()
        if not test_script or "no test specified" in test_script.lower():
            return False
        return True
    except Exception:
        return False


def _run_node_tests(repo_dir: Path, env: dict[str, str], settings: Settings) -> dict[str, Any]:
    npm_bin = shutil.which("npm")
    if not npm_bin:
        return {
            "status": "runtime_unavailable",
            "detected_stack": "javascript/typescript",
            "message": "npm is not installed in the sandbox.",
        }

    install_cmd = (
        [npm_bin, "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
        if (repo_dir / "package-lock.json").exists()
        else [npm_bin, "install", "--ignore-scripts", "--no-audit", "--no-fund"]
    )
    inst_rc, inst_out, inst_to = _run_cmd(
        install_cmd,
        cwd=repo_dir,
        env=env,
        timeout=settings.test_install_timeout_seconds,
    )
    if inst_rc != 0:
        return {
            "status": "timeout" if inst_to else "failed",
            "detected_stack": "javascript/typescript",
            "command": " ".join(install_cmd),
            "exit_code": inst_rc,
            "output": _truncate(inst_out, settings.max_output_chars),
        }

    rc, output, timed_out = _run_cmd(
        [npm_bin, "test"],
        cwd=repo_dir,
        env=env,
        timeout=settings.test_run_timeout_seconds,
    )
    return {
        "status": "timeout" if timed_out else ("passed" if rc == 0 else "failed"),
        "detected_stack": "javascript/typescript",
        "command": "npm test",
        "exit_code": rc,
        "output": _truncate(output, settings.max_output_chars),
    }


def _run_go_tests(repo_dir: Path, env: dict[str, str], settings: Settings) -> dict[str, Any]:
    go_bin = shutil.which("go")
    if not go_bin:
        return {
            "status": "runtime_unavailable",
            "detected_stack": "go",
            "message": "Go toolchain is not installed in the sandbox.",
        }
    go_env = {**env, "GOPATH": str(repo_dir.parent / "gopath"), "GOCACHE": str(repo_dir.parent / "gocache")}
    rc, output, timed_out = _run_cmd(
        [go_bin, "test", "-v", "-cover", "./..."],
        cwd=repo_dir,
        env=go_env,
        timeout=settings.test_run_timeout_seconds,
    )
    return {
        "status": "timeout" if timed_out else ("passed" if rc == 0 else "failed"),
        "detected_stack": "go",
        "command": "go test -v -cover ./...",
        "exit_code": rc,
        "output": _truncate(output, settings.max_output_chars),
    }


def _is_cpp_repo_with_tests(repo_dir: Path) -> bool:
    cmake = repo_dir / "CMakeLists.txt"
    if cmake.exists():
        text = cmake.read_text(encoding="utf-8", errors="ignore").lower()
        if "enable_testing" in text or "add_test" in text:
            return True
    makefile = repo_dir / "Makefile"
    if makefile.exists():
        text = makefile.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"^test\s*:", text, re.MULTILINE):
            return True
    return False


def _run_cpp_tests(repo_dir: Path, env: dict[str, str], settings: Settings) -> dict[str, Any]:
    cmake = repo_dir / "CMakeLists.txt"
    if cmake.exists() and shutil.which("cmake") and shutil.which("ctest"):
        rc, out1, to1 = _run_cmd(
            ["cmake", "-B", "build", "-S", "."],
            cwd=repo_dir,
            env=env,
            timeout=settings.test_install_timeout_seconds,
        )
        if rc != 0:
            return {
                "status": "timeout" if to1 else "failed",
                "detected_stack": "c/c++",
                "command": "cmake -B build -S .",
                "exit_code": rc,
                "output": _truncate(out1, settings.max_output_chars),
            }
        rc2, out2, to2 = _run_cmd(
            ["cmake", "--build", "build", "-j2"],
            cwd=repo_dir,
            env=env,
            timeout=settings.test_install_timeout_seconds,
        )
        if rc2 != 0:
            return {
                "status": "timeout" if to2 else "failed",
                "detected_stack": "c/c++",
                "command": "cmake --build build -j2",
                "exit_code": rc2,
                "output": _truncate(out2, settings.max_output_chars),
            }
        rc3, out3, to3 = _run_cmd(
            ["ctest", "--test-dir", "build", "--output-on-failure"],
            cwd=repo_dir,
            env=env,
            timeout=settings.test_run_timeout_seconds,
        )
        return {
            "status": "timeout" if to3 else ("passed" if rc3 == 0 else "failed"),
            "detected_stack": "c/c++",
            "command": "ctest --test-dir build --output-on-failure",
            "exit_code": rc3,
            "output": _truncate(out3, settings.max_output_chars),
        }

    rc, out, to = _run_cmd(
        ["make", "test"],
        cwd=repo_dir,
        env=env,
        timeout=settings.test_run_timeout_seconds,
    )
    return {
        "status": "timeout" if to else ("passed" if rc == 0 else "failed"),
        "detected_stack": "c/c++",
        "command": "make test",
        "exit_code": rc,
        "output": _truncate(out, settings.max_output_chars),
    }


def _guess_primary_stack(repo_dir: Path) -> str:
    if (repo_dir / "CMakeLists.txt").exists() or any(repo_dir.glob("*.cpp")):
        return "c/c++"
    if (repo_dir / "package.json").exists():
        return "javascript/typescript"
    if (repo_dir / "pyproject.toml").exists() or (repo_dir / "requirements.txt").exists():
        return "python"
    return "unknown"
