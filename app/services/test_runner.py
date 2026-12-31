"""Auto-detecting, sandboxed multi-language repository test runner with coverage & patch verification."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from app.config import Settings
from app.schemas import PatchFile
from app.services.git_clone import sanitized_env

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".gradle"}
logger = logging.getLogger("sandbox_mcp.test_runner")
_JACOCO_PLUGIN_COORDS = "org.jacoco:jacoco-maven-plugin:0.8.12"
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
        # Clear any stale .pyc cache next to patched Python files (same-second, same-size mtime collision)
        if target.suffix == ".py":
            pycache_dir = target.parent / "__pycache__"
            if pycache_dir.is_dir():
                shutil.rmtree(pycache_dir, ignore_errors=True)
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

    if _is_java_repo(repo_dir):
        return _run_java_tests(repo_dir, env, settings, with_coverage=with_coverage)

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
    except (OSError, ValueError, KeyError, TypeError):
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

    test_env = {**env, "PYTHONPATH": str(repo_dir), "PYTHONDONTWRITEBYTECODE": "1"}
    cov_json_path = repo_dir.parent / "coverage.json"

    pytest_cmd = [python_bin, "-B", "-m", "pytest", "-q", "--tb=short", "--maxfail=10"]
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
        return bool(test_script) and "no test specified" not in test_script.lower()
    except (OSError, ValueError, AttributeError):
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


def _is_java_repo(repo_dir: Path) -> bool:
    return (
        (repo_dir / "pom.xml").exists()
        or (repo_dir / "build.gradle").exists()
        or (repo_dir / "build.gradle.kts").exists()
    )


def _resolve_java_cache_subdir(repo_dir: Path, settings: Settings, subdir: str) -> Path:
    """Use the persistent sandbox Java cache volume when writable, else ephemeral tmp_root."""
    preferred = Path(settings.java_cache_dir) / subdir
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        if os.access(preferred, os.W_OK):
            return preferred
    except OSError:
        pass
    fallback = repo_dir.parent / subdir
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _parse_jacoco_xml(xml_paths: list[Path]) -> dict[str, Any] | None:
    """Parse one or more JaCoCo XML reports into the unified coverage schema."""
    if not xml_paths:
        return None

    total_covered = 0
    total_missed = 0
    files_summary: list[dict[str, Any]] = []

    for xml_path in xml_paths:
        if not xml_path.exists():
            continue
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except (ET.ParseError, OSError) as exc:
            logger.debug("Skipping unreadable JaCoCo XML %s: %s", xml_path, exc)
            continue

        for pkg in root.findall("package"):
            pkg_name = pkg.attrib.get("name", "").strip("/")
            for sf in pkg.findall("sourcefile"):
                sf_name = sf.attrib.get("name", "")
                line_counter = None
                for counter in sf.findall("counter"):
                    if counter.attrib.get("type") == "LINE":
                        line_counter = counter
                        break
                if line_counter is None:
                    continue
                missed = int(line_counter.attrib.get("missed", "0"))
                covered = int(line_counter.attrib.get("covered", "0"))
                num_stmts = missed + covered
                if num_stmts == 0:
                    continue
                total_covered += covered
                total_missed += missed
                missing_lines = [
                    int(line.attrib["nr"])
                    for line in sf.findall("line")
                    if "nr" in line.attrib
                    and int(line.attrib.get("ci", "0")) == 0
                    and int(line.attrib.get("mi", "0")) > 0
                ][:30]
                rel_file = f"{pkg_name}/{sf_name}" if pkg_name else sf_name
                files_summary.append(
                    {
                        "file": rel_file,
                        "percent_covered": round((covered / num_stmts) * 100.0, 1),
                        "covered_lines": covered,
                        "num_statements": num_stmts,
                        "missing_lines": missing_lines,
                    }
                )

    total_stmts = total_covered + total_missed
    if total_stmts == 0:
        return None

    files_summary.sort(key=lambda item: item["percent_covered"])
    return {
        "percent_covered": round((total_covered / total_stmts) * 100.0, 1),
        "covered_lines": total_covered,
        "num_statements": total_stmts,
        "files": files_summary[:15],
    }


def _ensure_executable(script_path: Path) -> None:
    try:
        current = script_path.stat().st_mode
        script_path.chmod(current | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def _run_java_tests(
    repo_dir: Path,
    env: dict[str, str],
    settings: Settings,
    *,
    with_coverage: bool = True,
) -> dict[str, Any]:
    if (repo_dir / "pom.xml").exists():
        return _run_maven_tests(repo_dir, env, settings, with_coverage=with_coverage)
    return _run_gradle_tests(repo_dir, env, settings, with_coverage=with_coverage)


def _run_maven_tests(
    repo_dir: Path,
    env: dict[str, str],
    settings: Settings,
    *,
    with_coverage: bool = True,
) -> dict[str, Any]:
    mvnw = repo_dir / "mvnw"
    if mvnw.exists():
        _ensure_executable(mvnw)
        mvn_bin = str(mvnw)
    else:
        found = shutil.which("mvn")
        if not found:
            return {
                "status": "runtime_unavailable",
                "detected_stack": "java",
                "message": "Maven (mvn) is not installed in the sandbox.",
            }
        mvn_bin = found

    m2_dir = _resolve_java_cache_subdir(repo_dir, settings, "m2")
    java_env = {**env, "MAVEN_OPTS": "-Xmx768m"}
    pom_text = (repo_dir / "pom.xml").read_text(encoding="utf-8", errors="ignore").lower()
    pom_has_jacoco = "jacoco" in pom_text

    base_cmd = [mvn_bin, "-B", "-ntp", f"-Dmaven.repo.local={m2_dir}"]

    if with_coverage:
        if pom_has_jacoco:
            cmd = [*base_cmd, "test", "jacoco:report"]
            display_cmd = "mvn -B test jacoco:report"
        else:
            cmd = [
                *base_cmd,
                f"{_JACOCO_PLUGIN_COORDS}:prepare-agent",
                "test",
                f"{_JACOCO_PLUGIN_COORDS}:report",
            ]
            display_cmd = "mvn -B jacoco:prepare-agent test jacoco:report"
    else:
        cmd = [*base_cmd, "test"]
        display_cmd = "mvn -B test"

    rc, output, timed_out = _run_cmd(
        cmd,
        cwd=repo_dir,
        env=java_env,
        timeout=settings.test_run_timeout_seconds,
    )

    # If JaCoCo plugin invocation itself failed before tests ran, fall back cleanly to plain `mvn test`
    if with_coverage and rc != 0 and not timed_out:
        has_exec = any(repo_dir.rglob("jacoco.exec"))
        ran_surefire = "T E S T S" in output or "Tests run:" in output
        if not has_exec and not ran_surefire and "jacoco" in output.lower():
            cmd = [*base_cmd, "test"]
            display_cmd = "mvn -B test"
            rc, output, timed_out = _run_cmd(
                cmd,
                cwd=repo_dir,
                env=java_env,
                timeout=settings.test_run_timeout_seconds,
            )
        elif has_exec and not any(repo_dir.rglob("jacoco.xml")):
            # Tests ran & failed before Maven reached `jacoco:report`; generate baseline coverage XML now
            report_goal = "jacoco:report" if pom_has_jacoco else f"{_JACOCO_PLUGIN_COORDS}:report"
            _run_cmd(
                [*base_cmd, report_goal],
                cwd=repo_dir,
                env=java_env,
                timeout=45,
            )

    coverage_data: dict[str, Any] | None = None
    if with_coverage:
        xml_reports = [
            p for p in repo_dir.rglob("jacoco.xml") if "target" in p.parts
        ]
        coverage_data = _parse_jacoco_xml(xml_reports)

    result: dict[str, Any] = {
        "status": "timeout" if timed_out else ("passed" if rc == 0 else "failed"),
        "detected_stack": "java",
        "command": display_cmd,
        "exit_code": rc,
        "output": _truncate(output, settings.max_output_chars),
    }
    if coverage_data is not None:
        result["coverage"] = coverage_data
    return result


def _run_gradle_tests(
    repo_dir: Path,
    env: dict[str, str],
    settings: Settings,
    *,
    with_coverage: bool = True,
) -> dict[str, Any]:
    gradlew = repo_dir / "gradlew"
    if gradlew.exists():
        _ensure_executable(gradlew)
        gradle_bin = str(gradlew)
    else:
        found = shutil.which("gradle")
        if not found:
            return {
                "status": "runtime_unavailable",
                "detected_stack": "java",
                "message": "Gradle wrapper (./gradlew) was not found and system gradle is not installed.",
            }
        gradle_bin = found

    gradle_home = _resolve_java_cache_subdir(repo_dir, settings, "gradle")
    java_env = {
        **env,
        "GRADLE_USER_HOME": str(gradle_home),
        "GRADLE_OPTS": "-Xmx768m -Dorg.gradle.daemon=false",
    }

    rc, output, timed_out = _run_cmd(
        [gradle_bin, "--no-daemon", "--console=plain", "test"],
        cwd=repo_dir,
        env=java_env,
        timeout=settings.test_run_timeout_seconds,
    )

    coverage_data: dict[str, Any] | None = None
    if with_coverage and not timed_out:
        build_file = (
            repo_dir / "build.gradle"
            if (repo_dir / "build.gradle").exists()
            else repo_dir / "build.gradle.kts"
        )
        build_text = build_file.read_text(encoding="utf-8", errors="ignore").lower() if build_file.exists() else ""
        if "jacoco" in build_text:
            _run_cmd(
                [gradle_bin, "--no-daemon", "--console=plain", "jacocoTestReport"],
                cwd=repo_dir,
                env=java_env,
                timeout=60,
            )
            xml_reports = [
                p for p in repo_dir.rglob("jacocoTestReport.xml") if "build" in p.parts
            ]
            coverage_data = _parse_jacoco_xml(xml_reports)

    result: dict[str, Any] = {
        "status": "timeout" if timed_out else ("passed" if rc == 0 else "failed"),
        "detected_stack": "java",
        "command": "gradlew --no-daemon test",
        "exit_code": rc,
        "output": _truncate(output, settings.max_output_chars),
    }
    if coverage_data is not None:
        result["coverage"] = coverage_data
    return result


def _guess_primary_stack(repo_dir: Path) -> str:
    if _is_java_repo(repo_dir) or any(repo_dir.rglob("*.java")):
        return "java"
    if (repo_dir / "CMakeLists.txt").exists() or any(repo_dir.glob("*.cpp")):
        return "c/c++"
    if (repo_dir / "package.json").exists():
        return "javascript/typescript"
    if (repo_dir / "pyproject.toml").exists() or (repo_dir / "requirements.txt").exists():
        return "python"
    return "unknown"
