"""Multi-language static analysis powered by Semgrep, Lizard, and Ruff."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from pathlib import Path
from typing import Any

import lizard

from app.config import Settings
from app.services.git_clone import sanitized_env

logger = logging.getLogger("sandbox_mcp.static_analyzer")

_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "vendor",
    "target",
}

_SEVERITY_ORDER = {"ERROR": 0, "WARNING": 1, "INFO": 2}


def analyze_repository(repo_dir: Path, settings: Settings) -> dict[str, Any]:
    """Run Lizard complexity metrics, Semgrep multi-language rules, and Ruff (for Python)."""
    complexity = _run_lizard(repo_dir)
    semgrep = _run_semgrep(repo_dir, settings) if settings.semgrep_enabled else {
        "status": "disabled",
        "findings_count": 0,
        "findings": [],
    }
    ruff = _run_ruff(repo_dir, settings)

    return {
        "complexity": complexity,
        "semgrep": semgrep,
        "ruff": ruff,
    }


def _collect_source_files(repo_dir: Path) -> list[str]:
    files: list[str] = []
    for path in repo_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.relative_to(repo_dir).parts):
            continue
        files.append(str(path))
    return files


def _run_lizard(repo_dir: Path) -> dict[str, Any]:
    """Compute cyclomatic complexity and NLOC across C/C++, Python, JS/TS, Go, Java, Rust, etc."""
    files = _collect_source_files(repo_dir)
    if not files:
        return {
            "files_analyzed": 0,
            "total_nloc": 0,
            "total_functions": 0,
            "average_ccn": 0.0,
            "max_ccn": 0,
            "high_complexity_functions": [],
        }

    file_infos = list(lizard.analyze_files(files))
    total_nloc = 0
    all_funcs: list[dict[str, Any]] = []

    for info in file_infos:
        total_nloc += info.nloc
        rel_path = str(Path(info.filename).relative_to(repo_dir))
        for fn in info.function_list:
            all_funcs.append(
                {
                    "file": rel_path,
                    "function": fn.name,
                    "line": fn.start_line,
                    "nloc": fn.nloc,
                    "ccn": fn.cyclomatic_complexity,
                    "parameters": len(fn.parameters),
                }
            )

    all_funcs.sort(key=lambda item: (item["ccn"], item["nloc"]), reverse=True)
    avg_ccn = (
        round(sum(f["ccn"] for f in all_funcs) / len(all_funcs), 2) if all_funcs else 0.0
    )
    max_ccn = all_funcs[0]["ccn"] if all_funcs else 0
    flagged = [f for f in all_funcs if f["ccn"] >= 8][:10]
    if not flagged:
        flagged = all_funcs[:5]

    return {
        "files_analyzed": len(file_infos),
        "total_nloc": total_nloc,
        "total_functions": len(all_funcs),
        "average_ccn": avg_ccn,
        "max_ccn": max_ccn,
        "top_complex_functions": flagged,
    }


def _run_semgrep(repo_dir: Path, settings: Settings) -> dict[str, Any]:
    """Run Semgrep across 30+ languages & frameworks without compiling or executing repo code."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return {"status": "unavailable", "findings_count": 0, "findings": []}

    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        "p/default",
        "--config",
        "p/secrets",
        "--json",
        "--quiet",
        "--metrics=off",
        "--no-git-ignore",
        "--exclude",
        "node_modules",
        "--exclude",
        ".venv",
        "--exclude",
        "dist",
        "--exclude",
        "build",
        str(repo_dir),
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=sanitized_env(str(repo_dir.parent)),
            capture_output=True,
            text=True,
            timeout=settings.static_analysis_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "timeout",
            "message": f"Semgrep timed out after {settings.static_analysis_timeout_seconds}s.",
            "findings_count": 0,
            "findings": [],
        }

    if not proc.stdout.strip():
        err_msg = (proc.stderr or "Semgrep produced no JSON output").strip()[:300]
        return {"status": "error", "message": err_msg, "findings_count": 0, "findings": []}

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {
            "status": "error",
            "message": "Failed to parse Semgrep JSON output.",
            "findings_count": 0,
            "findings": [],
        }

    raw_results = payload.get("results", [])
    compact: list[dict[str, Any]] = []
    for item in raw_results:
        extra = item.get("extra", {})
        severity = str(extra.get("severity", "INFO")).upper()
        abs_path = Path(item.get("path", ""))
        try:
            rel_path = str(abs_path.relative_to(repo_dir))
        except ValueError:
            rel_path = str(abs_path)

        compact.append(
            {
                "severity": severity,
                "rule_id": item.get("check_id", ""),
                "file": rel_path,
                "line": item.get("start", {}).get("line"),
                "message": str(extra.get("message", "")).strip()[:280],
                "cwe": extra.get("metadata", {}).get("cwe", []),
            }
        )

    compact.sort(key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 9), f["file"], f["line"] or 0))
    return {
        "status": "completed",
        "findings_count": len(compact),
        "truncated": len(compact) > settings.max_semgrep_findings,
        "findings": compact[: settings.max_semgrep_findings],
    }


def _run_ruff(repo_dir: Path, settings: Settings) -> dict[str, Any]:
    """Run Ruff static lint checks if Python files exist in the repository."""
    has_python = any(
        p.suffix == ".py" and not any(part in _SKIP_DIRS for part in p.relative_to(repo_dir).parts)
        for p in repo_dir.rglob("*.py")
    )
    if not has_python:
        return {"status": "skipped", "reason": "No Python files found.", "findings_count": 0, "findings": []}

    ruff_bin = shutil.which("ruff")
    if not ruff_bin:
        return {"status": "unavailable", "findings_count": 0, "findings": []}

    try:
        proc = subprocess.run(
            [ruff_bin, "check", "--no-cache", "--output-format", "json", "--no-fix", str(repo_dir)],
            env=sanitized_env(str(repo_dir.parent)),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        raw = json.loads(proc.stdout) if proc.stdout.strip() else []
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.warning("Ruff execution failed: %s", exc)
        return {"status": "error", "message": str(exc), "findings_count": 0, "findings": []}

    findings: list[dict[str, Any]] = []
    for item in raw[: settings.max_ruff_findings]:
        filename = Path(item.get("filename", ""))
        try:
            rel = str(filename.relative_to(repo_dir))
        except ValueError:
            rel = str(filename)
        findings.append(
            {
                "code": item.get("code", ""),
                "file": rel,
                "line": item.get("location", {}).get("row"),
                "message": item.get("message", ""),
            }
        )

    return {
        "status": "completed",
        "findings_count": len(raw),
        "truncated": len(raw) > settings.max_ruff_findings,
        "findings": findings,
    }
