"""Sandboxed Trivy filesystem security scanner (CVEs, IaC misconfigs, and secrets)."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from app.config import Settings
from app.services.git_clone import sanitized_env

logger = logging.getLogger("sandbox_mcp.security_scanner")

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}


def _parse_iso_datetime(raw: str | None) -> datetime | None:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        parsed = datetime.fromisoformat(cleaned)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        return None


def _resolve_cache_dir(settings: Settings) -> Path:
    preferred = Path(settings.trivy_cache_dir)
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        return preferred
    except OSError:
        fallback = Path("/tmp/trivy-cache")
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def get_trivy_db_status(settings: Settings) -> dict[str, Any]:
    """Inspect cached Trivy vulnerability DB metadata without invoking a scan."""
    cache_dir = _resolve_cache_dir(settings)
    meta_path = cache_dir / "db" / "metadata.json"
    db_path = cache_dir / "db" / "trivy.db"
    if not meta_path.is_file() or not db_path.is_file():
        return {
            "db_present": False,
            "updated_at": None,
            "next_refresh_at": None,
            "is_fresh": False,
        }

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {
            "db_present": False,
            "updated_at": None,
            "next_refresh_at": None,
            "is_fresh": False,
        }

    updated_at = _parse_iso_datetime(meta.get("UpdatedAt"))
    now = datetime.now(UTC)
    refresh_delta = timedelta(hours=settings.trivy_db_refresh_hours)
    is_fresh = bool(updated_at and (now - updated_at) < refresh_delta)
    next_refresh = (updated_at + refresh_delta).isoformat() if updated_at else None

    return {
        "db_present": True,
        "version": meta.get("Version"),
        "updated_at": updated_at.isoformat() if updated_at else meta.get("UpdatedAt"),
        "next_refresh_at": next_refresh,
        "is_fresh": is_fresh,
    }


def _read_git_head_sha(repo_dir: Path, env: dict[str, str]) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _make_fingerprint(*parts: Any) -> str:
    joined = "|".join(str(p or "").strip() for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:24]


def _normalize_vuln(target: str, item: dict[str, Any]) -> dict[str, Any]:
    rule_id = str(item.get("VulnerabilityID") or "UNKNOWN")
    pkg = str(item.get("PkgName") or "")
    installed = str(item.get("InstalledVersion") or "")
    fixed = str(item.get("FixedVersion") or "")
    severity = str(item.get("Severity") or "UNKNOWN").upper()
    return {
        "fingerprint": _make_fingerprint("vuln", target, pkg, rule_id, installed),
        "category": "vuln",
        "severity": severity if severity in _SEVERITY_RANK else "UNKNOWN",
        "rule_id": rule_id,
        "title": str(item.get("Title") or f"{rule_id} in {pkg}").strip(),
        "description": str(item.get("Description") or "")[:400],
        "target": target,
        "package": pkg,
        "installed_version": installed,
        "fixed_version": fixed,
        "resolution": f"Upgrade {pkg} to {fixed}" if fixed else "",
        "primary_url": str(item.get("PrimaryURL") or ""),
    }


def _normalize_misconfig(target: str, item: dict[str, Any]) -> dict[str, Any]:
    rule_id = str(item.get("ID") or item.get("AVDID") or "MISCONFIG")
    severity = str(item.get("Severity") or "MEDIUM").upper()
    cause = item.get("CauseMetadata") or {}
    resource = str(cause.get("Resource") or "")
    message = str(item.get("Message") or "")
    return {
        "fingerprint": _make_fingerprint(
            "misconfig",
            target,
            rule_id,
            cause.get("StartLine"),
            resource,
            message,
        ),
        "category": "misconfig",
        "severity": severity if severity in _SEVERITY_RANK else "UNKNOWN",
        "rule_id": rule_id,
        "title": str(item.get("Title") or rule_id).strip(),
        "description": str(item.get("Description") or message)[:400],
        "target": target,
        "package": "",
        "installed_version": "",
        "fixed_version": "",
        "resolution": str(item.get("Resolution") or "")[:400],
        "start_line": cause.get("StartLine"),
        "end_line": cause.get("EndLine"),
        "primary_url": str(item.get("PrimaryURL") or ""),
    }


def _normalize_secret(target: str, item: dict[str, Any]) -> dict[str, Any]:
    rule_id = str(item.get("RuleID") or "SECRET")
    severity = str(item.get("Severity") or "HIGH").upper()
    start_line = item.get("StartLine")
    return {
        "fingerprint": _make_fingerprint("secret", target, rule_id, start_line),
        "category": "secret",
        "severity": severity if severity in _SEVERITY_RANK else "HIGH",
        "rule_id": rule_id,
        "title": str(item.get("Title") or f"Exposed secret ({rule_id})").strip(),
        "description": "Potential hardcoded secret detected. Remove from source and rotate immediately.",
        "target": target,
        "package": "",
        "installed_version": "",
        "fixed_version": "",
        "resolution": "Remove secret from repository, rotate credential, and store in a secrets manager.",
        "start_line": start_line,
        "end_line": item.get("EndLine"),
        "primary_url": "",
    }


def _parse_trivy_results(
    payload: dict[str, Any],
    *,
    max_findings: int,
) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, int], int]:
    all_findings: list[dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    category_counts = {"vuln": 0, "misconfig": 0, "secret": 0}

    for result in payload.get("Results") or []:
        target = str(result.get("Target") or ".")
        for vuln in result.get("Vulnerabilities") or []:
            all_findings.append(_normalize_vuln(target, vuln))
        for misconfig in result.get("Misconfigurations") or []:
            all_findings.append(_normalize_misconfig(target, misconfig))
        for secret in result.get("Secrets") or []:
            all_findings.append(_normalize_secret(target, secret))

    for finding in all_findings:
        sev = finding["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        cat = finding["category"]
        category_counts[cat] = category_counts.get(cat, 0) + 1

    all_findings.sort(
        key=lambda item: (
            _SEVERITY_RANK.get(item["severity"], 99),
            item["category"],
            item["target"],
            item["rule_id"],
            str(item.get("description") or ""),
        )
    )
    # Disambiguate any remaining identical fingerprints deterministically (e.g. for_each resources)
    seen_fps: dict[str, int] = {}
    for finding in all_findings:
        base_fp = finding["fingerprint"]
        count = seen_fps.get(base_fp, 0)
        seen_fps[base_fp] = count + 1
        if count > 0:
            finding["fingerprint"] = _make_fingerprint(base_fp, count)

    total_count = len(all_findings)
    return all_findings[:max_findings], severity_counts, category_counts, total_count


def scan_repository_security(
    repo_dir: Path,
    settings: Settings,
    *,
    scanners: list[str] | None = None,
    skip_db_update: bool | None = None,
) -> dict[str, Any]:
    """Run Trivy filesystem security scan (`vuln`, `misconfig`, `secret`) on a cloned repo."""
    trivy_bin = shutil.which("trivy")
    repo_root = repo_dir.resolve()
    env = sanitized_env(str(repo_root.parent))
    commit_sha = _read_git_head_sha(repo_root, env)

    if not trivy_bin:
        return {
            "status": "unavailable",
            "commit_sha": commit_sha,
            "findings_count": 0,
            "truncated": False,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
            "category_counts": {"vuln": 0, "misconfig": 0, "secret": 0},
            "findings": [],
            "message": "trivy binary is not installed in the sandbox runtime.",
        }

    cache_dir = _resolve_cache_dir(settings)
    db_status = get_trivy_db_status(settings)
    selected_scanners = scanners or ["vuln", "misconfig", "secret"]
    should_skip_update = (
        skip_db_update
        if skip_db_update is not None
        else (db_status["db_present"] and db_status["is_fresh"])
    )

    env["TRIVY_CACHE_DIR"] = str(cache_dir)
    env["TRIVY_NO_PROGRESS"] = "true"

    def _run_trivy(run_scanners: list[str], *, offline: bool) -> subprocess.CompletedProcess[str]:
        run_cmd = [
            trivy_bin,
            "fs",
            "--scanners",
            ",".join(run_scanners),
            "--format",
            "json",
            "--quiet",
            "--cache-dir",
            str(cache_dir),
            "--skip-dirs",
            ".git,node_modules,.venv,venv,__pycache__",
        ]
        if should_skip_update or offline:
            run_cmd.append("--skip-db-update")
        if offline:
            run_cmd.append("--offline-scan")
        run_cmd.append(".")
        return subprocess.run(
            run_cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=settings.trivy_timeout_seconds,
            check=False,
        )

    try:
        proc = _run_trivy(selected_scanners, offline=False)
        if proc.returncode != 0 or not proc.stdout.strip():
            err_msg = (proc.stderr or proc.stdout or "").lower()
            if "429" in err_msg or "too many requests" in err_msg or "remote maven" in err_msg:
                logger.warning("Trivy remote registry lookup rate-limited; retrying offline scan.")
                proc = _run_trivy(selected_scanners, offline=True)
                if proc.returncode != 0 or not proc.stdout.strip():
                    fallback_scanners = [s for s in selected_scanners if s != "vuln"] or ["misconfig", "secret"]
                    proc = _run_trivy(fallback_scanners, offline=True)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Trivy security scan timed out after {settings.trivy_timeout_seconds}s."
        ) from exc

    if proc.returncode != 0 or not proc.stdout.strip():
        err = (proc.stderr or proc.stdout or "trivy execution failed").strip()
        raise RuntimeError(f"Trivy scan failed (exit={proc.returncode}): {err[:500]}")

    try:
        raw_payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"Failed to parse Trivy JSON output: {exc}") from exc

    findings, severity_counts, category_counts, total_count = _parse_trivy_results(
        raw_payload,
        max_findings=settings.max_trivy_findings,
    )
    updated_db_status = get_trivy_db_status(settings)

    return {
        "status": "completed",
        "commit_sha": commit_sha,
        "scanners": selected_scanners,
        "trivy_db_updated_at": updated_db_status.get("updated_at"),
        "trivy_db_version": updated_db_status.get("version"),
        "findings_count": total_count,
        "returned_findings_count": len(findings),
        "truncated": total_count > len(findings),
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "findings": findings,
    }

