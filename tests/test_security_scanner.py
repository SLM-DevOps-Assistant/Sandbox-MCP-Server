"""Unit tests for Trivy security scanning, DB cache freshness, and finding normalization."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from app.config import Settings
from app.schemas import TrivyScanArgs
from app.services.security_scanner import (
    _parse_trivy_results,
    get_trivy_db_status,
    scan_repository_security,
)


def test_trivy_scan_args_validation() -> None:
    args = TrivyScanArgs(repo_url="https://github.com/zerotrust-mlops/mlops_infrastructure")
    assert args.repo_url == "https://github.com/zerotrust-mlops/mlops_infrastructure"
    assert args.scanners == ["vuln", "misconfig", "secret"]

    with pytest.raises(ValueError):
        TrivyScanArgs(
            repo_url="https://github.com/zerotrust-mlops/mlops_infrastructure",
            scanners=[],
        )


def test_get_trivy_db_status_fresh_and_stale(tmp_path: Path) -> None:
    settings = Settings(trivy_cache_dir=str(tmp_path), trivy_db_refresh_hours=6)
    assert get_trivy_db_status(settings)["db_present"] is False

    db_dir = tmp_path / "db"
    db_dir.mkdir(parents=True)
    (db_dir / "trivy.db").write_bytes(b"sqlite")

    fresh_time = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    (db_dir / "metadata.json").write_text(
        json.dumps({"Version": 2, "UpdatedAt": fresh_time}),
        encoding="utf-8",
    )
    fresh = get_trivy_db_status(settings)
    assert fresh["db_present"] is True
    assert fresh["is_fresh"] is True

    stale_time = (datetime.now(UTC) - timedelta(hours=7)).isoformat()
    (db_dir / "metadata.json").write_text(
        json.dumps({"Version": 2, "UpdatedAt": stale_time}),
        encoding="utf-8",
    )
    stale = get_trivy_db_status(settings)
    assert stale["db_present"] is True
    assert stale["is_fresh"] is False


def test_parse_trivy_results_normalizes_and_sorts() -> None:
    payload = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "requests",
                        "InstalledVersion": "2.25.0",
                        "FixedVersion": "2.32.3",
                        "Severity": "HIGH",
                        "Title": "SSRF issue",
                    },
                    {
                        "VulnerabilityID": "CVE-2024-9999",
                        "PkgName": "urllib3",
                        "InstalledVersion": "1.26.0",
                        "FixedVersion": "2.2.2",
                        "Severity": "CRITICAL",
                        "Title": "Header injection",
                    },
                ],
            },
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Severity": "MEDIUM",
                        "Title": "Image user should not be 'root'",
                        "Resolution": "Add USER nonroot",
                        "CauseMetadata": {"StartLine": 1},
                    }
                ],
                "Secrets": [
                    {
                        "RuleID": "aws-access-key-id",
                        "Severity": "CRITICAL",
                        "Title": "AWS Access Key ID",
                        "StartLine": 12,
                        "EndLine": 12,
                    }
                ],
            },
        ]
    }

    findings, sev_counts, cat_counts, total = _parse_trivy_results(payload, max_findings=10)
    assert total == 4
    assert sev_counts == {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0}
    assert cat_counts == {"vuln": 2, "misconfig": 1, "secret": 1}
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["fingerprint"]


def test_scan_repository_security_skips_db_update_when_fresh(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    db_dir = cache_dir / "db"
    db_dir.mkdir(parents=True)
    (db_dir / "trivy.db").write_bytes(b"db")
    (db_dir / "metadata.json").write_text(
        json.dumps({"Version": 2, "UpdatedAt": datetime.now(UTC).isoformat()}),
        encoding="utf-8",
    )

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    settings = Settings(trivy_cache_dir=str(cache_dir), trivy_db_refresh_hours=6)

    seen_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        if cmd[:2] == ["git", "rev-parse"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="deadbeef123\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"Results": []}), stderr="")

    with (
        patch("app.services.security_scanner.shutil.which", return_value="/usr/local/bin/trivy"),
        patch("app.services.security_scanner.subprocess.run", side_effect=fake_run),
    ):
        result = scan_repository_security(repo_dir, settings)

    assert result["status"] == "completed"
    assert result["commit_sha"] == "deadbeef123"
    assert result["findings_count"] == 0
    trivy_cmd = next(c for c in seen_cmds if "trivy" in c[0])
    assert "--skip-db-update" in trivy_cmd

