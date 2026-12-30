"""Sandboxed DevOps, CI/CD & IaC config validator (hadolint, actionlint, YAML, Semgrep IaC)."""

from __future__ import annotations

import json
import shutil
import subprocess
from contextlib import suppress
from pathlib import Path
from typing import Any

import yaml

from app.config import Settings
from app.schemas import DevOpsPatchFile
from app.services.git_clone import sanitized_env

_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target"}
_K8S_WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}


def validate_devops_repository(
    repo_dir: Path,
    patch_files: list[DevOpsPatchFile],
    settings: Settings,
) -> dict[str, Any]:
    """
    Overlay any proposed DevOps/CI/Deployment files onto `repo_dir`, then run:
      1. `hadolint` on all Dockerfiles
      2. `actionlint` (+ shellcheck) on all `.github/workflows/*.{yml,yaml}` files
      3. Strict YAML syntax & structural checks on Compose, Workflow, and Kubernetes files
      4. Semgrep IaC & Secrets security rules scoped to the discovered DevOps files
    """
    repo_root = repo_dir.resolve()
    applied_files: list[str] = []

    for pf in patch_files:
        target = (repo_root / pf.path).resolve()
        if not target.is_relative_to(repo_root):
            raise ValueError(f"DevOps file path escapes repository root: '{pf.path}'")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(pf.content, encoding="utf-8")
        applied_files.append(pf.path)

    discovered = _discover_devops_files(repo_root)
    all_targets = (
        discovered["dockerfiles"]
        + discovered["workflows"]
        + discovered["gitlab_ci_files"]
        + discovered["compose_files"]
        + discovered["k8s_manifests"]
    )

    if not all_targets:
        return {
            "status": "no_devops_files_found",
            "valid": True,
            "applied_files": applied_files,
            "discovered_files": {k: [] for k in discovered},
            "errors_count": 0,
            "warnings_count": 0,
            "message": "No Dockerfiles, Compose files, GitHub Actions workflows, or Kubernetes manifests were found.",
        }

    env = sanitized_env(str(repo_root.parent))

    hadolint_res = _run_hadolint(repo_root, discovered["dockerfiles"], env)
    actionlint_res = _run_actionlint(repo_root, discovered["workflows"], env)
    yaml_res = _run_yaml_and_structure_checks(
        repo_root,
        workflows=discovered["workflows"],
        gitlab_ci_files=discovered["gitlab_ci_files"],
        compose_files=discovered["compose_files"],
        k8s_manifests=discovered["k8s_manifests"],
    )
    semgrep_res = (
        _run_semgrep_iac(repo_root, all_targets, env, settings)
        if settings.semgrep_enabled
        else {"status": "disabled", "findings": [], "findings_count": 0}
    )

    errors_count = (
        hadolint_res["errors_count"]
        + actionlint_res["errors_count"]
        + yaml_res["errors_count"]
        + semgrep_res.get("errors_count", 0)
    )
    warnings_count = (
        hadolint_res["warnings_count"]
        + actionlint_res["warnings_count"]
        + yaml_res["warnings_count"]
        + semgrep_res.get("warnings_count", 0)
    )

    if errors_count > 0:
        overall_status = "failed"
    elif warnings_count > 0:
        overall_status = "warnings"
    else:
        overall_status = "passed"

    return {
        "status": overall_status,
        "valid": errors_count == 0,
        "applied_files": applied_files,
        "discovered_files": {
            key: [str(p.relative_to(repo_root)) for p in paths]
            for key, paths in discovered.items()
        },
        "errors_count": errors_count,
        "warnings_count": warnings_count,
        "hadolint": hadolint_res,
        "actionlint": actionlint_res,
        "yaml_checks": yaml_res,
        "semgrep_iac": semgrep_res,
    }


def _discover_devops_files(repo_root: Path) -> dict[str, list[Path]]:
    dockerfiles: list[Path] = []
    workflows: list[Path] = []
    gitlab_ci_files: list[Path] = []
    compose_files: list[Path] = []
    k8s_manifests: list[Path] = []

    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue

        rel_str = rel.as_posix().lower()
        name = path.name.lower()

        if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
            dockerfiles.append(path)
        elif rel_str.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
            workflows.append(path)
        elif name == ".gitlab-ci.yml":
            gitlab_ci_files.append(path)
        elif (
            name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
            or (
                name.startswith(("docker-compose.", "compose."))
                and name.endswith((".yml", ".yaml"))
            )
        ):
            compose_files.append(path)
        elif name.endswith((".yml", ".yaml")) and (
            rel.parts[0].lower() in {"k8s", "kubernetes", "deploy", "deployment", "infra"}
            or _looks_like_k8s_manifest(path)
        ):
            k8s_manifests.append(path)

    return {
        "dockerfiles": dockerfiles,
        "workflows": workflows,
        "gitlab_ci_files": gitlab_ci_files,
        "compose_files": compose_files,
        "k8s_manifests": k8s_manifests,
    }


def _looks_like_k8s_manifest(path: Path) -> bool:
    try:
        head = path.read_text(encoding="utf-8", errors="ignore")[:1000]
        return "apiVersion:" in head and "kind:" in head
    except OSError:
        return False


def _run_hadolint(
    repo_root: Path,
    dockerfiles: list[Path],
    env: dict[str, str],
) -> dict[str, Any]:
    if not dockerfiles:
        return {"status": "skipped", "errors_count": 0, "warnings_count": 0, "findings": []}

    hadolint_bin = shutil.which("hadolint")
    if not hadolint_bin:
        return {
            "status": "unavailable",
            "errors_count": 0,
            "warnings_count": 0,
            "findings": [],
            "message": "hadolint binary not installed.",
        }

    findings: list[dict[str, Any]] = []
    errors = 0
    warnings = 0

    for df in dockerfiles:
        rel_path = df.relative_to(repo_root).as_posix()
        try:
            proc = subprocess.run(
                [hadolint_bin, "-f", "json", str(df)],
                cwd=str(repo_root),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            parsed = json.loads(proc.stdout or "[]")
            for item in parsed[:30]:
                level = str(item.get("level", "warning")).lower()
                if level == "error":
                    errors += 1
                elif level in {"warning", "info", "style"}:
                    warnings += 1
                findings.append(
                    {
                        "file": rel_path,
                        "line": item.get("line"),
                        "code": item.get("code"),
                        "level": level,
                        "message": item.get("message", ""),
                    }
                )
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            errors += 1
            findings.append({"file": rel_path, "level": "error", "message": str(exc)})

    return {
        "status": "completed",
        "errors_count": errors,
        "warnings_count": warnings,
        "findings": findings[:40],
    }


def _run_actionlint(
    repo_root: Path,
    workflows: list[Path],
    env: dict[str, str],
) -> dict[str, Any]:
    if not workflows:
        return {"status": "skipped", "errors_count": 0, "warnings_count": 0, "findings": []}

    actionlint_bin = shutil.which("actionlint")
    if not actionlint_bin:
        return {
            "status": "unavailable",
            "errors_count": 0,
            "warnings_count": 0,
            "findings": [],
            "message": "actionlint binary not installed.",
        }

    findings: list[dict[str, Any]] = []
    errors = 0
    warnings = 0

    cmd = [actionlint_bin, "-format", "{{json .}}", *[str(w) for w in workflows]]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if raw:
            parsed = json.loads(raw)
            for item in parsed[:40]:
                filepath = str(item.get("filepath", ""))
                with suppress(OSError, ValueError):
                    filepath = Path(filepath).resolve().relative_to(repo_root).as_posix()
                kind = str(item.get("kind", "error"))
                # Shellcheck style hints are warnings; workflow schema/expression errors are errors
                is_warning = kind == "shellcheck" and "info:" in str(item.get("message", "")).lower()
                if is_warning:
                    warnings += 1
                else:
                    errors += 1
                findings.append(
                    {
                        "file": filepath,
                        "line": item.get("line"),
                        "column": item.get("column"),
                        "kind": kind,
                        "level": "warning" if is_warning else "error",
                        "message": item.get("message", ""),
                    }
                )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        errors += 1
        findings.append({"file": ".github/workflows", "level": "error", "message": str(exc)})

    return {
        "status": "completed",
        "errors_count": errors,
        "warnings_count": warnings,
        "findings": findings[:40],
    }


def _run_yaml_and_structure_checks(
    repo_root: Path,
    *,
    workflows: list[Path],
    gitlab_ci_files: list[Path],
    compose_files: list[Path],
    k8s_manifests: list[Path],
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    errors = 0
    warnings = 0

    def _add(file_path: str, level: str, message: str) -> None:
        nonlocal errors, warnings
        if level == "error":
            errors += 1
        else:
            warnings += 1
        findings.append({"file": file_path, "level": level, "message": message})

    # 1. Compose files
    for cf in compose_files:
        rel = cf.relative_to(repo_root).as_posix()
        try:
            doc = yaml.safe_load(cf.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            _add(rel, "error", f"Invalid YAML syntax: {exc}")
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict) or not doc["services"]:
            _add(rel, "error", "Compose file must define a non-empty `services:` mapping.")
            continue
        for svc_name, svc in doc["services"].items():
            if not isinstance(svc, dict):
                continue
            if svc.get("privileged") is True:
                _add(rel, "error", f"Service `{svc_name}` sets `privileged: true` (security risk).")
            image = str(svc.get("image") or "")
            if image.endswith(":latest"):
                _add(rel, "warning", f"Service `{svc_name}` uses unpinned `:latest` image tag ({image}).")

    # 2. GitHub Actions workflow hygiene
    for wf in workflows:
        rel = wf.relative_to(repo_root).as_posix()
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            _add(rel, "error", f"Invalid YAML syntax: {exc}")
            continue
        if not isinstance(doc, dict):
            _add(rel, "error", "Workflow YAML must be a mapping.")
            continue
        if "jobs" not in doc or not isinstance(doc.get("jobs"), dict) or not doc["jobs"]:
            _add(rel, "error", "Workflow is missing a non-empty `jobs:` block.")
        # Note: PyYAML 1.1 loads `on:` as boolean True
        if "on" not in doc and True not in doc:
            _add(rel, "error", "Workflow is missing an `on:` trigger block.")
        perms = doc.get("permissions")
        if perms == "write-all":
            _add(rel, "error", "Workflow sets `permissions: write-all`; use least-privilege permissions.")
        elif perms is None:
            _add(
                rel,
                "warning",
                "Workflow has no top-level `permissions:` block (recommended: `permissions: { contents: read }`).",
            )

    # 2b. GitLab CI (.gitlab-ci.yml) structural & security checks
    for gf in gitlab_ci_files:
        rel = gf.relative_to(repo_root).as_posix()
        try:
            doc = yaml.safe_load(gf.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            _add(rel, "error", f"Invalid YAML syntax: {exc}")
            continue
        if not isinstance(doc, dict) or not doc:
            _add(rel, "error", "`.gitlab-ci.yml` must be a non-empty YAML mapping.")
            continue
        reserved = {
            "stages", "variables", "default", "include", "workflow", "image",
            "services", "before_script", "after_script", "cache", "spec",
        }
        jobs = [
            (k, v)
            for k, v in doc.items()
            if isinstance(k, str) and not k.startswith(".") and k not in reserved and isinstance(v, dict)
        ]
        if not jobs:
            _add(rel, "error", "`.gitlab-ci.yml` defines no executable CI jobs.")
        for job_name, job_cfg in jobs:
            if "script" not in job_cfg and "trigger" not in job_cfg and "extends" not in job_cfg:
                _add(rel, "error", f"GitLab CI job `{job_name}` is missing a `script:` (or `trigger`/`extends`).")
            img = job_cfg.get("image")
            img_name = img if isinstance(img, str) else (img.get("name") if isinstance(img, dict) else "")
            if isinstance(img_name, str) and img_name.endswith(":latest"):
                _add(rel, "warning", f"GitLab CI job `{job_name}` uses unpinned `:latest` image ({img_name}).")

    # 3. Kubernetes manifests
    for kf in k8s_manifests:
        rel = kf.relative_to(repo_root).as_posix()
        try:
            docs = [d for d in yaml.safe_load_all(kf.read_text(encoding="utf-8")) if d is not None]
        except yaml.YAMLError as exc:
            _add(rel, "error", f"Invalid YAML syntax: {exc}")
            continue
        if not docs:
            _add(rel, "warning", "Kubernetes manifest is empty.")
            continue
        for idx, doc in enumerate(docs):
            if not isinstance(doc, dict):
                _add(rel, "error", f"Document #{idx + 1} is not a YAML mapping.")
                continue
            if not doc.get("apiVersion") or not doc.get("kind"):
                _add(rel, "error", f"Document #{idx + 1} is missing required `apiVersion` or `kind`.")
                continue
            kind = str(doc.get("kind"))
            if kind in _K8S_WORKLOAD_KINDS:
                pod_spec = (
                    doc.get("spec", {})
                    .get("template", {})
                    .get("spec", {})
                )
                if kind == "CronJob":
                    pod_spec = (
                        doc.get("spec", {})
                        .get("jobTemplate", {})
                        .get("spec", {})
                        .get("template", {})
                        .get("spec", {})
                    )
                containers = pod_spec.get("containers") if isinstance(pod_spec, dict) else None
                if not isinstance(containers, list) or not containers:
                    _add(rel, "error", f"{kind} manifest has no containers defined.")
                    continue
                for c in containers:
                    if not isinstance(c, dict):
                        continue
                    cname = c.get("name", "container")
                    sec = c.get("securityContext") or {}
                    if isinstance(sec, dict) and sec.get("privileged") is True:
                        _add(rel, "error", f"{kind} container `{cname}` sets `privileged: true`.")
                    if not c.get("resources"):
                        _add(rel, "warning", f"{kind} container `{cname}` has no `resources` requests/limits.")
                    if kind in {"Deployment", "StatefulSet"} and not c.get("readinessProbe"):
                        _add(rel, "warning", f"{kind} container `{cname}` is missing a `readinessProbe`.")
                    if str(c.get("image") or "").endswith(":latest"):
                        _add(rel, "warning", f"{kind} container `{cname}` uses unpinned `:latest` image tag.")

    return {
        "status": "completed",
        "errors_count": errors,
        "warnings_count": warnings,
        "findings": findings[:40],
    }


def _run_semgrep_iac(
    repo_root: Path,
    target_files: list[Path],
    env: dict[str, str],
    settings: Settings,
) -> dict[str, Any]:
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return {
            "status": "unavailable",
            "errors_count": 0,
            "warnings_count": 0,
            "findings": [],
            "findings_count": 0,
        }

    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        "p/dockerfile",
        "--config",
        "p/github-actions",
        "--config",
        "p/kubernetes",
        "--config",
        "p/secrets",
        "--json",
        "--quiet",
        "--metrics=off",
        *[str(p) for p in target_files],
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=settings.static_analysis_timeout_seconds,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return {
            "status": "error",
            "errors_count": 0,
            "warnings_count": 0,
            "findings": [],
            "findings_count": 0,
            "message": str(exc),
        }

    findings: list[dict[str, Any]] = []
    errors = 0
    warnings = 0
    for item in data.get("results", [])[: settings.max_semgrep_findings]:
        sev = str(item.get("extra", {}).get("severity", "WARNING")).upper()
        if sev == "ERROR":
            errors += 1
        else:
            warnings += 1
        raw_path = str(item.get("path", ""))
        with suppress(OSError, ValueError):
            raw_path = Path(raw_path).resolve().relative_to(repo_root).as_posix()
        findings.append(
            {
                "rule_id": item.get("check_id", "unknown"),
                "severity": sev,
                "file": raw_path,
                "line": item.get("start", {}).get("line"),
                "message": item.get("extra", {}).get("message", ""),
            }
        )

    return {
        "status": "completed",
        "errors_count": errors,
        "warnings_count": warnings,
        "findings_count": len(findings),
        "findings": findings,
    }
