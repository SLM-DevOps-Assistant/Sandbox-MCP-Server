"""FastAPI server for the isolated Sandbox MCP service (Static Analysis, Tests & Patch Verification)."""

from __future__ import annotations

import asyncio
import logging
import sys
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, status

from app.config import Settings, get_settings
from app.schemas import (
    GitRepoArgs,
    RepoToolArgs,
    ToolExecutionRequest,
    ToolExecutionResponse,
    TrivyScanArgs,
    ValidateDevOpsArgs,
    VerifyPatchArgs,
)
from app.services.devops_validator import validate_devops_repository
from app.services.git_clone import RepoCloneError, cloned_repository
from app.services.security_scanner import get_trivy_db_status, scan_repository_security
from app.services.static_analyzer import analyze_repository
from app.services.test_runner import apply_patch_and_run_tests, run_tests_in_repository

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stdout,
    format="%(asctime)s | %(levelname)-8s | sandbox_mcp | %(message)s",
)
logger = logging.getLogger("sandbox_mcp")

REGISTERED_TOOLS: list[dict[str, Any]] = [
    {
        "name": "run_static_analysis",
        "description": (
            "Clones a GitHub repository into an ephemeral sandbox and runs Semgrep (30+ languages "
            "security/bug checks), Lizard (multi-language cyclomatic complexity metrics), and Ruff "
            "(Python linting)."
        ),
        "parameters": RepoToolArgs.model_json_schema(),
    },
    {
        "name": "run_repository_tests",
        "description": (
            "Clones a GitHub repository into a sanitized sandbox, auto-detects the language/test "
            "framework (Python, JS/TS, Go, Java Maven/Gradle, C/C++), executes the test suite "
            "with coverage metrics, and returns structured pass/fail results."
        ),
        "parameters": RepoToolArgs.model_json_schema(),
    },
    {
        "name": "verify_patch_and_tests",
        "description": (
            "Clones a GitHub repository into an ephemeral sandbox, overlays proposed new test files "
            "and/or bug-fix patches, executes the full test suite with coverage, and reports "
            "whether every test passes before proposing changes to the user."
        ),
        "parameters": VerifyPatchArgs.model_json_schema(),
    },
    {
        "name": "validate_devops_configs",
        "description": (
            "Clones a GitHub repository into an ephemeral sandbox, optionally overlays proposed "
            "Dockerfiles, docker-compose files, GitHub Actions workflows, or Kubernetes manifests, "
            "and validates them using hadolint, actionlint (+ shellcheck), YAML/schema checks, "
            "and Semgrep IaC security rules."
        ),
        "parameters": ValidateDevOpsArgs.model_json_schema(),
    },
    {
        "name": "run_trivy_scan",
        "description": (
            "Clones a GitHub or GitLab repository into an ephemeral sandbox and runs Trivy "
            "filesystem security scanning for dependency CVEs, IaC misconfigurations, and exposed secrets."
        ),
        "parameters": TrivyScanArgs.model_json_schema(),
    },
]

app = FastAPI(
    title="Sandbox MCP Server",
    version="1.3.0",
    description="Isolated multi-language static analysis, test execution, patch verification, and DevOps/IaC validation MCP server.",
)


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip() or None
    return None


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "service": "sandbox_mcp", "tools": [t["name"] for t in REGISTERED_TOOLS]}


@app.get("/tools")
async def list_tools() -> dict[str, Any]:
    return {"tools": REGISTERED_TOOLS}


@app.get("/trivy/db-status")
async def trivy_db_status(settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, Any]:
    """Return cached Trivy vulnerability DB freshness and update timestamp."""
    return get_trivy_db_status(settings)


@app.post("/tools/execute", response_model=ToolExecutionResponse)
async def execute_tool(
    request: ToolExecutionRequest,
    settings: Annotated[Settings, Depends(get_settings)],
    authorization: Annotated[str | None, Header()] = None,
) -> ToolExecutionResponse:
    tool_name = request.name.strip()
    if tool_name not in {
        "run_static_analysis",
        "run_repository_tests",
        "verify_patch_and_tests",
        "validate_devops_configs",
        "run_trivy_scan",
    }:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown tool '{tool_name}'.",
        )

    try:
        args: GitRepoArgs
        if tool_name == "verify_patch_and_tests":
            args = VerifyPatchArgs.model_validate(request.arguments)
        elif tool_name == "validate_devops_configs":
            args = ValidateDevOpsArgs.model_validate(request.arguments)
        elif tool_name == "run_trivy_scan":
            args = TrivyScanArgs.model_validate(request.arguments)
        else:
            args = RepoToolArgs.model_validate(request.arguments)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    token = _extract_bearer_token(authorization)
    logger.info("Executing %s on %s (branch=%s, auth=%s)", tool_name, args.repo_url, args.branch, bool(token))

    def _run_sync() -> dict[str, Any]:
        with cloned_repository(
            args.repo_url,
            branch=args.branch,
            auth_token=token,
            timeout_seconds=settings.clone_timeout_seconds,
        ) as repo_dir:
            if tool_name == "run_static_analysis":
                result = analyze_repository(repo_dir, settings)
            elif tool_name == "verify_patch_and_tests":
                assert isinstance(args, VerifyPatchArgs)
                result = apply_patch_and_run_tests(
                    repo_dir,
                    args.files,
                    settings,
                    with_coverage=args.with_coverage,
                )
            elif tool_name == "validate_devops_configs":
                assert isinstance(args, ValidateDevOpsArgs)
                result = validate_devops_repository(
                    repo_dir,
                    args.files,
                    settings,
                )
            elif tool_name == "run_trivy_scan":
                assert isinstance(args, TrivyScanArgs)
                result = scan_repository_security(
                    repo_dir,
                    settings,
                    scanners=list(args.scanners),
                    skip_db_update=args.skip_db_update,
                )
            else:
                assert isinstance(args, RepoToolArgs)
                result = run_tests_in_repository(
                    repo_dir,
                    settings,
                    with_coverage=args.with_coverage,
                )
            return {"repo_url": args.repo_url, "branch": args.branch, **result}

    try:
        result_payload = await asyncio.to_thread(_run_sync)
    except RepoCloneError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Sandbox execution failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Sandbox execution failed: {exc}",
        ) from exc

    return ToolExecutionResponse(success=True, tool_name=tool_name, result=result_payload)
