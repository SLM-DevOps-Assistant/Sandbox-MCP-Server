"""FastAPI server for the isolated Sandbox MCP service (Static Analysis & Test Execution)."""

from __future__ import annotations

import asyncio
import logging
import sys
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status

from app.config import Settings, get_settings
from app.schemas import RepoToolArgs, ToolExecutionRequest, ToolExecutionResponse
from app.services.git_clone import RepoCloneError, cloned_repository
from app.services.static_analyzer import analyze_repository
from app.services.test_runner import run_tests_in_repository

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
            "framework (Python, JS/TS, Go, C/C++), executes the test suite, and returns results."
        ),
        "parameters": RepoToolArgs.model_json_schema(),
    },
]

app = FastAPI(
    title="Sandbox MCP Server",
    version="1.0.0",
    description="Isolated multi-language static analysis and test execution MCP server.",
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


@app.post("/tools/execute", response_model=ToolExecutionResponse)
async def execute_tool(
    request: ToolExecutionRequest,
    authorization: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> ToolExecutionResponse:
    tool_name = request.name.strip()
    if tool_name not in {"run_static_analysis", "run_repository_tests"}:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown tool '{tool_name}'.",
        )

    try:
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
            else:
                result = run_tests_in_repository(repo_dir, settings)
            return {"repo_url": args.repo_url, "branch": args.branch, **result}

    try:
        result_payload = await asyncio.to_thread(_run_sync)
    except RepoCloneError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Exception as exc:
        logger.error("Sandbox execution failed: %s", exc, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Sandbox execution failed: {exc}",
        ) from exc

    return ToolExecutionResponse(success=True, tool_name=tool_name, result=result_payload)
