"""Pydantic schemas for Sandbox MCP tool discovery and execution."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field, field_validator

_GITHUB_URL_RE = re.compile(
    r"^https://(?:www\.)?github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)(?:\.git)?/?$"
)


class RepoToolArgs(BaseModel):
    """Arguments accepted by `run_static_analysis` and `run_repository_tests`."""

    repo_url: str = Field(
        ...,
        description="GitHub repository HTTPS URL (e.g., https://github.com/owner/repo).",
    )
    branch: str | None = Field(
        default=None,
        max_length=128,
        description="Optional branch or tag name to check out.",
    )

    @field_validator("repo_url")
    @classmethod
    def validate_github_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not _GITHUB_URL_RE.match(cleaned):
            raise ValueError(
                f"Invalid GitHub repository URL: '{value}'. "
                "Expected https://github.com/<owner>/<repo>."
            )
        return cleaned.rstrip("/").removesuffix(".git")

    @field_validator("branch")
    @classmethod
    def validate_branch(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if cleaned.startswith("-") or any(ch in cleaned for ch in (" ", ";", "&", "|", "`", "$")):
            raise ValueError(f"Invalid git branch/ref: '{value}'")
        return cleaned


class ToolExecutionRequest(BaseModel):
    name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolExecutionResponse(BaseModel):
    success: bool = True
    tool_name: str
    result: dict[str, Any]
