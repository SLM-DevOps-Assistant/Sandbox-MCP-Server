"""Pydantic schemas for Sandbox MCP tool discovery and execution."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, Field, field_validator

_GITHUB_URL_RE = re.compile(
    r"^https://(?:www\.)?github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)(?:\.git)?/?$"
)
_BLOCKED_PATCH_PREFIXES = (".git/", ".github/workflows/")
_BLOCKED_PATCH_BASENAMES = (".env", ".env.local", ".env.production")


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
    with_coverage: bool = Field(
        default=True,
        description="When running Python tests, collect line coverage metrics via pytest-cov.",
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


class PatchFile(BaseModel):
    """A proposed new or modified file overlaid onto the cloned repository for verification."""

    path: str = Field(..., min_length=1, max_length=256, description="Relative path inside the repository.")
    content: str = Field(..., description="Full text content of the proposed file.")

    @field_validator("path")
    @classmethod
    def validate_safe_relative_path(cls, value: str) -> str:
        cleaned = value.strip().lstrip("/")
        if not cleaned:
            raise ValueError("Patch file path cannot be empty.")
        posix = PurePosixPath(cleaned)
        if posix.is_absolute() or ".." in posix.parts:
            raise ValueError(f"Unsafe patch file path (path traversal refused): '{value}'")
        lower = cleaned.lower()
        if any(lower.startswith(prefix) for prefix in _BLOCKED_PATCH_PREFIXES):
            raise ValueError(f"Modifying protected path '{value}' is not permitted.")
        if posix.name.lower() in _BLOCKED_PATCH_BASENAMES or lower.endswith((".pem", ".key")):
            raise ValueError(f"Modifying secret/env file '{value}' is not permitted.")
        return cleaned


class VerifyPatchArgs(RepoToolArgs):
    """Arguments accepted by `verify_patch_and_tests`."""

    files: list[PatchFile] = Field(
        default_factory=list,
        max_length=20,
        description="List of proposed test files and/or bug-fix files to overlay before running tests.",
    )


class ToolExecutionRequest(BaseModel):
    name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolExecutionResponse(BaseModel):
    success: bool = True
    tool_name: str
    result: dict[str, Any]
