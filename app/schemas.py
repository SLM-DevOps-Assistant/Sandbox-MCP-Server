"""Pydantic schemas for Sandbox MCP tool discovery and execution."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

_GIT_REPO_URL_RE = re.compile(
    r"^https://(?:www\.)?(?:github\.com|gitlab\.com)/([A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)(?:\.git)?/?$"
)
_BLOCKED_PATCH_PREFIXES = (".git/", ".github/workflows/")
_BLOCKED_PATCH_BASENAMES = (".env", ".env.local", ".env.production")
_ALLOWED_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template"}
_DEVOPS_DIRS = {"k8s", "kubernetes", "deploy", "deployment", "infra", "helm", "ops", "nginx"}
_DEVOPS_EXACT_NAMES = {
    "dockerfile",
    ".dockerignore",
    ".gitlab-ci.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "nginx.conf",
    "procfile",
    "render.yaml",
    "fly.toml",
    "makefile",
    ".env.example",
    ".env.sample",
    ".env.template",
}


def is_allowed_devops_path(file_path: str) -> bool:
    """Allow strictly DevOps/CI/Deployment configs while blocking app source and secret files."""
    raw = file_path.strip()
    if not raw or raw.startswith("/") or "\\" in raw:
        return False
    posix = PurePosixPath(raw)
    if posix.is_absolute() or ".." in posix.parts:
        return False

    lower = raw.lower()
    name = posix.name.lower()

    if lower == ".git" or lower.startswith(".git/"):
        return False
    if name.endswith((".pem", ".key", ".p12", ".pfx", ".jks")) or name.startswith("id_rsa"):
        return False
    if (name == ".env" or name.startswith(".env.")) and name not in _ALLOWED_ENV_TEMPLATES:
        return False

    if name in _DEVOPS_EXACT_NAMES:
        return True
    if name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return True
    if name.startswith(("docker-compose.", "compose.")) and name.endswith(
        (".yml", ".yaml")
    ):
        return True
    if name.startswith("nginx") and name.endswith(".conf"):
        return True
    if lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml")):
        return True
    if posix.parts and posix.parts[0].lower() in _DEVOPS_DIRS:
        return name.endswith((".yml", ".yaml", ".conf", ".json", ".toml", ".tpl", ".sh"))
    return False


class GitRepoArgs(BaseModel):
    """Shared validated repository URL and branch arguments for sandbox tools."""

    repo_url: str = Field(
        ...,
        description="GitHub or GitLab repository HTTPS URL (e.g., https://github.com/owner/repo or https://gitlab.com/group/repo).",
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
        if not _GIT_REPO_URL_RE.match(cleaned):
            raise ValueError(
                f"Invalid Git repository URL: '{value}'. "
                "Expected https://github.com/<owner>/<repo> or https://gitlab.com/<group>/<project>."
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


class RepoToolArgs(GitRepoArgs):
    """Arguments accepted by `run_static_analysis` and `run_repository_tests`."""

    with_coverage: bool = Field(
        default=True,
        description="Collect line coverage metrics when supported (Python pytest-cov, Java JaCoCo).",
    )


class TrivyScanArgs(GitRepoArgs):
    """Arguments accepted by `run_trivy_scan`."""

    scanners: list[Literal["vuln", "misconfig", "secret"]] = Field(
        default_factory=lambda: ["vuln", "misconfig", "secret"],
        min_length=1,
        description="Trivy scanner modules to run against the repository filesystem.",
    )
    skip_db_update: bool | None = Field(
        default=None,
        description="Optional override to skip Trivy DB refresh; defaults to automatic 6-hour cache TTL.",
    )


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


class DevOpsPatchFile(BaseModel):
    """A proposed DevOps/CI/Deployment file overlaid onto the cloned repo for validation."""

    path: str = Field(..., min_length=1, max_length=256, description="Relative DevOps file path.")
    content: str = Field(..., description="Full text content of the DevOps config file.")

    @field_validator("path")
    @classmethod
    def validate_devops_path(cls, value: str) -> str:
        cleaned = value.strip().lstrip("/")
        if not is_allowed_devops_path(cleaned):
            raise ValueError(
                f"Refused non-DevOps or protected file path '{value}'. "
                "Allowed: Dockerfile*, .dockerignore, docker-compose*.yml, "
                ".github/workflows/*.yml, k8s/**, deploy/**, infra/**, nginx*.conf, .env.example."
            )
        return cleaned


class VerifyPatchArgs(RepoToolArgs):
    """Arguments accepted by `verify_patch_and_tests`."""

    files: list[PatchFile] = Field(
        default_factory=list,
        max_length=20,
        description="List of proposed test files and/or bug-fix files to overlay before running tests.",
    )


class ValidateDevOpsArgs(RepoToolArgs):
    """Arguments accepted by `validate_devops_configs`."""

    files: list[DevOpsPatchFile] = Field(
        default_factory=list,
        max_length=20,
        description=(
            "Optional list of proposed DevOps/CI/Deployment files to overlay before validating. "
            "Omit or leave empty to audit existing DevOps files in the repository."
        ),
    )


class ToolExecutionRequest(BaseModel):
    name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolExecutionResponse(BaseModel):
    success: bool = True
    tool_name: str
    result: dict[str, Any]
