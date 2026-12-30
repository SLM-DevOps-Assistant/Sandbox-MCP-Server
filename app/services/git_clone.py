"""Secure ephemeral shallow cloning with optional Bearer/OAuth auth for private repos."""

from __future__ import annotations

import base64
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory


class RepoCloneError(RuntimeError):
    """Raised when cloning a repository fails (e.g., private repo without OAuth or timeout)."""


def sanitized_env(home_dir: str) -> dict[str, str]:
    """Build a minimal subprocess environment with zero host secrets or tokens."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home_dir,
        "TMPDIR": home_dir,
        "LANG": "C.UTF-8",
        "CI": "true",
        "GIT_TERMINAL_PROMPT": "0",
        "SEMGREP_SEND_METRICS": "off",
    }
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        env["JAVA_HOME"] = java_home
    return env


@contextmanager
def cloned_repository(
    repo_url: str,
    *,
    branch: str | None = None,
    auth_token: str | None = None,
    timeout_seconds: int = 45,
) -> Iterator[Path]:
    """
    Shallow-clone a GitHub repository into an auto-cleaned ephemeral directory.

    Credentials are passed strictly via an ephemeral HTTP Authorization header and never
    embedded into the clone URL or persisted inside `.git/config`.
    """
    with TemporaryDirectory(prefix="sandbox_repo_") as tmp_root:
        repo_dir = Path(tmp_root) / "repo"
        env = sanitized_env(tmp_root)

        cmd: list[str] = ["git", "-c", "core.symlinks=false", "-c", "protocol.file.allow=never"]
        if auth_token:
            # GitLab uses oauth2:<token> while GitHub uses x-access-token:<token>
            auth_user = "oauth2" if "gitlab.com/" in repo_url.lower() else "x-access-token"
            basic = base64.b64encode(f"{auth_user}:{auth_token}".encode()).decode("ascii")
            cmd.extend(["-c", f"http.extraheader=AUTHORIZATION: basic {basic}"])

        cmd.extend(["clone", "--depth", "1", "--single-branch", "--no-recurse-submodules"])
        if branch:
            cmd.extend(["--branch", branch])
        cmd.extend(["--", f"{repo_url}.git", str(repo_dir)])

        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RepoCloneError(
                f"Timed out cloning repository after {timeout_seconds}s."
            ) from exc

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "git clone failed").strip()
            if auth_token:
                err = err.replace(auth_token, "[REDACTED]")
            lower = err.lower()
            if (
                "authentication failed" in lower
                or "repository not found" in lower
                or "could not read username" in lower
            ):
                provider_name = "GitLab" if "gitlab.com/" in repo_url.lower() else "GitHub"
                raise RepoCloneError(
                    "Repository not found or authentication failed (401/404). "
                    f"If this is a private repository, connect {provider_name} OAuth."
                )
            raise RepoCloneError(f"Failed to clone repository: {err[:400]}")

        yield repo_dir
