"""Security and supply-chain isolation tests for Sandbox MCP Server."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from app.config import Settings
from app.schemas import PatchFile, RepoToolArgs
from app.services.git_clone import cloned_repository, sanitized_env
from app.services.test_runner import apply_patch_and_run_tests


@pytest.mark.parametrize(
    "malicious_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://user:secret@github.com/org/repo",
        "https://evil.attacker.com/org/repo",
        "ssh://git@github.com/org/repo.git",
    ],
)
def test_ssrf_and_non_vcs_urls_rejected(malicious_url: str) -> None:
    with pytest.raises(ValueError, match="Invalid Git repository URL"):
        RepoToolArgs(repo_url=malicious_url)


def test_sanitized_env_strips_host_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-secret-value")
    env = sanitized_env(str(tmp_path))
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "DEEPSEEK_API_KEY" not in env
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["SEMGREP_SEND_METRICS"] == "off"


def test_git_clone_disables_symlinks_file_protocol_and_submodules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(cmd)
        target_dir = Path(cmd[-1])
        target_dir.mkdir(parents=True, exist_ok=True)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)

    with cloned_repository("https://github.com/octocat/Hello-World", branch="main"):
        pass

    assert len(captured_cmds) == 1
    cmd_str = " ".join(captured_cmds[0])
    assert "core.symlinks=false" in cmd_str
    assert "protocol.file.allow=never" in cmd_str
    assert "--no-recurse-submodules" in captured_cmds[0]


def test_apply_patch_rejects_path_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsafe patch file path"):
        PatchFile(path="../../etc/cron.d/pwn", content="* * * * * root id")

    # Even if constructed directly, apply_patch_and_run_tests rejects escaping root
    bypass = PatchFile.model_construct(path="../../outside.txt", content="nope")
    with pytest.raises(ValueError, match="escapes repository root"):
        apply_patch_and_run_tests(tmp_path, [bypass], Settings())

