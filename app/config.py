"""Configuration for the isolated Sandbox MCP service."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="Sandbox MCP Server")
    app_version: str = Field(default="1.2.0")
    log_level: str = Field(default="INFO")

    # Execution safety limits
    clone_timeout_seconds: int = Field(default=45, ge=5, le=180)
    static_analysis_timeout_seconds: int = Field(default=90, ge=10, le=300)
    test_install_timeout_seconds: int = Field(default=90, ge=10, le=300)
    test_run_timeout_seconds: int = Field(default=150, ge=10, le=300)
    java_cache_dir: str = Field(default="/cache/java")
    trivy_cache_dir: str = Field(default="/cache/trivy")
    trivy_timeout_seconds: int = Field(default=120, ge=15, le=300)
    trivy_db_refresh_hours: int = Field(default=6, ge=1, le=48)
    max_trivy_findings: int = Field(default=150, ge=10, le=500)
    max_output_chars: int = Field(default=6000, ge=500, le=30000)
    max_semgrep_findings: int = Field(default=25, ge=1, le=100)
    max_ruff_findings: int = Field(default=20, ge=1, le=100)
    semgrep_enabled: bool = Field(default=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
