# Sandbox MCP Server

Isolated multi-language static analysis and test execution MCP service for the **SLM DevOps Assistant**.

## Tools Exposed (`POST /tools/execute`)

1. **`run_static_analysis`**:
   - **Semgrep** (`semgrep scan --config auto`): Security, bug, and framework rules across 30+ languages & configs (Python, JS/TS, C/C++, Java, Go, Rust, Dockerfile, Terraform, K8s YAML, GitHub Actions).
   - **Lizard**: Multi-language Cyclomatic Complexity (CCN) & NLOC metrics.
   - **Ruff**: Fast static linting for Python codebases.
2. **`run_repository_tests`**:
   - Auto-detects Python (`pytest`/`unittest`), JavaScript/TypeScript (`npm test`), Go (`go test`), and C/C++ (`ctest`/`make test`).
   - Runs in a sanitized subprocess environment with strict timeouts and non-root execution (`sandboxuser`).

## Private Repository Support
Forward an `Authorization: Bearer <github_oauth_token>` header; credentials are passed via ephemeral Git HTTP headers and never written to disk or leaked into test environments.
