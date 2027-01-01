# Sandbox MCP Server

> Isolated, non-root, polyglot execution engine for **BIMO CODE** — an SLM-powered Software and DevOps Engineer that can run locally — providing multi-language static analysis, automated test execution with coverage, patch self-verification, DevOps/IaC validation, and Trivy security scanning.

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![Non-Root Container](https://img.shields.io/badge/security-non--root%20(UID%2010001)-brightgreen.svg)](#security--isolation-model)

---

## Table of Contents

1. [Overview & Role in BIMO CODE](#overview--role-in-bimo-code)
2. [Architecture](#architecture)
3. [Quick Start](#quick-start)
4. [HTTP API Reference](#http-api-reference)
   - [Authentication](#authentication)
   - [Endpoints](#endpoints)
   - [Error Handling](#error-handling)
5. [Tool Reference](#tool-reference)
   - [1. `run_static_analysis`](#1-run_static_analysis)
   - [2. `run_repository_tests`](#2-run_repository_tests)
   - [3. `verify_patch_and_tests`](#3-verify_patch_and_tests)
   - [4. `validate_devops_configs`](#4-validate_devops_configs)
   - [5. `run_trivy_scan`](#5-run_trivy_scan)
6. [Security & Isolation Model](#security--isolation-model)
7. [Configuration Reference](#configuration-reference)
8. [Deployment & Caching](#deployment--caching)
9. [Integration with Agent Orchestrator](#integration-with-agent-orchestrator)
10. [Development & Testing](#development--testing)
11. [Troubleshooting](#troubleshooting)

---

## Overview & Role in BIMO CODE

**BIMO CODE** is a local-first **SLM Software and DevOps Engineer** powered by a Small Language Model (SLM) that can run locally (via Ollama, vLLM, or another OpenAI-compatible inference server). It orchestrates four specialist LangGraph agents (`code_analyst`, `documentation_agent`, `test_debug_agent`, and `devops_agent`) alongside an automated background security scanner (`scanner_worker`).

Because small models and autonomous agents should never execute untrusted repository code, compilers, or linters inside the main orchestrator process, **Sandbox MCP Server (`sandbox_mcp`)** isolates all code-execution workloads into a dedicated, hardened container exposed over HTTP on port **`8083`**.

### Core Capabilities

| Capability | Engines / Toolchains | Exposed Tool | Primary Consumers |
| --- | --- | --- | --- |
| **Multi-Language Static Analysis (SAST & Metrics)** | Semgrep (`p/default`, `p/secrets`), Lizard (CCN/NLOC), Ruff | `run_static_analysis` | `code_analyst` |
| **Polyglot Test Execution & Coverage** | `pytest` + `pytest-cov`, `unittest`, Maven/Gradle + JaCoCo, `npm test`, `go test`, CMake/CTest, `make test` | `run_repository_tests` | `code_analyst`, `test_debug_agent` |
| **Patch Self-Verification** | Ephemeral file overlay + full polyglot test suite & coverage re-run | `verify_patch_and_tests` | `test_debug_agent` |
| **DevOps, CI/CD & IaC Validation** | `hadolint`, `actionlint` (+ `shellcheck`), PyYAML structural/security rules, Semgrep IaC | `validate_devops_configs` | `devops_agent` |
| **Filesystem Security Scanning** | Trivy (`vuln`, `misconfig`, `secret`) with persistent DB cache & deterministic fingerprinting | `run_trivy_scan` | `scanner_worker`, `agent_orchestrator` |

---

## Architecture

Every tool invocation runs inside an auto-cleaned ephemeral directory (`TemporaryDirectory(prefix="sandbox_repo_")`) offloaded from FastAPI's async event loop via `asyncio.to_thread()`. No repository source code or OAuth credentials persist after a request completes.

```mermaid
flowchart LR
    subgraph Clients["Orchestration Layer"]
        ORCH["Agent Orchestrator (:8000)\nLangGraph Specialist Agents"]
        WORKER["Scanner Worker\nScheduled Security Scans"]
    end

    subgraph Sandbox["Sandbox MCP Server (:8083) — Non-Root (UID 10001)"]
        API["FastAPI Gateway\n/health | /tools | /trivy/db-status | /tools/execute"]
        VAL["Pydantic Guards\nURL / Branch / Path Allow-Lists"]
        CLONE["git_clone.py\nEphemeral Shallow Clone\nSanitized Subprocess Env"]

        subgraph Services["Execution Services"]
            SA["static_analyzer.py\nSemgrep · Lizard · Ruff"]
            TR["test_runner.py\nPython · Java · Node · Go · C/C++"]
            DV["devops_validator.py\nhadolint · actionlint · YAML · Semgrep IaC"]
            SC["security_scanner.py\nTrivy FS (CVEs · IaC · Secrets)"]
        end

        CACHE[("Persistent Volumes\n/cache/java (m2, gradle)\n/cache/trivy (vuln DB)")]
    end

    VCS["GitHub / GitLab\n(HTTPS + Ephemeral Auth Header)"]

    ORCH -->|"POST /tools/execute\nBearer OAuth Token"| API
    WORKER -->|"POST /tools/execute\nGET /trivy/db-status"| API
    API --> VAL --> CLONE
    CLONE <-->|"git clone --depth 1"| VCS
    CLONE --> SA & TR & DV & SC
    TR <--> CACHE
    SC <--> CACHE
```

### Container Runtime Stack

The multi-stage [Dockerfile](Dockerfile) (`python:3.12-slim`) separates build dependencies and binary downloads from the runtime image (keeping `curl` and `tar` out of production):

- **Python runtime (`/opt/venv`)**: Python 3.12, FastAPI, Uvicorn, Pydantic v2, `semgrep`, `lizard`, `ruff`, `pytest`, `pytest-cov`, `pyyaml`.
- **Pinned DevOps & Security binaries (`/usr/local/bin`)**:
  - `hadolint` `v2.12.0`
  - `actionlint` `v1.7.7` (paired with `shellcheck`)
  - `trivy` `v0.77.0`
- **Polyglot build & test runtimes**: `git`, `build-essential`, `cmake`, `nodejs`, `npm`, `golang-go`, `default-jdk-headless`, `maven`.

---

## Quick Start

### Option 1: Docker Compose (Recommended — Full Platform)

From the workspace root:

```bash
docker compose up --build sandbox-mcp
```

Verify the service is healthy:

```bash
curl -s http://localhost:8083/health | jq
```

### Option 2: Standalone Docker Container

```bash
cd sandbox_mcp
docker build -t sandbox-mcp:local .

docker run --rm -p 8083:8083 \
  --security-opt no-new-privileges:true \
  --memory 2g \
  --cpus 2.0 \
  -v sandbox_java_cache:/cache/java \
  -v sandbox_trivy_cache:/cache/trivy \
  sandbox-mcp:local
```

### Option 3: Local Python Development

> **Note:** Running outside the Docker image requires installing the desired native binaries (`git`, `semgrep`, `ruff`, `hadolint`, `actionlint`, `shellcheck`, `trivy`, `mvn`, `go`, `node`, `cmake`) on your host `PATH`. Missing optional binaries degrade gracefully to `"status": "unavailable"` or `"runtime_unavailable"`.

```bash
cd sandbox_mcp
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

uvicorn app.main:app --host 0.0.0.0 --port 8083 --reload
```

---

## HTTP API Reference

**Base URL (default):** `http://localhost:8083`  
**OpenAPI / Swagger UI:** `http://localhost:8083/docs`

### Authentication

Public repositories require no authentication header.

To access **private GitHub or GitLab repositories**, forward an OAuth token, Personal Access Token (PAT), or GitHub App installation token using the standard `Authorization` header:

```http
Authorization: Bearer <token>
```

- For `github.com` URLs, the token is sent to Git as `x-access-token:<token>` via an ephemeral `http.extraheader`.
- For `gitlab.com` URLs, the token is sent to Git as `oauth2:<token>` via an ephemeral `http.extraheader`.
- Tokens are **never** written to disk, embedded in `.git/config`, logged, or exposed to test subprocesses.

### Endpoints

#### `GET /health`

Liveness and readiness probe used by Docker `HEALTHCHECK` and Kubernetes probes.

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "service": "sandbox_mcp",
  "tools": [
    "run_static_analysis",
    "run_repository_tests",
    "verify_patch_and_tests",
    "validate_devops_configs",
    "run_trivy_scan"
  ]
}
```

---

#### `GET /tools`

Returns the machine-readable catalog of all registered tools, including their descriptions and Pydantic-generated JSON Schemas (`parameters`) for LLM/agent tool discovery.

**Response (`200 OK`):**
```json
{
  "tools": [
    {
      "name": "run_static_analysis",
      "description": "Clones a GitHub repository into an ephemeral sandbox and runs Semgrep ...",
      "parameters": { "type": "object", "properties": { ... }, "required": ["repo_url"] }
    }
  ]
}
```

---

#### `GET /trivy/db-status`

Inspects the cached Trivy vulnerability database metadata (`/cache/trivy/db/metadata.json`) without invoking a scan. Used by `scanner_worker` to skip redundant scheduled scans when neither the repository `HEAD` commit nor the Trivy DB has changed.

**Response (`200 OK`):**
```json
{
  "db_present": true,
  "version": 2,
  "updated_at": "2026-12-31T12:00:00+00:00",
  "next_refresh_at": "2026-12-31T18:00:00+00:00",
  "is_fresh": true
}
```

When the DB has not been downloaded yet, returns `db_present: false`, `updated_at: null`, `next_refresh_at: null`, `is_fresh: false`.

---

#### `POST /tools/execute`

Executes a registered sandbox tool against a target GitHub or GitLab repository.

**Request Body (`ToolExecutionRequest`):**
```json
{
  "name": "<tool_name>",
  "arguments": { ... }
}
```

**Response Body (`ToolExecutionResponse`, `200 OK`):**
```json
{
  "success": true,
  "tool_name": "<tool_name>",
  "result": {
    "repo_url": "https://github.com/owner/repo",
    "branch": "main",
    "...": "..."
  }
}
```

### Error Handling

| HTTP Status | Cause | Example Response `detail` |
| --- | --- | --- |
| `400 Bad Request` | `RepoCloneError` — repository not found, private repo missing OAuth token, invalid branch, or clone timeout (`CLONE_TIMEOUT_SECONDS`). | `"Repository not found or authentication failed (401/404). If this is a private repository, connect GitHub OAuth."` |
| `404 Not Found` | Unknown `name` in `POST /tools/execute`. | `"Unknown tool 'unknown_tool'."` |
| `422 Unprocessable Entity` | Pydantic schema validation failure (non-GitHub/GitLab URL, SSRF attempt, unsafe branch characters, path traversal, blocked secret/workflow path, >20 patch files, empty `scanners`). | `"Invalid Git repository URL: 'http://169.254.169.254/...'"` |
| `500 Internal Server Error` | Unhandled runtime error during execution (e.g., Trivy scan timeout or non-zero exit). | `"Sandbox execution failed: Trivy security scan timed out after 120s."` |

---

## Tool Reference

All five tools share the base repository arguments (`GitRepoArgs`):

| Field | Type | Required | Constraints | Description |
| --- | --- | --- | --- | --- |
| `repo_url` | `string` | Yes | HTTPS `github.com` or `gitlab.com` URL only (`.git` suffix and trailing `/` are normalized away) | Repository HTTPS URL, e.g. `https://github.com/owner/repo` or `https://gitlab.com/group/sub/project`. |
| `branch` | `string \| null` | No | Max 128 chars; cannot start with `-` or contain spaces, `;`, `&`, `\|`, `` ` ``, `$` | Optional branch or tag to check out. Defaults to the repository's default branch. |

---

### 1. `run_static_analysis`

Clones the repository into an ephemeral sandbox and executes three static analysis engines **without compiling or running repository code**:

1. **Lizard** — Computes multi-language Cyclomatic Complexity (`ccn`), Non-Commenting Lines of Code (`nloc`), and function parameter counts across 20+ languages (Python, JS/TS, Java, C/C++, Go, Rust, etc.). Flags up to 10 functions with `ccn >= 8` (or the top 5 functions overall if none reach 8).
2. **Semgrep** — Runs `semgrep scan --config p/default --config p/secrets --metrics=off` across 30+ languages and frameworks, sorting findings by severity (`ERROR` → `WARNING` → `INFO`), file, and line, including CWE metadata.
3. **Ruff** — Runs `ruff check --no-cache --output-format json --no-fix` (30s timeout) for Python linting. Automatically skipped (`"status": "skipped"`) when no `.py` files are present.

Ignored directories during analysis: `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.next`, `vendor`, `target`.

#### Parameters (`RepoToolArgs`)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `repo_url` | `string` | Yes | — | GitHub or GitLab HTTPS URL. |
| `branch` | `string \| null` | No | `null` | Optional branch or tag. |
| `with_coverage` | `boolean` | No | `true` | Inherited from `RepoToolArgs`; unused by static analysis. |

#### Example Request

```bash
curl -s -X POST http://localhost:8083/tools/execute \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -d '{
    "name": "run_static_analysis",
    "arguments": {
      "repo_url": "https://github.com/octocat/Hello-World",
      "branch": "main"
    }
  }' | jq
```

#### Example Response

```json
{
  "success": true,
  "tool_name": "run_static_analysis",
  "result": {
    "repo_url": "https://github.com/octocat/Hello-World",
    "branch": "main",
    "complexity": {
      "files_analyzed": 12,
      "total_nloc": 845,
      "total_functions": 34,
      "average_ccn": 3.41,
      "max_ccn": 11,
      "top_complex_functions": [
        {
          "file": "app/parser.py",
          "function": "parse_ast",
          "line": 42,
          "nloc": 58,
          "ccn": 11,
          "parameters": 3
        }
      ]
    },
    "semgrep": {
      "status": "completed",
      "findings_count": 1,
      "truncated": false,
      "findings": [
        {
          "severity": "WARNING",
          "rule_id": "python.lang.security.audit.subprocess-shell-true",
          "file": "app/runner.py",
          "line": 19,
          "message": "Found subprocess call with shell=True...",
          "cwe": ["CWE-78: Improper Neutralization of Special Elements used in an OS Command"]
        }
      ]
    },
    "ruff": {
      "status": "completed",
      "findings_count": 2,
      "truncated": false,
      "findings": [
        {
          "code": "F401",
          "file": "app/utils.py",
          "line": 3,
          "message": "`os` imported but unused"
        }
      ]
    }
  }
}
```

> **Note:** Semgrep findings are capped at `MAX_SEMGREP_FINDINGS` (default `25`) and Ruff findings at `MAX_RUFF_FINDINGS` (default `20`), with `"truncated": true` indicating additional findings exist. Set `SEMGREP_ENABLED=false` to disable Semgrep (`"status": "disabled"`).

---

### 2. `run_repository_tests`

Clones the repository, automatically detects the language and test framework, installs dependencies safely, runs the test suite in a sanitized environment, and collects structured line coverage when supported.

#### Stack Detection Priority & Behavior

| Priority | Stack | Detection Signal | Install / Build Step | Test Command | Coverage Support |
| --- | --- | --- | --- | --- | --- |
| 1 | **Python** | `test_*.py`, `*_test.py`, or any file under `tests/` | Creates isolated venv (`--system-site-packages`) and installs `requirements-dev.txt` (preferred) or `requirements.txt` | `pytest -B -q --tb=short --maxfail=10` (falls back to `unittest discover -v` if pytest exits with code `5`) | `pytest-cov` JSON report targeting `src/`, `app/`, or `.` |
| 2 | **JavaScript / TypeScript** | `package.json` with a non-placeholder `scripts.test` | `npm ci --ignore-scripts --no-audit --no-fund` (if `package-lock.json` exists) else `npm install --ignore-scripts ...` | `npm test` | Stdout output only |
| 3 | **Go** | `go.mod` | Automatic via `go test` (isolated `GOPATH`/`GOCACHE`) | `go test -v -cover ./...` | Printed in stdout |
| 4 | **C / C++** | `CMakeLists.txt` containing `enable_testing`/`add_test`, or `Makefile` with `test:` target | `cmake -B build -S .` && `cmake --build build -j2` | `ctest --test-dir build --output-on-failure` or `make test` | Stdout output only |
| 5 | **Java (Maven)** | `pom.xml` | Resolved via persistent `/cache/java/m2` (`MAVEN_OPTS=-Xmx768m`) | `./mvnw` (or `mvn`) `-B -ntp test` | Auto-injects `org.jacoco:jacoco-maven-plugin:0.8.12` (falls back cleanly to `mvn -B test` if JaCoCo fails before tests run) |
| 6 | **Java (Gradle)** | `build.gradle` or `build.gradle.kts` | Resolved via persistent `/cache/java/gradle` (`GRADLE_OPTS=-Xmx768m -Dorg.gradle.daemon=false`) | `./gradlew` (or `gradle`) `--no-daemon --console=plain test` | Runs `jacocoTestReport` if `jacoco` is configured in the Gradle build file |
| 7 | **Rust** | `Cargo.toml` | — | Returns `"status": "runtime_unavailable"` (slim image) | — |

If no test suite is matched, returns `"status": "no_tests_found"` with a best-effort `"detected_stack"`.

#### Parameters (`RepoToolArgs`)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `repo_url` | `string` | Yes | — | GitHub or GitLab HTTPS URL. |
| `branch` | `string \| null` | No | `null` | Optional branch or tag. |
| `with_coverage` | `boolean` | No | `true` | Collect structured line coverage metrics when supported (Python `pytest-cov`, Java `JaCoCo`). |

#### Example Request

```bash
curl -s -X POST http://localhost:8083/tools/execute \
  -H "Content-Type: application/json" \
  -d '{
    "name": "run_repository_tests",
    "arguments": {
      "repo_url": "https://github.com/owner/python-service",
      "with_coverage": true
    }
  }' | jq
```

#### Example Response

```json
{
  "success": true,
  "tool_name": "run_repository_tests",
  "result": {
    "repo_url": "https://github.com/owner/python-service",
    "branch": null,
    "status": "passed",
    "detected_stack": "python",
    "command": "pytest -q --tb=short --cov",
    "exit_code": 0,
    "install_note": null,
    "output": "12 passed in 0.84s",
    "coverage": {
      "percent_covered": 88.5,
      "covered_lines": 115,
      "num_statements": 130,
      "files": [
        {
          "file": "src/pricing.py",
          "percent_covered": 75.0,
          "covered_lines": 15,
          "num_statements": 20,
          "missing_lines": [18, 19, 24, 25, 31]
        }
      ]
    }
  }
}
```

**Possible `status` values:** `"passed"`, `"failed"`, `"timeout"`, `"no_tests_found"`, `"runtime_unavailable"`.  
Coverage `files` includes up to 15 non-test source files sorted from lowest to highest `percent_covered`, with up to 30 `missing_lines` per file.

---

### 3. `verify_patch_and_tests`

Enables **self-healing code and test generation**: clones the repository, overlays up to 20 proposed new or modified files (bug fixes and/or unit tests) onto the ephemeral workspace, clears adjacent Python `__pycache__` directories to prevent stale `.pyc` collisions, and executes `run_repository_tests` with coverage.

#### Parameters (`VerifyPatchArgs`)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `repo_url` | `string` | Yes | — | GitHub or GitLab HTTPS URL. |
| `branch` | `string \| null` | No | `null` | Optional branch or tag. |
| `with_coverage` | `boolean` | No | `true` | Collect structured line coverage metrics after applying patches. |
| `files` | `list[PatchFile]` | No | `[]` | Up to **20** files to overlay before running tests. Each item requires `path` (relative, 1–256 chars) and `content` (full file text). |

#### Path Restrictions (`PatchFile`)

To prevent tampering with CI pipelines, secrets, or host files, `PatchFile` rejects:
- Absolute paths or `..` path traversal segments.
- `.git/*` and `.github/workflows/*`.
- `.env`, `.env.local`, `.env.production`.
- Private keys (`*.pem`, `*.key`).

#### Example Request

```bash
curl -s -X POST http://localhost:8083/tools/execute \
  -H "Content-Type: application/json" \
  -d '{
    "name": "verify_patch_and_tests",
    "arguments": {
      "repo_url": "https://github.com/owner/python-service",
      "with_coverage": true,
      "files": [
        {
          "path": "src/math_ops.py",
          "content": "def discount(price, pct):\n    return price * (1 - pct / 100.0)\n"
        },
        {
          "path": "tests/test_math_ops.py",
          "content": "from src.math_ops import discount\n\ndef test_discount():\n    assert discount(100, 20) == 80\n"
        }
      ]
    }
  }' | jq
```

#### Example Response

Returns the exact same payload as `run_repository_tests`, plus `applied_files`:

```json
{
  "success": true,
  "tool_name": "verify_patch_and_tests",
  "result": {
    "repo_url": "https://github.com/owner/python-service",
    "branch": null,
    "applied_files": ["src/math_ops.py", "tests/test_math_ops.py"],
    "status": "passed",
    "detected_stack": "python",
    "command": "pytest -q --tb=short --cov",
    "exit_code": 0,
    "install_note": null,
    "output": "1 passed in 0.12s",
    "coverage": {
      "percent_covered": 100.0,
      "covered_lines": 2,
      "num_statements": 2,
      "files": [
        {
          "file": "src/math_ops.py",
          "percent_covered": 100.0,
          "covered_lines": 2,
          "num_statements": 2,
          "missing_lines": []
        }
      ]
    }
  }
}
```

---

### 4. `validate_devops_configs`

Audits existing DevOps/CI/Deployment configurations in a repository—or validates newly drafted configurations before committing them—using a 4-stage pipeline:

1. **`hadolint` (`v2.12.0`)** — Lints all discovered Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.dockerfile`) for best practices, pinning, and security issues.
2. **`actionlint` (`v1.7.7`) + `shellcheck`** — Validates `.github/workflows/*.{yml,yaml}` syntax, expressions, runner labels, and inline shell scripts.
3. **YAML Syntax & Structural Security Checks (`PyYAML`)**:
   - **Docker Compose (`docker-compose*.yml`, `compose*.yml`)**: Requires non-empty `services:`, flags `privileged: true` as an **error**, and warns on unpinned `:latest` image tags.
   - **GitHub Actions**: Requires `jobs:` and `on:`, flags `permissions: write-all` as an **error**, and warns when top-level `permissions:` is omitted.
   - **GitLab CI (`.gitlab-ci.yml`)**: Requires at least one executable job with `script:`, `trigger:`, or `extends:`, and warns on `:latest` job images.
   - **Kubernetes Manifests** (files under `k8s/`, `kubernetes/`, `deploy/`, `deployment/`, `infra/`, or YAML files containing `apiVersion:` and `kind:`): Validates multi-document YAML; for `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, and `CronJob`, requires non-empty `containers`, flags `securityContext.privileged: true` as an **error**, and warns on missing `resources`, missing `readinessProbe` (`Deployment`/`StatefulSet`), and `:latest` image tags.
4. **Semgrep IaC & Secrets** — Runs `p/dockerfile`, `p/github-actions`, `p/kubernetes`, and `p/secrets` scoped strictly to the discovered DevOps files.

#### Parameters (`ValidateDevOpsArgs`)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `repo_url` | `string` | Yes | — | GitHub or GitLab HTTPS URL. |
| `branch` | `string \| null` | No | `null` | Optional branch or tag. |
| `files` | `list[DevOpsPatchFile]` | No | `[]` | Optional list (max **20**) of proposed DevOps files to overlay before validating. Omit or pass `[]` to audit existing repository files. |

#### Allowed DevOps Paths (`DevOpsPatchFile`)

Only strictly recognized DevOps/CI/Deployment files are accepted; application source code, `.git/`, private keys (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa*`), and real `.env*` files are rejected:

- `Dockerfile`, `Dockerfile.*`, `*.dockerfile`, `.dockerignore`
- `docker-compose*.yml` / `.yaml`, `compose*.yml` / `.yaml`
- `.github/workflows/*.yml` / `.yaml`, `.gitlab-ci.yml`
- `nginx.conf`, `nginx*.conf`, `Procfile`, `render.yaml`, `fly.toml`, `Makefile`
- `.env.example`, `.env.sample`, `.env.template`
- Files with `.yml`, `.yaml`, `.conf`, `.json`, `.toml`, `.tpl`, or `.sh` extensions under `k8s/`, `kubernetes/`, `deploy/`, `deployment/`, `infra/`, `helm/`, `ops/`, or `nginx/`

#### Example Request

```bash
curl -s -X POST http://localhost:8083/tools/execute \
  -H "Content-Type: application/json" \
  -d '{
    "name": "validate_devops_configs",
    "arguments": {
      "repo_url": "https://github.com/owner/my-app",
      "files": [
        {
          "path": "Dockerfile",
          "content": "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nUSER 10001\nCMD [\"python\", \"main.py\"]\n"
        }
      ]
    }
  }' | jq
```

#### Example Response

```json
{
  "success": true,
  "tool_name": "validate_devops_configs",
  "result": {
    "repo_url": "https://github.com/owner/my-app",
    "branch": null,
    "status": "warnings",
    "valid": true,
    "applied_files": ["Dockerfile"],
    "discovered_files": {
      "dockerfiles": ["Dockerfile"],
      "workflows": [".github/workflows/ci.yml"],
      "gitlab_ci_files": [],
      "compose_files": ["docker-compose.yml"],
      "k8s_manifests": ["k8s/deployment.yaml"]
    },
    "errors_count": 0,
    "warnings_count": 1,
    "hadolint": {
      "status": "completed",
      "errors_count": 0,
      "warnings_count": 0,
      "findings": []
    },
    "actionlint": {
      "status": "completed",
      "errors_count": 0,
      "warnings_count": 0,
      "findings": []
    },
    "yaml_checks": {
      "status": "completed",
      "errors_count": 0,
      "warnings_count": 1,
      "findings": [
        {
          "file": "k8s/deployment.yaml",
          "level": "warning",
          "message": "Deployment container `api` is missing a `readinessProbe`."
        }
      ]
    },
    "semgrep_iac": {
      "status": "completed",
      "errors_count": 0,
      "warnings_count": 0,
      "findings_count": 0,
      "findings": []
    }
  }
}
```

**Possible `status` values:** `"passed"` (`errors == 0 && warnings == 0`), `"warnings"` (`errors == 0 && warnings > 0`), `"failed"` (`errors > 0`), `"no_devops_files_found"`. The boolean `"valid"` is `true` whenever `errors_count == 0`.

---

### 5. `run_trivy_scan`

Clones a GitHub or GitLab repository and runs a **Trivy (`v0.77.0`) filesystem security scan** (`trivy fs`) covering:

- **`vuln`**: Known dependency CVEs across language lockfiles and manifests (Python, Node, Java, Go, etc.), including installed vs. fixed versions.
- **`misconfig`**: Infrastructure-as-Code misconfigurations (Dockerfile, Kubernetes, Terraform, Helm, etc.).
- **`secret`**: Hardcoded credentials, API keys, and private tokens.

Findings are normalized into a unified schema, assigned a deterministic 24-character SHA-256 `fingerprint` (for cross-scan diffing and deduplication), and sorted by severity (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW` → `UNKNOWN`).

#### Parameters (`TrivyScanArgs`)

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `repo_url` | `string` | Yes | — | GitHub or GitLab HTTPS URL. |
| `branch` | `string \| null` | No | `null` | Optional branch or tag. |
| `scanners` | `list["vuln" \| "misconfig" \| "secret"]` | No | `["vuln", "misconfig", "secret"]` | Non-empty list of Trivy scanner modules to execute. |
| `skip_db_update` | `boolean \| null` | No | `null` | Optional override to force or skip Trivy vulnerability DB refresh. When `null`, automatically skips download if the cached DB is present and younger than `TRIVY_DB_REFRESH_HOURS` (default `6h`). |

#### Example Request

```bash
curl -s -X POST http://localhost:8083/tools/execute \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -d '{
    "name": "run_trivy_scan",
    "arguments": {
      "repo_url": "https://github.com/owner/my-app",
      "branch": "main",
      "scanners": ["vuln", "misconfig", "secret"]
    }
  }' | jq
```

#### Example Response

```json
{
  "success": true,
  "tool_name": "run_trivy_scan",
  "result": {
    "repo_url": "https://github.com/owner/my-app",
    "branch": "main",
    "status": "completed",
    "commit_sha": "a1b2c3d4e5f678901234567890abcdef12345678",
    "scanners": ["vuln", "misconfig", "secret"],
    "trivy_db_updated_at": "2026-12-31T12:00:00+00:00",
    "trivy_db_version": 2,
    "findings_count": 2,
    "returned_findings_count": 2,
    "truncated": false,
    "severity_counts": {
      "CRITICAL": 1,
      "HIGH": 0,
      "MEDIUM": 1,
      "LOW": 0,
      "UNKNOWN": 0
    },
    "category_counts": {
      "vuln": 1,
      "misconfig": 1,
      "secret": 0
    },
    "findings": [
      {
        "fingerprint": "9f3c2e1b8a7d6c5e4f3a2b1c",
        "category": "vuln",
        "severity": "CRITICAL",
        "rule_id": "CVE-2024-9999",
        "title": "Header injection in urllib3",
        "description": "...",
        "target": "requirements.txt",
        "package": "urllib3",
        "installed_version": "1.26.0",
        "fixed_version": "2.2.2",
        "resolution": "Upgrade urllib3 to 2.2.2",
        "primary_url": "https://avd.aquasec.com/nvd/cve-2024-9999"
      },
      {
        "fingerprint": "1a2b3c4d5e6f7a8b9c0d1e2f",
        "category": "misconfig",
        "severity": "MEDIUM",
        "rule_id": "DS002",
        "title": "Image user should not be 'root'",
        "description": "...",
        "target": "Dockerfile",
        "package": "",
        "installed_version": "",
        "fixed_version": "",
        "resolution": "Add USER nonroot",
        "start_line": 1,
        "end_line": 1,
        "primary_url": "https://avd.aquasec.com/misconfig/ds002"
      }
    ]
  }
}
```

---

## Security & Isolation Model

Sandbox MCP is built with defense-in-depth for executing untrusted repository workloads:

| Layer | Control | Implementation |
| --- | --- | --- |
| **Container Isolation** | Non-root user & privilege drop | Runs as `sandboxuser` (`UID 10001:GID 10001`); Docker Compose sets `no-new-privileges:true`, `mem_limit: 2g`, `cpus: 2.0`. |
| **SSRF Prevention** | Strict VCS URL allow-list | `GitRepoArgs` allows only `https://(www.)?github.com/...` and `https://(www.)?gitlab.com/...`. Rejects `http://`, `file://`, `ssh://`, IP literals (`169.254.169.254`), and embedded `user:pass@` URLs. |
| **Git Clone Hardening** | Disabled symlinks, `file://`, and submodules | Clones with `-c core.symlinks=false`, `-c protocol.file.allow=never`, `--depth 1`, `--single-branch`, `--no-recurse-submodules`, and branch flag-injection filtering. |
| **Zero-Persistence Auth** | Ephemeral HTTP headers & log redaction | Bearer tokens are passed via `-c http.extraheader=AUTHORIZATION: basic ...`, never persisted in `.git/config`, and scrubbed as `[REDACTED]` in error messages. |
| **Subprocess Env Isolation** | Minimal allow-listed environment | `sanitized_env()` strips all host environment variables (API keys, cloud/DB secrets) and exposes only `PATH`, `HOME`, `TMPDIR`, `LANG=C.UTF-8`, `CI=true`, `GIT_TERMINAL_PROMPT=0`, `SEMGREP_SEND_METRICS=off`, and `JAVA_HOME` (if set). |
| **Supply-Chain Defense** | Disabled npm lifecycle scripts | Node.js dependency installs always pass `--ignore-scripts --no-audit --no-fund` to prevent malicious `postinstall` execution. |
| **Filesystem Guardrails** | Path traversal & sensitive-file blocking | `PatchFile` and `DevOpsPatchFile` validate paths via `PurePosixPath` and enforce `target.resolve().is_relative_to(repo_root)` before writing. |
| **Resource & Time Bounds** | Hard per-stage timeouts & output truncation | Clone, install, test, static analysis, and Trivy stages all enforce configurable timeouts; stdout/stderr and finding arrays are bounded to protect orchestrator/SLM context windows. |

---

## Configuration Reference

Settings are loaded via `pydantic-settings` from environment variables or an optional `.env` file in `sandbox_mcp/` (case-insensitive).

| Environment Variable | Type | Default | Valid Range | Description |
| --- | --- | --- | --- | --- |
| `APP_NAME` | `string` | `"Sandbox MCP Server"` | — | Service display name. |
| `APP_VERSION` | `string` | `"1.2.0"` | — | Settings version string (FastAPI OpenAPI reports `1.3.0`). |
| `LOG_LEVEL` | `string` | `"INFO"` | — | Logging verbosity level. |
| `CLONE_TIMEOUT_SECONDS` | `int` | `45` | `5` – `180` | Maximum duration for shallow `git clone`. |
| `STATIC_ANALYSIS_TIMEOUT_SECONDS` | `int` | `90` | `10` – `300` | Maximum duration for Semgrep scans (`run_static_analysis` and `validate_devops_configs`). |
| `TEST_INSTALL_TIMEOUT_SECONDS` | `int` | `90` | `10` – `300` | Maximum duration for dependency installation (`pip`, `npm`) or CMake configure/build steps. |
| `TEST_RUN_TIMEOUT_SECONDS` | `int` | `150` | `10` – `300` | Maximum duration for test suite execution. |
| `JAVA_CACHE_DIR` | `string` | `"/cache/java"` | — | Persistent directory for Maven (`m2/`) and Gradle (`gradle/`) caches. Falls back to ephemeral `tmp_root` if unwritable. |
| `TRIVY_CACHE_DIR` | `string` | `"/cache/trivy"` | — | Persistent directory for the Trivy vulnerability DB. Falls back to `/tmp/trivy-cache` if unwritable. |
| `TRIVY_TIMEOUT_SECONDS` | `int` | `120` | `15` – `300` | Maximum duration for `trivy fs` execution. |
| `TRIVY_DB_REFRESH_HOURS` | `int` | `6` | `1` – `48` | TTL (hours) before automatically refreshing the cached Trivy vulnerability DB. |
| `MAX_TRIVY_FINDINGS` | `int` | `150` | `10` – `500` | Maximum normalized Trivy findings returned per scan. |
| `MAX_OUTPUT_CHARS` | `int` | `6000` | `500` – `30000` | Tail character limit for truncated test command output. |
| `MAX_SEMGREP_FINDINGS` | `int` | `25` | `1` – `100` | Maximum Semgrep findings returned per call. |
| `MAX_RUFF_FINDINGS` | `int` | `20` | `1` – `100` | Maximum Ruff findings returned per call. |
| `SEMGREP_ENABLED` | `bool` | `true` | `true` / `false` | Enables or disables Semgrep across `run_static_analysis` and `validate_devops_configs`. |

---

## Deployment & Caching

### Docker Compose

In the root [docker-compose.yml](../docker-compose.yml), `sandbox-mcp` mounts two named volumes to avoid cold-start penalty on Java builds and Trivy DB downloads:

```yaml
sandbox-mcp:
  build:
    context: ./sandbox_mcp
    dockerfile: Dockerfile
  container_name: sandbox_mcp_server
  ports:
    - "8083:8083"
  volumes:
    - sandbox_java_cache:/cache/java
    - sandbox_trivy_cache:/cache/trivy
  security_opt:
    - no-new-privileges:true
  mem_limit: 2g
  cpus: 2.0
  restart: unless-stopped
```

### Kubernetes / Helm

The platform Helm chart ([SLM-DevOps-Helm/charts/slm-devops/values.yaml](../SLM-DevOps-Helm/charts/slm-devops/values.yaml)) configures `sandboxMcp` with:

- **Port:** `8083`
- **Ephemeral `/tmp` size limit:** `2Gi`
- **Resource requests / limits:** `500m` CPU / `1Gi` RAM requested; `2000m` CPU / `4Gi` RAM limit
- **Orchestrator client timeout:** `sandboxMcpTimeoutSeconds: 210.0` (ensuring the HTTP client waits longer than `TEST_RUN_TIMEOUT_SECONDS` + `CLONE_TIMEOUT_SECONDS`).

---

## Integration with Agent Orchestrator

The `agent_orchestrator` communicates with `sandbox_mcp` through `HTTPMCPClient` ([agent_orchestrator/app/infrastructure/mcp_client.py](../agent_orchestrator/app/infrastructure/mcp_client.py)):

- Configured via `SANDBOX_MCP_URL` (default `http://sandbox-mcp:8083`) and `SANDBOX_MCP_TIMEOUT_SECONDS` (`210.0` for `scanner-worker`).
- Enforces per-agent least-privilege allow-lists (`ToolPermissionError` if an agent attempts to call an unauthorized sandbox tool).
- Scrubs all returned tool outputs through `SecretScanner` and `PromptGuard` before passing results back to the SLM, mitigating leaked secrets and indirect prompt injection from untrusted repositories.

---

## Development & Testing

### Project Layout

```text
sandbox_mcp/
├── app/
│   ├── main.py                      # FastAPI app, tool registry & HTTP endpoints
│   ├── config.py                    # Typed Pydantic settings
│   ├── schemas.py                   # Request/response models & URL/path validators
│   └── services/
│       ├── git_clone.py             # Hardened ephemeral cloning & sanitized_env()
│       ├── static_analyzer.py       # Lizard, Semgrep & Ruff integration
│       ├── test_runner.py           # Polyglot test runner, coverage parsers & patch overlay
│       ├── devops_validator.py      # hadolint, actionlint, YAML & Semgrep IaC validator
│       └── security_scanner.py      # Trivy FS scanner, DB TTL cache & finding normalization
├── tests/
│   ├── test_sandbox.py              # Static analysis, test runner, JaCoCo, patch & DevOps tests
│   ├── test_sandbox_security.py     # SSRF, env stripping, git hardening & path traversal tests
│   └── test_security_scanner.py     # Trivy args, DB cache freshness & finding normalization tests
├── Dockerfile                       # Multi-stage non-root polyglot sandbox image
├── requirements.txt                 # Python dependencies
├── sonar-project.properties         # SonarQube Cloud configuration
└── README.md                        # This documentation
```

### Running the Test Suite

```bash
cd sandbox_mcp
pytest -v
```

Run with coverage report (matches `sonar-project.properties`):

```bash
pytest --cov=app --cov-report=xml --cov-report=term-missing -v
```

> **Note:** Java Maven/JaCoCo integration tests in `tests/test_sandbox.py` automatically skip when `mvn` is not installed on the host and run in full inside the container image.

---

## Troubleshooting

| Symptom | Likely Cause | Resolution |
| --- | --- | --- |
| `400 Bad Request` — *"Repository not found or authentication failed (401/404)"* | Private repository cloned without a valid token, or insufficient OAuth scope (`repo` / `read_repository`). | Pass `Authorization: Bearer <token>` with read access to the repository. |
| `422 Unprocessable Entity` — *"Invalid Git repository URL"* | Non-HTTPS URL, unsupported Git host, or credentials embedded in the URL. | Use `https://github.com/<owner>/<repo>` or `https://gitlab.com/<group>/<project>` and pass tokens via the `Authorization` header. |
| `422 Unprocessable Entity` — *"Refused non-DevOps or protected file path"* | Attempted to patch `.github/workflows/*` via `verify_patch_and_tests`, or app source / `.env` via `validate_devops_configs`. | Use `validate_devops_configs` for CI/DevOps configs and `verify_patch_and_tests` for source/test files; never patch real `.env` or key files. |
| Test or Trivy scan times out (`status: "timeout"` or `500`) | First-time Maven/Gradle download or Trivy DB download exceeded timeout, or large test suite. | Mount persistent `/cache/java` and `/cache/trivy` volumes and increase `TEST_RUN_TIMEOUT_SECONDS` / `TRIVY_TIMEOUT_SECONDS` (and `SANDBOX_MCP_TIMEOUT_SECONDS` on the orchestrator). |
| `"status": "unavailable"` for `hadolint`, `actionlint`, `semgrep`, or `trivy` | Running locally outside Docker without the corresponding binary installed. | Run inside the Docker image or install the missing binary onto `PATH`. |
| `"status": "runtime_unavailable"` for Rust (`Cargo.toml`) | Rust/Cargo is intentionally omitted from the slim sandbox image. | Use `run_static_analysis` and `run_trivy_scan` for Rust repositories, or extend the `Dockerfile` with `rustup`/`cargo` if Rust test execution is required. |
