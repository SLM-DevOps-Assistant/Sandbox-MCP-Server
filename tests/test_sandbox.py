"""Unit tests for Sandbox MCP URL validation, Lizard static analysis, tests, coverage & patches."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from app.config import Settings
from app.schemas import DevOpsPatchFile, PatchFile, RepoToolArgs
from app.services.devops_validator import validate_devops_repository
from app.services.static_analyzer import analyze_repository
from app.services.test_runner import (
    _parse_jacoco_xml,
    apply_patch_and_run_tests,
    run_tests_in_repository,
)


def test_repo_url_and_patch_path_validation() -> None:
    valid_gh = RepoToolArgs(repo_url="https://github.com/octocat/Hello-World.git", branch="main")
    assert valid_gh.repo_url == "https://github.com/octocat/Hello-World"

    valid_gl = RepoToolArgs(repo_url="https://gitlab.com/group/sub/project.git", branch="main")
    assert valid_gl.repo_url == "https://gitlab.com/group/sub/project"

    with pytest.raises(ValueError, match="Invalid Git repository URL"):
        RepoToolArgs(repo_url="http://evil.local/foo/bar")

    with pytest.raises(ValueError, match="Invalid git branch"):
        RepoToolArgs(repo_url="https://github.com/octocat/Hello-World", branch="--upload-pack=sh")

    for bad_path in ("../escape.py", ".github/workflows/ci.yml", ".env", "keys/id.pem"):
        with pytest.raises(ValueError):
            PatchFile(path=bad_path, content="x")


def test_static_analysis_computes_complexity_and_ruff(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import os\n\ndef branchy(x):\n    if x == 1:\n        return 1\n    elif x == 2:\n        return 2\n    return 0\n",
        encoding="utf-8",
    )

    result = analyze_repository(tmp_path, Settings(semgrep_enabled=False))
    assert result["complexity"]["files_analyzed"] == 1
    assert result["complexity"]["total_functions"] == 1
    assert result["complexity"]["max_ccn"] >= 3
    if result["ruff"]["status"] == "completed":
        assert result["ruff"]["findings_count"] >= 1


def test_apply_patch_fixes_failing_test_and_improves_coverage(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    tests_dir = tmp_path / "tests"
    src_dir.mkdir()
    tests_dir.mkdir()
    (src_dir / "__init__.py").write_text("", encoding="utf-8")
    (src_dir / "math_ops.py").write_text(
        "def discount(price, pct):\n    return price * (1 + pct / 100.0)\n\n"
        "def divide(a, b):\n    if b == 0:\n        raise ValueError('zero')\n    return a / b\n",
        encoding="utf-8",
    )
    (tests_dir / "test_math.py").write_text(
        "from src.math_ops import discount\n\ndef test_discount():\n    assert discount(100, 20) == 80\n",
        encoding="utf-8",
    )

    # Baseline fails
    baseline = run_tests_in_repository(tmp_path, Settings(), with_coverage=True)
    assert baseline["status"] == "failed"

    # Overlay fix + new test for divide()
    patched = apply_patch_and_run_tests(
        tmp_path,
        [
            PatchFile(
                path="src/math_ops.py",
                content=(
                    "def discount(price, pct):\n    return price * (1 - pct / 100.0)\n\n"
                    "def divide(a, b):\n    if b == 0:\n        raise ValueError('zero')\n    return a / b\n"
                ),
            ),
            PatchFile(
                path="tests/test_math.py",
                content=(
                    "import pytest\nfrom src.math_ops import discount, divide\n\n"
                    "def test_discount():\n    assert discount(100, 20) == 80\n\n"
                    "def test_divide():\n    assert divide(10, 2) == 5\n"
                    "    with pytest.raises(ValueError):\n        divide(10, 0)\n"
                ),
            ),
        ],
        Settings(),
        with_coverage=True,
    )
    assert patched["status"] == "passed"
    assert patched["exit_code"] == 0
    assert patched["applied_files"] == ["src/math_ops.py", "tests/test_math.py"]
    if "coverage" in patched:
        assert patched["coverage"]["percent_covered"] == 100.0


def test_no_tests_detected_returns_clean_status(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    result = run_tests_in_repository(tmp_path, Settings())
    assert result["status"] == "no_tests_found"


def test_parse_jacoco_xml_extracts_line_coverage_and_missing_lines(tmp_path: Path) -> None:
    xml_file = tmp_path / "jacoco.xml"
    xml_file.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<report name="demo">
  <package name="com/example">
    <sourcefile name="Pricing.java">
      <line nr="5" mi="0" ci="3"/>
      <line nr="8" mi="2" ci="0"/>
      <line nr="12" mi="0" ci="4"/>
      <counter type="LINE" missed="1" covered="2"/>
    </sourcefile>
  </package>
</report>
""",
        encoding="utf-8",
    )
    cov = _parse_jacoco_xml([xml_file])
    assert cov is not None
    assert cov["percent_covered"] == 66.7
    assert cov["covered_lines"] == 2
    assert cov["num_statements"] == 3
    assert cov["files"][0]["file"] == "com/example/Pricing.java"
    assert cov["files"][0]["missing_lines"] == [8]


@pytest.mark.skipif(not shutil.which("mvn"), reason="Maven is only installed inside sandbox container")
def test_java_maven_apply_patch_fixes_failing_test_and_measures_jacoco(tmp_path: Path) -> None:
    (tmp_path / "pom.xml").write_text(
        """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <properties>
    <maven.compiler.source>17</maven.compiler.source>
    <maven.compiler.target>17</maven.compiler.target>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.10.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-surefire-plugin</artifactId>
        <version>3.2.5</version>
      </plugin>
    </plugins>
  </build>
</project>
""",
        encoding="utf-8",
    )
    main_dir = tmp_path / "src/main/java/com/example"
    test_dir = tmp_path / "src/test/java/com/example"
    main_dir.mkdir(parents=True)
    test_dir.mkdir(parents=True)

    (main_dir / "Pricing.java").write_text(
        """package com.example;

public class Pricing {
    public static double applyDiscount(double price, double pct) {
        return price * (1.0 + pct / 100.0);
    }

    public static double add(double a, double b) {
        return a + b;
    }
}
""",
        encoding="utf-8",
    )
    (test_dir / "PricingTest.java").write_text(
        """package com.example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;

class PricingTest {
    @Test
    void testApplyDiscount() {
        assertEquals(80.0, Pricing.applyDiscount(100.0, 20.0), 1e-6);
    }
}
""",
        encoding="utf-8",
    )

    baseline = run_tests_in_repository(tmp_path, Settings(), with_coverage=True)
    assert baseline["detected_stack"] == "java"
    assert baseline["status"] == "failed"

    patched = apply_patch_and_run_tests(
        tmp_path,
        [
            PatchFile(
                path="src/main/java/com/example/Pricing.java",
                content="""package com.example;

public class Pricing {
    public static double applyDiscount(double price, double pct) {
        return price * (1.0 - pct / 100.0);
    }

    public static double add(double a, double b) {
        return a + b;
    }
}
""",
            ),
            PatchFile(
                path="src/test/java/com/example/PricingTest.java",
                content="""package com.example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;

class PricingTest {
    @Test
    void testApplyDiscount() {
        assertEquals(80.0, Pricing.applyDiscount(100.0, 20.0), 1e-6);
    }

    @Test
    void testAdd() {
        assertEquals(5.0, Pricing.add(2.0, 3.0), 1e-6);
    }
}
""",
            ),
        ],
        Settings(),
        with_coverage=True,
    )
    assert patched["detected_stack"] == "java"
    assert patched["status"] == "passed"
    assert patched["exit_code"] == 0
    assert "coverage" in patched
    assert patched["coverage"]["percent_covered"] >= 66.0


def test_devops_patch_path_guard_allows_only_devops_files() -> None:
    for ok_path in (
        "Dockerfile",
        "Dockerfile.prod",
        ".dockerignore",
        "docker-compose.yml",
        ".github/workflows/ci.yml",
        ".gitlab-ci.yml",
        "k8s/deployment.yaml",
        "deploy/nginx.conf",
        ".env.example",
    ):
        assert DevOpsPatchFile(path=ok_path, content="x").path == ok_path

    for bad_path in (
        "src/app.py",
        ".env",
        ".env.production",
        "keys/id.key",
        ".git/config",
        "../Dockerfile",
    ):
        with pytest.raises(ValueError):
            DevOpsPatchFile(path=bad_path, content="x")


def test_devops_validator_catches_errors_and_passes_hardened_configs(tmp_path: Path) -> None:
    bad = validate_devops_repository(
        tmp_path,
        [
            DevOpsPatchFile(
                path="docker-compose.yml",
                content="services:\n  web:\n    image: nginx:latest\n    privileged: true\n",
            ),
            DevOpsPatchFile(
                path=".github/workflows/ci.yml",
                content="name: Broken\non: push\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ invalid.expr }\n",
            ),
            DevOpsPatchFile(
                path="k8s/deployment.yaml",
                content="apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: app:latest\n          securityContext:\n            privileged: true\n",
            ),
        ],
        Settings(semgrep_enabled=False),
    )
    assert bad["valid"] is False
    assert bad["errors_count"] >= 3

    good = validate_devops_repository(
        tmp_path,
        [
            DevOpsPatchFile(
                path="Dockerfile",
                content=(
                    "FROM python:3.12-slim\n"
                    "WORKDIR /app\n"
                    "COPY requirements.txt .\n"
                    "RUN pip install --no-cache-dir -r requirements.txt\n"
                    "COPY . .\n"
                    "RUN useradd -m appuser\n"
                    "USER appuser\n"
                    "CMD [\"python\", \"app.py\"]\n"
                ),
            ),
            DevOpsPatchFile(
                path="docker-compose.yml",
                content="services:\n  web:\n    image: nginx:1.27-alpine\n    ports:\n      - '8080:80'\n",
            ),
            DevOpsPatchFile(
                path=".github/workflows/ci.yml",
                content=(
                    "name: CI\n"
                    "on:\n"
                    "  push:\n"
                    "    branches: [main]\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  test:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - uses: actions/checkout@v4\n"
                    "      - run: echo 'ok'\n"
                ),
            ),
            DevOpsPatchFile(
                path="k8s/deployment.yaml",
                content=(
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "metadata:\n"
                    "  name: app\n"
                    "spec:\n"
                    "  template:\n"
                    "    spec:\n"
                    "      containers:\n"
                    "        - name: app\n"
                    "          image: myorg/app:1.0.0\n"
                    "          resources:\n"
                    "            limits:\n"
                    "              cpu: '500m'\n"
                    "              memory: '256Mi'\n"
                    "          readinessProbe:\n"
                    "            httpGet:\n"
                    "              path: /health\n"
                    "              port: 8000\n"
                ),
            ),
        ],
        Settings(semgrep_enabled=False),
    )
    assert good["valid"] is True
    assert good["errors_count"] == 0
