# Stage 1: Install Python analysis & test packages into an isolated venv
FROM python:3.12-slim AS python-builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --upgrade pip "setuptools>=78.1.1" && pip install -r requirements.txt

# Stage 2: Download pinned DevOps linter binaries (keeps curl/tar out of runtime)
FROM python:3.12-slim AS tools-fetcher

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="$(dpkg --print-architecture)" \
    && HADOLINT_ARCH="$( [ "$ARCH" = "arm64" ] && echo "arm64" || echo "x86_64" )" \
    && mkdir -p /out \
    && curl -fsSL "https://github.com/hadolint/hadolint/releases/download/v2.12.0/hadolint-Linux-${HADOLINT_ARCH}" -o /out/hadolint \
    && chmod +x /out/hadolint \
    && ACTIONLINT_ARCH="$( [ "$ARCH" = "arm64" ] && echo "arm64" || echo "amd64" )" \
    && curl -fsSL "https://github.com/rhysd/actionlint/releases/download/v1.7.7/actionlint_1.7.7_linux_${ACTIONLINT_ARCH}.tar.gz" \
        | tar -xz -C /out actionlint \
    && chmod +x /out/actionlint \
    && TRIVY_ARCH="$( [ "$ARCH" = "arm64" ] && echo "ARM64" || echo "64bit" )" \
    && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-${TRIVY_ARCH}.tar.gz" \
        | tar -xz -C /out trivy \
    && chmod +x /out/trivy

# Stage 3: Minimal polyglot runtime sandbox
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    JAVA_CACHE_DIR=/cache/java \
    TRIVY_CACHE_DIR=/cache/trivy \
    TRIVY_NO_PROGRESS=true \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Polyglot runtimes & linters needed at execution time
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    build-essential \
    cmake \
    nodejs \
    npm \
    golang-go \
    default-jdk-headless \
    maven \
    shellcheck \
    && rm -rf /var/lib/apt/lists/* \
    && /usr/local/bin/pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1"

COPY --from=python-builder /opt/venv /opt/venv
COPY --from=tools-fetcher /out/hadolint /out/actionlint /out/trivy /usr/local/bin/

RUN groupadd -g 10001 sandboxgroup \
    && useradd -u 10001 -g 10001 -m -s /bin/bash sandboxuser \
    && mkdir -p /cache/java/m2 /cache/java/gradle /cache/trivy \
    && chown -R 10001:10001 /app /cache/java /cache/trivy

COPY --chown=10001:10001 app/ ./app/

USER 10001:10001
EXPOSE 8083

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8083/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8083"]
