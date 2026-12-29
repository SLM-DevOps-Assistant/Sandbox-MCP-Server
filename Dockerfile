FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    JAVA_CACHE_DIR=/cache/java

WORKDIR /app

# Polyglot toolchains: git, C/C++ (g++, make, cmake), Node.js/npm, Go, Java (OpenJDK + Maven)
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    build-essential \
    cmake \
    nodejs \
    npm \
    golang-go \
    default-jdk-headless \
    maven \
    && rm -rf /var/lib/apt/lists/*

# DevOps & CI/CD linters: shellcheck, hadolint (Dockerfiles), actionlint (GitHub Actions)
RUN apt-get update && apt-get install -y --no-install-recommends shellcheck \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="$(dpkg --print-architecture)" \
    && HADOLINT_ARCH="$( [ "$ARCH" = "arm64" ] && echo "arm64" || echo "x86_64" )" \
    && curl -fsSL "https://github.com/hadolint/hadolint/releases/download/v2.12.0/hadolint-Linux-${HADOLINT_ARCH}" -o /usr/local/bin/hadolint \
    && chmod +x /usr/local/bin/hadolint \
    && ACTIONLINT_ARCH="$( [ "$ARCH" = "arm64" ] && echo "arm64" || echo "amd64" )" \
    && curl -fsSL "https://github.com/rhysd/actionlint/releases/download/v1.7.7/actionlint_1.7.7_linux_${ACTIONLINT_ARCH}.tar.gz" \
        | tar -xz -C /usr/local/bin actionlint \
    && chmod +x /usr/local/bin/actionlint

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

RUN useradd -m -s /bin/bash sandboxuser \
    && mkdir -p /cache/java/m2 /cache/java/gradle \
    && chown -R sandboxuser:sandboxuser /app /cache/java
USER sandboxuser

EXPOSE 8083

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
    CMD curl -f http://localhost:8083/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8083"]
