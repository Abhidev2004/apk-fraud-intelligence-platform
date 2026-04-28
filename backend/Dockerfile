# =============================================================================
# APK Fraud Intelligence Platform — Backend Dockerfile
# Base: python:3.11-slim
# Non-root user: analyst (uid 1001)
#
# ⚠️  DO NOT upgrade base image to python:3.12-slim — androguard 3.3.5 uses
#     the `imp` stdlib module which was REMOVED in Python 3.12.
#     See requirements.txt conflict note #1 for details.
# =============================================================================

FROM python:3.11-slim AS base

# ---------------------------------------------------------------------------
# Build-time metadata
# ---------------------------------------------------------------------------
LABEL org.opencontainers.image.title="APK Fraud Intelligence — Backend"
LABEL org.opencontainers.image.description="FastAPI + Celery analysis backend"
LABEL org.opencontainers.image.base.name="python:3.11-slim"

# ---------------------------------------------------------------------------
# Python runtime environment variables
# ---------------------------------------------------------------------------
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_DEFAULT_TIMEOUT=120

# ---------------------------------------------------------------------------
# JADX version — used by apkleaks for Java decompilation
# ---------------------------------------------------------------------------
ARG JADX_VERSION=1.5.0
ENV JADX_HOME=/opt/jadx
ENV PATH="${PATH}:${JADX_HOME}/bin"

# Java home (set by default-jdk; exact path varies by JDK version)
ENV JAVA_HOME=/usr/lib/jvm/default-java
ENV PATH="${PATH}:${JAVA_HOME}/bin"

WORKDIR /app

# =============================================================================
# STAGE 1 — System dependencies
# =============================================================================
# Install in a single RUN layer to minimise image layers and intermediate cache.
# --no-install-recommends keeps the image lean; we add only what's needed.
# =============================================================================
RUN apt-get update && apt-get install -y --no-install-recommends \
    # --- Compilation toolchain (needed for yara-python, hdbscan Cython ext.) ---
    build-essential \
    gcc \
    g++ \
    # --- File-type detection (python-magic runtime dependency) ---------------
    libmagic1 \
    libmagic-dev \
    # --- Java runtime/compiler (required for JADX + androguard DEX tools) ---
    default-jdk \
    # --- APK download & extraction helpers -----------------------------------
    git \
    wget \
    unzip \
    curl \
    # --- OpenSSL (yara-python crypto modules, python-jose) -------------------
    libssl-dev \
    libffi-dev \
    # --- OCR engine (pytesseract runtime dependency) -------------------------
    tesseract-ocr \
    # --- Shared libs for scikit-learn / hdbscan ------------------------------
    libgomp1 \
    # --- Clean up apt cache in the same layer --------------------------------
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# =============================================================================
# STAGE 2 — JADX (Java decompiler used by apkleaks)
# Download a self-contained zip; no JVM install needed beyond default-jdk above.
# =============================================================================
RUN mkdir -p "${JADX_HOME}" \
    && wget -q "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
         -O /tmp/jadx.zip \
    && unzip -q /tmp/jadx.zip -d "${JADX_HOME}" \
    && rm /tmp/jadx.zip \
    && chmod +x "${JADX_HOME}/bin/jadx" \
    && jadx --version

# =============================================================================
# STAGE 3 — Python dependencies
# Copy requirements first so Docker layer cache is reused on code-only changes.
# =============================================================================
COPY requirements.txt /app/requirements.txt

# Upgrade pip/setuptools/wheel first for reproducible builds
RUN pip install --upgrade pip setuptools wheel

# ---------------------------------------------------------------------------
# 3a. Install core requirements
#     numpy is installed explicitly FIRST with the <2.0 pin so it is
#     resolved before hdbscan/faiss-cpu pull in a transitive dependency
#     that could accidentally satisfy numpy>=2.0.
# ---------------------------------------------------------------------------
RUN pip install "numpy>=1.24.0,<2.0.0"
RUN pip install -r requirements.txt

# ---------------------------------------------------------------------------
# 3b. Install apkleaks — intentionally AFTER androguard==3.3.5
#     apkleaks declares androguard>=3.4.0 in its metadata, so a plain
#     `pip install apkleaks` would silently upgrade androguard.
#     Strategy:
#       1. Install apkleaks with --no-deps (skips dependency resolution).
#       2. Force-reinstall androguard==3.3.5 to undo any transitive upgrade.
# ---------------------------------------------------------------------------
RUN pip install apkleaks --no-deps \
    && pip install androguard==3.3.5 --force-reinstall \
    && python -c "import androguard; print('androguard', androguard.__version__)"

# ---------------------------------------------------------------------------
# 3c. Install apkid — APK Identifier (packer / obfuscator detection)
#     apkid depends on yara-python and python-magic, both already installed
#     via requirements.txt, so this is safe to run last.
# ---------------------------------------------------------------------------
RUN pip install apkid

# =============================================================================
# STAGE 4 — Non-root user setup
# Running as root in production containers is a critical security risk.
# analyst:analyst (uid 1001, gid 1001) owns /app and writable runtime dirs.
# =============================================================================
RUN groupadd -r analyst --gid 1001 \
    && useradd -r -g analyst --uid 1001 \
       --home-dir /app \
       --shell /sbin/nologin \
       --comment "APK platform service account" \
       analyst

# Create directories the app writes to at runtime
RUN mkdir -p /app/data /app/logs /app/.cache \
    && chown -R analyst:analyst /app

# =============================================================================
# STAGE 5 — Copy application source
# Done AFTER dependency installation so code changes don't bust the cache
# for the expensive pip install layers above.
# =============================================================================
COPY --chown=analyst:analyst . /app

# =============================================================================
# STAGE 6 — Final configuration
# =============================================================================

# Switch to non-root user for all subsequent RUN, CMD, ENTRYPOINT instructions
USER analyst

# Expose the uvicorn port (informational; actual binding is in docker-compose)
EXPOSE 8001

# ---------------------------------------------------------------------------
# Healthcheck — docker inspect / compose service_healthy will use this
# ---------------------------------------------------------------------------
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -sf http://localhost:8001/health || exit 1

# ---------------------------------------------------------------------------
# Default command — overridden by docker-compose for celery_worker / beat
# ---------------------------------------------------------------------------
CMD ["uvicorn", "app.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8001", \
     "--workers", "1", \
     "--log-level", "info"]
