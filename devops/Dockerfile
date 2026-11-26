# ═══════════════════════════════════════════════════════════════════════════════
# JIT PAYLOAD ANALYZER — Zero-Trust Sandbox Container
# ═══════════════════════════════════════════════════════════════════════════════
# This container runs inside a Kubernetes pod with gVisor (runsc) runtime.
# It contains the Frida + Unicorn JIT extraction engine and the PyTorch
# classifier, executing the full malware deobfuscation pipeline in isolation.
# ═══════════════════════════════════════════════════════════════════════════════

# ─── Stage 1: Builder ─────────────────────────────────────────────────────────
# Install heavy compilation dependencies here, keep final image lean
FROM python:3.11-slim-bookworm AS builder

# Prevent interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Install system-level build dependencies required by Frida, Unicorn, and PyTorch
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    cmake \
    pkg-config \
    libffi-dev \
    libssl-dev \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create a virtual environment for clean dependency isolation
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Install Python dependencies in the builder stage
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir -r /tmp/requirements.txt

# ─── Stage 2: Runtime (Minimal Attack Surface) ───────────────────────────────
FROM python:3.11-slim-bookworm AS runtime

# ─── Security Hardening Labels ────────────────────────────────────────────────
LABEL maintainer="jit-payload-analyzer-team"
LABEL description="Air-gapped JIT malware analysis sandbox with Frida & PyTorch"
LABEL security.privileged="false"
LABEL security.isolation="gvisor-runsc"

# Prevent interactive prompts
ENV DEBIAN_FRONTEND=noninteractive

# Install only runtime dependencies (no build tools in final image)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libffi8 \
    libssl3 \
    libglib2.0-0 \
    strace \
    ltrace \
    file \
    binutils \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Copy the virtual environment from builder stage
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# ─── Security: Create non-root user ──────────────────────────────────────────
RUN groupadd --gid 1000 sandbox && \
    useradd --uid 1000 --gid sandbox --shell /bin/false --create-home sandbox

# ─── Application Layout ──────────────────────────────────────────────────────
WORKDIR /app

# Create directories for payload staging, analysis output, and model weights
RUN mkdir -p /app/payloads \
             /app/dumps \
             /app/reports \
             /app/models \
             /app/logs \
    && chown -R sandbox:sandbox /app

# Copy analysis scripts
COPY --chown=sandbox:sandbox jit_extractor.py /app/jit_extractor.py
COPY --chown=sandbox:sandbox classifier.py /app/classifier.py
COPY --chown=sandbox:sandbox entrypoint.sh /app/entrypoint.sh

RUN chmod +x /app/entrypoint.sh

# ─── Security: Drop all capabilities, run as non-root ────────────────────────
USER sandbox

# ─── Environment Configuration ───────────────────────────────────────────────
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PAYLOAD_DIR=/app/payloads \
    DUMP_DIR=/app/dumps \
    REPORT_DIR=/app/reports \
    MODEL_DIR=/app/models \
    LOG_LEVEL=INFO

# Health check — verifies the Python environment is intact
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import frida; import unicorn; import torch; print('OK')" || exit 1

# ─── Default Entrypoint ──────────────────────────────────────────────────────
# The entrypoint orchestrates: receive payload → JIT extract → classify → report
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["--mode", "analyze"]
