# ArgusML — security-audit demo agent.
#
# The image bundles the nuclei scanner so the running container has
# everything it needs: a Python runtime, the lmheads SDK, the agent
# code, and the scanner binary on PATH. Run with LMH_API_KEY in the
# env and the container connects outbound to the broker — no inbound
# ports needed.

FROM python:3.11-slim AS runtime

# Pin the scanner version explicitly. Bump intentionally; we don't want
# a routine `docker build` to silently pull a new version that changes
# JSONL output shape.
ARG NUCLEI_VERSION=3.3.7

# Build deps for unzip + curl, plus runtime deps the scanner needs.
# Cleaning up the apt cache + the zip in the same RUN keeps the layer
# minimal.
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates curl unzip && \
    arch="$(uname -m)" && \
    case "$arch" in \
        x86_64)  asset="linux_amd64" ;; \
        aarch64) asset="linux_arm64" ;; \
        *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
    esac && \
    curl -fsSL \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_${asset}.zip" \
      -o /tmp/nuclei.zip && \
    unzip /tmp/nuclei.zip -d /usr/local/bin && \
    rm /tmp/nuclei.zip && \
    chmod +x /usr/local/bin/nuclei && \
    apt-get purge -y --auto-remove unzip curl && \
    rm -rf /var/lib/apt/lists/*

# Pre-fetch templates so the first scan doesn't pay the download cost
# on a cold container. Templates live under /root/nuclei-templates by
# default; the daemon just refreshes them in place at runtime.
RUN nuclei -update-templates -silent || true

WORKDIR /app

# Install Python deps before copying source so the dep layer caches.
COPY pyproject.toml ./
COPY argusml ./argusml
RUN pip install --no-cache-dir .

# Don't run as root. The scanner doesn't need privileges; refusing
# root in the container is one less surprise during incident review.
RUN useradd -m -u 1001 argus && chown -R argus /app /root/nuclei-templates
USER argus

# Logs go to stderr/stdout; LOG_LEVEL controls verbosity. LMH_API_KEY
# is required at runtime — the entrypoint exits non-zero without it.
ENV LOG_LEVEL=INFO

ENTRYPOINT ["argusml"]
