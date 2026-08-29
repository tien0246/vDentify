# vDentify Preprocessor - Multi-stage Dockerfile
# Build context: repository root (not preprocessor/)
# Runs: ida-domain + BinExport + BinDiff + TRAP extraction + CodeQL DB
FROM python:3.13-slim AS base

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    wget \
    unzip \
    git \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

# ─── Stage 1: Install IDA ──────────────────────────────────────────────
FROM base AS ida-installer

ARG IDA_INSTALL_DIR=/opt/ida

RUN curl -LsSf https://hcli.docs.hex-rays.com/install | sh && \
    mv /root/.local/bin/hcli /usr/local/bin/

# hcli drives the installer unattended, activates idalib so `import idapro`
# binds to this install, and records acceptance of the licence terms in the IDA
# registry -- IDA refuses to start headless until that entry is there, and the
# prompt that writes it cannot be answered during a build. hcli reads the
# version out of the installer's own filename, so the asset keeps the name it
# was downloaded under. IDA reads the licence itself from the IDA user
# directory, which the final stage copies alongside the install.
COPY preprocessor/assets/ida-classroom-free_94_x64linux.run /tmp/
COPY preprocessor/assets/idapro.hexlic /root/.idapro/idapro.hexlic
RUN hcli --disable-updates ida install \
    --install-dir ${IDA_INSTALL_DIR} \
    --accept-eula \
    --yes /tmp/ida-classroom-free_94_x64linux.run && \
    rm -rf /tmp/* /root/.cache/*

# ─── Stage 2: Install BinDiff CLI ──────────────────────────────────────
FROM base AS bindiff-installer

ARG BINDIFF_SHA256=821990e3974a9df6733794370e485486ac276ba5d777a06b4ebe575f092f4dda
RUN wget -q "https://github.com/google/bindiff/releases/download/v8/bindiff_8_amd64.deb" \
    -O /tmp/bindiff.deb && \
    echo "${BINDIFF_SHA256}  /tmp/bindiff.deb" | sha256sum -c - && \
    apt-get update && \
    apt-get install -y --no-install-recommends /tmp/bindiff.deb && \
    rm /tmp/bindiff.deb && rm -rf /var/lib/apt/lists/*

# ─── Stage 3: Install CodeQL CLI ───────────────────────────────────────
FROM alpine AS codeql-installer

ARG CODEQL_VERSION=2.25.0
ARG CODEQL_SHA256=8b899fd6cee6d87bd9847b6444b055e3aa061ff30ec56025e5946a117de6a361
RUN mkdir -p /opt/codeql && \
    wget -q "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" -O /tmp/codeql.zip && \
    echo "${CODEQL_SHA256}  /tmp/codeql.zip" | sha256sum -c - && \
    unzip -q /tmp/codeql.zip -d /opt/ && \
    rm /tmp/codeql.zip

# ─── Stage 4: Final image ──────────────────────────────────────────────
FROM base AS final

ARG IDA_INSTALL_DIR=/opt/ida

# Copy the IDA install and the licence that activates it
COPY --from=ida-installer ${IDA_INSTALL_DIR} ${IDA_INSTALL_DIR}
COPY --from=ida-installer /root/.idapro /root/.idapro

# Install the BinExport plugin built for the bundled IDA SDK.
COPY preprocessor/plugins/binexport/binexport12_ida64.so \
    ${IDA_INSTALL_DIR}/plugins/binexport12_ida64.so

# Copy BinDiff CLI
COPY --from=bindiff-installer /opt/bindiff /opt/bindiff

# Copy CodeQL CLI
COPY --from=codeql-installer /opt/codeql /opt/codeql

# Set environment variables
ENV IDADIR="${IDA_INSTALL_DIR}"
ENV PATH="${IDA_INSTALL_DIR}:/opt/codeql:/opt/bindiff/bin:${PATH}"
ENV BINDIFF_PATH="/opt/bindiff/bin"
ENV TVHEADLESS=1

# Install the native IDA Python bindings required by ida-domain. TRAP extraction
# and the BinExport plugin share one active IDA database session per input.
# hcli already pointed the bindings at this install, so only the wheel IDA
# ships still has to be installed.
RUN pip install --no-cache-dir ${IDA_INSTALL_DIR}/idalib/python/idapro-*.whl && \
    pip install --no-cache-dir packaging typing-extensions && \
    pip install --no-cache-dir --no-deps ida-domain==0.5.0

# Set up application directory
WORKDIR /app

# Install the Python BinDiff API. Its BinExport parser is a required transitive
# dependency used when opening the generated artifacts.
COPY preprocessor/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy application code
COPY preprocessor/scripts/ /app/scripts/
COPY preprocessor/pipeline/ /app/pipeline/
COPY preprocessor/extractor/ /app/extractor/
COPY preprocessor/symbols/ /app/symbols/
COPY preprocessor/codeql-pack/ /app/codeql-pack/
COPY preprocessor/__init__.py /app/__init__.py

# Copy shared schemas and QL library (single source of truth from repo root)
COPY schemas/binary.dbscheme /app/codeql-pack/binary/binary.dbscheme

# Set up data directories
RUN mkdir -p /data/input /data/output

# Entrypoint
ENTRYPOINT ["python", "/app/scripts/preprocess.py"]
