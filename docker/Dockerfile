FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Install system dependencies
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    wget \
    curl \
    unzip \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install IDA Pro (headless) — mount or copy your licensed IDA installation
# The IDA installation should be provided via volume mount at /opt/ida
ENV IDADIR=/opt/ida
ENV PATH="${IDADIR}:${PATH}"

# Install CodeQL CLI
ARG CODEQL_VERSION=2.16.0
RUN mkdir -p /opt/codeql && \
    wget -q "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" -O /tmp/codeql.zip && \
    unzip -q /tmp/codeql.zip -d /opt/ && \
    rm /tmp/codeql.zip
ENV PATH="/opt/codeql:${PATH}"

# Install BinDiff — mount or provide your licensed BinDiff installation
ENV BINDIFF_DIR=/opt/bindiff
ENV PATH="${BINDIFF_DIR}/bin:${PATH}"

# Set up application directory
WORKDIR /app

# Install Python dependencies
COPY requirements.txt /app/requirements.txt
RUN pip3 install --no-cache-dir -r /app/requirements.txt

# Copy application code
COPY app/ /app/

# Copy CodeQL extractor configuration
COPY app/extractor/ /app/extractor/

# Set up data directories
RUN mkdir -p /data/input /data/output

# Entrypoint
ENTRYPOINT ["python3", "/app/scripts/preprocess.py"]
