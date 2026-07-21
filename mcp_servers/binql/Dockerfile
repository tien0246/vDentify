FROM python:3.12-slim-bookworm

WORKDIR /app

RUN apt-get -o Acquire::Retries=5 \
    -o Acquire::http::Timeout=30 \
    -o Acquire::https::Timeout=30 \
    -o Acquire::ForceIPv4=true \
    update \
    && apt-get install -y --no-install-recommends \
    wget unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install CodeQL CLI
ARG CODEQL_VERSION=2.25.0
RUN mkdir -p /opt/codeql && \
    wget -q "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" -O /tmp/codeql.zip && \
    unzip -q /tmp/codeql.zip -d /opt/ && \
    rm /tmp/codeql.zip

ENV PATH="/opt/codeql:${PATH}"

RUN pip install --no-cache-dir \
    "fastmcp>=2.0.0" \
    "lief>=0.17.0,<0.18" \
    "starlette>=0.41.0" \
    "pydantic>=2.9.0"

COPY mcp_servers/ /app/mcp_servers/
COPY ql/ /app/ql/

EXPOSE 8892

ENV CODEQL_BINARY_PATH=/opt/codeql
ENV PATCHPOC_QL_DIR=/app/ql

CMD ["python", "-m", "mcp_servers.binql.server"]
