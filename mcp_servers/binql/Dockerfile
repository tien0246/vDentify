FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget unzip \
    && rm -rf /var/lib/apt/lists/*

# Install CodeQL CLI
ARG CODEQL_VERSION=2.16.0
RUN mkdir -p /opt/codeql && \
    wget -q "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" -O /tmp/codeql.zip && \
    unzip -q /tmp/codeql.zip -d /opt/ && \
    rm /tmp/codeql.zip

ENV PATH="/opt/codeql:${PATH}"

RUN pip install --no-cache-dir \
    fastmcp>=2.0.0 \
    starlette>=0.41.0 \
    pydantic>=2.9.0

COPY server.py /app/server.py
COPY schemas/ /app/schemas/
COPY ql/ /app/ql/

EXPOSE 8892

ENV CODEQL_BINARY_PATH=/opt/codeql

CMD ["python", "/app/server.py"]
