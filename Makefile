.PHONY: install dev-install clean test lint format type-check run help \
	docker-build-preprocessor docker-build-diff docker-build-binql docker-build-cve \
	docker-build-all docker-up docker-down docker-logs preprocess analyze sync-schemas \
	check lint-fix

help:
	@echo "Available commands:"
	@echo ""
	@echo "  Setup:"
	@echo "    make install             - Install production dependencies"
	@echo "    make dev-install         - Install development dependencies"
	@echo "    make clean               - Remove cache and build artifacts"
	@echo ""
	@echo "  Development:"
	@echo "    make test                - Run tests"
	@echo "    make test-cov            - Run tests with coverage"
	@echo "    make lint                - Run code linting"
	@echo "    make lint-fix            - Auto-fix linting issues"
	@echo "    make format              - Format code with black"
	@echo "    make type-check          - Run type checking with mypy"
	@echo "    make check               - Run lint + type-check + test"
	@echo ""
	@echo "  Docker:"
	@echo "    make sync-schemas               - Sync schemas/ql into module dirs"
	@echo "    make docker-build-preprocessor  - Build preprocessing image"
	@echo "    make docker-build-diff          - Build Diff MCP server image"
	@echo "    make docker-build-binql         - Build BinQL MCP server image"
	@echo "    make docker-build-cve           - Build CVE MCP server image"
	@echo "    make docker-build-all           - Build all Docker images"
	@echo "    make docker-up                  - Start MCP server containers"
	@echo "    make docker-down                - Stop Docker containers"
	@echo "    make docker-logs                - View Docker container logs"
	@echo ""
	@echo "  Analysis:"
	@echo "    make preprocess VULN=<path> PATCHED=<path>           - Run preprocessing"
	@echo "    make analyze OUTPUT=<dir> [CVE=<cve-id>]             - Run multi-agent analysis"
	@echo "    make run VULN=<path> PATCHED=<path> [CVE=<cve-id>]  - Full pipeline"

uv-install:
	@command -v uv >/dev/null 2>&1 || { \
		echo "Installing uv..."; \
		curl -LsSf https://astral.sh/uv/install.sh | sh; \
	}

install: uv-install
	uv pip install -e .

dev-install: uv-install
	uv pip install -e ".[dev]"

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".mypy_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".ruff_cache" -exec rm -rf {} + 2>/dev/null || true
	rm -rf build dist

test:
	uv run pytest tests/ -v

test-cov:
	uv run pytest tests/ --cov=patchpoc --cov-report=html --cov-report=term

lint:
	uv run ruff check src/patchpoc/ mcp_servers/

lint-fix:
	uv run ruff check --fix src/patchpoc/ mcp_servers/

format:
	uv run black src/patchpoc/ mcp_servers/

type-check:
	uv run mypy src/patchpoc/

check: lint type-check test
	@echo "All checks passed ✓"

# Sync shared schemas and QL library into module directories before Docker builds.
# This avoids volume mounts - each image is self-contained.
sync-schemas:
	@echo "Syncing schemas/ and ql/ into module directories..."
	@mkdir -p mcp_servers/binql/schemas mcp_servers/binql/ql
	@cp schemas/binary.dbscheme mcp_servers/binql/schemas/binary.dbscheme
	@cp ql/Binary.qll mcp_servers/binql/ql/Binary.qll
	@echo "Done."

# Docker targets - each module has its own Dockerfile
docker-build-preprocessor:
	@echo "Removed existing preprocessor image (if any)"
	docker rmi patchpoc-preprocessor 2>/dev/null || true
	@echo "Building preprocessor image..."
	docker build -t patchpoc-preprocessor -f preprocessor/Dockerfile .

docker-build-diff:
	@echo "Removed existing Diff MCP server image (if any)"
	docker rmi patchpoc-diff-server 2>/dev/null || true
	@echo "Building Diff MCP server image..."
	docker build -t patchpoc-diff-server mcp_servers/diff/

docker-build-binql: sync-schemas
	@echo "Removed existing BinQL MCP server image (if any)"
	docker rmi patchpoc-binql-server 2>/dev/null || true
	@echo "Building BinQL MCP server image..."
	docker build -t patchpoc-binql-server mcp_servers/binql/

docker-build-cve:
	@echo "Removed existing CVE MCP server image (if any)"
	docker rmi patchpoc-cve-server 2>/dev/null || true
	@echo "Building CVE MCP server image..."
	docker build -t patchpoc-cve-server mcp_servers/cve/

docker-build-all: sync-schemas docker-build-preprocessor docker-build-diff docker-build-binql docker-build-cve

docker-up: sync-schemas
	docker compose up -d diff-server binql-server cve-server
	@echo "MCP servers started:"
	@echo "  Diff Server:  http://localhost:8891"
	@echo "  BinQL Server: http://localhost:8892"
	@echo "  CVE Server:   http://localhost:8893"

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f

OUTPUT ?= ./output
# Analysis targets
preprocess:
	@test -n "$(VULN)" || { echo "Usage: make preprocess VULN=<path> PATCHED=<path>"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make preprocess VULN=<path> PATCHED=<path>"; exit 1; }
	docker run --rm \
		-v $$(dirname $$(realpath $(VULN))):/data/input \
		-v $$(realpath $(OUTPUT)):/data/output \
		patchpoc-preprocessor \
		--vuln /data/input/$$(basename $(VULN)) \
		--patched /data/input/$$(basename $(PATCHED))

analyze:
	@test -n "$(OUTPUT)" || { echo "Usage: make analyze OUTPUT=<dir> [CVE=<cve-id>]"; exit 1; }
	uv run patchpoc --vuln dummy --patched dummy --output $(OUTPUT) --skip-preprocessing --start-servers $(if $(CVE),--cve $(CVE))

run:
	@test -n "$(VULN)" || { echo "Usage: make run VULN=<path> PATCHED=<path> [CVE=<cve-id>]"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make run VULN=<path> PATCHED=<path> [CVE=<cve-id>]"; exit 1; }
	uv run patchpoc --vuln $(VULN) --patched $(PATCHED) --start-servers $(if $(CVE),--cve $(CVE))
