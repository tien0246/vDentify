.PHONY: install dev-install clean test lint format type-check run help \
	docker-build-preprocessor docker-build-diff docker-build-binql \
	docker-build-all docker-up docker-down docker-logs preprocess analyze \
	check check-all lint-fix tui-install tui tui-test tui-typecheck tui-build \
	bench-sync bench-qualify bench-build bench-run bench-evaluate bench-report \
	bench-e2e bench-dataset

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
	@echo "    make check-all           - Run Python and OpenTUI checks"
	@echo "    make tui-install         - Install OpenTUI dependencies with Bun"
	@echo "    make tui-test            - Run OpenTUI tests"
	@echo "    make tui-typecheck       - Type-check the OpenTUI frontend"
	@echo "    make tui-build           - Build the portable OpenTUI Bun bundle"
	@echo ""
	@echo "  Docker:"
	@echo "    make docker-build-preprocessor  - Build preprocessing image"
	@echo "    make docker-build-diff          - Build Diff MCP server image"
	@echo "    make docker-build-binql         - Build BinQL MCP server image"
	@echo "    make docker-build-all           - Build all Docker images"
	@echo "    make docker-up                  - Start MCP server containers"
	@echo "    make docker-down                - Stop Docker containers"
	@echo "    make docker-logs                - View Docker container logs"
	@echo ""
	@echo "  Benchmark:"
	@echo "    make bench-dataset                                   - One-time: fetch ARVO + qualify into splits"
	@echo "    make bench-e2e MODEL=<id> LIMIT=5                    - Build, run, evaluate, report in one pass"
	@echo ""
	@echo "    make bench-sync                                      - Fetch and verify the pinned ARVO database"
	@echo "    make bench-qualify                                   - Re-qualify ARVO into cases and a split"
	@echo "    make bench-build SPLIT=gold                          - Build both revisions and derive oracles"
	@echo "    make bench-run SPLIT=gold MODEL=<id>                 - Preprocess once, then run trials"
	@echo "    make bench-evaluate SPLIT=gold MODEL=<id>            - Score trials against oracles"
	@echo "    make bench-report SPLIT=gold MODEL=<id>              - Aggregate with bootstrap intervals"
	@echo ""
	@echo "  Analysis:"
	@echo "    make preprocess VULN=<path> PATCHED=<path>           - Run preprocessing"
	@echo "    make analyze OUTPUT=<dir>                             - Run multi-agent analysis"
	@echo "    make run VULN=<path> PATCHED=<path>                  - Full pipeline"
	@echo "    make tui VULN=<path> PATCHED=<path>                  - Full pipeline in OpenTUI"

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

tui-install:
	bun install --cwd tui

tui-test:
	bun test --cwd tui

tui-typecheck:
	bun run --cwd tui typecheck

tui-build:
	bun run --cwd tui build

check-all: check tui-typecheck tui-test
	@echo "Python and OpenTUI checks passed ✓"

# Docker targets - each module has its own Dockerfile
docker-build-preprocessor:
	@echo "Removed existing preprocessor image (if any)"
	docker rmi patchpoc-preprocessor 2>/dev/null || true
	@echo "Building preprocessor image..."
	docker build --platform linux/amd64 -t patchpoc-preprocessor -f preprocessor/Dockerfile .

docker-build-diff:
	@echo "Removed existing Diff MCP server image (if any)"
	docker rmi patchpoc-diff-server 2>/dev/null || true
	@echo "Building Diff MCP server image..."
	docker build -t patchpoc-diff-server mcp_servers/diff/

docker-build-binql:
	@echo "Removed existing BinQL MCP server image (if any)"
	docker rmi patchpoc-binql-server 2>/dev/null || true
	@echo "Building BinQL MCP server image..."
	docker build --platform linux/amd64 -t patchpoc-binql-server -f mcp_servers/binql/Dockerfile .

docker-build-all: docker-build-preprocessor docker-build-diff docker-build-binql

docker-up:
	@mkdir -p "$(OUTPUT)"
	PATCHPOC_OUTPUT_DIR="$$(cd "$(OUTPUT)" && pwd -P)" docker compose up -d --wait diff-server binql-server
	@echo "MCP servers started:"
	@echo "  Diff Server:  http://localhost:8891"
	@echo "  BinQL Server: http://localhost:8892"

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f

OUTPUT ?= ./output
COUNT ?= 10

# Benchmark targets. The workspace holds the pinned dataset, the built case
# binaries with their oracles, and the per-trial state; keep it out of the repo.
BENCH_WORKSPACE ?= ./benchmark-workspace
SPLIT ?= gold
LIMIT ?= 0
JOBS ?= 5

bench-sync:
	uv run patchpoc-benchmark --workspace "$(BENCH_WORKSPACE)" sync

bench-qualify:
	uv run patchpoc-benchmark --workspace "$(BENCH_WORKSPACE)" qualify --git-verify

bench-build:
	uv run patchpoc-benchmark --workspace "$(BENCH_WORKSPACE)" build \
		--split "$(SPLIT)" --limit "$(LIMIT)" --jobs "$(JOBS)"

bench-run:
	@test -n "$(MODEL)" || { echo "Usage: make bench-run MODEL=<identifier>"; exit 1; }
	uv run patchpoc-benchmark --workspace "$(BENCH_WORKSPACE)" run \
		--split "$(SPLIT)" --limit "$(LIMIT)" --model "$(MODEL)" --count "$(COUNT)"

bench-evaluate:
	@test -n "$(MODEL)" || { echo "Usage: make bench-evaluate MODEL=<identifier>"; exit 1; }
	uv run patchpoc-benchmark --workspace "$(BENCH_WORKSPACE)" evaluate \
		--split "$(SPLIT)" --limit "$(LIMIT)" --model "$(MODEL)"

bench-report:
	@test -n "$(MODEL)" || { echo "Usage: make bench-report MODEL=<identifier>"; exit 1; }
	uv run patchpoc-benchmark --workspace "$(BENCH_WORKSPACE)" report \
		--split "$(SPLIT)" --model "$(MODEL)"

bench-e2e: bench-build bench-run bench-evaluate bench-report
	@echo "Benchmark end-to-end complete for split $(SPLIT), model $(MODEL)"

bench-dataset: bench-sync bench-qualify
	@echo "Dataset ready in $(BENCH_WORKSPACE)/manifest"

# Analysis targets
preprocess:
	@test -n "$(VULN)" || { echo "Usage: make preprocess VULN=<path> PATCHED=<path>"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make preprocess VULN=<path> PATCHED=<path>"; exit 1; }
	@test -f signatures/catalog.json || { echo "Missing signatures/catalog.json"; exit 1; }
	@set -e; \
		vuln="$$(realpath "$(VULN)")"; \
		patched="$$(realpath "$(PATCHED)")"; \
		mkdir -p "$(OUTPUT)"; \
		output="$$(realpath "$(OUTPUT)")"; \
		vuln_dir="$$(dirname "$$vuln")"; \
		patched_dir="$$(dirname "$$patched")"; \
		docker run --rm --platform linux/amd64 \
		-v "$$vuln_dir:/data/input_vuln:ro" \
		-v "$$patched_dir:/data/input_patched:ro" \
		-v "$$output:/data/output" \
		-v "$$(pwd)/signatures:/data/signatures:ro" \
		patchpoc-preprocessor \
		--vuln "/data/input_vuln/$$(basename "$$vuln")" \
		--patched "/data/input_patched/$$(basename "$$patched")" \
		--output /data/output

analyze:
	@test -n "$(OUTPUT)" || { echo "Usage: make analyze OUTPUT=<dir>"; exit 1; }
	uv run patchpoc --vuln dummy --patched dummy --output "$(OUTPUT)" --count "$(COUNT)" --skip-preprocessing --start-servers

run:
	@test -n "$(VULN)" || { echo "Usage: make run VULN=<path> PATCHED=<path>"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make run VULN=<path> PATCHED=<path>"; exit 1; }
	uv run patchpoc --vuln "$(VULN)" --patched "$(PATCHED)" --output "$(OUTPUT)" --count "$(COUNT)" --start-servers

tui:
	@test -n "$(VULN)" || { echo "Usage: make tui VULN=<path> PATCHED=<path>"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make tui VULN=<path> PATCHED=<path>"; exit 1; }
	uv run patchpoc-tui --vuln "$(VULN)" --patched "$(PATCHED)" --output "$(OUTPUT)" --count "$(COUNT)" --start-servers
