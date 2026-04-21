.PHONY: install dev-install clean test lint format type-check run help docker-build-preprocessor docker-build-mcp docker-up docker-down docker-logs preprocess analyze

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
	@echo "    make lint                - Run code linting"
	@echo "    make format              - Format code with black"
	@echo "    make type-check          - Run type checking with mypy"
	@echo ""
	@echo "  Docker:"
	@echo "    make docker-build-preprocessor  - Build preprocessing Docker image"
	@echo "    make docker-build-mcp           - Build MCP server Docker images"
	@echo "    make docker-up                  - Start MCP server containers"
	@echo "    make docker-down                - Stop Docker containers"
	@echo "    make docker-logs                - View Docker container logs"
	@echo ""
	@echo "  Analysis:"
	@echo "    make preprocess VULN=<path> PATCHED=<path>  - Run preprocessing"
	@echo "    make analyze OUTPUT=<dir>                    - Run multi-agent analysis"
	@echo "    make run VULN=<path> PATCHED=<path>         - Full pipeline"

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
	uv run pytest tests/ --cov=src --cov-report=html --cov-report=term

lint:
	uv run ruff check src/ agents/ schemas/ config/ mcp_servers/

format:
	uv run black src/ agents/ schemas/ config/ mcp_servers/

type-check:
	uv run mypy src/ agents/ schemas/ config/

# Docker targets
docker-build-preprocessor:
	docker build -t patchpoc-preprocessor -f docker/Dockerfile docker/

docker-build-mcp:
	docker compose build diff-server binql-server

docker-up:
	docker compose up -d diff-server binql-server
	@echo "MCP servers started:"
	@echo "  Diff Server:  http://localhost:8891"
	@echo "  BinQL Server: http://localhost:8892"

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f

# Analysis targets
preprocess:
	@test -n "$(VULN)" || { echo "Usage: make preprocess VULN=<path> PATCHED=<path>"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make preprocess VULN=<path> PATCHED=<path>"; exit 1; }
	docker run --rm \
		-v $$(dirname $$(realpath $(VULN))):/data/input:ro \
		-v $$(realpath $(OUTPUT:-./output)):/data/output \
		patchpoc-preprocessor \
		--vuln /data/input/$$(basename $(VULN)) \
		--patched /data/input/$$(basename $(PATCHED))

analyze:
	@test -n "$(OUTPUT)" || { echo "Usage: make analyze OUTPUT=<dir>"; exit 1; }
	uv run python main.py --vuln dummy --patched dummy --output $(OUTPUT) --skip-preprocessing

run:
	@test -n "$(VULN)" || { echo "Usage: make run VULN=<path> PATCHED=<path>"; exit 1; }
	@test -n "$(PATCHED)" || { echo "Usage: make run VULN=<path> PATCHED=<path>"; exit 1; }
	uv run python main.py --vuln $(VULN) --patched $(PATCHED)
