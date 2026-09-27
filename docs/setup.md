# Setup

## Requirements

| Tool | Version | Used for |
|---|---|---|
| Python | 3.12 or newer (local development pins 3.13) | Runtime |
| uv | recent | Dependency management |
| Docker with Compose v2 | recent | Preprocessing container and MCP servers |
| IDA | 9.4 (Classroom Free or Pro) with the Hex-Rays decompiler | Installed inside the preprocessing image |
| Bun | 1.3 or newer | TUI only |

The preprocessing image is `linux/amd64` only, because IDA has no Linux ARM64
build.

## Install

```bash
git clone https://github.com/tien0246/vDentify.git
cd vDentify
make dev-install        # or: make install (runtime dependencies only)
make tui-install        # optional, installs the TUI dependencies with Bun
```

## Configure

```bash
cp .env.example .env
```

Set the three required values; everything else has a default. See
[configuration.md](configuration.md) for the full list.

```dotenv
VDENTIFY_LLM_MODEL=deepseek-v4-pro
VDENTIFY_LLM_BASE_URL=https://opencode.ai/zen/go/v1
VDENTIFY_LLM_API_KEY=...
```

## Build the Docker images

The preprocessing image installs IDA at build time. Put these two files in
`preprocessor/assets/` (the directory is gitignored):

| File | Content |
|---|---|
| `ida-classroom-free_94_x64linux.run` | IDA 9.4 Linux installer, under its downloaded name |
| `idapro.hexlic` | Hex-Rays licence including the decompiler |

Then build all three images:

```bash
make docker-build-all   # vdentify-preprocessor, Diff MCP, BinQL MCP
```

Or one at a time with `make docker-build-preprocessor`, `make docker-build-diff`
and `make docker-build-binql`.

## Check the installation

```bash
make test
vdentify --help
```

A full run needs the images and a reachable LLM endpoint:

```bash
vdentify --before ./bin/before --after ./bin/after --start-servers
```
