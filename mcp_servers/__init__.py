"""MCP servers for PatchPOC - query-only tools for pre-computed analysis data.

Each server is a self-contained module with its own Dockerfile:
  - diff/   - BinDiff query server (:8891)
  - binql/  - CodeQL database query server (:8892)
  - cve/    - CVE lookup server (:8893)
"""
