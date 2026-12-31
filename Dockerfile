# Reliable Gate MCP server — Phase 2 hosting image.
#
# Lives at the repo ROOT (not in mcp/) because the build context must
# be the repo root: the server imports the reliable_gate/ package and
# reads SCORECARD.md, both of which sit at the root next to mcp/.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    RELIABLE_GATE_MCP_HOST=0.0.0.0 \
    RELIABLE_GATE_MCP_PORT=8080 \
    RELIABLE_GATE_HOLDS_PATH=/data/holds.json \
    RELIABLE_GATE_AUDIT_PATH=/data/audit.jsonl \
    RELIABLE_GATE_VAULT_PATH=/data/vault.sqlite3

WORKDIR /app

# Dependencies first (layer caching); server layer only — the
# reliable_gate core is stdlib-only and needs nothing installed.
COPY mcp/requirements.lock ./mcp/requirements.lock
RUN pip install --no-cache-dir --require-hashes -r mcp/requirements.lock

# The library (untouched), the MCP wrapper, and the scorecard the
# gate://scorecard resource serves.
COPY reliable_gate/ ./reliable_gate/
COPY mcp/ ./mcp/
COPY SCORECARD.md ./SCORECARD.md

# Fly mounts the persistent volume over /data at runtime; the local
# mkdir just keeps plain `docker run` (without a volume) working.
RUN mkdir -p /data

EXPOSE 8080

# PORT (injected by Fly) takes precedence in server.py when set;
# otherwise RELIABLE_GATE_MCP_PORT (8080 above) is used.
CMD ["python", "mcp/server.py"]
