# Autonomous Linux Security Auditor — agent instructions

Defensive course project: a read-only Linux security auditor exposed as MCP
tools, used from OpenCode with a local Ollama model (`ollama/qwen3:8b`).
Target host is this Kali VM itself.

## Stack (all free/local, no paid APIs, no API keys)

- Python 3.12 via `uv` (`uv sync`, `uv run ...`) — do NOT use system Python 3.14.
- MCP server: `mcp` Python SDK (FastMCP, stdio) in `auditor/server.py`.
- Client/agent: OpenCode (this tool) configured in `opencode.json`.
  `codemode: false` is deliberate — tools go directly to the model.
- Editor/debugging: VS Code. One agent edits at a time.

## Safety rules (non-negotiable)

1. Read-only by default. No generic shell/exec MCP tool, ever.
2. Fixed commands only, argv lists (never shell strings built from input),
   with timeouts. `/usr/sbin/sshd` is not on the user PATH — use absolute paths.
3. Never read/output password hashes or private keys.
4. The only state-changing tool is the demo-file remediation in
   `auditor/remediation.py`; it stays bounded to `demo/app_config.txt`,
   mode 0600, with backup + verify. It is gated by an OpenCode permission
   prompt (`effect: ask` in opencode.json), not by model instructions.
5. Never edit real sshd/sudoers/firewall/user/package state from agent code.
6. Every audit result is structured findings with evidence (see
   `auditor/findings.py`). Counts in reports are computed in Python
   (`auditor/report.py`), never estimated by a model.
7. Never commit secrets, hostnames/usernames in sample reports, `.venv`,
   or `*.bak` backups (see .gitignore).

## Verify before claiming done

```bash
uv run pytest
uv run python -m auditor.cli --tool audit_ssh_config
uv run python -m auditor.cli --format markdown
opencode mcp list
```
