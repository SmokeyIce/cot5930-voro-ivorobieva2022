"""Course entry point for the Autonomous Linux Security Auditor.

Usage:
    uv run python app.py                        # full audit (JSON)
    uv run python app.py --format markdown      # full audit (report)
    uv run python app.py --tool audit_ssh_config
    uv run python app.py --mcp                  # start the MCP server (stdio)

OpenCode normally launches the MCP server itself via opencode.json
(`uv run python -m auditor.server`); this file is the human/grader entry.
"""

import sys

from auditor import cli, server


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--mcp" in argv:
        server.main()
        return 0
    return cli.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
