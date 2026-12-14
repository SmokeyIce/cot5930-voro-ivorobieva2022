"""CLI front-end: run audits directly (no LLM, no MCP) for debugging/tests.

Examples:
    uv run python -m auditor.cli                      # full audit, JSON
    uv run python -m auditor.cli --format markdown    # full audit, report
    uv run python -m auditor.cli --tool audit_ssh_config
"""

import argparse
import json
from pathlib import Path

from auditor import audits
from auditor.report import render_markdown

TOOLS = {
    "get_system_info": audits.get_system_info,
    "audit_ssh_config": audits.audit_ssh_config,
    "audit_users_and_sudo": audits.audit_users_and_sudo,
    "audit_sensitive_permissions": lambda: audits.audit_sensitive_permissions(include_demo=False),
    "run_security_audit": lambda: audits.run_security_audit(),
}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only Linux security auditor (CLI)")
    parser.add_argument("--tool", choices=sorted(TOOLS), default="run_security_audit")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path, default=None, help="Write output to this file instead of stdout")
    args = parser.parse_args(argv)

    result = TOOLS[args.tool]()
    if args.format == "markdown":
        if args.tool != "run_security_audit":
            parser.error("--format markdown requires the full run_security_audit report")
        text = render_markdown(result)
    else:
        text = json.dumps(result, indent=2)

    if args.output:
        args.output.write_text(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
