"""Custom MCP server: exposes the read-only audit functions as MCP tools.

Transport is stdio (the MCP client — OpenCode — launches this process).
There is deliberately NO generic shell/exec tool. The single state-changing
tool (apply_approved_remediation) is bounded to one allowlisted action on
one demo file and is gated by the client's permission prompt, not by the
model's say-so.
"""

from mcp.server.fastmcp import FastMCP

from auditor import audits, remediation

mcp = FastMCP(
    "linux-auditor",
    instructions=(
        "Read-only/defensive Linux security auditing tools for the local host. "
        "Base every conclusion on tool evidence; never invent findings, counts, "
        "or settings. State uncertainty and tool errors. Never call "
        "apply_approved_remediation unless the user has explicitly approved the "
        "exact proposed change shown by propose_remediation."
    ),
)


@mcp.tool()
def get_system_info() -> dict:
    """Get limited host context (OS, kernel, architecture, hostname, uptime).

    Use at the start of an audit, or when the user asks what machine this is.
    Contains no findings by itself.
    """
    return audits.get_system_info()


@mcp.tool()
def audit_ssh_config() -> dict:
    """Audit SSH daemon configuration on this host (read-only).

    Use when the user asks about SSH security, remote login exposure, or SSH
    hardening. Returns structured findings with evidence for root login,
    password/public-key authentication, empty passwords, X11 forwarding,
    MaxAuthTries, and user allowlists. Effective values come from
    `sshd -T` when available, otherwise from config files (the response
    says which, and notes OpenSSH defaults for unset options).
    """
    return audits.audit_ssh_config()


@mcp.tool()
def audit_users_and_sudo() -> dict:
    """Audit local accounts and privilege-group membership (read-only).

    Use when the user asks who can administer this host, whether unexpected
    UID 0 or privileged accounts exist, or about sudo/docker group exposure.
    Never returns password hashes. Reports UID 0 anomalies, duplicate UIDs,
    login-capable human accounts, and sudo/wheel/admin/docker membership.
    """
    return audits.audit_users_and_sudo()


@mcp.tool()
def audit_sensitive_permissions(include_demo: bool = False) -> dict:
    """Check ownership/mode of an allowlist of sensitive paths (read-only).

    Use when the user asks about file permissions on SSH/sudo/system config
    paths. Set include_demo=true to also check the bundled demo file
    (demo/app_config.txt) used for the remediation demonstration.
    """
    return audits.audit_sensitive_permissions(include_demo=include_demo)


@mcp.tool()
def run_security_audit() -> dict:
    """Run the full read-only audit deterministically and return a report.

    Use when the user asks for a full security audit or overall posture.
    This runs the SSH, users/sudo, and permissions audits in server code
    (not by chaining tool calls) and returns prioritized counts computed
    from the findings. Prefer this over calling each tool separately for
    a full audit.
    """
    return audits.run_security_audit()


@mcp.tool()
def propose_remediation() -> dict:
    """Preview the one supported remediation. Changes nothing.

    Use only after a finding on the demo file has been shown to the user.
    Returns the exact before/after mode, impact, backup and rollback plan.
    The user must explicitly approve before apply_approved_remediation.
    """
    return remediation.propose_remediation()


@mcp.tool()
def apply_approved_remediation(action: str) -> dict:
    """Apply the single allowlisted remediation after explicit user approval.

    Only action="fix_demo_config_permissions" is supported (chmod the demo
    file to 0600, with a .bak backup first). Any other action is refused.
    Never call this without the user's explicit approval of the exact
    change from propose_remediation; the MCP client permission prompt is
    the enforcement gate.
    """
    return remediation.apply_approved_remediation(action)


@mcp.tool()
def verify_remediation() -> dict:
    """Verify the demo-file remediation outcome by re-checking its mode.

    Use immediately after apply_approved_remediation, and report the
    result honestly — compliant or not — without assuming success.
    """
    return remediation.verify_remediation()


def main():
    mcp.run()


if __name__ == "__main__":
    main()
