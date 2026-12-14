"""Shared finding schema for every audit tool.

Every check returns findings in this shape so the MCP client, the
deterministic report builder, and humans all see the same structure:

{
    "check_id": "ssh_root_login",
    "title": "SSH root login is permitted",
    "status": "finding",          # pass | finding | warning | error | not_applicable
    "severity": "high",           # critical | high | medium | low | info
    "evidence": "PermitRootLogin yes",
    "explanation": "Allows direct remote root authentication.",
    "recommendation": "Set PermitRootLogin no unless root SSH is required.",
    "remediation_available": false,
    "requires_approval": true,
}
"""

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def make_finding(
    check_id,
    title,
    status,
    severity,
    evidence,
    explanation,
    recommendation,
    remediation_available=False,
    requires_approval=True,
):
    return {
        "check_id": check_id,
        "title": title,
        "status": status,
        "severity": severity,
        "evidence": evidence,
        "explanation": explanation,
        "recommendation": recommendation,
        "remediation_available": remediation_available,
        "requires_approval": requires_approval,
    }
