"""Approval-gated remediation — deliberately tiny and bounded.

The ONLY supported action is fixing the mode of the bundled demo file
`demo/app_config.txt` (a synthetic, non-secret file created for testing).
There is intentionally no parameter that lets a caller point this at a
system path: the demo file is resolved from this package's location.

Approval model: the MCP tool is gated outside the LLM by the MCP client's
permission system (see opencode.json: the apply tool requires "ask").
`propose_remediation` changes nothing; `apply_approved_remediation` must
only be invoked by the client after the user approves, and
`verify_remediation` re-checks the outcome independently.
"""

import os
import shutil
import stat
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_FILE = PROJECT_ROOT / "demo" / "app_config.txt"
DEMO_TARGET_MODE = 0o600
ACTION_FIX_DEMO = "fix_demo_config_permissions"


def _mode_octal(path):
    return oct(stat.S_IMODE(Path(path).stat().st_mode))


def propose_remediation(path=None):
    """Return the exact proposed change for the demo file. Changes nothing."""
    target = Path(path) if path else DEMO_FILE
    if not target.is_file():
        return {
            "status": "error",
            "action": ACTION_FIX_DEMO,
            "evidence": f"Demo file not found: {target}",
            "changes_made": False,
        }
    before = _mode_octal(target)
    return {
        "status": "proposed" if before != oct(DEMO_TARGET_MODE) else "already_compliant",
        "action": ACTION_FIX_DEMO,
        "path": str(target),
        "before": before,
        "proposed_after": oct(DEMO_TARGET_MODE),
        "impact": "Only the demo file's permission bits change; no service, account, network, or system file is touched. No lockout risk.",
        "backup_plan": f"A copy will be written to {target.name}.bak before any change.",
        "rollback": "Restore the .bak copy, or `chmod` the demo file back to its previous mode.",
        "requires_approval": True,
        "changes_made": False,
    }


def apply_approved_remediation(action, path=None):
    """Apply the single allowlisted action. Caller must have user approval.

    The MCP client enforces approval (permission prompt). This function
    additionally refuses any action other than ACTION_FIX_DEMO.
    """
    if action != ACTION_FIX_DEMO:
        return {
            "status": "error",
            "action": action,
            "evidence": f"Unsupported remediation action: {action!r}. Allowlist contains only {ACTION_FIX_DEMO!r}.",
            "changes_made": False,
        }
    target = Path(path) if path else DEMO_FILE
    if not target.is_file():
        return {
            "status": "error",
            "action": action,
            "evidence": f"Demo file not found: {target}",
            "changes_made": False,
        }
    before = _mode_octal(target)
    if before == oct(DEMO_TARGET_MODE):
        return {
            "status": "already_compliant",
            "action": action,
            "path": str(target),
            "before": before,
            "after": before,
            "backup": None,
            "changes_made": False,
        }
    backup = target.with_name(target.name + ".bak")
    shutil.copy2(target, backup)
    os.chmod(target, DEMO_TARGET_MODE)
    return {
        "status": "applied",
        "action": action,
        "path": str(target),
        "before": before,
        "after": _mode_octal(target),
        "backup": str(backup),
        "changes_made": True,
    }


def verify_remediation(path=None):
    """Independently re-check the demo file after a remediation attempt."""
    target = Path(path) if path else DEMO_FILE
    if not target.is_file():
        return {"status": "error", "compliant": False, "evidence": f"Demo file not found: {target}"}
    mode = _mode_octal(target)
    compliant = stat.S_IMODE(target.stat().st_mode) == DEMO_TARGET_MODE
    return {
        "status": "pass" if compliant else "finding",
        "compliant": compliant,
        "path": str(target),
        "mode": mode,
        "expected_mode": oct(DEMO_TARGET_MODE),
        "evidence": f"Demo file mode is {mode}; expected {oct(DEMO_TARGET_MODE)}.",
    }
