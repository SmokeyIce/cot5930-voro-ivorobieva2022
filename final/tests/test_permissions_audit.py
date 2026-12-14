import os
import pwd

from auditor.audits import audit_sensitive_permissions, check_sensitive_path

CURRENT_USER = pwd.getpwuid(os.getuid()).pw_name


def modes(findings):
    return [f for f in findings if f["check_id"] == "perm_mode"]


def test_world_writable_file_is_high(tmp_path):
    target = tmp_path / "app.conf"
    target.write_text("demo")
    target.chmod(0o666)
    findings = check_sensitive_path(target, 0o600, CURRENT_USER)
    assert modes(findings)[0]["severity"] == "high"


def test_compliant_file_passes(tmp_path):
    target = tmp_path / "app.conf"
    target.write_text("demo")
    target.chmod(0o600)
    findings = check_sensitive_path(target, 0o600, CURRENT_USER)
    assert findings[0]["status"] == "pass"


def test_missing_path_is_not_applicable(tmp_path):
    findings = check_sensitive_path(tmp_path / "nope", 0o600, CURRENT_USER)
    assert findings[0]["status"] == "not_applicable"


def test_audit_with_injected_paths(tmp_path):
    target = tmp_path / "authorized_keys"
    target.write_text("ssh-ed25519 AAAA demo")
    target.chmod(0o644)
    result = audit_sensitive_permissions(paths=[(target, 0o600, CURRENT_USER)])
    assert modes(result["findings"])
