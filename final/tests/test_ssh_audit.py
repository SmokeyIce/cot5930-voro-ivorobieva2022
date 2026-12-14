from pathlib import Path

from auditor.audits import audit_ssh_config, parse_sshd_config_text

FIXTURES = Path(__file__).parent / "fixtures"


def by_check_id(findings):
    return {f["check_id"]: f for f in findings}


def test_first_obtained_value_wins():
    settings = parse_sshd_config_text("PermitRootLogin no\nPermitRootLogin yes\n")
    assert settings["permitrootlogin"] == "no"


def test_insecure_fixture_is_flagged():
    result = audit_ssh_config(FIXTURES / "sshd_config_insecure.conf")
    findings = by_check_id(result["findings"])
    assert findings["ssh_root_login"]["severity"] == "high"
    assert findings["ssh_root_login"]["status"] == "finding"
    assert findings["ssh_password_auth"]["status"] == "finding"
    assert findings["ssh_pubkey_auth"]["status"] == "finding"
    assert findings["ssh_empty_passwords"]["severity"] == "high"
    assert findings["ssh_x11_forwarding"]["status"] == "finding"
    assert findings["ssh_max_auth_tries"]["status"] == "warning"


def test_secure_fixture_passes():
    result = audit_ssh_config(FIXTURES / "sshd_config_secure.conf")
    findings = by_check_id(result["findings"])
    assert findings["ssh_root_login"]["status"] == "pass"
    assert findings["ssh_password_auth"]["status"] == "pass"
    assert findings["ssh_pubkey_auth"]["status"] == "pass"
    assert findings["ssh_empty_passwords"]["status"] == "pass"
    assert findings["ssh_user_allowlist"]["status"] == "pass"


def test_unset_password_auth_uses_openssh_default_yes(tmp_path):
    config = tmp_path / "sshd_config"
    config.write_text("# nothing set explicitly\n")
    findings = by_check_id(audit_ssh_config(config)["findings"])
    assert findings["ssh_password_auth"]["status"] == "finding"
    assert findings["ssh_password_auth"]["severity"] == "medium"
    assert "effective default" in findings["ssh_password_auth"]["evidence"]


def test_missing_config_is_not_applicable(tmp_path):
    result = audit_ssh_config(tmp_path / "does-not-exist.conf")
    assert result["findings"][0]["status"] == "not_applicable"
