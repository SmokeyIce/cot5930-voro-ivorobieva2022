import stat

from auditor import audits, remediation
from auditor.report import render_markdown


def test_propose_apply_verify_cycle(tmp_path):
    demo = tmp_path / "app_config.txt"
    demo.write_text("service_name=example-app\n")
    demo.chmod(0o666)

    proposal = remediation.propose_remediation(demo)
    assert proposal["status"] == "proposed"
    assert proposal["changes_made"] is False
    assert stat.S_IMODE(demo.stat().st_mode) == 0o666  # propose changes nothing

    refused = remediation.apply_approved_remediation("rm_everything", demo)
    assert refused["status"] == "error"
    assert stat.S_IMODE(demo.stat().st_mode) == 0o666

    applied = remediation.apply_approved_remediation(
        remediation.ACTION_FIX_DEMO, demo
    )
    assert applied["status"] == "applied"
    assert stat.S_IMODE(demo.stat().st_mode) == 0o600
    assert (tmp_path / "app_config.txt.bak").is_file()

    verified = remediation.verify_remediation(demo)
    assert verified["compliant"] is True


def test_full_audit_and_report(tmp_path):
    config = tmp_path / "sshd_config"
    config.write_text("PermitRootLogin yes\nX11Forwarding yes\n")
    report = audits.run_security_audit(
        ssh_config_path=config,
        sensitive_paths=[(config, 0o644, None)],
    )
    assert report["summary"]["total_checks"] > 0
    assert report["summary"]["actionable_by_severity"].get("high", 0) >= 1

    markdown = render_markdown(report)
    assert "# Linux Security Audit Report" in markdown
    assert "ssh_root_login" in markdown
    assert "Limitations" in markdown
