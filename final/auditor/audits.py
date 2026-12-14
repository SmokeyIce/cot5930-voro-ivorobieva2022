"""Read-only Linux audit functions.

Design rules (see README "Safety model"):
- No state changes. These functions only read files and run fixed,
  argument-validated commands with timeouts.
- No user-controlled shell strings are ever executed.
- Failures (missing files, permission denied, missing sshd) are returned
  as structured findings, never raised into the agent loop.
- Password hashes (/etc/shadow contents) and private keys are never read.
"""

import grp
import os
import pwd
import shutil
import socket
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from auditor.findings import make_finding

SSHD_CONFIG = Path("/etc/ssh/sshd_config")
SSHD_BINARY = "/usr/sbin/sshd"
LOGIN_SHELLS_DISABLED = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", ""}

# --------------------------------------------------------------------------
# System info
# --------------------------------------------------------------------------


def _read_os_release(path=Path("/etc/os-release")):
    info = {}
    try:
        for line in path.read_text(errors="replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                info[key.strip()] = value.strip().strip('"')
    except OSError:
        pass
    return info


def get_system_info():
    """Collect limited, non-sensitive host context for an audit report."""
    os_release = _read_os_release()
    uname = os.uname()
    uptime_seconds = None
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    return {
        "tool": "get_system_info",
        "os": os_release.get("NAME", "unknown"),
        "os_version": os_release.get("VERSION_ID", os_release.get("VERSION", "unknown")),
        "kernel": uname.release,
        "machine": uname.machine,
        "hostname": socket.gethostname(),
        "uptime_seconds": uptime_seconds,
        "findings": [],
    }


# --------------------------------------------------------------------------
# SSH configuration
# --------------------------------------------------------------------------


def parse_sshd_config_text(text, base_dir=None, _depth=0):
    """Parse sshd_config text. First obtained value wins (real sshd semantics).

    `Include` directives are expanded inline; relative include paths resolve
    against the including file's directory (OpenSSH resolves them under
    /etc/ssh, which is also our base_dir for the main config).
    Returns {lowercase_keyword: raw_value}.
    """
    settings = {}
    if _depth > 5:
        return settings
    base_dir = base_dir or Path("/etc/ssh")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        # sshd allows `Keyword=value` too.
        if "=" in parts[0]:
            key, _, value = parts[0].partition("=")
            key = key.lower()
            value = value.strip()
        if key == "include":
            for pattern in value.split():
                include_path = Path(pattern)
                if not include_path.is_absolute():
                    include_path = base_dir / include_path
                for included in sorted(include_path.parent.glob(include_path.name)):
                    try:
                        included_text = included.read_text(errors="replace")
                    except OSError:
                        continue
                    for k, v in parse_sshd_config_text(
                        included_text, included.parent, _depth + 1
                    ).items():
                        settings.setdefault(k, v)
            continue
        settings.setdefault(key, value)
    return settings


def parse_sshd_config_file(path):
    path = Path(path)
    return parse_sshd_config_text(path.read_text(errors="replace"), path.parent)


def _effective_sshd_settings():
    """Try `sshd -T` (absolute path; sshd is often not on the user PATH).

    Returns (settings_or_None, limitation_note). Fails gracefully when the
    binary is missing, not runnable unprivileged, or lacks hostkeys.
    """
    if not os.path.exists(SSHD_BINARY):
        return None, f"{SSHD_BINARY} not present; analyzed config files only."
    try:
        proc = subprocess.run(
            [SSHD_BINARY, "-T"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"sshd -T could not run ({exc}); analyzed config files only."
    if proc.returncode != 0:
        reason = (proc.stderr or proc.stdout).strip().splitlines()
        reason = reason[0] if reason else "non-zero exit"
        return None, f"sshd -T unavailable ({reason}); analyzed config files only."
    settings = {}
    for line in proc.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            settings[parts[0].lower()] = parts[1].strip()
    return settings, "Effective settings from `sshd -T`; config files used as fallback."


def _yes_no(settings, key):
    value = settings.get(key)
    return value.strip().lower() if value is not None else None


def audit_ssh_config(config_path=None):
    """Inspect SSH daemon settings. Read-only; never edits configuration."""
    path = Path(config_path) if config_path else SSHD_CONFIG
    base = {
        "check_id": "ssh_config_present",
        "title": "SSH server configuration",
        "status": "not_applicable",
        "severity": "info",
        "evidence": f"{path} not found",
        "explanation": "No sshd_config was found on this host, so SSH server hardening cannot be assessed.",
        "recommendation": "No action unless an SSH daemon is expected to run here.",
        "remediation_available": False,
        "requires_approval": True,
    }
    if not path.is_file():
        return {"tool": "audit_ssh_config", "findings": [base], "settings_source": "none"}

    try:
        file_settings = parse_sshd_config_file(path)
    except OSError as exc:
        finding = dict(base, status="error", evidence=f"Could not read {path}: {exc}")
        return {"tool": "audit_ssh_config", "findings": [finding], "settings_source": "error"}

    effective, source_note = _effective_sshd_settings() if config_path is None else (None, "Analyzed the supplied config file only.")
    settings = dict(file_settings)
    source = f"config files (explicit Include directives resolved); {source_note}"
    if effective:
        settings = {**file_settings, **effective}
        source = source_note

    findings = []

    def add(check_id, title, status, severity, evidence, explanation, recommendation):
        findings.append(
            make_finding(check_id, title, status, severity, evidence, explanation, recommendation)
        )

    add(
        "ssh_config_present", "SSH server configuration present", "pass", "info",
        f"{path} found; settings source: {source}",
        "An sshd_config exists and was readable without modification.",
        "No action.",
    )

    # PermitRootLogin — OpenSSH default (Debian) is prohibit-password.
    raw = settings.get("permitrootlogin")
    value = raw.strip().lower() if raw else None
    if value == "yes":
        add("ssh_root_login", "SSH root login is permitted", "finding", "high",
            "PermitRootLogin yes",
            "Allows direct remote authentication as root, a high-value target for credential attacks.",
            "Set 'PermitRootLogin no' (or 'prohibit-password' if key-based root access is truly required) after confirming a non-root admin account with sudo exists.")
    elif value in ("without-password", "prohibit-password", "forced-commands-only"):
        add("ssh_root_login", "SSH root login restricted to keys", "pass", "info",
            f"PermitRootLogin {raw}",
            "Password-based root SSH login is disabled; key-based root access remains possible.",
            "Review whether root SSH is needed at all; prefer a named admin account plus sudo.")
    elif value == "no":
        add("ssh_root_login", "SSH root login disabled", "pass", "info",
            "PermitRootLogin no", "Direct root SSH login is disabled.", "No action.")
    else:
        add("ssh_root_login", "PermitRootLogin not explicitly set", "warning", "low",
            "PermitRootLogin unset (OpenSSH default: prohibit-password)",
            "The effective value depends on the sshd build default rather than an explicit local policy.",
            "Set PermitRootLogin explicitly so the intended posture is auditable in the config file.")

    # PasswordAuthentication — OpenSSH default is yes.
    value = _yes_no(settings, "passwordauthentication")
    if value == "yes" or value is None:
        add("ssh_password_auth", "SSH password authentication enabled", "finding", "medium",
            "PasswordAuthentication yes" if value == "yes" else "PasswordAuthentication unset (effective default: yes)",
            "Password login exposes the host to online brute-force and credential-stuffing attacks, especially if port 22 is reachable.",
            "If key-only access is feasible, set 'PasswordAuthentication no' and confirm key login works before restarting sshd. Otherwise enforce strong unique passwords, rate limiting/fail2ban, and consider a non-standard source allowlist.")
    elif value == "no":
        add("ssh_password_auth", "SSH password authentication disabled", "pass", "info",
            "PasswordAuthentication no", "Only public-key (or other non-password) authentication is accepted.", "No action.")
    else:
        add("ssh_password_auth", "PasswordAuthentication has an unrecognised value", "warning", "low",
            f"PasswordAuthentication {settings.get('passwordauthentication')!r}",
            "The value could not be classified as yes/no.", "Review the sshd_config value manually.")

    # PubkeyAuthentication — default yes.
    value = _yes_no(settings, "pubkeyauthentication")
    if value == "no":
        add("ssh_pubkey_auth", "SSH public-key authentication disabled", "finding", "medium",
            "PubkeyAuthentication no",
            "Disabling key authentication forces reliance on passwords and removes the stronger option.",
            "Enable PubkeyAuthentication unless a specific policy requires password-only access.")
    else:
        evidence = f"PubkeyAuthentication {settings['pubkeyauthentication']}" if value else "PubkeyAuthentication unset (effective default: yes)"
        add("ssh_pubkey_auth", "SSH public-key authentication available", "pass", "info",
            evidence, "Key-based SSH authentication is available.", "No action.")

    # PermitEmptyPasswords — default no.
    value = _yes_no(settings, "permitemptypasswords")
    if value == "yes":
        add("ssh_empty_passwords", "SSH empty passwords permitted", "finding", "high",
            "PermitEmptyPasswords yes",
            "Accounts with empty passwords could be used to log in remotely where password auth is enabled.",
            "Set 'PermitEmptyPasswords no' and audit local accounts for empty passwords.")
    else:
        add("ssh_empty_passwords", "SSH empty passwords not permitted", "pass", "info",
            "PermitEmptyPasswords no" if value == "no" else "PermitEmptyPasswords unset (effective default: no)",
            "Empty-password remote login is not permitted by sshd.", "No action.")

    # X11Forwarding — default no on Debian builds.
    value = _yes_no(settings, "x11forwarding")
    if value == "yes":
        add("ssh_x11_forwarding", "SSH X11 forwarding enabled", "finding", "low",
            "X11Forwarding yes",
            "X11 forwarding lets remote clients display local windows; it widens the trusted channel and is rarely needed on servers.",
            "Set 'X11Forwarding no' unless GUI forwarding over SSH is an explicit requirement.")
    else:
        add("ssh_x11_forwarding", "SSH X11 forwarding disabled or unset", "pass", "info",
            "X11Forwarding no" if value == "no" else "X11Forwarding unset (distribution default applies)",
            "X11 forwarding is not enabled in the effective configuration.", "No action.")

    # MaxAuthTries — lower is better; unset defaults to 6.
    raw = settings.get("maxauthtries")
    try:
        tries = int(raw) if raw is not None else 6
    except ValueError:
        tries = None
    if tries is None:
        add("ssh_max_auth_tries", "MaxAuthTries could not be parsed", "warning", "low",
            f"MaxAuthTries {raw!r}", "The value is not an integer.", "Set MaxAuthTries to an explicit integer such as 4.")
    elif tries > 6:
        add("ssh_max_auth_tries", "MaxAuthTries is permissive", "warning", "low",
            f"MaxAuthTries {tries}",
            "Many permitted authentication attempts per connection ease password guessing.",
            "Set 'MaxAuthTries 4' (or lower).")
    else:
        add("ssh_max_auth_tries", "MaxAuthTries within expected range", "pass", "info",
            f"MaxAuthTries {tries}" + ("" if raw else " (effective default)"),
            "Authentication attempts per connection are limited.", "No action.")

    # AllowUsers / AllowGroups allowlists.
    if settings.get("allowusers") or settings.get("allowgroups"):
        present = "AllowUsers" if settings.get("allowusers") else "AllowGroups"
        add("ssh_user_allowlist", "SSH user allowlist configured", "pass", "info",
            f"{present} is set", "SSH login is restricted to named users/groups.", "Keep the allowlist current when administrators change.")
    else:
        add("ssh_user_allowlist", "No SSH user allowlist", "finding", "info",
            "AllowUsers/AllowGroups unset",
            "Any local account with credentials may attempt SSH login, subject to other settings.",
            "Consider an AllowGroups admin allowlist if only administrators need SSH.")

    return {
        "tool": "audit_ssh_config",
        "findings": findings,
        "settings_source": source,
        "checked_config": str(path),
    }


# --------------------------------------------------------------------------
# Users and sudo / privilege groups
# --------------------------------------------------------------------------

PRIVILEGE_GROUPS = ("sudo", "wheel", "admin", "docker")


def evaluate_users(records, group_members):
    """Pure privilege-review logic over account records (unit-testable).

    records: iterable of dicts with name/uid/gid/gecos/home/shell/passwd_field.
    group_members: {group_name: [usernames]} for PRIVILEGE_GROUPS present.
    """
    records = list(records)
    findings = []

    def add(check_id, title, status, severity, evidence, explanation, recommendation):
        findings.append(
            make_finding(check_id, title, status, severity, evidence, explanation, recommendation)
        )

    extra_uid0 = sorted(r["name"] for r in records if r["uid"] == 0 and r["name"] != "root")
    if extra_uid0:
        add("users_extra_uid0", "Additional UID 0 accounts exist", "finding", "critical",
            "UID 0 accounts besides root: " + ", ".join(extra_uid0),
            "Any UID 0 account is fully equivalent to root and bypasses normal privilege boundaries.",
            "Remove UID 0 from every account except root; use named sudo accounts instead.")
    else:
        add("users_extra_uid0", "Only root has UID 0", "pass", "info",
            "No UID 0 accounts besides root", "No hidden root-equivalent accounts were found.", "No action.")

    empty_pw = sorted(r["name"] for r in records if r.get("passwd_field") == "")
    if empty_pw:
        add("users_empty_password_field", "Accounts with empty password field", "finding", "high",
            "Empty password field in account records: " + ", ".join(empty_pw),
            "An empty field is not the locked-account marker ('x'/'!'); depending on PAM/sshd settings these accounts may be loginable without a password.",
            "Lock or remove these accounts, or set a real password policy; verify with `passwd -S <user>`.")

    seen_uids = {}
    duplicate_uids = []
    for r in records:
        if r["uid"] in seen_uids and r["uid"] >= 1000:
            duplicate_uids.append(r["name"])
        seen_uids.setdefault(r["uid"], r["name"])
    if duplicate_uids:
        add("users_duplicate_uid", "Human accounts share a UID", "warning", "medium",
            "UID shared by: " + ", ".join(sorted(duplicate_uids)),
            "Shared UIDs break accountability and can grant one user another's files.",
            "Assign each human account a unique UID.")

    human_login = sorted(
        r["name"] for r in records
        if r["uid"] >= 1000 and r.get("shell") not in LOGIN_SHELLS_DISABLED
    )
    add("users_human_login_accounts", "Login-capable human accounts", "pass" if human_login else "warning",
        "info",
        ("Login-capable accounts (UID >= 1000, login shell): " + ", ".join(human_login)) if human_login else "No login-capable human accounts found",
        "These accounts can authenticate interactively; this list is the review baseline for administrators.",
        "Confirm every listed account is expected; disable service accounts that have login shells.")

    for group in PRIVILEGE_GROUPS:
        # root is trivially privileged; listing it adds noise, not signal.
        members = sorted(m for m in group_members.get(group, []) if m != "root")
        if not members:
            continue
        if group == "docker":
            add("users_privileged_group_docker", "Users in the docker group", "finding", "medium",
                "docker group members: " + ", ".join(members),
                "Docker group membership grants root-equivalent control of the host via the Docker daemon socket on most installs.",
                "Restrict docker group membership to trusted administrators and treat it as full host admin equivalent.")
        else:
            add(f"users_privileged_group_{group}", f"Members of privileged group '{group}'", "finding", "info",
                f"{group} group members: " + ", ".join(members),
                f"Members of '{group}' can typically obtain root-level privileges.",
                f"Review '{group}' membership quarterly and remove stale accounts.")
    return findings


def _account_records():
    records = []
    for entry in pwd.getpwall():
        records.append(
            {
                "name": entry.pw_name,
                "uid": entry.pw_uid,
                "gid": entry.pw_gid,
                "gecos": entry.pw_gecos,
                "home": entry.pw_dir,
                "shell": entry.pw_shell,
                "passwd_field": entry.pw_passwd,
            }
        )
    return records


def _privilege_group_members():
    members = {}
    for group in PRIVILEGE_GROUPS:
        try:
            members[group] = list(grp.getgrnam(group).gr_mem)
        except KeyError:
            continue
    return members


def audit_users_and_sudo():
    """Assess local accounts and privilege-group membership. Read-only.

    Never reads /etc/shadow, so password hashes are never exposed.
    """
    findings = evaluate_users(_account_records(), _privilege_group_members())

    sudoers = Path("/etc/sudoers")
    try:
        lines = [
            ln.strip() for ln in sudoers.read_text(errors="replace").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        findings.append(
            make_finding(
                "sudoers_reviewable", "Sudoers configuration readable", "pass", "info",
                f"{sudoers} readable ({len(lines)} effective lines); contents not reproduced here",
                "The sudoers policy could be inspected by this audit.",
                "No action.",
            )
        )
    except PermissionError:
        findings.append(
            make_finding(
                "sudoers_reviewable", "Sudoers contents not reviewable unprivileged", "warning", "low",
                "/etc/sudoers not readable by the audit user (permission denied)",
                "Account/group membership was still reviewed, but fine-grained sudoers rules could not be checked without privilege.",
                "For a full review, re-run a targeted sudoers review with the appropriate privilege in a maintenance window (e.g. `sudo visudo --check`).",
            )
        )
    except OSError as exc:
        findings.append(
            make_finding(
                "sudoers_reviewable", "Sudoers configuration error", "error", "low",
                f"Could not inspect {sudoers}: {exc}",
                "The sudo configuration could not be assessed.", "Check the file exists and is readable.",
            )
        )
    return {"tool": "audit_users_and_sudo", "findings": findings}


# --------------------------------------------------------------------------
# Sensitive file permissions
# --------------------------------------------------------------------------


def _current_username():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return None


def _default_sensitive_paths():
    home = Path.home()
    paths = [
        (Path("/etc/ssh/sshd_config"), 0o644, "root"),
        (Path("/etc/ssh"), 0o755, "root"),
        (Path("/etc/sudoers"), 0o440, "root"),
        (Path("/etc/sudoers.d"), 0o755, "root"),
        (Path("/etc/passwd"), 0o644, "root"),
        (Path("/etc/group"), 0o644, "root"),
        (Path("/etc/shadow"), 0o640, "root"),
        (home / ".ssh", 0o700, _current_username()),
        (home / ".ssh" / "authorized_keys", 0o600, _current_username()),
    ]
    return paths


def check_sensitive_path(path, max_mode, expected_owner=None):
    """Check one path against an allowlisted maximum mode and owner."""
    path = Path(path)
    findings = []

    def add(check_id, title, status, severity, evidence, explanation, recommendation):
        findings.append(
            make_finding(check_id, title, status, severity, evidence, explanation, recommendation)
        )

    try:
        st = path.stat()
    except FileNotFoundError:
        add("perm_missing", f"Path not present: {path}", "not_applicable", "info",
            f"{path} does not exist",
            "This sensitive path is not present on this host, so it cannot be weakened here.",
            "No action unless this component is installed later.")
        return findings
    except OSError as exc:
        add("perm_error", f"Path cannot be inspected: {path}", "error", "low",
            f"stat failed: {exc}", "Permissions could not be assessed.", "Check path and audit-user privileges.")
        return findings

    mode = stat.S_IMODE(st.st_mode)
    mode_octal = oct(mode)
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)

    safe = True
    if expected_owner is not None and owner != expected_owner:
        safe = False
        add("perm_owner", f"Unexpected owner on {path}", "finding", "medium",
            f"Owner {owner}, expected {expected_owner}, mode {mode_octal}",
            "A non-root (or unexpected) owner can usually modify this security-relevant path.",
            f"Restore ownership to {expected_owner} after confirming the path's role.")

    excess = mode & ~max_mode
    if excess:
        safe = False
        world_writable = bool(mode & stat.S_IWOTH)
        group_writable = bool(mode & stat.S_IWGRP)
        if world_writable:
            severity, why = "high", "world-writable"
        elif group_writable:
            severity = "medium"
            why = "group-writable"
        else:
            severity, why = "medium", "more permissive than the allowlisted maximum"
        add("perm_mode", f"Permissions on {path} are {why}", "finding", severity,
            f"Mode {mode_octal} exceeds allowlisted maximum {oct(max_mode)} (owner {owner})",
            "Excess permissions let unprivileged users read or modify a security-relevant file.",
            f"Set mode to at most {oct(max_mode)} (e.g. `chmod {oct(max_mode)[2:]} {path}`) after verifying service requirements.")

    if safe:
        add("perm_ok", f"Permissions acceptable: {path}", "pass", "info",
            f"Mode {mode_octal} within maximum {oct(max_mode)}, owner {owner}",
            "Ownership and mode match the allowlist for this path.", "No action.")
    return findings


def audit_sensitive_permissions(paths=None, include_demo=False):
    """Check an allowlist of sensitive paths. Never recurses the filesystem."""
    if paths is None:
        paths = _default_sensitive_paths()
    findings = []
    for path, max_mode, expected_owner in paths:
        findings.extend(check_sensitive_path(path, max_mode, expected_owner))
    if include_demo:
        from auditor.remediation import DEMO_FILE

        findings.extend(check_sensitive_path(DEMO_FILE, 0o600, None))
    return {"tool": "audit_sensitive_permissions", "findings": findings}


# --------------------------------------------------------------------------
# Deterministic full audit
# --------------------------------------------------------------------------


def run_security_audit(include_demo=False, ssh_config_path=None, sensitive_paths=None):
    """Run all read-only audits deterministically (no LLM tool chaining).

    Each sub-audit is isolated: a failure becomes an `error` finding for
    that category instead of aborting the whole report.
    """
    runners = [
        ("ssh", lambda: audit_ssh_config(ssh_config_path)),
        ("users", lambda: audit_users_and_sudo()),
        (
            "permissions",
            lambda: audit_sensitive_permissions(paths=sensitive_paths, include_demo=include_demo),
        ),
    ]
    results = {}
    all_findings = []
    for name, runner in runners:
        try:
            result = runner()
        except Exception as exc:  # keep the report alive; surface as evidence
            result = {
                "tool": f"audit_{name}",
                "findings": [
                    make_finding(
                        f"{name}_audit_error", f"{name} audit failed", "error", "low",
                        f"{type(exc).__name__}: {exc}",
                        "This audit category could not complete; other categories still ran.",
                        "Re-run this category manually and inspect the error.",
                    )
                ],
            }
        results[name] = result
        all_findings.extend(result.get("findings", []))

    by_severity = {}
    by_status = {}
    for finding in all_findings:
        by_status[finding["status"]] = by_status.get(finding["status"], 0) + 1
        if finding["status"] in ("finding", "warning"):
            by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1

    return {
        "tool": "run_security_audit",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": get_system_info(),
        "scope": [
            "SSH daemon configuration (config files; sshd -T when available)",
            "Local users, UID 0 accounts, and privilege-group membership (sudo/wheel/admin/docker)",
            "Ownership/mode allowlist for selected sensitive paths (no recursive scan)",
        ],
        "limitations": [
            "Sudoers rule contents are only reviewed when readable by the audit user.",
            "This is a configuration-posture audit, not a vulnerability or exploit scan.",
            "Passing these checks does not mean the host is secure; scope is limited to the checks listed.",
        ],
        "results": results,
        "findings": all_findings,
        "summary": {
            "total_checks": len(all_findings),
            "by_status": by_status,
            "actionable_by_severity": by_severity,
        },
    }
