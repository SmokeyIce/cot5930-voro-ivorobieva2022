from auditor.audits import evaluate_users


def record(name, uid, shell="/bin/bash", passwd_field="x"):
    return {
        "name": name,
        "uid": uid,
        "gid": uid,
        "gecos": "",
        "home": f"/home/{name}",
        "shell": shell,
        "passwd_field": passwd_field,
    }


def by_check_id(findings):
    return {f["check_id"]: f for f in findings}


def test_extra_uid0_is_critical():
    records = [record("root", 0), record("backdoor", 0), record("alice", 1000)]
    findings = by_check_id(evaluate_users(records, {}))
    assert findings["users_extra_uid0"]["severity"] == "critical"
    assert "backdoor" in findings["users_extra_uid0"]["evidence"]


def test_clean_records_pass_uid0():
    records = [record("root", 0), record("alice", 1000)]
    findings = by_check_id(evaluate_users(records, {"sudo": ["alice"]}))
    assert findings["users_extra_uid0"]["status"] == "pass"
    assert findings["users_privileged_group_sudo"]["severity"] == "info"
    assert "alice" in findings["users_privileged_group_sudo"]["evidence"]


def test_docker_group_is_medium_and_empty_password_field_flagged():
    records = [record("root", 0), record("bob", 1000, passwd_field="")]
    findings = by_check_id(evaluate_users(records, {"docker": ["bob"]}))
    assert findings["users_privileged_group_docker"]["severity"] == "medium"
    assert findings["users_empty_password_field"]["severity"] == "high"
