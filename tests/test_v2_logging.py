"""Regression tests for the v2 audit-log integrity fix (F-01, F-02, F-03)."""
import json
import os

from security.audit_log import AuditLog, _head_mac

SECRET = "unit-test-secret-" + "x" * 32


def make(tmp_path, n=5, secret=SECRET):
    log = AuditLog(str(tmp_path / "data" / "security.log"), secret)
    for i in range(n):
        log.write("test", "ok", user_id=i)
    return log


def lines(log):
    with open(log.path, encoding="utf-8") as f:
        return f.readlines()


def rewrite(log, new_lines):
    with open(log.path, "w", encoding="utf-8", newline="") as f:
        f.writelines(new_lines)


def test_intact_log_verifies(tmp_path):
    log = make(tmp_path)
    assert log.verify_chain() == (True, 5, None)


def test_edit_in_middle_detected(tmp_path):
    log = make(tmp_path)
    ls = lines(log)
    ls[2] = ls[2].replace('"ok"', '"failure"')
    rewrite(log, ls)
    ok, _, problem = log.verify_chain()
    assert not ok and "contents altered" in problem


def test_deleted_middle_entry_detected(tmp_path):
    log = make(tmp_path)
    ls = lines(log)
    del ls[2]
    rewrite(log, ls)
    assert not log.verify_chain()[0]


def test_tail_truncation_detected_F01(tmp_path):
    log = make(tmp_path)
    rewrite(log, lines(log)[:-2])
    ok, _, problem = log.verify_chain()
    assert not ok and "truncated" in problem


def test_truncation_survives_restart_F02(tmp_path):
    log = make(tmp_path)
    rewrite(log, lines(log)[:-2])
    restarted = AuditLog(log.path, SECRET)          # simulate app restart
    assert not restarted.verify_chain()[0]
    restarted.write("after", "restart")             # new entries must not hide the gap
    assert not restarted.verify_chain()[0]
    assert not AuditLog(log.path, SECRET).verify_chain()[0]


def test_truncate_and_replace_with_forged_entry_detected(tmp_path):
    log = make(tmp_path)
    rewrite(log, lines(log)[:-1])
    restarted = AuditLog(log.path, SECRET)
    restarted.write("forged", "ok")                 # same count as before, different hash
    assert not restarted.verify_chain()[0]


def test_missing_head_detected(tmp_path):
    log = make(tmp_path)
    os.remove(log.head_path)
    ok, _, problem = log.verify_chain()
    assert not ok and "head record missing" in problem


def test_edited_head_detected(tmp_path):
    log = make(tmp_path)
    with open(log.head_path, encoding="utf-8") as f:
        head = json.load(f)
    head["count"] = 1
    with open(log.head_path, "w", encoding="utf-8") as f:
        json.dump(head, f)
    assert not log.verify_chain()[0]


def test_attacker_without_key_cannot_recompute_chain_F03(tmp_path):
    log = make(tmp_path)
    forged = AuditLog(str(tmp_path / "forged" / "security.log"), "attacker-guess-" + "y" * 32)
    for i in range(5):
        forged.write("test", "ok", user_id=i)
    os.replace(forged.path, log.path)               # swap in a self-consistent forged file
    assert not log.verify_chain()[0]


def test_head_one_behind_after_crash_is_tolerated(tmp_path):
    log = make(tmp_path, 3)
    first_two_hash = json.loads(lines(log)[1])["hash"]
    with open(log.head_path, "w", encoding="utf-8") as f:
        json.dump({"count": 2, "hash": first_two_hash,
                   "mac": _head_mac(log.key, 2, first_two_hash)}, f)
    assert log.verify_chain()[0]


def test_no_secret_never_touches_chain(tmp_path):
    log = make(tmp_path)
    refused = AuditLog(log.path)                    # config-refused path in app.py
    refused.write("startup", "refused", reason="bad config")
    assert log.verify_chain() == (True, 5, None)
    assert os.path.exists(log.path + ".startup-refused")


def test_masking_and_control_chars_still_work(tmp_path):
    log = AuditLog(str(tmp_path / "data" / "security.log"), SECRET)
    rec = log.write("t", "ok", password="hunter2", note="a\r\nb 4242 4242 4242 4242 bob@example.test")
    d = rec["details"]
    assert d["password"] == "***" and "\r" not in d["note"] and "\n" not in d["note"]
    assert "4242" not in d["note"] and "bob@" not in d["note"]
    assert log.verify_chain()[0]
