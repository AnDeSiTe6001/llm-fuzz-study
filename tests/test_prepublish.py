import pytest
from prepublish import check_text, risky_runs


def test_personal_data_in_issue_text_is_found():
    assert check_text("https://github.com/x/y/issues/1", "作者是 Secret Name", [b"secret name"])
    assert check_text("https://github.com/x/y/issues/1", "一般的內容 #12", [b"secret name"]) == []


LOGS = {1: b"", 2: b"Done 100 runs", 3: b"SUMMARY: libFuzzer: timeout", 4: b"Done 100 runs", 5: None}


@pytest.mark.parametrize(("number", "conclusion", "attempt", "listed"), [
    (1, "failure", 1, True),
    (2, "success", 1, False),
    (3, "success", 1, True),   # 工作成功，但 log 裡有逾時的呼叫堆疊
    (4, "success", 2, True),   # 重跑過，看不到第一次的 log
    (5, "success", 1, True),   # 讀不到 log，無法確認
])
def test_fuzzing_runs_that_may_contain_crashes_are_listed(number, conclusion, attempt, listed):
    run = {"id": number, "name": "Fuzzing", "conclusion": conclusion, "run_attempt": attempt}
    found = risky_runs([run], [], LOGS.__getitem__)
    assert any(f"gh run delete {number}" in line for line in found) == listed


def test_other_workflows_and_the_document_are_ignored():
    run = {"id": 1, "name": "CI", "conclusion": "failure", "run_attempt": 1}
    artifacts = [{"name": name, "workflow_run": {"id": 1}} for name in ("document", "crashes")]
    found = risky_runs([run], artifacts, LOGS.__getitem__)
    assert len(found) == 1 and "crashes" in found[0]
