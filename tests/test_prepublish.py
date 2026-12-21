import io
import subprocess
import zipfile

import prepublish
import pytest
from prepublish import check_text, risky_runs, unzip_log


def test_personal_data_in_issue_text_is_found():
    assert check_text("https://github.com/x/y/issues/1", "作者是 Secret Name", [b"secret name"])
    assert check_text("https://github.com/x/y/issues/1", "一般的內容 #12", [b"secret name"]) == []


LOGS = {1: b"", 2: b"Done 100 runs", 3: b"SUMMARY: libFuzzer: timeout", 4: b"Done 100 runs", 5: None,
        6: b"docker run -e GITHUB_STEP_SUMMARY ... Done 50 runs", 7: b"SUMMARY: AddressSanitizer: heap-buffer-overflow"}


@pytest.mark.parametrize(("number", "conclusion", "attempt", "listed"), [
    (1, "failure", 1, True),
    (1, "success", 1, False),  # log 已經在 GitHub 上刪除
    (2, "success", 1, False),
    (3, "success", 1, True),   # 工作成功，但 log 裡有逾時的呼叫堆疊
    (4, "success", 2, True),   # 重跑過，看不到第一次的 log
    (5, "success", 1, True),   # 讀不到 log，無法確認
    (6, "cancelled", 1, False),  # 中途取消，log 裡沒有報告
    (7, "cancelled", 1, True),
])
def test_fuzzing_runs_that_may_contain_crashes_are_listed(number, conclusion, attempt, listed):
    run = {"id": number, "name": "Fuzzing", "conclusion": conclusion, "run_attempt": attempt}
    found = risky_runs([run], [], LOGS.__getitem__)
    assert any(f"runs/{number}/logs" in line for line in found) == listed


def test_other_workflows_and_the_document_are_ignored():
    run = {"id": 1, "name": "CI", "conclusion": "failure", "run_attempt": 1}
    artifacts = [{"name": name, "workflow_run": {"id": 1}} for name in ("document", "crashes")]
    found = risky_runs([run], artifacts, LOGS.__getitem__)
    assert len(found) == 1 and "crashes" in found[0]


@pytest.mark.parametrize(("stderr", "expected"), [
    (b"gh: Not Found (HTTP 404)\n", b""),  # log 已經刪除，公開後也看不到
    (b"gh: Server Error (HTTP 500)\n", None),
])
def test_logs_are_read_from_github_not_from_the_local_cache(monkeypatch, stderr, expected):
    calls = []

    def fake_run(args, capture_output):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, b"", stderr)

    monkeypatch.setattr(prepublish.subprocess, "run", fake_run)
    assert prepublish.run_log(7) == expected
    assert calls == [["gh", "api", "repos/{owner}/{repo}/actions/runs/7/logs"]]


def test_every_file_in_the_log_archive_is_read():
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("0_build.txt", "Done 100 runs")
        bundle.writestr("fuzz/2_run.txt", "SUMMARY: libFuzzer: timeout")
    log = unzip_log(archive.getvalue())
    assert b"Done 100 runs" in log and b"SUMMARY: libFuzzer: timeout" in log
