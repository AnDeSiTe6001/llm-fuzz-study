from prepublish import check_text, risky_runs


def test_personal_data_in_issue_text_is_found():
    assert check_text("https://github.com/x/y/issues/1", "作者是 Secret Name", [b"secret name"])
    assert check_text("https://github.com/x/y/issues/1", "一般的內容 #12", [b"secret name"]) == []


def test_runs_that_may_contain_crashes_are_listed():
    runs = [{"id": number, "name": name, "conclusion": conclusion} for number, name, conclusion in
            ((1, "Fuzzing", "failure"), (2, "Fuzzing", "success"), (3, "CI", "failure"))]
    artifacts = [{"name": "document", "workflow_run": {"id": 3}}, {"name": "crashes", "workflow_run": {"id": 1}}]
    found = risky_runs(runs, artifacts)
    assert len(found) == 2 and "gh run delete 1" in found[0] and "crashes" in found[1]
