"""測試裡的個人資料都用拼接寫成，否則這個檔案自己就會被擋下。"""
import pytest
from check_privacy import check_file, check_identity

REAL_EMAIL = "someone" + "@" + "gmail.com"
STUDENT_ID = "4" * 9
HOME = "C:" + r"\Users\someone\file"


@pytest.mark.parametrize("path", [
    "Proposal.pdf", "Final project guidelines .md",
    "make_proposal.py", "private.toml", "private/notes.md", f"results/crash-{'a' * 40}",
])
def test_blocked_paths(path):
    assert check_file(path, b"", [])


@pytest.mark.parametrize("path", ["report/report.pdf", "regression/fuzzgoat/crash-" + "a" * 40, "triage/crash_key.py"])
def test_allowed_paths(path):
    assert check_file(path, b"", []) == []


@pytest.mark.parametrize("text", [REAL_EMAIL, f"學號 {STUDENT_ID}", HOME, HOME.replace("\\", "/")])
def test_personal_data_in_text(text):
    assert check_file("docs/a.md", text.encode(), [])


@pytest.mark.parametrize("text", [
    "134591080+AnDeSiTe6001@users.noreply.github.com", "noreply@anthropic.com", "user@example.com",
    "size=1234567890", "C:/Users/<name>/file",
])
def test_harmless_text(text):
    assert check_file("docs/a.md", text.encode(), []) == []


def test_data_folders_only_check_exact_strings():
    assert check_file("results/a.csv", STUDENT_ID.encode(), []) == []
    assert check_file("results/a.csv", STUDENT_ID.encode(), [STUDENT_ID.encode()])


def test_private_strings_are_found_in_binary_files():
    assert check_file("report/a.pdf", b"\xff\x00Secret Name\x00", [b"secret name"])


def test_commit_identity():
    assert check_identity("x", [REAL_EMAIL])
    assert check_identity("x", ["1+tester@users.noreply.github.com", "noreply@github.com"]) == []


def test_file_removed_later_is_still_found(repo):
    base = repo.git("rev-parse", "HEAD")
    repo.write("notes.txt", REAL_EMAIL)
    repo.commit()
    (repo.path / "notes.txt").unlink()
    repo.commit()
    result = repo.run("check_privacy", base, "HEAD")
    assert result.returncode == 1 and "email" in result.stderr


def test_real_commit_email_is_found(repo):
    base = repo.git("rev-parse", "HEAD")
    repo.write("docs/note.txt", "x")
    repo.commit(GIT_AUTHOR_EMAIL=REAL_EMAIL)
    assert "noreply" in repo.run("check_privacy", base, "HEAD").stderr


def test_staged_private_string_is_found(repo):
    repo.write("private.toml", 'forbidden = ["秘密"]\n')
    repo.write("a.txt", "這是秘密")
    repo.git("add", "-A")
    result = repo.run("check_privacy", "--staged")
    assert result.returncode == 1 and "a.txt" in result.stderr
