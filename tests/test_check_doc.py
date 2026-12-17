from conftest import CHANGE


def head(repo):
    return repo.git("rev-parse", "HEAD")


def test_code_change_without_note_is_rejected(repo):
    base = head(repo)
    repo.write("a.py", "x = 1\n")
    repo.git("add", "-A")
    assert "沒有變更紀錄" in repo.run("check_doc", "--staged").stderr
    result = repo.run("check_doc", base, repo.commit())
    assert result.returncode == 1 and "沒有變更紀錄" in result.stderr


def test_code_change_with_note_passes(repo):
    base = head(repo)
    repo.write("a.py", "x = 1\n")
    repo.write("docs/changes/1-second.md", CHANGE)
    repo.build()
    repo.git("add", "-A")
    assert repo.run("check_doc", "--staged").returncode == 0
    assert repo.run("check_doc", base, repo.commit()).returncode == 0


def test_stale_page_is_rejected(repo):
    base = head(repo)
    repo.write("docs/src/10-overview.md", "# 總覽\n\n改過的內容\n")
    repo.git("add", "-A")
    assert "不是最新的" in repo.run("check_doc", "--staged").stderr
    assert repo.run("check_doc", base, repo.commit()).returncode == 1


def test_deleting_a_note_does_not_count_as_an_update(repo):
    base = head(repo)
    repo.write("a.py", "x = 1\n")
    (repo.path / "docs/changes/1-first.md").unlink()
    repo.build()
    assert "沒有變更紀錄" in repo.run("check_doc", base, repo.commit()).stderr


def test_every_commit_is_checked_not_only_the_last(repo):
    base = head(repo)
    repo.write("a.py", "x = 1\n")
    repo.commit()
    repo.write("docs/changes/1-late.md", CHANGE)
    repo.build()
    assert repo.run("check_doc", base, repo.commit()).returncode == 1


def test_merge_commit_needs_a_current_page(repo):
    base = head(repo)
    repo.git("checkout", "-q", "-b", "side")
    repo.write("docs/changes/1-side.md", CHANGE)
    repo.build()
    repo.commit()
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "merge", "side")
    assert repo.run("check_doc", base, "HEAD").returncode == 0


def test_unknown_base_checks_whole_history(repo):
    assert repo.run("check_doc", "0" * 40, "HEAD").returncode == 0
