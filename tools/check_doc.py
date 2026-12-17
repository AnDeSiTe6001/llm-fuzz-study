#!/usr/bin/env python3
"""確認每次更動都更新了 HTML 說明文件。

用法：
  check_doc.py --staged         檢查暫存區（git hook）
  check_doc.py <base> <head>    檢查一段 commit（CI）

規則：
  1. 動到 docs/ 以外檔案的 commit，必須同時新增或修改 docs/changes/ 裡的紀錄。
  2. 每個 commit 的 docs/index.html 必須和重新產生的結果相同。
"""
from __future__ import annotations

import io
import re
import subprocess
import sys
import tarfile
import tempfile

from gitutil import EMPTY_TREE, commits, git, names, use_utf8_output

# 產生 HTML 需要的資料夾
DOC_INPUTS = ("docs", "tools", "results")


def missing_change_note(changed: dict[str, str]) -> bool:
    """changed 是 {路徑: git 狀態}。刪除變更紀錄不算更新。"""
    outside = [path for path in changed if not path.startswith("docs/")]
    noted = any(re.fullmatch(r"docs/changes/[^/]+\.md", path) and status != "D"
                for path, status in changed.items())
    return bool(outside) and not noted


def changed_files(*diff_args: str) -> dict[str, str]:
    fields = names("diff", "--no-renames", "--name-status", *diff_args)
    return dict(zip(fields[1::2], fields[0::2], strict=True))


def stale_page(tree: str) -> str | None:
    """在暫存資料夾用那個版本自己的產生器重建，回傳錯誤訊息；沒問題就回傳 None。"""
    present = [path for path in names("ls-tree", "--name-only", tree) if path in DOC_INPUTS]
    with tempfile.TemporaryDirectory() as folder:
        with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", tree, *present))) as archive:
            archive.extractall(folder, filter="data")
        result = subprocess.run([sys.executable, "tools/build_doc.py", "--check"], cwd=folder,
                                capture_output=True, text=True, encoding="utf-8")
    return None if result.returncode == 0 else result.stderr.strip()


def check(label: str, tree: str, changed: dict[str, str] | None) -> list[str]:
    problems = []
    if changed is not None and missing_change_note(changed):
        problems.append(f"{label}：動到 docs/ 以外的檔案，但沒有變更紀錄。"
                        "請新增或修改 docs/changes/<Issue 編號>-<名稱>.md")
    if error := stale_page(tree):
        problems.append(f"{label}：{error}")
    return problems


def main(argv: list[str]) -> int:
    use_utf8_output()
    if argv == ["--staged"]:
        has_head = subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD"], capture_output=True).returncode == 0
        tree = git("write-tree").decode().strip()
        problems = check("這次 commit", tree, changed_files("--cached", "HEAD" if has_head else EMPTY_TREE))
    elif len(argv) == 2:
        problems = []
        for sha, parents in commits(*argv):
            # 合併 commit 的內容在各自的分支已經檢查過，只需要確認合併後的 HTML 正確
            changed = changed_files(parents[0] if parents else EMPTY_TREE, sha) if len(parents) < 2 else None
            problems += check(sha[:8], sha, changed)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
