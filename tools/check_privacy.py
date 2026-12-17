#!/usr/bin/env python3
"""擋下不該進 repo 的個人資料和未公開的 crash。

用法：
  check_privacy.py --staged         檢查暫存區（git hook）
  check_privacy.py <base> <head>    檢查一段 commit（CI）
  check_privacy.py --all            檢查目前所有檔案（公開前）

每個 commit 都要檢查：GitHub 會保留 PR 的歷史，推送之後再刪除沒有用。
"""
from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

from gitutil import EMPTY_TREE, commits, git, lines, names, use_utf8_output

# 本機才有的檔案，列出姓名、學號等不能出現的字串；已加入 .gitignore
PRIVATE_FILE = Path("private.toml")

BLOCKED_PATHS = [
    (re.compile(r"[^/]+\.pdf|[^/]*guidelines[^/]*\.md", re.I), "根目錄的這類檔案可能是課程教材或含學號的提案"),
    (re.compile(r"make_proposal\.py|private\.toml|private/.*"), "含個人資料的本機檔案"),
    (re.compile(r"(?!regression/)(.*/)?(crash|leak|timeout|oom|slow-unit)-[0-9a-f]{40}.*"),
     "fuzzer 產生的 crash 檔；未公開的漏洞不能進 repo"),
]
USER_FOLDER = re.compile(r"(?:[A-Za-z]:|/mnt/[a-z]|/[a-z])[\\/]+Users[\\/]+(?!<)[\w.-]+", re.I)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}", re.I)
SAFE_EMAIL = re.compile(r".*(@|\.)(noreply\.github\.com|example\.(com|org|net))|noreply@(github|anthropic)\.com", re.I)
STUDENT_ID = re.compile(r"(?<![\w.+-])\d{9}(?![\w.+-])")
# 實驗資料和種子裡本來就有長數字與假的 email，只檢查 private.toml 列出的字串
DATA_FOLDERS = ("results/", "seeds/", "regression/", "llm/runs/", "tests/data/")


def private_strings() -> list[bytes]:
    if not PRIVATE_FILE.exists():
        return []
    values = tomllib.loads(PRIVATE_FILE.read_text(encoding="utf-8"))["forbidden"]
    return [value.encode("utf-8") for value in values]


def check_file(path: str, data: bytes, private: list[bytes]) -> list[str]:
    problems = [f"{path}：{reason}" for pattern, reason in BLOCKED_PATHS if pattern.fullmatch(path)]
    if any(value.lower() in data.lower() for value in private):
        problems.append(f"{path}：出現 {PRIVATE_FILE} 列出的個人資料")
    text = data.decode("utf-8", errors="replace")
    if USER_FOLDER.search(text):
        problems.append(f"{path}：出現本機使用者資料夾的路徑")
    if not path.startswith(DATA_FOLDERS):
        if STUDENT_ID.search(text):
            problems.append(f"{path}：出現 9 位數字，可能是學號")
        if any(not SAFE_EMAIL.fullmatch(address) for address in EMAIL.findall(text)):
            problems.append(f"{path}：出現 email 地址")
    return problems


def check_identity(label: str, emails: list[str]) -> list[str]:
    return [f"{label}：commit 用了真實的 email，請執行 make setup 改用 GitHub noreply 地址"
            for address in emails if not SAFE_EMAIL.fullmatch(address)][:1]


def check_tree(tree: str, paths: list[str], private: list[bytes]) -> list[str]:
    return [problem for path in paths for problem in check_file(path, git("show", f"{tree}:{path}"), private)]


def main(argv: list[str]) -> int:
    use_utf8_output()
    private = private_strings()
    problems: list[str] = []
    changed = ("diff", "--no-renames", "--name-only", "--diff-filter=d")
    if argv == ["--staged"]:
        has_head = subprocess.run(["git", "rev-parse", "-q", "--verify", "HEAD"], capture_output=True).returncode == 0
        problems = check_tree("", names(*changed, "--cached", "HEAD" if has_head else EMPTY_TREE), private)
        identity = lines("var", "GIT_AUTHOR_IDENT") + lines("var", "GIT_COMMITTER_IDENT")
        problems += check_identity("這次 commit", [re.search(r"<(.*)>", who)[1] for who in identity])
    elif argv == ["--all"]:
        problems = check_tree("HEAD", names("ls-tree", "-r", "--name-only", "HEAD"), private)
    elif len(argv) == 2:
        for sha, parents in commits(*argv):
            for parent in parents or [EMPTY_TREE]:
                found = check_tree(sha, names(*changed, parent, sha), private)
                problems += [f"{sha[:8]} {problem}" for problem in found]
            problems += check_identity(sha[:8], lines("show", "-s", "--format=%ae%n%ce", sha))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    for problem in dict.fromkeys(problems):
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
