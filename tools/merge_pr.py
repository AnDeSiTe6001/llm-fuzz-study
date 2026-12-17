#!/usr/bin/env python3
"""等 CI 全部通過之後合併一個 PR，並保留每個 commit。

Free 方案的私有 repo 不能強制分支規則，所以由這支程式檢查。
"""
from __future__ import annotations

import json
import subprocess
import sys

from check_doc import stale_page
from gitutil import git, use_utf8_output


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", check=True).stdout


def main(argv: list[str]) -> int:
    use_utf8_output()
    if len(argv) != 1:
        print("用法：make merge PR=<編號>", file=sys.stderr)
        return 2
    number = argv[0]
    pull = json.loads(gh("pr", "view", number, "--json", "headRefName,headRefOid,state,isCrossRepository"))
    if pull["state"] != "OPEN":
        print(f"PR #{number} 的狀態是 {pull['state']}，不能合併", file=sys.stderr)
        return 1
    # 下面會在本機執行這個 PR 的文件產生器。fork 的內容來自外部，不能在這裡執行
    if pull["isCrossRepository"]:
        print(f"PR #{number} 來自 fork，請先讀過內容，再到 GitHub 網頁合併", file=sys.stderr)
        return 1
    if subprocess.run(["gh", "pr", "checks", number, "--watch", "--fail-fast", "--interval", "5"]).returncode:
        print("CI 沒有全部通過，不合併", file=sys.stderr)
        return 1
    # 兩個分支各自的 HTML 都正確，合併之後仍可能過期，所以先在本機算出合併結果再檢查
    git("fetch", "-q", "origin")
    head = pull["headRefOid"]
    merged = subprocess.run(["git", "merge-tree", "--write-tree", "origin/main", head], capture_output=True, text=True)
    error = "和 main 有衝突" if merged.returncode else stale_page(merged.stdout.split()[0])
    if error:
        print(f"{error}。請把 main 合併進 {pull['headRefName']}，執行 make doc 再推送", file=sys.stderr)
        return 1
    email = git("config", "user.email").decode().strip()
    gh("pr", "merge", number, "--merge", "--author-email", email, "--match-head-commit", head)
    # 只更新 main 的指標，不切換分支，進行中的工作不受影響
    on_main = git("branch", "--show-current").decode().strip() == "main"
    git(*(("pull", "-q", "--ff-only") if on_main else ("fetch", "-q", "origin", "main:main")))
    print(f"PR #{number} 已合併")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
