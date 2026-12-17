#!/usr/bin/env python3
"""公開 repo 之前的檢查。只讀取和列出問題，不會修改或刪除任何東西。

  1. 每個 commit 的內容、訊息和作者 email，包含沒有合併的 PR：GitHub 會一直保留它們
  2. Issue、PR、審查留言和 release 的文字
  3. 可能含有 crash 的 Actions 紀錄和 artifact：公開之後任何人都能下載
"""
from __future__ import annotations

import json
import subprocess
import sys

import check_privacy
from gitutil import git, use_utf8_output

TEXTS = ("issues?state=all", "issues/comments", "pulls/comments", "comments", "releases")
SAFE_ARTIFACTS = {"document"}  # CI 產生的說明文件


def github(path: str, items: str = ".[]") -> list[dict]:
    """讀完一個 GitHub API 的所有分頁。"""
    joiner = "&" if "?" in path else "?"
    result = subprocess.run(["gh", "api", "--paginate", f"repos/{{owner}}/{{repo}}/{path}{joiner}per_page=100",
                             "--jq", f"{items} | tojson"], capture_output=True, text=True, encoding="utf-8")
    if result.returncode:
        raise SystemExit(f"讀取 {path} 失敗：{result.stderr.strip()}")
    return [json.loads(line) for line in result.stdout.splitlines()]


def check_text(label: str, text: str, private: list[bytes]) -> list[str]:
    return check_privacy.check_file(label, text.encode("utf-8"), private)


def risky_runs(runs: list[dict], artifacts: list[dict]) -> list[str]:
    """Fuzzing 失敗的紀錄，以及說明文件以外的 artifact。"""
    found = [f"Actions 紀錄 {run['id']}（{run['name']}，{run['conclusion']}）可能含有 crash。"
             f"確認後執行 gh run delete {run['id']}"
             for run in runs if run["name"] == "Fuzzing" and run["conclusion"] != "success"]
    return found + [f"artifact {item['name']}（Actions 紀錄 {item['workflow_run']['id']}）可能含有 crash"
                    for item in artifacts if item["name"] not in SAFE_ARTIFACTS]


def main() -> int:
    use_utf8_output()
    private = check_privacy.private_strings()
    if not private:
        raise SystemExit("找不到 private.toml，無法比對姓名和學號")
    # 沒有合併就關閉的 PR，commit 仍然看得到
    git("fetch", "-q", "origin", "+refs/pull/*/head:refs/remotes/pull/*")
    failed = check_privacy.main(["整段歷史", "--all"])

    problems = []
    for entry in git("log", "--all", "--format=%h%x00%B%x01").decode("utf-8").split("\x01"):
        sha, _, message = entry.strip().partition("\0")
        problems += check_text(f"{sha} 的 commit 訊息", message, private)
    for path in TEXTS:
        for item in github(path):
            text = "\n".join(filter(None, (item.get(key) for key in ("title", "name", "body"))))
            problems += check_text(item["html_url"], text, private)
    problems += risky_runs(github("actions/runs", ".workflow_runs[]"), github("actions/artifacts", ".artifacts[]"))

    print("\n".join(problems) or "Issue、PR 和 Actions 紀錄沒有問題")
    return 1 if failed or problems else 0


if __name__ == "__main__":
    sys.exit(main())
