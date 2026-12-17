"""檢查工具共用的 git 指令。"""
from __future__ import annotations

import subprocess
import sys

# 空白 repo 的 tree，用來比較第一個 commit
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def lines(*args: str) -> list[str]:
    return git(*args).decode("utf-8").splitlines()


def names(*args: str) -> list[str]:
    """執行會列出檔名的指令。用 -z 避免中文檔名被轉義。"""
    return [name for name in git(*args, "-z").decode("utf-8").split("\0") if name]


def commits(base: str, head: str) -> list[tuple[str, list[str]]]:
    """列出 base 之後到 head 的 commit 和各自的 parent，由舊到新。

    base 不存在（例如新分支第一次推送時 GitHub 給的全零 hash）就檢查整段歷史。
    """
    known = subprocess.run(["git", "cat-file", "-e", f"{base}^{{commit}}"], capture_output=True).returncode == 0
    span = f"{base}..{head}" if known else head
    return [(sha, parents) for sha, *parents in
            (row.split() for row in lines("rev-list", "--reverse", "--parents", span))]


def use_utf8_output() -> None:
    """Windows 的主控台預設不是 UTF-8，中文訊息會變成亂碼或直接報錯。"""
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
