"""測試共用的工具：建立一個含有說明文件工具的暫時 repo。"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CHANGE = """---
issue: 1
title: 測試用的更動
date: 2026-12-17
---
**做了什麼**：甲

**為什麼**：乙

**怎麼驗證**：丙
"""


class Repo:
    def __init__(self, path: Path):
        self.path = path

    def git(self, *args: str, **env: str) -> str:
        return subprocess.run(["git", *args], cwd=self.path, check=True, capture_output=True, text=True,
                              encoding="utf-8", env={**os.environ, **env}).stdout.strip()

    def write(self, name: str, text: str) -> None:
        target = self.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")

    def build(self) -> None:
        subprocess.run([sys.executable, "tools/build_doc.py"], cwd=self.path, check=True)

    def commit(self, message: str = "test", **env: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message, **env)
        return self.git("rev-parse", "HEAD")

    def run(self, tool: str, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, f"tools/{tool}.py", *args], cwd=self.path,
                              capture_output=True, text=True, encoding="utf-8")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    made = Repo(tmp_path)
    shutil.copytree(ROOT / "tools", tmp_path / "tools", ignore=shutil.ignore_patterns("__pycache__"))
    made.write(".gitattributes", "* text=auto eol=lf\n")
    made.write(".gitignore", "__pycache__/\n/private.toml\n")
    made.write("docs/src/style.css", "body { margin: 0 }\n")
    made.write("docs/src/status.toml", '[[task]]\nstage = "甲"\nissue = 1\nname = "乙"\nstate = "done"\n')
    made.write("docs/src/10-overview.md", "# 總覽\n\n內容\n\n{{status}}\n")
    made.write("docs/src/90-changes.md", "# 變更紀錄\n\n{{changes}}\n")
    made.write("docs/changes/1-first.md", CHANGE)
    made.git("init", "-q", "-b", "main")
    made.git("config", "user.name", "tester")
    made.git("config", "user.email", "1+tester@users.noreply.github.com")
    made.git("config", "core.autocrlf", "false")
    made.build()
    made.commit("first")
    return made
