#!/usr/bin/env python3
"""替 fuzzgoat.c 的每個 bug 加上編譯期開關，行號和上游完全相同。

用法：python3 docker/patch_fuzzgoat.py <上游的 fuzzgoat.c> <輸出檔>

每個開關是一個巨集：1 保留 bug（上游原樣），0 關掉。巨集刻意沒有預設值，
編譯時漏給任何一個就會失敗，不會默默建出內容不明的版本。
"""

import hashlib
import sys
from pathlib import Path

# commit 4a75a74f239514ffdaec499f00f642fdaf897931 的 fuzzgoat.c
UPSTREAM_SHA256 = "ebda255292a1baef96840b7a2aba6e52a0c97eb0b183bfc629d2decd8476ba10"

# (行號, 上游的片段, 加上開關後的片段)
EDITS = [
    # 四個植入的 bug。關掉後的寫法和上游的 fuzzgoatNoVulns.c 相同。
    (137, "free(*top);", "if (BUG_USE_AFTER_FREE) free(*top);"),
    (
        258,
        "[value->u.object.length--]",
        "[BUG_OBJECT_OVER_READ ? value->u.object.length-- : -- value->u.object.length]",
    ),
    (278, "if (!value->u.string.length){", "if (BUG_INVALID_FREE && !value->u.string.length){"),
    (
        296,
        "if (value->u.string.length == 1) {",
        "if (BUG_NULL_READ && value->u.string.length == 1) {",
    ),
    # json-parser 原有的越界讀取。上游的修正是把 < 4 改成 <= 4；寫成 < 4 + 1 意思相同，
    # 而且整個算式在編譯時就算完，bug 保留時的機器碼和上游完全一樣。
    # b42439a2 修正的兩處（\u 跳脫字元）：
    (421, "end - state.ptr < 4", "end - state.ptr < 4 + !BUG_ESCAPE_OVER_READ"),
    (438, "end - state.ptr < 6", "end - state.ptr < 6 + !BUG_ESCAPE_OVER_READ"),
    # PR #72 修正的三處（true、false、null）：
    (717, "(end - state.ptr) < 3", "(end - state.ptr) < 3 + !BUG_LITERAL_OVER_READ"),
    (733, "(end - state.ptr) < 4", "(end - state.ptr) < 4 + !BUG_LITERAL_OVER_READ"),
    (748, "(end - state.ptr) < 3", "(end - state.ptr) < 3 + !BUG_LITERAL_OVER_READ"),
]


def add_switches(source: str) -> str:
    """逐行套用 EDITS；任何一行和預期不同就丟出 ValueError。"""
    lines = source.split("\n")
    for number, old, new in EDITS:
        line = lines[number - 1] if number <= len(lines) else ""
        if line.count(old) != 1:
            raise ValueError(f"第 {number} 行應該剛好有一個「{old}」，實際是「{line.strip()}」")
        lines[number - 1] = line.replace(old, new)
    return "\n".join(lines)


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("用法：patch_fuzzgoat.py <上游的 fuzzgoat.c> <輸出檔>")

    source = Path(sys.argv[1]).read_bytes()
    actual = hashlib.sha256(source).hexdigest()
    if actual != UPSTREAM_SHA256:
        sys.exit(
            f"錯誤：{sys.argv[1]} 不是固定版本的 fuzzgoat.c\n"
            f"  預期 SHA-256 {UPSTREAM_SHA256}\n  實際 SHA-256 {actual}"
        )
    Path(sys.argv[2]).write_bytes(add_switches(source.decode("ascii")).encode("ascii"))


if __name__ == "__main__":
    main()
