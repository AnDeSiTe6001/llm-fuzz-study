#!/usr/bin/env python3
"""把 docs/src、docs/changes 和 results 組成單一檔案 docs/index.html。

輸出只由 repo 的內容決定：不含建置時間和 commit hash，檔案順序固定，換行一律是 LF。
在任何機器重建都得到相同的位元組，tools/check_doc.py 才能比對文件有沒有更新。
"""
from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
import tomllib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import results_page
import risk

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = "docs/index.html"
REPO_URL = "https://github.com/AnDeSiTe6001/llm-fuzz-study"
TITLE = "LLM 輔助 Fuzzing：真實世界的 C Parser"
CHANGE_PARTS = ("做了什麼", "為什麼", "怎麼驗證")
STATES = {"done": ("✓", "完成"), "doing": ("▸", "進行中"), "todo": ("·", "未開始")}
RISK_NAMES = {"high": "高", "medium": "中", "low": "低"}
BLOCK_START = re.compile(r"```|#{1,4} |\||- |\d+\. |> |\{\{")


class DocError(Exception):
    """說明文件的來源內容有錯。"""


# ---------- Markdown 子集 ----------

def join_lines(lines: list[str]) -> str:
    """合併同一段的多行。中文之間不加空白，其他情況加一個空白。"""
    text = lines[0].strip()
    for line in (part.strip() for part in lines[1:]):
        wide = text and line and ord(text[-1]) > 0x2E7F and ord(line[0]) > 0x2E7F
        text += line if wide else f" {line}"
    return text


def _link(match: re.Match) -> str:
    label, target = match[1], match[2]
    if target.startswith("repo:"):
        target = f"{REPO_URL}/blob/main/{target[5:]}"
    return f'<a href="{target}">{label}</a>'


def inline(text: str) -> str:
    codes: list[str] = []

    def keep(match: re.Match) -> str:
        codes.append(f"<code>{html.escape(match[1], quote=False)}</code>")
        return f"\0{len(codes) - 1}\0"

    text = html.escape(re.sub(r"`([^`]+)`", keep, text), quote=False)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    # 已經是連結的文字不再處理，例如別的專案的「libarchive #3789」
    text = re.sub(r'(<a .*?</a>)|(?<![\w&/"])#(\d+)\b',
                  lambda m: m[1] or f'<a href="{REPO_URL}/issues/{m[2]}">#{m[2]}</a>', text)
    return re.sub("\0(\\d+)\0", lambda m: codes[int(m[1])], text)


def _cells(row: str) -> list[str]:
    return [cell.strip().replace(r"\|", "|") for cell in re.split(r"(?<!\\)\|", row.strip().strip("|"))]


def table(rows: list[str]) -> str:
    if len(rows) < 2 or not re.fullmatch(r"[\s|:-]+", rows[1]):
        raise DocError(f"表格第二行必須是分隔線：{rows[0]}")
    numeric = [cell.endswith(":") for cell in _cells(rows[1])]

    def render(row: str, tag: str) -> str:
        cells = _cells(row)
        if len(cells) != len(numeric):
            raise DocError(f"表格欄數不一致：{row}")
        return "<tr>" + "".join(
            f'<{tag}{" class=num" if right else ""}>{inline(cell)}</{tag}>'
            for cell, right in zip(cells, numeric, strict=True)) + "</tr>"

    body = "".join(render(row, "td") for row in rows[2:])
    return f'<div class="scroll"><table><thead>{render(rows[0], "th")}</thead><tbody>{body}</tbody></table></div>'


def bullet_list(lines: list[str]) -> str:
    marker = re.compile(r"(?:- |\d+\. )(.*)")
    items: list[tuple[list[str], list[str]]] = []
    for line in lines:
        if match := marker.match(line):
            items.append(([match[1]], []))
            continue
        head, nested = items[-1]
        dedented = re.sub(r"^ {2,3}", "", line)
        (nested if nested or marker.match(dedented) else head).append(dedented)
    tag = "ol" if lines[0][0].isdigit() else "ul"
    body = "".join(
        f"<li>{inline(join_lines(head))}{markdown(chr(10).join(nested)) if nested else ''}</li>"
        for head, nested in items)
    return f"<{tag}>{body}</{tag}>"


def markdown(text: str, generators: dict | None = None, anchor: str = "") -> str:
    """支援標題、段落、清單、表格、引言、程式碼區塊，以及單獨一行的 {{產生器}}。"""
    lines, out, i, heading = text.strip("\n").split("\n"), [], 0, 0
    while i < len(lines):
        line, start = lines[i], i
        if not line.strip():
            i += 1
        elif line.startswith("```"):
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                i += 1
            if i == len(lines):
                raise DocError("程式碼區塊沒有結尾")
            out.append(f"<pre><code>{html.escape(chr(10).join(lines[start + 1:i]), quote=False)}</code></pre>")
            i += 1
        elif match := re.match(r"(#{1,4}) +(.+)", line):
            level, heading, i = len(match[1]), heading + 1, i + 1
            ident = f' id="{anchor}-{heading}"' if anchor and level > 1 else ""
            out.append(f"<h{level}{ident}>{inline(match[2])}</h{level}>")
        elif match := re.fullmatch(r"\{\{(\w+)\}\}", line.strip()):
            if match[1] not in (generators or {}):
                raise DocError(f"沒有這個產生器：{line}")
            out.append(generators[match[1]]())
            i += 1
        elif line.startswith("|"):
            while i < len(lines) and lines[i].startswith("|"):
                i += 1
            out.append(table(lines[start:i]))
        elif re.match(r"- |\d+\. ", line):
            while i < len(lines) and (re.match(r"- |\d+\. |  ", lines[i])):
                i += 1
            out.append(bullet_list(lines[start:i]))
        elif line.startswith("> "):
            while i < len(lines) and lines[i].startswith("> "):
                i += 1
            out.append(f"<blockquote>{inline(join_lines([q[2:] for q in lines[start:i]]))}</blockquote>")
        else:
            i += 1
            while i < len(lines) and lines[i].strip() and not BLOCK_START.match(lines[i]):
                i += 1
            out.append(f"<p>{inline(join_lines(lines[start:i]))}</p>")
    return "\n".join(out)


# ---------- 進度與變更紀錄 ----------

@dataclass(frozen=True)
class Change:
    issue: int
    title: str
    date: str
    body: str
    name: str


def load_change(path: Path) -> Change:
    """讀一筆變更紀錄。缺少欄位、編號不符或少寫一段都會報錯。"""
    text = path.read_text(encoding="utf-8")
    match = re.fullmatch(r"---\n(.*?)\n---\n(.+)", text, re.S)
    if not match:
        raise DocError(f"{path.name}：開頭要有 --- 包住的 issue、title、date")
    meta = dict(line.split(": ", 1) for line in match[1].split("\n") if ": " in line)
    if missing := {"issue", "title", "date"} - meta.keys():
        raise DocError(f"{path.name}：缺少 {'、'.join(sorted(missing))}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", meta["date"]):
        raise DocError(f"{path.name}：date 要寫成 YYYY-MM-DD")
    if not path.name.startswith(f"{meta['issue']}-"):
        raise DocError(f"{path.name}：檔名要以 Issue 編號 {meta['issue']}- 開頭")
    for part in CHANGE_PARTS:
        if f"**{part}**" not in match[2]:
            raise DocError(f"{path.name}：缺少「**{part}**」這一段")
    return Change(int(meta["issue"]), meta["title"], meta["date"], match[2], path.name)


def render_changes(root: Path) -> str:
    changes = [load_change(path) for path in (root / "docs/changes").glob("*.md")]
    changes.sort(key=lambda c: (c.date, c.issue, c.name), reverse=True)
    out, day = [], None
    for number, change in enumerate(changes):
        if change.date != day:
            day = change.date
            out.append(f'<h3 class="day">{day}</h3>')
        out.append(
            f'<details class="change"{" open" if number < 3 else ""}><summary>{inline(change.title)}'
            f'<a class="issue" href="{REPO_URL}/issues/{change.issue}">#{change.issue}</a></summary>'
            f"{markdown(change.body)}</details>")
    return "\n".join(out)


def load_tasks(root: Path) -> list[dict]:
    tasks = tomllib.loads((root / "docs/src/status.toml").read_text(encoding="utf-8"))["task"]
    for task in tasks:
        if task["state"] not in STATES:
            raise DocError(f"status.toml：state 只能是 {'、'.join(STATES)}，目前是 {task['state']}")
    return tasks


def render_status(root: Path) -> str:
    rows = []
    for task in load_tasks(root):
        icon, label = STATES[task["state"]]
        rows.append(
            f'<tr><td><span class="state {task["state"]}"><span aria-hidden="true">{icon}</span> {label}</span></td>'
            f"<td>{inline(task['stage'])}</td><td>{inline(task['name'])}</td>"
            f"<td>{inline('#' + str(task['issue']))}</td><td>{inline(task.get('note', ''))}</td></tr>")
    return ('<div class="scroll"><table class="status"><thead><tr><th>狀態</th><th>階段</th><th>工作</th>'
            f'<th>Issue</th><th>說明</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>')


def render_risk(root: Path) -> str:
    """風險表，分數高的在前面。"""
    table = json.loads((root / "results/risk/risk.json").read_text(encoding="utf-8"))
    rows = sorted(((risk.score(target, row), target, name, row) for target, formats in table.items()
                   for name, row in formats.items()), key=lambda item: (item[1] == "cjson", -item[0], item[2]))
    body = "".join(
        f"<tr><td>{target}</td><td><code>{name}</code></td>"
        + "".join(f'<td class="num">{value}</td>' for value in (
            f"{row['lines']:,}", row["decisions"], f"{row['cves']} + {row['fixes']}",
            f"{risk.factors(row)['uncovered']:,}" if "branches" in row else "—", points))
        + f"<td>{RISK_NAMES[risk.level(target, row)]}</td></tr>" for points, target, name, row in rows)
    heads = "".join(f"<th{' class=num' if numeric else ''}>{text}</th>" for text, numeric in (
        ("目標", 0), ("格式", 0), ("程式行數", 1), ("分支判斷", 1), ("CVE + 其他修正", 1), ("C0 未覆蓋的 branch", 1),
        ("總分", 1), ("風險", 0)))
    return f'<div class="scroll"><table><thead><tr>{heads}</tr></thead><tbody>{body}</tbody></table></div>'


def load_seeds(root: Path) -> dict:
    return json.loads((root / "results/seeds/summary.json").read_text(encoding="utf-8"))


def render_seeds(root: Path) -> str:
    """種子產生的結果：每個目標的總數和成本，以及每一類的接受率。"""
    report = load_seeds(root)
    rows = ["| 目標 | 組數 | 要求 | 可用 | parser 接受 | 字典 token 數 | 呼叫（退回） | 輸出 token | 換算成本 |",
            "|---|--:|--:|--:|--:|--:|--:|--:|--:|"]
    for target, data in report.items():
        calls = data["calls"].values()
        low, _, high = data["dictionary_tokens"]
        rows.append(f"| {target} | {data['groups']} | {data['wanted']:,} | {data['kept']:,} | "
                    f"{data['accepted'] / data['kept']:.0%} | {low}–{high} | "
                    f"{sum(c['calls'] for c in calls)}（{sum(c['rejected'] for c in calls)}） | "
                    f"{sum(c['output_tokens'] for c in calls):,} | ${sum(c['usd'] for c in calls):.2f} |")
    rows += ["", "| 類別 | " + " | ".join(f"{target} 可用 | {target} 接受" for target in report) + " |",
             "|---" + "|--:" * (2 * len(report)) + "|"]
    for name in next(iter(report.values()))["partitions"]:
        cells = (data["partitions"][name] for data in report.values())
        rows.append(f"| {name} | " + " | ".join(
            f"{cell['kept']} / {cell['wanted']} | {cell['accepted'] / cell['kept']:.0%}" for cell in cells) + " |")
    for target, data in report.items():
        empty = defaultdict(list)
        for group, _, kind in (entry.partition(" ") for entry in data["missing_classes"]):
            empty[group].append(f"`{kind}`")
        if empty:
            rows += ["", f"{target} 有幾格沒有種子：" + "；".join(
                f"第 {int(group[1:])} 組的 {'、'.join(kinds)}" for group, kinds in empty.items()) + "。"]
    return markdown("\n".join(rows))


def render_similarity(root: Path) -> str:
    rows = ["| 目標 | 比對的種子 | 內容完全相同 | 相似度 0.8 以上 | 相似度中位數 | 第 95 百分位 |",
            "|---|--:|--:|--:|--:|--:|"]
    for target, data in load_seeds(root).items():
        if not (found := data.get("similarity")):
            continue  # 沒有 C3 可以比對
        rows.append(f"| {target} | {found['seeds'] - found['short']:,} | {len(found['identical'])} | "
                    f"{len(found['similar'])} | {found['median']:.3f} | {found['p95']:.3f} |")
    return markdown("\n".join(rows))


def render_commits(root: Path) -> str:
    log = subprocess.run(["git", "log", "--date=short", "--format=%H%x09%ad%x09%s"], cwd=root,
                         capture_output=True, text=True, encoding="utf-8", check=True).stdout
    rows = "".join(
        f'<tr><td><a href="{REPO_URL}/commit/{sha}"><code>{sha[:8]}</code></a></td><td>{day}</td>'
        f"<td>{inline(subject)}</td></tr>"
        for sha, day, subject in (line.split("\t", 2) for line in log.splitlines()))
    return ('<section id="commits"><h1>Commit 紀錄</h1><div class="scroll"><table><thead><tr><th>Commit</th>'
            f"<th>日期</th><th>訊息</th></tr></thead><tbody>{rows}</tbody></table></div></section>")


# ---------- 組成頁面 ----------

def render(root: Path = ROOT, with_commits: bool = False, results: Path | None = None) -> str:
    main = results or root / "results/main"
    generators = {"status": lambda: render_status(root), "changes": lambda: render_changes(root),
                  "risk": lambda: render_risk(root), "seeds": lambda: render_seeds(root),
                  "similarity": lambda: render_similarity(root),
                  "results": lambda: results_page.render(root, main),
                  "stage_c": lambda: results_page.render_stage_c(main.parent / "stage-c")}
    sections, links = [], []
    for path in sorted((root / "docs/src").glob("*.md")):
        text = path.read_text(encoding="utf-8")
        if not (match := re.match(r"# (.+)\n", text)):
            raise DocError(f"{path.name}：第一行必須是 # 開頭的標題")
        ident = path.stem.split("-", 1)[1]
        links.append(f'<a href="#{ident}">{inline(match[1])}</a>')
        sections.append(f'<section id="{ident}">\n{markdown(text, generators, ident)}\n</section>')
    if with_commits:
        links.append('<a href="#commits">Commit 紀錄</a>')
        sections.append(render_commits(root))

    tasks = load_tasks(root)
    done = sum(task["state"] == "done" for task in tasks)
    css = (root / "docs/src/style.css").read_text(encoding="utf-8").strip()
    script = ""
    if any('<figure class="chart">' in section for section in sections):
        script = f"\n<script>\n{(root / 'docs/src/chart.js').read_text(encoding='utf-8').strip()}\n</script>"
    return f"""<!DOCTYPE html>
<html lang="zh-Hant-TW">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{TITLE}</title>
<!-- 這個檔案由 tools/build_doc.py 產生，請改 docs/src 或 docs/changes，不要直接編輯 -->
<style>
{css}
</style>
</head>
<body>
<header class="top">
<p class="course">軟體測試 2026 期末專案</p>
<h1 class="title">{TITLE}</h1>
<p class="lead">量測 LLM 產生的種子和字典，能不能讓 coverage-guided fuzzing 更快達到更高的覆蓋率。</p>
<p class="meta"><span>已完成 {done} / {len(tasks)} 項工作</span><a href="{REPO_URL}">GitHub repo</a></p>
</header>
<div class="layout">
<nav aria-label="章節">
{chr(10).join(links)}
</nav>
<main>
{chr(10).join(sections)}
</main>
</div>{script}
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="只比對，不寫檔；內容過期時結束碼為 1")
    parser.add_argument("--with-commits", action="store_true", help="加上 commit 列表（CI 合併後使用）")
    parser.add_argument("--out", type=Path, default=ROOT / OUTPUT, help="輸出檔案")
    parser.add_argument("--results", type=Path, help="改用另一組實驗結果的資料夾，例如 make smoke 的輸出")
    args = parser.parse_args()
    try:
        page = render(with_commits=args.with_commits, results=args.results)
    except DocError as error:
        print(f"說明文件無法產生：{error}", file=sys.stderr)
        return 1
    if args.check:
        if args.out.exists() and args.out.read_bytes() == page.encode("utf-8"):
            return 0
        print(f"{OUTPUT} 不是最新的，請執行 make doc 再 commit", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(page.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
