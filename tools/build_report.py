#!/usr/bin/env python3
"""把 report/ 的英文 Markdown 變成 PDF。

  build_report.py report            report/report.md → report/report.pdf
  build_report.py slides            report/slides.md → report/slides.pdf，用 --- 分隔每一頁
  build_report.py week15            第 15 週進度報告
  build_report.py report --private  加上 private.toml 裡的姓名和學號，只寫到 out/

圖表和表格沿用說明文件的產生器，再把標籤換成英文，兩份文件的數字才會一致。
"""
from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import build_doc
import results_page
from build_doc import ROOT, DocError, markdown

BROWSERS = ("chromium", "google-chrome", "microsoft-edge",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe")
CHINESE = re.compile(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]+")
# 產生器輸出的中文標籤。依序套用，長的在前面
ENGLISH = [
    (r"(C\d) 和 (C\d) 每組用相同的種子。(\d+) 組中有 (\d+) 組 C\d 較高，每組差距的中位數是 (\S+) 個 branch。",
     r"\1 and \2 use the same seeds in each pair. \1 is higher in \4 of \3 pairs; "
     r"the median difference is \5 branches."),
    (r"都是中位數。和 C3 的差距只描述，不檢定。", "All values are medians. The distance to C3 is descriptive only."),
    (r"種子和最終的 branch 數都是中位數。只描述，不檢定。", "Seed and final branches are medians. Descriptive only."),
    (r"種子的 branch", "Seed branches"),
    (r"最低–最高", "Min–max"),
    (r"相對 C3", "% of C3"),
    (r"A12 對 C3", "A12 vs C3"),
    (r"最終 branch", "Final branches"),
    (r"最終 line", "Final lines"),
    (r"執行次數", "Runs"),
    (r"crash 檔", "Crash files"),
    (r"crash 群數", "Unique crashes"),
    (r"逾時檔", "Timeouts"),
    (r"記憶體超量檔", "Out of memory"),
    (r"沒有重現", "Not reproduced"),
    (r"UBSan 群數", "Unique UBSan errors"),
    (r"配置", "Configuration"),
    (r"C0 最小種子", "C0 minimal seed"),
    (r"C1 LLM 種子", "C1 LLM seeds"),
    (r"C2 LLM 種子＋字典", "C2 LLM seeds + dictionary"),
    (r"C3 OSS-Fuzz 語料庫", "C3 OSS-Fuzz corpus"),
    (r"：覆蓋的 branch 數", ": branches covered"),
    (r"：平均覆蓋的 branch 數（AUC）", ": branches covered, averaged over the run (AUC)"),
    (r"：達到 C3 種子覆蓋數 98% 的時間", ": time to reach 98% of the coverage of the C3 seeds"),
    (r"：追上 C3 種子覆蓋數的時間", ": time to match the coverage of the C3 seeds"),
    (r"線是 (\d+) 次執行的中位數，色帶是第 25 到 75 百分位", r"Line: median of \1 runs. Band: 25th to 75th percentile"),
    (r"；時間軸是對數", ". Logarithmic time axis"),
    (r"每個點是一次執行，直線是中位數", "One dot per run; the vertical bar is the median"),
    (r"；越左邊越快；只描述，不檢定", "; further left is faster. Descriptive only"),
    (r"未達到", "not reached"),
    (r"開始時", "at start"),
    (r"C0 未覆蓋的 branch", "Branches still uncovered"),
    (r"CVE \+ 其他修正", "CVEs + other fixes"),
    (r"程式行數", "Lines"),
    (r"分支判斷", "Decisions"),
    (r"總分", "Score"),
    (r"風險", "Risk"),
    (r"格式", "Format"),
    (r"呼叫（退回）", "Calls (rejected)"),
    (r"字典 token 數", "Dictionary tokens"),
    (r"輸出 token", "Output tokens"),
    (r"換算成本", "List-price cost"),
    (r"組數", "Groups"),
    (r"要求", "Wanted"),
    (r"parser 接受", "Accepted by parser"),
    (r"(\w+) 可用", r"\1 usable"),
    (r"(\w+) 接受", r"\1 accepted"),
    (r"可用", "Usable"),
    (r"類別", "Class"),
    (r"目標", "Target"),
    (r"(\w+) 有幾格沒有種子：", r"Classes without a seed in \1: "),
    (r"第 (\d+) 組的 ", r"group \1 "),
    (r"比較</th>", "Comparison</th>"),
    (r"檢定</th>", "Test</th>"),
    (r"Holm 校正後", "Holm-corrected"),
    (r"A12（95% 信賴區間）", "A12 (95% CI)"),
    (r"效果量", "Effect"),
    (r"結論", "Result"),
    (r"Wilcoxon（成對）", "Wilcoxon (paired)"),
    (r"(C\d) 對 (C\d)", r"\1 vs \2"),
    (r"(C\d) 較好", r"\1 better"),
    (r"沒有顯著差異", "not significant"),
    (r">可忽略<", ">negligible<"),
    (r">大<", ">large<"),
    (r">中<", ">medium<"),
    (r">小<", ">small<"),
    (r">高<", ">high<"),
    (r">低<", ">low<"),
    (r"([\d.]+) 秒", r"\1 s"),
    (r"([\d.]+) 分", r"\1 min"),
    (r"([\d.]+) 小時", r"\1 h"),
    (r"（", " ("), (r"）", ")"), (r"、", ", "), (r"；", "; "), (r"。", "."),
]


def english(text: str) -> str:
    """紙本不需要提示框的資料和可展開的表格，其餘標籤換成英文。還有中文就報錯。"""
    text = re.sub(r'<script type="application/json">.*?</script>|<details class="data">.*?</details>', "", text,
                  flags=re.S)
    for pattern, replacement in ENGLISH:
        text = re.sub(pattern, replacement, text)
    if left := sorted(set(CHINESE.findall(text))):
        raise DocError(f"沒有英文標籤：{'、'.join(left)}")
    return text


def identity() -> dict:
    """private.toml 的 name、student_id，以及課程分配的 group_id。"""
    return tomllib.loads((ROOT / "private.toml").read_text(encoding="utf-8"))


def author(private: bool) -> str:
    who = ""
    if private:
        data = identity()
        who = f"{html.escape(data['name'])} · {html.escape(data['student_id'])} · "
    link = f'<a href="{build_doc.REPO_URL}">{build_doc.REPO_URL}</a>'
    return f'<p class="author">{who}Software Testing 2026 final project · {link}</p>'


def cover(private: bool) -> str:
    """課程規定封面要有組員、類別和 repo。公開的版本不寫姓名和學號。"""
    member = "One student; name and student ID are in the submitted version"
    if private:
        data = identity()
        member = f"{html.escape(data['name'])}, {html.escape(data['student_id'])}"
    rows = (("Team", member), ("Category", "2: Security testing and vulnerability discovery, "
                                           "with the optional theme AI-assisted software testing"),
            ("Repository", f'<a href="{build_doc.REPO_URL}">{build_doc.REPO_URL}</a>'),
            ("Course", "Software Testing, 2026"))
    return '<dl class="cover">' + "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in rows) + "</dl>"


def generators(results: Path, private: bool) -> dict:
    """{{名稱}} 對應的內容。曲線和檢定表的名稱後面接目標，例如 {{curve_libarchive}}。"""
    found = {"author": lambda: author(private), "cover": lambda: cover(private),
             "pipeline": lambda: (ROOT / "report/pipeline.svg").read_text(encoding="utf-8"),
             "risk": lambda: english(build_doc.render_risk(ROOT)),
             "seeds": lambda: english(build_doc.render_seeds(ROOT)),
             "similarity": lambda: english(build_doc.render_similarity(ROOT))}
    if (results / "stats.json").exists():
        data = results_page.Results(results)
        for target in data.stats:
            found[f"curve_{target}"] = lambda target=target: english(results_page.curve_chart(data, target))
            found[f"tests_{target}"] = lambda target=target: english(results_page.test_table(data, target))
            found[f"expert_{target}"] = lambda target=target: english(results_page.expert_table(data, target))
            for name in results_page.METRICS:
                found[f"{name}_{target}"] = lambda target=target, name=name: english(
                    results_page.metric_chart(data, target, name))
        found["modules"] = lambda: english(results_page.module_table(data, ROOT))
        found["crashes"] = lambda: english(results_page.crash_table(results))
    stage_c = ROOT / "results/stage-c"
    if (stage_c / "coverage.csv").exists():
        night = results_page.Results(stage_c)
        for target in night.curves:
            found[f"curve_{target}"] = lambda target=target: english(results_page.curve_chart(night, target))
            found[f"coverage_{target}"] = lambda target=target: english(results_page.coverage_table(night, target))
        found["crashes_stage_c"] = lambda: english(results_page.crash_table(stage_c))
    return found


def page(kind: str, results: Path, private: bool) -> str:
    text = (ROOT / "report" / f"{kind}.md").read_text(encoding="utf-8")
    made = generators(results, private)
    if kind == "slides":
        body = "\n".join(f'<section class="slide">\n{markdown(part, made)}\n</section>'
                         for part in re.split(r"\n---\n", text))
    else:
        body = markdown(text, made)
    css = "\n".join((ROOT / path).read_text(encoding="utf-8").strip() for path in
                    ("docs/src/style.css", "report/print.css"))
    title = re.search(r"^# (.+)$", text, re.M)[1]
    return (f'<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>{html.escape(title)}</title>\n'
            f'<style>\n{css}\n</style>\n</head>\n<body class="{kind}">\n{body}\n</body>\n</html>\n')


def browser() -> str:
    found = [os.environ.get("BROWSER_PATH"), *map(shutil.which, BROWSERS)]
    if path := next(filter(None, found), None):
        return path
    raise SystemExit("找不到 Edge 或 Chrome。請把執行檔的路徑設定在環境變數 BROWSER_PATH")


def print_pdf(text: str, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    # 用獨立的使用者資料夾，不影響正在使用的瀏覽器
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        source = Path(folder, "page.html")
        source.write_text(text, encoding="utf-8")
        subprocess.run([browser(), "--headless", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
                        f"--user-data-dir={Path(folder, 'profile')}", f"--print-to-pdf={out.resolve()}",
                        source.as_uri()], check=True, timeout=120, capture_output=True)


def destination(kind: str, private: bool, draft: bool) -> Path:
    """含姓名的版本用課程規定的檔名，例如 Group_ID_FinalReport.pdf。"""
    submitted = {"report": "FinalReport", "slides": "Slides"}
    name = f"{identity().get('group_id', 'Group_ID')}_{submitted[kind]}" if private and kind in submitted else kind
    return ROOT / ("out" if private or draft else "report") / f"{name}.pdf"


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("kind", choices=("report", "slides", "week15"))
    parser.add_argument("--private", action="store_true", help="加上姓名和學號，輸出到 out/")
    parser.add_argument("--draft", action="store_true", help="允許還沒寫完的 TODO，輸出到 out/")
    parser.add_argument("--results", type=Path, default=ROOT / "results/main")
    args = parser.parse_args()
    try:
        text = page(args.kind, args.results, args.private)
    except DocError as error:
        print(f"報告無法產生：{error}", file=sys.stderr)
        return 1
    if "TODO" in text and not args.draft:
        print("報告還有沒寫完的 TODO", file=sys.stderr)
        return 1
    out = destination(args.kind, args.private, args.draft)
    print_pdf(text, out)
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
