"""報告、投影片和講稿裡手寫的數字，要能由 results/ 的資料重新算出來。

表格和圖由 build_report.py 直接從資料填入，這裡檢查的是寫在句子裡的數字。資料或文字只改了一邊，測試就會失敗。
AI 使用聲明的審查次數不是實驗資料；libarchive 逾時檔宣告的稀疏檔大小沒有存成資料，這兩項不在這裡檢查。
"""
import csv
import json
import statistics
from collections import Counter
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import label
import pytest
import risk
import score

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ("C0", "C1", "C2", "C3")


def text(name: str) -> str:
    return " ".join((ROOT / "report" / name).read_text(encoding="utf-8").split())


def load(path: str):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def table(path: str) -> list[dict]:
    with open(ROOT / path, encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


REPORT, SLIDES, NOTES = text("report.md"), text("slides.md"), text("demo.md")
STATS = load("results/main/stats.json")
SEEDS = load("results/seeds/summary.json")


def values(target: str, metric: str, config: str) -> list[float]:
    return STATS[target]["metrics"][metric][config]["values"]


def median(target: str, metric: str, config: str) -> float:
    return STATS[target]["metrics"][metric][config]["median"]


def compare(target: str, a: str, b: str) -> dict:
    return next(test for test in STATS[target]["tests"] if (test["a"], test["b"]) == (a, b))


def number(value: float) -> str:
    return f"{value:,.0f}"


def percent(part: float, whole: float) -> str:
    return f"{100 * part / whole:.0f}%"


def has(document: str, *pieces: str) -> None:
    for piece in pieces:
        assert piece in document, piece


def format_shares(config: str) -> dict[str, float]:
    """每種 libarchive 格式的 branch 覆蓋比例（%），取 10 次執行的中位數，和結果頁的表格算法相同。"""
    files = {row["module"]: [path.rsplit("/", 1)[-1] for path in row["files"]]
             for row in load("results/risk/risk_data.json")["complexity"]["libarchive"]}
    runs = [modules for name, modules in load("results/main/modules.json")["runs"].items()
            if name.startswith(f"libarchive/{config}/")]
    shares = {}
    for name, modules in risk.MODULES["libarchive"].items():
        own = [path for module in modules for path in files[module]]
        shares[name] = 100 * statistics.median(
            sum(run[path][1][0] for path in own) / sum(run[path][1][1] for path in own) for run in runs)
    return shares


def test_every_llm_run_beats_every_minimal_seed_run():
    for target in ("cjson", "libarchive"):
        for config in ("C1", "C2"):
            result = compare(target, config, "C0")
            assert result["a12"] == 1.0
            assert f"{result['p_holm']:.1e}" == "3.2e-05"
    has(REPORT, "every run with LLM seeds was better than every run that started from a minimal seed (p = 3.2 × 10⁻⁵)",
        "every run with LLM seeds covered more than every run with the minimal seed")
    has(SLIDES, "All 20 runs with LLM seeds beat all 10 runs from the minimal seed: A12 = 1.0, p = 3.2 × 10⁻⁵")


def test_the_dictionary_adds_nothing_significant():
    libarchive, cjson = compare("libarchive", "C2", "C1"), compare("cjson", "C2", "C1")
    has(REPORT, f"p = {libarchive['p_holm']:.2f} on libarchive and {cjson['p_holm']:.2f} on cJSON",
        f"the median difference within a pair was {cjson['median_change']:.1f} branch")
    has(SLIDES, f"(p = {libarchive['p_holm']:.2f})")


def test_libarchive_coverage_against_the_minimal_seed():
    auc = {config: median("libarchive", "auc", config) for config in CONFIGS}
    final = {config: median("libarchive", "final", config) for config in CONFIGS}
    has(REPORT, f"from {number(auc['C0'])} branches for C0 to {number(auc['C1'])} for C1 and "
                f"{number(auc['C2'])} for C2")
    assert all(2 <= auc[config] / auc["C0"] < 2.2 for config in ("C1", "C2"))  # 「AUC doubled」
    assert all(1.8 <= final[config] / final["C0"] < 2 for config in ("C1", "C2"))  # 「nearly doubled」
    has(REPORT, "the LLM seeds nearly doubled the branch coverage that libFuzzer reached on libarchive within 2 hours")
    has(SLIDES, "LLM seeds nearly doubled the coverage")
    start = [int(row["branches"]) for row in table("results/main/coverage.csv")
             if row["target"] == "libarchive" and row["config"] in ("C1", "C2") and row["t"] == "0"]
    has(REPORT, f"already covered {number(min(start))} to {number(max(start))} branches, more than any C0 run reached "
                f"in 2 hours (at most {number(max(values('libarchive', 'final', 'C0')))})")


def test_libarchive_distance_from_the_corpus():
    final = {config: median("libarchive", "final", config) for config in CONFIGS}
    has(REPORT, f"the median run of C2 covered {number(final['C2'])} branches, {percent(final['C2'], final['C3'])} of "
                f"the {number(final['C3'])} that C3 covered; C1 reached {percent(final['C1'], final['C3'])} and C0 "
                f"{percent(final['C0'], final['C3'])}",
        f"the LLM seeds and dictionaries reached {percent(final['C2'], final['C3'])} of the coverage")
    for config, name in (("C0", "C0 one minimal file"), ("C1", "C1 LLM seeds"), ("C2", "C2 LLM seeds + dictionary")):
        has(SLIDES, f"| {name} | {percent(final[config], final['C3'])} | 100% |")
    has(NOTES, f"LLM 種子加字典到 OSS-Fuzz 語料庫的 {percent(final['C2'], final['C3'])}")
    assert all(test["a12"] == 0.0 for test in STATS["libarchive"]["versus_c3"])
    assert max(values("libarchive", "final", "C1") + values("libarchive", "final", "C2")) < min(
        values("libarchive", "final", "C3"))
    has(REPORT, "Every C3 run was ahead of every LLM run", "no LLM run caught the expert corpus")


def test_libarchive_formats():
    c2, c3 = format_shares("C2"), format_shares("C3")
    gaps = sorted(c3, key=lambda name: c2[name] - c3[name])
    assert gaps[:4] == ["rar", "7zip", "tar", "zip"]
    assert {name for name in c2 if c2[name] >= c3[name]} == {"cab", "xar", "rpm", "bzip2"}

    def pair(name: str) -> str:
        return f"{c2[name]:.0f}% against {c3[name]:.0f}%"

    has(REPORT, f"C2 matched or beat the corpus on cab, xar, rpm and bzip2, but stayed far behind on rar "
                f"({c2['rar']:.0f}% of its branches against {c3['rar']:.0f}%), tar ({pair('tar')}), "
                f"7zip ({pair('7zip')}) and zip ({pair('zip')})",
        "the seeds fell furthest behind on rar, 7zip and tar, although with the dictionary they matched or beat it on "
        "cab, xar, rpm and bzip2")
    has(SLIDES, f"far behind on rar ({pair('rar')}), 7zip ({pair('7zip')}) and tar ({pair('tar')}); C2 ahead on xar "
                "and cab")
    assert c2["xar"] > c3["xar"] and c2["cab"] > c3["cab"]
    has(NOTES, "落後最多的是 rar，其次是 7zip 和 tar，zip 也落後；xar 和 cab 反而超過")


def test_rar5_splits_the_minimal_seed_runs():
    files = {row["module"]: [path.rsplit("/", 1)[-1] for path in row["files"]]
             for row in load("results/risk/risk_data.json")["complexity"]["libarchive"]}
    own = [path for module in risk.MODULES["libarchive"]["rar5"] for path in files[module]]
    shares = sorted(100 * sum(run[path][1][0] for path in own) / sum(run[path][1][1] for path in own)
                    for name, run in load("results/main/modules.json")["runs"].items()
                    if name.startswith("libarchive/C0/"))
    high = [share for share in shares if share > 70]
    assert len(high) == 6 and all(45 <= share <= 55 for share in shares[:4])
    has(REPORT, f"in 6 of the 10 C0 runs, the fuzzer covered {min(high):.0f}–{max(high):.0f}% of the rar5 reader on "
                "its own", "in the other 4 it stayed near 50%")


def test_cjson_speed():
    full, goal = STATS["cjson"]["goals"]["100"], STATS["cjson"]["goals"]["98"]
    assert percent(goal, full) == "98%"
    llm = values("cjson", "time_to_98", "C1") + values("cjson", "time_to_98", "C2")
    slow = values("cjson", "time_to_98", "C0")
    assert max(llm) <= 2
    assert (round(min(slow) / 60), round(max(slow) / 60), round(statistics.median(slow) / 60)) == (2, 7, 3)
    has(REPORT, f"every run reached {goal} branches, 98% of what the OSS-Fuzz corpus covers, within 2 seconds; "
                "C0 needed 2 to 7 minutes, 3 minutes in the median",
        "brought cJSON to 98% of its final coverage in 2 seconds instead of 3 minutes")
    has(SLIDES, "LLM seeds reach 98% in 2 seconds, the minimal file in 3 minutes")
    has(NOTES, "LLM 種子 2 秒就到 98%，最小檔案要 3 分鐘")
    auc = {config: median("cjson", "auc", config) for config in CONFIGS}
    has(REPORT, f"differs by only {round(auc['C1'], 1) - round(auc['C0'], 1):.1f} branches, {auc['C0']:.1f} against "
                f"{auc['C1']:.1f}")


def test_cjson_final_coverage():
    full = STATS["cjson"]["goals"]["100"]
    final = {config: values("cjson", "final", config) for config in CONFIGS}
    assert all(value >= full - 1 for runs in final.values() for value in runs)
    assert [sum(value < full for value in final[config]) for config in CONFIGS] == [1, 1, 0, 0]
    has(REPORT, f"all four configurations ended at {full} branches, except one run of C0 and one of C1 that stopped "
                "one branch short", f"C2 covered all {full} branches in every run, and C1 in 9 of 10")


def test_seed_counts_and_cost():
    cjson, libarchive, libconfuse = SEEDS["cjson"], SEEDS["libarchive"], SEEDS["libconfuse"]
    assert cjson["kept"] == cjson["wanted"] and libconfuse["kept"] == libconfuse["wanted"]
    assert (cjson["groups"], libarchive["groups"], libconfuse["groups"]) == (10, 10, 8)
    has(REPORT, f"all {cjson['kept']} for cJSON, {number(libarchive['kept'])} of {number(libarchive['wanted'])} for "
                f"libarchive and all {libconfuse['kept']} for libconfuse",
        f"This holds for {percent(cjson['accepted'], cjson['kept'])} of the cJSON seeds, "
        f"{percent(libarchive['accepted'], libarchive['kept'])} of the libarchive seeds and "
        f"{percent(libconfuse['accepted'], libconfuse['kept'])} of the libconfuse seeds.",
        "repeated 10 times each for cJSON and libarchive", "8 times for libconfuse")
    usd = sum(call["usd"] for target in ("cjson", "libarchive") for call in SEEDS[target]["calls"].values())
    has(REPORT, f"for ${usd:.0f} of model calls")
    has(SLIDES, f"cost ${usd:.0f} at list price", f"For ${usd:.0f}, a language model")
    has(NOTES, f"依牌價換算只要 {usd:.0f} 美元")


def test_every_run_counts():
    trials = table("results/main/trials.csv")
    assert len(trials) == 80 and len({row["block"] for row in trials}) == 10
    assert {row["attempt"] for row in trials} == {"1"}
    assert all(row["lost_seeds"] == "0" and row["lost_inputs"] == "0" for row in trials)
    has(REPORT, "All 10 blocks finished on the first attempt, so all 80 runs count. No run lost a seed or an input "
                "during measurement.")


def test_stage_c_runs():
    trials = table("results/stage-c/trials.csv")
    assert Counter((row["config"], row["seconds"]) for row in trials) == {("C0", "10800"): 8, ("C2", "10800"): 8}
    assert {row["attempt"] for row in trials} == {"1"}
    taipei = timezone(timedelta(hours=8))
    finished = [datetime.strptime(row["finished"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC) for row in trials]
    started = [end - timedelta(seconds=float(row["elapsed"])) for end, row in zip(finished, trials, strict=True)]
    first, last = min(started).astimezone(taipei), max(finished).astimezone(taipei)
    assert round((last - first).total_seconds() / 3600) == 6
    has(REPORT, "8 runs each, 3 hours per run", "for about 6 hours: it found",
        f"Stage C ran from {first:%H:%M} to {last:%H:%M}")
    has(SLIDES, "Stage C on libconfuse, 6 hours")
    has(NOTES, "Stage C 把同一套流程用在 libconfuse，跑了約 6 小時")


def test_stage_a_triage_score():
    records = load("results/stage-a/libfuzzer.json")["files"]
    bucket, fine = score.score(records, "bucket"), score.score(records, "fine")
    assert {record["label"] for record in records} >= set(label.PLANTED)
    has(REPORT, f"found all 4 planted bugs and produced {number(bucket['crashes'])} crash files",
        f"The key had a precision of {bucket['precision']:.3f} and a recall of {bucket['recall']:.3f}",
        f"in the test below, {number(bucket['crashes'])} files came from {bucket['bugs']} bugs")
    has(SLIDES, f"## Demo: {number(bucket['crashes'])} crash files, how many bugs?",
        f"| libFuzzer, 5 minutes | {number(bucket['crashes'])} | {bucket['bugs']} of 6 | {bucket['precision']:.3f} | "
        f"{bucket['recall']:.3f} |")
    assert f"{fine['precision']:.3f} / {fine['recall']:.3f}" == "1.000 / 0.976"  # 說明文件的細分鍵


def test_afl_cross_check():
    """AFL++ 那次只留下每個 bug 的檔案數。分群鍵只把兩個 bug 併成一群、沒有拆開任何 bug，所以分數可以重算。"""
    afl = load("results/stage-a/afl.json")
    labels, buckets = [], []
    for bug, found in afl["bugs"].items():
        group = next((pair for pair in afl["bucket"]["merged"] if bug in pair), [bug])
        labels += [bug] * found["files"]
        buckets += ["+".join(group)] * found["files"]
    result = score.pairwise(labels, buckets)
    assert (round(result["precision"], 3), result["recall"]) == (afl["bucket"]["precision"], afl["bucket"]["recall"])
    assert len(set(buckets)) == afl["bucket"]["groups"]
    has(REPORT, f"Eight AFL++ runs of the same length produced {len(labels)} crash files and found all "
                f"{len(afl['bugs'])} bugs",
        f"its precision fell to {result['precision']:.3f} at a recall of {result['recall']:.3f}",
        f"The finer key kept them apart ({afl['fine']['precision']:.3f} and {afl['fine']['recall']:.3f})")
    has(SLIDES, f"| AFL++, {afl['runs']} runs | {len(labels)} | {len(afl['bugs'])} of 6 | {result['precision']:.3f} | "
                f"{result['recall']:.3f} |")


def test_long_replay_of_libarchive_timeouts():
    rows = load("results/main/long_replay.json")["files"]
    trials = table("results/main/trials.csv")
    crashes = [row for row in rows if row["kind"] == "crash"]
    slow = [row for row in rows if row["kind"] != "crash"]
    assert len(crashes) == sum(int(trial["crash_files"]) for trial in trials)
    assert sum(row["kind"] == "timeout" for row in rows) == sum(int(trial["timeout_files"]) for trial in trials)
    assert all(row["exit_code"] == 0 for row in crashes)
    finished = [row for row in slow if row["exit_code"] == 0]
    stuck = [row for row in slow if row["exit_code"] != 0]
    assert {row["config"] for row in finished} == {"C3"} and {row["config"] for row in stuck} == {"C0", "C1", "C2"}
    assert max(row["seconds"] for row in finished) < 4 * 60
    assert all(row["seconds"] >= row["limit_seconds"] == 300 for row in stuck)
    assert max(row["bytes"] for row in stuck) < 4096
    words = {3: "three", 4: "four"}
    has(REPORT, f"On libarchive, {words[len(crashes)]} files were saved as crashes, but none crashed again when it was "
                f"run alone; {words[sum(row['fuzzer_reported_exit'] for row in crashes)]} of them were saved when "
                "libFuzzer reported that the target had called `exit()`",
        f"The {len(slow)} timeouts and slow inputs were replayed with a limit of 5 minutes. "
        f"The {len(finished)} from C3 finished within 4 minutes. The {len(stuck)} from C0, C1 and C2 did not. "
        "Each of them is a tar file smaller than 4 KB")
    has(SLIDES, f"{len(stuck)} libarchive inputs did not finish in 5 minutes: a tar file under 4 KB")
    has(NOTES, f"有 {len(stuck)} 個 libarchive 的輸入用 5 分鐘重播也跑不完：不到 4 KB 的 tar")


@pytest.mark.parametrize("phrase", ["one night:", "for one night", "would run for days", "好幾天", "跑一個晚上"])
def test_no_overnight_claims(phrase):
    """Stage C 在白天跑了約 6 小時；「一個晚上」只能當預算，不能當成實際的執行時間。"""
    for document in (REPORT, SLIDES, NOTES):
        assert phrase not in document
