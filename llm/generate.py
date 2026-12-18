#!/usr/bin/env python3
"""產生 LLM 種子和字典。每一組都是獨立的呼叫，中斷後重新執行會接著做。

  generate.py                             全部 10 組、兩個目標
  generate.py --target cjson --groups 1-3 只做一部分

每次呼叫的 token 用量都記在 llm/runs/，包含被退回的。回應通過檢查才會放進去：
被退回的回應沒有檢查完，裡面的程式可能會產生讓目標 crash 的檔案，所以留在 repo 以外。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import claude_cli
import sandbox

ROOT = Path(__file__).resolve().parent.parent
PROMPTS, RUNS, SEEDS = ROOT / "llm/prompts", ROOT / "llm/runs", ROOT / "seeds"
PRIVATE = ROOT.parent / "llm-fuzz-private"
IMAGE = os.environ.get("IMAGE", "llm-fuzz:dev")
MAX_TRIES = 3
MAX_BYTES = 64 * 1024
MAX_MS = 1000             # 種子在 ASan 建置上不能執行太久，例如壓縮炸彈
MIN_KEPT = 0.8            # 可用的種子少於要求的八成就重新產生
MIN_TOKENS = 50
TOKEN = re.compile(r'\s*\w*\s*=?\s*"((?:[ !#-\[\]-~]|\\\\|\\"|\\x[0-9a-fA-F]{2})+)"\s*')


class Rejected(Exception):
    """回應不能用，要重新產生。"""


class Withheld(Exception):
    """種子讓目標 crash 或卡住，可能是未公開的漏洞，需要作者先確認。"""


# ---------- 提示詞 ----------

def load_plan() -> dict:
    return tomllib.loads((SEEDS / "plan.toml").read_text(encoding="utf-8"))


def harness_source(target: dict) -> str:
    """harness 原始碼，去掉開頭的授權聲明。"""
    lines = (ROOT / target["harness"]).read_text(encoding="utf-8").splitlines()
    while lines and (lines[0].startswith("//") or not lines[0].strip()):
        lines.pop(0)
    return "\n".join(lines)


def wanted_classes(plan: dict, families: dict) -> dict[str, int]:
    """{格式.類別: 要產生幾個}"""
    return {f"{name}.{kind}": count for name, family in families.items()
            for kind, count in plan["counts"][family["risk"]].items()}


def seed_table(plan: dict, partitions: dict, families: dict) -> str:
    kinds = list(partitions)
    rows = ["| format | risk | " + " | ".join(kinds) + " |", "|---" * (len(kinds) + 2) + "|"]
    for name, family in families.items():
        counts = plan["counts"][family["risk"]]
        rows.append(f"| `{name}`: {family['about']} | {family['risk']} | "
                    + " | ".join(str(counts[kind]) for kind in kinds) + " |")
    return "\n".join(rows)


def fill(template: str, values: dict[str, str]) -> str:
    """一次換掉所有 {名稱}。harness 本身有大括號，所以不用 str.format。"""
    return re.sub(r"\{(\w+)\}", lambda match: values.get(match[1], match[0]), template)


def build_prompt(plan: dict, target_name: str, call: str) -> str:
    target = plan["targets"][target_name]
    values = {"project": target["project"], "harness": harness_source(target), "framing": target["framing"]}
    if call == "dictionary":
        families = {name: family for group in target["calls"].values() for name, family in group.items()}
        values["formats"] = "; ".join(family["about"] for family in families.values())
        return fill((PROMPTS / "dictionary.md").read_text(encoding="utf-8"), values)
    families = target["calls"][call]
    note = target.get("notes", {}).get(call)
    values |= {
        "framing": "\n\n".join(filter(None, (target["framing"], note))),
        "partitions": "\n".join(["| partition | meaning |", "|---|---|",
                                 *(f"| `{name}` | {text} |" for name, text in target["partitions"].items())]),
        "families": seed_table(plan, target["partitions"], families),
        "example": f"{next(iter(families))}.valid__{target['example']}", "variety": target["variety"],
    }
    return fill((PROMPTS / "seeds.md").read_text(encoding="utf-8"), values)


# ---------- 檢查回應 ----------

def code_block(text: str) -> str:
    blocks = re.findall(r"^```[^\n]*\n(.*?)^```\s*$", text, re.S | re.M)
    if len(blocks) != 1:
        raise Rejected(f"回應裡有 {len(blocks)} 個程式碼區塊，應該只有 1 個")
    return blocks[0]


def private_strings() -> list[str]:
    path = ROOT / "private.toml"
    return tomllib.loads(path.read_text(encoding="utf-8"))["forbidden"] if path.exists() else []


def in_container(*command: str, data: bytes) -> bytes:
    result = subprocess.run(["docker", "run", "-i", "--rm", "--network", "none", "--cpus", "2", IMAGE, *command],
                            input=data, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)} 執行失敗：{result.stderr.decode('utf-8', 'replace')[-500:]}")
    return result.stdout


def pack(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def frame(target: str, files: dict[str, bytes]) -> dict[str, bytes]:
    """cJSON 的 harness 要求 4 個旗標位元組和結尾 NUL。旗標輪流使用 16 種組合。"""
    if target != "cjson":
        return files
    return {name: f"{index % 16:04b}".encode() + data + b"\0"
            for index, (name, data) in enumerate(sorted(files.items()))}


def class_of(name: str) -> str:
    return name.partition("__")[0]


def usable(made: dict[str, bytes], wanted: dict[str, int]) -> tuple[dict[str, bytes], Counter]:
    """依檔名和大小挑出符合規則的種子。"""
    kept, dropped = {}, Counter()
    for name, data in made.items():
        if class_of(name) not in wanted or not re.fullmatch(r"[a-z0-9.]+__[a-z0-9][a-z0-9-]{0,80}", name):
            dropped["檔名不符"] += 1
        elif not data or len(data) > MAX_BYTES:
            dropped["空檔案或太大"] += 1
        else:
            kept[name] = data
    return kept, dropped


def check_seeds(plan: dict, target: str, call: str, program: str) -> tuple[dict[str, bytes], dict]:
    """執行產生器，檢查每個種子。回傳可用的種子和報告。"""
    wanted = wanted_classes(plan, plan["targets"][target]["calls"][call])
    try:
        made = sandbox.run(program)
    except (sandbox.ProgramFailed, subprocess.TimeoutExpired) as error:
        raise Rejected(f"產生器執行失敗：{error}") from None
    named, dropped = usable(made, wanted)
    # 不採用的檔案也要檢查，因為產生它們的程式會放進 repo
    unused = {f"unused-{index}": made[name] for index, name in enumerate(sorted(made.keys() - named.keys()))}
    named = frame(target, named)
    sanitizers = plan["targets"][target].get("sanitizers", ["asan"])
    results = json.loads(in_container("python3", "/opt/experiment/check_seeds.py", target, *sanitizers,
                                      data=pack(named | frame(target, unused))))
    if failed := [f"{name}（{row['status']}）" for name, row in results.items() if row["status"] != "ok"]:
        raise Withheld(f"{len(failed)} 個種子讓 {target} crash 或逾時：{'、'.join(failed)}")
    kept = {name: data for name, data in named.items() if results[name]["ms"] <= MAX_MS}
    if slow := len(named) - len(kept):
        dropped["執行太久"] = slow
    total = sum(wanted.values())
    counts = Counter(map(class_of, kept))
    report = {"wanted": total, "made": len(made), "kept": len(kept), "dropped": dict(dropped),
              "missing_classes": [kind for kind in wanted if not counts[kind]],
              "accepted_by_parser": sum(results[name]["accepted"] for name in kept)}
    if len(kept) < MIN_KEPT * total:
        raise Rejected(f"只有 {len(kept)} / {total} 個可用的種子：{json.dumps(report, ensure_ascii=False)}")
    rows = {name: {"class": class_of(name), "bytes": len(data), "ms": results[name]["ms"],
                   "accepted": results[name]["accepted"], "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in kept.items()}
    return kept, {**report, "seeds": rows}


def parse_dictionary(text: str) -> tuple[list[str], Counter]:
    """只留下 libFuzzer 讀得懂的 token。任何一行格式錯誤都會讓 libFuzzer 無法啟動。"""
    tokens, dropped = [], Counter()
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = TOKEN.fullmatch(line)
        if not match:
            dropped["格式錯誤"] += 1
            continue
        value = match[1]
        size = len(re.sub(r"\\x..|\\.", "?", value))
        if size > 64:
            dropped["超過 64 bytes"] += 1
        elif value in tokens:
            dropped["重複"] += 1
        else:
            tokens.append(value)
    return tokens, dropped


def check_dictionary(target: str, text: str) -> tuple[str, dict]:
    tokens, dropped = parse_dictionary(text)
    if len(tokens) < MIN_TOKENS:
        raise Rejected(f"只有 {len(tokens)} 個可用的 token")
    cleaned = "".join(f'"{value}"\n' for value in tokens)
    # 用真正的 fuzzer 載入一次，確認數量相同
    command = f"cat > /tmp/dict && /fuzz/{target}/asan/*_fuzzer -dict=/tmp/dict -runs=0 2>&1"
    loaded = re.search(rb"Dictionary: (\d+) entries", in_container("sh", "-c", command, data=cleaned.encode()))
    if not loaded or int(loaded[1]) != len(tokens):
        raise Rejected(f"libFuzzer 載入的 token 數不符：{loaded and loaded[1]}")
    return cleaned, {"tokens": len(tokens), "dropped": dict(dropped)}


# ---------- 執行 ----------

stop_all = threading.Event()


def save(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def dump(path: Path, data: dict) -> None:
    save(path, json.dumps(data, ensure_ascii=False, indent=1) + "\n")


def produce(plan: dict, target: str, group: int, call: str) -> tuple[Path, object, dict] | None:
    """取得一次呼叫的可用結果。已經有通過的回應就直接沿用，不再呼叫模型。"""
    folder, label = f"{target}/g{group:02d}", f"{target} g{group:02d} {call}"
    system = (PROMPTS / plan["targets"][target].get("system", "system.md")).read_text(encoding="utf-8")
    prompt = build_prompt(plan, target, call)
    for attempt in range(1, MAX_TRIES + 1):
        record = RUNS / folder / f"{call}-{attempt}.json"
        passed, held = record.with_suffix(".md"), PRIVATE / folder / f"{call}-{attempt}.md"
        if record.exists():
            reply = json.loads(record.read_text(encoding="utf-8"))
            if "rejected" in reply:
                continue
            text = (passed if passed.exists() else held).read_text(encoding="utf-8")
        else:
            if stop_all.is_set():
                return None
            reply = claude_cli.ask(system, prompt)
            text = reply.pop("text")
            if any(value.lower() in text.lower() for value in private_strings()):
                raise RuntimeError(f"{label}：回應含有個人資料，沒有存檔")
            reply |= {"prompt_sha256": hashlib.sha256((system + prompt).encode()).hexdigest(),
                      "date": time.strftime("%Y-%m-%d")}
            save(held, text)
            dump(record, reply)  # 先記下用量，檢查途中中斷也不會漏算
        try:
            if reply["turns"] != 1:
                raise Rejected("回應超過輸出上限，被切成兩次")  # 只拿得到最後一次的內容
            block = code_block(text)
            result, report = (check_dictionary(target, block) if call == "dictionary"
                              else check_seeds(plan, target, call, block))
        except Rejected as error:
            dump(record, {**reply, "rejected": str(error)})
            print(f"{label}：第 {attempt} 次退回，{error}", flush=True)
            continue
        except Withheld as error:
            dump(record, {**reply, "rejected": "種子需要人工確認"})
            raise RuntimeError(f"{label}：{error}。回應在 {held}，請先確認") from None
        if not passed.exists():
            held.replace(passed)
        dump(record, {**reply, **{key: value for key, value in report.items() if key != "seeds"}})
        print(f"{label}：通過，{json.dumps({k: v for k, v in report.items() if k != 'seeds'}, ensure_ascii=False)}",
              flush=True)
        return record, result, report
    raise RuntimeError(f"{label}：{MAX_TRIES} 次都不能用")


def produce_group(plan: dict, target: str, group: int, pool: ThreadPoolExecutor) -> list:
    calls = [*plan["targets"][target]["calls"], "dictionary"]
    return [(call, pool.submit(produce, plan, target, group, call)) for call in calls]


def assemble(target: str, group: int, parts: list[tuple[str, object, dict]]) -> None:
    """一組的所有呼叫都通過之後，才寫進 seeds/。"""
    folder = SEEDS / target / "llm" / f"g{group:02d}"
    (folder / "seeds").mkdir(parents=True, exist_ok=True)
    rows = []
    for call, result, report in parts:
        if call == "dictionary":
            (folder / "dict.txt").write_bytes(result.encode())
            continue
        for name, data in result.items():
            (folder / "seeds" / name).write_bytes(data)
            rows.append({"name": name, **report["seeds"][name]})
    with (folder / "manifest.csv").open("w", encoding="utf-8", newline="") as stream:
        table = csv.DictWriter(stream, ["name", "class", "bytes", "ms", "accepted", "sha256"], lineterminator="\n")
        table.writeheader()
        table.writerows(sorted(rows, key=lambda row: row["name"]))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--target", action="append", help="可以重複；省略就是全部")
    parser.add_argument("--groups", default="1-10")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--show-prompt", metavar="呼叫", help="只印出提示詞，不呼叫模型")
    args = parser.parse_args()
    plan = load_plan()
    targets = args.target or list(plan["targets"])
    if args.show_prompt:
        print(build_prompt(plan, targets[0], args.show_prompt))
        return 0
    first, _, last = args.groups.partition("-")
    failures = 0
    with ThreadPoolExecutor(args.jobs) as pool:
        waiting = {(target, group): produce_group(plan, target, group, pool)
                   for group in range(int(first), int(last or first) + 1) for target in targets
                   if not (SEEDS / target / "llm" / f"g{group:02d}" / "manifest.csv").exists()}
        for (target, group), jobs in waiting.items():
            parts = []
            for call, job in jobs:
                try:
                    if done := job.result():
                        parts.append((call, *done[1:]))
                except (claude_cli.CallFailed, RuntimeError) as error:
                    print(f"{target} g{group:02d} {call} 失敗：{error}", file=sys.stderr, flush=True)
                    failures += 1
                    if isinstance(error, claude_cli.CallFailed):
                        stop_all.set()  # 額度用完或連線中斷時，不再送出新的呼叫
            if len(parts) == len(jobs):
                assemble(target, group, parts)
                print(f"{target} g{group:02d} 完成", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
