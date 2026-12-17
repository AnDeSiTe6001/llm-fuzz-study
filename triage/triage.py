#!/usr/bin/env python3
"""把 crash 檔分群：每個檔案各跑一次目標程式，解析 sanitizer 報告，算出分群鍵。

分群鍵 bucket：「目標|錯誤類型|讀或寫|函式1|函式2|函式3」的 SHA-1 前 12 碼。
              只算原始碼在目標資料夾底下的函式。回報 unique crash 數時用它。
細分鍵 fine：  bucket 再加上最上面那個函式的「檔案:行號」，用來挑選要人工檢查的檔案。
只有同一種建置的分群鍵可以互相比較：換最佳化等級會少掉函式，沒有 ASan 時錯誤類型也會不同。

用法：
  python3 triage/triage.py --target fuzzgoat --source-root /src/fuzzgoat \\
      [--output result.json] [--logs 報告資料夾] <fuzzer 執行檔> <crash 檔或資料夾>...

要在裝有 llvm-symbolizer 的環境執行，目標要用 -g 或 -gline-tables-only 編譯。
"""

import argparse
import hashlib
import json
import os
import posixpath
import re
import signal
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

KEY_FUNCTIONS = 3
NULL_PAGE_END = 0x1000  # 低於這個位址算空指標，和 ClusterFuzz 的界線相同
# 停在哪裡純屬偶然，堆疊不能代表原因，所以分群鍵只有目標和錯誤類型。
STACKLESS_ERRORS = ("timeout", "out-of-memory")

# 加在呼叫端設定的後面；同一個選項以後面的為準。
SANITIZER_OPTIONS = {
    # handle_abort=0：abort 一律由 libFuzzer 回報。base-runner 映像檔會改由 ASan 回報，名稱不同。
    "ASAN_OPTIONS": "symbolize=1:symbolize_inline_frames=1:handle_abort=0",
    # 無號整數溢位在 C 是合法行為，不關掉的話 halt_on_error 會停在那裡。
    "UBSAN_OPTIONS": "symbolize=1:print_stacktrace=1:halt_on_error=1:report_error_type=1"
    ":silence_unsigned_overflow=1",
}

HEADER = re.compile(
    r"^==\d+== ?ERROR: (?P<tool>\w+): (?P<message>.*)$|^\S+:\d+:\d+: runtime error: ",
    re.MULTILINE,
)
SUMMARY = re.compile(r"^SUMMARY: \w+: (.+)$", re.MULTILINE)
ACCESS = re.compile(r"^(READ|WRITE) of size|caused by a (READ|WRITE) memory access", re.MULTILINE)
FRAME = re.compile(
    r"^ +#\d+ 0x[0-9a-f]+"
    r"(?: in (?P<function>.+?) (?P<file>[^\s()]+?)(?::(?P<line>\d+))?(?::\d+)?$|.*$)",
    re.MULTILINE,
)


@dataclass(frozen=True)
class Frame:
    """堆疊裡的一層；沒有原始碼資訊時三個欄位都是 None。"""

    function: str | None
    file: str | None
    line: str | None


@dataclass(frozen=True)
class Report:
    """一次執行的第一份錯誤報告。"""

    error: str
    access: str = ""  # READ、WRITE，或空字串（不適用或無從得知）
    frames: tuple[Frame, ...] = ()


@dataclass(frozen=True)
class Target:
    """一個要分群的 fuzz 目標。"""

    name: str
    binary: Path
    source_roots: tuple[str, ...]  # 除錯資訊裡的目標原始碼資料夾
    timeout: int = 10  # 秒；和 rss_limit_mb 一樣沿用主實驗的設定
    rss_limit_mb: int = 1536


def parse_report(text: str) -> Report | None:
    """解析執行紀錄裡的第一份報告；沒有報告時回傳 None。"""
    header = HEADER.search(text)
    if header is None:
        return None
    report = text[header.start() :]
    message = header["message"] or ""

    if header["tool"] == "LeakSanitizer":
        error = "leak"
        # 標題自成一段，配置記憶體的堆疊在下一段。
        report = report.partition("\n\n")[2]
    else:
        summary = SUMMARY.search(report)
        error = _error_name(header["tool"], message, summary[1] if summary else None)

    # 第一個空行之後是「在哪裡釋放」「在哪裡配置」等其他堆疊。
    section = report.split("\n\n", 1)[0]
    # 位址不合法時 CPU 不會說是讀還是寫，ASan 卻一律印 READ，所以當作不知道。
    access = None if message.startswith("SEGV on unknown address (pc") else ACCESS.search(section)
    access_name = (access[1] or access[2]) if access else ""
    frames = tuple(Frame(m["function"], m["file"], m["line"]) for m in FRAME.finditer(section))
    return Report(error, access_name, frames)


def _error_name(tool: str | None, message: str, summary: str | None) -> str:
    if tool == "libFuzzer":
        # 標題就是固定的名稱，有時多了細節：timeout after 10 seconds、out-of-memory (used: ...)。
        # 不等 SUMMARY，因為沒有 ASan 時堆積可能已經損壞，libFuzzer 印完標題就會當掉。
        return re.split(r" after | \(", message)[0].replace(" ", "-")
    if summary is None:
        return "truncated-report"
    # 其他工具的標題寫法不固定（bad-free 寫成 attempting free on ...），SUMMARY 才有固定名稱。
    name = summary.split()[0]
    if name == "SEGV":
        address = re.match(r"SEGV on unknown address 0x([0-9a-f]+)", message)
        is_null = address is not None and int(address[1], 16) < NULL_PAGE_END
        return "SEGV-null" if is_null else "SEGV-wild"
    return name


def classify(
    report: Report | None, target_name: str, harness: str, source_roots: tuple[str, ...]
) -> dict:
    """由報告算出分群結果；report 為 None 代表沒有 crash，分群鍵也是 None。"""
    if report is None:
        return {
            "error": "no-crash",
            "access": "",
            "functions": [],
            "location": None,
            "key": None,
            "bucket": None,
            "fine": None,
        }

    functions, location = _key_functions(report, source_roots)
    key_functions = functions
    if not functions and report.error not in STACKLESS_ERRORS:
        key_functions = [harness]
    # 同一個野指標 bug 有時帶著合法位址、有時沒有，把讀寫放進鍵會拆成兩群。
    key_access = "" if report.error == "SEGV-wild" else report.access
    padding = [""] * (KEY_FUNCTIONS - len(key_functions))
    key = "|".join([target_name, report.error, key_access, *key_functions, *padding])
    bucket = hashlib.sha1(key.encode()).hexdigest()[:12]
    return {
        "error": report.error,
        "access": report.access,
        "functions": functions,
        "location": location,
        "key": key,
        "bucket": bucket,
        "fine": f"{bucket}@{location}" if location else bucket,
    }


def _key_functions(report: Report, source_roots: tuple[str, ...]) -> tuple[list[str], str | None]:
    """回傳（進入分群鍵的函式，最上面那個函式的檔案:行號）。"""
    if report.error in STACKLESS_ERRORS:
        return [], None

    names, locations = [], []
    for frame in report.frames:
        path = _path_in_source(frame.file, source_roots)
        if path is not None:
            names.append(_clean_name(frame.function))
            # 開最佳化時，編譯器合併過的程式碼會沒有行號。
            locations.append(f"{path}:{frame.line}" if frame.line else path)

    if report.error == "stack-overflow":
        # 互相遞迴時，最後停在哪個函式每次都不同，所以改用排序後的遞迴函式。
        recursive = sorted(name for name, count in Counter(names).items() if count > 1)
        if recursive:
            return recursive[:KEY_FUNCTIONS], None

    return _collapse_cycles(names)[:KEY_FUNCTIONS], locations[0] if locations else None


def _path_in_source(file: str | None, source_roots: tuple[str, ...]) -> str | None:
    """檔案在目標原始碼底下時回傳相對路徑，否則回傳 None。"""
    if file is None:
        return None
    file = posixpath.normpath(file)
    for root in source_roots:
        prefix = posixpath.normpath(root) + "/"
        if file.startswith(prefix):
            return file.removeprefix(prefix)
    return None


def _clean_name(name: str) -> str:
    """去掉 C++ 參數和編譯器加的後綴，例如 parse.part.0 → parse。"""
    name = name.replace("(anonymous namespace)", "anonymous")
    return re.sub(r"\(.*|\.(part|cold|isra|constprop|llvm)\b.*", "", name)


def _collapse_cycles(names: list[str]) -> list[str]:
    """遞迴的每一圈只留一次，讓分群鍵不受遞迴深度影響：a b a b c → a b c。"""
    result: list[str] = []
    for name in names:
        result.append(name)
        for size in range(1, len(result) // 2 + 1):
            if result[-size:] == result[-2 * size : -size]:
                del result[-size:]
                break
    return result


def run_command(
    command: list, seconds: float, extra_asan: str = "", extra_ubsan: str = ""
) -> tuple[int | None, str]:
    """執行指令，回傳（結束碼，stderr）。超過時限會連同子行程一起終止，結束碼為 None。"""
    _disable_core_dumps()
    env = dict(os.environ)
    extra = {"ASAN_OPTIONS": extra_asan, "UBSAN_OPTIONS": extra_ubsan}
    for name, options in SANITIZER_OPTIONS.items():
        env[name] = ":".join(filter(None, [env.get(name), options, extra[name]]))

    process = subprocess.Popen(
        [str(part) for part in command],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
        start_new_session=True,
        restore_signals=False,  # 繼續忽略 SIGPIPE，和主實驗相同（見 experiment/run_slot.py）
    )
    try:
        stderr = process.communicate(timeout=seconds)[1]
        code = process.returncode
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        stderr = process.communicate()[1]
        code = None
    return code, stderr.decode(errors="replace")


def _disable_core_dumps() -> None:
    """WSL 會把 core dump 存到 Windows 的暫存資料夾，一個約 45 MB。

    core_pattern 是管線時，核心會忽略上限 0，只有 1 才真的關掉（ASan 也是這樣做）。
    """
    import resource  # Linux 才有；解析報告的函式和單元測試在 Windows 也要能用

    if resource.getrlimit(resource.RLIMIT_CORE)[1] != 0:  # 硬上限已經是 0 就不能再調高
        resource.setrlimit(resource.RLIMIT_CORE, (1, 1))


def reproduce(target: Target, crash_file: Path) -> tuple[Report | None, str]:
    """用目標程式執行一個檔案一次，回傳（第一份報告，完整紀錄）。"""
    path = crash_file.resolve()
    command = [
        target.binary,
        "-seed=1",  # 執行單一檔案用不到亂數，固定它只是讓每次的紀錄相同
        f"-timeout={target.timeout}",
        f"-rss_limit_mb={target.rss_limit_mb}",
        path,
    ]
    # libFuzzer 自己會回報逾時；外層的時限只用在它卡到連報告都寫不出來的時候。
    code, log = run_command(command, 2 * target.timeout + 30)
    report = parse_report(log)
    if report is not None:
        return report, log
    if code is None:
        return Report("timeout"), log
    if f"Running: {path}" not in log:
        raise RuntimeError(f"{target.binary} 沒有執行到 {path}：\n{log[-2000:]}")
    if code == 0:
        return None, log
    how = f"exit-{code}" if code > 0 else f"signal-{-code}"
    return Report(f"no-report-{how}"), log


def triage_file(target: Target, crash_file: Path) -> tuple[dict, str]:
    """執行一個檔案並分群，回傳（分群結果，完整紀錄）。"""
    report, log = reproduce(target, crash_file)
    return classify(report, target.name, target.binary.name, target.source_roots), log


def list_files(inputs: list[Path]) -> list[Path]:
    """展開資料夾，並確認每個輸入都存在。"""
    files = []
    for item in inputs:
        if item.is_dir():
            files += sorted(path for path in item.iterdir() if path.is_file())
        elif item.is_file():
            files.append(item)
        else:
            sys.exit(f"錯誤：找不到 {item}")
    return files


def summarize(results: list[dict]) -> list[dict]:
    """每個 bucket 一筆，檔案數多的在前。"""
    crashes = [result for result in results if result["bucket"]]
    return [
        {
            "bucket": bucket,
            "key": next(r["key"] for r in crashes if r["bucket"] == bucket),
            "files": count,
            "fine": dict(Counter(r["fine"] for r in crashes if r["bucket"] == bucket)),
        }
        for bucket, count in Counter(r["bucket"] for r in crashes).most_common()
    ]


def add_target_arguments(parser: argparse.ArgumentParser) -> None:
    """triage.py 和 minimize.py 共用的參數。"""
    parser.add_argument("binary", type=Path, help="libFuzzer 執行檔")
    parser.add_argument("--target", required=True, help="目標名稱，會寫進分群鍵")
    parser.add_argument(
        "--source-root",
        action="append",
        required=True,
        help="除錯資訊裡的目標原始碼資料夾，可以給多個",
    )
    parser.add_argument("--timeout", type=int, default=Target.timeout, help="每個檔案的秒數上限")
    parser.add_argument("--rss-limit-mb", type=int, default=Target.rss_limit_mb)


def target_from(args: argparse.Namespace) -> Target:
    return Target(
        name=args.target,
        binary=args.binary.resolve(),
        source_roots=tuple(args.source_root),
        timeout=args.timeout,
        rss_limit_mb=args.rss_limit_mb,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="把 crash 檔依 sanitizer 報告分群")
    add_target_arguments(parser)
    parser.add_argument("inputs", nargs="+", type=Path, help="crash 檔或資料夾")
    parser.add_argument("--jobs", type=int, default=1, help="同時執行幾個")
    parser.add_argument("--logs", type=Path, help="把每個檔案的完整紀錄存到這個資料夾")
    parser.add_argument("--output", type=Path, help="JSON 輸出檔，預設印到 stdout")
    args = parser.parse_args()

    target = target_from(args)
    files = list_files(args.inputs)
    with ThreadPoolExecutor(args.jobs) as pool:
        outcomes = list(pool.map(lambda path: triage_file(target, path), files))

    if args.logs:
        args.logs.mkdir(parents=True, exist_ok=True)
        for path, (_, log) in zip(files, outcomes, strict=True):
            (args.logs / f"{path.name}.txt").write_text(log, encoding="utf-8")

    results = [
        {"file": str(path), **result} for path, (result, _) in zip(files, outcomes, strict=True)
    ]
    unplaced = [
        r["file"]
        for r in results
        if not r["functions"]
        and r["error"] not in STACKLESS_ERRORS
        and not r["error"].startswith(("no-crash", "no-report"))
    ]
    if unplaced:
        print(
            f"警告：{len(unplaced)} 個 crash 的堆疊沒有任何函式在 {args.source_root} 底下，"
            f"只能用 harness 名稱分群，例如 {unplaced[0]}。\n"
            "請確認 --source-root 正確、有 llvm-symbolizer，而且目標有除錯資訊。",
            file=sys.stderr,
        )

    document = {"target": target.name, "buckets": summarize(results), "files": results}
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
