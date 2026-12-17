"""計算 cJSON 與 libarchive 各模組的大小與複雜度，供 Test Strategy 的風險評估使用。

用法（兩個資料夾都必須是 risk_data.json 的 targets 所寫的 commit）：
    python collect_complexity.py --cjson DIR --libarchive DIR --out complexity.json
    python collect_complexity.py --cjson DIR --libarchive DIR --check risk_data.json

計數規則：直接數原始碼文字，不做前置處理。
- code_lines：去掉註解後仍有內容的行數，前置處理指令也算。
- functions：函式定義的個數；同一檔案中 #if 與 #else 各寫一份的同名函式只算一個。
- decision_points：if、for、while、case、&&、||、?: 的出現次數，用來代替 cyclomatic complexity。
  #if 與 #elif 的條件不算；#define 的內容只在定義處算一次。
- #if 的每個分支都算，所以在 Linux 上不會編譯的程式碼（例如 Windows 專用）也在內。
"""

import argparse
import json
import re
import sys
from pathlib import Path

COMMENT_OR_LITERAL = re.compile(
    r"""/\*.*?\*/ | //(?:\\\n|[^\n])* | "(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*'""",
    re.DOTALL | re.VERBOSE,
)
DIRECTIVE = re.compile(r"\s*#\s*(\w*)")
DECISION = re.compile(r"\b(?:if|for|while|case)\b|&&|\|\||\?")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")

# 可到達但不屬於下列各組的函式，會自動歸到 entry_dispatch_memory。
CJSON_GROUPS = {
    "string_parsing": {"parse_string", "parse_hex4", "utf16_literal_to_utf8"},
    "number_parsing": {"parse_number", "get_decimal_point"},
    "array_object_parsing": {"parse_array", "parse_object"},
    "printing": {
        "cJSON_Print", "cJSON_PrintUnformatted", "cJSON_PrintBuffered", "print", "print_value",
        "print_number", "print_string", "print_string_ptr", "print_array", "print_object",
        "ensure", "update_offset", "compare_double",
    },
    "minify": {"cJSON_Minify", "minify_string", "skip_oneline_comment", "skip_multiline_comment"},
}

# harness 只呼叫 *_all 與 empty、raw、gnutar，走不到這三個檔案。
LIBARCHIVE_NOT_REACHED = {
    "archive_read_support_format_by_code.c",
    "archive_read_support_filter_by_code.c",
    "archive_read_support_filter_none.c",
}

# 取自 OSS-Fuzz 覆蓋率報告：除了 format 與 filter 之外，harness 實際執行到的所有檔案。
LIBARCHIVE_SHARED = {
    "shared_read_core": [
        "archive_read.c", "archive_read_open_memory.c", "archive_read_set_options.c",
        "archive_read_add_passphrase.c", "archive_options.c", "archive_virtual.c",
        "archive_check_magic.c", "archive_util.c",
    ],
    "shared_entry": [
        "archive_entry.c", "archive_entry_sparse.c", "archive_entry_xattr.c",
        "archive_entry_link_resolver.c",
    ],
    "shared_acl": ["archive_acl.c"],
    "shared_string": ["archive_string.c", "archive_string_sprintf.c"],
    "shared_ppmd": ["archive_ppmd7.c", "archive_ppmd8.c"],
    "shared_crypto": [
        "archive_cryptor.c", "archive_hmac.c", "archive_digest.c", "archive_blake2_impl.h",
        "archive_blake2s_ref.c", "archive_blake2sp_ref.c",
    ],
    "shared_helpers": [
        "archive_endian.h", "archive_integer.h", "archive_rb.c", "archive_pack_dev.c",
        "archive_time.c", "archive_crc32.c", "xxhash.c", "archive_cmdline.c",
        "filter_fork_posix.c",
    ],
}

METRICS = ("code_lines", "functions", "decision_points")


def blank_out(match):
    """註解換成空白、字串內容換成底線；換行都保留，行號才不會跑掉。"""
    text = match.group(0)
    if text[0] == "/":
        return re.sub(r"[^\n]", " ", text)
    return text[0] + re.sub(r"[^\n]", "_", text[1:-1]) + text[-1]


def read_lines(path):
    """回傳每一行的 (內容, 前置處理指令)；一般程式碼的指令是 None。"""
    text = COMMENT_OR_LITERAL.sub(blank_out, path.read_text(encoding="utf-8", errors="replace"))
    lines = []
    directive = None
    for line in text.split("\n"):
        if directive is None:
            match = DIRECTIVE.match(line)
            directive = match.group(1) if match else None
        lines.append((line, directive))
        if directive is not None:
            # 續行不能再當成一次新的 #if，所以除了 #define 之外都改成空字串。
            continued = line.rstrip().endswith("\\")
            directive = (directive if directive == "define" else "") if continued else None
    return lines


def function_name(header):
    """由大括號前的文字取得函式名稱；結構定義或初始值則回傳 None。"""
    previous = None
    while previous != header:
        previous = header
        header = re.sub(r"\([^()]*\)", "\0", header)
    if "=" in header:
        return None
    # 取最後一組括號前的名稱，才能跳過 CJSON_PUBLIC(型別) 這種巨集。
    match = re.search(r"([A-Za-z_]\w*)\s*\0[^\0]*$", header)
    return match.group(1) if match else None


def find_functions(lines):
    """找出所有函式定義，回傳 [(名稱, 第一行, 最後一行)]，行號從 0 開始。"""
    functions = []
    depth_at_if = []
    depth = 0
    header, header_line = "", 0
    current = None
    for number, (line, directive) in enumerate(lines):
        # 各個 #if 分支可能各有一個左大括號，換分支時要回到 #if 之前的深度。
        if directive in ("if", "ifdef", "ifndef"):
            depth_at_if.append(depth)
        elif directive in ("elif", "else"):
            depth = depth_at_if[-1]
        elif directive == "endif":
            depth_at_if.pop()
        if directive is not None:
            continue
        for char in line + "\n":
            if char == "{":
                if depth == 0:
                    if re.fullmatch(r'\s*extern\s+"_+"\s*', header):
                        header = ""
                        continue
                    name = function_name(header)
                    current = (name, header_line) if name else None
                depth += 1
            elif char == "}":
                depth = max(depth - 1, 0)
                if depth == 0:
                    if current:
                        functions.append((*current, number))
                    current = None
                    header = ""
            elif depth == 0:
                if char == ";":
                    header = ""
                elif header or not char.isspace():
                    if not header:
                        header_line = number
                    header += char
    return functions


def count(lines):
    """數出一段程式碼的行數與分支點。"""
    return {
        "code_lines": sum(1 for line, _ in lines if line.strip()),
        "decision_points": sum(
            len(DECISION.findall(line)) for line, directive in lines
            if directive in (None, "define")
        ),
    }


def measure_file(path):
    """計算整個檔案的三個數字。"""
    lines = read_lines(path)
    names = {name for name, _, _ in find_functions(lines)}
    return {**count(lines), "functions": len(names)}


def measure_functions(path):
    """回傳 {函式名稱: 數字}，另附函式用到的識別字以便追蹤呼叫關係。"""
    lines = read_lines(path)
    result = {}
    for name, first, last in find_functions(lines):
        body = lines[first:last + 1]
        entry = result.setdefault(name, {"code_lines": 0, "decision_points": 0, "uses": set()})
        for key, value in count(body).items():
            entry[key] += value
        entry["uses"].update(IDENTIFIER.findall("\n".join(line for line, _ in body)))
    return result


def reachable_functions(start, functions):
    """從 start 的識別字出發，反覆加入被用到的函式名稱。"""
    reached = set()
    pending = start & functions.keys()
    while pending:
        name = pending.pop()
        reached.add(name)
        pending |= (functions[name]["uses"] & functions.keys()) - reached
    return reached


def cjson_modules(root):
    """cJSON 以函式分組；可到達的範圍由 harness 的呼叫關係算出。"""
    functions = measure_functions(root / "cJSON.c")
    harness = "\n".join(line for line, _ in read_lines(root / "fuzzing" / "cjson_read_fuzzer.c"))
    reached = reachable_functions(set(IDENTIFIER.findall(harness)), functions)
    grouped = set().union(*CJSON_GROUPS.values())
    if not grouped <= reached:
        raise SystemExit(f"這些函式不存在或 harness 到不了：{sorted(grouped - reached)}")

    groups = {
        **CJSON_GROUPS,
        "entry_dispatch_memory": reached - grouped,
        "tree_api": functions.keys() - reached,
    }
    modules = []
    for name, members in groups.items():
        modules.append({
            "module": name,
            "reachable": name != "tree_api",
            "files": ["cJSON.c"],
            "function_names": sorted(members, key=str.lower),
            "code_lines": sum(functions[m]["code_lines"] for m in members),
            "functions": len(members),
            "decision_points": sum(functions[m]["decision_points"] for m in members),
        })
    modules.append({
        "module": "utils", "reachable": False, "files": ["cJSON_Utils.c"],
        **measure_file(root / "cJSON_Utils.c"),
    })
    return modules


def libarchive_modules(root):
    """libarchive 每個 format 與 filter 檔案一個模組，共用程式碼依用途分組。"""
    source = root / "libarchive"
    groups = {}
    for kind in ("format", "filter"):
        for path in sorted(source.glob(f"archive_read_support_{kind}_*.c")):
            if path.name not in LIBARCHIVE_NOT_REACHED:
                groups[path.stem.removeprefix("archive_read_support_")] = [path.name]
    groups.update(LIBARCHIVE_SHARED)

    modules = []
    for name, files in groups.items():
        per_file = {file: measure_file(source / file) for file in files}
        module = {"module": name, "reachable": True, "files": files}
        for metric in METRICS:
            module[metric] = sum(numbers[metric] for numbers in per_file.values())
        if len(files) > 1:
            module["per_file"] = per_file
        modules.append(module)
    return modules


def differences(expected, actual):
    """比對 complexity 與 summary 兩處紀錄的三個數字，回傳不一致的說明。"""
    problems = []
    for section in ("complexity", "summary"):
        for target, modules in actual.items():
            recorded = {m["module"]: m for m in expected[section][target]}
            if recorded.keys() != {m["module"] for m in modules}:
                problems.append(f"{section}/{target}: 模組清單不同")
                continue
            for module in modules:
                name = module["module"]
                for metric in METRICS:
                    old, new = recorded[name][metric], module[metric]
                    if old != new:
                        problems.append(f"{section}/{target}/{name} {metric}: 紀錄 {old}，重算 {new}")
    return problems


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="計算各模組的大小與複雜度")
    parser.add_argument("--cjson", type=Path, required=True, help="cJSON 原始碼資料夾")
    parser.add_argument("--libarchive", type=Path, required=True, help="libarchive 原始碼資料夾")
    parser.add_argument("--out", type=Path, help="把結果寫成 JSON")
    parser.add_argument("--check", type=Path, help="重算後與 risk_data.json 比對，不同就以 1 結束")
    args = parser.parse_args()

    result = {"cjson": cjson_modules(args.cjson), "libarchive": libarchive_modules(args.libarchive)}

    if args.check:
        problems = differences(json.loads(args.check.read_text(encoding="utf-8")), result)
        print("\n".join(problems) if problems else "與 risk_data.json 相同")
        return 1 if problems else 0
    if args.out:
        text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        args.out.write_text(text, encoding="utf-8", newline="\n")
    for target, modules in result.items():
        print(f"\n{target:<26}{'lines':>7}{'funcs':>7}{'decisions':>11}")
        for m in modules:
            mark = "" if m["reachable"] else "  (not reached)"
            print(f"  {m['module']:<24}{m['code_lines']:>7}{m['functions']:>7}"
                  f"{m['decision_points']:>11}{mark}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
