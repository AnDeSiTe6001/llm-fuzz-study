#!/bin/bash
# 重新擷取 tests/logs/ 裡的真實 sanitizer 報告。換編譯器版本或改 sample_crashes.c 時才需要。
#
# 用法：tests/capture_logs.sh <docker/build_fuzzgoat.sh 的輸出資料夾>
# 必須在固定版本的 base-builder 映像檔裡執行。
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "用法：$0 <Fuzzgoat 建置資料夾>" >&2
  exit 2
fi

repo=$(cd "$(dirname "$0")/.." && pwd)
builds=$(cd "$1" && pwd)
logs="$repo/tests/logs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/asan" "$work/ubsan" "$work/sample"

# capture <目標名稱> <原始碼資料夾> <執行檔> <輸入資料夾>：紀錄檔名就是輸入檔名
capture() {
  python3 "$repo/triage/triage.py" --target "$1" --source-root "$2" --timeout 2 \
    --rss-limit-mb 1024 --logs "$logs" --output /dev/null "$3" "$4"
}

printf %s '[]' > "$work/asan/use_after_free"
printf %s '{"":0}' > "$work/asan/heap_overflow_read"
printf %s '{"aaaaaaaaaaaaaaaaaaaaaaa":0}' > "$work/asan/segv_wild_read"
printf %s '""' > "$work/asan/bad_free"
printf %s '"A"' > "$work/asan/segv_null"
printf %s 'tru' > "$work/asan/over_read_true"
printf %s '"\u123' > "$work/asan/over_read_escape"
printf %s '1' > "$work/asan/no_crash"
capture fuzzgoat /src/fuzzgoat "$builds/all_on/fuzzgoat_fuzzer" "$work/asan"

printf %s '99999999999999999999' > "$work/ubsan/ubsan_integer_overflow"
printf %s '"A"' > "$work/ubsan/ubsan_null"
printf %s '""' > "$work/ubsan/ubsan_build_abort"
capture fuzzgoat /src/fuzzgoat "$builds/ubsan_all_on/fuzzgoat_fuzzer" "$work/ubsan"

clang -O0 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address \
  "-ffile-prefix-map=$repo/tests=/src/sample" \
  "$repo/tests/sample_crashes.c" -o "$work/sample_fuzzer"
printf r > "$work/sample/stack_overflow"
printf l > "$work/sample/leak"
printf d > "$work/sample/double_free"
printf o > "$work/sample/heap_overflow_write"
printf w > "$work/sample/segv_wild_write"
printf W > "$work/sample/segv_no_address"
printf t > "$work/sample/timeout"
printf m > "$work/sample/oom_single_malloc"
printf g > "$work/sample/oom_rss"
printf e > "$work/sample/exit"
printf a > "$work/sample/abort"
printf q > "$work/sample/silent_exit"
capture sample /src/sample "$work/sample_fuzzer" "$work/sample"

ls "$logs"
