#!/bin/bash
# 用同一份 Fuzzgoat 原始碼建出一組 fuzzer，彼此只差在關掉哪個 bug，
# 讓 triage/label.py 用「關掉誰之後第一份報告會變」判定每個 crash 的真正原因。
#
# 用法：docker/build_fuzzgoat.sh <Fuzzgoat 原始碼資料夾> <輸出資料夾>
# 必須在固定版本的 base-builder 映像檔裡執行。
#
# 輸出：<輸出資料夾>/<建置名稱>/fuzzgoat_fuzzer
#   all_on        全部的 bug 都在（和上游相同）
#   no_<bug>      只關掉一個 bug
#   no_planted    關掉四個植入的 bug，留下 json-parser 原有的兩個
#   ubsan_all_on  全部的 bug 都在，改用 UBSan
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "用法：$0 <Fuzzgoat 原始碼資料夾> <輸出資料夾>" >&2
  exit 2
fi
: "${SANITIZER_FLAGS_undefined:?請在 base-builder 映像檔裡執行}"

repo=$(cd "$(dirname "$0")/.." && pwd)
upstream=$(cd "$1" && pwd)
mkdir -p "$2"
output=$(cd "$2" && pwd)

planted=(USE_AFTER_FREE OBJECT_OVER_READ INVALID_FREE NULL_READ)
bugs=("${planted[@]}" ESCAPE_OVER_READ LITERAL_OVER_READ)

source="$output/src"
mkdir -p "$source"
python3 "$repo/docker/patch_fuzzgoat.py" "$upstream/fuzzgoat.c" "$source/fuzzgoat.c"
cp "$upstream/fuzzgoat.h" "$upstream/LICENSE" "$source/"

# build <建置名稱> <sanitizer 旗標> [要關掉的 bug]...
build() {
  local name=$1 sanitizer=$2 bug
  shift 2
  local switches=()
  for bug in "${bugs[@]}"; do
    if [[ " $* " == *" $bug "* ]]; then
      switches+=("-DBUG_$bug=0")
    else
      switches+=("-DBUG_$bug=1")
    fi
  done

  mkdir -p "$output/$name"
  # -O0：開最佳化後 clang 會把讀取空指標當成不可能發生而刪掉，NULL_READ 就測不到了。
  # -ffile-prefix-map：讓報告裡的路徑固定，不隨資料夾的掛載位置改變。
  # $sanitizer 不加引號，因為裡面有多個旗標。
  # shellcheck disable=SC2086
  clang -O0 -g -fno-omit-frame-pointer -fsanitize=fuzzer $sanitizer "${switches[@]}" \
    "-ffile-prefix-map=$source=/src/fuzzgoat" \
    "-ffile-prefix-map=$repo/harness=/src/harness" \
    -I"$source" "$repo/harness/fuzzgoat_fuzzer.c" "$source/fuzzgoat.c" -lm \
    -o "$output/$name/fuzzgoat_fuzzer"
  echo "完成：$name"
}

build all_on -fsanitize=address
for bug in "${bugs[@]}"; do
  build "no_${bug,,}" -fsanitize=address "$bug"
done
build no_planted -fsanitize=address "${planted[@]}"

# 沿用映像檔（OSS-Fuzz）的 UBSan 清單。-fsanitize=undefined 會多出 pointer-overflow，
# 每個 JSON 物件都會先停在第 529 行的空指標位移，蓋掉後面的 bug。
build ubsan_all_on "$SANITIZER_FLAGS_undefined"
