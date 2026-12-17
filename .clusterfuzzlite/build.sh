#!/bin/bash -eu
# 用主實驗的建置腳本編出兩個 fuzzer，起始語料庫是 10 組 LLM 種子的聯集，字典也是。
repo=$SRC/llm-fuzz-study
cp "$repo/harness/libarchive_fuzzer.cc" "$SRC/"

# pack <目標> <fuzzer>：檔名加上組別，避免各組的同名種子互相覆蓋
pack() {
  local staging="$WORK/$1-seeds" group seed
  mkdir -p "$staging"
  for group in "$repo/seeds/$1/llm"/g*; do
    for seed in "$group"/seeds/*; do
      cp "$seed" "$staging/$(basename "$group")-$(basename "$seed")"
    done
  done
  (cd "$staging" && zip -q -r "$OUT/$2_seed_corpus.zip" .)
  sort -u "$repo/seeds/$1/llm"/g*/dict.txt > "$OUT/$2.dict"
}

# 兩個腳本都用 $WORK/build，分開放才不會互相影響
(export WORK=$WORK/cjson && mkdir -p "$WORK" && bash -eu "$repo/docker/build_cjson.sh")
(export WORK=$WORK/libarchive && mkdir -p "$WORK" && bash -eu "$repo/docker/build_libarchive.sh")
pack cjson cjson_read_fuzzer
pack libarchive libarchive_fuzzer
