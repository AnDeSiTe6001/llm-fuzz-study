#!/bin/bash -eu
# 改寫自 cJSON 的 fuzzing/ossfuzz.sh。
# 和原版的差別：不打包上游的種子和 json.dict，避免專家資料混進 C0 和 C1。
mkdir -p "$WORK/build"
cd "$WORK/build"
cmake -DBUILD_SHARED_LIBS=OFF -DENABLE_CJSON_TEST=OFF "$SRC/cjson"
make -j8

$CXX $CXXFLAGS "$SRC/cjson/fuzzing/cjson_read_fuzzer.c" -I"$WORK/build" \
    -o "$OUT/cjson_read_fuzzer" \
    $LIB_FUZZING_ENGINE "$WORK/build/libcjson.a"
