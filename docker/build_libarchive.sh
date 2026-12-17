#!/bin/bash -eu
# Copyright 2016 Google Inc.
# SPDX-License-Identifier: Apache-2.0
#
# 改寫自 google/oss-fuzz 的 projects/libarchive/build.sh。
# 和原版的差別：不打包專家種子語料庫，避免混進 C0 和 C1；拿掉 MSan 和 fuzz-introspector 的設定。
mkdir -p "$WORK/build"
cd "$WORK/build"
cmake -DDONT_FAIL_ON_CRC_ERROR=ON -DENABLE_WERROR=OFF "$SRC/libarchive"
make -j8 archive_static

$CXX $CXXFLAGS -I"$SRC/libarchive/libarchive" \
    "$SRC/libarchive_fuzzer.cc" -o "$OUT/libarchive_fuzzer" \
    $LIB_FUZZING_ENGINE ./libarchive/libarchive.a \
    -Wl,-Bstatic -llzo2 -Wl,-Bdynamic -lcrypto -lacl -llzma -llz4 -lbz2 -lz /deps/libxml2.a
