#!/bin/bash -eu
# libconfuse 不在 OSS-Fuzz，沒有現成的建置腳本。照它的說明用 autotools 建置，只編譯函式庫本身。
cd "$SRC/libconfuse"
./configure --disable-nls --disable-shared --disable-examples
make -j8 -C src libconfuse.la

$CC $CFLAGS -Isrc -c "$SRC/libconfuse_fuzzer.c" -o fuzzer.o
$CXX $CXXFLAGS fuzzer.o -o "$OUT/libconfuse_fuzzer" $LIB_FUZZING_ENGINE src/.libs/libconfuse.a
