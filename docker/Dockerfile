# syntax=docker/dockerfile:1
# 所有目標的建置與執行環境。基底映像檔和原始碼都固定版本，版本清單在 targets.toml。
ARG BUILDER=gcr.io/oss-fuzz-base/base-builder@sha256:c9e3165c493e0b43fafd90a46597f518b9f3c62834337e2ba77419c4531c553b
ARG RUNNER=gcr.io/oss-fuzz-base/base-runner@sha256:9c50281e5b9224698d29247ac4ba6eeb49c52e6919f935b5fc381c8b188ae6b4
# 和 OSS-Fuzz 的 UBSan 設定差兩點：拿掉無號整數溢位，它在 C 是合法行為；遇到錯誤也繼續執行，
# 重播整個語料庫時才看得到後面的錯誤
ARG UBSAN=-fsanitize=array-bounds,bool,builtin,enum,function,integer-divide-by-zero,null,object-size,return,returns-nonnull-attribute,shift,signed-integer-overflow,unreachable,vla-bound,vptr

FROM ${BUILDER} AS builder
# OSS-Fuzz 的 compile 會先用 sysctl 降低 ASLR 的隨機位元數，docker build 沒有這個權限。
# 這一版 clang 的 ASan 在預設值下就能執行，所以換成空指令。
RUN printf '#!/bin/sh\nexit 0\n' > /usr/local/sbin/sysctl && chmod +x /usr/local/sbin/sysctl
# compile 需要這兩個變數，平常由 OSS-Fuzz 的 helper.py 提供
ENV FUZZING_LANGUAGE=c++ ARCHITECTURE=x86_64


# ==================== cJSON ====================
FROM builder AS cjson-src
ARG CJSON_COMMIT=6d9f2443ab071f86e5d9b43025a40929ec41c46c
RUN git init -q "$SRC/cjson" && cd "$SRC/cjson" \
    && git fetch -q --depth 1 https://github.com/DaveGamble/cJSON.git "$CJSON_COMMIT" \
    && git checkout -q FETCH_HEAD
COPY docker/build_cjson.sh $SRC/build.sh

FROM cjson-src AS cjson-asan
RUN SANITIZER=address compile

FROM cjson-src AS cjson-ubsan
ARG UBSAN
RUN SANITIZER=undefined SANITIZER_FLAGS="$UBSAN" compile

# compile 會把整個 /src 複製過來，裡面有 AFL++ 附的專家字典；只留目標的原始碼
FROM cjson-src AS cjson-coverage
RUN SANITIZER=coverage compile && rm -rf "$OUT/usr" "$OUT/work" \
    && find "$OUT/src" -mindepth 1 -maxdepth 1 ! -name cjson -exec rm -rf {} +
# 上游的原始碼裡也有專家的種子和字典。覆蓋率工具只需要 .c 和 .h
RUN find "$OUT/src" -type f ! -name '*.[ch]' -delete

# 沒有 sanitizer、也沒有 fuzzing 專用行為的一般建置，用來判斷種子是否合法
FROM cjson-src AS cjson-plain
COPY harness/cjson_check.c $SRC/
RUN mkdir -p /plain && clang -O1 -I"$SRC/cjson" "$SRC/cjson_check.c" "$SRC/cjson/cJSON.c" -lm -o /plain/cjson_check


# ==================== libarchive ====================
FROM builder AS libarchive-deps
ARG LIBXML2_COMMIT=7560679d44c2bfc98d28b51e8434aeb668e17992
# 不裝 lrzip、lzop、zstd：libarchive 找得到這些程式時會另外開程序呼叫它們
RUN apt-get update && apt-get install -y --no-install-recommends \
        make autoconf automake libtool pkg-config \
        libbz2-dev liblzo2-dev liblzma-dev liblz4-dev zlib1g-dev \
        libssl-dev libacl1-dev libattr1-dev
RUN git init -q "$SRC/libxml2" && cd "$SRC/libxml2" \
    && git fetch -q --depth 1 https://gitlab.gnome.org/GNOME/libxml2.git "$LIBXML2_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && ./autogen.sh --without-debug --without-ftp --without-http --without-legacy --without-python --enable-static \
    && make -j8 && make install \
    && mkdir /deps && cp .libs/libxml2.a /deps/

FROM libarchive-deps AS libarchive-src
ARG LIBARCHIVE_COMMIT=aeee79dcd1d305f3f2c3164fcdc0c4d8674ec0f0
RUN git init -q "$SRC/libarchive" && cd "$SRC/libarchive" \
    && git fetch -q --depth 1 https://github.com/libarchive/libarchive.git "$LIBARCHIVE_COMMIT" \
    && git checkout -q FETCH_HEAD
COPY docker/build_libarchive.sh $SRC/build.sh
COPY harness/libarchive_fuzzer.cc $SRC/

FROM libarchive-src AS libarchive-asan
RUN SANITIZER=address compile

FROM libarchive-src AS libarchive-ubsan
ARG UBSAN
RUN SANITIZER=undefined SANITIZER_FLAGS="$UBSAN" compile

FROM libarchive-src AS libarchive-coverage
RUN SANITIZER=coverage compile && rm -rf "$OUT/usr" "$OUT/work" \
    && find "$OUT/src" -mindepth 1 -maxdepth 1 ! -name libarchive -exec rm -rf {} +
RUN find "$OUT/src" -type f ! -name '*.[ch]' -delete

# 一般建置的 bsdtar：會檢查 checksum，能解開才算合法的封存檔
FROM libarchive-src AS libarchive-plain
RUN unset CFLAGS CXXFLAGS && mkdir -p /plain/lib "$WORK/plain" && cd "$WORK/plain" \
    && cmake -DCMAKE_BUILD_TYPE=Release -DENABLE_WERROR=OFF -DENABLE_TEST=OFF \
        -DENABLE_CPIO=OFF -DENABLE_CAT=OFF -DENABLE_UNZIP=OFF -DENABLE_TAR_SHARED=OFF \
        -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON "-DCMAKE_INSTALL_RPATH=\$ORIGIN/lib" "$SRC/libarchive" \
    && make -j8 bsdtar && cp bin/bsdtar /plain/ \
    && LD_LIBRARY_PATH=/usr/local/lib ldd /plain/bsdtar | awk '$3 ~ /lzo2|xml2/ {print $3}' | xargs -I{} cp -L {} /plain/lib/


# ==================== libconfuse（Stage C）====================
FROM builder AS libconfuse-src
ARG LIBCONFUSE_COMMIT=f89933071847facbefff5f1768adc7ef736f2e38
RUN apt-get update && apt-get install -y --no-install-recommends \
        make autoconf automake libtool gettext autopoint flex
RUN git init -q "$SRC/libconfuse" && cd "$SRC/libconfuse" \
    && git fetch -q --depth 1 https://github.com/libconfuse/libconfuse.git "$LIBCONFUSE_COMMIT" \
    && git checkout -q FETCH_HEAD && ./autogen.sh
COPY docker/build_libconfuse.sh $SRC/build.sh
COPY harness/libconfuse_fuzzer.c harness/libconfuse_check.c $SRC/

FROM libconfuse-src AS libconfuse-asan
RUN SANITIZER=address compile

FROM libconfuse-src AS libconfuse-ubsan
ARG UBSAN
RUN SANITIZER=undefined SANITIZER_FLAGS="$UBSAN" compile

FROM libconfuse-src AS libconfuse-coverage
RUN SANITIZER=coverage compile && rm -rf "$OUT/usr" "$OUT/work" \
    && find "$OUT/src" -mindepth 1 -maxdepth 1 ! -name libconfuse -exec rm -rf {} +
RUN find "$OUT/src" -type f ! -name '*.[chl]' -delete

FROM libconfuse-src AS libconfuse-plain
RUN unset CFLAGS CXXFLAGS && cd "$SRC/libconfuse" \
    && ./configure --disable-nls --disable-shared --disable-examples && make -j8 -C src libconfuse.la \
    && mkdir /plain && clang -O1 -Isrc "$SRC/libconfuse_check.c" src/.libs/libconfuse.a -o /plain/libconfuse_check


# ==================== Fuzzgoat（Stage A）====================
# 同一份原始碼建出 9 個版本，彼此只差在關掉哪個 bug，用來取得每個 crash 的正確答案
FROM builder AS fuzzgoat
ARG FUZZGOAT_COMMIT=4a75a74f239514ffdaec499f00f642fdaf897931
RUN git init -q "$SRC/upstream" && cd "$SRC/upstream" \
    && git fetch -q --depth 1 https://github.com/fuzzstati0n/fuzzgoat.git "$FUZZGOAT_COMMIT" \
    && git checkout -q FETCH_HEAD
COPY docker/build_fuzzgoat.sh docker/patch_fuzzgoat.py /build/docker/
COPY harness/fuzzgoat_fuzzer.c /build/harness/
RUN bash /build/docker/build_fuzzgoat.sh "$SRC/upstream" /fuzzgoat && ln -s all_on /fuzzgoat/asan


# ==================== 執行環境 ====================
FROM ${RUNNER} AS run
COPY --from=cjson-asan /out /fuzz/cjson/asan
COPY --from=cjson-coverage /out /fuzz/cjson/coverage
COPY --from=cjson-plain /plain /fuzz/cjson/plain
COPY --from=libarchive-asan /out /fuzz/libarchive/asan
COPY --from=libarchive-coverage /out /fuzz/libarchive/coverage
COPY --from=libarchive-plain /plain /fuzz/libarchive/plain
COPY --from=libconfuse-asan /out /fuzz/libconfuse/asan
COPY --from=libconfuse-coverage /out /fuzz/libconfuse/coverage
COPY --from=libconfuse-plain /plain /fuzz/libconfuse/plain
COPY --from=fuzzgoat /fuzzgoat /fuzz/fuzzgoat
COPY experiment/ /opt/experiment/
COPY triage/ /opt/triage/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /tmp

# UBSan 只用來事後重播語料庫，不放進主映像檔
FROM run AS run-ubsan
COPY --from=cjson-ubsan /out /fuzz/cjson/ubsan
COPY --from=libarchive-ubsan /out /fuzz/libarchive/ubsan
COPY --from=libconfuse-ubsan /out /fuzz/libconfuse/ubsan

# AFL++ 只用來確認 Stage A 的分類流程不依賴 libFuzzer，也不放進主映像檔
FROM fuzzgoat AS fuzzgoat-afl
RUN mkdir /afl && cp "$SRC/aflplusplus/afl-fuzz" /afl/ \
    && AFL_QUIET=1 "$SRC/aflplusplus/afl-clang-fast" -O0 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address \
        -DBUG_USE_AFTER_FREE=1 -DBUG_OBJECT_OVER_READ=1 -DBUG_INVALID_FREE=1 -DBUG_NULL_READ=1 \
        -DBUG_ESCAPE_OVER_READ=1 -DBUG_LITERAL_OVER_READ=1 \
        -I/fuzzgoat/src /build/harness/fuzzgoat_fuzzer.c /fuzzgoat/src/fuzzgoat.c -lm -o /afl/fuzzgoat_fuzzer

FROM run AS run-afl
COPY --from=fuzzgoat-afl /afl /fuzz/fuzzgoat/afl
