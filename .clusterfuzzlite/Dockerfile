# ClusterFuzzLite 的建置環境。v1 是官方搭配它的執行環境固定的版本，
# 所以和主實驗的 docker/Dockerfile 用不同的基底映像檔。原始碼的版本相同，tests/test_config.py 會檢查。
FROM gcr.io/oss-fuzz-base/base-builder:v1
RUN apt-get update && apt-get install -y --no-install-recommends make pkg-config zip \
        libbz2-dev liblzo2-dev liblzma-dev liblz4-dev zlib1g-dev libssl-dev libacl1-dev libattr1-dev
ARG CJSON_COMMIT=6d9f2443ab071f86e5d9b43025a40929ec41c46c
ARG LIBARCHIVE_COMMIT=aeee79dcd1d305f3f2c3164fcdc0c4d8674ec0f0
ARG LIBXML2_COMMIT=7560679d44c2bfc98d28b51e8434aeb668e17992
RUN fetch() { git init -q "$SRC/$1" && cd "$SRC/$1" && git fetch -q --depth 1 "$2" "$3" && git checkout -q FETCH_HEAD; } \
    && fetch cjson https://github.com/DaveGamble/cJSON.git "$CJSON_COMMIT" \
    && fetch libarchive https://github.com/libarchive/libarchive.git "$LIBARCHIVE_COMMIT" \
    && fetch libxml2 https://gitlab.gnome.org/GNOME/libxml2.git "$LIBXML2_COMMIT"
# 這個映像檔的 automake 太舊，不能用 libxml2 的 autogen.sh，所以改用 CMake
RUN cmake -S "$SRC/libxml2" -B /tmp/libxml2 -DBUILD_SHARED_LIBS=OFF -DLIBXML2_WITH_DEBUG=OFF \
        -DLIBXML2_WITH_PROGRAMS=OFF -DLIBXML2_WITH_TESTS=OFF \
    && cmake --build /tmp/libxml2 -j4 --target install \
    && mkdir /deps && cp /usr/local/lib/libxml2.a /deps/
COPY . $SRC/llm-fuzz-study
COPY .clusterfuzzlite/build.sh $SRC/
WORKDIR $SRC/llm-fuzz-study
