/* 檢查種子能否通過 libconfuse 的 parser，選項和 harness 的 STRICT 相同。
 * 每個檔案印一行「ok 檔名」或「bad 檔名」。 */
#include "libconfuse_fuzzer.c"

int main(int argc, char **argv)
{
    static uint8_t data[1 << 20];

    for (int i = 1; i < argc; i++) {
        FILE *file = fopen(argv[i], "rb");
        size_t size = file ? fread(data, 1, sizeof(data), file) : 0;

        if (file)
            fclose(file);
        printf("%s %s\n", file && parse(data, size, STRICT) ? "ok" : "bad", argv[i]);
    }
    return 0;
}
