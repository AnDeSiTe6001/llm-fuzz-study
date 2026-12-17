/* 檢查種子能否通過 cJSON 的 parser。
 * 輸入格式和 cjson_read_fuzzer 相同：4 個旗標位元組、JSON 文字、結尾 NUL。
 * 每個檔案印一行「ok 檔名」或「bad 檔名」。 */
#include <stdio.h>
#include <stdlib.h>
#include "cJSON.h"

static int parses(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *data;
    long size;
    cJSON *json = NULL;

    if (f == NULL) return 0;
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    rewind(f);
    data = malloc((size_t)size + 1);
    if (data != NULL && size > 4 && fread(data, 1, (size_t)size, f) == (size_t)size) {
        data[size] = '\0';
        json = cJSON_ParseWithOpts(data + 4, NULL, data[1] == '1');
    }
    fclose(f);
    free(data);
    if (json == NULL) return 0;
    cJSON_Delete(json);
    return 1;
}

int main(int argc, char **argv)
{
    int i;
    for (i = 1; i < argc; i++) printf("%s %s\n", parses(argv[i]) ? "ok" : "bad", argv[i]);
    return 0;
}
