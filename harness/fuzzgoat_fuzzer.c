/* Fuzzgoat 的 libFuzzer harness。
 *
 * 不用上游的 main.c：它把沒有結尾 NUL 的緩衝區交給 printf("%s")，
 * 幾乎任何輸入都會先在那裡越界讀取，輪不到 parser。
 */
#include <stddef.h>
#include <stdint.h>

#include "fuzzgoat.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
   json_value *value = json_parse((const json_char *) data, size);

   /* 四個植入的 bug 有三個在釋放的路徑上，少了這一行就永遠不會執行到。 */
   json_value_free(value);

   return 0;
}
