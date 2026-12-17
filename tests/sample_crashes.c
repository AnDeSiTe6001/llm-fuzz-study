/* 產生 tests/logs/ 用的小程式：第一個位元組決定觸發哪一種錯誤。
 * 只放 Fuzzgoat 沒有的錯誤類型，讓分群規則的每個分支都有真實報告可測。
 * 重新擷取的方法見 tests/capture_logs.sh。
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void *volatile lost;

static int parse_list(int depth);

static int parse_value(int depth)
{
   return parse_list(depth + 1) + 1;
}

static int parse_list(int depth)
{
   return parse_value(depth + 1) + 1;
}

/* 名稱以 new 和 free 開頭：有些工具會依名稱丟掉這種 frame，我們的規則不可以。 */
static char *new_item(size_t size)
{
   return malloc(size);
}

static void free_item(char *item)
{
   free(item);
}

static void leak_item(void)
{
   lost = new_item(64);
   lost = NULL;
}

static void free_twice(void)
{
   char *item = new_item(8);
   free_item(item);
   free_item(item);
}

static void write_past_end(void)
{
   char *volatile item = new_item(8);
   item[8] = 1;
   free_item(item);
}

static void write_to(uintptr_t address)
{
   *(volatile int *) address = 1;
}

static void wait_forever(void)
{
   for (volatile int keep = 1; keep;)
      ;
}

static void grow_forever(void)
{
   for (;;)
   {
      lost = new_item(1 << 20);
      memset(lost, 1, 1 << 20);
   }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
   if (size == 0)
      return 0;

   switch (data[0])
   {
      case 'r': return parse_value(0) & 0;
      case 'l': leak_item(); break;
      case 'd': free_twice(); break;
      case 'o': write_past_end(); break;
      case 'w': write_to(0x123456789000); break;
      /* 不是合法的 x86-64 位址，所以 CPU 不會告訴系統真正出錯的位址。 */
      case 'W': write_to(0x4141414141414141); break;
      case 't': wait_forever(); break;
      case 'm': lost = new_item((size_t) 3 << 30); free_item(lost); break;
      case 'g': grow_forever(); break;
      case 'e': exit(3);
      case 'a': abort();
      case 'q': _exit(3);
   }
   return 0;
}
