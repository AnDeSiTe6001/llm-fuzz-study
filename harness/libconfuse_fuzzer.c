// libconfuse 的 fuzz harness：把輸入當成設定檔解析，成功就再印出來。
//
// 選項表涵蓋所有型別、清單和區段，解析器的每個狀態才走得到。
// 不註冊 include()，因為它會開啟輸入指定的任何檔案。
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "confuse.h"

static const cfg_flag_t STRICT = CFGF_COMMENTS | CFGF_JSON_LISTS;
static const cfg_flag_t LENIENT = CFGF_IGNORE_UNKNOWN | CFGF_NOCASE | CFGF_NO_MULTILINE;

static int on_call(cfg_t *cfg, cfg_opt_t *opt, int argc, const char **argv)
{
    (void)cfg, (void)opt, (void)argc, (void)argv;
    return 0;
}

static int on_pointer(cfg_t *cfg, cfg_opt_t *opt, const char *value, void *result)
{
    (void)cfg, (void)opt;
    *(void **)result = strdup(value);
    return 0;
}

// 組出錯誤訊息但不印，AddressSanitizer 才會檢查訊息裡的字串
static void on_error(cfg_t *cfg, const char *format, va_list arguments)
{
    char message[512];

    (void)cfg;
    vsnprintf(message, sizeof(message), format, arguments);
}

static int parse(const uint8_t *data, size_t size, cfg_flag_t flags)
{
    static FILE *output;
    cfg_opt_t route[] = {
        CFG_STR("path", "/", CFGF_NONE),
        CFG_INT16_LIST("codes", "{200, 404}", CFGF_NONE),
        CFG_END()
    };
    cfg_opt_t server[] = {
        CFG_STR("host", "localhost", CFGF_NONE),
        CFG_UINT16("port", 80, CFGF_NONE),
        CFG_SEC("route", route, CFGF_MULTI),
        CFG_END()
    };
    cfg_opt_t any[] = { CFG_END() };
    cfg_opt_t options[] = {
        CFG_INT("number", 0, CFGF_NONE),
        CFG_INT8("small", 0, CFGF_NONE),
        CFG_INT32("i32", 0, CFGF_NONE),
        CFG_INT64("i64", 0, CFGF_NONE),
        CFG_UINT8("u8", 0, CFGF_NONE),
        CFG_UINT32("u32", 0, CFGF_NONE),
        CFG_UINT64("large", 0, CFGF_NONE),
        CFG_FLOAT("ratio", 0.5, CFGF_NONE),
        CFG_BOOL("enabled", cfg_false, CFGF_NONE),
        CFG_STR("name", "", CFGF_NONE),
        CFG_OCTETS("key", "01:02", CFGF_NONE),
        CFG_INT_LIST("numbers", "{1, 2}", CFGF_NONE),
        CFG_STR_LIST("names", "{a, b}", CFGF_NONE),
        CFG_OCTETS_LIST("keys", NULL, CFGF_NONE),
        CFG_PTR_CB("pointer", NULL, CFGF_NONE, on_pointer, free),
        CFG_STR("older", "", CFGF_DEPRECATED),
        CFG_STR("old", "", CFGF_DEPRECATED | CFGF_DROP),
        CFG_SEC("server", server, CFGF_MULTI | CFGF_TITLE),
        CFG_SEC("single", server, CFGF_NONE),
        CFG_SEC("vars", any, CFGF_KEYSTRVAL),
        CFG_RAWSEC("raw", CFGF_MULTI | CFGF_TITLE | CFGF_NO_TITLE_DUPES),
        CFG_RAWSEC("blob", CFGF_NONE),
        CFG_FUNC("call", on_call),
        CFG_END()
    };
    FILE *input = fmemopen((void *)data, size, "r");
    cfg_t *cfg = cfg_init(options, flags);
    int accepted;

    if (!output)
        output = fopen("/dev/null", "w");
    if (!input || !cfg || !output)
        abort();
    cfg_set_error_function(cfg, on_error);
    accepted = cfg_parse_fp(cfg, input) == CFG_SUCCESS;
    if (accepted)
        cfg_print(cfg, output);
    cfg_free(cfg);
    fclose(input);
    return accepted;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    parse(data, size, STRICT);
    parse(data, size, LENIENT);
    return 0;
}
