/* 路径前缀判定驱动（供 tests/test_util_path.py 直编）
 *
 * 默认模式：直编 src/core/nsp_util.c，断言 nsp_path_under_or_eq 的口径——
 * 前缀命中必须落在路径分隔符边界上，prefix="/" 覆盖一切，空串/NULL 一律判否。
 *
 * -DUTIL_PATH_LEGACY：不链接 nsp_util.c，改用收敛前的旧口径（log_monitor 的
 * 「只比 strlen 前缀」写法），用来证明本套件对旧实现是判别性的：那条路径把
 * /x/Documents2 也当成 /x/Documents 之下的条目。
 *
 * 输出：每个用例一行 `case <名> ok=<0|1> got=<0|1> want=<0|1>`；退出码 = 失败用例数。
 */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#ifdef UTIL_PATH_LEGACY
/* 旧口径（log_monitor 的 should_ignore_io）：只比 strlen 前缀，不看边界。 */
static bool nsp_path_under_or_eq(const char* path, const char* prefix) {
    if (!path || !prefix) return false;
    return strncmp(path, prefix, strlen(prefix)) == 0;
}
#else
#include "nsp_util.h"
#endif

static int g_fails = 0;

static void check(const char* name, const char* path, const char* prefix, bool want) {
    const bool got = nsp_path_under_or_eq(path, prefix);
    const bool ok = (got == want);
    if (!ok) g_fails++;
    printf("case %s ok=%d got=%d want=%d\n", name, ok ? 1 : 0, got ? 1 : 0, want ? 1 : 0);
}

int main(void) {
    /* 命中 */
    check("P1_child", "/x/Documents/a.txt", "/x/Documents", true);
    check("P2_equal", "/x/Documents", "/x/Documents", true);
    check("P3_root_prefix", "/anything/at/all", "/", true);
    check("P4_root_path_root_prefix", "/", "/", true);
    check("P5_deep_child", "/a/b/c/d", "/a/b", true);
    check("P6_trailing_slash_path", "/a/b/", "/a/b", true);
    /* 不命中：兄弟前缀必须靠边界挡住（旧口径全在这里出错） */
    check("P7_sibling_prefix", "/x/Documents2", "/x/Documents", false);
    check("P8_sibling_prefix_child", "/x/Documents2/a", "/x/Documents", false);
    check("P9_short_prefix_near_miss", "/ab", "/a", false);
    /* 不命中：路径比前缀短、或前缀不是祖先 */
    check("P10_shorter_path", "/a", "/a/b", false);
    check("P11_unrelated", "/sdcard", "/storage", false);
    /* 边界情形：空串与 NULL 一律判否（旧口径把空前缀当「匹配一切」） */
    check("P12_empty_prefix", "/a/b", "", false);
    check("P13_empty_path", "", "/a", false);
    check("P14_null_path", NULL, "/a", false);
    check("P15_null_prefix", "/a", NULL, false);
    /* 前缀带尾斜杠不做归一：归一化是调用方的事（统一走 common 层与 config 侧），
       本函数只按字节比前缀再验边界。 */
    check("P16_prefix_trailing_slash", "/a/b", "/a/", false);

    printf("fails=%d\n", g_fails);
    return g_fails;
}
