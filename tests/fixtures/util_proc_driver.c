/* /proc 名字与 status 字段解析驱动（供 tests/test_util_proc.py 直编）
 *
 * 默认模式：直编 src/core/nsp_util.c，断言 nsp_proc_pid_name / nsp_proc_status_int
 * 的口径（整段十进制、1..INT_MAX、冒号后可跟空格/制表符、溢出判否）。
 *
 * -DUTIL_PROC_LEGACY：不链接 nsp_util.c，改用收敛前的旧口径（fast_pid 看首字符 +
 * atoi；status 行 strncmp 后直接 atoi），用来证明本套件对旧实现是判别性的。
 *
 * 输出：每个用例一行 `case <名> ok=<0|1> got=<n> want=<n>`；退出码 = 失败用例数。
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef UTIL_PROC_LEGACY
/* 旧口径：只认首字符，之后交给 atoi（12abc 会变成 12，超长数字串是 UB）。 */
static bool nsp_proc_pid_name(const char* name, int* out) {
    char first = name[0];
    if (!(first >= '1' && first <= '9')) return false;
    if (out) *out = atoi(name);
    return true;
}

/* 旧口径：行首匹配后直接 atoi，无数字行拿到 0 也算解析成功，溢出是 UB。 */
static bool nsp_proc_status_int(const char* line, const char* key, int* out) {
    const size_t klen = strlen(key);
    if (klen == 0 || strncmp(line, key, klen) != 0) return false;
    if (out) *out = atoi(line + klen);
    return true;
}
#else
#include "nsp_util.h"
#endif

static int g_fails = 0;

static void report(const char* name, bool got_ok, int got, bool want_ok, int want) {
    const bool ok = (got_ok == want_ok) && (!want_ok || got == want);
    if (!ok) g_fails++;
    printf("case %s ok=%d got=%d%s%d want=%d%s%d\n", name, ok ? 1 : 0,
           got_ok ? 1 : 0, ":", got, want_ok ? 1 : 0, ":", want);
}

static void check_name(const char* name, const char* input, bool want_ok, int want) {
    int got = -12345;
    const bool got_ok = nsp_proc_pid_name(input, &got);
    report(name, got_ok, got_ok ? got : 0, want_ok, want);
}

static void check_status(const char* name, const char* line, const char* key, bool want_ok, int want) {
    int got = -12345;
    const bool got_ok = nsp_proc_status_int(line, key, &got);
    report(name, got_ok, got_ok ? got : 0, want_ok, want);
}

int main(void) {
    check_name("C1_pid_plain", "123", true, 123);
    check_name("C2_pid_single_digit", "1", true, 1);
    /* 收敛前的 fast_pid 会把 /proc 里的 12abc 当成 pid 12（然后 open 失败、静默跳过）。 */
    check_name("C3_pid_trailing_junk", "12abc", false, 0);
    check_name("C4_pid_zero", "0", false, 0);
    check_name("C5_pid_empty", "", false, 0);
    check_name("C6_pid_overflow", "2147483648", false, 0);

    check_status("C7_ppid_tab", "PPid:\t123\t456\n", "PPid:", true, 123);
    /* 旧口径对 99999999999 直接 atoi（UB），结果当成功传给调用方。 */
    check_status("C8_status_overflow", "Tgid:\t99999999999\n", "Tgid:", false, 0);
    check_status("C9_status_not_at_bol", "XPPid:\t5\n", "PPid:", false, 0);
    check_status("C10_status_no_digits", "Uid:\n", "Uid:", false, 0);
    check_status("C11_uid_spaces", "Uid:   1000\t1000\t1000\t1000\n", "Uid:", true, 1000);
    check_status("C12_status_alpha", "Uid:abc\n", "Uid:", false, 0);

    /* 真 /proc 上验一遍：/proc/self/status 的 Tgid 必须等于自己的 pid。 */
    {
        FILE* fp = fopen("/proc/self/status", "r");
        int tgid = -1;
        bool found = false;
        if (fp) {
            char line[256];
            while (fgets(line, sizeof line, fp)) {
                if (nsp_proc_status_int(line, "Tgid:", &tgid)) {
                    found = true;
                    break;
                }
            }
            fclose(fp);
        }
        report("C13_self_tgid", found, found ? tgid : 0, true, (int)getpid());
    }

    printf("total_fails=%d\n", g_fails);
    return g_fails;
}
