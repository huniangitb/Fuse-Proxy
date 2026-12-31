/* /proc 名字与 status 字段解析驱动（供 tests/test_util_proc.py 直编）
 *
 * 默认模式：直编 src/core/nsp_util.c，断言 nsp_proc_pid_name / nsp_proc_status_int
 * 的口径（整段十进制、1..INT_MAX、冒号后可跟空格/制表符、溢出判否）。
 *
 * -DUTIL_PROC_LEGACY：不链接 nsp_util.c，改用收敛前的旧口径（fast_pid 看首字符 +
 * atoi；status 行 strncmp 后直接 atoi），用来证明本套件对旧实现是判别性的。
 *
 * 同时覆盖 nsp_app_rules_dir_uid（App-rules 目录名 → uid）：垃圾名判否、上界
 * 取 MAX_REASONABLE_UID-1、前导零按十进制。
 *
 * 输出：每个用例一行 `case <名> ok=<0|1> got=<n> want=<n>`；退出码 = 失败用例数。
 */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "nsp_constants.h"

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

/* 旧口径（rule_server 的应用列表）：App-rules 判 0，其余后缀一律 atoi——
   App-rules-abc / App-rules- 变 uid 0、App-rules-10x 变 uid 10，且没有上界。
   （用户列表那条旧路是 strtol + 上界 100000，本驱动只复刻更坏的一条。） */
static bool nsp_app_rules_dir_uid(const char* name, int* uid) {
    if (strcmp(name, NSP_APP_RULES_DIRNAME) == 0) {
        if (uid) *uid = 0;
        return true;
    }
    const size_t plen = sizeof(NSP_APP_RULES_DIRNAME "-") - 1;
    if (strncmp(name, NSP_APP_RULES_DIRNAME "-", plen) != 0) return false;
    if (uid) *uid = atoi(name + plen);
    return true;
}

/* 旧口径（log_ctl.c / rule_server.c 各写一份）：strrchr 找最后一个 ')' 后交给
   无校验的 sscanf/atoi——PPid 不是数字时拿到 0 也算成功。 */
static int nsp_proc_ppid(int pid) {
    char path[64];
    char buf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE* fp = fopen(path, "r");
    if (!fp) return -1;
    int ppid = -1;
    if (fgets(buf, sizeof buf, fp)) {
        char* rp = strrchr(buf, ')');
        int field = 0;
        if (rp && sscanf(rp + 1, " %*c %d", &field) == 1) ppid = field;
    }
    fclose(fp);
    return ppid;
}

/* 旧口径：fopen + trim + strcmp（旧调用点都传字面量，故这里保留 NULL 判空，
   否则对照模式会直接段错误而不是报错）。 */
static bool nsp_proc_comm_is(int pid, const char* name) {
    if (!name) return false;
    char path[64];
    char buf[64];
    snprintf(path, sizeof path, "/proc/%d/comm", pid);
    FILE* fp = fopen(path, "r");
    if (!fp) return false;
    bool match = false;
    if (fgets(buf, sizeof buf, fp)) {
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = '\0';
        match = (strcmp(buf, name) == 0);
    }
    fclose(fp);
    return match;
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

static void check_rules_dir(const char* name, const char* input, bool want_ok, int want) {
    int got = -12345;
    const bool got_ok = nsp_app_rules_dir_uid(input, &got);
    report(name, got_ok, got_ok ? got : 0, want_ok, want);
}

static void check_ppid(const char* name, int pid, bool want_ok, int want) {
    const int got = nsp_proc_ppid(pid);
    const bool got_ok = got >= 0;
    report(name, got_ok, got_ok ? got : 0, want_ok, want);
}

static void check_comm(const char* name, int pid, const char* want_name, bool want) {
    const bool got = nsp_proc_comm_is(pid, want_name);
    report(name, got, got ? 1 : 0, want, 1);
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

    /* App-rules 目录名 → uid：垃圾名必须判否（旧 atoi 口径全当 uid 0/10）。 */
    check_rules_dir("C14_rules_zero", "App-rules", true, 0);
    check_rules_dir("C15_rules_uid10", "App-rules-10", true, 10);
    check_rules_dir("C16_rules_empty_suffix", "App-rules-", false, 0);
    check_rules_dir("C17_rules_alpha", "App-rules-abc", false, 0);
    check_rules_dir("C18_rules_trailing_junk", "App-rules-10x", false, 0);
    check_rules_dir("C19_rules_over_bound", "App-rules-5000", false, 0);
    check_rules_dir("C20_rules_bound_edge", "App-rules-999", true, 999);
    check_rules_dir("C21_rules_leading_zero", "App-rules-007", true, 7);
    check_rules_dir("C22_rules_lowercase", "app-rules-10", false, 0);
    check_rules_dir("C23_rules_not_family", "App-rulesx", false, 0);


    /* /proc/<pid>/stat 的 PPid：公共实现要求字段真的是数字且后面紧跟空白/换行，
       读不到或解析不出返回 -1。 */
    check_ppid("P1_ppid_self", (int)getpid(), true, (int)getppid());
    check_ppid("P2_ppid_init", 1, true, 0);
    check_ppid("P3_ppid_missing", 999999, false, 0);
    check_ppid("P4_ppid_zero", 0, false, 0);
    check_ppid("P5_ppid_negative", -5, false, 0);

    /* /proc/<pid>/comm：内核任务名，pid 被回收后必然对不上。自身 comm 用
       prctl 改名后比对，避免依赖可执行文件名（超过 15 字符会被截断）。 */
    if (prctl(PR_SET_NAME, "utilprobe", 0, 0, 0) == 0) {
        check_comm("M1_comm_self_named", (int)getpid(), "utilprobe", true);
        check_comm("M2_comm_self_wrong", (int)getpid(), "utilprobe2", false);
    } else {
        report("M1_comm_self_named", false, 0, true, 1);
        report("M2_comm_self_wrong", false, 0, false, 0);
    }
    check_comm("M3_comm_missing_pid", 999999, "injector", false);
    check_comm("M4_comm_null_name", (int)getpid(), NULL, false);

    printf("total_fails=%d\n", g_fails);
    return g_fails;
}
