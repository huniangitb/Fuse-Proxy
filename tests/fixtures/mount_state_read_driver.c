/*
 * tests/fixtures/mount_state_read_driver.c
 *
 * 挂载状态读取（src/injector/mount_manager.c 的 read_mount_state）的「未知 vs
 * 没有挂载」判据驱动。
 *
 * 做法：把实际源码 mount_manager.c 整体 #include 进本 TU（同 TU 内 static 的
 * read_mount_state 直接可调），把它依赖的外部事实源（探测原语、配置、进程表、
 * 挂载原语）全部换成最小桩；读取内容由 read_file_dynamic 桩按用例喂合成
 * mountinfo。判定逻辑、字段解析、快路径回退全走真实实现。
 *
 * 覆盖：
 *   A. 读取失败 → read_mount_state 返回 false = **结论未知**；对照组 B 证明「读到
 *      了、但目标没挂」是 true + target_is_mounted=false —— 两者必须可区分，
 *      因为把「不知道」当成「没挂载」会让调用方在活着的视图上再挂一层。
 *   C. 目标排在第 5000 行（远超旧上限 4096 的规模）：整文件读取无上限，末行的
 *      目标照样被看见。
 *   D. 读取一律按不设上限（max_size=0）发起：任何固定上限都会在条目多的命名空间
 *      里把目标行截掉。
 *
 * 判别性：把 read_file_dynamic 的 max_size 换成固定上限，C 在超过该上限时失败；
 * 把读取失败当成「没有挂载」（返回 true 且标志清零）会让 A 失败。
 *
 * 退出码：全部通过 0，任一失败 1。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "common.h"
#include "config_parser.h"
#include "fast_pid.h"
#include "fast_search.h"
#include "inject_target.h"
#include "injector.h"
#include "mount_manager.h"
#include "nsp_log.h"
#include "ns_utils.h"
#include "sys_pkg.h"

/* ══════════════ 可控事实源 ══════════════ */

static char g_mountinfo[4u << 20];
static size_t g_mountinfo_len;
static bool g_read_fails;
static int g_mountinfo_open_count; /* 公共扫描器确实按路径 fopen 了 mountinfo */
static int g_probe_rc = -1; /* 默认让快路径「探测不了」，强制走整文件扫描 */

static void mi_reset(void) {
    g_mountinfo_len = 0;
    g_mountinfo[0] = '\0';
    g_read_fails = false;
    g_mountinfo_open_count = 0;
}

static void mi_add_ids(int id, int parent, const char* dev, const char* mount_point,
                       const char* fstype, const char* source) {
    char line[512];
    int n = snprintf(line, sizeof line, "%d %d %s / %s rw,nosuid shared:9 - %s %s rw\n", id,
                     parent, dev, mount_point, fstype, source);
    if (n <= 0 || g_mountinfo_len + (size_t)n >= sizeof g_mountinfo) return;
    memcpy(g_mountinfo + g_mountinfo_len, line, (size_t)n);
    g_mountinfo_len += (size_t)n;
    g_mountinfo[g_mountinfo_len] = '\0';
}

static void mi_add_fs(const char* dev, const char* mount_point, const char* fstype,
                       const char* source) {
    /* 兄弟挂载各有自己的 mount id，父挂载同一；批量喂表时不能复用同一个 id */
    static int next_id = 600;
    mi_add_ids(next_id++, 599, dev, mount_point, fstype, source);
}
static void mi_add(const char* dev, const char* mount_point) {
    mi_add_fs(dev, mount_point, "fuse", "fuse_daemon");
}

/* ══════════════ 实际源码 ══════════════ */

/* 默认编仓库里的实现；MOUNT_MANAGER_SRC=<旧副本绝对路径> 时编旧副本，
   用来证明新增契约在旧实现上必红（判别性）。 */
#ifndef MOUNT_MANAGER_SRC
#define MOUNT_MANAGER_SRC "mount_manager.c"
#endif
#include MOUNT_MANAGER_SRC

/* ══════════════ 外部依赖的最小桩 ══════════════ */

/* 旧源码复验用：HEAD 之前的实现从这条缝读 mountinfo。新实现不再调用它，保留
   是为了 MOUNT_MANAGER_SRC=<旧副本> 时仍能链接，从而证明新契约在旧实现上必红。 */
char* read_file_dynamic(const char* path, size_t* out_size, size_t max_size) {
    (void)path;
    (void)max_size;
    if (g_read_fails) {
        errno = EACCES;
        return nullptr;
    }
    char* copy = malloc(g_mountinfo_len + 1);
    if (!copy) return nullptr;
    memcpy(copy, g_mountinfo, g_mountinfo_len);
    copy[g_mountinfo_len] = '\0';
    if (out_size) *out_size = g_mountinfo_len;
    return copy;
}

/* 读取缝：公共扫描器自己 fopen("/proc/<pid>/mountinfo")，这里用 --wrap=fopen 把
   那一次打开换成合成内容——解析、预筛、超长行处理全走真实实现，只有「文件里
   有什么」可控。read_file_dynamic 已不再是这条路径的读取实现。 */
FILE* __real_fopen(const char* path, const char* mode);
FILE* __wrap_fopen(const char* path, const char* mode) {
    if (path && strstr(path, "mountinfo")) {
        g_mountinfo_open_count++;
        if (g_read_fails) {
            errno = EACCES;
            return nullptr;
        }
        return fmemopen(g_mountinfo, g_mountinfo_len ? g_mountinfo_len : 1, "r");
    }
    return __real_fopen(path, mode);
}

int ns_probe_target_view(int pid, const char* path, const char* src, bool* is_mount, bool* is_ours) {
    (void)pid;
    (void)path;
    (void)src;
    if (is_mount) *is_mount = false;
    if (is_ours) *is_ours = false;
    return g_probe_rc;
}

const char* get_active_mnt_src(void) { return "/mnt/nsp_global"; }
const char* get_media_mnt_src(void) { return "/mnt/nsp_media"; }

bool ns_mount_needs_repair(int pid, const char* mount_point, bool has_project_fuse) {
    (void)pid;
    (void)mount_point;
    (void)has_project_fuse;
    return false;
}

int ns_bind_mount(int pid, const char* source, const char* target) {
    (void)pid;
    (void)source;
    (void)target;
    return 0;
}

int ns_umount_recursive(int pid, const char* target) {
    (void)pid;
    (void)target;
    return 0;
}

int ns_find_native_submounts(int pid, const char* base_path, char mount_points[][256],
                             int max_count) {
    (void)pid;
    (void)base_path;
    (void)mount_points;
    (void)max_count;
    return 0;
}

int ns_combined_mount(int pid, const char* pkg, const char* source, const char* target,
                      const char* backup, char preserve_paths[][256], int preserve_count,
                      int readiness_ms) {
    (void)pid;
    (void)pkg;
    (void)source;
    (void)target;
    (void)backup;
    (void)preserve_paths;
    (void)preserve_count;
    (void)readiness_ms;
    return 0;
}

int ns_combined_mount_async(int pid, const char* pkg, const char* source, const char* target,
                            const char* backup, char preserve_paths[][256], int preserve_count) {
    (void)pid;
    (void)pkg;
    (void)source;
    (void)target;
    (void)backup;
    (void)preserve_paths;
    (void)preserve_count;
    return 0;
}

int ns_restore_app_fuse(int app_pid, const char* fuse_src, const char* backup_root, int user_id) {
    (void)app_pid;
    (void)fuse_src;
    (void)backup_root;
    (void)user_id;
    return 0;
}

void log_internal(LogLevel level, const char* format, ...) {
    (void)level;
    (void)format;
}

void print_active_rules(const char* pkg, int pid, uid_t uid, const char* trigger_source) {
    (void)pkg;
    (void)pid;
    (void)uid;
    (void)trigger_source;
}

void config_lock_read(void) {}
void config_unlock_read(void) {}

AppConfig* find_app_cfg_locked(const char* pkg, int user_id) {
    (void)pkg;
    (void)user_id;
    return nullptr;
}

bool category_has_rules_locked(bool is_system_app, int user_id) {
    (void)is_system_app;
    (void)user_id;
    return false;
}

AppConfig g_global_cfg;
InjectMethod g_inject_method = INJECT_METHOD_V1;

bool is_media_provider(const char* pkg) {
    (void)pkg;
    return false;
}

bool sys_pkg_is_system(const char* pkg) {
    (void)pkg;
    return false;
}

bool is_process_safe_to_inject(const char* cmdline) {
    (void)cmdline;
    return false;
}

bool is_target_app(const char* cmdline, uid_t uid, pid_t pid, bool from_ipc) {
    (void)cmdline;
    (void)uid;
    (void)pid;
    (void)from_ipc;
    return false;
}

uid_t get_app_uid(int pid) {
    (void)pid;
    return 10123;
}

void update_uid_map(uid_t uid, const char* pkg) {
    (void)uid;
    (void)pkg;
}

void get_target_storage_path(uid_t uid, char* path, size_t size) {
    (void)uid;
    if (path && size) snprintf(path, size, "/storage/emulated/0");
}

void add_tracked(int pid) { (void)pid; }
void mark_injected(int pid) { (void)pid; }
void unmark_injected(int pid) { (void)pid; }

void cleanup_app_mounts(int pid, const char* target_path, const char* backup_path, uid_t uid) {
    (void)pid;
    (void)target_path;
    (void)backup_path;
    (void)uid;
}

void fast_pid_each(pid_callback_t callback, void* data) {
    (void)callback;
    (void)data;
}

const char* fast_strstr(const char* haystack, const char* needle) { return strstr(haystack, needle); }

/* ══════════════ 用例 ══════════════ */

static int g_fail;
static const char* TARGET = "/storage/emulated/0";

static void check(const char* name, bool ok, const char* detail) {
    if (!ok) g_fail++;
    printf("case=%-52s ok=%d %s\n", name, ok ? 1 : 0, detail ? detail : "");
}

int main(void) {
    MountState st;
    char detail[160];

    /* A：读取失败 = 未知（返回 false），不是「读到没有挂载」 */
    mi_reset();
    g_read_fails = true;
    bool ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d", ok ? 1 : 0);
    check("A1_read_failure_is_unknown", !ok, detail);

    /* B：对照组——读到了，但目标不是挂载点：结论确定，与 A 可区分 */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add("0:999", "/data");
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d", ok ? 1 : 0, st.target_is_mounted ? 1 : 0);
    check("B1_success_without_target_is_definite", ok && !st.target_is_mounted, detail);

    /* C：目标排在 5000 行之后——读取无上限，末行照样被看见 */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    for (int i = 0; i < 4998; i++) {
        char mp[96];
        snprintf(mp, sizeof mp, "/apex/com.android.filler%d", i);
        mi_add("7:77", mp);
    }
    mi_add("0:364", TARGET);
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0,
             (st.target_has_fuse || st.target_has_fuse_daemon) ? 1 : 0);
    check("C1_last_line_target_is_found", ok && st.target_is_mounted &&
                                             (st.target_has_fuse || st.target_has_fuse_daemon),
          detail);

    /* D：读取走公共扫描器（按路径 fopen + 流式逐行解析，没有整份缓冲上限） */
    snprintf(detail, sizeof detail, "mountinfo_opens=%d", g_mountinfo_open_count);
    check("D1_read_goes_through_scanner", g_mountinfo_open_count > 0, detail);

    /* E：dev 指纹——全局替换的共享传播视图 fstype 不含 fuse_daemon，只有 dev 与
       全局源一致才能判定为项目视图（旧实现同样靠 dev，这里锁住不回退） */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add("0:364", TARGET); /* 同 superblock、fstype=tmpfs */
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d unverified=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0,
             st.target_fuse_unverified ? 1 : 0);
    check("E1_dev_fingerprint_marks_project_view",
          ok && st.target_is_mounted && st.target_has_fuse && st.target_fuse_unverified, detail);

    /* E2：备份点同样被定性（合并挂载要判断备份树是否已就位） */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add("0:500", "/mnt/nsp_backup/app");
    ok = read_mount_state((int)getpid(), TARGET, "/mnt/nsp_backup/app", &st);
    snprintf(detail, sizeof detail, "ok=%d bmounted=%d bours=%d", ok ? 1 : 0,
             st.backup_is_mounted ? 1 : 0,
             (st.backup_has_fuse || st.backup_has_fuse_daemon) ? 1 : 0);
    check("E2_backup_is_classified", ok && st.backup_is_mounted &&
                                        (st.backup_has_fuse || st.backup_has_fuse_daemon),
          detail);

    /* E3：丢过超长行 ⇒ 结论未知（返回 false），不能当成「没挂载」——被丢掉的那行
       有可能正是目标行，交回「确定没挂」会让调用方在活着的视图上再挂一层 */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    {
        char big[6000];
        memset(big, 'x', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        int n = snprintf(g_mountinfo + g_mountinfo_len, sizeof g_mountinfo - g_mountinfo_len,
                         "600 599 0:600 / /data/media/0/%s rw - tmpfs tmpfs rw\n", big);
        if (n > 0 && g_mountinfo_len + (size_t)n < sizeof g_mountinfo) g_mountinfo_len += (size_t)n;
    }
    mi_add("0:364", TARGET);
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d", ok ? 1 : 0, st.target_is_mounted ? 1 : 0);
    check("E3_truncated_line_makes_result_unknown", !ok, detail);

    /* E4：同一 mount_point 有多行 = 叠加挂载，只有**最上层（最后一条）**算数。
       下层是我们的视图（dev 与源一致）、上层被原生挂载盖住时，路径解析到的不是
       项目视图——判成「视图还在」会跳过挂载，规则随之被绕过。 */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add_fs("0:364", TARGET, "tmpfs", "tmpfs"); /* 下层：dev 指纹像我们的视图 */
    mi_add_fs("0:999", TARGET, "tmpfs", "tmpfs"); /* 上层：原生，遮住下层 */
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0);
    check("E4_shadowed_view_is_not_ours", ok && st.target_is_mounted && !st.target_has_fuse, detail);

    /* E4b：反序——项目视图在最上层（mountinfo 按创建顺序，后来者在上） */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add_fs("0:999", TARGET, "tmpfs", "tmpfs");
    mi_add_fs("0:364", TARGET, "tmpfs", "tmpfs");
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d unverified=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0,
             st.target_fuse_unverified ? 1 : 0);
    check("E4b_topmost_dev_fingerprint_wins",
          ok && st.target_is_mounted && st.target_has_fuse && st.target_fuse_unverified, detail);

    /* E5：MS_MOVE 之后行序不再等于创建序——被移动的挂载可能排在**前面**。
       mountinfo 的行序是 mnt_list 序，只有 parent 链能说明谁压在上面：783 的
       parent 是 785（它盖住的那一行），所以 783 才是上层。按末行取值会挑到被
       盖住的非项目视图，把「视图还在」判反。 */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add_ids(783, 785, "0:364", TARGET, "tmpfs", "tmpfs"); /* 上层：项目视图，排在前面 */
    mi_add_ids(785, 461, "0:999", TARGET, "tmpfs", "tmpfs"); /* 下层：原生 */
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d unverified=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0,
             st.target_fuse_unverified ? 1 : 0);
    check("E5_moved_topmost_resolved_by_parent_chain",
          ok && st.target_is_mounted && st.target_has_fuse && st.target_fuse_unverified, detail);

    /* E6：同样只看 parent 链——项目视图在下、原生盖在上面时仍不算数 */
    mi_reset();
    mi_add("0:364", "/mnt/nsp_global");
    mi_add_ids(601, 461, "0:364", TARGET, "tmpfs", "tmpfs"); /* 下层：项目视图 */
    mi_add_ids(602, 601, "0:999", TARGET, "tmpfs", "tmpfs"); /* 上层：原生 */
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0);
    check("E6_native_mount_above_view_wins", ok && st.target_is_mounted && !st.target_has_fuse,
          detail);

    /* E7：同一路径上两支互不为祖先的挂载（另有一层来自别处）。谁在上面取决于
       本路径之外的挂载树，同路径这几行证明不了，结论必须是**未知**：返回 false
       让调用方保持原状。猜错方向会拆掉活着的视图，比过期视图更难收拾。 */
    mi_reset();
    mi_add_ids(701, 661, "0:364", TARGET, "tmpfs", "tmpfs");
    mi_add_ids(702, 662, "0:999", TARGET, "fuse.fuse_daemon", "fuse_daemon");
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0);
    check("E7_two_independent_stacks_report_unknown", !ok, detail);

    /* E8：父链成环（同一行的 parent 指向另一行、反之亦然）——没有基点就没有层序 */
    mi_reset();
    mi_add_ids(801, 802, "0:364", TARGET, "tmpfs", "tmpfs");
    mi_add_ids(802, 801, "0:999", TARGET, "fuse.fuse_daemon", "fuse_daemon");
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0);
    check("E8_cyclic_parent_chain_reports_unknown", !ok, detail);

    /* E9：同一路径叠了 9 层（超过候选栈上限）。不解析也不能冒充「末行就是最上层」：
       判别性在于旧实现照样返回 true 并按末行取标志。 */
    mi_reset();
    mi_add_ids(900, 700, "0:364", TARGET, "tmpfs", "tmpfs");
    for (int i = 1; i <= 8; i++)
        mi_add_ids(900 + i, (i == 1 ? 900 : 900 + i - 1), "0:999", TARGET, "fuse.fuse_daemon",
                   "fuse_daemon");
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0);
    check("E9_deep_stack_reports_unknown", !ok, detail);

    /* E10：单基点下分叉——父挂载 100 上既挂了深度 2 的 102，也挂了深度 1 的 103。
       浅的那支比已见最大深度小，只比深度会漏过它，然后按深的那支作答，而当前
       可见的是浅的那支（挂载表在扫描期间被并发改动就能造出这种形态）。
       判别性：只查"等深"的实现在这里返回目标盲区的旧结论。 */
    mi_reset();
    mi_add_ids(100, 90, "0:999", TARGET, "tmpfs", "tmpfs");
    mi_add_ids(101, 100, "0:999", TARGET, "tmpfs", "tmpfs");
    mi_add_ids(102, 101, "0:364", TARGET, "fuse.fuse_daemon", "fuse_daemon");
    mi_add_ids(103, 100, "0:364", TARGET, "fuse.fuse_daemon", "fuse_daemon");
    ok = read_mount_state((int)getpid(), TARGET, "", &st);
    snprintf(detail, sizeof detail, "ok=%d mounted=%d ours=%d", ok ? 1 : 0,
             st.target_is_mounted ? 1 : 0, st.target_has_fuse ? 1 : 0);
    check("E10_single_base_fork_reports_unknown", !ok, detail);

    printf(g_fail == 0 ? "===== mount state read driver: all cases passed =====\n"
                       : "===== mount state read driver: %d case(s) failed =====\n",
           g_fail);
    return g_fail == 0 ? 0 : 1;
}
