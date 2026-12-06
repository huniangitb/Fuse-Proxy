/* mountinfo 扫描器（nsp_mountinfo_scan_file / nsp_mountinfo_scan）的行为驱动。
   直编真实 src/core/nsp_util.c，用临时文件喂各种 mountinfo 形态：
   精确字段解析、前缀预筛（必要非充分）、超长行整行丢弃、回调提前停止、
   打开失败返回 -1、无分隔符行的降级行为。 */
#include "nsp_util.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_fails;

static void check(const char* name, int ok, const char* detail) {
    printf("case %s ok=%d %s\n", name, ok ? 1 : 0, detail ? detail : "");
    if (!ok) g_fails += 1;
}

static void write_file(const char* path, const char* text) {
    FILE* fp = fopen(path, "w");
    if (!fp) {
        perror(path);
        exit(2);
    }
    fputs(text, fp);
    fclose(fp);
}

struct Collect {
    char mp[4][512];
    char dev[4][64];
    char fstype[4][64];
    char src[4][256];
    int depth[4];
    int n;
    int stop_at; /* >=0：回调在第 stop_at 条返回非 0 */
};

static int collect_cb(const NspMountLine* ln, void* vctx) {
    struct Collect* c = (struct Collect*)vctx;
    if (c->n < 4) {
        snprintf(c->mp[c->n], sizeof c->mp[c->n], "%s", ln->mount_point);
        snprintf(c->dev[c->n], sizeof c->dev[c->n], "%s", ln->dev);
        snprintf(c->fstype[c->n], sizeof c->fstype[c->n], "%s", ln->fstype);
        snprintf(c->src[c->n], sizeof c->src[c->n], "%s", ln->source);
        c->depth[c->n] = ln->depth;
    }
    c->n++;
    return (c->stop_at >= 0 && c->n > c->stop_at) ? 1 : 0;
}

static const char* kBasic =
    "100 50 0:40 / /data/media/0 rw,relatime shared:1 - fuse.fuse_daemon fuse_daemon rw\n"
    "101 50 0:41 / /data/media/0/Android rw,relatime shared:2 - tmpfs tmpfs rw\n"
    "102 50 0:42 / /storage/emulated rw,relatime shared:3 - nsp_global nsp_global rw\n";

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "用法: %s <工作目录>\n", argv[0]);
        return 2;
    }
    char path[512];
    snprintf(path, sizeof path, "%s/basic.mountinfo", argv[1]);
    write_file(path, kBasic);

    /* A1 精确字段解析 */
    struct Collect c = {.stop_at = -1};
    NspMountStats st;
    memset(&st, 0, sizeof st);
    int n = nsp_mountinfo_scan_file(path, NULL, 0, collect_cb, &c, &st);
    check("A1_all_lines", n == 3 && c.n == 3, "无前缀=全放行");
    check("A14_stats_full", st.lines == 3 && st.candidates == 3 && !st.truncated &&
                                 st.bytes == (long)strlen(kBasic),
          "全量扫描：行数/字节/候选数");
    check("A2_fields", c.n >= 1 && strcmp(c.mp[0], "/data/media/0") == 0 &&
                           strcmp(c.dev[0], "0:40") == 0 &&
                           strcmp(c.fstype[0], "fuse.fuse_daemon") == 0 &&
                           strcmp(c.src[0], "fuse_daemon") == 0,
          c.n >= 1 ? c.mp[0] : "(none)");
    check("A3_depth", c.n >= 3 && c.depth[0] == 3 && c.depth[1] == 4 && c.depth[2] == 2,
          "挂载点里 '/' 的个数");

    /* A4 前缀预筛：只放行含该子串的行（必要非充分，边界仍由调用方判） */
    const char* pre0[1] = {"/data/media/0"};
    memset(&c, 0, sizeof c);
    c.stop_at = -1;
    memset(&st, 0, sizeof st);
    n = nsp_mountinfo_scan_file(path, pre0, 1, collect_cb, &c, &st);
    /* 预筛是「必要非充分」：子路径 /data/media/0/Android 也含该前缀，故两行都
       过筛；精确判定（strcmp 挂载点）由调用方在回调里做。 */
    check("A4_prefilter_necessary_not_sufficient",
          n == 2 && c.n == 2 && strcmp(c.mp[0], "/data/media/0") == 0 &&
              strcmp(c.mp[1], "/data/media/0/Android") == 0,
          "子路径也过筛");
    const char* pre1[1] = {"/data/media"};
    memset(&c, 0, sizeof c);
    c.stop_at = -1;
    n = nsp_mountinfo_scan_file(path, pre1, 1, collect_cb, &c, NULL);
    check("A5_prefilter_subtree", n == 2 && c.n == 2, "父路径命中两行");
    /* 预筛挡掉的行仍计入 lines，只不进 candidates——诊断输出靠这个区分
       「命名空间条目多」与「预筛失效」 */
    check("A15_stats_prefilter", st.lines == 3 && st.candidates == 2, "预筛候选数 < 行数");
    const char* pre2[2] = {"/storage", "/data/media/0 "};
    memset(&c, 0, sizeof c);
    c.stop_at = -1;
    n = nsp_mountinfo_scan_file(path, pre2, 2, collect_cb, &c, NULL);
    check("A6_prefilter_multi", n == 2 && c.n == 2, "多个前缀取并集");

    /* A7 回调提前停止 */
    memset(&c, 0, sizeof c);
    c.stop_at = 0;
    n = nsp_mountinfo_scan_file(path, NULL, 0, collect_cb, &c, NULL);
    check("A7_cb_stops", n == 1 && c.n == 1, "首条即停");

    /* A8 超长行整行丢弃，后续行照常解析（旧实现 2048 缓冲会把一行裂成两条） */
    char big_path[512];
    snprintf(big_path, sizeof big_path, "%s/overlong.mountinfo", argv[1]);
    FILE* fp = fopen(big_path, "w");
    if (!fp) return 2;
    fputs("200 50 0:50 / /data/media/0/", fp);
    for (int i = 0; i < 5000; i++) fputc('x', fp);
    fputs(" rw - tmpfs tmpfs rw\n", fp);
    fputs("201 50 0:51 / /data/media/0 rw - fuse.fuse_daemon fuse_daemon rw\n", fp);
    fclose(fp);
    memset(&c, 0, sizeof c);
    c.stop_at = -1;
    memset(&st, 0, sizeof st);
    n = nsp_mountinfo_scan_file(big_path, NULL, 0, collect_cb, &c, &st);
    check("A8_overlong_dropped", n == 1 && c.n == 1 && strcmp(c.mp[0], "/data/media/0") == 0,
          "超长行整行丢弃");
    /* truncated 是调用方的「这份列表可能不完整」信号：丢弃过就必须置位，
       否则上层会把不完整的列表当成「没挂载」 */
    check("A16_stats_truncated", st.truncated && st.lines == 1 && st.candidates == 1,
          "丢弃超长行 → truncated");

    /* A9 没有 " - " 分隔符的行：仍解析挂载点，fstype/source 为空 */
    char nosep_path[512];
    snprintf(nosep_path, sizeof nosep_path, "%s/nosep.mountinfo", argv[1]);
    write_file(nosep_path, "300 50 0:60 / /data/media/0 rw,relatime\n");
    memset(&c, 0, sizeof c);
    c.stop_at = -1;
    n = nsp_mountinfo_scan_file(nosep_path, NULL, 0, collect_cb, &c, NULL);
    check("A9_no_separator", n == 1 && c.n == 1 && strcmp(c.mp[0], "/data/media/0") == 0 &&
                                c.fstype[0][0] == '\0' && c.src[0][0] == '\0',
          "无分隔符降级");

    /* A10 打不开 / 参数非法 */
    check("A10_missing_file",
          nsp_mountinfo_scan_file("/nonexistent/mountinfo", NULL, 0, collect_cb, &c, NULL) == -1,
          "");
    check("A11_null_cb", nsp_mountinfo_scan_file(path, NULL, 0, NULL, &c, NULL) == -1, "");
    check("A12_pid_zero", nsp_mountinfo_scan(0, NULL, 0, collect_cb, &c, NULL) == -1, "");
    /* 统计出参可为 NULL：调用方只要结果、不要诊断时不必造一个变量 */
    check("A17_stats_null_ok",
          nsp_mountinfo_scan_file(path, NULL, 0, collect_cb, &c, NULL) == 3, "出参可空");

    /* A13 自身进程：/proc/self/mountinfo 至少有一条 */
    memset(&c, 0, sizeof c);
    c.stop_at = -1;
    n = nsp_mountinfo_scan((int)getpid(), NULL, 0, collect_cb, &c, &st);
    check("A13_self_pid", n > 0 && st.lines >= n, "真实 /proc/self/mountinfo");

    printf("fails=%d\n", g_fails);
    return g_fails == 0 ? 0 : 1;
}
