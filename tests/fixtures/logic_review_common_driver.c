/*
 * test_logic_review_1214.py 专用 C 驱动（B 组）：直编 common.c + nsp_util.c。
 * 断言 FUSE 路径用户层解析与有界命令执行的口径（src/core/common.c）。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"

/* injector/daemon 全局符号：common.c 引用，测试不链接它们，故在此占位 */
volatile sig_atomic_t g_should_exit = 0;
volatile sig_atomic_t g_reload_config = 0;
volatile sig_atomic_t g_passive_mode = 0;

static int g_fail;

static void ck(int cond, const char* what) {
    if (cond) {
        printf("ok   %s\n", what);
    } else {
        printf("FAIL %s\n", what);
        g_fail++;
    }
}

static void case_user_layer(void) {
    const char* sub = NULL;
    int uid = -1;
    ck(common_parse_user_layer("/0/files", &uid, &sub) == 1 && uid == 0 &&
           strcmp(sub, "/files") == 0,
       "B1 /0/files 解析为用户 0");
    /* 数字前缀的一级名称不是用户层：判非法会让真实目录在视图里 ENOENT */
    ck(common_parse_user_layer("/2147483648_notes", &uid, &sub) == 0,
       "B2 溢出数字前缀的名称按普通名字处理");
    ck(common_parse_user_layer("/1_abc.txt", &uid, &sub) == 0, "B3 /1_abc.txt 不是用户层");
    /* 真用户层溢出必须 fail-closed（atoi 溢出会别名成 /0/…） */
    ck(common_parse_user_layer("/4294967296/x", &uid, &sub) == -1, "B4 溢出用户层判非法");
    ck(common_parse_user_layer("/10/x", &uid, &sub) == 1 && uid == 10, "B5 /10/x 解析为用户 10");
}

struct line_acc {
    char buf[4096];
    size_t n;
    int calls;
};

static void on_line(const char* line, void* ctx) {
    struct line_acc* a = ctx;
    size_t len = strlen(line);
    a->calls++;
    if (a->n + len < sizeof a->buf) {
        memcpy(a->buf + a->n, line, len);
        a->n += len;
        a->buf[a->n] = '\0';
    }
}

/* 512 字节整行在缓冲边界上被拆成两次读取：拼起来必须一字不丢 */
static void case_line_boundary(void) {
    struct line_acc a = {0};
    bool timed = false;
    /* 先写满一整个缓冲（无换行），停顿后再补换行，强制跨读取边界 */
    int rc = common_run_cmd_lines(
        "i=0; while [ $i -lt 512 ]; do printf x; i=$((i+1)); done; sleep 0.3; printf '\\n'",
        3000, on_line, &a, &timed);
    ck(rc == 0 && !timed, "B6 跨边界的长行命令正常结束");
    ck(a.n == 512, "B7 512 字节内容一个不丢");
}

/* 输出先关、命令仍在跑：不能当成功（预算覆盖整条命令） */
static void case_early_close(void) {
    struct line_acc a = {0};
    bool timed = false;
    int rc = common_run_cmd_lines("echo hi; exec 1>&-; sleep 1", 300, on_line, &a, &timed);
    ck(rc == 0 && timed, "B8 输出比命令先结束时按超时报出");
    ck(a.calls == 1, "B9 已输出的行仍交付");
}

/* 调用方的 stdout 关着时，管道不能把 fd 1 抢走后又被自己关掉 */
static void case_stdout_closed(void) {
    int saved = dup(STDOUT_FILENO);
    ck(saved >= 0, "B10 备份 stdout");
    close(STDOUT_FILENO);
    struct line_acc a = {0};
    bool timed = false;
    int rc = common_run_cmd_lines("printf 'abc\\n'", 2000, on_line, &a, &timed);
    int err = errno;
    if (saved >= 0) {
        (void)dup2(saved, STDOUT_FILENO);
        close(saved);
    }
    ck(rc == 0 && !timed && a.calls == 1 && strcmp(a.buf, "abc") == 0,
       "B11 stdout 关闭时输出仍完整送达");
    (void)err;
}

int main(void) {
    case_user_layer();
    case_line_boundary();
    case_early_close();
    case_stdout_closed();
    if (g_fail) {
        printf("RESULT FAIL %d\n", g_fail);
        return 1;
    }
    printf("RESULT OK\n");
    return 0;
}
