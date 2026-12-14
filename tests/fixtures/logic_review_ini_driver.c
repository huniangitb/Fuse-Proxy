/*
 * test_logic_review_1214.py 专用 C 驱动（A 组）：直编 nsp_ini_store.c + nsp_util.c。
 * 断言键行解析与有界行读取的口径，实现在 src/core/nsp_ini_store.c 与
 * src/core/nsp_util.c。argv[1] 为临时目录。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "nsp_ini_store.h"
#include "nsp_util.h"

static int g_fail;

static void ck(int cond, const char* what) {
    if (cond) {
        printf("ok   %s\n", what);
    } else {
        printf("FAIL %s\n", what);
        g_fail++;
    }
}

static void write_file(const char* path, const char* text) {
    FILE* fp = fopen(path, "w");
    if (!fp) {
        perror("fopen");
        exit(2);
    }
    fputs(text, fp);
    fclose(fp);
}

/* ---- 键行解析：整行注释与超长行都不算键 ---- */
static void case_keys(const char* dir) {
    char path[512];
    snprintf(path, sizeof path, "%s/keys.conf", dir);
    /* '#' / ';' 开头的注释里含 '='：曾按键行拆出 key/alt 两个虚构键名 */
    write_file(path,
               "[sec]\n"
               "# note = not-a-key\n"
               "   ; alt = also-not\n"
               "real = 1\n");
    NspIniStore* s = nsp_ini_open(path);
    ck(s != NULL, "A1 打开配置文件");
    if (!s) return;
    ck(nsp_ini_key_count(s, 0) == 1, "A2 注释行不计数为键");
    ck(nsp_ini_get(s, "sec", "note", NULL, 0) != 0, "A3 注释里的伪键取不到值");
    ck(nsp_ini_get(s, "sec", "real", NULL, 0) == 0, "A4 真键仍可取");

    /* 超长行原样保留、但不参与匹配 */
    size_t big = NSP_INI_MAX_LINE + 64;
    char* buf = malloc(big + 32);
    size_t off = (size_t)snprintf(buf, big + 32, "[big]\nlong = ");
    memset(buf + off, 'x', big);
    buf[off + big] = '\n';
    buf[off + big + 1] = '\0';
    snprintf(path, sizeof path, "%s/long.conf", dir);
    write_file(path, buf);
    free(buf);
    NspIniStore* s2 = nsp_ini_open(path);
    ck(s2 != NULL, "A5 打开含超长行的配置文件");
    if (s2) {
        ck(nsp_ini_get(s2, "big", "long", NULL, 0) != 0, "A6 超长行不参与匹配");
        ck(nsp_ini_key_count(s2, 0) == 0, "A7 超长行不计入键数");
        nsp_ini_close(s2);
    }
    nsp_ini_close(s);
}

/* ---- 新增键：组合行超长时必须先拒、不留空段 ---- */
static void case_set(const char* dir) {
    char path[512];
    snprintf(path, sizeof path, "%s/set.conf", dir);
    write_file(path, "[keep]\nkey = 1\n");
    NspIniStore* s = nsp_ini_open(path);
    ck(s != NULL, "A8 打开待编辑的配置文件");
    if (!s) return;
    char* val = malloc(NSP_INI_MAX_LINE + 1);
    memset(val, 'v', NSP_INI_MAX_LINE);
    val[NSP_INI_MAX_LINE] = '\0';
    ck(nsp_ini_set(s, "fresh", "key", val) != 0, "A9 组合行超长时拒写");
    ck(nsp_ini_find_section(s, "fresh") < 0, "A10 拒写后不留下空段");
    ck(nsp_ini_set(s, "keep", "key2", "2") == 0, "A11 正常写仍成功");
    ck(nsp_ini_find_section(s, "keep") >= 0, "A12 原段仍在");
    free(val);
    nsp_ini_close(s);
}

/* ---- 有界行读取：正文正好 max 字节 + CRLF 不该被判超长 ---- */
static void case_getline(const char* dir) {
    char path[512];
    snprintf(path, sizeof path, "%s/line.txt", dir);
    const size_t max = 300;
    char* text = malloc(max + 8);
    memcpy(text, "", 0);
    memset(text, 'y', max);
    text[max] = '\r';
    text[max + 1] = '\n';
    text[max + 2] = 'z';
    text[max + 3] = '\n';
    text[max + 4] = '\0';
    write_file(path, text);
    free(text);
    FILE* fp = fopen(path, "r");
    ck(fp != NULL, "A13 打开行文件");
    if (!fp) return;
    char* buf = NULL;
    size_t cap = 0;
    size_t len = 0;
    int rc = nsp_getline_capped(fp, &buf, &cap, max, &len);
    ck(rc == 1 && len == max, "A14 正好 max 字节 + CRLF 的行按合法行返回");
    rc = nsp_getline_capped(fp, &buf, &cap, max, &len);
    ck(rc == 1 && len == 1 && buf && buf[0] == 'z', "A15 下一行不受影响");
    free(buf);
    fclose(fp);
}

/* ---- 有界行读取：读错误不能把半行当完整末行 ---- */
struct cookie {
    const char* p;
    size_t n;
};

static ssize_t cookie_read(void* c, char* buf, size_t sz) {
    struct cookie* k = c;
    if (k->n == 0) {
        errno = EIO;
        return -1;
    }
    size_t take = k->n < sz ? k->n : sz;
    memcpy(buf, k->p, take);
    k->p += take;
    k->n -= take;
    return (ssize_t)take;
}

static void case_read_error(void) {
    struct cookie k = {.p = "abc", .n = 3};
    cookie_io_functions_t io = {.read = cookie_read, .write = NULL, .seek = NULL, .close = NULL};
    FILE* fp = fopencookie(&k, "r", io);
    ck(fp != NULL, "A16 构造读错误流");
    if (!fp) return;
    char* buf = NULL;
    size_t cap = 0;
    size_t len = 0;
    int rc = nsp_getline_capped(fp, &buf, &cap, 128, &len);
    ck(rc == -1, "A17 半行 + 读错误返回 -1 而不是当末行交付");
    free(buf);
    fclose(fp);
}

/* ---- 动态格式化：栈快道同样受上限约束 ---- */
static void case_dyn(void) {
    char fixed[128];
    char* heap = NULL;
    int rc = nsp_snprintf_dyn(fixed, sizeof fixed, &heap, 8, "%s", "0123456789");
    ck(rc < 0 && heap == NULL, "A18 栈快道也拒绝超过 max 的内容");
    rc = nsp_snprintf_dyn(fixed, sizeof fixed, &heap, 0, "%s", "short");
    ck(rc == 5 && heap == NULL && strcmp(fixed, "short") == 0, "A19 短内容仍走栈快道");
    free(heap);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <tmpdir>\n", argv[0]);
        return 2;
    }
    case_keys(argv[1]);
    case_set(argv[1]);
    case_getline(argv[1]);
    case_read_error();
    case_dyn();
    if (g_fail) {
        printf("RESULT FAIL %d\n", g_fail);
        return 1;
    }
    printf("RESULT OK\n");
    return 0;
}
