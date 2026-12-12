/*
 * fw_acl_driver.c — fw_acl.c 的判别性驱动（L0，纯逻辑，不挂载）
 *
 * 直编真实源码 src/daemon/fw_acl.c，只桩掉它依赖的两个外部事实源
 * （uid→包名 / 特权签名 / 跨应用隔离开关），因此本驱动断言的每一条都是
 * fw_acl_decide 的真实分支。
 *
 * 判别性：旧实现没有 fw_acl.c（本模块为新增），故「旧源码上必失败」由
 * 文件不存在保证；另有 A 组断言钉住 AOSP 语义（他包私有目录 ENOENT、
 * 骨架目录不可列举、顶层结构规则、access 的 X_OK）。
 */
#define _GNU_SOURCE 1
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* ---- 外部事实源的桩（真实实现在 fw_pkg.c / fw_rules.c）---- */
static char g_stub_pkg[128] = "";
static bool g_stub_priv = false;
static bool g_stub_isolated = true;

bool fw_pkg_resolve_exact(uid_t uid, pid_t pid, char* out, size_t size) {
    (void)uid;
    (void)pid;
    if (!g_stub_pkg[0]) return false;
    snprintf(out, size, "%s", g_stub_pkg);
    return true;
}
bool fw_pkg_is_privileged(uid_t uid) {
    (void)uid;
    return g_stub_priv;
}
/* 能力事实由 mkdecide* 参数给定；生产入口记录查询次数，验证已放行路径
   不依赖 AppOps 子进程的活性。 */
static unsigned g_cap_queries;
static bool g_stub_manage_external, g_stub_installer;
bool fw_pkg_manages_external(uid_t uid) {
    (void)uid;
    g_cap_queries++;
    return g_stub_manage_external;
}
bool fw_pkg_can_install_packages(uid_t uid) {
    (void)uid;
    g_cap_queries++;
    return g_stub_installer;
}
/* 显式声明回查（生产走规则层）：驱动里恒 false，判定链保持纯 ACL 语义；
   声明优先的用例在 tests/test_rules.py 里走真实规则层覆盖。 */
bool fw_rules_path_declared(uid_t uid, pid_t pid, const char* path) {
    (void)uid;
    (void)pid;
    (void)path;
    return false;
}
/* 包名 → uid：生产实现读 /data/system/packages.list，驱动里给一张最小表，
   供「同 uid 多包」（sharedUserId / 系统同进程宿主）用例使用。表外一律查不到
   → 调用方维持原判定（不额外放行）。 */
struct StubPkgUid {
    const char* pkg;
    uid_t uid;
};
static const struct StubPkgUid g_stub_pkg_uids[] = {
    {"com.mine", 10123},
    {"com.shared.a", 10123},
    {"com.shared.b", 10123},
    {"com.other.app", 10999},
};
bool fw_pkg_uid_for_package(const char* pkg, uid_t* out) {
    if (!pkg || !pkg[0]) return false;
    for (size_t i = 0; i < sizeof(g_stub_pkg_uids) / sizeof(g_stub_pkg_uids[0]); i++) {
        if (strcmp(g_stub_pkg_uids[i].pkg, pkg) == 0) {
            if (out) *out = g_stub_pkg_uids[i].uid;
            return true;
        }
    }
    return false;
}
bool fw_rules_cross_app_isolated(void) { return g_stub_isolated; }
/* 跨应用放行白名单（生产读 [GLOBAL] ALLOW_CROSS_APP_PKGS）与能力豁免总闸
   （读 ALLOW_CROSS_APP_BY_CAPABILITY）在驱动里各给一个最小桩；判定函数的
   实现由 tests/test_rules.py 走真实 fw_rules.c 覆盖。 */
static const char* const g_stub_allow_pkgs[] = {"com.allow.app"};
static bool g_stub_capability = true;

bool fw_rules_cross_app_pkg_allowed(const char* pkg) {
    if (!pkg || !pkg[0]) return false;
    size_t len = strcspn(pkg, ":");
    for (size_t i = 0; i < sizeof(g_stub_allow_pkgs) / sizeof(g_stub_allow_pkgs[0]); i++) {
        if (strlen(g_stub_allow_pkgs[i]) == len && strncmp(g_stub_allow_pkgs[i], pkg, len) == 0)
            return true;
    }
    return false;
}
/* 槽内快照入口：驱动不链接 config_parser，等价桩直接转发（真实槽协议由
   tests/test_acl_whitelist_lifetime.py 直编生产源码覆盖）。 */
bool fw_rules_cross_app_pkg_allowed_snapshot(const char* pkg) {
    return fw_rules_cross_app_pkg_allowed(pkg);
}

bool fw_rules_cross_app_capability(void) { return g_stub_capability; }

/* 日志桩：判定逻辑不依赖日志，但启动期体检用 WRN 告警，本用例需检查告警与否。 */
#include "nsp_log.h"
static char g_log_buf[8192];
static unsigned g_log_count;
void log_internal(LogLevel level, const char* format, ...) {
    (void)level;
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(g_log_buf + g_log_count, sizeof(g_log_buf) - g_log_count, format, ap);
    va_end(ap);
    if (n > 0 && g_log_count + (size_t)n < sizeof(g_log_buf)) g_log_count += (size_t)n;
    else g_log_buf[g_log_count] = '\0';
}

#include "fw_acl.c"

/* 折叠上限的兜底：老版本 fw_acl.c 没有这条折叠（也就没有这个宏）。给了兜底，
   判别性才落在**行为**上（老源编译得过、用例红），而不是「宏不存在 → 编译失败」
   这种没法区分实现优劣的红。 */
#ifndef FW_ACL_TOPLEVEL_WRN_DETAIL_MAX
#define FW_ACL_TOPLEVEL_WRN_DETAIL_MAX 3
#endif

/* ---- 断言设施 ---- */
static int g_fail;
static int g_pass;

static const char* cls_name(NspPathClass c) {
    switch (c) {
    case NSP_PATH_ROOT: return "ROOT";
    case NSP_PATH_USER_ROOT: return "USER_ROOT";
    case NSP_PATH_SKELETON: return "SKELETON";
    case NSP_PATH_OWNED: return "OWNED";
    case NSP_PATH_ANDROID_MEDIA: return "ANDROID_MEDIA";
    case NSP_PATH_TOPLEVEL: return "TOPLEVEL";
    case NSP_PATH_NORMAL: return "NORMAL";
    }
    return "?";
}

static void expect_cls(const char* path, NspPathClass want, const char* want_owner) {
    char owner[128] = "";
    NspPathClass got = fw_acl_classify(path, owner, sizeof(owner));
    bool ok = (got == want) && (want_owner == nullptr || strcmp(owner, want_owner) == 0);
    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        printf("❌ 分类 %s: 期望 %s(owner=%s) 实际 %s(owner=%s)\n", path, cls_name(want),
               want_owner ? want_owner : "-", cls_name(got), owner);
    }
}

static void expect_container(const char* sub, bool want_hit, bool want_obb) {
    bool obb = false;
    bool hit = fw_acl_is_android_container(sub, &obb);
    if (hit == want_hit && obb == want_obb) {
        g_pass++;
    } else {
        g_fail++;
        printf("❌ 容器判据 %s: 期望 hit=%d obb=%d 实际 hit=%d obb=%d\n", sub, (int)want_hit,
               (int)want_obb, (int)hit, (int)obb);
    }
}

static NspAclVerdict mkdecide_manage(const char* path, NspAclOp op, const char* pkg, bool priv,
                                    bool manage, bool isolated, bool known, int mask, bool is_dir) {
    NspAclIdentity id;
    memset(&id, 0, sizeof(id));
    id.uid = 10123;
    id.is_system = false;
    id.pkg_known = known;
    snprintf(id.pkg, sizeof(id.pkg), "%s", pkg ? pkg : "unknown");
    id.privileged = priv;
    id.manage_external = manage;
    id.cross_app_by_capability = true;
    id.cross_app_isolated = isolated;
    NspAclQuery q;
    memset(&q, 0, sizeof(q));
    q.uid = id.uid;
    q.path = path;
    q.op = op;
    q.access_mask = mask;
    q.is_dir = is_dir;
    return fw_acl_decide(&q, &id);
}

/* 能装包（INSTALLER 档）：只有 obb 放行，data 不放行 */
static NspAclVerdict mkdecide_installer(const char* path, NspAclOp op, const char* pkg) {
    NspAclIdentity id;
    memset(&id, 0, sizeof(id));
    id.uid = 10123;
    id.pkg_known = true;
    snprintf(id.pkg, sizeof(id.pkg), "%s", pkg ? pkg : "unknown");
    id.installer = true;
    id.cross_app_by_capability = true;
    id.cross_app_isolated = true;
    NspAclQuery q;
    memset(&q, 0, sizeof(q));
    q.uid = id.uid;
    q.path = path;
    q.op = op;
    return fw_acl_decide(&q, &id);
}

static NspAclVerdict mkdecide(const char* path, NspAclOp op, const char* pkg, bool priv,
                              bool isolated, bool known, int mask, bool is_dir) {
    NspAclIdentity id;
    memset(&id, 0, sizeof(id));
    id.uid = 10123;
    id.is_system = false;
    id.pkg_known = known;
    snprintf(id.pkg, sizeof(id.pkg), "%s", pkg ? pkg : "unknown");
    id.privileged = priv;
    id.cross_app_isolated = isolated;
    NspAclQuery q;
    memset(&q, 0, sizeof(q));
    q.uid = id.uid;
    q.path = path;
    q.op = op;
    q.access_mask = mask;
    q.is_dir = is_dir;
    return fw_acl_decide(&q, &id);
}

/* 按包名白名单命中（生产由 fw_rules_cross_app_pkg_allowed 填充） */
static NspAclVerdict mkdecide_allow(const char* path, NspAclOp op, const char* pkg) {
    NspAclIdentity id;
    memset(&id, 0, sizeof(id));
    id.uid = 10123;
    id.pkg_known = true;
    snprintf(id.pkg, sizeof(id.pkg), "%s", pkg ? pkg : "unknown");
    id.cross_app_allowed = fw_rules_cross_app_pkg_allowed(id.pkg);
    id.cross_app_isolated = true;
    NspAclQuery q;
    memset(&q, 0, sizeof(q));
    q.uid = id.uid;
    q.path = path;
    q.op = op;
    return fw_acl_decide(&q, &id);
}

/* 能力豁免总闸关闭：能力位仍为真也不得放行（默认配置下的行为） */
static NspAclVerdict mkdecide_cap_off(const char* path, NspAclOp op, const char* pkg, bool manage,
                                     bool installer) {
    NspAclIdentity id;
    memset(&id, 0, sizeof(id));
    id.uid = 10123;
    id.pkg_known = true;
    snprintf(id.pkg, sizeof(id.pkg), "%s", pkg ? pkg : "unknown");
    id.manage_external = manage;
    id.installer = installer;
    id.cross_app_isolated = true;
    NspAclQuery q;
    memset(&q, 0, sizeof(q));
    q.uid = id.uid;
    q.path = path;
    q.op = op;
    return fw_acl_decide(&q, &id);
}

static void expect_v(const char* what, NspAclVerdict got, NspAclVerdict want) {
    if (got == want) {
        g_pass++;
        return;
    }
    g_fail++;
    printf("❌ %s: 期望 verdict=%d 实际=%d\n", what, (int)want, (int)got);
}

/* ---- N. 启动期权限体检：AOSP 规范是 2770，0770/0700 损坏才修 ---- */
static void case_repair_storage_toplevel(void) {
    char base[] = "/tmp/fwacl_repair_XXXXXX";
    if (!mkdtemp(base)) {
        g_fail++;
        printf("❌ 体检夹具 mkdtemp 失败\n");
        return;
    }
    char user[512], sg_default[512], sg_user[512], plain[512], broken[512];
    char vendor[512], def_2771[512], android[512];
    snprintf(user, sizeof(user), "%s/0", base);
    snprintf(sg_default, sizeof(sg_default), "%s/0/Download", base);
    snprintf(sg_user, sizeof(sg_user), "%s/0/ReKernelFlasher", base);
    snprintf(plain, sizeof(plain), "%s/0/Pictures", base);
    snprintf(broken, sizeof(broken), "%s/0/Movies", base);
    snprintf(vendor, sizeof(vendor), "%s/0/HyperOS_Sandbox", base);
    snprintf(def_2771, sizeof(def_2771), "%s/0/Ringtones", base);
    snprintf(android, sizeof(android), "%s/0/Android", base);
    if (mkdir(user, 0700) || mkdir(sg_default, 0700) || mkdir(sg_user, 0700) ||
        mkdir(plain, 0700) || mkdir(broken, 0700) || mkdir(vendor, 0700) ||
        mkdir(def_2771, 0700) || mkdir(android, 0700) ||
        chmod(sg_default, 02770) || chmod(sg_user, 02770) || chmod(plain, 0770) ||
        chmod(broken, 0700) || chmod(vendor, 02771) || chmod(def_2771, 02771) ||
        chmod(android, 02771)) {
        g_fail++;
        printf("❌ 体检夹具建目录失败\n");
        goto cleanup;
    }
    g_log_count = 0;
    fw_acl_repair_storage_toplevel(base);
    struct stat st;
    if (stat(sg_default, &st) != 0 || (st.st_mode & 07777) != 02770) {
        g_fail++;
        printf("❌ 2770 默认目录被改动: mode=%04o\n",
               stat(sg_default, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else {
        g_pass++;
    }
    if (stat(sg_user, &st) != 0 || (st.st_mode & 07777) != 02770) {
        g_fail++;
        printf("❌ 2770 非默认目录被改动: mode=%04o\n",
               stat(sg_user, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else {
        g_pass++;
    }
    if (strstr(g_log_buf, sg_default) || strstr(g_log_buf, sg_user)) {
        g_fail++;
        printf("❌ 2770 目录触发权限告警: %s\n", g_log_buf);
    } else {
        g_pass++;
    }
    if (stat(vendor, &st) != 0 || (st.st_mode & 07777) != 02771) {
        g_fail++;
        printf("❌ 2771 厂商容器目录被改动: mode=%04o\n",
               stat(vendor, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else if (strstr(g_log_buf, vendor)) {
        const char* line = strstr(g_log_buf, "顶层目录权限");
        g_fail++;
        printf("❌ 2771 厂商容器目录触发权限告警: %s\n", line ? line : g_log_buf);
    } else {
        g_pass++;
    }
    if (stat(def_2771, &st) != 0 || (st.st_mode & 07777) != 02770) {
        g_fail++;
        printf("❌ 2771 默认目录未被修到 2770: mode=%04o\n",
               stat(def_2771, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else {
        g_pass++;
    }
    if (stat(android, &st) != 0 || (st.st_mode & 07777) != 02771) {
        g_fail++;
        printf("❌ Android 骨架容器（2771）被改动: mode=%04o\n",
               stat(android, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else {
        g_pass++;
    }
    if (stat(plain, &st) != 0 || (st.st_mode & 07777) != 02770) {
        g_fail++;
        printf("❌ 0770 默认目录未被修到 2770: mode=%04o\n",
               stat(plain, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else if (!strstr(g_log_buf, "顶层目录权限异常")) {
        g_fail++;
        printf("❌ 0770 默认目录修正未记日志\n");
    } else {
        g_pass++;
    }
    if (stat(broken, &st) != 0 || (st.st_mode & 07777) != 02770) {
        g_fail++;
        printf("❌ 0700 默认目录未被修到 2770: mode=%04o\n",
               stat(broken, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0);
    } else if (!strstr(g_log_buf, "顶层目录权限异常")) {
        g_fail++;
        printf("❌ 0700 默认目录修正未记日志\n");
    } else {
        g_pass++;
    }
    /* ---- 用户目录的判据与折叠：正常形态不报，真异常才报且按上限折叠 ----
       真机实测 /data/media/0 下的用户目录就是 0700/2700/0770/2770（属主 rwx、other
       零位），旧判据把 0770 也当不合规，一次启动刷 27 条 WRN。判据只认两条真异常：
       属主缺 rwx、other 有**写**位；other 仅可读（0755/2775）不算异常——文件自身
       权限仍管得住内容，拿它报 WRN 只会给测试夹具刷屏。这里造两类：
       8 个正常形态（含 0755/2775 这类只读暴露，一条都不许报）+ 5 个真异常
       （属主缺 w 或 other 有写位），断言逐条只报前 FW_ACL_TOPLEVEL_WRN_DETAIL_MAX
       条、其余并成一条汇总，且判决不变——一个目录都不许被 chmod。 */
    enum { N_NORMAL = 8, N_ODD = 5 };
    static const mode_t user_normal[N_NORMAL] = {0700, 02700, 0770, 02770,
                                                 0755, 02775, 0705, 0704};
    static const mode_t user_odd[N_ODD] = {0777, 0757, 0703, 0500, 0000};
    char user_dirs[N_NORMAL + N_ODD][512];
    bool offenders_ok = true;
    for (int i = 0; i < N_NORMAL; i++) {
        snprintf(user_dirs[i], sizeof(user_dirs[i]), "%s/0/UserDir%d", base, i);
        if (mkdir(user_dirs[i], 0700) != 0 || chmod(user_dirs[i], user_normal[i]) != 0)
            offenders_ok = false;
    }
    for (int i = 0; i < N_ODD; i++) {
        snprintf(user_dirs[N_NORMAL + i], sizeof(user_dirs[N_NORMAL + i]), "%s/0/OddDir%d",
                 base, i);
        if (mkdir(user_dirs[N_NORMAL + i], 0700) != 0 ||
            chmod(user_dirs[N_NORMAL + i], user_odd[i]) != 0)
            offenders_ok = false;
    }
    if (!offenders_ok) {
        g_fail++;
        printf("❌ 折叠夹具建目录失败\n");
    } else {
        g_log_buf[0] = '\0';
        g_log_count = 0;
        fw_acl_repair_storage_toplevel(base);
        unsigned detail = 0;
        for (const char* p = g_log_buf;
             (p = strstr(p, "顶层目录权限异常（用户目录")) != NULL; p++)
            detail++;
        if (detail != FW_ACL_TOPLEVEL_WRN_DETAIL_MAX) {
            g_fail++;
            printf("❌ 用户目录告警未按上限折叠: 逐条 %u 条，期望 %d 条\n", detail,
                   FW_ACL_TOPLEVEL_WRN_DETAIL_MAX);
        } else {
            char want_sum[64];
            snprintf(want_sum, sizeof(want_sum), "另有 %d 个用户顶层目录权限异常",
                     N_ODD - FW_ACL_TOPLEVEL_WRN_DETAIL_MAX);
            if (!strstr(g_log_buf, want_sum)) {
                g_fail++;
                printf("❌ 折叠后缺汇总计数行: %s\n", g_log_buf);
            } else {
                g_pass += 2;
            }
        }
        /* 正常形态（含 0755/2775 只读暴露）一条都不许报：旧判据在这里必红。 */
        bool normal_quiet = true;
        for (int i = 0; i < N_NORMAL; i++)
            if (strstr(g_log_buf, user_dirs[i])) normal_quiet = false;
        if (normal_quiet) {
            g_pass++;
        } else {
            g_fail++;
            printf("❌ 正常形态的用户目录被报成异常（0700/2700/0770/2770 都合法）: %s\n",
                   g_log_buf);
        }
        /* 判决不变：真异常也一个都不许改。 */
        bool untouched = true;
        for (int i = N_NORMAL; i < N_NORMAL + N_ODD; i++) {
            struct stat ost;
            if (stat(user_dirs[i], &ost) != 0 ||
                (ost.st_mode & 07777) != (user_odd[i - N_NORMAL] & 07777))
                untouched = false;
        }
        if (untouched) {
            g_pass++;
        } else {
            g_fail++;
            printf("❌ 折叠后用户目录被改动（应只告警不修正）\n");
        }
        for (int i = 0; i < N_NORMAL + N_ODD; i++) {
            chmod(user_dirs[i], 0700); /* 0500/0000 之类先放开，rmdir 需要父目录可写 */
            rmdir(user_dirs[i]);
        }
    }
cleanup:
    chmod(broken, 0700);
    chmod(plain, 0700);
    chmod(vendor, 0700);
    chmod(def_2771, 0700);
    chmod(android, 0700);
    rmdir(broken);
    rmdir(plain);
    rmdir(vendor);
    rmdir(def_2771);
    rmdir(android);
    rmdir(sg_default);
    rmdir(sg_user);
    rmdir(user);
    rmdir(base);
}

int main(void) {
    /* ---- A. 路径分类（AOSP PATTERN_OWNED_PATH 的等价物）---- */
    expect_cls("/", NSP_PATH_ROOT, "");
    expect_cls("/0", NSP_PATH_USER_ROOT, "");
    expect_cls("/10/", NSP_PATH_USER_ROOT, "");
    expect_cls("/0/Download", NSP_PATH_TOPLEVEL, "");
    expect_cls("/0/Download/x.jpg", NSP_PATH_NORMAL, "");
    expect_cls("/0/Android", NSP_PATH_NORMAL, "");
    expect_cls("/0/Android/data", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/obb", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/media", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/data/com.other.app", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/0/Android/data/com.other.app/files/a.db", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/0/Android/obb/com.other.app", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/0/Android/media/com.other.app", NSP_PATH_ANDROID_MEDIA, "com.other.app");
    /* 包目录里的条目归应用自己管：改名限制只到包目录这一层 */
    expect_cls("/0/Android/media/com.other.app/a.mp3", NSP_PATH_NORMAL, "");
    expect_cls("/0/Android/media/com.other.app/sub/x.m4a", NSP_PATH_NORMAL, "");
    expect_cls("/0/Android/data/.nomedia", NSP_PATH_NORMAL, "");

    /* ---- A2. 折叠分类：内核对 /data/media 整棵树做 casefold（UTF8_NFDICF：
       NFD + 删 Default_Ignorable_Code_Point + 全量 casefold），所以带可忽略
       码点或大小写变体的写法在内核里就是同一个目录。分类必须同口径，否则
       同一路径会被判成普通目录而放行。 ---- */
    expect_cls("/0/Android/data\u200B", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/data\u200B/com.other.app", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/0/Android/obb\u200B", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/obb\u200B/com.other.app", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/0/Android/media\u200B", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/media\u200B/com.other.app", NSP_PATH_ANDROID_MEDIA, "com.other.app");
    expect_cls("/0/\u00ADAndroid/d\u034Fata", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/data\uFE0F", NSP_PATH_SKELETON, "");
    expect_cls("/0/Android/data\u2060/com.other.app/files/a.db", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/0/aNdRoId/DAta/com.other.app", NSP_PATH_OWNED, "com.other.app");
    /* U+180F 是唯一在本机上不折叠的候选码点：它在内核眼里是另一个名字，
       按普通路径处理，不得被折叠成 data。 */
    expect_cls("/0/Android/data\u180F", NSP_PATH_NORMAL, "");
    expect_cls("/0/Android/data\u180F/com.other.app", NSP_PATH_NORMAL, "");
    /* 顶层目录同样折叠：内核里 /DC\u200BIM 就是 /DCIM，结构规则照旧生效 */
    expect_cls("/0/DC\u200BIM", NSP_PATH_TOPLEVEL, "");
    expect_cls("/0/DCIM/a\u200B.jpg", NSP_PATH_NORMAL, "");
    expect_cls("/0/Android/data\u200B/.nomedia", NSP_PATH_NORMAL, "");
    /* 非折叠的普通名字不受影响：emoji ZWJ 序列里的 U+200D 只是名字的一部分 */
    expect_cls("/0/DCIM/\U0001F468\u200D\U0001F469\u200D\U0001F467.jpg", NSP_PATH_NORMAL, "");
    expect_cls("/0/Pictures/\U0001F468\u200D\U0001F469\u200D\U0001F467", NSP_PATH_NORMAL, "");
    /* user 层同样折叠："/<U+200B>0/..." 清理后就是 "/0/..."，首段不认出来
       就会漏掉容器判定，直接落到真实目录 */
    expect_cls("/\u200B0", NSP_PATH_USER_ROOT, "");
    expect_cls("/\u200B0/Android/data", NSP_PATH_SKELETON, "");
    expect_cls("/0\u200B/Android/data", NSP_PATH_SKELETON, "");
    expect_cls("/\u200B0/Android/obb", NSP_PATH_SKELETON, "");
    expect_cls("/\u200B0/Android/data\u200B", NSP_PATH_SKELETON, "");
    expect_cls("/\u200B0/Android/data/com.other.app", NSP_PATH_OWNED, "com.other.app");
    expect_cls("/\u200B0/Download", NSP_PATH_TOPLEVEL, "");
    expect_cls("/11\u2060/Android/data", NSP_PATH_SKELETON, "");
    /* 列举过滤判据与分类共用同一口径 */
    expect_container("/Android/data", true, false);
    expect_container("/Android/data/", true, false);
    expect_container("/Android/obb", true, true);
    expect_container("/Android/obb/", true, true);
    expect_container("/Android/data\u200B", true, false);
    expect_container("/Android/obb\u034F", true, true);
    expect_container("/Android/data\u200B/com.other.app", false, false);
    expect_container("/Android/media\u200B", false, false);

    /* ---- B. 系统身份（uid < 10000）全放行：AOSP 同口径 ---- */
    {
        NspAclIdentity id;
        memset(&id, 0, sizeof(id));
        id.uid = 1000;
        id.is_system = true;
        NspAclQuery q = {.uid = 1000, .path = "/0/Android/data/com.other.app", .op = NSP_ACL_OP_DELETE};
        expect_v("system 身份放行", fw_acl_decide(&q, &id), NSP_ACL_ALLOW);
    }

    /* ---- C. 他包私有目录：ENOENT（看不见），自己包放行 ---- */
    expect_v("他包 data → ENOENT",
             mkdecide("/0/Android/data/com.other.app/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.mine", false, true, true, 0, false),
             NSP_ACL_DENY_ENOENT);
    expect_v("自己包 data → ALLOW",
             mkdecide("/0/Android/data/com.mine/files/a.db", NSP_ACL_OP_GENERIC_READ, "com.mine",
                      false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("自己包（进程后缀 :push）→ ALLOW",
             mkdecide("/0/Android/data/com.mine/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.mine:push", false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("特权应用（platform 签名）→ ALLOW",
             mkdecide("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ, "com.priv", true,
                      true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("All files access（MANAGE_EXTERNAL_STORAGE）→ ALLOW",
             mkdecide_manage("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                             "com.installer.app", false, true, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("能装包（INSTALLER 档）读他包 obb → ALLOW",
             mkdecide_installer("/0/Android/obb/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                                "com.installer.app"),
             NSP_ACL_ALLOW);
    expect_v("能装包（INSTALLER 档）读他包 data → ENOENT",
             mkdecide_installer("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                                "com.installer.app"),
             NSP_ACL_DENY_ENOENT);
    /* 按包名白名单放行：命中者与 appops 授权无关；未列出的一律隔离，且匹配按调用方
       自身包名 —— 同 uid 的兄弟包不会被顺带放行。 */
    expect_v("白名单命中 → ALLOW",
             mkdecide_allow("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                            "com.allow.app"),
             NSP_ACL_ALLOW);
    expect_v("白名单未列出 → ENOENT",
             mkdecide_allow("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                            "com.mine"),
             NSP_ACL_DENY_ENOENT);
    expect_v("白名单命中且进程后缀 :push → ALLOW",
             mkdecide_allow("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                            "com.allow.app:push"),
             NSP_ACL_ALLOW);
    /* 能力总闸显式关（[GLOBAL] ALLOW_CROSS_APP_BY_CAPABILITY OFF）：持 All files
       access / 能装包也不再放行——这是"比原生更严"的显式选择。 */
    expect_v("能力总闸关（All files access）→ ENOENT",
             mkdecide_cap_off("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                              "com.installer.app", true, false),
             NSP_ACL_DENY_ENOENT);
    expect_v("能力总闸关（能装包）读 obb → ENOENT",
             mkdecide_cap_off("/0/Android/obb/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                              "com.plain.app", false, true),
             NSP_ACL_DENY_ENOENT);
    /* 同 uid 多包 = 同一 app 身份（Linux DAC 只认 uid）：系统里 MediaProvider 与
       DownloadsProvider 同宿于 android.process.media 这类结构，按包名比较会把它们
       误判成跨应用。不同 uid 照常 ENOENT。 */
    expect_v("同 uid 他包 data → ALLOW",
             mkdecide("/0/Android/data/com.shared.b/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.shared.a", false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("同 uid 他包 data 写入 → ALLOW",
             mkdecide("/0/Android/data/com.shared.b/files/new.db", NSP_ACL_OP_CREATE, "com.shared.a",
                      false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("不同 uid 他包 data → ENOENT",
             mkdecide("/0/Android/data/com.other.app/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.shared.a", false, true, true, 0, false),
             NSP_ACL_DENY_ENOENT);
    expect_v("无 All files access 的普通应用 → ENOENT",
             mkdecide_manage("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                             "com.installer.app", false, false, true, true, 0, false),
             NSP_ACL_DENY_ENOENT);
    expect_v("ALLOW_CROSS_APP_DATA ON → ALLOW",
             mkdecide("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ, "com.mine", false,
                      false, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("包名解析失败 → 放行（不能把应用挡在自己 data 外）",
             mkdecide("/0/Android/data/com.other.app/x", NSP_ACL_OP_GENERIC_READ, "unknown", false,
                      true, false, 0, false),
             NSP_ACL_ALLOW);

    /* ---- D. 骨架目录 /Android/data|obb|media：不可列举、不可增删改名 ---- */
    expect_v("骨架目录 readdir → EACCES",
             mkdecide("/0/Android/data", NSP_ACL_OP_READDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EACCES);
    expect_v("骨架目录 opendir → EACCES",
             mkdecide("/0/Android/obb", NSP_ACL_OP_OPENDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EACCES);
    /* 在 /Android/data 下建**自己的**包目录是允许的（AOSP：安装器就这么建），
       建他包目录则因他包私有目录不可见而 ENOENT。 */
    expect_v("骨架目录下建自己包目录 → ALLOW",
             mkdecide("/0/Android/data/com.mine", NSP_ACL_OP_MKDIR, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_ALLOW);
    expect_v("骨架目录下建他包目录 → ENOENT",
             mkdecide("/0/Android/data/com.other", NSP_ACL_OP_MKDIR, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_DENY_ENOENT);
    expect_v("骨架目录 rename → EPERM",
             mkdecide("/0/Android/data", NSP_ACL_OP_RENAME_SRC, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EPERM);
    expect_v("骨架目录 getattr → ALLOW",
             mkdecide("/0/Android/data", NSP_ACL_OP_GENERIC_READ, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_ALLOW);

    /* ---- D2. 折叠写法走同一条判定：分类认得出，判定就必须照样拦或放 ---- */
    expect_v("data\u200B opendir → EACCES",
             mkdecide("/0/Android/data\u200B", NSP_ACL_OP_OPENDIR, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_DENY_EACCES);
    expect_v("obb\u200B readdir → EACCES",
             mkdecide("/0/Android/obb\u200B", NSP_ACL_OP_READDIR, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_DENY_EACCES);
    expect_v("data\u200B 下他包子树 → ENOENT",
             mkdecide("/0/Android/data\u200B/com.other.app/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.mine", false, true, true, 0, false),
             NSP_ACL_DENY_ENOENT);
    expect_v("data\u200B 下自己包 → ALLOW",
             mkdecide("/0/Android/data\u200B/com.mine/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.mine", false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("能装包（INSTALLER 档）读他包 obb\u200B → ALLOW",
             mkdecide_installer("/0/Android/obb\u200B/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                                "com.installer.app"),
             NSP_ACL_ALLOW);
    expect_v("能装包（INSTALLER 档）读他包 data\u200B → ENOENT",
             mkdecide_installer("/0/Android/data\u200B/com.other.app/x", NSP_ACL_OP_GENERIC_READ,
                                "com.installer.app"),
             NSP_ACL_DENY_ENOENT);
    expect_v("user 层夹 ZWSP 的 data 列举 → EACCES",
             mkdecide("/\u200B0/Android/data", NSP_ACL_OP_OPENDIR, "com.mine", false, true, true,
                      0, true),
             NSP_ACL_DENY_EACCES);
    expect_v("user 层夹 ZWSP 的 obb 列举 → EACCES",
             mkdecide("/\u200B0/Android/obb", NSP_ACL_OP_OPENDIR, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_DENY_EACCES);
    expect_v("user 层夹 ZWSP 的他包子树 → ENOENT",
             mkdecide("/\u200B0/Android/data/com.other.app/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.mine", false, true, true, 0, false),
             NSP_ACL_DENY_ENOENT);
    expect_v("user 层夹 ZWSP 的自己包 → ALLOW",
             mkdecide("/\u200B0/Android/data/com.mine/files/a.db", NSP_ACL_OP_GENERIC_READ,
                      "com.mine", false, true, true, 0, false),
             NSP_ACL_ALLOW);
    /* 内核不折叠 U+180F：这条路在真机上落不到 Android/data，按普通路径处理 */
    expect_v("data\u180F opendir → ALLOW（内核不折叠）",
             mkdecide("/0/Android/data\u180F", NSP_ACL_OP_OPENDIR, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_ALLOW);
    /* 含可忽略码点的普通文件名不因折叠被拦 */
    expect_v("emoji ZWJ 文件读 → ALLOW",
             mkdecide("/0/DCIM/\U0001F468\u200D\U0001F469\u200D\U0001F467.jpg",
                      NSP_ACL_OP_GENERIC_READ, "com.mine", false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("emoji ZWJ 目录列举 → ALLOW",
             mkdecide("/0/Pictures/\U0001F468\u200D\U0001F469\u200D\U0001F467",
                      NSP_ACL_OP_OPENDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_ALLOW);

    /* ---- E. Android/media：不是私有目录（读放行），但该目录本身不可改名 ---- */
    expect_v("Android/media 读 → ALLOW",
             mkdecide("/0/Android/media/com.other.app/a.mp3", NSP_ACL_OP_GENERIC_READ, "com.mine",
                      false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("Android/media 写 → ALLOW",
             mkdecide("/0/Android/media/com.other.app/a.mp3", NSP_ACL_OP_WRITE_OPEN, "com.mine",
                      false, true, true, 0, false),
             NSP_ACL_ALLOW);
    expect_v("Android/media 自身 rename → EPERM",
             mkdecide("/0/Android/media", NSP_ACL_OP_RENAME_SRC, "com.mine", false, true, true, 0,
                      true),
             NSP_ACL_DENY_EPERM);
    expect_v("media 包目录 rename → EPERM",
             mkdecide("/0/Android/media/com.other.app", NSP_ACL_OP_RENAME_SRC, "com.mine", false,
                      true, true, 0, true),
             NSP_ACL_DENY_EPERM);
    /* 应用自己 tmp→rename 落盘：包目录里的条目改名必须过 */
    expect_v("media 包目录内条目 rename → ALLOW",
             mkdecide("/0/Android/media/com.other.app/a.mp3", NSP_ACL_OP_RENAME_SRC, "com.mine",
                      false, true, true, 0, false),
             NSP_ACL_ALLOW);

    /* ---- F. 顶层条目结构规则（AOSP isDirAccessAllowedForFuse）---- */
    expect_v("建默认目录（/DCIM）→ ALLOW",
             mkdecide("/0/DCIM", NSP_ACL_OP_MKDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_ALLOW);
    expect_v("建非默认目录（/MyStuff）→ EACCES",
             mkdecide("/0/MyStuff", NSP_ACL_OP_MKDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EACCES);
    /* AOSP 旁路 shouldBypassFuseRestrictions()：持有 All files access 的应用在整段
       结构规则之前就被放行（原生系统里它压根不经过 MediaProvider 的 FUSE）。只放开
       创建——删除/改名仍按结构规则拒。 */
    expect_v("All files access 建非默认目录（/MyStuff）→ ALLOW",
             mkdecide_manage("/0/MyStuff", NSP_ACL_OP_MKDIR, "com.installer.app", false, true, true,
                             true, 0, true),
             NSP_ACL_ALLOW);
    expect_v("All files access 删顶层目录 → 仍 EACCES",
             mkdecide_manage("/0/Download", NSP_ACL_OP_RMDIR, "com.installer.app", false, true, true,
                             true, 0, true),
             NSP_ACL_DENY_EACCES);
    expect_v("删顶层目录 → EACCES",
             mkdecide("/0/Download", NSP_ACL_OP_RMDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EACCES);
    expect_v("顶层目录改名 → EPERM",
             mkdecide("/0/Download", NSP_ACL_OP_RENAME_SRC, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EPERM);
    expect_v("顶层目录内建文件 → ALLOW",
             mkdecide("/0/Download/a.bin", NSP_ACL_OP_CREATE, "com.mine", false, true, true, 0,
                      false),
             NSP_ACL_ALLOW);

    /* ---- G. 卷根：不可列举，可 stat；access 的 W_OK 拒 ---- */
    expect_v("用户根 readdir → ALLOW（/sdcard 本体必须可列举）",
             mkdecide("/0", NSP_ACL_OP_READDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_ALLOW);
    expect_v("用户根 rename → EPERM",
             mkdecide("/0", NSP_ACL_OP_RENAME_SRC, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EPERM);
    expect_v("卷根 readdir → EACCES",
             mkdecide("/", NSP_ACL_OP_READDIR, "com.mine", false, true, true, 0, true),
             NSP_ACL_DENY_EACCES);
    expect_v("卷根 getattr → ALLOW",
             mkdecide("/0", NSP_ACL_OP_GENERIC_READ, "com.mine", false, true, true, 0, true),
             NSP_ACL_ALLOW);
    expect_v("卷根 access(W_OK) → EACCES",
             mkdecide("/", NSP_ACL_OP_ACCESS, "com.mine", false, true, true, W_OK, true),
             NSP_ACL_DENY_EACCES);
    expect_v("卷根 access(X_OK) → ALLOW",
             mkdecide("/0", NSP_ACL_OP_ACCESS, "com.mine", false, true, true, X_OK, true),
             NSP_ACL_ALLOW);

    /* ---- H. access(2) 语义：MS_NOEXEC 下普通文件不可执行 ---- */
    expect_v("普通文件 access(X_OK) → EACCES",
             mkdecide("/0/Download/a.bin", NSP_ACL_OP_ACCESS, "com.mine", false, true, true, X_OK,
                      false),
             NSP_ACL_DENY_EACCES);
    expect_v("普通目录 access(X_OK) → ALLOW",
             mkdecide("/0/Download", NSP_ACL_OP_ACCESS, "com.mine", false, true, true, X_OK, true),
             NSP_ACL_ALLOW);
    expect_v("普通文件 access(F_OK) → ALLOW",
             mkdecide("/0/Download/a.bin", NSP_ACL_OP_ACCESS, "com.mine", false, true, true, F_OK,
                      false),
             NSP_ACL_ALLOW);

    /* ---- I. errno 映射（三码不混用）---- */
    expect_v("errno ENOENT", (NspAclVerdict)(fw_acl_errno(NSP_ACL_DENY_ENOENT) == -ENOENT ? NSP_ACL_ALLOW : NSP_ACL_DENY_EPERM), NSP_ACL_ALLOW);
    expect_v("errno ALLOW=0", (NspAclVerdict)(fw_acl_errno(NSP_ACL_ALLOW) == 0 ? NSP_ACL_ALLOW : NSP_ACL_DENY_EPERM), NSP_ACL_ALLOW);
    if (fw_acl_errno(NSP_ACL_DENY_EACCES) != -EACCES || fw_acl_errno(NSP_ACL_DENY_EPERM) != -EPERM) {
        g_fail++;
        printf("❌ errno 映射: EACCES/EPERM 不对\n");
    } else {
        g_pass++;
    }

    /* ---- J. 生产入口 fw_acl_check（含身份组装与测试 uid 钩子）---- */
    g_stub_pkg[0] = '\0';
    g_stub_priv = false;
    g_stub_isolated = true;
    fw_acl_set_test_uid(10123);
    snprintf(g_stub_pkg, sizeof(g_stub_pkg), "%s", "com.mine");
    int rc_own = fw_acl_check(10123, 0, "/0/Android/data/com.mine/x", NSP_ACL_OP_GENERIC_READ, false, 0);
    if (rc_own != 0) {
        g_fail++;
        printf("❌ check: 自己包应放行，实际 rc=%d\n", rc_own);
    } else {
        g_pass++;
    }
    int rc_other = fw_acl_check(10123, 0, "/0/Android/data/com.other/y", NSP_ACL_OP_GENERIC_READ, false, 0);
    if (rc_other != -ENOENT) {
        g_fail++;
        printf("❌ check: 他包应 -ENOENT，实际 rc=%d\n", rc_other);
    } else {
        g_pass++;
    }
    /* 已按身份或目录结构获准的操作不应等待能力查询。 */
    const char* independent[] = {
        "/0/Android/data/com.mine/a",
        "/0/Android/obb/com.mine/a",
        "/0/Android/data/com.shared.a/a",
    };
    for (size_t i = 0; i < sizeof(independent) / sizeof(independent[0]); i++) {
        g_cap_queries = 0;
        int rc = fw_acl_check(10123, 0, independent[i], NSP_ACL_OP_GENERIC_READ, false, 0);
        if (rc != 0 || g_cap_queries != 0) {
            g_fail++;
            printf("❌ 已获准路径依赖能力查询: %s rc=%d queries=%u\n", independent[i], rc,
                   g_cap_queries);
        } else {
            g_pass++;
        }
    }
    g_cap_queries = 0;
    int rc_default = fw_acl_check(10123, 0, "/0/Download", NSP_ACL_OP_MKDIR, true, 0);
    if (rc_default != 0 || g_cap_queries != 0) {
        g_fail++;
        printf("❌ 默认顶层目录依赖能力查询: rc=%d queries=%u\n", rc_default, g_cap_queries);
    } else {
        g_pass++;
    }
    const struct {
        const char* path;
        NspAclOp op;
        bool manage, installer;
        int rc;
        unsigned queries;
    } dependent[] = {
        {"/0/Android/data/com.other/x", NSP_ACL_OP_GENERIC_READ, false, false, -ENOENT, 2},
        {"/0/Android/data/com.other/x", NSP_ACL_OP_GENERIC_READ, true, false, 0, 1},
        {"/0/Android/obb/com.other/x", NSP_ACL_OP_GENERIC_READ, false, true, 0, 2},
        {"/0/Android/data/com.other/x", NSP_ACL_OP_GENERIC_READ, false, true, -ENOENT, 2},
        {"/0/Tencent", NSP_ACL_OP_MKDIR, false, false, -EACCES, 1},
        {"/0/Tencent", NSP_ACL_OP_MKDIR, true, false, 0, 1},
    };
    for (size_t i = 0; i < sizeof dependent / sizeof dependent[0]; i++) {
        g_stub_manage_external = dependent[i].manage;
        g_stub_installer = dependent[i].installer;
        g_cap_queries = 0;
        int rc = fw_acl_check(10123, 0, dependent[i].path, dependent[i].op, true, 0);
        if (rc != dependent[i].rc || g_cap_queries != dependent[i].queries) {
            g_fail++;
            printf("❌ 能力依赖路径: %s rc=%d queries=%u，预期 %d/%u\n",
                   dependent[i].path, rc, g_cap_queries, dependent[i].rc, dependent[i].queries);
        } else {
            g_pass++;
        }
    }
    g_stub_manage_external = g_stub_installer = false;
    fw_acl_set_test_uid(0);

    case_repair_storage_toplevel();

    printf("fw_acl 驱动: %d 通过 / %d 失败\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
