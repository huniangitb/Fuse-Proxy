/*
 * fw_acl.c — 访问控制唯一判定点（对齐 Android 原生 FUSE 的 userspace 策略层）
 *
 * 设计纪律：
 *   1. 只有 fw_acl_decide 一份判定表；回调与 fw_route 不得各自写 if。
 *   2. 分类用「路径形态」而不是散落字符串比较：卷根 / 骨架目录 / 他包私有
 *      目录 / Android/media / 顶层条目，集中在本文件。
 *   3. 数据来源（包名、特权、appops）与判定解耦：身份由 fw_acl_identity 组装，
 *      纯函数 fw_acl_decide 只吃 NspAclIdentity，可在宿主直编单测。
 */
#include "fw_acl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fw_pkg.h"
#include "fw_rules.h" /* fw_rules_cross_app_isolated：隔离开关唯一出处 */
#include "nsp_log.h"

/* AOSP FuseDaemon.cpp: AID_APP_START */
#define NSP_ACL_AID_APP_START 10000u

/* AOSP MediaStore DEFAULT_FOLDER_NAMES（12 项 + Android）。
   顶层目录的结构规则只认这张表——表与 AOSP 同步，不在别处硬编码名字。 */
static const char* const k_default_toplevel[] = {
    "Alarms",    "Android",     "Audiobooks", "DCIM",    "Documents",
    "Download",  "Movies",      "Music",      "Notifications",
    "Pictures",  "Podcasts",    "Recordings", "Ringtones",
};

/* ---- 与内核 casefold 对齐的字面量比较 ----

   /data/media 整棵树带 f2fs casefold 属性，内核按 UTF8_NFDICF 比名字
   （NFD + 删除 Default_Ignorable_Code_Point + 全量 casefold），因此
   "data\u200B" 与 "data" 在内核看来是同一个目录；而本文件的分类若只做
   strncasecmp，同一个路径就会被判成普通目录而放行——判定与解析对名字的
   理解不一致，正是绕过访问控制的形态。

   表按本机内核 UTF8_NFDICF 的实测边界枚举（43 个候选码点逐一验证）：唯一
   与 Unicode 表不同的条目是**不含 U+180F**（本机上它是唯一不折叠的候选）。
   这里的比较只服务"与固定字面量比名字"，不改变段切分、也不改动路径本身：
   含可忽略码点的普通文件名（emoji ZWJ 序列里的 U+200D 之类）照常是普通
   名字，不会被拒绝，也不会被当成别的目录。 */
static const uint32_t k_acl_ignorable[][2] = {
    {0x00AD, 0x00AD},   {0x034F, 0x034F},   {0x061C, 0x061C},   {0x115F, 0x1160},
    {0x17B4, 0x17B5},   {0x180B, 0x180E},   {0x200B, 0x200F},   {0x202A, 0x202E},
    {0x2060, 0x206F},   {0x3164, 0x3164},   {0xFE00, 0xFE0F},   {0xFEFF, 0xFEFF},
    {0xFFA0, 0xFFA0},   {0xFFF0, 0xFFF8},   {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
    {0xE0000, 0xE0FFF},
};

/* 折叠比较的哨兵：EOF 表示比完，INVALID 表示路径里出现内核同样不接受的名字
   （非法 UTF-8 / 过长编码 / 代理区），它与任何码点都不相等——这种名字不可能
   与固定字面量等价，按不等处理即不额外放宽。 */
#define ACL_CP_EOF 0u
#define ACL_CP_INVALID 0xFFFFFFFFu

static bool acl_cp_is_ignorable(uint32_t cp) {
    for (size_t i = 0; i < sizeof(k_acl_ignorable) / sizeof(k_acl_ignorable[0]); i++) {
        if (cp >= k_acl_ignorable[i][0] && cp <= k_acl_ignorable[i][1]) return true;
    }
    return false;
}

/* 取下一个折叠后的码点：跳过默认可忽略码点，ASCII 大写折小写，NFD/casefold
   后能落到 ASCII 的非 ASCII 码点单独映射（U+212A 开尔文符号 NFD 成 K，
   U+017F 长 s casefold 成 s）；其余非 ASCII 码点原样保留——它们折叠后仍非
   ASCII，与全为 ASCII 的字面量不可能相等。返回下一个位置。 */
static const char* acl_fold_next(const char* p, const char* end, uint32_t* out) {
    while (p < end) {
        const unsigned char* s = (const unsigned char*)p;
        uint32_t cp;
        size_t n;
        if (s[0] < 0x80) {
            cp = s[0];
            n = 1;
        } else if ((s[0] & 0xE0) == 0xC0) {
            cp = s[0] & 0x1Fu;
            n = 2;
        } else if ((s[0] & 0xF0) == 0xE0) {
            cp = s[0] & 0x0Fu;
            n = 3;
        } else if ((s[0] & 0xF8) == 0xF0) {
            cp = s[0] & 0x07u;
            n = 4;
        } else {
            p++;
            *out = ACL_CP_INVALID;
            return p;
        }
        if ((size_t)(end - p) < n) {
            *out = ACL_CP_INVALID;
            return end;
        }
        for (size_t i = 1; i < n; i++) {
            if ((s[i] & 0xC0) != 0x80) {
                p++;
                *out = ACL_CP_INVALID;
                return p;
            }
            cp = (cp << 6) | (s[i] & 0x3Fu);
        }
        p += n;
        if ((n == 2 && cp < 0x80) || (n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) ||
            (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) {
            *out = ACL_CP_INVALID;
            return p;
        }
        if (acl_cp_is_ignorable(cp)) continue;
        if (cp >= 'A' && cp <= 'Z') cp += (uint32_t)('a' - 'A');
        else if (cp == 0x212A) cp = 'k';
        else if (cp == 0x017F) cp = 's';
        *out = cp;
        return p;
    }
    *out = ACL_CP_EOF;
    return p;
}

/* 段与固定字面量是否等价：两侧都折叠后逐码点比较。 */
static bool acl_seg_eq(const char* seg, size_t len, const char* lit) {
    const char* p = seg;
    const char* pend = seg + len;
    const char* q = lit;
    const char* qend = lit + strlen(lit);
    for (;;) {
        uint32_t a = ACL_CP_EOF;
        uint32_t b = ACL_CP_EOF;
        p = acl_fold_next(p, pend, &a);
        q = acl_fold_next(q, qend, &b);
        if (a == ACL_CP_EOF || b == ACL_CP_EOF) return a == b;
        if (a != b) return false;
    }
}

static bool acl_is_default_toplevel(const char* name, size_t len) {
    for (size_t i = 0; i < sizeof(k_default_toplevel) / sizeof(k_default_toplevel[0]); i++) {
        if (acl_seg_eq(name, len, k_default_toplevel[i])) return true;
    }
    return false;
}

/* 段是否为十进制 <user_id>：折叠后再看，默认可忽略码点不算数。不折叠会把
   "/<U+200B>0/Android/data" 判成普通目录——那条路径清理后就是真实的
   "0/Android/data"，即容器本身。 */
static bool acl_seg_is_user_id(const char* seg, const char* end) {
    bool any = false;
    const char* c = seg;
    while (c < end) {
        uint32_t cp = ACL_CP_INVALID;
        const char* next = acl_fold_next(c, end, &cp);
        if (cp == ACL_CP_EOF) break;
        if (cp == ACL_CP_INVALID || cp < '0' || cp > '9') return false;
        any = true;
        c = next;
    }
    return any;
}

/* 跳过路径开头的可选 "/<user_id>" 段（v1 挂载点 = /storage/emulated，
   应用看到的是 "/0/..."）。返回指向剩余部分的指针（可能指向结尾 '\0'）。 */
static const char* acl_skip_user_layer(const char* p) {
    while (*p == '/') p++;
    const char* seg = p;
    const char* e = p;
    while (*e && *e != '/') e++;
    if (e == seg) return p; /* 空段 */
    if (!acl_seg_is_user_id(seg, e)) return p; /* 非纯数字：不是 user 层 */
    /* 纯数字首段即 <user_id> 层（v1 挂载点 /storage/emulated 下应用只看到
       "/0/..."）；"\0" 或 "/" 结尾时它是卷根本身，剥完指向结尾 → 分类为 ROOT。 */
    const char* q = e;
    while (*q == '/') q++;
    return q;
}

/* 取下一段（不含 '/'），返回下一段起点；*len 为段长。 */
static const char* acl_next_seg(const char* p, const char** seg, size_t* len) {
    while (*p == '/') p++;
    *seg = p;
    size_t n = 0;
    while (p[n] && p[n] != '/') n++;
    *len = n;
    p += n;
    while (*p == '/') p++;
    return p;
}

NspPathClass fw_acl_classify(const char* path, char* owner_pkg, size_t size) {
    if (owner_pkg && size) owner_pkg[0] = '\0';
    if (!path) return NSP_PATH_NORMAL;
    /* 卷根 "/" 与用户根 "/0" 必须分开：应用天天列举 /sdcard（= "/0"），
       而 AOSP 只禁列举**卷根**（那一层只列出 "0"）。 */
    const char* p = path;
    while (*p == '/') p++;
    if (!*p) return NSP_PATH_ROOT;
    {
        const char* e = p;
        while (*e && *e != '/') e++;
        if (acl_seg_is_user_id(p, e)) {
            const char* q = e;
            while (*q == '/') q++;
            if (!*q) return NSP_PATH_USER_ROOT;
            p = q;
        }
    }
    if (!*p) return NSP_PATH_USER_ROOT;

    const char* seg1;
    size_t len1;
    p = acl_next_seg(p, &seg1, &len1);
    if (len1 == 0) return NSP_PATH_ROOT;

    if (!acl_seg_eq(seg1, len1, "Android")) {
        /* 一级条目 → TOPLEVEL；还有后续段 → NORMAL */
        return *p ? NSP_PATH_NORMAL : NSP_PATH_TOPLEVEL;
    }

    const char* seg2;
    size_t len2;
    const char* after2 = acl_next_seg(p, &seg2, &len2);
    if (len2 == 0) return NSP_PATH_NORMAL; /* "/Android" 本身 */

    const bool is_data = acl_seg_eq(seg2, len2, "data");
    const bool is_obb = acl_seg_eq(seg2, len2, "obb");
    const bool is_media = acl_seg_eq(seg2, len2, "media");
    if (!is_data && !is_obb && !is_media) return NSP_PATH_NORMAL;
    if (!*after2) return NSP_PATH_SKELETON; /* /Android/data 等骨架目录本身 */

    const char* seg3;
    size_t len3;
    const char* after3 = acl_next_seg(after2, &seg3, &len3);
    if (len3 == 0) return NSP_PATH_NORMAL;

    if (is_media) {
        /* 只到包目录这一层：AOSP 的改名限制作用在 /Android/media/<pkg> 本身，
           包目录里的条目归应用自己管（应用普遍先写 tmp 再 rename 落盘，覆盖整棵
           子树等于把它自己的保存动作挡掉）。后代按普通路径裁决，也不写 owner_pkg
           ——那一位只属于上面两种包目录分类。 */
        if (*after3) return NSP_PATH_NORMAL;
        if (owner_pkg && size) {
            size_t n = len3 < size - 1 ? len3 : size - 1;
            memcpy(owner_pkg, seg3, n);
            owner_pkg[n] = '\0';
        }
        return NSP_PATH_ANDROID_MEDIA;
    }

    /* .nomedia 不是包名：AOSP 明确把它当普通条目放行 */
    if (acl_seg_eq(seg3, len3, ".nomedia")) return NSP_PATH_NORMAL;

    if (owner_pkg && size) {
        size_t n = len3 < size - 1 ? len3 : size - 1;
        memcpy(owner_pkg, seg3, n);
        owner_pkg[n] = '\0';
    }
    (void)after3;
    return NSP_PATH_OWNED;
}

/* **默认目录**（k_default_toplevel 表内那 12 个）的规范权限：drwxrws---（02770）。
   AOSP 的 /data/media/0 就是 2770：0770 的读写位之外还带 setgid，让同组进程新建
   内容自动继承 media_rw；默认目录缺了 setgid 的 0770 不合规，0700 这类更是损坏，
   会被体检改回来。用户自建目录不按这个值判（见 fw_acl_user_toplevel_odd）。 */
#define NSP_ACL_TOPLEVEL_EXPECT_MODE 02770
/* 厂商容器目录（vold/ROM 建）用 2771：setgid + 组执行位，典型是 Android、
   小米 HyperOS 的 HyperOS_Sandbox。这类不是用户目录，权限由厂商定，体检不告警。 */
#define NSP_ACL_VENDOR_CONTAINER_MODE 02771
/* 用户/应用自建目录的「正常形态」：真机实测 /data/media/0 下一级目录里，用户建的
   就是 0700（应用私有）/ 2700（带 setgid）/ 0770（默认 umask 007）/ 2770（继承
   /data/media/0 的 setgid）四种——差别只在有没有 setgid、组有没有权限，都是合法
   选择，daemon 也没有依据替用户改。故判据不看「等不等于 2770」，只看两条真异常：
   属主自己都不能 rwx（0500/0000 这类，目录等于废的）、other 有**写**位（0757/0777，
   共享存储里等于允许任何应用往目录里投放文件）。只读暴露（0755/2755/2775，other
   仅 r-x）不算异常：文件自身的权限仍然管得住内容，拿它报 WRN 只会给测试夹具和
   用工具建目录的用户刷屏。实测两台设备 27 + 3 个用户目录全部落在正常形态内
   （旧判据把 0770 也报成不合规，一次启动刷 27 条 WRN）。
   真异常仍逐目录一条，故保留折叠上限：前 3 条带路径 + 一条汇总计数。 */
#define FW_ACL_TOPLEVEL_WRN_DETAIL_MAX 3

/* 用户/应用自建目录的权限是否**真异常**（见上面的正常形态）。只认两条：
   属主缺 rwx——目录对自己都进不去/写不了，等于废的；other 有写位——在共享存储里
   等于允许任何应用往里投放/替换文件。setgid 有无、组权限多少、other 只读都不算。 */
static bool fw_acl_user_toplevel_odd(mode_t cur) {
    return (cur & 0700) != 0700 || (cur & 0002) != 0;
}

/* 启动期体检：<base>/<uid> 下一级目录的权限是否符合规范。
   - 名字在 k_default_toplevel 表内（Android 除外，见下）且 mode 不是 02770：
     记 WRN 并改回 02770——这些目录的权限是被写坏的，不是用户设的；
   - 其余名字：不自动改，只在**真异常**时记 WRN（判据见下面
     fw_acl_user_toplevel_odd()）。非默认名字是用户自己建的目录，权限是用户/应用
     的选择，daemon 没有依据替他改；0700/2700/0770/2770 是实测的正常形态，
     0755/2775 这类只读暴露也不算异常，都不报。
     真异常仍逐条一条，故只报前 FW_ACL_TOPLEVEL_WRN_DETAIL_MAX 条 + 一条汇总计数。
   厂商容器目录（vold/ROM 建，2771）不在修正范围内：它们是骨架/沙箱容器
   （如 Android 与 HyperOS_Sandbox），由厂商定权限，与那 12 个用户目录不是
   一回事。挂载点尚未就绪（opendir 失败）时静默跳过：这是体检，不是依赖。 */
void fw_acl_repair_storage_toplevel(const char* base) {
    if (!base || !base[0]) return;
    DIR* vol = opendir(base);
    if (!vol) return;
    unsigned nondefault_offenders = 0;
    struct dirent* ve;
    while ((ve = readdir(vol)) != NULL) {
        /* 卷根下只有 <uid> 数字目录，其余（lost+found 之类）不归本模块管 */
        if (ve->d_name[0] < '0' || ve->d_name[0] > '9') continue;
        const char* c = ve->d_name;
        bool all_digits = true;
        for (; *c; c++)
            if (*c < '0' || *c > '9') all_digits = false;
        if (!all_digits) continue;
        char udir[PATH_MAX];
        if (snprintf(udir, sizeof(udir), "%s/%s", base, ve->d_name) >= (int)sizeof(udir)) continue;
        DIR* ud = opendir(udir);
        if (!ud) continue;
        struct dirent* de;
        while ((de = readdir(ud)) != NULL) {
            if (de->d_name[0] == '.' &&
                (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
                continue;
            char cpath[PATH_MAX];
            if (snprintf(cpath, sizeof(cpath), "%s/%s", udir, de->d_name) >= (int)sizeof(cpath))
                continue;
            struct stat st;
            if (lstat(cpath, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
            mode_t cur = st.st_mode & 07777;
            if (acl_seg_eq(de->d_name, strlen(de->d_name), "Android")) continue;
            if (!acl_is_default_toplevel(de->d_name, strlen(de->d_name))) {
                /* 2771：vold/ROM 建的沙箱容器（如小米 HyperOS_Sandbox），权限由
                   厂商定，合法值，不告警。默认目录损坏成 2771 仍走下面的修正。 */
                if (cur != NSP_ACL_VENDOR_CONTAINER_MODE && fw_acl_user_toplevel_odd(cur) &&
                    ++nondefault_offenders <= FW_ACL_TOPLEVEL_WRN_DETAIL_MAX)
                    LOG_WRN("顶层目录权限异常（用户目录，不自动修正）: path=%s 当前=%04o "
                            "（正常形态 0700/0770/2700/2770）",
                            cpath, (unsigned)cur);
                continue;
            }
            if (cur == NSP_ACL_TOPLEVEL_EXPECT_MODE) continue;
            LOG_WRN("顶层目录权限异常: path=%s 当前=%04o 期望=%04o，按期望值修正", cpath,
                    (unsigned)cur, (unsigned)NSP_ACL_TOPLEVEL_EXPECT_MODE);
            if (chmod(cpath, NSP_ACL_TOPLEVEL_EXPECT_MODE) != 0)
                LOG_WRN("顶层目录权限修正失败: path=%s errno=%d (%s)", cpath, errno,
                        strerror(errno));
        }
        closedir(ud);
    }
    closedir(vol);
    if (nondefault_offenders > FW_ACL_TOPLEVEL_WRN_DETAIL_MAX)
        LOG_WRN("另有 %u 个用户顶层目录权限异常（同一体检，不自动修正、未逐条列出）",
                nondefault_offenders - FW_ACL_TOPLEVEL_WRN_DETAIL_MAX);
}

/* 存储结构条目：卷根、用户根、/Android/{data,obb,media} 本身、用户根下一级条目。
   这些条目的 mode 由存储层决定，不属于任何一个应用；调用方对它们的 mode/属主
   变更一律丢弃（见 vfs_chmod/vfs_chown），与 AOSP 的 handle_setattr 一致。 */
bool fw_acl_is_structure_entry(const char* path) {
    NspPathClass cls = fw_acl_classify(path, nullptr, 0);
    return cls == NSP_PATH_ROOT || cls == NSP_PATH_USER_ROOT || cls == NSP_PATH_SKELETON ||
           cls == NSP_PATH_TOPLEVEL;
}

int fw_acl_errno(NspAclVerdict v) {
    switch (v) {
    case NSP_ACL_ALLOW: return 0;
    case NSP_ACL_DENY_ENOENT: return -ENOENT;
    case NSP_ACL_DENY_EACCES: return -EACCES;
    case NSP_ACL_DENY_EPERM: return -EPERM;
    }
    return -EACCES;
}

/* 包名基础名比较（调用方 cmdline 可能带 ":push" 之类进程后缀，而
   /Android/data 下的目录名恒为包名本身）。与 fw_rules 的 br_pkg_same_base
   同口径，但 ACL 不得反向依赖规则引擎内部实现，故各自持有一份最小实现。 */
static bool acl_pkg_same_base(const char* a, const char* b) {
    if (!a || !b) return false;
    size_t la = strcspn(a, ":");
    size_t lb = strcspn(b, ":");
    return la == lb && la > 0 && strncmp(a, b, la) == 0;
}

/* 该目录属主包是否与调用方同 uid（同 uid 多包 = 同一 app 身份，见
   fw_acl_decide 的 NSP_PATH_OWNED 分支）。packages.list 里查不到该包 → false，
   维持原判定（不额外放行）。 */
static bool acl_owner_shares_uid(const char* owner_pkg, uid_t uid) {
    uid_t owner_uid = 0;
    return owner_pkg && owner_pkg[0] && fw_pkg_uid_for_package(owner_pkg, &owner_uid) &&
           owner_uid == uid;
}

static bool acl_op_is_create_like(NspAclOp op) {
    return op == NSP_ACL_OP_CREATE || op == NSP_ACL_OP_MKDIR || op == NSP_ACL_OP_MKNOD ||
           op == NSP_ACL_OP_SYMLINK || op == NSP_ACL_OP_LINK;
}

static bool acl_op_is_destroy_like(NspAclOp op) {
    return op == NSP_ACL_OP_DELETE || op == NSP_ACL_OP_RMDIR;
}

static bool acl_op_is_rename(NspAclOp op) {
    return op == NSP_ACL_OP_RENAME_SRC || op == NSP_ACL_OP_RENAME_DST;
}

/* 目标是否落在 obb 私有目录里（对齐 AOSP 的 isObbOrChildRelativePath）：能力档里
   的 installer 只放行 obb，data 一律按未授权处理。段比较同样走折叠，
   否则 "obb\u200B" 这类与内核等价的写法会把 data 子树冒充成 obb。 */
static bool acl_path_in_obb(const char* path) {
    const char* p = acl_skip_user_layer(path);
    const char* seg = nullptr;
    size_t len = 0;
    p = acl_next_seg(p, &seg, &len);
    if (!acl_seg_eq(seg, len, "Android")) return false;
    p = acl_next_seg(p, &seg, &len);
    if (!acl_seg_eq(seg, len, "obb")) return false;
    return *p != '\0';
}

/* 列举过滤用：sub_path 是否是 Android 私有容器本身（/Android/data 或
   /Android/obb，允许尾部 '/'）。与分类同口径折叠，否则同一个容器换个
   "与内核等价"的写法，列举侧就认不出来、跨应用过滤整段失效。 */
bool fw_acl_is_android_container(const char* sub_path, bool* is_obb) {
    if (is_obb) *is_obb = false;
    if (!sub_path) return false;
    const char* p = acl_skip_user_layer(sub_path);
    const char* seg = nullptr;
    size_t len = 0;
    p = acl_next_seg(p, &seg, &len);
    if (!acl_seg_eq(seg, len, "Android")) return false;
    p = acl_next_seg(p, &seg, &len);
    const bool obb = acl_seg_eq(seg, len, "obb");
    if (!obb && !acl_seg_eq(seg, len, "data")) return false;
    if (*p != '\0') return false;
    if (is_obb) *is_obb = obb;
    return true;
}

/* 跨应用放行档位判定：排序只有一份（fw_rules.h 的 nsp_xapp_access_of），这里
   只把身份字段搬过去，不另写一套 if 链。 */
static bool acl_xapp_allowed(const NspAclIdentity* id, bool is_obb) {
    NspXAppFacts f;
    memset(&f, 0, sizeof f);
    f.whitelisted = id->cross_app_allowed;
    f.privileged = id->privileged;
    f.gate = id->cross_app_by_capability;
    f.manage_external = id->manage_external;
    f.installer = id->installer;
    f.is_obb = is_obb;
    return nsp_xapp_access_of(&f) != NSP_XAPP_NONE;
}

NspAclVerdict fw_acl_decide(const NspAclQuery* q, const NspAclIdentity* id) {
    if (!q || !id || !q->path) return NSP_ACL_ALLOW;

    /* AOSP: uid < AID_APP_START 或 daemon 自身 uid → 全放行 */
    if (id->is_system) return NSP_ACL_ALLOW;

    char owner[128];
    NspPathClass cls = fw_acl_classify(q->path, owner, sizeof(owner));

    switch (cls) {
    case NSP_PATH_ROOT:
        /* 应用不得列举卷根（只能按已知 user id 进入）；lookup/stat 放行。
           AOSP pf_access 对卷根的 X_OK 特判放行、列举拒绝。 */
        if (q->op == NSP_ACL_OP_OPENDIR || q->op == NSP_ACL_OP_READDIR)
            return NSP_ACL_DENY_EACCES;
        if (q->op == NSP_ACL_OP_ACCESS && (q->access_mask & W_OK)) return NSP_ACL_DENY_EACCES;
        return NSP_ACL_ALLOW;

    case NSP_PATH_USER_ROOT:
        /* 用户根（/sdcard 本体）：可列举、可 stat；不可删/改名（AOSP 的顶层结构规则
           从这一层开始生效，具体条目由 TOPLEVEL 分支处理）。 */
        if (q->op == NSP_ACL_OP_RMDIR || q->op == NSP_ACL_OP_RENAME_SRC)
            return NSP_ACL_DENY_EPERM;
        return NSP_ACL_ALLOW;

    case NSP_PATH_SKELETON:
        /* /Android/data、/Android/obb、/Android/media 本身：不可列举、不可增删改名 */
        if (q->op == NSP_ACL_OP_OPENDIR || q->op == NSP_ACL_OP_READDIR)
            return NSP_ACL_DENY_EACCES;
        if (acl_op_is_create_like(q->op) || acl_op_is_destroy_like(q->op) ||
            acl_op_is_rename(q->op))
            return NSP_ACL_DENY_EPERM;
        return NSP_ACL_ALLOW;

    case NSP_PATH_OWNED:
        /* 他包私有目录：看不见（AOSP 一律 ENOENT）。自己包 / 同 uid 包 /
           白名单包（[GLOBAL] ALLOW_CROSS_APP_PKGS）/ 特权签名 / 能力档（见
           nsp_xapp_access_of 的排序）放行。 */
        /* 包名解析不出来时一律放行：ACL 是「多一道门」，不能变成单点故障。
           与 fw_rules 的跨应用隔离同口径（current_pkg 为 system/unknown 即不隔离），
           否则解析失败会把应用挡在自己的 data 目录外（真实故障，比越权更难排查）。 */
        if (!id->pkg_known) return NSP_ACL_ALLOW;
        if (owner[0] && acl_pkg_same_base(owner, id->pkg)) return NSP_ACL_ALLOW;
        /* 同一 uid 内的多个包（sharedUserId，或系统同进程宿主如 MediaProvider 与
           DownloadProvider 共用 android.process.media）在 Linux DAC 里本就是同一个
           app 身份：/Android/data/<包> 的属主 uid 等于调用方 uid。只按包名比较会把
           它们误判成跨应用（现场表现：下载器读不到 Downloads 的私有目录，ENOENT）。 */
        if (owner[0] && acl_owner_shares_uid(owner, q->uid)) return NSP_ACL_ALLOW;
        if (acl_xapp_allowed(id, acl_path_in_obb(q->path))) return NSP_ACL_ALLOW;
        /* 隔离开关沿用既有配置口径（默认生效）；关闭时按旧行为放行，
           否则这条 AOSP 默认会让 ALLOW_CROSS_APP_DATA ON 的用户突然失效。 */
        return id->cross_app_isolated ? NSP_ACL_DENY_ENOENT : NSP_ACL_ALLOW;

    case NSP_PATH_ANDROID_MEDIA:
        /* AOSP：Android/media 不是私有目录（读放行）；但包目录本身不可改名 */
        if (acl_op_is_rename(q->op)) return NSP_ACL_DENY_EPERM;
        return NSP_ACL_ALLOW;

    case NSP_PATH_TOPLEVEL:
        /* 顶层条目的结构规则（AOSP isDirAccessAllowedForFuse）：
           - 只能建默认目录；- 任何顶层目录不可删；- 顶层目录不可改名。
           建目录另有一条 AOSP 旁路：isDirAccessAllowedForFuse 在整段结构规则之前
           先问 shouldBypassFuseRestrictions()，命中即放行——原生系统里持有
           All files access 的应用根本不经过 MediaProvider 的 FUSE（vold 给它的是
           lowerfs 直通视图），结构规则对它从来没有生效过。本项目把所有应用都收进
           自己的代理视图，这条旁路必须由这里补回来，否则持有该能力的文件管理器
           建不了顶层目录——比原生更严，且与同一目录下建文件成功自相矛盾（文件
           创建不走这条规则）。 */
        if (q->op == NSP_ACL_OP_MKDIR) {
            if (id->manage_external) return NSP_ACL_ALLOW;
            /* 先剥掉 <user_id> 层再取一级名：回调收到的是 "/0/Download" 这种形态，
               直接取首段会把 "0" 当名字，任何新建都被误拒。 */
            const char* seg = nullptr;
            size_t len = 0;
            (void)acl_next_seg(acl_skip_user_layer(q->path), &seg, &len);
            if (len == 0 || !acl_is_default_toplevel(seg, len)) return NSP_ACL_DENY_EACCES;
            return NSP_ACL_ALLOW;
        }
        if (q->op == NSP_ACL_OP_RMDIR) return NSP_ACL_DENY_EACCES;
        if (q->op == NSP_ACL_OP_DELETE && q->is_dir) return NSP_ACL_DENY_EACCES;
        if (q->op == NSP_ACL_OP_RENAME_SRC) return NSP_ACL_DENY_EPERM;
        return NSP_ACL_ALLOW;

    case NSP_PATH_NORMAL:
    default:
        break;
    }

    /* 普通路径：access(2) 的 X_OK 语义按 AOSP —— FUSE 以 MS_NOEXEC 挂载，
       普通文件不可执行（EACCES），目录可进入。 */
    if (q->op == NSP_ACL_OP_ACCESS) {
        if (q->access_mask == F_OK) return NSP_ACL_ALLOW;
        if ((q->access_mask & X_OK) && !q->is_dir) return NSP_ACL_DENY_EACCES;
    }
    return NSP_ACL_ALLOW;
}

/* ---- 生产身份组装 ---- */

static uid_t g_acl_test_uid; /* 0 = 关闭（测试钩子） */

void fw_acl_set_test_uid(uid_t uid) { g_acl_test_uid = uid; }
uid_t fw_acl_test_uid(void) { return g_acl_test_uid; }

void fw_acl_identity(uid_t uid, pid_t pid, NspAclIdentity* out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->uid = uid;
    out->is_system = ((unsigned)uid < NSP_ACL_AID_APP_START);
    snprintf(out->pkg, sizeof(out->pkg), "%s", "unknown");
    if (!out->is_system) {
        char pkg[128];
        if (fw_pkg_resolve_exact(uid, (pid_t)pid, pkg, sizeof(pkg))) {
            snprintf(out->pkg, sizeof(out->pkg), "%s", pkg);
            out->pkg_known = true;
        }
        out->privileged = fw_pkg_is_privileged(uid);
        /* 槽外读白名单必须走快照版：白名单数组随旧配置在发布排空后释放，
           裸读会在重载窗口里比较已释放的条目（回归 test_acl_whitelist_lifetime.py）。 */
        out->cross_app_allowed = fw_rules_cross_app_pkg_allowed_snapshot(out->pkg);
        out->cross_app_by_capability = fw_rules_cross_app_capability();
        out->cross_app_isolated = fw_rules_cross_app_isolated();
    }
}

/* ---- 拒绝日志限速（首条 + 每 1024 条），热路径不刷屏 ---- */

static void acl_log_deny(uid_t uid, const char* pkg, const char* path, NspAclOp op, int err) {
    static atomic_ulong seq;
    unsigned long n = atomic_fetch_add_explicit(&seq, 1, memory_order_relaxed) + 1;
    if (n != 1 && (n & 1023u) != 0) return;
    LOG_DBG("访问控制拒绝（累计 %lu 次）: uid=%u pkg=%s op=%d path=%s errno=%d", n, (unsigned)uid,
            pkg ? pkg : "unknown", (int)op, path ? path : "nullptr", err);
}

/* 这次调用会不会用到能力事实：只有「他包私有目录」与「顶层目录创建」两处会
   （见 fw_acl_decide）。身份组装默认不填——能力查询是一次 appops 子进程调用
   （缓存见 fw_pkg.h），不该让每个 FUSE 回调为它付钱——故在这一步按需补齐。
   白名单/特权已经能放行的调用方不必再查；总闸关着时跨应用一侧也不查（那条路
   本来就不按能力放行）。返回路径分类，调用方复用以省一次分类。 */
static NspPathClass acl_fill_capabilities(const NspAclQuery* q, NspAclIdentity* id) {
    NspPathClass cls = fw_acl_classify(q->path, nullptr, 0);
    if (id->cross_app_allowed || id->privileged) return cls;
    /* 自己包/同 uid 包、默认目录等已有确定放行结论，不依赖外部查询。
       能力位初始为 false：提前放行不扩大权限，只消除无谓的阻塞入口。 */
    if (fw_acl_decide(q, id) == NSP_ACL_ALLOW) return cls;
    if (cls == NSP_PATH_OWNED) {
        if (!id->cross_app_by_capability) return cls;
        id->manage_external = fw_pkg_manages_external(id->uid);
        if (!id->manage_external) id->installer = fw_pkg_can_install_packages(id->uid);
    } else if (cls == NSP_PATH_TOPLEVEL && q->op == NSP_ACL_OP_MKDIR) {
        id->manage_external = fw_pkg_manages_external(id->uid);
    }
    return cls;
}

int fw_acl_check(uid_t uid, pid_t pid, const char* path, NspAclOp op, bool is_dir, int access_mask) {
    if (g_acl_test_uid) uid = g_acl_test_uid;
    if ((unsigned)uid < NSP_ACL_AID_APP_START) return 0;
    if (!path) return 0;

    NspAclIdentity id;
    fw_acl_identity(uid, pid, &id);
    NspAclQuery q = {.uid = uid, .path = path, .op = op, .access_mask = access_mask, .is_dir = is_dir};
    NspPathClass cls = acl_fill_capabilities(&q, &id);
    NspAclVerdict v = fw_acl_decide(&q, &id);
    if (v == NSP_ACL_ALLOW) return 0;
    /* 显式规则（ALLOW/HIDE/RO/REDIRECT，任一作用域）优先于隔离这条默认边界：
       ACL 跑在规则决策之前，这里回查一次「这条路径上有没有人写过规则」，有就
       把裁决交回规则层（ALLOW 放行、HIDE 照旧 ENOENT）。回查只在拒绝路径上，
       不给每个请求加一次 Trie 下降。 */
    if (cls == NSP_PATH_OWNED && fw_rules_path_declared(uid, pid, path)) return 0;
    int err = fw_acl_errno(v);
    acl_log_deny(uid, id.pkg, path, op, err);
    return err;
}
