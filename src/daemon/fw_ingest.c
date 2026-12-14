/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 版权所有 (C) 2026 huniangitb <3361107168@qq.com> */
/* 后端落点物化实现：语义与边界见 fw_ingest.h */
#include "fw_ingest.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "common.h"
#include "fault_fence.h"
#include "fw_events.h"
#include "module_guard.h"
#include "module_loader.h"
#include "nsp_log.h"
#include "nsp_util.h"
#include <pthread.h>
#include <stdatomic.h>

/* 回读块大小：一次 64KiB 进栈，后端 read 的粒度由模块自己决定 */
#define FW_INGEST_CHUNK (64 * 1024)
/* 单个落点的物化上限：字节要整段从后端回读，无上限时一个巨大的远端文件会把
   close() 拖成分钟级，本地还要多留一份同样大的副本。超限按失败处理（远端文件
   仍在上传/已上传，本地不留副本）。 */
#define FW_INGEST_MAX_BYTES (64ULL * 1024 * 1024)
/* 半成品后缀：与落点同目录（跨设备 rename 不能原子），扩展名不是媒体，
   扫描侧不会把写到一半的文件入库。 */
#define FW_INGEST_TMP_SUFFIX ".nsp-ingest"

/* 落点物化的日志预算：这条路径每写一个后端文件就跑一次（批量上传 = N 条），
   成功侧按"首个 + 每 1024 次"，失败侧按 5 分钟一条（同因折叠并计数）。 */
enum { INGEST_FAIL_WRITE = 0, INGEST_FAIL_RENAME = 1, INGEST_FAIL_N };
/* errno 类别：同一个操作下不同 errno 是不同故障。旧实现一个操作一个闸门，先到的
   哪一类就把它自己的 5 分钟静默窗口盖在其它类上——「本地没空间」和「后端连接
   断了」互相吞日志，现场只剩其中一条，另一类的 folded 计数也被算进别人的账。
   按 errno 分成四族各留一个闸门：同类（例如后端各种连接错误）仍应折叠，跨类
   不再互相吞。 */
enum {
    INGEST_ERR_SPACE = 0,   /* ENOSPC/EDQUOT/EFBIG：写不下，本地不留副本 */
    INGEST_ERR_ACCESS = 1,  /* EACCES/EPERM/EROFS：权限或只读挂载 */
    INGEST_ERR_BACKEND = 2, /* EIO/ENOTCONN/ETIMEDOUT/ECONNREFUSED/ECONNRESET/ENOSYS */
    INGEST_ERR_OTHER = 3,   /* 其余：各自成一条，但同族折叠 */
    INGEST_ERR_CLASS_N
};
static NspLogGate g_ingest_fail_gate[INGEST_FAIL_N][INGEST_ERR_CLASS_N];
static const char* const g_ingest_fail_what[INGEST_FAIL_N] = {"回读写入", "落点改名"};
static const char* const g_ingest_fail_class[INGEST_ERR_CLASS_N] = {"空间不足", "权限/只读",
                                                                    "后端不可用", "其它"};

/* rc 两种符号都收：回读路径传 -errno（与返回值一致），改名路径传 errno 本身。
   取反前先挡住 INT_MIN：后端把失败码当 int 透传时可能给到这个值，-INT_MIN 是
   signed 溢出（未定义行为），落到"其它"族即可——它不是合法 errno。 */
static int ingest_err_class(int rc) {
    const int err = (rc == INT_MIN) ? INT_MAX : (rc < 0 ? -rc : rc);
    switch (err) {
        case ENOSPC:
        case EDQUOT:
        case EFBIG:
            return INGEST_ERR_SPACE;
        case EACCES:
        case EPERM:
        case EROFS:
            return INGEST_ERR_ACCESS;
        case EIO:
        case ENOTCONN:
        case ETIMEDOUT:
        case ECONNREFUSED:
        case ECONNRESET:
        case ENOSYS:
            return INGEST_ERR_BACKEND;
        default:
            return INGEST_ERR_OTHER;
    }
}
/* nsp_log_gate 非线程安全（无同步地读写 last/suppressed），而这条路径由 FUSE 多
   worker 的 FLUSH/FSYNC 并发触发（fuse_loop_mt，默认 2 worker）：不加锁会让 last
   被回退（同因在 5 分钟内重复输出，限频失效）并丢 suppressed 更新（折叠条数少报）。
   与 fuse_daemon.c 的 backing_decline_log 同一纪律：短锁只包 gate，日志放锁外。 */
static pthread_mutex_t g_ingest_fail_mu = PTHREAD_MUTEX_INITIALIZER;

static bool ingest_ok_due(unsigned long* out_n) {
    static atomic_ulong seq;
    unsigned long n = atomic_fetch_add_explicit(&seq, 1, memory_order_relaxed) + 1;
    if (out_n) *out_n = n;
    return n == 1 || (n & 1023u) == 0;
}

/* 失败侧的唯一出口：闸门在锁内取，日志在锁外打（LOG_WRN 会走日志环，持锁打日志
   等于让其它 FUSE worker 排在这条 IO 后面）。kind 只取上面枚举值。 */
static void ingest_fail_log(int kind, const char* real, const char* op, int rc) {
    const int cls = ingest_err_class(rc);
    unsigned folded = 0;
    pthread_mutex_lock(&g_ingest_fail_mu);
    bool emit = nsp_log_gate(&g_ingest_fail_gate[kind][cls], nullptr, 300, &folded);
    pthread_mutex_unlock(&g_ingest_fail_mu);
    if (!emit) return;
    if (kind == INGEST_FAIL_RENAME)
        LOG_WRN("后端落点物化改名失败：%s（errno=%d，%s侧 %s 5 分钟内同因已折叠 %u 次）", real, rc,
                g_ingest_fail_what[kind], g_ingest_fail_class[cls], folded);
    else
        LOG_WRN("后端落点物化失败：%s（%s rc=%d，%s），本地不留副本（%s侧 %s 5 分钟内同因已折叠"
                " %u 次）",
                real, op, rc, g_ingest_fail_class[cls], g_ingest_fail_what[kind],
                g_ingest_fail_class[cls], folded);
}

static int ingest_write_all(int fd, const char* buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

int fw_ingest_materialize(int slot, const char* fuse_path, uid_t uid, pid_t pid) {
    /* 通道关着（缺省）或没有订阅者：本地副本没有消费者，一个字节都不复制 */
    if (!fw_events_active()) return 0;
    if (!fuse_path || fuse_path[0] != '/') return -EINVAL;
    int user_id = -1;
    const char* sub_path = NULL;
    if (common_parse_user_layer(fuse_path, &user_id, &sub_path) != 1 || user_id < 0 || !sub_path)
        return -EINVAL; /* 没有用户层的路径没有存储落点 */
    /* 落点必须与事件里的 rpath 是同一个答案：按调用方生效的规则解析（沙盒会把
       改写后的目录换掉），否则副本会落在对端根本不看的地方。 */
    char real[PATH_MAX];
    fw_resolve_real(uid, pid, fuse_path, real, sizeof real);
    if (real[0] == '\0') return -ENAMETOOLONG;
    if (fw_media_kind_of(real) == FW_MEDIA_NONE) return 0;

    char dir[PATH_MAX];
    int wn = snprintf(dir, sizeof dir, "%s", real);
    if (wn < 0 || (size_t)wn >= sizeof dir) return -ENAMETOOLONG;
    char* slash = strrchr(dir, '/');
    if (!slash || slash == dir) return -EINVAL;
    *slash = '\0';
    /* 父目录补建走守卫出口：存储根一级组件（/data/media 下的 0/999/obb）永不创建 */
    if (common_mkdir_within_storage(dir, 0775) != 0) return -errno;

    /* 临时名每次唯一：同一落点的并发物化（两个 worker 同时 close）靠它互不
       覆盖，固定名会让两份回读交错写进同一文件、再原子改名成半成品。不可预测
       同样防住对落点目录可写的应用预置同名符号链接。真正创建用 O_EXCL，
       由 mkstemp 保证。 */
    char tmp[PATH_MAX + sizeof(FW_INGEST_TMP_SUFFIX) + 8];
    wn = snprintf(tmp, sizeof tmp, "%s%s.XXXXXX", real, FW_INGEST_TMP_SUFFIX);
    if (wn < 0 || (size_t)wn >= sizeof tmp) return -ENAMETOOLONG;
    /* 单个文件名组件上限 255：落点名本身接近上限时，临时名会超长而被 mkstemp
       以 ENAMETOOLONG 拒绝——后端已上传成功却拿不到本地副本。此时把临时名挪到
       同目录的固定前缀上（同一文件系统，rename 仍是原子的）。 */
    const char* base = strrchr(real, '/');
    base = base ? base + 1 : real;
    if (strlen(base) + strlen(FW_INGEST_TMP_SUFFIX) + 6 >= NAME_MAX) {
        wn = snprintf(tmp, sizeof tmp, "%s/.nsp-ingest.XXXXXX", dir);
        if (wn < 0 || (size_t)wn >= sizeof tmp) return -ENAMETOOLONG;
    }

    const NspModuleOps* bops = NULL;
    if (module_backend_acquire_slot(slot, &bops) != 0) return -EIO;

    const char* op = "backend_open";
    uint64_t h = 0;
    int rc = 0;
    if (!bops->backend_open || !bops->backend_read) {
        rc = -ENOSYS;
    } else {
        rc = nsp_fence_backend_open(slot, op, bops->backend_open, sub_path, O_RDONLY, &h);
    }
    int fd = -1;
    bool created = false;
    if (rc == 0) {
        fd = mkstemp(tmp);
        if (fd < 0) {
            rc = -errno;
        } else {
            created = true;
            (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
    }
    off_t off = 0;
    char buf[FW_INGEST_CHUNK];
    op = "backend_read";
    while (rc == 0) {
        size_t got = 0;
        rc = nsp_fence_backend_read(slot, op, bops->backend_read, h, buf, sizeof buf, off, &got);
        if (rc != 0) break;
        /* 回传长度超过请求长度属模块违约：缓冲区可能已被写过界，按失败收场 */
        if (got > sizeof buf) {
            rc = -EIO;
            break;
        }
        if (got == 0) break; /* 读到结尾 */
        if (ingest_write_all(fd, buf, got) != 0) {
            rc = -errno;
            break;
        }
        off += (off_t)got;
        if ((uint64_t)off > FW_INGEST_MAX_BYTES) rc = -EFBIG;
    }
    if (h != 0 && bops->backend_release)
        (void)nsp_fence_backend_release(slot, "backend_release", bops->backend_release, h);
    module_backend_release_slot(slot);
    if (rc == NSP_FENCE_FAULT) {
        /* 模块在回调里崩过（围栏已恢复执行流）：这里补归因与熔断记账 */
        module_guard_fault(slot, op, fuse_path);
        rc = -EIO;
    }
    if (fd >= 0) {
        /* close 的写回错误也要收：本地副本不完整时宁可留远端，不留半成品 */
        if (close(fd) != 0 && rc == 0) rc = -errno;
    }
    if (rc != 0) {
        /* 只删自己建出来的临时文件：失败可能发生在 mkstemp 之前（后端打不开），
           此时 tmp 只是模板，unlink 掉的是同名的**别人的**文件 */
        if (created) unlink(tmp);
        ingest_fail_log(INGEST_FAIL_WRITE, real, op, rc);
        return rc;
    }
    /* 属性收尾走唯一出口（属主跟随父目录、共享存储组位、SELinux 上下文）：
       MediaProvider 以自己 uid 打开这个文件时按这套属性判权限 */
    nsp_new_entry_attrs(tmp, 0664);
    if (rename(tmp, real) != 0) {
        int err = errno;
        unlink(tmp);
        ingest_fail_log(INGEST_FAIL_RENAME, real, nullptr, err);
        return -err;
    }
    unsigned long ok_n = 0;
    if (ingest_ok_due(&ok_n))
        LOG_DBG("后端落点已物化：%s bytes=%lld（累计 %lu 个）", real, (long long)off, ok_n);
    return 0;
}
