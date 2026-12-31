#include "common.h"
#include "nsp_comm.h"
#include "nsp_util.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <pthread.h>
#include <sys/time.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef TARGET_ANDROID
#include <sys/system_properties.h>
#endif
#include <stdatomic.h>
#include <poll.h>
#include <dirent.h>
#include <sys/syscall.h>
#ifdef TARGET_ANDROID
#include <sys/xattr.h>
#endif
LogLevel g_min_log_level = LOG_INFO;
char g_real_root[PATH_MAX] = {0};
bool g_persist_all_logs = false;
bool g_strip_o_direct = false;
/* 日志合并周期：batch 期间 log_internal 将日志累积到批量缓冲（不逐条写
   环形缓冲），log_batch_end 时把整个周期合并为单条日志写入，前端最终只
   显示一条（多个发送请求并入一个日志）。原子嵌套计数 + 互斥锁保护缓冲 */
static volatile sig_atomic_t g_log_batch_depth = 0; /* >0 = 合并周期中 */
static pthread_mutex_t g_log_batch_mutex = PTHREAD_MUTEX_INITIALIZER;
static char g_log_batch_buf[65536];
static size_t g_log_batch_len = 0;

static char g_self_dir[PATH_MAX] = {0};
static char g_proc_name[64] = "unknown";
static bool g_log_inited = false;
static pthread_mutex_t g_persist_mutex = PTHREAD_MUTEX_INITIALIZER;

/* LOG 通道载荷组帧（与 log_monitor 行协议对齐，旧 log_entry_packet 语义）：
   kind=0 普通：level==LOG_IO → "LOG_IO:%s\n"；LOG_LOGCAT → "LOG_LOGCAT:%s\n"；
     否则 "LOG_SYS:<level>:[proc] <msg>\n"
   kind=1 合并： "LOG_BATCH\n<content>\nLOG_BATCH_END\n"（level 字节忽略） */
#define LOG_KIND_NORMAL 0
#define LOG_KIND_MERGED 1
static int log_frame_packet(uint8_t kind, uint8_t level, const char* msg, char* packet, size_t sz) {
    if (kind == LOG_KIND_MERGED) return snprintf(packet, sz, "LOG_BATCH\n%s\nLOG_BATCH_END\n", msg);
    if (level == LOG_IO) return snprintf(packet, sz, "LOG_IO:%s\n", msg);
    if (level == LOG_LOGCAT) return snprintf(packet, sz, "LOG_LOGCAT:%s\n", msg);
    return snprintf(packet, sz, "LOG_SYS:%d:[%s] %s\n", level, g_proc_name, msg);
}

/* 日志合并周期控制：原子嵌套计数（>0 = 周期中），支持并发/嵌套 begin/end，
   最后一个 end 把累积日志合并为单条写入环形缓冲 */
void log_batch_begin(void) {
    __sync_fetch_and_add(&g_log_batch_depth, 1);
}
void log_batch_end(void) {
    /* __sync_fetch_and_sub 返回旧值：旧值 == 1 说明这是最后一个周期，
       旧值 > 1 说明仍有外层周期（返回，不合并）。
       注意：原子减已把计数归零（旧值 1 → 0），不得再用普通赋值清零，
       否则会 clobber 并发线程的 log_batch_begin */
    if (__sync_fetch_and_sub(&g_log_batch_depth, 1) > 1) return;
    /* 取走累积内容 */
    pthread_mutex_lock(&g_log_batch_mutex);
    size_t n = g_log_batch_len;
    char merged[NSP_LOG_MSG_MAX];
    if (n >= sizeof(merged)) n = sizeof(merged) - 1;
    memcpy(merged, g_log_batch_buf, n);
    merged[n] = '\0';
    g_log_batch_len = 0;
    pthread_mutex_unlock(&g_log_batch_mutex);
    if (n == 0 || !g_log_inited) return;
    /* 合并为单条经 comm 线程发送（kind=MERGED，log_monitor 整块接收合并为
       一条入库，前端只显示一条）。单行输出：[proc] <条目1>\t<条目2>...
       （条目间以制表符连接，不用换行，避免前端按行拆分导致长内容截断/中文乱码） */
    char line[NSP_LOG_MSG_MAX];
    snprintf(line, sizeof(line), "[%s] %s", g_proc_name, merged);
    uint8_t buf[2 + NSP_LOG_MSG_MAX];
    buf[0] = LOG_KIND_MERGED;
    buf[1] = (uint8_t)LOG_DEBUG; /* 合并日志归为 debug 级别，--level>=1 不显示 */
    size_t llen = strlen(line);
    memcpy(buf + 2, line, llen + 1);
    nsp_comm_post(NSP_CH_LOG, buf, llen + 3);
}
/* 子进程日志转发 fd：run_in_mnt_ns_* fork 的子进程内 sender 线程不可达，
   子进程经此管道回传日志，父进程读取后统一写入环形缓冲（默认 -1=未启用） */
int g_log_forward_fd = -1;
_Atomic(bool) g_log_shutdown = false;
void init_timezone() {
    const char* tz = getenv("TZ");
    if (tz && tz[0] != '\0') {
        tzset();
        return;
    }
    char prop_buf[256];
#ifdef TARGET_ANDROID
    int len = __system_property_get("persist.sys.timezone", prop_buf);
    if (len > 0) {
        setenv("TZ", prop_buf, 1);
        tzset();
        return;
    }
    FILE* fp = fopen("/data/property/persist.sys.timezone", "re");
#else
    FILE* fp = fopen("/etc/timezone", "re");
#endif
    if (fp) {
        if (fgets(prop_buf, sizeof(prop_buf), fp)) {
            size_t plen = strlen(prop_buf);
            while (plen > 0 && (prop_buf[plen - 1] == '\n' || prop_buf[plen - 1] == '\r'))
                prop_buf[--plen] = '\0';
            if (plen > 0) {
                setenv("TZ", prop_buf, 1);
                tzset();
            }
        }
        fclose(fp);
    }
}
static const char* get_current_time_str(char* buf, size_t size) {
    time_t now = time(nullptr);
    struct tm tm_buf;
    localtime_r(&now, &tm_buf);
    strftime(buf, size, "%Y-%m-%d %H:%M:%S", &tm_buf);
    return buf;
}
void persist_log_to_disk(const char* log_type, const char* message, bool append_timestamp) {
    if (!g_persist_all_logs) return;
    pthread_mutex_lock(&g_persist_mutex);
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/persistent_%s.log", LOG_DIR, log_type);
    FILE* fp = fopen(path, "a");
    if (fp) {
        if (append_timestamp) {
            char time_buf[64];
            fprintf(fp, "[%s] ", get_current_time_str(time_buf, sizeof(time_buf)));
        }
        fprintf(fp, "%s\n", message);
        fclose(fp);
    }
    pthread_mutex_unlock(&g_persist_mutex);
}

/* 监控日志落盘（不看 g_persist_all_logs）：写 **LOG_DIR/persistent_io.log**，
   与 log_monitor 的 io.log 是两个文件。

   可用性边界（排查时勿误判）：仅在 `NSP_ENABLE_IO_LOG` 下编译（meson 只给
   debug 加该宏，发布构建不写），且当前**没有任何查询出口**——log_ctl 只读
   io.log/sys.log 与内存环，不读本文件。故它不是"UDS 不可用时的兜底可查
   历史"：真要兜底须同时补查询路径，否则落了盘也无人可读（YAGNI，不做）。
   主链路的丢失可观测性由两处负责：生产者侧 nsp_log_report（comm 拥塞覆盖
   旧数据，限频 5s）与 log_monitor 侧 report_drops_once（环满/合并队列满/
   落盘拒收，限频 10s）。 */
void persist_io_log(const char* message) {
    if (!message) return;
    mkdir_recursive(LOG_DIR);
    pthread_mutex_lock(&g_persist_mutex);
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/persistent_io.log", LOG_DIR);
    FILE* fp = fopen(path, "a");
    if (fp) {
        char time_buf[64];
        fprintf(fp, "[%s] %s\n", get_current_time_str(time_buf, sizeof(time_buf)), message);
        fclose(fp);
    }
    pthread_mutex_unlock(&g_persist_mutex);
}
void escape_cgroup() {
    /* 实现与 cgroup 路径表统一在 nsp_util（唯一出口，避免两份路径表漂移）。
       行为差异：原先此处对写入失败打 LOG_DBG 明细，现与 nsp_util 版一致静默
       ——cgroup 路径在不同 Android 版本/配置下本就可能不存在或无写权限，
       属预期内失败；需要明细时可在 nsp_escape_cgroup 内单独加。 */
    nsp_escape_cgroup();
}
/* IPC 短连接 helper（500ms 收发超时 + abstract namespace）：
   仅 comm 线程的 IPC 后端使用，调用线程一律 nsp_comm_post(NSP_CH_IPC) */
static int connect_ipc(void) {
    int sock_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock_fd < 0) return -1;
    struct timeval tv = {.tv_sec = 0, .tv_usec = 500000};
    setsockopt(sock_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_un server_addr;
    socklen_t len = nsp_uds_abstract_addr(&server_addr, IPC_SOCKET_NAME);
    if (connect(sock_fd, (struct sockaddr*)&server_addr, len) < 0) {
        close(sock_fd);
        return -1;
    }
    return sock_fd;
}

/* IPC 后端（comm 线程）：每条消息独立短连接（与 injector ipc_server 短连接
   语义一致：send 后即关，不读回包） */
static int nsp_ipc_emit(void* ctx, const void* data, size_t len) {
    (void)ctx;
    int fd = connect_ipc();
    if (fd < 0) return -1;
    if (!nsp_send_all(fd, data, len)) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}
void set_self_dir(const char* path) {
    if (path && *path) strncpy(g_self_dir, path, sizeof(g_self_dir) - 1);
}
char* get_self_dir() {
    if (g_self_dir[0] != 0) return g_self_dir;
    char buf[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len != -1) {
        buf[len] = '\0';
        char* last_slash = strrchr(buf, '/');
        if (last_slash) *last_slash = '\0';
        strncpy(g_self_dir, buf, sizeof(g_self_dir) - 1);
    } else {
        strncpy(g_self_dir, "/data/local/tmp", sizeof(g_self_dir) - 1);
        g_self_dir[sizeof(g_self_dir) - 1] = '\0';
    }
    return g_self_dir;
}
/* 读取整个文件到堆内存（动态扩容，尾随 NUL）：injector 的 mount_manager
   与 ns_utils 原各自实现一份，现统一为公共工具（见 common.h 声明） */
char* read_file_dynamic(const char* path, size_t* out_size, size_t max_size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    size_t capacity = 65536;
    size_t size = 0;
    char* buf = malloc(capacity);
    if (!buf) {
        close(fd);
        return NULL;
    }
    while (1) {
        ssize_t r = read(fd, buf + size, capacity - size - 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0) break;
        size += r;
        if (max_size > 0 && size > max_size) { /* 超上限：拒绝，防超大文件撑爆内存 */
            free(buf);
            close(fd);
            errno = EFBIG;
            return NULL;
        }
        if (size >= capacity - 1) {
            capacity *= 2;
            char* nb = realloc(buf, capacity);
            if (!nb) {
                free(buf);
                close(fd);
                return NULL;
            }
            buf = nb;
        }
    }
    close(fd);
    buf[size] = '\0';
    if (out_size) *out_size = size;
    return buf;
}

/* 共享存储的落点形状：父目录给属主、属组，以及「组/其他」的读写位。

   共享存储里的条目由 MediaProvider 以**调用方凭证**去读（本模块不置
   FUSE_CAP_DONT_MASK，也不开 default_permissions，DAC 只在 access(2) 与
   MediaProvider 侧生效），所以条目最终长什么样，直接决定别的应用能不能打开它：
   实测同一目录里属主是应用、mode 0600 的条目，除写入者以外的应用 open 全部
   EACCES；补上组位（0660，属组仍是树属组）或 o+r 之后即可读。

   宽度取共享存储的固定形状（文件 0660、目录 0770），与 MediaProvider 自己建条目
   时用的位一致：那是一层与 umask 无关的「这棵树里彼此可读写」声明，按父目录实际
   位去推反而会让 0775/0771 这类目录传出 0664/0661 的第四条形状。

   只加位、不减位：调用方显式的 0644/0755 与其它位都保留。目录的 setgid 仍跟随
   父目录（POSIX：父目录带 S_ISGID 才继承），文件不加执行位。 */
static mode_t shared_storage_mode(mode_t want, const struct stat* pst, bool is_dir) {
    mode_t final_mode = want | (is_dir ? 0770 : 0660);
    if (is_dir)
        final_mode = (pst->st_mode & S_ISGID) ? (final_mode | S_ISGID) : (final_mode & ~S_ISGID);
    return final_mode;
}

/* 条目是否落在「共享存储」：<存储根>/<用户层> 之下，且不在根层的
   Android/{data,obb,media} 三棵私有树里。判定只认根层那三个名字，同名深层目录
   （应用自己建的 /sdcard/x/Android/data）照共享存储对待。

   存储根之外的路径（后端、临时目录）一律不算共享存储：那里的属主与 mode 由调用方
   与后端自己决定，套共享存储的形状没有依据。 */
static const char* const k_private_trees[] = {"/Android/data", "/Android/obb",
                                               "/Android/media"};

/* sub 是否正好落在根层三棵私有树之一（相等或以 '/' 接续）。同名深层目录不算。 */
static bool private_tree_prefix(const char* sub) {
    for (size_t i = 0; i < sizeof(k_private_trees) / sizeof(k_private_trees[0]); i++) {
        if (nsp_path_under_or_eq(sub, k_private_trees[i])) return true;
    }
    return false;
}

static bool path_in_shared_storage(const char* real_path) {
    char base[PATH_MAX];
    common_storage_base(base, sizeof(base));
    size_t blen = strlen(base);
    if (blen == 0 || strncmp(real_path, base, blen) != 0 || real_path[blen] != '/') return false;
    int user_id = -1;
    const char* sub = NULL;
    if (common_parse_user_layer(real_path + blen, &user_id, &sub) != 1) return false;
    return !private_tree_prefix(sub);
}

/* 条目是否落在根层私有树里：与 path_in_shared_storage 同一套解析，判据相反。
   存储根之外、用户层解析不了的路径都不算。 */
static bool path_in_private_tree(const char* real_path) {
    char base[PATH_MAX];
    common_storage_base(base, sizeof(base));
    size_t blen = strlen(base);
    if (blen == 0 || strncmp(real_path, base, blen) != 0 || real_path[blen] != '/') return false;
    int user_id = -1;
    const char* sub = NULL;
    if (common_parse_user_layer(real_path + blen, &user_id, &sub) != 1) return false;
    return private_tree_prefix(sub);
}

static mode_t new_entry_mode(const char* real_path, mode_t caller_mode,
                             const struct stat* parent, mode_t entry_mode) {
    bool is_dir = S_ISDIR(entry_mode);
    mode_t mode = caller_mode & 07777;
    if (mode == 0) mode = parent->st_mode & 07777;
    if (path_in_shared_storage(real_path))
        return shared_storage_mode(mode, parent, is_dir);
    if (is_dir)
        return (parent->st_mode & S_ISGID) ? (mode | S_ISGID) : (mode & ~S_ISGID);
    if (S_ISREG(entry_mode) && path_in_private_tree(real_path)) mode |= 0060;
    return mode;
}

/* 打开条目并把对象钉住：O_PATH 只取引用、不触发任何打开副作用（FIFO 不会被真正
   打开、设备节点不会被初始化），O_NOFOLLOW 拒绝穿到最后一段是符号链接的目标上。
   返回的 fd 就是「后面要改的那个对象」，fstat 出来的是它的权威属性——不再有
   「先 lstat 判型、再按路径 chmod」这两次解析之间的窗口。失败返回 -1。 */
static int entry_open_nofollow(const char* real_path, struct stat* st) {
    int fd = open(real_path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, st) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

/* 按 fd 改属主：AT_EMPTY_PATH 让 fchownat 直接作用在这个 fd 上，不看路径。
   不认 AT_EMPTY_PATH 的实现退回 lchown(路径)——lchown 本身不跟随链接，即使条目
   中途被换成符号链接，改到的也只是链接，不会顺着链接改到目标文件。
   real_path 为 NULL 表示调用点只有 fd、没有可回落的路径：此时失败只记一条日志。 */
static void entry_set_owner_fd(int fd, const char* real_path, uid_t uid, gid_t gid) {
    if (fchownat(fd, "", uid, gid, AT_EMPTY_PATH) == 0) return;
    int fe = errno;
    if (real_path && lchown(real_path, uid, gid) == 0) return;
    LOG_WRN("条目改属主失败: path=%s uid=%u gid=%u errno=%d/%d", real_path ? real_path : "-",
            (unsigned)uid, (unsigned)gid, fe, errno);
}

/* 按 fd 改 mode，三级降级：
   1. fchmodat(AT_EMPTY_PATH)：内核 6.6 起才有 fchmodat2，glibc 2.39+ 会转过去；
   2. 直接 __NR_fchmodat2（老 libc 自带实现，内核新）；
   3. 经 /proc/self/fd/<fd> 改：procfs 的魔法链接按 fd 解析，仍不碰原路径。
   三条都不可用时只返回失败、由调用方记日志：**不退回 chmod(路径)**，那条路径会把
   TOCTOU 原样请回来（root daemon 被引着 chmod 到链接目标）。 */
static bool entry_set_mode_fd(int fd, mode_t mode) {
    if (fchmodat(fd, "", mode, AT_EMPTY_PATH) == 0) return true;
#ifdef __NR_fchmodat2
    if (syscall(__NR_fchmodat2, fd, "", mode, AT_EMPTY_PATH) == 0) return true;
#endif
    char proc[64];
    int n = snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    if (n > 0 && (size_t)n < sizeof proc && chmod(proc, mode) == 0) return true;
    return false;
}

/* 新建条目的属性收尾（唯一出口）：create / mkdir / mknod / symlink / 父目录补建 /
   沙盒落点全部经这里定最终 mode 与属主，各回调不得再自己 chmod。

   mode 口径：**调用方 mode 是权威值**。本模块不置 FUSE_CAP_DONT_MASK，VFS 在进
   FUSE 回调之前就已按请求者 umask 归一过 mode（mode & ~umask），daemon 拿到的是
   最终值。若再拿父目录 mode 覆盖它，umask 与应用显式指定的 0600/0700 会一起失效
   （实测：umask 000 / 022 / 077 建同一目录，结果都是父目录的 2770）。父目录只提供
   两件事：属主（新建条目归父目录属主，与 MediaProvider 建条目一致）与 setgid
   （POSIX：父目录带 S_ISGID 时子目录继承，否则不带——反过来把 setgid 送给不带它的
   父目录下的一切，就会造出 setgid 目录树，其中所有条目都归 _media_rw 组）。

   共享存储的落点另加一层：调用方 mode 只说明「它自己想给多少」，条目还要能被树里的
   其他应用打开，故最终 mode 再按父目录的组位与其他位补齐（见 shared_storage_mode），
   与 MediaProvider 自己建条目的形状一致。

   私有树（Android/{data,obb,media}）另按一条窄口径补位：普通文件补组位（0060），
   目录保持调用方 mode。这三棵树的属主与属组由 installd 体系给出（包目录 2770 归
   ext_data_rw），能穿过包目录的身份本来就只有全盘访问能力应用与系统组件（
   MediaProvider 的直通视图、MES 文件管理器）；应用在下载目录里写下的条目常被自己的
   umask 削到 0600，这批身份便读不到（实测 MediaProvider 身份读 0600 条目 EACCES、
   读 0660 条目成功）。补组位只对这批身份生效——不加 o 位（不暴露给任意应用）、不加
   x 位（不造可执行文件）、不动属主位（应用显式建的 0400 不会变成可写）。
   目录不补：树的隔离靠目录位，连目录一起放宽才会造出第二个共享存储。

   caller_mode 为 0 表示调用点确实没有 mode 可传（符号链接的 mode 在内核恒为 0777，
   真实值无意义）：此时回落父目录 mode，只作「值未知」的缺省，不用来覆盖已知值。

   符号链接不改 mode：chmod(2) 会穿透链接改到目标文件（旧实现正是如此）。 */
void nsp_new_entry_attrs(const char* real_path, mode_t caller_mode) {
    if (!real_path || real_path[0] != '/') return;
    char parent[PATH_MAX];
    int wn = snprintf(parent, sizeof(parent), "%s", real_path);
    if (wn <= 0 || (size_t)wn >= sizeof(parent)) return; /* 放不下就不猜：保持创建时的值 */
    char* last = strrchr(parent, '/');
    if (!last) return;
    if (last == parent)
        parent[1] = '\0';
    else
        *last = '\0';
    struct stat pst;
    if (lstat(parent, &pst) != 0) return;
    struct stat est;
    int fd = entry_open_nofollow(real_path, &est);
    if (fd < 0) return; /* 条目已不在（并发删）：无事可做 */
    /* 属主跟随父目录：daemon 以 root 建出来的条目必须归回父目录属主，否则应用在
       自己的存储树里拿到 root 属主的条目，后续 open/chmod 全被 DAC 拒掉。 */
    entry_set_owner_fd(fd, real_path, pst.st_uid, pst.st_gid);
    bool mode_ok = true;
    if (!S_ISLNK(est.st_mode))
        mode_ok = entry_set_mode_fd(fd, new_entry_mode(real_path, caller_mode, &pst, est.st_mode));
    int mode_err = errno;
    close(fd);
    /* 失败不致命（例如后端目标不支持 chown/chmod）：mode 尽力收敛，errno 留给调用点 */
    if (!mode_ok) LOG_WRN("条目改 mode 失败: path=%s errno=%d", real_path, mode_err);
#ifdef TARGET_ANDROID
    char context[256];
    ssize_t ctx_len = lgetxattr(parent, "security.selinux", context, sizeof(context));
    if (ctx_len > 0) {
        lsetxattr(real_path, "security.selinux", context, (size_t)ctx_len, 0);
    } else if (strncmp(real_path, STORAGE_BASE, sizeof(STORAGE_BASE) - 1) == 0) {
        /* 长度用 sizeof（含 NUL）：与 fuse_daemon 侧回填同一常量、同一算法，
           消除「手写字节数」这一类越界读来源 */
        lsetxattr(real_path, "security.selinux", NSP_DEFAULT_FILE_CONTEXT,
                  sizeof(NSP_DEFAULT_FILE_CONTEXT), 0);
    }
#endif
}

/* 条目落位后的属性重挂（rename 的唯一收尾）。

   rename(2) 只换名字、不换属性：条目会带着**来源树**的属主与 mode 落地。应用私有
   树的条目属主是应用 uid、mode 常被应用自己的 umask 削到 0600；一旦被搬进共享
   存储（"下载到 /sdcard"这类另存动作就是 rename），MediaProvider 会以调用方凭证
   去读这个**他属主**的文件——实测同一目录里属主为应用的 0600 条目，除写入者自己
   以外的应用全部 open EACCES，而属主为存储卷所有者的同名条目可读。新建条目没有
   这个问题（属主本就跟随父目录），
   缺口只在 rename 这条「不产生新条目」的路径上。

   口径与 nsp_new_entry_attrs 一致：属主/属组跟随目标父目录，mode 再按父目录的组位
   与其他位补齐（shared_storage_mode 是两条路径的唯一出处）。二者的差别只在时机：
   新建条目是「daemon 替应用造出来的」，落位条目是「应用自己造完搬过来的」，但落到
   共享存储之后，别的应用能不能打开只看最终属性，来源无关。

   判据必须按落点归类、不能按「属主是否与父目录相同」：应用私有树与共享存储可能被
   同一个 uid 拥有（私有树里的文件本来就归应用，父目录也可能归应用），此时属主一致
   却正是「来源树 mode 削到 0600」的典型现场。故这里不设「属主一致就早退」，只判
   落点归哪棵树。

   私有树的落点按 nsp_new_entry_attrs 同一条窄口径补位：属主跟随目标父目录，普通
   文件补组位（0060），目录与符号链接不动。此前这里对私有树整体早退，rename 落位与
   新建两条路的口径分叉：QQ 群文件这类「写入临时名再改名落位」的条目保持 0600，
   MediaProvider 直通视图等非属主身份读不到——而同一个文件若走 create 落位就是 0660。

   同属共享存储内部的改名也照同一口径收敛：宽度由树决定，不由上一次是谁写的决定。

   条目被搬的是**目录**时，收尾走整棵子树：rename 只换顶层名字，子树里每个条目都还
   带着来源树的属主与 mode，只重挂顶层等于让子文件继续「除写入者谁也读不了」。递归
   只在落点已判为共享存储的分支里发生；私有树只处理普通文件（目录与符号链接不动，也不递归）。

   失败不致命：属性没挂上是可访问性问题，不该让 rename 本身失败（源可能已删，回滚
   只会连搬移一起丢掉），故只记日志。符号链接跳过：chmod 会穿透链接改到目标文件。 */
/* 按父目录 fd 收尾单个条目。所有属性写入都锚定 (dfd, name)：中间分量由 dfd 固定、
   不再参与路径解析，条目在收尾过程中被换成符号链接也只是换了个名字指向别处，改动
   仍落在原对象上。log_path 只用于落点归类与日志，不进任何系统调用。
   返回 true 表示条目是目录，调用方据此决定是否递归。 */
static bool rehome_one_entry_at(int dfd, const char* name, const char* log_path) {
    if (!log_path || log_path[0] != '/') return false;
    bool shared = path_in_shared_storage(log_path);
    if (!shared && !path_in_private_tree(log_path)) return false;
    struct stat pst;
    if (fstat(dfd, &pst) != 0) return false;
    int fd = openat(dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false; /* 已不在（并发删）：无事可做 */
    struct stat est;
    if (fstat(fd, &est) != 0) {
        close(fd);
        return false;
    }
    if (S_ISLNK(est.st_mode)) {
        close(fd);
        return false;
    }
    /* 私有树只收普通文件：目录与符号链接不动（目录放宽会造出第二个共享存储）。 */
    if (!shared && !S_ISREG(est.st_mode)) {
        close(fd);
        return false;
    }
    bool owner_changed = false;
    if (est.st_uid != pst.st_uid || est.st_gid != pst.st_gid) {
        entry_set_owner_fd(fd, NULL, pst.st_uid, pst.st_gid);
        owner_changed = true;
    }
    mode_t want = est.st_mode & 07777;
    mode_t final_mode =
        shared ? shared_storage_mode(want, &pst, S_ISDIR(est.st_mode)) : (want | 0060);
    bool mode_ok = true;
    if (final_mode != want) mode_ok = entry_set_mode_fd(fd, final_mode);
    int mode_err = errno;
#ifdef TARGET_ANDROID
    /* 上下文同样按 fd 走：fgetxattr 读父目录；fsetxattr 不接受 O_PATH 句柄，
       故写入经 /proc/self/fd 的魔法链接——procfs 按 fd 解析，仍不碰原路径。 */
    char context[256];
    ssize_t ctx_len = fgetxattr(dfd, "security.selinux", context, sizeof(context));
    char proc[64];
    int pn = snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    bool proc_ok = pn > 0 && (size_t)pn < sizeof proc;
    if (ctx_len > 0) {
        if (proc_ok) setxattr(proc, "security.selinux", context, (size_t)ctx_len, 0);
    } else if (strncmp(log_path, STORAGE_BASE, sizeof(STORAGE_BASE) - 1) == 0) {
        if (proc_ok)
            setxattr(proc, "security.selinux", NSP_DEFAULT_FILE_CONTEXT,
                     sizeof(NSP_DEFAULT_FILE_CONTEXT), 0);
    }
#endif
    close(fd);
    if (!mode_ok)
        LOG_WRN("落位条目改 mode 失败: path=%s mode=%04o errno=%d", log_path,
                (unsigned)final_mode, mode_err);
    /* 只在**真改了东西**时留痕：每次 rename 落进共享存储都会走到这里，绝大多数
       是属性本来就对（真机样本 mode=0660 -> 0660，一行信息量都没有）。级别也不能
       用 LOG_DBG——log_internal 对 LOG_DEBUG 不做级别过滤（恒落盘），高频路径要
       只在调试实例可见就用 LOG_DBG_PERF（g_min_log_level == LOG_DEBUG 才写）。 */
    if (owner_changed || final_mode != want)
        LOG_DBG_PERF("落位条目重挂属性: path=%s uid=%u gid=%u mode=%04o -> %04o", log_path,
                     (unsigned)pst.st_uid, (unsigned)pst.st_gid, (unsigned)want,
                     (unsigned)final_mode);
    return S_ISDIR(est.st_mode);
}

/* 落位目录的子树递归。遍历一律 fdopendir(目录 fd) + openat 逐条目判型：子树里的
   符号链接既不跟随也不递归，否则会顺着链接把**树外**的目录当成自己的子树改属性。
   每一层都从上一层的目录 fd 出发，子条目的路径只用于日志，不参与解析——重新拼出绝
   对路径再交给 open 会让中间分量在两次解析之间被换掉，O_NOFOLLOW 管不到那些分量。
   深度上限只为兜住异常深的树，不是正常目录的边界。单条目失败只跳过，不中断整棵树
   ——搬移已经完成，属性收尾能挂多少挂多少。 */
#define REHOME_MAX_DEPTH 64

static void rehome_subtree(int dfd, const char* dir_path, int depth) {
    if (depth >= REHOME_MAX_DEPTH) {
        LOG_WRN("落位条目递归过深，跳过: path=%s depth=%d", dir_path, depth);
        close(dfd);
        return;
    }
    DIR* dp = fdopendir(dfd); /* 接管 dfd，本函数负责关闭 */
    if (!dp) {
        close(dfd);
        return;
    }
    struct dirent* de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.' &&
            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
            continue;
        char child[PATH_MAX]; /* 仅作日志与落点归类，不进系统调用 */
        int n = snprintf(child, sizeof child, "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof child) {
            LOG_WRN("落位条目路径过长，跳过: dir=%s name=%s", dir_path, de->d_name);
            continue;
        }
        if (!rehome_one_entry_at(dfd, de->d_name, child)) continue;
        int cfd = openat(dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (cfd < 0) continue; /* 已不在或已被换掉：这一支到此为止 */
        rehome_subtree(cfd, child, depth + 1);
    }
    closedir(dp);
}

void nsp_rehome_moved_entry(const char* real_path) {
    if (!real_path || real_path[0] != '/') return;
    /* 共享存储与私有树都要收尾；私有树的目录/符号链接由 rehome_one_entry_at 早退。 */
    if (!path_in_shared_storage(real_path) && !path_in_private_tree(real_path)) return;
    char parent[PATH_MAX];
    int wn = snprintf(parent, sizeof parent, "%s", real_path);
    if (wn <= 0 || (size_t)wn >= sizeof parent) return;
    size_t plen = strlen(parent);
    while (plen > 1 && parent[plen - 1] == '/') parent[--plen] = '\0'; /* 尾斜杠不参与命名 */
    char* slash = strrchr(parent, '/');
    if (!slash || slash == parent) return;
    char* name = slash + 1;
    *slash = '\0';
    int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) return;
    bool is_dir = rehome_one_entry_at(pfd, name, real_path);
    if (!is_dir) {
        close(pfd);
        return;
    }
    int cfd = openat(pfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(pfd);
    if (cfd >= 0) rehome_subtree(cfd, real_path, 0);
}

/* 父目录补建时的收尾：中间目录没有「调用方 mode」，用 mkdir 时给的 mode 作
   权威值（同一趟循环里的 mode 参数），语义与其余创建路径完全一致。 */
static void inherit_from_parent(const char* real_path, mode_t mode) {
    nsp_new_entry_attrs(real_path, mode);
}

/* 递归建目录的唯一实现。inherit=true 时对新目录套用父目录的属主与 setgid，
   mode 仍取本函数的 mode 参数（Android 另含 SELinux 上下文），供 mkdir_recursive_p；
   mkdir_recursive 保持历史语义（不继承属性、固定 0755）。
   两者语义确有差异故保留两个入口，但共用本实现——此前各写一份循环，
   且 mkdir_recursive 用 256 字节栈缓冲，超长路径会被静默拒绝。 */
static int mkdir_p_impl(const char* path, mode_t mode, bool inherit, size_t start) {
    if (!path || !path[0]) return -1;
    char tmp[PATH_MAX];
    /* 放不下即拒绝（同"路径合成不截断"约定）：静默截断后会沿错误路径逐级建目录 */
    int wn = snprintf(tmp, sizeof(tmp), "%s", path);
    if (wn < 0 || (size_t)wn >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    size_t len = strlen(tmp);
    if (len == 0) return -1;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    len = strlen(tmp);
    if (start < 1) start = 1;
    if (start > len) start = len;
    /* start = 第一个允许**本函数创建**的组件的起始下标（之前的组件视为已存在）。
       start>1 时循环首轮的截断点是更深的路径前缀——一级组件因此永不参与 mkdir；
       它若真的不存在，首次 mkdir 自然返回 ENOENT（结构性 fail-closed）。 */
    for (char* p = tmp + start; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (access(tmp, F_OK) != 0) {
                if (mkdir(tmp, mode) == 0) {
                    if (inherit) inherit_from_parent(tmp, mode);
                } else if (errno != EEXIST) {
                    return -1;
                }
            }
            *p = '/';
        }
    }
    if (access(tmp, F_OK) != 0) {
        if (mkdir(tmp, mode) == 0) {
            if (inherit) inherit_from_parent(tmp, mode);
        } else if (errno != EEXIST) {
            return -1;
        }
    }
    return 0;
}

int mkdir_recursive(const char* dir) {
    return mkdir_p_impl(dir, 0755, false, 1);
}

int mkdir_recursive_p(const char* path, mode_t mode) {
    return mkdir_p_impl(path, mode, true, 1);
}
/* 核心修复：共享的无效 Unicode/控制字符检测逻辑。
   增加全面的 Null 终止探测防御，绝不发生指针越过结束符 '\0' 的情况，阻断任何越界或野指针异常 */
static int path_char_is_invalid(const unsigned char* p) {
    if (*p == '\0') return 0;
    if (*p < 0x08) return 1;
    if (*p > 0x09 && *p < 0x20) return 1;
    if (*p == 0x7F) return 1;
    // 2 字节 UTF-8 校验，需确保 p[1] 并非终止符
    if (p[0] == 0xC2 && p[1] != '\0' && (p[1] == 0xA0 || p[1] == 0xAD)) return 2;
    // 3 字节 UTF-8 校验，需确保 p[1], p[2] 并非终止符
    if (p[0] == 0xE2 && p[1] != '\0' && p[2] != '\0') {
        if (p[1] == 0x80 && p[2] >= 0x80 && p[2] <= 0xAF) return 3;
        if (p[1] == 0x81 && p[2] >= 0xA0 && p[2] <= 0xAF) return 3;
    }
    if (p[0] == 0xE1 && p[1] != '\0' && p[2] != '\0') {
        if (p[1] == 0xA0 && p[2] == 0x8E) return 3;
    }
    if (p[0] == 0xEF && p[1] != '\0' && p[2] != '\0') {
        if (p[1] == 0xBB && p[2] == 0xBF) return 3;
    }
    // 4 字节 UTF-8 校验，需确保 p[1], p[2], p[3] 并非终止符
    if (p[0] == 0xF3 && p[1] != '\0' && p[2] != '\0' && p[3] != '\0') {
        if (p[1] == 0xA0 && p[2] == 0x80 && p[3] >= 0x80 && p[3] <= 0xBF) return 4;
        if (p[1] == 0xA0 && p[2] == 0x81 && p[3] >= 0x80 && p[3] <= 0xAF) return 4;
    }
    return 0;
}
bool path_contains_invalid_chars(const char* path) {
    if (!path) return false;
    const unsigned char* p = (const unsigned char*)path;
    while (*p) {
        int skip = path_char_is_invalid(p);
        if (skip > 0) return true;
        p++;
    }
    return false;
}
void path_sanitize(char* out, size_t size, const char* path) {
    if (!out || size == 0) return;
    if (!path) {
        out[0] = '\0';
        return;
    }
    const unsigned char* p = (const unsigned char*)path;
    size_t o = 0;
    size_t max = size - 1;
    while (*p && o < max) {
        int skip = path_char_is_invalid(p);
        if (skip > 0) {
            p += skip;
        } else {
            out[o++] = *p;
            p++;
        }
    }
    out[o] = '\0';
}
/* LOG 通道载荷：[kind:1][level:1][msg...]（调用线程组帧头，发送组包） */
typedef struct {
    int sock; /* -1=未建链（仅 comm 线程触碰） */
} log_be_ctx_t;
static log_be_ctx_t g_log_be = {.sock = -1};

static bool nsp_log_ensure_link(void* ctx) {
    log_be_ctx_t* c = ctx;
    if (c->sock >= 0) return true;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    struct timeval tv = {.tv_sec = 0, .tv_usec = 50000};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    socklen_t len = nsp_uds_abstract_addr(&addr, LOG_SOCKET_NAME);
    if (connect(fd, (struct sockaddr*)&addr, len) < 0) {
        close(fd);
        return false;
    }
    c->sock = fd;
    return true;
}

static int nsp_log_emit(void* ctx, const void* data, size_t len) {
    log_be_ctx_t* c = ctx;
    if (len < 2 || c->sock < 0) return -1;
    const uint8_t* p = data;
    char packet[NSP_LOG_MSG_MAX * 2 + 128];
    /* msg 段以 NUL 截断防越界（post 载荷恒以 NUL 结尾，见 log_internal） */
    size_t mlen = len - 2;
    if (mlen >= NSP_LOG_MSG_MAX) mlen = NSP_LOG_MSG_MAX - 1;
    char msg[NSP_LOG_MSG_MAX];
    memcpy(msg, p + 2, mlen);
    msg[mlen] = '\0';
    int plen = log_frame_packet(p[0], p[1], msg, packet, sizeof(packet));
    if (plen <= 0) return 0;
    if (!nsp_send_all(c->sock, packet, (size_t)plen)) {
        close(c->sock);
        c->sock = -1;
        return -1;
    }
    return 0;
}

static void nsp_log_fini(void* ctx) {
    log_be_ctx_t* c = ctx;
    if (c->sock >= 0) {
        close(c->sock);
        c->sock = -1;
    }
}

/* 拥塞上报：本 drain 轮有覆盖丢弃时经 LOG 通道发一行 SYS 可查
   （post 永不阻塞；LOG 自身拥塞时该行亦可能被覆盖，计数以 API 为准。
   若本进程未注册 LOG 后端（如 log_monitor），该行计 dropped，无限循环） */
void nsp_log_report(nsp_ch_t ch, uint64_t n, void* ctx) {
    (void)ctx;
    /* 限频 5s：LOG 自身拥塞时报告回注会加剧拥塞、下轮再报，限频后每轮
       最多一条；精确计数以 nsp_comm_dropped() 为准 */
    static uint64_t last_ms = 0;
    uint64_t now = nsp_mono_ms();
    if (now - last_ms < 5000) return;
    last_ms = now;
    static const char* names[NSP_CH__N] = {"LOG", "IPC", "BCAST"};
    char msg[128];
    int mlen = snprintf(msg, sizeof(msg), "comm: %s 通道拥塞，覆盖旧数据 %llu 条", names[ch],
                        (unsigned long long)n);
    if (mlen <= 0) return;
    uint8_t buf[2 + 128];
    buf[0] = LOG_KIND_NORMAL;
    buf[1] = (uint8_t)LOG_WARN;
    memcpy(buf + 2, msg, (size_t)mlen + 1);
    nsp_comm_post(NSP_CH_LOG, buf, (size_t)mlen + 3);
}

void log_init(const char* process_name) {
    init_timezone();
    strncpy(g_proc_name, process_name, sizeof(g_proc_name) - 1);
    mkdir_recursive(LOG_DIR);
    atomic_store_explicit(&g_log_shutdown, false, memory_order_relaxed);
    /* 统一通讯线程：LOG + IPC 后端常驻（调用线程只 post，永不碰 socket） */
    if (nsp_comm_init() != 0) {
        g_log_inited = false;
        return;
    }
    nsp_comm_backend_t log_be = {
        .ctx = &g_log_be,
        .ensure_link = nsp_log_ensure_link,
        .emit = nsp_log_emit,
        .fini = nsp_log_fini,
        .report = nsp_log_report,
    };
    nsp_comm_register(NSP_CH_LOG, &log_be);
    nsp_comm_backend_t ipc_be = {
        .ctx = NULL,
        .ensure_link = NULL,
        .emit = nsp_ipc_emit,
        .fini = NULL,
        .report = nsp_log_report,
    };
    nsp_comm_register(NSP_CH_IPC, &ipc_be);
    g_log_inited = true;
}

void log_close(void) {
    if (!g_log_inited) return;
    nsp_comm_fini(); /* 最尽力 drain + join */
    g_log_inited = false;
}

void log_internal(LogLevel level, const char* format, ...) {
    /* LOG_DEBUG 不受 g_min_log_level 拦截，统一由 LOG_DBG 宏按 g_debug_enabled 开关控制 */
    if (level < g_min_log_level && level != LOG_DEBUG) return;
    char msg_buf[NSP_LOG_MSG_MAX];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(msg_buf, sizeof(msg_buf), format, args);
    va_end(args);
    if (n >= (int)sizeof(msg_buf)) {
        static const char trunc[] = "...[truncated]";
        memcpy(msg_buf + sizeof(msg_buf) - sizeof(trunc), trunc, sizeof(trunc));
    }
    size_t mlen = strlen(msg_buf);
    while (mlen > 0 && (msg_buf[mlen - 1] == '\n' || msg_buf[mlen - 1] == '\r'))
        msg_buf[--mlen] = '\0';
    /* 子进程日志转发：fork 后的子进程内 sender 线程不可达（fork 不复制线程），
       环形缓冲写了也没人消费；检测到 g_log_forward_fd 时把日志行写入管道，
       由父进程读取后统一写入环形缓冲（保持行格式 [时间]|[进程]|msg） */
    if (g_log_forward_fd >= 0) {
        char fwd_buf[NSP_LOG_MSG_MAX + 96];
        int flen = snprintf(fwd_buf, sizeof(fwd_buf), "%d|%s\n", (int)level, msg_buf);
        if (flen > 0) {
            ssize_t w = write(g_log_forward_fd, fwd_buf, (size_t)flen);
            (void)w;
        }
        return;
    }
    if (level == LOG_IO) {
#ifdef NSP_ENABLE_IO_LOG
        /* 监控日志落盘（LOG_DIR/persistent_io.log）：仅调试/监控构建
           （-DNSP_ENABLE_IO_LOG）启用——发布构建默认关闭该文件输出，
           避免弱网/低端设备上频繁 I/O 落盘；log_ctl/UDS 查询不受影响 */
        persist_io_log(msg_buf);
#endif
    } else if (g_persist_all_logs) {
        if (level == LOG_LOGCAT)
            persist_log_to_disk("logcat", msg_buf, true);
        else
            persist_log_to_disk("sys", msg_buf, true);
    }
    if (!g_log_inited) return;
    /* 合并周期内：累积到批量缓冲（不逐条写环形缓冲），由 log_batch_end
       合并为单条日志，前端最终只显示一条（多个发送请求并入一个日志）。
       只累积内容本身（不带 [proc] 前缀），条目间以制表符连接（不用换行，
       避免前端按行拆分导致长内容截断/中文乱码），标签由合并单条统一带。
       原子读 depth：log_batch_end 用 __sync_fetch_and_sub 归零，若此处
       用普通读可能看到陈旧值 1，在 batch 已结束归零后仍追加内容到已
       重置缓冲，造成消息丢失且残留字节并入下一周期 */
    if (__sync_fetch_and_add(&g_log_batch_depth, 0) > 0) {
        pthread_mutex_lock(&g_log_batch_mutex);
        int w = snprintf(g_log_batch_buf + g_log_batch_len,
                         sizeof(g_log_batch_buf) - g_log_batch_len, "%s\t", msg_buf);
        if (w > 0 && g_log_batch_len + (size_t)w < sizeof(g_log_batch_buf))
            g_log_batch_len += (size_t)w;
        pthread_mutex_unlock(&g_log_batch_mutex);
        return;
    }
    /* 调用线程仅组帧头 + post（永不碰 socket/mutex 长临界区/eventfd 细则） */
    uint8_t buf[2 + NSP_LOG_MSG_MAX];
    buf[0] = LOG_KIND_NORMAL;
    buf[1] = (uint8_t)level;
    size_t mlen2 = strlen(msg_buf);
    memcpy(buf + 2, msg_buf, mlen2 + 1);
    nsp_comm_post(NSP_CH_LOG, buf, mlen2 + 3);
}

bool is_media_provider(const char* pkg) {
    return (strstr(pkg, "com.android.providers.media") != nullptr);
}

/* 存储路径合成统一出口：fuse_daemon fw_default_real_path、br_rules 回退分支、
 * path_vars build_real_base 尾部分支原各写一份 STORAGE_BASE snprintf，现收敛至此。
 * 语义与原手写逻辑逐分支一致（g_real_root 非空则用测试/注入指定的真实根）。
 * 失败闭合：保持 void 签名（不断模块 ABI，见 nsp_module.h），放不下时写空串
 * 而非截断串——调用方以截断路径 open 会读写**错误的文件**，空串则以 ENOENT
 * 失败（fail-closed）。P3：每展开点独立计数、前 3 次带调用点告警（不同场景
 * 不再被一次性标志屏蔽），之后每 1024 次补一行抑制计数。
 * 输入恒受 MAX_PATH_LEN/PATH_MAX 约束，实际不可达；一旦出现即排查。 */
#define PATH_SNPRINTF(out, sz, ...)                                                                \
    do {                                                                                           \
        int _pn = snprintf(out, sz, __VA_ARGS__);                                                  \
        if (_pn < 0 || (size_t)_pn >= (sz)) {                                                      \
            (out)[0] = '\0'; /* 失败闭合：截断串永不外流 */                                        \
            static _Atomic unsigned _pwarn_n = 0;                                                  \
            unsigned _n0 = atomic_fetch_add(&_pwarn_n, 1);                                         \
            if (_n0 < 3)                                                                           \
                LOG_WRN("路径合成截断[%s:%d]（需 %d/限 %zu），已置空失败", __func__, __LINE__,     \
                        _pn, (size_t)(sz));                                                        \
            else if (_n0 % 1024 == 0)                                                              \
                LOG_WRN("路径合成截断[%s:%d]已累计 %u 次（抑制中）", __func__, __LINE__, _n0);     \
        }                                                                                          \
    } while (0)

void common_default_real_path(int user_id, const char* sub_path, char* out, size_t sz) {
    if (!out || sz == 0) return;
    if (!sub_path) sub_path = "/";
    if (user_id >= 0) {
        if (g_real_root[0])
            PATH_SNPRINTF(out, sz, "%s/%d%s", g_real_root, user_id, sub_path);
        else
            PATH_SNPRINTF(out, sz, STORAGE_BASE "/%d%s", user_id, sub_path);
    } else {
        if (g_real_root[0])
            PATH_SNPRINTF(out, sz, "%s%s", g_real_root, sub_path);
        else
            PATH_SNPRINTF(out, sz, STORAGE_BASE "%s", sub_path);
    }
}

/* FUSE 视角路径 "/<user_id><sub_path>"：common_parse_user_layer 的逆运算。
   事件通道的 QUERY 把绝对 spath 反解成 (user, sub) 后，必须换回这个层级再交给
   fw_acl_check/fw_rules_resolve（两者的 path 入参都是 FUSE 视角）。放不下返回 -1
   并清空输出：截断会让判定作用在**另一个路径**上（ACL/规则按路径前缀分类，
   截断后可能从"他包 Android/data"变成"自己的普通目录"，即放行）。 */
int common_fuse_user_path(int user_id, const char* sub_path, char* out, size_t sz) {
    if (!out || sz == 0) return -1;
    if (!sub_path) sub_path = "/";
    int n = (user_id < 0) ? snprintf(out, sz, "%s", sub_path)
                          : snprintf(out, sz, "/%d%s", user_id, sub_path);
    if (n < 0 || (size_t)n >= sz) {
        out[0] = '\0';
        return -1;
    }
    return 0;
}

/* 存储视图路径：应用看到的绝对路径 NSP_ANDROID_EMULATED_ROOT/<user_id><sub_path>。
   user_id<0 表无用户层（挂载点根）：原样输出 sub_path——视图里没有用户层可拼。
   与 common_default_real_path 的分工见 common.h：本函数恒为**视图**口径，
   不读 g_real_root（测试根是 daemon 内部实现细节，应用看不到）。 */
void common_view_path(int user_id, const char* sub_path, char* out, size_t sz) {
    if (!out || sz == 0) return;
    if (!sub_path) sub_path = "/";
    if (user_id < 0) {
        PATH_SNPRINTF(out, sz, "%s", sub_path);
        return;
    }
    PATH_SNPRINTF(out, sz, NSP_ANDROID_EMULATED_ROOT "/%d%s", user_id, sub_path);
}

void common_storage_root(int user_id, char* out, size_t sz) {
    if (!out || sz == 0) return;
    if (user_id < 0) user_id = 0;
    if (g_real_root[0])
        PATH_SNPRINTF(out, sz, "%s/%d", g_real_root, user_id);
    else
        PATH_SNPRINTF(out, sz, STORAGE_BASE "/%d", user_id);
}

/* 沙盒目录名：默认 NSP_SANDBOX_DIRNAME，配置发布时经 common_set_sandbox_dirname
   单点覆盖（[GLOBAL] 段 SANDBOX_DIR，热重载生效）；common_sandbox_path 唯一消费 */
static char g_sandbox_dirname[64] = NSP_SANDBOX_DIRNAME;

void common_set_sandbox_dirname(const char* name) {
    if (!name || !name[0] || strlen(name) >= sizeof(g_sandbox_dirname) || strchr(name, '/'))
        return; /* 非法回退：保持现值（解析层已挡，此处兜底） */
    strcpy(g_sandbox_dirname, name);
}

int common_sandbox_path(int uid, const char* pkg, char* out, size_t sz) {
    if (!pkg || !pkg[0] || !out || sz == 0) return -1;
    if (uid < 0) uid = 0;
    /* 落点是应用外部数据目录 <STORAGE_BASE>/<uid>/Android/data/<pkg>/<沙盒目录名>
       （默认 "sandbox"，配置可覆盖） */
    const char* dirname = g_sandbox_dirname;
    int need;
    if (g_real_root[0])
        need = snprintf(nullptr, 0, "%s/%d/Android/data/%s/%s", g_real_root, uid, pkg, dirname);
    else
        need = snprintf(nullptr, 0, STORAGE_BASE "/%d/Android/data/%s/%s", uid, pkg, dirname);
    if (need <= 0 || (size_t)need >= sz) return -1;
    if (g_real_root[0])
        snprintf(out, sz, "%s/%d/Android/data/%s/%s", g_real_root, uid, pkg, dirname);
    else
        snprintf(out, sz, STORAGE_BASE "/%d/Android/data/%s/%s", uid, pkg, dirname);
    return 0;
}

int common_storage_child_path(const char* parent, const char* child, char* out, size_t sz) {
    if (!out || sz == 0) {
        errno = EINVAL;
        return -1;
    }
    out[0] = '\0';
    if (!parent || !child || !child[0] || strchr(child, '/') ||
        strcmp(child, ".") == 0 || strcmp(child, "..") == 0) {
        errno = EINVAL;
        return -1;
    }
    size_t plen = strnlen(parent, PATH_MAX);
    size_t clen = strnlen(child, NAME_MAX + 1);
    if (plen == PATH_MAX || clen > NAME_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    char base[PATH_MAX];
    common_storage_base(base, sizeof base);
    size_t blen = strlen(base);
    if (!blen || plen <= blen || strncmp(parent, base, blen) != 0 || parent[blen] != '/' ||
        common_parse_user_layer(parent + blen, nullptr, nullptr) != 1) {
        errno = EINVAL;
        return -1;
    }
    for (const char* p = parent + blen; *p;) {
        if (*p == '/') { p++; continue; }
        const char* start = p;
        while (*p && *p != '/') p++;
        size_t n = (size_t)(p - start);
        if ((n == 1 && start[0] == '.') ||
            (n == 2 && start[0] == '.' && start[1] == '.')) {
            errno = EINVAL;
            return -1;
        }
    }
    while (plen > blen + 1 && parent[plen - 1] == '/') plen--;
    if (plen + 1 + clen >= sz || plen + 1 + clen >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, parent, plen);
    out[plen] = '/';
    memcpy(out + plen + 1, child, clen + 1);
    return 0;
}

/* fd 属性收尾与路径口径复用同一个 mode 算法；路径仅用于词法归类，
 * 不用它 stat/chown/chmod/xattr，避免 mkdir 后名字被换成链接时穿透目标。 */
static void common_apply_fd_attrs(int parent_fd, int child_fd, const char* path, mode_t mode) {
    struct stat pst, est;
    if (fstat(parent_fd, &pst) != 0 || fstat(child_fd, &est) != 0) return;
    (void)fchown(child_fd, pst.st_uid, pst.st_gid);
    (void)fchmod(child_fd, new_entry_mode(path, mode, &pst, est.st_mode));
#ifdef TARGET_ANDROID
    char context[256];
    ssize_t len = fgetxattr(parent_fd, "security.selinux", context, sizeof context);
    if (len > 0)
        (void)fsetxattr(child_fd, "security.selinux", context, (size_t)len, 0);
    else if (strncmp(path, STORAGE_BASE, sizeof(STORAGE_BASE) - 1) == 0)
        (void)fsetxattr(child_fd, "security.selinux", NSP_DEFAULT_FILE_CONTEXT,
                       sizeof(NSP_DEFAULT_FILE_CONTEXT), 0);
#endif
}

int common_mkdir_storage_child(const char* parent, const char* child, mode_t mode) {
    char path[PATH_MAX], base[PATH_MAX];
    if (common_storage_child_path(parent, child, path, sizeof path) < 0) return -1;
    common_storage_base(base, sizeof base);
    size_t blen = strlen(base);
    char components[PATH_MAX];
    /* 完整 child 路径已通过长度与根边界校验，parent 后缀必然放得下。 */
    memcpy(components, parent + blen, strlen(parent + blen) + 1);
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(base, flags);
    if (fd < 0) return -1;
    int rc = -1, child_fd = -1;
    char* save = nullptr;
    for (char* part = strtok_r(components, "/", &save); part;
         part = strtok_r(nullptr, "/", &save)) {
        int next = openat(fd, part, flags);
        if (next < 0) goto done;
        close(fd);
        fd = next;
    }
    bool created = mkdirat(fd, child, mode) == 0;
    if (!created && errno != EEXIST) goto done;
    child_fd = openat(fd, child, flags);
    if (child_fd < 0) goto done;
    if (created) common_apply_fd_attrs(fd, child_fd, path, mode);
    rc = 0;
done:;
    int saved_errno = errno;
    if (child_fd >= 0) close(child_fd);
    close(fd);
    errno = saved_errno;
    return rc;
}

/* ================= 存储根一级条目守卫 =================
 * 历史缺陷：/data/media（= /storage/emulated）顶层反复出现纯数字垃圾目录，
 * 只能在 /data/media 下删掉。链路：被注入的应用请求 /<数字>/… → fw_parse_path
 * 把第一个全数字段当 user_id（没有任何存在性校验）→ 真实路径
 * <STORAGE_BASE>/<数字>/… → mkdir/open(O_CREAT) 的父目录补建把
 * <STORAGE_BASE>/<数字> 造出来；守护进程以 root 执行，普通应用借此获得了
 * 「在存储根造条目」这一本应只有 vold/root 才有的能力。
 *
 * 因此把「存储根一级条目」提升为框架级不变量：**FUSE 视图永不创建/删除一级
 * 条目**（读写既有条目照旧）；「不存在的用户层」读写都按 ENOENT（根级 REDIRECT
 * 下规则引擎会把 /<数字> 合成为“已存在目录”，读侧不拦应用就会下探并触发出落盘）。
 * 判定由路由层 fail-closed，三个出口集中在本节，禁止各回调私刻判定（与 fw_route
 * 的 hidden/ro 单点同一红线）。 */

/* 有效存储根：--root=<测试/注入根> 优先，否则 STORAGE_BASE（与
   common_default_real_path 同口径）。放不下写空串失败闭合。 */
void common_storage_base(char* out, size_t sz) {
    if (!out || sz == 0) return;
    PATH_SNPRINTF(out, sz, "%s", g_real_root[0] ? g_real_root : STORAGE_BASE);
    /* 归一尾部 '/'：--root=<dir>/ 这种写法会让 base 以 '/' 结尾，层级判定
       （real_path[bl] != '/'）与一级组件切片整体错位、守卫静默失效——统一剥掉 */
    size_t n = strlen(out);
    while (n > 1 && out[n - 1] == '/') out[--n] = '\0';
}

/* real_path 是否恰为「存储根一级条目」：<base>/<单个组件>（其后不再有 '/'）。
   存储根本身、更深层路径、以及不在存储根下的路径（FTP 目标、测试根外重定向）
   均返回 false——只拦「在存储根下新建/删改一级条目」这一件事。 */
bool common_is_storage_root_entry(const char* real_path) {
    if (!real_path || real_path[0] != '/') return false;
    /* 尾部斜杠归一：real_path 由 <base>/<uid><sub_path> 合成，sub_path 为 "/"
       时会带尾 '/'（如 /data/media/999/ 指的就是用户根条目本身）——不归一会漏判 */
    size_t rl = strlen(real_path);
    while (rl > 1 && real_path[rl - 1] == '/') rl--;
    char base[PATH_MAX];
    common_storage_base(base, sizeof base);
    size_t bl = strlen(base);
    if (bl == 0 || rl <= bl + 1) return false;
    if (strncmp(real_path, base, bl) != 0) return false;
    if (real_path[bl] != '/') return false; /* <base> 本身 或 <base>xxx 同前缀异名 */
    const char* name = real_path + bl + 1;
    size_t nl = rl - bl - 1; /* 一级组件长度（已去尾斜杠） */
    if (nl == 0) return false; /* 存储根本身 */
    for (size_t i = 0; i < nl; i++) {
        if (name[i] == '/') return false; /* 更深层：不是一级条目 */
    }
    return true;
}

/* 创建类回调的父目录补建唯一出口（daemon 的 create/mkdir/symlink/rename 与
   沙盒落点共用）：**绝不创建存储根一级组件**——一级组件缺失即失败
   （errno=ENOENT，由调用方原样回给内核），避免 mkdir_recursive_p 替普通应用
   在存储根下 materialize 目录。非存储根路径沿用原语义（FTP 相对目标等）。
   注意：本函数只保证「不新建一级组件」，已有的一级组件（用户根/obb）下照常
   递归补建。 */
int common_mkdir_within_storage(const char* dir, mode_t mode) {
    if (!dir || dir[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    char base[PATH_MAX];
    common_storage_base(base, sizeof base);
    size_t bl = strlen(base);
    if (bl > 0 && strncmp(dir, base, bl) == 0 && dir[bl] == '/') {
        const char* name = dir + bl + 1;
        if (name[0] == '\0') return 0; /* 存储根本身：必然已存在 */
        const char* slash = strchr(name, '/');
        if (!slash) {
            /* 目标**就是**存储根一级组件本身：永不创建（由 vold 掌管） */
            errno = ENOENT;
            return -1;
        }
        /* 从一级组件之后的第二个组件起递归补建：一级组件只作前缀、不参与
           mkdir（连 access/mkdir 都不做，顺带堵掉「查与建之间被删→重建」的窄窗口）。
           它若缺失，首次 mkdir 自然 ENOENT。 */
        return mkdir_p_impl(dir, mode, true, (size_t)(slash - dir) + 1);
    }
    return mkdir_recursive_p(dir, mode);
}

/* ================= FUSE 路径 <uid>/ 用户层解析（唯一实现） =================
 * fw_parse_path（框架路由）与 br_strip_and_sanitize（规则引擎）历史上各写一份、
 * 语义必须逐行一致——现共用本函数。三点约定：
 *   - 只有「完整 user_id 目录」才剥离：数字序列后是结尾或 '/'（/0、/10/…）；
 *     数字前缀文件名（/1_abc.txt、/12_34）不剥离（见 vfs_readdir 的 uid_dir 判定）；
 *   - 数字串超出 int 范围只有两种结局：整段就是数字（或数字后紧跟 '/'）→ -1
 *     （非法用户层；atoi 溢出是 UB，实测 /4294967296/x 会被别名成 /0/x——把别人
 *     的存储当成本用户，必须 fail-closed）；数字后跟其它字符（/1_abc.txt、
 *     /2147483648_notes）→ 0（它本来就不是用户层，判非法会让真实目录 ENOENT）；
 *   - 返回值：1=命中（*user_id 与 *sub_path 有效）、0=无用户层（*sub_path 指回原
 *     路径）、-1=非法（调用方按 ENOENT 处理）。 */
int common_parse_user_layer(const char* path, int* user_id, const char** sub_path) {
    if (user_id) *user_id = -1;
    if (sub_path) *sub_path = path;
    if (!path || path[0] != '/' || path[1] < '0' || path[1] > '9') return 0;
    const char* d = path + 1;
    long v = 0;
    while (*d >= '0' && *d <= '9') {
        int digit = *d - '0';
        if (v > (INT_MAX - digit) / 10) {
            /* 数字溢出：只有整段就是「数字」或「数字/…」时才算非法用户层。
               /2147483648_notes 这类一级名称不是用户层，判非法会让这个真实目录
               在 FUSE 视图里变成 ENOENT。 */
            while (*d >= '0' && *d <= '9') d++;
            return (*d == '\0' || *d == '/') ? -1 : 0;
        }
        v = v * 10 + digit;
        d++;
    }
    if (*d != '\0' && *d != '/') return 0; /* 数字前缀文件名：不剥离 */
    if (user_id) *user_id = (int)v;
    if (sub_path) *sub_path = (*d == '/') ? d : "/";
    return 1;
}

/* ---- 有界外部命令执行（见 include/common.h 的合同）----
 * 旧调用点是 popen("pm list ...") + fgets：`pm` 要 binder 到 system_server，慢或挂
 * 住时没有时间上界，而两处都在关键路径上（scan_active_users 在配置视图里、
 * sys_pkg 刷新在注入器事件循环/热重载线程里）——一次挂起放大成整个进程无响应。
 * 这里只做三件事：fork+exec /bin/sh -c、按行回调、预算到点 SIGKILL。
 * 收尾纪律沿用 fw_pkg 的有界子进程：只在「尚未 wait 到退出」时 kill（已回收的
 * pid 可能被内核复用），回收只用 WNOHANG + 20ms 宽限；仍不退出就交给调用方的
 * SIGCHLD 回收/init，绝不在这里 waitpid(0)。 */
#define COMMON_CMD_REAP_MS 20
#define COMMON_CMD_DEFAULT_BUDGET_MS 1000 /* 调用方给了非正预算时的兜底 */
#define COMMON_CMD_LINE_MAX 512

/* 只在「尚未 wait 到退出」时才允许 kill（已回收的 pid 可能被内核复用） */
static bool common_cmd_reaped(pid_t pid) {
    pid_t w = waitpid(pid, NULL, WNOHANG);
    return w == pid || (w < 0 && errno == ECHILD);
}

/* 有界回收：WNOHANG + 1ms 轮询，最多 COMMON_CMD_REAP_MS；仍不退出就交出去 */
static bool common_cmd_reap_bounded(pid_t pid) {
    uint64_t start = nsp_mono_ms();
    for (;;) {
        if (common_cmd_reaped(pid)) return true;
        uint64_t now = nsp_mono_ms();
        if (start == 0 || now == 0 || now - start >= COMMON_CMD_REAP_MS) return false;
        struct pollfd none = {.fd = -1, .events = 0, .revents = 0};
        (void)poll(&none, 1, 1);
    }
}

int common_run_cmd_lines(const char* shell_cmd, int budget_ms, NspCmdLineFn on_line, void* ctx,
                         bool* timed_out) {
    if (timed_out) *timed_out = false;
    if (!shell_cmd) return -1;
    if (budget_ms <= 0) budget_ms = COMMON_CMD_DEFAULT_BUDGET_MS; /* 预算非法给默认值，绝不当成成功 */
    int fds[2];
    /* O_CLOEXEC：管道端不进入被 exec 的命令（子进程显式 dup2 到 stdout 后即不再需要） */
    if (pipe2(fds, O_CLOEXEC) != 0) {
        if (errno != ENOSYS || pipe(fds) != 0) return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        /* 子进程：stdout 接管道、stderr 丢弃；这两个 fd 会在 exec 前被 dup2 到 0/1/2，
         * 故不能设 CLOEXEC（exec 后它们就是标准 fd），其余项目 fd 不在本进程里。 */
        if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(127);
        /* fds[1] 恰好就是 1 时 dup2 是空操作，CLOEXEC 仍在：exec 会把标准输出关掉，
           父进程只能读到 EOF（命令输出整段丢失）。显式清位兜住这一格。 */
        int sflag = fcntl(STDOUT_FILENO, F_GETFD);
        if (sflag < 0 || fcntl(STDOUT_FILENO, F_SETFD, sflag & ~FD_CLOEXEC) < 0) _exit(127);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull != STDERR_FILENO) close(devnull);
        }
        /* 不能无条件关两端：调用方的 stdout 原本关着时 pipe 会拿到 fd 1，
           dup2 之后它已经是本次的标准输出，再 close 就把输出关掉了 */
        if (fds[0] != STDOUT_FILENO) close(fds[0]);
        if (fds[1] != STDOUT_FILENO) close(fds[1]);
        execl("/bin/sh", "sh", "-c", shell_cmd, (char*)NULL);
        execl("/system/bin/sh", "sh", "-c", shell_cmd, (char*)NULL);
        _exit(127);
    }
    close(fds[1]);
    char line[COMMON_CMD_LINE_MAX];
    size_t used = 0;
    bool timed = false;
    bool failed = false;
    bool eof = false;
    uint64_t start = nsp_mono_ms();
    for (;;) {
        if (start == 0) { /* 单调钟不可用：不能把「量不了时间」当成「命令很快完成」 */
            failed = true;
            break;
        }
        uint64_t now = nsp_mono_ms();
        if (now == 0 || (int)(now - start) >= budget_ms) {
            timed = true;
            break;
        }
        int remain = budget_ms - (int)(now - start);
        struct pollfd pfd = {.fd = fds[0], .events = POLLIN, .revents = 0};
        int pr = poll(&pfd, 1, remain);
        if (pr < 0) {
            if (errno == EINTR) continue;
            failed = true;
            break;
        }
        if (pr == 0) {
            timed = true;
            break;
        }
        ssize_t got = read(fds[0], line + used, sizeof line - used);
        if (got < 0) {
            if (errno == EINTR) continue;
            failed = true;
            break;
        }
        if (got == 0) {
            eof = true; /* EOF 只说明输出关掉了，命令本身可能还在跑 */
            break;
        }
        size_t pos = 0;
        size_t end = used + (size_t)got;
        while (pos < end) {
            char* nl = memchr(line + pos, '\n', end - pos);
            if (!nl) break;
            size_t len = (size_t)(nl - (line + pos));
            line[pos + len] = '\0'; /* 用换行占位，行长 = len */
            if (on_line) on_line(line + pos, ctx);
            pos += len + 1;
        }
        /* 剩余部分（含被截断的超长行）搬回行首，等下一段补齐。
           只有缓冲**真的写满**（512 字节）才按块交付：旧实现在 511 字节时就写
           line[511]='\0'，第 512 个字节被丢弃；也不能整块清零，那样未交付的
           最后一个字节要留到下一轮。 */
        used = end - pos;
        if (used >= sizeof line) {
            char tail = line[sizeof line - 1];
            line[sizeof line - 1] = '\0';
            if (on_line) on_line(line, ctx); /* fgets 语义：超长行按块返回 */
            line[0] = tail;
            used = 1;
        } else if (used > 0) {
            memmove(line, line + pos, used);
        }
    }
    if (used > 0 && !timed) { /* 末行无换行：fgets 同样返回 */
        line[used] = '\0';
        if (on_line) on_line(line, ctx);
    }
    if (!timed && !failed && eof) {
        /* 输出比命令先结束（后台子命令、提前关 stdout）：预算覆盖的是整条命令，
           必须确认它真的在预算内退出，否则调用方会把仍在跑的命令当成功 */
        for (;;) {
            if (common_cmd_reaped(pid)) break;
            uint64_t now = nsp_mono_ms();
            if (now == 0 || (int)(now - start) >= budget_ms) {
                timed = true;
                break;
            }
            usleep(5000);
        }
    }
    if (timed && timed_out) *timed_out = true;
    /* 超时或读管道失败都不能把子进程留在跑：只在「尚未 wait 到退出」时才 kill
       （已回收的 pid 可能被内核复用，kill 它等于杀死陌生进程）。回收只用 WNOHANG
       + 20ms 宽限，仍不退出的僵尸交给调用方的 SIGCHLD 回收者/init，绝不 waitpid(0)。 */
    if (timed || failed) {
        if (!common_cmd_reaped(pid)) (void)kill(pid, SIGKILL);
    }
    (void)common_cmd_reap_bounded(pid);
    close(fds[0]);
    return failed ? -1 : 0;
}
