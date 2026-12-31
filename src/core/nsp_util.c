#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* pthread_setname_np 声明所需（模块侧无 -D_GNU_SOURCE 时） */
#endif
#include "nsp_util.h"
#include "nsp_constants.h"
#include "nsp_log.h"
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

char* nsp_str_trim(char* s) {
    if (!s) return s;
    while (*s && isspace((unsigned char)*s)) s++;
    char* end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) end--;
    *end = '\0';
    return s;
}

void nsp_log_line_sanitize(const char* in, char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    size_t w = 0;
    if (in) {
        for (const unsigned char* p = (const unsigned char*)in; *p; p++) {
            char esc[5];
            size_t elen = 0;
            switch (*p) {
            case '\n': memcpy(esc, "\\n", 2); elen = 2; break;
            case '\r': memcpy(esc, "\\r", 2); elen = 2; break;
            case '\t': memcpy(esc, "\\t", 2); elen = 2; break;
            case '\\': memcpy(esc, "\\\\", 2); elen = 2; break;
            default:
                if (*p < 0x20 || *p == 0x7f) {
                    snprintf(esc, sizeof esc, "\\x%02x", *p);
                    elen = 4;
                } else {
                    esc[0] = (char)*p;
                    elen = 1;
                }
            }
            if (w + elen + 1 > out_sz) break; /* 放不下即止（不半截转义） */
            memcpy(out + w, esc, elen);
            w += elen;
        }
    }
    out[w] = '\0';
}

bool nsp_log_gate(NspLogGate* st, const char* sample, int quiet_sec, unsigned* out_suppressed) {
    if (out_suppressed) *out_suppressed = 0;
    if (!st) return true;
    time_t now = time(nullptr);
    if (quiet_sec > 0 && st->last != 0 && now - st->last < (time_t)quiet_sec) {
        st->suppressed++;
        if (sample) snprintf(st->sample, sizeof st->sample, "%s", sample);
        return false;
    }
    if (out_suppressed) *out_suppressed = st->suppressed;
    st->suppressed = 0;
    st->last = now;
    if (sample) snprintf(st->sample, sizeof st->sample, "%s", sample);
    return true;
}

bool nsp_send_all(int fd, const char* buf, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue; /* 信号中断继续，防止大 JSON 应答截断 */
            return false;
        }
        if (n == 0) return false; /* 对端已关闭 */
        buf += n;
        len -= (size_t)n;
    }
    return true;
}

socklen_t nsp_uds_abstract_addr(struct sockaddr_un* addr, const char* name) {
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    addr->sun_path[0] = '\0';
    /* 长度按截断后实际写入计算（P2：旧版用截断前 strlen(name)，超长名会使
       bind/connect 的地址长度越过 sun_path 真实内容造成越界读） */
    strncpy(addr->sun_path + 1, name, sizeof(addr->sun_path) - 2);
    addr->sun_path[sizeof(addr->sun_path) - 1] = '\0';
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(addr->sun_path + 1));
}

int nsp_peer_cred(int fd, pid_t* pid, uid_t* uid, gid_t* gid) {
    struct ucred cred;
    socklen_t len = sizeof cred;
    if (fd < 0) return -1;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return -1;
    if (pid) *pid = cred.pid;
    if (uid) *uid = cred.uid;
    if (gid) *gid = cred.gid;
    return 0;
}

int nsp_mkdir_p(const char* path, mode_t mode) {
    if (!path || !*path) return -1;
    char tmp[4096];
    size_t n = strlen(path);
    if (n >= sizeof(tmp)) return -1; /* 拒绝超长输入，杜绝 snprintf 静默截断 */
    memcpy(tmp, path, n + 1);
    if (n > 0 && tmp[n - 1] == '/') tmp[n - 1] = '\0';
    for (char* p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                *p = '/';
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

void nsp_escape_cgroup(void) {
    char pid_s[32];
    snprintf(pid_s, sizeof(pid_s), "%d", (int)getpid());
    const char* targets[] = {
        "/sys/fs/cgroup/cgroup.procs", /* v2 根 cgroup */
        "/dev/cpuctl/tasks",           /* v1 cpu */
        "/dev/cpuset/tasks",           /* v1 cpuset */
        "/dev/stune/tasks"             /* v1 stune */
    };
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        int fd = open(targets[i], O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            /* 静默吞掉写入失败：路径在不同版本/配置下可能不存在或无写权限 */
            (void)write(fd, pid_s, strlen(pid_s));
            close(fd);
        }
    }
}

void nsp_daemonize(int preserve_fd) {
    pid_t pid = fork();
    if (pid < 0) exit(1);
    if (pid > 0) exit(0); /* 父进程退出，service.sh 无需 & 即返回 */
    setsid();
    pid = fork(); /* 二次 fork 确保不重新获得控制终端 */
    if (pid < 0) exit(1);
    if (pid > 0) exit(0);
    /* SIGPIPE 忽略必须在 daemonize 后设置：fork 子进程继承信号表，
       第二次 fork 后的孙子进程才是实际 daemon，此时设置最稳 */
    signal(SIGPIPE, SIG_IGN);
    /* 钳制 close 范围上限：sysconf 在某些环境可能返回 -1 或极大值 */
    long max_fd_l = sysconf(_SC_OPEN_MAX);
    int max_fd = (max_fd_l <= 0 || max_fd_l > 4096) ? 4096 : (int)max_fd_l;
    for (int x = max_fd; x >= 0; x--) {
        if (x != preserve_fd) close(x);
    }
    int dev_null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (dev_null >= 0) {
        dup2(dev_null, 0);
        dup2(dev_null, 1);
        dup2(dev_null, 2);
        if (dev_null > 2) close(dev_null);
    }
}

void nsp_set_thread_name(const char* name) {
    if (!name || !name[0]) return;
#ifdef __linux__
    /* TASK_COMM_LEN=16（含 NUL）：超长截断，调用方无需预处理 */
    char buf[16];
    snprintf(buf, sizeof(buf), "%.15s", name);
    pthread_setname_np(pthread_self(), buf);
#else
    (void)name;
#endif
}

/* ==================== App-rules 路径合成 ==================== */
/* 语义见 nsp_util.h：config_dir 由调用方传入（模块侧不链接 common.c）。 */

void nsp_app_rule_dir(const char* config_dir, int uid, char* out, size_t sz) {
    if (!out || sz == 0) return;
    if (uid == 0)
        snprintf(out, sz, "%s/%s", config_dir, NSP_APP_RULES_DIRNAME);
    else
        snprintf(out, sz, "%s/%s-%d", config_dir, NSP_APP_RULES_DIRNAME, uid);
}

void nsp_app_rule_path(const char* config_dir, int uid, const char* pkg, char* out, size_t sz) {
    if (!out || sz == 0) return;
    if (uid == 0)
        snprintf(out, sz, "%s/%s/%s.conf", config_dir, NSP_APP_RULES_DIRNAME, pkg);
    else
        snprintf(out, sz, "%s/%s-%d/%s.conf", config_dir, NSP_APP_RULES_DIRNAME, uid, pkg);
}

bool nsp_switch_on(const char* val) { return val && (strcmp(val, "ON") == 0 || strcmp(val, "1") == 0); }

bool nsp_str_parse_uint_range(const char* s, int lo, int hi, int* out) {
    if (!s || !*s) return false;
    long v = 0;
    for (const char* p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (*p - '0');
        /* 先按 hi 截断再继续累加：溢出 UB 会把 /4294967296 变成 0（见
           common_parse_user_layer 的事故记录），这里一律判非法 */
        if (v > hi) return false;
    }
    if (v < lo) return false;
    if (out) *out = (int)v;
    return true;
}

bool nsp_path_under_or_eq(const char* path, const char* prefix) {
    if (!path || !prefix || !path[0] || !prefix[0]) return false;
    if (strcmp(prefix, "/") == 0) return true;
    const size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return false;
    return path[plen] == '\0' || path[plen] == '/';
}

bool nsp_app_rules_dir_uid(const char* name, int* uid) {
    if (!name) return false;
    if (strcmp(name, NSP_APP_RULES_DIRNAME) == 0) {
        if (uid) *uid = 0;
        return true;
    }
    /* "-" 后缀形态长度 = "App-rules-" 字面量长度（sizeof-1 = 10） */
    const size_t plen = sizeof(NSP_APP_RULES_DIRNAME "-") - 1;
    if (strncmp(name, NSP_APP_RULES_DIRNAME "-", plen) != 0) return false;
    return nsp_str_parse_uint_range(name + plen, 0, MAX_REASONABLE_UID - 1, uid);
}

bool nsp_is_app_rules_dirname(const char* name) {
    /* "-" 后缀形态长度 = "App-rules-" 字面量长度（sizeof-1 = 10） */
    return name &&
           (strcmp(name, NSP_APP_RULES_DIRNAME) == 0 ||
            strncmp(name, NSP_APP_RULES_DIRNAME "-", sizeof(NSP_APP_RULES_DIRNAME "-") - 1) == 0);
}

/* ==================== 日志级别词法 ==================== */
/* 声明在 nsp_log.h（级别词汇的唯一出处），实现放这里——纯查表、无全局依赖，
   log_monitor/log_ctl 与不链接 common.c 的模块都能直接链接复用。log_monitor
   的落盘 / 查询 / 流式三处渲染共用，避免各写一份名称表。 */

const char* nsp_log_level_name(int level) {
    switch (level) {
        case LOG_DEBUG: return "DEBUG";
        case LOG_INFO: return "INFO";
        case LOG_WARN: return "WARN";
        case LOG_ERROR: return "ERROR";
        /* 通道标记（LOG_IO/LOG_LOGCAT）不经此渲染；越界值按 INFO 兜底，
           与 log_internal 对级别的宽容一致 */
        default: return "INFO";
    }
}

int nsp_log_level_parse(const char* name) {
    if (!name || !*name) return -1;
    const char* p = name;
    while (*p >= '0' && *p <= '9') p++;
    int level = -1;
    if (p != name && *p == '\0') {
        level = atoi(name); /* 旧落盘行：纯数字等级 */
    } else {
        for (int i = LOG_DEBUG; i <= LOG_ERROR; i++) {
            if (strcmp(name, nsp_log_level_name(i)) == 0) {
                level = i;
                break;
            }
        }
    }
    /* 越界（未知名称 / 损坏的数字字段）一律判为无效：若原样放行，`9` 会通过
       任何 `--level` 过滤、又被 nsp_log_level_name 渲染成 INFO，等级面全失真 */
    return (level >= LOG_DEBUG && level <= LOG_ERROR) ? level : -1;
}

/* ==================== 通用动态扩充（低内存快道 + 堆溢出） ==================== */

static size_t nsp_dyn_limit(size_t max) {
    size_t lim = NSP_DYN_FORMAT_MAX;
    if (max > 0 && max < lim) lim = max;
    return lim;
}

char* nsp_vformat_dynamic(size_t max, const char* fmt, va_list ap) {
    if (!fmt) {
        errno = EINVAL;
        return NULL;
    }
    size_t lim = nsp_dyn_limit(max);
    va_list aq;
    va_copy(aq, ap);
    int need = vsnprintf(NULL, 0, fmt, aq);
    va_end(aq);
    if (need < 0) return NULL;
    if ((size_t)need >= lim) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    char* out = malloc((size_t)need + 1);
    if (!out) {
        errno = ENOMEM;
        return NULL;
    }
    va_copy(aq, ap);
    int n2 = vsnprintf(out, (size_t)need + 1, fmt, aq);
    va_end(aq);
    if (n2 < 0 || n2 != need) {
        free(out);
        return NULL;
    }
    return out;
}

char* nsp_format_dynamic(size_t max, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char* r = nsp_vformat_dynamic(max, fmt, ap);
    va_end(ap);
    return r;
}

int nsp_snprintf_dyn(char* fixed, size_t fixed_sz, char** heap_out, size_t max,
                     const char* fmt, ...) {
    if (heap_out) *heap_out = NULL;
    if (!fmt) return -1;
    /* 纯堆路径（无栈缓冲）：算长 → 一次 malloc → 落定 */
    if (!fixed || fixed_sz == 0) {
        va_list ap;
        va_start(ap, fmt);
        va_list aq;
        va_copy(aq, ap);
        int need = vsnprintf(NULL, 0, fmt, aq);
        va_end(aq);
        if (need < 0) {
            va_end(ap);
            return -1;
        }
        if ((size_t)need >= nsp_dyn_limit(max)) {
            va_end(ap);
            errno = ENAMETOOLONG;
            return -1;
        }
        if (!heap_out) {
            va_end(ap);
            return need;
        }
        char* h = malloc((size_t)need + 1);
        if (!h) {
            va_end(ap);
            errno = ENOMEM;
            return -1;
        }
        int n2 = vsnprintf(h, (size_t)need + 1, fmt, ap);
        va_end(ap);
        if (n2 < 0 || n2 != need) {
            free(h);
            return -1;
        }
        *heap_out = h;
        return need;
    }
    /* 栈快道：一次 vsnprintf 试写；返回值 need 本就是“需要多大”，
       放不下才 malloc 精确大小（常见短输入零堆分配）。 */
    va_list ap, aq;
    va_start(ap, fmt);
    va_copy(aq, ap);
    int need = vsnprintf(fixed, fixed_sz, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(aq);
        return -1;
    }
    if ((size_t)need < fixed_sz) {
        /* 装得进栈缓冲不等于合法：上限对两条路径必须同口径，否则同一个字符串
           走堆路径报 ENAMETOOLONG、走栈路径却被接受 */
        if ((size_t)need >= nsp_dyn_limit(max)) {
            va_end(aq);
            errno = ENAMETOOLONG;
            return -1;
        }
        va_end(aq);
        return need;
    }
    if ((size_t)need >= nsp_dyn_limit(max)) {
        va_end(aq);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (!heap_out) {
        va_end(aq);
        return need;
    }
    char* h = malloc((size_t)need + 1);
    if (!h) {
        va_end(aq);
        errno = ENOMEM;
        return -1;
    }
    int n2 = vsnprintf(h, (size_t)need + 1, fmt, aq);
    va_end(aq);
    if (n2 < 0 || n2 != need) {
        free(h);
        return -1;
    }
    *heap_out = h;
    return need;
}

int nsp_getline_capped(FILE* fp, char** buf, size_t* cap, size_t max, size_t* out_len) {
    if (!fp || !buf || !cap) {
        errno = EINVAL;
        return -1;
    }
    if (*buf == NULL || *cap < 256) {
        char* nb = realloc(*buf, 256);
        if (!nb) {
            errno = ENOMEM;
            return -1;
        }
        *buf = nb;
        *cap = 256;
    }
    size_t len = 0;
    (*buf)[0] = '\0';
    for (;;) {
        if (!fgets(*buf + len, *cap - len, fp)) {
            /* 读错误不是行结束：已读到的半行是**半行**，不能当完整末行交给
               调用方（规则读取会据此丢弃后面本来有效的行） */
            if (ferror(fp)) {
                errno = EIO;
                return -1;
            }
            /* 文件到此结束但已有内容 = 末行无换行：仍算一行 */
            if (len > 0) {
                if (max > 0 && len > max) return -2;
                if (out_len) *out_len = len;
                return 1;
            }
            return feof(fp) ? 0 : -1;
        }
        len += strlen(*buf + len);
        if (len > 0 && (*buf)[len - 1] == '\n') {
            (*buf)[--len] = '\0';
            if (len > 0 && (*buf)[len - 1] == '\r') (*buf)[--len] = '\0';
            /* 超长但不大（整行已在缓冲内）：按调用方约定整行跳过。
               空行（len==0）是有效行，返回 1 而非 0（0 只表 EOF）。 */
            if (max > 0 && len > max) return -2;
            if (out_len) *out_len = len;
            return 1;
        }
        if (feof(fp)) {
            if (max > 0 && len > max) return -2;
            if (out_len) *out_len = len;
            return 1;
        }
        /* 缓冲满而行未完：超长则只消费不存，峰值 ≤ max+512 */
        if (max > 0 && len >= max) {
            char discard[512];
            for (;;) {
                if (!fgets(discard, sizeof discard, fp)) break;
                if (strchr(discard, '\n') || feof(fp)) break;
            }
            return ferror(fp) ? -1 : -2;
        }
        size_t ncap = *cap * 2;
        /* 上限要给「正文 + CR + LF + NUL」留满：只留 max+2 时，正文正好 max
           字节并以 CRLF 结尾的行会在见到 LF 之前就填满缓冲，被判成超长丢掉，
           而同样的正文用 LF 结尾却合法。 */
        if (max > 0 && ncap > max + 3) ncap = max + 3;
        if (max == 0 && ncap > NSP_DYN_FORMAT_MAX) {
            errno = EFBIG;
            return -1;
        }
        if (ncap <= *cap) {
            /* max 极小（<256）导致无法扩容：转丢弃 */
            char discard[512];
            for (;;) {
                if (!fgets(discard, sizeof discard, fp)) break;
                if (strchr(discard, '\n') || feof(fp)) break;
            }
            return ferror(fp) ? -1 : -2;
        }
        char* nb = realloc(*buf, ncap);
        if (!nb) {
            errno = ENOMEM;
            return -1;
        }
        *buf = nb;
        *cap = ncap;
    }
}

uint64_t nsp_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int64_t nsp_mono_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000 + (int64_t)(ts.tv_nsec / 1000);
}

int64_t nsp_timespec_delta_us(const struct timespec* from, const struct timespec* to) {
    if (!from || !to) return 0;
    return (int64_t)(to->tv_sec - from->tv_sec) * 1000000 +
           (int64_t)(to->tv_nsec - from->tv_nsec) / 1000;
}

void nsp_timespec_add_ms(struct timespec* ts, int64_t ms) {
    if (!ts) return;
    /* C 的 % 对负数向零截断，故余数落在 (-1000, 1000)：下面的循环归一化能覆盖。 */
    ts->tv_sec += (time_t)(ms / 1000);
    ts->tv_nsec += (long)((ms % 1000) * 1000000L);
    while (ts->tv_nsec >= 1000000000L) {
        ts->tv_nsec -= 1000000000L;
        ts->tv_sec += 1;
    }
    while (ts->tv_nsec < 0) {
        ts->tv_nsec += 1000000000L;
        ts->tv_sec -= 1;
    }
}

bool nsp_deadline_after_ms(int clockid, int64_t ms, struct timespec* out) {
    if (!out) return false;
    struct timespec now;
    if (clock_gettime((clockid_t)clockid, &now) != 0) return false;
    nsp_timespec_add_ms(&now, ms);
    *out = now;
    return true;
}

int64_t nsp_timespec_delta_ms(const struct timespec* from, const struct timespec* to) {
    if (!from || !to) return 0;
    /* 毫秒按「秒差 ×1000 + 纳秒差 / 1e6」算，不走微秒中转：两次截断（ns→µs→ms）
       在跨秒且纳秒差不是整毫秒时会比朴素表达式少 1ms（{1,900000000} →
       {2,100000001} 是 201ms，经微秒中转得 200ms），预算边界因此可能多等一轮。
       两个表达式对整毫秒输入同值，故这是纯等价重构。 */
    return (int64_t)(to->tv_sec - from->tv_sec) * 1000 +
           (int64_t)(to->tv_nsec - from->tv_nsec) / 1000000;
}

bool nsp_uid_is_isolated(uid_t uid) {
    const uid_t app_id = uid % NSP_PER_USER_UID_STRIDE;
    return app_id >= NSP_ISOLATED_APP_ID_MIN && app_id <= NSP_ISOLATED_APP_ID_MAX;
}

bool nsp_uid_is_skipped(uid_t uid) {
    return uid == 0 || uid == (uid_t)-1 || nsp_uid_is_isolated(uid);
}

bool nsp_proc_pid_name(const char* name, int* out) {
    int pid;
    if (!nsp_str_parse_uint_range(name, 1, INT_MAX, &pid)) return false;
    if (out) *out = pid;
    return true;
}

bool nsp_proc_status_int(const char* line, const char* key, int* out) {
    if (!line || !key || !out) return false;
    const size_t klen = strlen(key);
    if (klen == 0 || strncmp(line, key, klen) != 0) return false;
    const char* p = line + klen;
    while (*p == ' ' || *p == '\t') p++;
    if (*p < '0' || *p > '9') return false;
    int val = 0;
    while (*p >= '0' && *p <= '9') {
        if (val > (INT_MAX - (*p - '0')) / 10) return false; /* 溢出即判否，不折回负数 */
        val = val * 10 + (*p - '0');
        p++;
    }
    *out = val;
    return true;
}

int nsp_proc_ppid(int pid) {
    if (pid <= 0) return -1;
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE* fp = fopen(path, "r");
    if (!fp) return -1;
    char buf[512];
    int ppid = -1;
    if (fgets(buf, sizeof buf, fp)) {
        /* 格式：pid (comm) state ppid ...；comm 可含空格与 ')'，从最后一个 ')' 往后数。
           state 是单个字符，其后一个空格，再往后才是 PPid——逐字符校验，不做
           无校验的 sscanf/atoi（那是收敛前 4 份副本的共同缺陷）。 */
        const char* close = strrchr(buf, ')');
        if (close && close[1] == ' ') {
            const char* p = close + 2;
            if (p[0] != '\0' && p[1] == ' ') {
                p += 2;
                if (*p >= '0' && *p <= '9') {
                    int val = 0;
                    bool ok = true;
                    while (*p >= '0' && *p <= '9') {
                        if (val > (INT_MAX - (*p - '0')) / 10) {
                            ok = false; /* 溢出即判否，不折回负数 */
                            break;
                        }
                        val = val * 10 + (*p - '0');
                        p++;
                    }
                    if (ok && (*p == '\0' || *p == ' ' || *p == '\n')) ppid = val;
                }
            }
        }
    }
    fclose(fp);
    return ppid;
}

/* 预筛：nprefixes == 0 时全放行。只做 strstr，不做边界判定——边界由调用方
   按 mount_point 精确比对（这里挡掉的是绝大多数无关行，省掉字段级解析）。 */
static bool mi_prefilter(const char* line, const char* const* prefixes, int nprefixes) {
    if (nprefixes <= 0 || !prefixes) return true;
    for (int i = 0; i < nprefixes; i++) {
        if (prefixes[i] && prefixes[i][0] && strstr(line, prefixes[i])) return true;
    }
    return false;
}

int nsp_mountinfo_scan_file(const char* path, const char* const* prefixes, int nprefixes,
                            NspMountLineFn cb, void* ctx, NspMountStats* out_stats) {
    if (!path || !cb) return -1;
    NspMountStats st = {0};
    FILE* fp = fopen(path, "re");
    if (!fp) return -1;
    /* seq_file 每次 read 都从头重放挂载表（按字节偏移重放到当前位置），缓冲越小
       越亏：默认 4KB 时真机 2.6MB 的挂载表要 ~640 次 read，等价 O(n²)。
       堆缓冲而非 static：后台线程与主循环可能并发扫描。 */
    char* iobuf = malloc(1u << 18);
    if (iobuf) setvbuf(fp, iobuf, _IOFBF, 1u << 18);
    int count = 0;
    int read_err = 0; /* 非 0 = 没读完：结论未知，绝不冒充完整挂载表 */
    char line[4096];
    for (;;) {
        if (!fgets(line, sizeof line, fp)) {
            /* 读失败与读到末尾必须分开：把「只读到半张表」当成「表里没有」，
               上层就会在活着的视图上再挂一层（路由规则随即失效）。
               EINTR 同样算失败、不重试：stdio 在 read 出错时已经把攒下的半行
               丢掉了，重试只能从下一行的中间续读，会静默漏掉一条记录还回报
               「读完了」——挂载表判断最怕的就是这种"看起来成功"的残缺。
               调用方拿到 -1 会保持原状，下一轮再看。errno 在出错这一刻就地保存：
               fclose 等后续调用会覆盖它，而 ferror 置位却没写 errno 时容易拿到
               上一次的残留值。 */
            if (!ferror(fp)) break;
            read_err = errno ? errno : EIO;
            break;
        }
        /* 超长行（填满缓冲且没遇换行）：整行丢弃并吃掉残段，绝不把一行裂成两条
           畸形条目——碎片化的挂载点会让上层 umount 到错误位置。
           这里不告警：本文件必须能脱离 common.c（log_internal）单独链接。 */
        const size_t llen = strlen(line);
        if (llen == sizeof line - 1 && line[llen - 1] != '\n') {
            int c;
            while ((c = fgetc(fp)) != EOF && c != '\n') {
            }
            /* 丢残段时也可能读错：这条路径不走 fgets，不在这里留住错误就再没有
               地方会看见它（回调提前收工时更是如此），整份扫描会带着"读完了"的
               结论返回。 */
            if (c == EOF && ferror(fp)) {
                read_err = errno ? errno : EIO;
                break;
            }
            st.truncated = true;
            continue;
        }
        st.lines++;
        st.bytes += (long)llen;
        if (!mi_prefilter(line, prefixes, nprefixes)) continue;
        st.candidates++;
        char mp[PATH_MAX] = {0};
        char dev[64] = {0};
        /* mount ID 与 parent ID 也解析出来：同一 mount_point 出现多行时，"哪一行
           在最上面"只能从父子关系得出（见 mount_manager.c 的 mnt_probe_cb）。 */
        int mount_id = 0;
        int parent_id = 0;
        if (sscanf(line, "%d %d %63s %*s %4095s", &mount_id, &parent_id, dev, mp) != 4) continue;
        char fstype[64] = {0};
        char src[PATH_MAX] = {0};
        const char* sep = strstr(line, " - ");
        if (sep && sscanf(sep + 3, "%63s %4095s", fstype, src) < 1) src[0] = '\0';
        int depth = 0;
        for (const char* p = mp; *p; p++)
            if (*p == '/') depth++;
        const NspMountLine ln = {.mount_point = mp,
                                 .source = src,
                                 .fstype = fstype,
                                 .dev = dev,
                                 .depth = depth,
                                 .mount_id = mount_id,
                                 .parent_id = parent_id};
        count++;
        if (cb(&ln, ctx) != 0) break;
    }
    /* 早退（回调说不用看了）时不进错误分支，不会误报。 */
    fclose(fp);
    free(iobuf);
    if (out_stats) *out_stats = st;
    if (read_err) {
        errno = read_err;
        return -1;
    }
    return count;
}

int nsp_mountinfo_scan(int pid, const char* const* prefixes, int nprefixes, NspMountLineFn cb,
                       void* ctx, NspMountStats* out_stats) {
    if (pid <= 0) return -1;
    char path[64];
    /* 自身进程走 /proc/self：省一次 pid 复用竞态窗口，也是既有实现与测试桩
       （--wrap=fopen 匹配 "/proc/self/mountinfo"）依赖的字面形态。 */
    if (pid == (int)getpid())
        snprintf(path, sizeof path, "/proc/self/mountinfo");
    else
        snprintf(path, sizeof path, "/proc/%d/mountinfo", pid);
    return nsp_mountinfo_scan_file(path, prefixes, nprefixes, cb, ctx, out_stats);
}

bool nsp_proc_comm_is(int pid, const char* name) {
    if (pid <= 0 || !name) return false;
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/comm", pid);
    FILE* fp = fopen(path, "r");
    if (!fp) return false;
    char buf[64];
    bool match = false;
    if (fgets(buf, sizeof buf, fp)) {
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = '\0';
        match = (strcmp(buf, name) == 0);
    }
    fclose(fp);
    return match;
}

