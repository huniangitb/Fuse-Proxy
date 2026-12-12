#ifndef NSP_UTIL_H
#define NSP_UTIL_H
/* nsp_util —— 轻量公共工具（纯 libc，无项目全局依赖）
 *
 * 归属约束：本头声明的函数不得引用 common.h 的全局（g_*）、日志系统与配置
 * 状态，以便各二进制（含不链接 common.c 的 rule_server）与 dlopen 热插拔
 * 模块（ftp_module 等）均可直接链接 src/core/nsp_util.c 复用，避免各文件
 * 各写一份 UDS 样板 / trim / mkdir -p / daemonize。
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>

/* 去首尾空白（含 \r\n）：原地修改并返回首字符指针（ftp_conf trim 与
 * config_parser clean_path_string 的公共前半段） */
char* nsp_str_trim(char* s);

/* 把可能含换行/控制字符的文本清洗成**单行安全日志文本**：\r\n 转义为 "\\r"/"\\n"、
 * 其余不可打印字符转义为 "\\xHH"，结果截断到 out_sz-1（恒以 NUL 结尾）。
 *
 * 动机：log_monitor 按 '\n' 拆行、按行首 "<数字>:" 取等级（见 log_monitor.c 的
 * 行协议），任何外部可控文本（客户端请求原文、包名等）直接拼进日志行即可伪造
 * 等级行（如 `garbage\n3:伪造` → 一条伪造的 ERROR 行）。凡把外部输入拼进日志
 * 的地方都先经此出口（与路径合成走 common_* 同一红线精神：唯一出处）。 */
void nsp_log_line_sanitize(const char* in, char* out, size_t out_sz);

/* 同原因日志限频门（纯 libc、无全局状态；**非线程安全**——多线程调用方须自行
 * 用一把锁把同一 st 的调用包住，见 fuse_daemon.c 的 backing 放弃挂接日志）。
 *
 * 语义：首次调用立即放行；其后 quiet_sec 秒内的调用只累计条数并把 sample 刷成
 * 最新样本，返回 false；到点后放行一次，*out_suppressed 给出这期间被抑制的条数
 * （供聚合行渲染"另有 N 次"）并归零。quiet_sec <= 0 视为不限频（恒放行）。
 * 时钟回拨也按"未到点"处理——宁可多抑制，不可刷屏。
 *
 * 动机：有些日志挂在**每次查找/每个请求**都会走的路径上，陈述的却是"稳定事实"
 * 而非瞬时事件（如"此路径需规则仲裁，故不挂接 backing"），逐条上报没有信息增量
 * 却能把日志文件刷满；按时间聚合既保住首次的可排查性，又给出量级。 */
#define NSP_LOG_GATE_SAMPLE_MAX 256
typedef struct {
    time_t last;                          /* 上次放行时刻（0 = 尚未放行过） */
    unsigned suppressed;                  /* 自上次放行以来被抑制的条数 */
    char sample[NSP_LOG_GATE_SAMPLE_MAX]; /* 最近一条被抑制的样本（聚合行给出路径） */
} NspLogGate;

bool nsp_log_gate(NspLogGate* st, const char* sample, int quiet_sec, unsigned* out_suppressed);

/* 全量发送循环（MSG_NOSIGNAL，内部重试 EINTR）：替代各处手写 while(send)。
 * 全部发出返回 true；出错或对端关闭返回 false（调用方自行决定是否关闭 fd）。 */
bool nsp_send_all(int fd, const char* buf, size_t len);

/* 填充抽象命名空间 UDS 地址并返回 bind/connect 长度：
 * 用法 struct sockaddr_un a; socklen_t n = nsp_uds_abstract_addr(&a, NAME); */
socklen_t nsp_uds_abstract_addr(struct sockaddr_un* addr, const char* name);

/* 取对端凭据（SO_PEERCRED：pid/uid/gid）。成功返回 0 并填非 NULL 出参；
 * 失败返回 -1（errno 有效；fd 非法 / 非 UDS 连接）。
 *
 * 用途：UDS 控制面在 dispatch 前做**对端鉴权**——仅靠 SELinux 域兜底不足
 * （模块骨架 sepolicy 已允许 untrusted_app_all 连接 root 的 stream socket），
 * 任何本地进程都能发控制命令；客户端自报的 pid/uid/pkg 不得直接采信。 */
int nsp_peer_cred(int fd, pid_t* pid, uid_t* uid, gid_t* gid);

/* 递归建目录（最小实现，不继承 SELinux/属主；需属性继承用 common.c 的
 * mkdir_recursive_p）：替代 rule_server 私刻 mkdir_p */
int nsp_mkdir_p(const char* path, mode_t mode);

/* cgroup 逃逸（静默版：写入失败不打日志，调用方按需记录）：
 * 与 common.c escape_cgroup 同目标路径，供未链接 common.c 的进程复用 */
void nsp_escape_cgroup(void);

/* 双重 fork + setsid 后台化（含 SIGPIPE 忽略、关闭无关 fd、重定向标准流到
 * /dev/null）。preserve_fd >= 0 时保留该 fd（injector 保留全局根 fd）；
 * 传入 -1 则关闭全部。父进程直接 exit(0)，永不返回非零（失败 exit(1)）。 */
void nsp_daemonize(int preserve_fd);

/* 运行时线程语义化命名（/proc/<pid>/task/<tid>/comm）：各线程入口首行调用，
 * 替代默认继承的二进制程序名，便于崩溃日志 TID 归因与 top -H 排查。
 * 超 15 字节截断（TASK_COMM_LEN 上限），NULL/空串直接返回。 */
void nsp_set_thread_name(const char* name);

/* ---- 应用规则目录/文件路径合成（App-rules 家族）----
 *
 * config_dir 由调用方传入而非读取全局：编入多个二进制的 config_parser.c
 * 只链接 nsp_util 而不链接 common.c，不得依赖框架全局配置目录。
 * uid == 0 → <config_dir>/App-rules[/<pkg>.conf]；
 * uid != 0 → <config_dir>/App-rules-<uid>[/<pkg>.conf]。
 * 输出放不下时按 snprintf 语义截断（调用方按 PATH_MAX 级缓冲传入）。 */
void nsp_app_rule_dir(const char* config_dir, int uid, char* out, size_t sz);
void nsp_app_rule_path(const char* config_dir, int uid, const char* pkg, char* out, size_t sz);

/* ---- 路径前缀判定（唯一实现）----
 *
 * path 是否落在 prefix 之下（含相等；prefix == "/" 覆盖一切）。边界必须是
 * '/' 或串尾：收敛前这类手写副本散在 10 处、口径已经漂移——log_monitor 的
 * 监控忽略规则只比 strlen 前缀，于是 /x/Documents2 也命中 /x/Documents
 * （真把该记的 IO 事件吃掉了）；mount_manager 的 overlap 版、fw_rules 的
 * backing 版、path_vars 的 root 版则各自带边界。统一后一律带边界。 */
bool nsp_path_under_or_eq(const char* path, const char* prefix);

/* 目录名是否属于 App-rules 家族（"App-rules" 或 "App-rules-<uid>"）：
 * 各目录扫描点（log_ctl/rule_server/config_publisher）共用，避免字面量漂移 */
bool nsp_is_app_rules_dirname(const char* name);

/* 目录名 → uid：App-rules = 0、App-rules-<十进制> = 该 uid。
 * 非法名（空后缀 "App-rules-"、非纯数字、溢出、超出 MAX_REASONABLE_UID）
 * 一律返回 false，调用方据此跳过——收敛前三处口径不一致：config 侧用
 * nsp_str_parse_uint_range，rule_server 的列表接口一处用 atoi（"App-rules-abc"
 * 静默变 uid 0，垃圾目录混进用户 0 的应用表）、一处用 strtol（空后缀也判成
 * uid 0，与裸 App-rules 重复），且上界各写一份（100000 vs 1000）。 */
bool nsp_app_rules_dir_uid(const char* name, int* uid);

/* uid 的 app_id 落在 isolated 区（NSP_ISOLATED_APP_ID_MIN..MAX）：zygote 派生的
   一次性沙箱进程，没有应用身份。多用户下同样成立（uid % NSP_PER_USER_UID_STRIDE
   才是 app_id）。收敛前 inject_target.c 私刻 90000/99999，zygisk 模块另写一份
   100000/90000——判据必须同源。 */
bool nsp_uid_is_isolated(uid_t uid);

/* 完全没有应用身份、一律不该进任何挂载/重试路径的 uid：root（0）、查不到的
   (uid_t)-1、isolated 区。收敛前这串三元判定在 injector 与 ns_utils 逐字重复三份
   （一份取反写），任一处漏项就是「给 root 进程排挂载」这类事故。 */
bool nsp_uid_is_skipped(uid_t uid);

/* ---- 通用动态扩充（低内存快道 + 堆溢出）----
 *
 * 动机：散落的固定栈缓冲 + fgets/snprintf 截断是本仓最多的静默丢数据来源
 * （日志接收槽、配置长行切分、URL 合成等）。统一收敛到这三个原语：
 *  - 格式化需要精确大小时用 nsp_format_dynamic / nsp_snprintf_dyn：
 *    常见短输入走栈快道（零 malloc），超长才 malloc 精确大小；
 *  - 行式文件读取一律用 nsp_getline_capped：块内拼装 + 超长整行丢弃，
 *    长行永不裂成多条“碎片规则”（fgets 固定缓冲的经典错误）。
 * 纯 libc 实现（不依赖 common 全局/日志），模块亦可链接。 */

/* 动态格式化上限：单次格式化超过此值拒绝（防恶意 %s 撑爆内存）。
 * 与调用方传入的 max 取较小者生效；0 表只用本缺省。 */
#define NSP_DYN_FORMAT_MAX (1u * 1024u * 1024u)

/* 精确大小动态格式化：成功返回 malloc 缓冲（调用方 free），失败 NULL
 *（errno=ENOMEM / ENAMETOOLONG 超 max）。max=0 用缺省上限。 */
char* nsp_format_dynamic(size_t max, const char* fmt, ...);
char* nsp_vformat_dynamic(size_t max, const char* fmt, va_list ap);

/* 栈快道 + 堆溢出格式化：先试 fixed，放不下则 malloc 精确大小存入 *heap_out。
 * 返回 snprintf 语义的 need（≥0）；*heap_out=NULL 表内容在 fixed 内，
 * 非 NULL 表内容在堆内（调用方 free）。max 语义同上；出错返回负值。 */
int nsp_snprintf_dyn(char* fixed, size_t fixed_sz, char** heap_out, size_t max,
                     const char* fmt, ...);

/* 有界动态行读取：返回 1=读到有效行（换行已剥，行在 *buf，长度经 *out_len
 * 给出，可 NULL；空行亦返回 1 且长度为 0）；
 * 0=EOF（无更多行）；-1=I/O 或 OOM 错误；-2=超长整行已丢弃
 * （已消费至行尾/文件尾，调用方告警后跳过——与“超长行不参与匹配”对齐）。
 * *buf 按需 realloc 扩容（初值 NULL 且 *cap=0），峰值内存 ≤ max+块大小；
 * max=0 表不限制（仅用于必须保真的编辑器回写路径，慎用），但 1MB 处仍以 EFBIG 熔断（NSP_DYN_FORMAT_MAX）。 */
int nsp_getline_capped(FILE* fp, char** buf, size_t* cap, size_t max, size_t* out_len);

/* 配置开关取值：**ON/1 为开，其余（含 NULL、缺省、OFF）一律为关**。
 * 这是 MONITOR / SANDBOX / GLOBAL_INJECT 等开关类规则词法的唯一出处——
 * 模块侧 parse_switch_rule 与框架侧 fw_config_monitor_for 的三层合并共用，
 * 防止 "ON"/"1" 字面量在各处漂移（漏写 "1" 会让 `MONITOR 1` 静默失效）。 */
bool nsp_switch_on(const char* val);

/* 严格解析「全十进制数字」字符串并检查值域：s 非空、每个字符都是 ASCII 数字、
 * 数值落在 [lo, hi]。成功返回 true 并写 *out（out 可 NULL），否则返回 false
 * 且不写 *out。
 *
 * 动机：目录名/段号/uid 这类"看起来是数字"的外部输入，各处都在写
 * `for(isdigit) + atoi` 或 `strtol`：前者对超长数字是 UB（实测
 * /4294967296/x 被别名成 /0/x，把别人的存储当成本用户，见
 * common_parse_user_layer 的注释），后者放过 "12abc"。本函数是这类判定的
 * 唯一出处，逐位累加并在越过 hi 时立即判非法，永不溢出。 */
bool nsp_str_parse_uint_range(const char* s, int lo, int hi, int* out);

/* 单调时钟（CLOCK_MONOTONIC）。时钟不可用时返回 0——调用方一律按「不冷却/不延后」
   处理，宁可多试一次也不能卡死。
   收敛前全仓有 8 份形状几乎一致的 static 副本，且已经漂移：有的返回 uint64_t、
   有的 int64_t，有的漏判 clock_gettime 返回值，还有两处把测试注入钩子写进了
   时钟本身（钩子留在调用方，见 fw_events/vfs_synth）。 */
uint64_t nsp_mono_ms(void);
int64_t nsp_mono_us(void);

/* 两个单调采样点之间的差值（to - from），毫秒 / 微秒。
   收敛前这件事有 12 份手写副本（long 与 int64_t 混用、有的漏乘 1000L 靠隐式提升、
   毫秒与微秒各写一遍）。调用方必须传同一时钟的两个采样点；本仓一律
   CLOCK_MONOTONIC。秒与纳秒分开算再合成，纳秒差带符号且向零截断——整毫秒
   输入下与"先算微秒再除"同值；毫秒版不经过微秒的中点，避免少一次截断。 */
int64_t nsp_timespec_delta_us(const struct timespec* from, const struct timespec* to);
int64_t nsp_timespec_delta_ms(const struct timespec* from, const struct timespec* to);

/* 在 timespec 上加减毫秒并把 tv_nsec 归一化到 [0, 1e9)。ms 可为负（borrow）。
   收敛前这件事有 6 份手写副本，且都只做**一次**进位/借位修正：把
   `tv_nsec += ms * 1000000` 后只判一次 `>= 1e9`，一旦调用方把常量从 200ms
   调到 1500ms 就会留下越界的 tv_nsec——`pthread_cond_timedwait` 对越界
   timespec 返回 EINVAL 而不是 ETIMEDOUT，等空闲的 worker 会把 EINVAL 当成
   「没超时」继续循环，变成满速空转。这里循环归一化，越界不可能出现。 */
void nsp_timespec_add_ms(struct timespec* ts, int64_t ms);

/* 取 clockid 当前时刻 + ms 作为 deadline（pthread_cond_timedwait 的第三个参数）。
   条件变量默认 CLOCK_REALTIME；显式设置过 CLOCK_MONOTONIC 的必须传同一 clockid，
   否则等待永远立刻超时。时钟读取失败返回 false 且不写 *out。 */
bool nsp_deadline_after_ms(int clockid, int64_t ms, struct timespec* out);

/* mountinfo 的一行（字段口径见 linux 文档 filesystems/proc.rst）：
   mount_point 是第 5 字段，dev 是第 3 字段，fstype/source 取自 `" - "` 之后。
   指针只在回调期间有效。depth 是 mount_point 里 '/' 的个数，调用方可据此跳过
   深子树。 */
typedef struct {
    const char* mount_point;
    const char* source;
    const char* fstype;
    const char* dev;
    int depth;
    /* 第 1、2 字段。同一 mount_point 上叠了多层时，mount_id/parent_id 是唯一能
       判断"谁盖着谁"的信息：mountinfo 的输出顺序是挂载表的链表顺序，MS_MOVE
       不会把它重排（实测移动后的那条可以排在被它盖住的那条前面）。 */
    int mount_id;
    int parent_id;
} NspMountLine;

/* 返回非 0 表示「不用再看后面的行」。 */
typedef int (*NspMountLineFn)(const NspMountLine* ln, void* ctx);

/* 一次扫描的规模快照（诊断用，可为 NULL）。调用方据 truncated 判断「这份列表可能
   不完整」——丢弃过超长行时挂载判定必须按「未知」处理，不能当成「没挂载」。 */
typedef struct {
    long lines;      /* 读到的行数（不含被丢弃的超长行） */
    long bytes;      /* 读到的字节数 */
    long candidates; /* 通过前缀预筛、真正做了字段解析的行数 */
    bool truncated;  /* 是否丢弃过超长行 */
} NspMountStats;

/* 扫描 mountinfo。prefixes 是**必要非充分**预筛：命中任一前缀的行才做字段级
   解析（回调拿到的行与全量扫描完全一致，调用方仍须按 mount_point 精确判定）。
   返回解析出的行数；打不开文件或**读到一半失败**返回 -1（errno 保留读错值）。
   被信号打断的 read 在内部重试，不向上报——只有非暂态读错才算「这份表不完整」。
   收敛动机：`/proc/<pid>/mountinfo` 是 seq_file，每次 read 都从挂载表头部重放，
   所以读缓冲与逐行开销直接决定耗时；收敛前 4 处各写一份读取循环（行缓冲
   512/2048/4096 不一、有的用 sscanf 有的用 strstr 子串判定），长 overlay 行会
   在 512 字节处被截断，判据随实现漂移。 */
int nsp_mountinfo_scan_file(const char* path, const char* const* prefixes, int nprefixes,
                            NspMountLineFn cb, void* ctx, NspMountStats* out_stats);
int nsp_mountinfo_scan(int pid, const char* const* prefixes, int nprefixes,
                       NspMountLineFn cb, void* ctx, NspMountStats* out_stats);

/* /proc 下的纯数字目录名 → pid：整段必须是十进制数字且落在 [1, INT_MAX]。
   /proc 里只有 pid 目录是纯数字，self/thread-self 之类的名字直接判否。
   收敛前 6 处各写一份「看首字符 + atoi」：atoi 对超长名字是 UB，且
   fast_pid 只看首字符，/proc 里出现 12abc 这类名字时会被当成 pid 12。 */
bool nsp_proc_pid_name(const char* name, int* out);

/* 从 /proc/<pid>/status 的一行取 "<key>:" 后的十进制整数。key 含冒号
   （"Tgid:"/"PPid:"/"Uid:"），只匹配行首，冒号后允许空格与制表符，
   其后的其它列忽略。收敛前 3 处各写一份 strncmp + atoi。 */
bool nsp_proc_status_int(const char* line, const char* key, int* out);

/* /proc/<pid>/stat 的第 4 字段 PPid（父进程 pid）；读不到/解析不出返回 -1。
   comm 可含空格与 ')'，只能从**最后一个** ')' 往后数，不能按空白拆整行。
   收敛前 4 处各写一份：三处 sscanf(" %*c %d") 不做任何校验，
   inject_target 的 is_zygote_child 更脆——从 ')' 往后盲推两个字符再 atoi，
   comm 里出现空格就取到状态字符后的垃圾。 */
int nsp_proc_ppid(int pid);

/* /proc/<pid>/comm 是否等于 name（内核写死的任务名，pid 被回收后必然对不上，
   比仅凭 kill(pid,0) 判活更可靠）。收敛前 6 处各写一份
   fopen+trim('\n'/' ')+strcmp。 */
bool nsp_proc_comm_is(int pid, const char* name);

#endif
