/* ================= 全局替换对账的判定表 =================
 * 对账每秒被 tick 一次，但「这一轮该做什么」只是几个观测事实的函数：
 * 源在不在、族根在不在、系统视图还在不在、备份能不能用。放在独立编译单元里，
 * 是为了让这套判定能被 GNU 侧用 fixture 直接驱动（injector 本体只在 Android
 * 构建里跑，判定埋在事件循环里就永远测不到）。
 *
 * 本文件不含任何 syscall、日志与全局状态：输入一份观测，输出一个动作。
 */
#ifndef NSP_GREPL_GATE_H
#define NSP_GREPL_GATE_H

#include <stdbool.h>

/* 备份点可用性：只有 VALID 才允许据此重建族根。UNKNOWN（挂载表读不到）
 * 不能当成「没有」也不能当成「有」——按不可用处理，本轮不动挂载。 */
typedef enum GreplBackupState {
    GREPL_BACKUP_ABSENT = 0,
    GREPL_BACKUP_VALID = 1,
    GREPL_BACKUP_UNKNOWN = 2,
} GreplBackupState;

/* 一次对账能看到的全部事实。全部来自挂载表与进程状态，不含任何动作结果，
 * 因此可以在一轮里任意次重算。 */
typedef struct GreplView {
    bool fuse_ready;    /* 守护进程就绪已确认（flag 已置位） */
    bool fuse_alive;    /* 守护进程进程还在（kill(pid,0) 成功） */
    bool src_mounted;   /* FUSE 源在目标命名空间里是挂载点 */
    int root_count;     /* 目标命名空间里的 emulated 族根数 */
    bool storage_view;  /* 命名空间里仍有系统存储视图（/storage/emulated 或 /mnt/pass_through） */
    GreplBackupState backup;
    bool replaced_once; /* 本进程生命周期内成功替换过 */
} GreplView;

typedef enum GreplAction {
    GREPL_ACT_WAIT = 0,      /* 只等：这一轮没有任何可做的事 */
    GREPL_ACT_REPLACE,       /* 源与族根齐备：执行替换 */
    GREPL_ACT_RESTORE,       /* 族根不见了但有系统视图备份：先按备份把系统视图建回来 */
    GREPL_ACT_REBUILD_FUSE,  /* 源不在：全局视图本身不可用，让 FUSE 整条重挂 */
} GreplAction;

/* 判定理由：同一个动作的成因不同，日志与现场排查要能分清
 * 「开机早期还没建」和「稳定运行中视图丢了」。 */
typedef enum GreplReason {
    GREPL_WHY_READY = 0,     /* 源与族根齐备 */
    GREPL_WHY_STARTUP,       /* 族根还没建，且没有任何「曾经有过」的痕迹 */
    GREPL_WHY_VIEW_LOST,     /* 曾经有系统视图/替换过，现在族根不见了 */
    GREPL_WHY_NO_BACKUP,     /* 视图丢了，但没有可用备份，无处重建 */
    GREPL_WHY_SRC_GONE,      /* 源不在目标命名空间里：全局视图不可用 */
} GreplReason;

typedef struct GreplDecision {
    GreplAction action;
    GreplReason why;
} GreplDecision;

/* 判定。纯函数：同样的观测永远给同样的结论，不读时钟也不读全局量。
 *
 * 顺序即优先级：
 *   1. 未就绪 → 等。此时替换只会把空目录 bind 进族根。
 *   2. 源不在、守护进程也没了 → 重建 FUSE（视图已经没有任何活着的后端）。
 *   3. 源不在、但族根还在挂载表里 → 等。源是本进程自己挂的，它的挂载记录
 *      消失不等于族根上的超块没人响应（lazy umount、被上层挂载盖住都会这样）：
 *      此时杀掉守护进程反而把一份还能用的视图打死，等源回来按 dev 重新替换即可。
 *   4. 源不在、族根也没了、且有过痕迹 → 重建 FUSE（既有视图整条不见了）。
 *   5. 源在、但守护进程已死 → 重建 FUSE。挂载记录与 dev 指纹在守护进程死后都
 *      不变，族根上绑的是没有后端的超块（应用侧 ENOTCONN）：这条必须排在「源在
 *      + 族根在 → 替换」之前，否则死视图会被当成正常源 bind 进族根。
 *   6. 源在、有族根 → 替换。
 *   7. 源在、族根为零且有过痕迹 → 视图丢了：备份可用就按备份重建，否则只等。
 *   8. 其余 → 开机早期的正常等待（源与族根都还没建）。
 *      判据是「没有任何曾经存在的痕迹」，所以启动延迟不会被误判成故障：
 *      早期既没有 /storage/emulated，也没有备份点，更没有成功替换记录。
 */
GreplDecision grepl_decide(const GreplView* view);

/* 判定理由的短名（日志用，不要翻译成句子：日志里出现的是固定标识）。 */
const char* grepl_reason_name(GreplReason why);

#endif /* NSP_GREPL_GATE_H */
