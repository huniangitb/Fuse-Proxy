/* 全局替换对账的判定表：见 include/grepl_gate.h 的接口说明。 */
#include "grepl_gate.h"

#include <stddef.h>

GreplDecision grepl_decide(const GreplView* view) {
    if (!view) return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_STARTUP};
    if (!view->fuse_ready) return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_STARTUP};
    /* 「视图曾经在这里」的痕迹：系统视图与族根由 vold 一起建立，替换成功过则说明
       源当时确实挂上了。两者都没有，就是开机早期——源与族根晚到都是正常路径，
       此时重建视图只会把还在启动的守护进程反复杀掉。痕迹也用于区分下面「源在但
       族根为零」的两种情形。 */
    const bool had_view = view->storage_view || view->replaced_once;
    if (!view->src_mounted) {
        /* 守护进程没了：源不会自己回来，视图上没有任何活着的后端 */
        if (!view->fuse_alive) return (GreplDecision){GREPL_ACT_REBUILD_FUSE, GREPL_WHY_SRC_GONE};
        /* 族根还挂在表里：它们绑的可能是仍然活着的超块，杀掉守护进程等于
           把一份还能用的视图打死。等源回来按 dev 重新替换即可。 */
        if (view->root_count > 0) return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_SRC_GONE};
        if (!had_view) return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_STARTUP};
        return (GreplDecision){GREPL_ACT_REBUILD_FUSE, GREPL_WHY_SRC_GONE};
    }
    /* 源还在挂载表里，但守护进程已经没了：族根上绑的是一个没有后端的超块
       （应用侧 ENOTCONN）。这一行必须排在「源在 + 族根在 → 替换」之前，否则
       死视图会被当成正常源 bind 进族根——而且 kill(pid,0) 与 dev 指纹都不会
       自己变回来，等下去永远等不到。 */
    if (!view->fuse_alive) return (GreplDecision){GREPL_ACT_REBUILD_FUSE, GREPL_WHY_SRC_GONE};
    if (view->root_count > 0) return (GreplDecision){GREPL_ACT_REPLACE, GREPL_WHY_READY};
    /* 到这里：源在，族根一个都没有。分「还没建」与「丢了」 */
    if (!had_view) return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_STARTUP};
    if (view->backup == GREPL_BACKUP_VALID)
        return (GreplDecision){GREPL_ACT_RESTORE, GREPL_WHY_VIEW_LOST};
    return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_NO_BACKUP};
}

const char* grepl_reason_name(GreplReason why) {
    switch (why) {
        case GREPL_WHY_READY: return "ready";
        case GREPL_WHY_STARTUP: return "startup";
        case GREPL_WHY_VIEW_LOST: return "view-lost";
        case GREPL_WHY_NO_BACKUP: return "no-backup";
        case GREPL_WHY_SRC_GONE: return "src-gone";
    }
    return "unknown";
}
