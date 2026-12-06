/* 旧对账判定的语义副本（判别性基准，**不是**参与构建的代码）
 *
 * 旧逻辑内联在 src/injector/injector.c 的 maybe_reconcile_global_replace() 里，
 * injector 本体只在 Android 构建中运行，GNU 侧无法直编，故按源码原样转写成同签名
 * 函数，用同一个驱动跑出「旧实现必须判错的那几行」。
 *
 * 转写依据（改动前的实现，逐分支）：
 *   1. `if (... || !g_fuse_ready) return;` —— 未就绪直接返回，倒计时也不递减；
 *   2. 通过门控后调 ns_global_status()，结论不是 REPLACED 就调
 *      ns_global_replace_system()；
 *   3. 它的返回值 >0 一律按同一句「族根尚未建立，%ds 后重试」退避，
 *      即「源不在」与「无族根」同一条处置；
 *   4. 除此之外没有第三个分支：不存在「按备份重建族根」，也不存在「重建 FUSE 视图」。
 *
 * 于是它的判定只有两种结论：能替换 → REPLACE；其余 → WAIT，且理由恒为「启动早期」。
 * 这正是缺口：稳定运行中视图丢了，也只会安静地等。 */
#include "grepl_gate.h"

#include <stddef.h>

GreplDecision grepl_decide(const GreplView* view) {
    if (!view || !view->fuse_ready) return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_STARTUP};
    if (view->src_mounted && view->root_count > 0)
        return (GreplDecision){GREPL_ACT_REPLACE, GREPL_WHY_READY};
    return (GreplDecision){GREPL_ACT_WAIT, GREPL_WHY_STARTUP};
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
