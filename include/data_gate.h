/* ================= 存储就绪门（/data 解到可读之前不动挂载）=================
 * injector 想在开机很早的阶段就替上存储视图，而 /data 的解密与挂载属于 vold 的
 * 另一条时间线。两条时间线错开时，替上去的视图背后是打不开的树——应用看到的
 * 是「存储里什么都没有」，而且没有任何报错让它自己重试；这比原生视图更糟。
 *
 * 和全局替换对账一样，这里只回答一个布尔问题：现在能不能动挂载。判定做成纯函数
 * 放在独立编译单元里，好让 GNU 侧用 fixture 直接驱动（injector 只在 Android 构建
 * 里跑，判定埋在事件循环里就永远测不到）。
 *
 * GNU 侧没有这套生命周期：观测一律返回「读不到」，判定因此恒为就绪——判定表本身
 * 也遵守同一条规则，见下。
 *
 * 本文件不含 syscall、日志与全局状态：输入一份观测，输出一个判定。
 */
#ifndef NSP_DATA_GATE_H
#define NSP_DATA_GATE_H

#include <stdbool.h>

/* 三项事实的第三态：读不到（属性不存在 / 该平台没有这一维）。
 * 读不到不等于未就绪——见 nsp_data_gate_decide 的末尾说明。 */
#define NSP_DATA_FACT_UNKNOWN (-1)

/* 一次判定能看到的全部事实，每个字段 1 = 是 / 0 = 否 / -1 = 读不到。 */
typedef struct NspDataFacts {
    int boot_completed;        /* sys.boot_completed */
    int post_fs_data_done;     /* vold.post_fs_data_done：vold 已把 /data 挂上并完成首启处理 */
    int ce_unlocked;           /* 该用户的 CE 已解锁（sys.user.<id>.ce_available；有的 ROM 不导出） */
    int storage_root_readable; /* <STORAGE_BASE>/<id> 能列目录：视图服务的那棵树本身可读 */
} NspDataFacts;

typedef enum NspDataWhy {
    NSP_DATA_WHY_OK = 0,  /* 可以动挂载 */
    NSP_DATA_WHY_BOOT,    /* 系统还没报 boot_completed：用户空间尚在半途 */
    NSP_DATA_WHY_VOLD,    /* vold 还没跑完 post-fs-data：/data 尚未就位 */
    NSP_DATA_WHY_CE,      /* 该用户的 CE 还没解锁 */
    NSP_DATA_WHY_ROOT,    /* 存储根还没建（opendir 给 ENOENT/ENOTDIR）；读不到按未知处理 */
    NSP_DATA_WHY_UNKNOWN, /* 没有任何观测可依（调用方没给事实） */
} NspDataWhy;

typedef struct NspDataDecision {
    bool ready;
    NspDataWhy why;
} NspDataDecision;

/* 判定：按「离证据最近的先判」排序。vold 没跑完 post-fs-data 时 /data 还没挂上，
 * CE 解锁与存储根可读都无从谈起；CE 没解锁的机器上存储根本身是 DE，可读与否并
 * 不代表用户能看见自己的文件。
 *
 * 全部字段为 -1（读不到）时判**就绪**：把读不到当成锁，属性名与预期不符的 ROM 会
 * 让这道门再也不会开——injector 从此不挂载任何应用，比空视图更糟（空视图重启一次
 * 能恢复，永久停摆只能靠人发现）。宁可漏拦，不可错锁。 */
NspDataDecision nsp_data_gate_decide(const NspDataFacts* facts);

const char* nsp_data_why_name(NspDataWhy why);

/* 观测：仅 TARGET_ANDROID 下真的去读属性与目录；其它平台四个字段全为 -1。 */
void nsp_data_gate_probe(int user_id, NspDataFacts* out);

/* 观测 + 判定。why 可为 NULL。user_id 用于选用户的 CE 属性与存储根。 */
bool nsp_data_gate_ready(int user_id, NspDataWhy* why);

#endif /* NSP_DATA_GATE_H */
