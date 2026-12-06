/* 存储就绪门：见 include/data_gate.h 的接口说明。 */
#include "data_gate.h"

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "nsp_constants.h"

#ifdef TARGET_ANDROID
#include <dirent.h>
#include <sys/system_properties.h>
#endif

NspDataDecision nsp_data_gate_decide(const NspDataFacts* facts) {
    if (!facts) return (NspDataDecision){false, NSP_DATA_WHY_UNKNOWN};
    if (facts->post_fs_data_done == 0) return (NspDataDecision){false, NSP_DATA_WHY_VOLD};
    if (facts->ce_unlocked == 0) return (NspDataDecision){false, NSP_DATA_WHY_CE};
    if (facts->boot_completed == 0) return (NspDataDecision){false, NSP_DATA_WHY_BOOT};
    if (facts->storage_root_readable == 0) return (NspDataDecision){false, NSP_DATA_WHY_ROOT};
    return (NspDataDecision){true, NSP_DATA_WHY_OK};
}

const char* nsp_data_why_name(NspDataWhy why) {
    switch (why) {
        case NSP_DATA_WHY_OK: return "ok";
        case NSP_DATA_WHY_BOOT: return "boot";
        case NSP_DATA_WHY_VOLD: return "vold";
        case NSP_DATA_WHY_CE: return "ce";
        case NSP_DATA_WHY_ROOT: return "root";
        case NSP_DATA_WHY_UNKNOWN: return "unknown";
    }
    return "unknown";
}

#ifdef TARGET_ANDROID
/* 属性 → 三态。空值与非预期取值都算读不到：空值多半是「这个 ROM 根本没有这一维」，
 * 按未就绪处理就等于凭空造了一个永久的锁。 */
static int prop_state(const char* name, const char* on, const char* off) {
    char value[PROP_VALUE_MAX] = {0};
    if (__system_property_get(name, value) <= 0) return NSP_DATA_FACT_UNKNOWN;
    if (strcmp(value, on) == 0) return 1;
    if (strcmp(value, off) == 0) return 0;
    return NSP_DATA_FACT_UNKNOWN;
}

/* 「解密到可读」在本守护进程语境下的直接定义：视图服务的就是这棵树，它打不开时
 * 替上去的必定是空视图。不读 vold 的内部密钥目录——那是 vold 的实现细节，布局一变
 * 就是永久误判。 */
static int storage_root_state(int user_id) {
    char path[64];
    snprintf(path, sizeof path, "%s/%d", NSP_STORAGE_BASE, user_id);
    DIR* dir = opendir(path);
    if (dir) {
        closedir(dir);
        return 1;
    }
    /* ENOENT/ENOTDIR 才是「这棵树还没建」：vold 尚未建卷，或路径被同名文件占着。
       其它 errno（EACCES/EMFILE/EIO）是「本进程这次读不到」——与属性读取同一口径按
       未知处理。旧实现把 EACCES 也判成 0，于是 injector 自身上下文被 SELinux 拒绝
       读 /data/media/<uid> 时这道门永久关死：不挂载任何应用、日志只有 DEBUG，
       比空视图更难恢复（空视图重启一次即可，永久停摆只能靠人发现）。 */
    return (errno == ENOENT || errno == ENOTDIR) ? 0 : NSP_DATA_FACT_UNKNOWN;
}
#endif

void nsp_data_gate_probe(int user_id, NspDataFacts* out) {
    if (!out) return;
    *out = (NspDataFacts){
        NSP_DATA_FACT_UNKNOWN, NSP_DATA_FACT_UNKNOWN, NSP_DATA_FACT_UNKNOWN,
        NSP_DATA_FACT_UNKNOWN
    };
#ifdef TARGET_ANDROID
    out->boot_completed = prop_state("sys.boot_completed", "1", "0");
    out->post_fs_data_done = prop_state("vold.post_fs_data_done", "1", "0");
    char ce_prop[48];
    snprintf(ce_prop, sizeof ce_prop, "sys.user.%d.ce_available", user_id);
    out->ce_unlocked = prop_state(ce_prop, "true", "false");
    out->storage_root_readable = storage_root_state(user_id);
#else
    (void)user_id;
#endif
}

bool nsp_data_gate_ready(int user_id, NspDataWhy* why) {
    NspDataFacts facts;
    nsp_data_gate_probe(user_id, &facts);
    const NspDataDecision dec = nsp_data_gate_decide(&facts);
    if (why) *why = dec.why;
    return dec.ready;
}
