/* 旧语义副本：引入存储就绪门之前，injector 对「/data 已解密可读」没有任何判据，
 * 挂载与替换一律当场执行。这份实现只为了给 tests/test_data_gate.py 的判别性断言
 * 提供对照——新判定必须在这些行上与它不同。
 */
#include <stddef.h>

#include "data_gate.h"

NspDataDecision nsp_data_gate_decide(const NspDataFacts* facts) {
    (void)facts;
    return (NspDataDecision){true, NSP_DATA_WHY_OK};
}

const char* nsp_data_why_name(NspDataWhy why) {
    (void)why;
    return "ok";
}

void nsp_data_gate_probe(int user_id, NspDataFacts* out) {
    (void)user_id;
    if (!out) return;
    *out = (NspDataFacts){NSP_DATA_FACT_UNKNOWN, NSP_DATA_FACT_UNKNOWN, NSP_DATA_FACT_UNKNOWN,
                          NSP_DATA_FACT_UNKNOWN};
}

bool nsp_data_gate_ready(int user_id, NspDataWhy* why) {
    (void)user_id;
    if (why) *why = NSP_DATA_WHY_OK;
    return true;
}
