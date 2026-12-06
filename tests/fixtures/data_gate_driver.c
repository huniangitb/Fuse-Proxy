/* 存储就绪门的判定表驱动：见 include/data_gate.h。
 * 一行 spec 是四个三态整数（boot,vold,ce,root），输出 "<spec> => <ready>,<why>,<name>"。
 * 同一份驱动既编 src/injector/data_gate.c，也编旧语义副本
 * tests/fixtures/data_gate_legacy.c——旧实现没有任何存储就绪判据，恒判就绪。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "data_gate.h"

int main(int argc, char** argv) {
    for (int i = 1; i < argc; i++) {
        NspDataFacts facts = {NSP_DATA_FACT_UNKNOWN, NSP_DATA_FACT_UNKNOWN,
                              NSP_DATA_FACT_UNKNOWN, NSP_DATA_FACT_UNKNOWN};
        int* slots[4] = {&facts.boot_completed, &facts.post_fs_data_done, &facts.ce_unlocked,
                         &facts.storage_root_readable};
        char buf[128];
        snprintf(buf, sizeof buf, "%s", argv[i]);
        char* save = NULL;
        int n = 0;
        for (char* tok = strtok_r(buf, ",", &save); tok && n < 4; tok = strtok_r(NULL, ",", &save)) {
            *slots[n++] = atoi(tok);
        }
        if (n != 4) {
            printf("%s => parse-error\n", argv[i]);
            return 2;
        }
        const NspDataDecision dec = nsp_data_gate_decide(&facts);
        printf("%s => %d,%d,%s\n", argv[i], dec.ready ? 1 : 0, (int)dec.why,
               nsp_data_why_name(dec.why));
    }
    return 0;
}
