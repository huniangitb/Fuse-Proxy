/* 全局替换对账判定表驱动：把一行整数参数解析成 GreplView，打印 grepl_decide 的结论。
   规格：ready,src,roots,storage,backup,replaced（逗号分隔，6 个整数）；
   backup 取值 0=无 1=有效 2=未知（见 include/grepl_gate.h）。
   输出：<原样 spec> => <action>,<reason>,<reason-name>；参数不足打印 bad-spec。
   本驱动同时用于直编 src/injector/grepl_gate.c 与旧语义副本（tests/fixtures/
   grepl_gate_legacy.c），两者必须导出同名符号，故这里不包含任何实现头以外的东西。 */
#include "grepl_gate.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char** argv) {
    for (int i = 1; i < argc; i++) {
        int f[6] = {0};
        int n = 0;
        const char* p = argv[i];
        while (n < 6 && p && *p) {
            f[n++] = atoi(p);
            p = strchr(p, ',');
            if (p) p++;
        }
        if (n < 6) {
            printf("%s => bad-spec\n", argv[i]);
            continue;
        }
        GreplView v = {.fuse_ready = f[0] != 0,
                       .src_mounted = f[1] != 0,
                       .root_count = f[2],
                       .storage_view = f[3] != 0,
                       .backup = (GreplBackupState)f[4],
                       .replaced_once = f[5] != 0};
        GreplDecision d = grepl_decide(&v);
        printf("%s => %d,%d,%s\n", argv[i], (int)d.action, (int)d.why,
               grepl_reason_name(d.why));
    }
    return 0;
}
