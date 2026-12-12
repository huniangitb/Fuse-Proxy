/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 版权所有 (C) 2026 huniangitb <3361107168@qq.com> */
/*
 * tests/fixtures/uid_predicates_driver.c — nsp_util 的 uid 判据（isolated / skipped）
 * =================================================================================
 *
 * 直编 src/core/nsp_util.c，断言两条判据的边界口径：
 *   nsp_uid_is_isolated(uid)  —— uid % NSP_PER_USER_UID_STRIDE 落在 90000..99999；
 *   nsp_uid_is_skipped(uid)   —— uid==0 || uid==(uid_t)-1 || isolated。
 *
 * 判据收敛前有 3 处手写副本（inject_target.c 私刻 90000/99999、ipc_server.c 与
 * ns_utils.c 各写一份 root/未知/isolated 复合判定），zygisk 侧另有一份字面量。
 * 本驱动只钉住语义边界：多用户换算、系统 uid 不算 isolated、(uid_t)-1 取模后
 * 落在普通区（故 isolated 判否、但 skipped 判是）。
 *
 * 输出 `case <名> ok=<0|1> got=<0|1> want=<0|1>`；退出码 = 失败数。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdio.h>
#include <sys/types.h>

#include "nsp_util.h"

static int g_fails;

static void expect(const char* name, bool got, bool want) {
    printf("case %s ok=%d got=%d want=%d\n", name, got == want ? 1 : 0, got ? 1 : 0,
           want ? 1 : 0);
    if (got != want) g_fails += 1;
}

int main(void) {
    /* isolated 区边界（app_id 90000..99999） */
    expect("I1_app_id_min", nsp_uid_is_isolated((uid_t)90000), true);
    expect("I2_app_id_max", nsp_uid_is_isolated((uid_t)99999), true);
    expect("I3_below_min", nsp_uid_is_isolated((uid_t)89999), false);
    expect("I4_app_id_wraps_to_0", nsp_uid_is_isolated((uid_t)100000), false);
    expect("I5_second_user_isolated", nsp_uid_is_isolated((uid_t)1090000), true);
    expect("I6_normal_app", nsp_uid_is_isolated((uid_t)10123), false);
    expect("I7_uid_zero", nsp_uid_is_isolated((uid_t)0), false);
    expect("I8_unknown_uid_modulo", nsp_uid_is_isolated((uid_t)-1), false);

    /* skipped = root / 未知 / isolated */
    expect("S1_root", nsp_uid_is_skipped((uid_t)0), true);
    expect("S2_unknown", nsp_uid_is_skipped((uid_t)-1), true);
    expect("S3_isolated", nsp_uid_is_skipped((uid_t)90000), true);
    expect("S4_normal_app", nsp_uid_is_skipped((uid_t)10123), false);
    expect("S5_user1_app0", nsp_uid_is_skipped((uid_t)100000), false);
    expect("S6_system_uid", nsp_uid_is_skipped((uid_t)1000), false);

    /* 两条判据必须同源：skipped 恰好是 root/未知/isolated 三者之并。
       任一处判据被单独改动（例如 skipped 里漏掉 isolated），这里立刻红。 */
    {
        static const uid_t table[] = {0,       1,       1000,   10000,  10123,
                                      89999,   90000,   99999,  100000, 1090000,
                                      (uid_t)-1};
        bool agree = true;
        for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i += 1) {
            const uid_t u = table[i];
            const bool want = (u == 0 || u == (uid_t)-1 || nsp_uid_is_isolated(u));
            if (nsp_uid_is_skipped(u) != want) agree = false;
        }
        expect("X1_skipped_is_union_of_rules", agree, true);
    }

    printf("fails=%d\n", g_fails);
    return g_fails;
}
