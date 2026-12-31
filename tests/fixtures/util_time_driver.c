/* SPDX-License-Identifier: GPL-3.0-or-later */
/* 版权所有 (C) 2026 huniangitb <3361107168@qq.com> */
/*
 * tests/fixtures/util_time_driver.c — nsp_util 的单调时钟原语
 * ===========================================================
 *
 * 直编 src/core/nsp_util.c，断言 nsp_mono_ms/us 与 nsp_timespec_delta_ms/us：
 *   * 差值按「先算微秒再除」取，1.9s→2.1s 必须是 200ms（旧的秒/纳秒分开相减
 *     写法在纳秒借位时算成 -800ms）；
 *   * 亚毫秒一律截断（900µs → 0ms）；
 *   * NULL 采样点返回 0（旧副本直接解引用）；
 *   * nsp_mono_* 不倒退，且毫秒与微秒两个读数互相自洽。
 *
 * 输出 `case <名> ok=<0|1> got=<值> want=<值>`；退出码 = 失败数。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#include "nsp_util.h"

static int g_fails;

static void expect_i64(const char* name, int64_t got, int64_t want) {
    printf("case %s ok=%d got=%lld want=%lld\n", name, got == want ? 1 : 0,
           (long long)got, (long long)want);
    if (got != want) g_fails += 1;
}

static void expect_pair(const char* name, const struct timespec* ts, long sec, long nsec) {
    const bool ok = ts->tv_sec == (time_t)sec && ts->tv_nsec == nsec;
    printf("case %s ok=%d got=%lld.%09ld want=%ld.%09ld\n", name, ok ? 1 : 0,
           (long long)ts->tv_sec, ts->tv_nsec, sec, nsec);
    if (!ok) g_fails += 1;
}

static struct timespec mk(long sec, long nsec) {
    struct timespec ts;
    ts.tv_sec = sec;
    ts.tv_nsec = nsec;
    return ts;
}

int main(void) {
    /* 跨秒借位：1.9s → 2.1s 是 200ms，不是 -800ms */
    struct timespec a = mk(1, 900000000);
    struct timespec b = mk(2, 100000000);
    expect_i64("T1_delta_ms_across_second", nsp_timespec_delta_ms(&a, &b), 200);
    expect_i64("T2_delta_us_across_second", nsp_timespec_delta_us(&a, &b), 200000);

    /* 同一采样点 */
    expect_i64("T3_delta_ms_same_point", nsp_timespec_delta_ms(&a, &a), 0);

    /* 反向（to 早于 from）保留符号：调用方自己兜底，原语不夹紧 */
    expect_i64("T4_delta_ms_negative", nsp_timespec_delta_ms(&b, &a), -200);

    /* 亚毫秒截断：900µs → 0ms，但微秒读数看得见 */
    struct timespec z = mk(0, 0);
    struct timespec sub = mk(0, 900000);
    expect_i64("T5_delta_ms_truncates_sub_ms", nsp_timespec_delta_ms(&z, &sub), 0);
    expect_i64("T6_delta_us_sees_sub_ms", nsp_timespec_delta_us(&z, &sub), 900);

    /* 亚微秒截断：1500ns → 2600ns = 1µs */
    struct timespec u1 = mk(0, 1500);
    struct timespec u2 = mk(0, 2600);
    expect_i64("T7_delta_us_truncates_sub_us", nsp_timespec_delta_us(&u1, &u2), 1);

    /* 跨秒且纳秒差不是整毫秒：{1.9s} → {2.100000001s}。
       朴素式（秒差 ×1000 + 纳秒差 / 1e6）给 1000 + (-799) = 201；
       经微秒中转（ns/1000 再 /1000）先丢 999µs，得 200——两次截断各砍一次，
       预算边界因此在跨秒时刻少算 1ms。 */
    struct timespec r1 = mk(1, 900000000);
    struct timespec r2 = mk(2, 100000001);
    expect_i64("T14_delta_ms_cross_second_remainder", nsp_timespec_delta_ms(&r1, &r2), 201);

    /* NULL 采样点：返回 0，不解引用 */
    expect_i64("T8_delta_ms_null", nsp_timespec_delta_ms(NULL, &b), 0);
    expect_i64("T9_delta_us_null", nsp_timespec_delta_us(&a, NULL), 0);

    /* 单调性：不倒退 */
    const uint64_t ms0 = nsp_mono_ms();
    const int64_t us0 = nsp_mono_us();
    const uint64_t ms1 = nsp_mono_ms();
    const int64_t us1 = nsp_mono_us();
    expect_i64("T10_mono_ms_non_decreasing", ms1 >= ms0 ? 1 : 0, 1);
    expect_i64("T11_mono_us_non_decreasing", us1 >= us0 ? 1 : 0, 1);

    /* 两个读数自洽：同一时刻的 ms 与 us/1000 相差不超过 2（中间有两次采样） */
    const int64_t drift = (int64_t)(ms1 - (uint64_t)(us1 / 1000));
    expect_i64("T12_mono_units_agree", drift >= -2 && drift <= 2 ? 1 : 0, 1);

    /* 真时钟上做一次已知延时：40ms 睡眠必须落在 [30, 400]ms 区间 */
    struct timespec t0;
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    struct timespec nap = mk(0, 40 * 1000 * 1000);
    nanosleep(&nap, NULL);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const int64_t slept = nsp_timespec_delta_ms(&t0, &t1);
    expect_i64("T13_real_sleep_40ms", slept >= 30 && slept <= 400 ? 1 : 0, 1);

    /* ---- nsp_timespec_add_ms：跨秒进位、多次进位、负数借位 ---- */
    struct timespec add = mk(5, 900000000);
    nsp_timespec_add_ms(&add, 1500);
    expect_pair("A14_add_ms_carry", &add, 7, 400000000);
    add = mk(1, 0);
    nsp_timespec_add_ms(&add, 1000);
    expect_pair("A15_add_ms_exact_second", &add, 2, 0);
    add = mk(0, 0);
    nsp_timespec_add_ms(&add, 2500);
    expect_pair("A16_add_ms_multi_wrap", &add, 2, 500000000);
    add = mk(1, 100000000);
    nsp_timespec_add_ms(&add, -200);
    expect_pair("A17_add_ms_negative_borrow", &add, 0, 900000000);
    add = mk(1, 0);
    nsp_timespec_add_ms(&add, 0);
    expect_pair("A18_add_ms_zero", &add, 1, 0);

    /* ---- nsp_deadline_after_ms ---- */
    struct timespec dl;
    expect_i64("A19_deadline_ok", nsp_deadline_after_ms(CLOCK_REALTIME, 50, &dl) ? 1 : 0, 1);
    expect_i64("A20_deadline_nsec_in_range",
               (dl.tv_nsec >= 0 && dl.tv_nsec < 1000000000L) ? 1 : 0, 1);
    struct timespec reals;
    clock_gettime(CLOCK_REALTIME, &reals);
    const int64_t ahead = nsp_timespec_delta_ms(&reals, &dl);
    expect_i64("A21_deadline_ahead_50ms", (ahead >= -1 && ahead <= 400) ? 1 : 0, 1);
    expect_i64("A22_deadline_bad_clockid",
               nsp_deadline_after_ms(-1, 10, &dl) ? 1 : 0, 0);
    expect_i64("A23_deadline_null_out",
               nsp_deadline_after_ms(CLOCK_REALTIME, 10, NULL) ? 1 : 0, 0);

    printf("fails=%d\n", g_fails);
    return g_fails;
}
