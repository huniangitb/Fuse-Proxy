#!/usr/bin/env python3
"""全局替换对账的判定表（include/grepl_gate.h + src/injector/grepl_gate.c）

对账每秒 tick 一次，但「这一轮该做什么」只是几个观测事实的函数：源在不在、族根
在不在、系统视图还在不在、备份能不能用。旧实现把这件事写死在事件循环里，只有两条
出路——能替换就替换，其余一律退避重试，于是「视图丢了」和「开机早期 vold 还没建卷」
走同一条路：安静地等，等到进程重启为止（真机现场：两个开机窗口都有「未找到任何
emulated 族根」，到首次真正替换相隔 37–44 秒，另有 454s/787s/885s/2194s/16549s 的
长尾）。本套件守的是这套判定：

  1. 源不在时要分清三种情形：守护进程也没了 → 重建 FUSE；族根还挂在表里 →
     不动它（源的挂载记录消失不等于族根上的超块没人响应，杀掉守护进程会把一份
     还能用的视图打死）；族根与源都没了且有痕迹 → 重建 FUSE；
     开机早期源还没挂上、也没有任何痕迹时一律不重建；
  2. 族根为零且**有曾经存在的痕迹**（系统视图还在 / 本进程替换成功过）→
     视图丢了：备份可用就按备份重建族根，否则至少把理由报成「丢了」而不是「还没建」；
  3. 族根为零且**没有任何痕迹** → 开机早期的正常等待（vold 启动延迟不得被误判成故障）；
  4. 备份状态未知（挂载表读不到）一律不得当作可重建；
  5. 未就绪不动挂载。

分层：A 段直编 src/injector/grepl_gate.c + tests/fixtures/grepl_gate_driver.c，
判定表逐行断言（L0，无挂载无特权）；B 段静态契约锁住 injector.c 的接线
（倒计时不得被就绪门控冻住、替换目标不得回到硬编码 pid）与 ns_global_replace.c 的
返回值区分（源不可用必须与无族根分开）。

判别性：A 段用同一份驱动跑 tests/fixtures/grepl_gate_legacy.c（旧判定的语义副本），
G2b/G2c/G3b/G5/G6/G9 必须与旧实现不同——旧实现这几行全是「WAIT + 启动早期」，B 段锁的
「源不在单独一档」在旧实现里也不存在。

退出码：0 通过、1 失败。
"""
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "tests" / "fixtures" / "grepl_gate_driver.c"
LEGACY = ROOT / "tests" / "fixtures" / "grepl_gate_legacy.c"
GATE_SRC = Path(os.environ.get("GREPL_GATE_SRC") or (ROOT / "src" / "injector" / "grepl_gate.c"))
INJECTOR = ROOT / "src" / "injector" / "injector.c"
NSREPL = ROOT / "src" / "injector" / "ns_global_replace.c"

# 动作/理由编号与 include/grepl_gate.h 一致
ACT_WAIT, ACT_REPLACE, ACT_RESTORE, ACT_REBUILD_FUSE = 0, 1, 2, 3
WHY_READY, WHY_STARTUP, WHY_VIEW_LOST, WHY_NO_BACKUP, WHY_SRC_GONE = 0, 1, 2, 3, 4

# (case, spec: ready,alive,src,roots,storage,backup,replaced, 期望动作, 期望理由, 说明)
CASES = [
    ("G1_steady_replace", "1,1,1,3,0,0,0", ACT_REPLACE, WHY_READY,
     "源在 + 族根在：照常替换"),
    ("G2_src_gone_roots_trace_absent", "1,1,0,3,0,0,0", ACT_WAIT, WHY_SRC_GONE,
     "族根在而源不在：不动它（就绪门控已覆盖开机早期，这里只保证不打死活视图）"),
    ("G2b_src_gone_roots_alive", "1,1,0,3,0,0,1", ACT_WAIT, WHY_SRC_GONE,
     "源的挂载记录不见了但族根还挂在表里且守护进程还在：不动它，等源回来"),
    ("G2c_daemon_dead_src_gone", "1,0,0,3,0,0,1", ACT_REBUILD_FUSE, WHY_SRC_GONE,
     "源不见了而且守护进程也没了：没有任何活着的后端，重建 FUSE"),
    ("G3_src_late_empty", "1,1,0,0,0,0,0", ACT_WAIT, WHY_STARTUP,
     "源与族根都没建、无任何痕迹：开机早期，等"),
    ("G3b_src_gone_view_present", "1,1,0,0,1,0,0", ACT_REBUILD_FUSE, WHY_SRC_GONE,
     "系统视图还在、源与族根都没了（守护进程还在）：既有视图整条不见了，重建 FUSE"),
    ("G4_startup_wait", "1,1,1,0,0,0,0", ACT_WAIT, WHY_STARTUP,
     "族根还没建且无任何痕迹：开机早期的正常等待"),
    ("G5_view_lost_restore", "1,1,1,0,1,1,0", ACT_RESTORE, WHY_VIEW_LOST,
     "系统视图还在而族根没了 + 备份可用：按备份重建族根"),
    ("G6_lost_no_backup", "1,1,1,0,1,0,0", ACT_WAIT, WHY_NO_BACKUP,
     "视图丢了但没有备份：理由必须是「丢了」而不是「还没建」"),
    ("G7_backup_unknown", "1,1,1,0,1,2,0", ACT_WAIT, WHY_NO_BACKUP,
     "备份状态未知（挂载表读不到）不得当作可重建"),
    ("G8_not_ready", "0,1,1,3,0,0,0", ACT_WAIT, WHY_STARTUP,
     "未就绪：不动挂载（理由不参与处置，只断言动作）"),
    ("G9_replaced_once_no_backup", "1,1,1,0,0,0,1", ACT_WAIT, WHY_NO_BACKUP,
     "本进程替换成功过而后族根没了 + 无备份：属于「丢了」，不是「还没建」"),
    ("G10_backup_valid_but_no_trace", "1,1,1,0,0,1,0", ACT_WAIT, WHY_STARTUP,
     "只有备份点、没有任何曾经存在的痕迹：仍按启动早期等待（启动延迟不误判）"),
    ("G11_daemon_dead_src_still_mounted", "1,0,1,3,0,0,1", ACT_REBUILD_FUSE, WHY_SRC_GONE,
     "源还挂在表里但守护进程已死：族根绑的是无后端超块（ENOTCONN），必须重建而不是替换"),
]

# 这几行在旧判定下必然不同：旧实现没有「重建视图」与「按备份重建」两条出路，
# 也不区分「丢了」「还没建」「源不见了」
DISCRIMINATING = {"G2_src_gone_roots_trace_absent", "G2b_src_gone_roots_alive",
                  "G2c_daemon_dead_src_gone", "G11_daemon_dead_src_still_mounted",
                  "G3b_src_gone_view_present", "G5_view_lost_restore",
                  "G6_lost_no_backup", "G9_replaced_once_no_backup"}


def read(path):
    return path.read_text(encoding="utf-8")


def run_gate(gate_src):
    """编译 driver + gate_src，跑全部 spec，返回 {spec: (action, why)}。"""
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory(prefix="grepl_gate_") as tmp:
        exe = Path(tmp) / "grepl_gate_driver"
        cmd = cc + [
            "-std=c23", "-O1", "-g", "-D_GNU_SOURCE",
            "-I", str(ROOT / "include"),
            str(DRIVER), str(gate_src),
            "-o", str(exe),
        ]
        build = subprocess.run(cmd, capture_output=True, text=True)
        if build.returncode != 0:
            print("编译失败：\n" + build.stderr, file=sys.stderr)
            return None
        specs = [c[1] for c in CASES]
        run = subprocess.run([str(exe)] + specs, capture_output=True, text=True)
        if run.returncode != 0:
            print("驱动执行失败：" + run.stdout + run.stderr, file=sys.stderr)
            return None
        out = {}
        for line in run.stdout.splitlines():
            if " => " not in line:
                continue
            spec, res = line.split(" => ", 1)
            parts = res.split(",")
            if len(parts) < 2:
                out[spec] = None
                continue
            out[spec] = (int(parts[0]), int(parts[1]))
        return out


def check(name, ok, detail=""):
    print(f"case={name:<52} ok={1 if ok else 0} {detail}")
    return 0 if ok else 1


def section_a():
    """判定表逐行断言 + 旧实现判别性。"""
    failures = 0
    got = run_gate(GATE_SRC)
    if got is None:
        return 1
    for case, spec, act, why, desc in CASES:
        res = got.get(spec)
        want = (act, why)
        failures += check(case, res == want, f"want={want} got={res}  # {desc}")
    # 判别性：同一驱动跑旧判定，必定的那几行必须与现在不同
    baseline = run_gate(LEGACY)
    if baseline is None:
        failures += check("A_legacy_baseline_builds", False, "旧判定副本编译失败")
        return failures
    diffs = 0
    for case, spec, act, why, _desc in CASES:
        if case not in DISCRIMINATING:
            continue
        old = baseline.get(spec)
        want = (act, why)
        failures += check(f"D_{case}_fails_on_legacy", old != want,
                          f"legacy={old} new={want}")
        if old != want:
            diffs += 1
    failures += check("D_all_discriminating_rows_differ",
                      diffs == len(DISCRIMINATING), f"differ={diffs}/{len(DISCRIMINATING)}")
    return failures


def section_b():
    """静态契约：注入侧的接线与 ns 层的返回值区分。"""
    failures = 0
    inj = read(INJECTOR)
    start = inj.find("static void maybe_reconcile_global_replace(void) {")
    if start < 0:
        return check("B0_reconcile_exists", False)
    end = inj.find("\n}\n", start)
    body = inj[start:end]

    tick = body.find("g_grepl_next_sec--;")
    gate = body.find("if (!g_fuse_ready)")
    failures += check("B1_countdown_before_ready_gate",
                      tick >= 0 and gate >= 0 and tick < gate,
                      f"tick={tick} ready_gate={gate}")
    failures += check("B2_ready_gate_keeps_clock_running",
                      "g_grepl_next_sec = GREPL_NOT_READY_SEC;" in body)
    failures += check("B3_decides_through_gate", "grepl_decide(" in body)
    failures += check("B4_replace_uses_observed_ns",
                      "ns_global_replace_system(g_grepl_ns_pid" in inj and
                      "ns_global_replace_system(g_global_fuse.pid" not in inj)
    failures += check("B5_restore_branch_wired",
                      "ns_global_restore_system(g_grepl_ns_pid" in body)
    failures += check("B6_rebuild_fuse_branch_wired",
                      "request_fuse_jobs(NSP_FUSE_JOB_RECOVER)" in body)
    failures += check("B7_heal_is_rate_limited", "grepl_heal_allowed()" in body)
    failures += check("B8_src_gone_has_own_path", "NS_GREPL_RC_SRC_GONE" in body)
    failures += check("B9_ns_target_follows_roots",
                      "grepl_set_ns_pid(" in body and "grepl_observe_ns(" in body and
                      "g_grepl_ns_pid" in inj)

    repl = read(NSREPL)
    failures += check("B10_src_gone_distinct_rc",
                      re.search(r"if \(src_dev\[0\] == '\\0'\) \{[^}]*return NS_GREPL_RC_SRC_GONE;",
                                repl, re.S) is not None)
    failures += check("B11_no_roots_still_returns_ready_retry",
                      re.search(r"if \(root_count == 0\) \{.*?return 1;", repl, re.S) is not None)
    failures += check("B12_no_roots_log_blames_nobody",
                      "vold 尚未建立" not in repl)
    unknown = body.find("if (!obs_ok)")
    decide = body.find("grepl_decide(")
    failures += check("B13_unknown_table_never_rebuilds",
                      unknown >= 0 and decide >= 0 and unknown < decide,
                      f"unknown_guard={unknown} decide={decide}")
    failures += check("B14_daemon_liveness_observed",
                      "v->fuse_alive" in inj and "kill(g_global_fuse.fuse_pid, 0)" in inj)
    # 「已替换」只看 dev 指纹，守护进程死后它永远成立：早退不带活性条件，自愈分支
    # 就永远到不了（真机上表现为存储 ENOTCONN 只能整组重启）。
    failures += check("B15_replaced_requires_liveness",
                      re.search(r"if \(st == NSP_GLOBAL_STATUS_REPLACED && fuse_alive\)", inj)
                      is not None)
    return failures


def main():
    failures = section_a()
    failures += section_b()
    print(f"===== total_failures={failures} =====")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
