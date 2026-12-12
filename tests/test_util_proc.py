#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nsp_util 的 /proc 名字与 status 字段解析（nsp_proc_pid_name / nsp_proc_status_int）

背景：这两件事在收敛前各有 6 份和 3 份手写副本，且口径已经漂移：
  * 「/proc 下的纯数字目录名」有的只判首字符就 atoi（fast_pid 走 getdents64 那条
    路径连首字符判完就直接用），于是 /proc 里的 `12abc` 会被当成 pid 12，超长
    数字串是 UB；
  * status 行解析是 strncmp + atoi，`Tgid:\t99999999999` 这种溢出串直接交给
    atoi（UB），`Uid:\n` 这种无数字行拿到 0 也算解析成功。

现在两者都只有一处实现（src/core/nsp_util.c），本套件守护它的口径：整段十进制、
1..INT_MAX、冒号后可跟空格/制表符、溢出即判否。

同套件还守护 nsp_app_rules_dir_uid（App-rules 目录名 → uid）：收敛前
rule_server 的应用列表用 atoi（App-rules-abc / App-rules- 静默变 uid 0、
App-rules-10x 变 uid 10，垃圾目录里的 .conf 混进用户 0/10 的应用表），用户列表
用 strtol + 自定上界 100000（与 config 侧 MAX_REASONABLE_UID 1000 漂移）。

分层：L0（cc 直编 src/core/nsp_util.c + 驱动，无挂载无 daemon）。
  A 段 新实现行为断言（32 项，含 /proc/self/status 的 Tgid、/proc/self/stat 的
       PPid 与 prctl 改名后的 comm 实测）；
  B 段 判别性对照：同一驱动加 -DUTIL_PROC_LEGACY 走旧口径，必须在 C3/C6/C8 与
       C16/C17/C18/C19（App-rules 垃圾名）变红；
  C 段 静态收敛契约：库里不许再出现手写的 Tgid/PPid/Uid 行解析、首字符判 pid、
       stat 的 PPid 解析（无校验 sscanf / 盲推指针）、/proc/<pid>/comm 读取副本，
       或用 atoi 解析 App-rules 目录名。

判别性：把 src/core/nsp_util.c 换回收敛前版本（UTIL_SRC=<旧副本>）会因缺函数而
编译失败；B 段则证明「旧口径」确实过不了 A 段的口径断言。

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
DRIVER = ROOT / "tests" / "fixtures" / "util_proc_driver.c"
UTIL_SRC = Path(os.environ.get("UTIL_SRC") or (ROOT / "src" / "core" / "nsp_util.c"))
UTIL_H = ROOT / "include" / "nsp_util.h"
SRC_DIR = ROOT / "src"

CC = shlex.split(os.environ.get("CC", "cc"))
CFLAGS = ["-std=c23", "-O1", "-g", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
          "-I", str(ROOT / "include")]


def build(out, extra_sources, defines=()):
    cmd = CC + CFLAGS + list(defines) + [str(DRIVER)] + [str(s) for s in extra_sources]
    cmd += ["-o", str(out)]
    return subprocess.run(cmd, capture_output=True, text=True)


def parse_cases(text):
    """把 `case <名> ok=<0|1> ...` 收成 {名: ok}。"""
    cases = {}
    for m in re.finditer(r"^case (\S+) ok=([01])\b", text, re.MULTILINE):
        cases[m.group(1)] = m.group(2) == "1"
    return cases


def section_a(tmp):
    """新实现：32 项口径断言全绿。"""
    exe = tmp / "util_proc_new"
    build_result = build(exe, [UTIL_SRC])
    if build_result.returncode != 0:
        print("编译失败（新实现）：\n" + build_result.stdout + build_result.stderr)
        return 1
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    cases = parse_cases(run.stdout)
    fails = 0
    if len(cases) < 32:
        print(f"❌ A0 只看到 {len(cases)} 个用例（期望 32）")
        fails += 1
    for name, ok in cases.items():
        if not ok:
            print(f"❌ A1 用例 {name} 断言失败")
            fails += 1
    if run.returncode != 0:
        print(f"❌ A2 驱动退出码 {run.returncode}（期望 0）")
        fails += 1
    return fails


def section_b(tmp):
    """判别性：旧口径（首字符 + atoi）必须在 C3/C6/C8 变红。"""
    exe = tmp / "util_proc_legacy"
    build_result = build(exe, [], defines=["-DUTIL_PROC_LEGACY"])
    if build_result.returncode != 0:
        print("编译失败（旧口径对照）：\n" + build_result.stdout + build_result.stderr)
        return 1
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    cases = parse_cases(run.stdout)
    fails = 0
    if run.returncode == 0:
        print("❌ B0 旧口径竟然全过——A 段断言没有判别力")
        fails += 1
    for name in ("C3_pid_trailing_junk", "C6_pid_overflow", "C8_status_overflow",
                 "C16_rules_empty_suffix", "C17_rules_alpha",
                 "C18_rules_trailing_junk", "C19_rules_over_bound"):
        if cases.get(name) is not False:
            print(f"❌ B1 旧口径在 {name} 上应当失败（实测 {cases.get(name)}）")
            fails += 1
    return fails


def section_c():
    """静态收敛契约：不许再有手写副本。"""
    fails = 0
    header = UTIL_H.read_text(encoding="utf-8")
    for sym in ("nsp_proc_pid_name", "nsp_proc_status_int", "nsp_app_rules_dir_uid",
                "nsp_proc_ppid", "nsp_proc_comm_is"):
        if sym not in header:
            print(f"❌ C1 include/nsp_util.h 未声明 {sym}")
            fails += 1

    util_c = UTIL_SRC.read_text(encoding="utf-8")
    for sym in ("bool nsp_proc_pid_name(", "bool nsp_proc_status_int(",
                "bool nsp_app_rules_dir_uid(", "int nsp_proc_ppid(",
                "bool nsp_proc_comm_is("):
        if sym not in util_c:
            print(f"❌ C2 src/core/nsp_util.c 缺实现 {sym}")
            fails += 1

    # 手写的 status 行解析（strncmp 比 "Tgid:"/"PPid:"/"Uid:" 后直接 atoi）、首字符判
    # pid、stat 的 PPid 解析（无校验 sscanf 与盲推指针）、comm 读取副本，都不许回到
    # src/ 下：那是漂移的源头。
    hand_rolled = re.compile(r'strncmp\(\s*line\s*,\s*"(?:Tgid|PPid|Uid):"')
    first_char = re.compile(r"first\s*>=\s*'1'\s*&&\s*first\s*<=\s*'9'")
    stat_sscanf = re.compile(r'sscanf\(\s*rp\s*\+\s*1\s*,\s*" %\*c %d"')
    stat_blind = re.compile(r"close_paren\s*\+\s*2")
    comm_copy = re.compile(r'snprintf\(\s*\w+\s*,\s*sizeof\(\w+\)\s*,\s*"/proc/%d/comm"')
    # App-rules 目录名解析同样只许有一处实现：rule_server 曾用 atoi（垃圾目录名
    # 静默变 uid 0/10）和 strtol + 自定上界 100000（与 config 侧 1000 漂移）。
    app_rules_atoi = re.compile(r"atoi\(\s*name\s*\+\s*sizeof\(\s*NSP_APP_RULES_DIRNAME")
    for path in sorted(SRC_DIR.rglob("*.c")):
        rel = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8", errors="replace")
        if app_rules_atoi.search(text):
            print(f"❌ C5 {rel} 又用 atoi 解析 App-rules 目录名，"
                  "改用 nsp_app_rules_dir_uid")
            fails += 1
        if hand_rolled.search(text):
            print(f"❌ C3 {rel} 又手写了 status 行解析，改用 nsp_proc_status_int")
            fails += 1
        if first_char.search(text):
            print(f"❌ C4 {rel} 又用首字符判 pid，改用 nsp_proc_pid_name")
            fails += 1
        if stat_sscanf.search(text) or stat_blind.search(text):
            print(f"❌ C6 {rel} 又手写了 stat 的 PPid 解析，改用 nsp_proc_ppid")
            fails += 1
        if comm_copy.search(text):
            print(f"❌ C7 {rel} 又手写了 /proc/<pid>/comm 读取，改用 nsp_proc_comm_is")
            fails += 1
    return fails


def main():
    fails = 0
    with tempfile.TemporaryDirectory(prefix="util_proc_") as tmpdir:
        tmp = Path(tmpdir)
        fails += section_a(tmp)
        fails += section_b(tmp)
    fails += section_c()
    print(f"total_failures={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
