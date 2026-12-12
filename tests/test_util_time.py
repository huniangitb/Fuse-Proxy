#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nsp_util 的单调时钟原语（nsp_mono_ms/us + nsp_timespec_delta_ms/us）

背景：收敛前「两个 timespec 相减」有 12 份手写副本，口径已经漂移：
  * 有的写 `(to.tv_sec - from.tv_sec) * 1000 + (to.tv_nsec - from.tv_nsec) / 1000000`
    ——纳秒借位时算出负数（1.9s → 2.1s 得 -800ms）；
  * 有的漏乘 1000L，靠隐式提升碰运气；long 与 int64_t 混用；
  * 取当前时刻的副本里有两份不看 clock_gettime 返回值（失败读未初始化 timespec）。

现在只有一处实现（src/core/nsp_util.c），本套件守护它的口径：
  A 段 13 项行为断言（跨秒借位、亚毫秒/亚微秒截断、NULL、单调性、单位自洽、
       真实 40ms 睡眠）；
  B 段 静态收敛契约：src/ 下不许再有手写的 `tv_sec - …tv_sec` 差值
       （独立编译的 zygisk 模块豁免，它共享不了 nsp_util.c）。

分层：L0（cc 直编 src/core/nsp_util.c + 驱动，无挂载无 daemon）。

判别性：B 段即判别性证明——`UTIL_TIME_SRC_ROOT=<旧源码树根>` 指向收敛前的树时，
B 段必须报出 log_monitor/injector/ipc_server/ns_mnt_wait/ns_utils/rule_server 里
那些副本。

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
DRIVER = ROOT / "tests" / "fixtures" / "util_time_driver.c"
SRC_ROOT = Path(os.environ.get("UTIL_TIME_SRC_ROOT") or ROOT)
UTIL_SRC = Path(os.environ.get("UTIL_SRC") or (SRC_ROOT / "src" / "core" / "nsp_util.c"))
UTIL_H = SRC_ROOT / "include" / "nsp_util.h"

CC = shlex.split(os.environ.get("CC", "cc"))
CFLAGS = ["-std=c23", "-O1", "-g", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
          "-I", str(SRC_ROOT / "include")]

# 手写差值的两种形态：秒差*1000 与秒差*1000000（乘数前可能是强制转换/括号）。
DELTA_PATTERNS = (
    re.compile(r"tv_sec\s*-\s*[^;\n]*?tv_sec[^;\n]*?\*\s*1000000"),
    re.compile(r"tv_sec\s*-\s*[^;\n]*?tv_sec[^;\n]*?\*\s*1000\b"),
)

# 手写「毫秒加到 timespec 上」：tv_nsec += … * 1000000 后再手工进位/借位。
# 收敛前 6 份副本，且都只做一次归一化（常量从 200ms 调到 1500ms 就会留下
# 越界 tv_nsec → pthread_cond_timedwait 返回 EINVAL，等空闲的 worker 把
# EINVAL 当「没超时」满速空转）。
ADD_MS_PATTERNS = (
    re.compile(r"tv_nsec\s*\+=\s*[^;\n]*?1000000"),
    re.compile(r"tv_nsec\s*-=\s*1000000000"),
    # 「时长毫秒 → timespec」（timerfd_settime 的 it_value）：tv_sec 与 tv_nsec
    # 各算一遍，和 add_ms 是同一种换算。
    re.compile(r"tv_nsec\s*=\s*\(long\)\([^;\n]*%\s*1000u?\s*\)\s*\*\s*1000000"),
)

# 独立编译、链接不到 nsp_util.c 的 TU（zygisk 模块注入 zygote，禁 STL/RTTI，
# 只编自己的源文件）。retry_queue.c 也刻意保持「可单独直编」，但它的时钟函数
# 是 nsp_retry_now_ms（毫秒取值），不是差值，故不在本契约范围。
EXEMPT = ("src/zygisk/",)


def parse_cases(text):
    cases = {}
    for m in re.finditer(r"^case (\S+) ok=([01])\b", text, re.MULTILINE):
        cases[m.group(1)] = m.group(2) == "1"
    return cases


def section_a(tmp):
    """新实现：13 项行为断言全绿。"""
    exe = tmp / "util_time"
    cmd = CC + CFLAGS + [str(DRIVER), str(UTIL_SRC), "-o", str(exe)]
    build = subprocess.run(cmd, capture_output=True, text=True)
    if build.returncode != 0:
        print("编译失败：\n" + build.stdout + build.stderr)
        return 1
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    cases = parse_cases(run.stdout)
    fails = 0
    if len(cases) < 24:
        print(f"❌ A0 只看到 {len(cases)} 个用例（期望 24）")
        fails += 1
    for name, ok in cases.items():
        if not ok:
            print(f"❌ A1 用例 {name} 断言失败")
            fails += 1
    if run.returncode != 0:
        print(f"❌ A2 驱动退出码 {run.returncode}（期望 0）")
        fails += 1
    return fails


def scan_handwritten(root):
    """返回 (违规列表)。root 为源码树根。"""
    violations = []
    src = root / "src"
    for path in sorted(src.rglob("*.c")) + sorted(src.rglob("*.cpp")):
        rel = path.relative_to(root).as_posix()
        if rel == "src/core/nsp_util.c":
            continue
        if any(rel.startswith(prefix) for prefix in EXEMPT):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for pattern in DELTA_PATTERNS:
            for m in pattern.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                violations.append(f"{rel}:{line} 手写 timespec 差值，改用 nsp_timespec_delta_ms/us")
        for pattern in ADD_MS_PATTERNS:
            for m in pattern.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                violations.append(
                    f"{rel}:{line} 手写「毫秒加到 timespec」，改用 nsp_timespec_add_ms/"
                    "nsp_deadline_after_ms")
    return violations


def section_b():
    """静态收敛契约：当前源码树零违规；旧源码树必须被报出来。"""
    fails = 0
    for item in scan_handwritten(SRC_ROOT):
        print(f"❌ B1 {item}")
        fails += 1

    header = UTIL_H.read_text(encoding="utf-8")
    for fn in ("nsp_timespec_delta_us", "nsp_timespec_delta_ms", "nsp_timespec_add_ms",
               "nsp_deadline_after_ms"):
        if fn not in header:
            print(f"❌ B2 include/nsp_util.h 未声明 {fn}")
            fails += 1
    util_c = UTIL_SRC.read_text(encoding="utf-8")
    for fn in ("int64_t nsp_timespec_delta_us(", "int64_t nsp_timespec_delta_ms(",
               "void nsp_timespec_add_ms(", "bool nsp_deadline_after_ms("):
        if fn not in util_c:
            print(f"❌ B3 src/core/nsp_util.c 缺实现 {fn.strip()}")
            fails += 1
    return fails


def main():
    fails = 0
    with tempfile.TemporaryDirectory(prefix="util_time_") as tmpdir:
        fails += section_a(Path(tmpdir))
    fails += section_b()
    print(f"total_failures={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
