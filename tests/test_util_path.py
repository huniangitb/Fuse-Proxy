#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nsp_util 的路径前缀判定（nsp_path_under_or_eq）

背景：收敛前这件事有约 10 份手写副本，且口径已经漂移：
  * log_monitor 的 IO 忽略规则只比 strlen 前缀，于是忽略 /x/Documents 会把
    /x/Documents2 下的事件一起吃掉（真缺陷，本批已修）；
  * ns_mountinfo 的收集器自己算 blen 再判 mp[blen]=='/'，base=="/" 时判成
    「不匹配任何子路径」，与 mount_manager 的 overlap 版口径相反；
  * 有的副本把空前缀当「匹配一切」，有的把 NULL 交给 strncmp。

现在只有一处实现（src/core/nsp_util.c），本套件守护它的口径：前缀命中必须落在
'/' 边界或串尾，prefix="/" 覆盖一切，空串/NULL 一律判否。

分层：L0（cc 直编 src/core/nsp_util.c + 驱动，无挂载无 daemon）。
  A 段 新实现行为断言（16 项）；
  B 段 判别性对照：同一驱动加 -DUTIL_PATH_LEGACY 走旧口径（只比 strlen 前缀），
       必须在 P7/P8/P9/P12/P16 变红；
  C 段 静态收敛契约：库里不许再出现那几份手写副本。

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
DRIVER = ROOT / "tests" / "fixtures" / "util_path_driver.c"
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
    """新实现：16 项口径断言全绿。"""
    exe = tmp / "util_path_new"
    build_result = build(exe, [UTIL_SRC])
    if build_result.returncode != 0:
        print("编译失败（新实现）：\n" + build_result.stdout + build_result.stderr)
        return 1
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    cases = parse_cases(run.stdout)
    fails = 0
    if len(cases) < 16:
        print(f"❌ A0 只看到 {len(cases)} 个用例（期望 16）")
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
    """判别性：旧口径（只比 strlen 前缀）必须在 P7/P8/P9/P12/P16 变红。"""
    exe = tmp / "util_path_legacy"
    build_result = build(exe, [], defines=["-DUTIL_PATH_LEGACY"])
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
    for name in ("P7_sibling_prefix", "P8_sibling_prefix_child",
                 "P9_short_prefix_near_miss", "P12_empty_prefix",
                 "P16_prefix_trailing_slash"):
        if cases.get(name) is not False:
            print(f"❌ B1 旧口径在 {name} 上应当失败（实测 {cases.get(name)}）")
            fails += 1
    return fails


def section_c():
    """静态收敛契约：不许再有手写副本。"""
    fails = 0
    header = UTIL_H.read_text(encoding="utf-8")
    if "nsp_path_under_or_eq" not in header:
        print("❌ C1 include/nsp_util.h 未声明 nsp_path_under_or_eq")
        fails += 1

    util_c = UTIL_SRC.read_text(encoding="utf-8")
    if "bool nsp_path_under_or_eq(" not in util_c:
        print("❌ C2 src/core/nsp_util.c 缺实现 nsp_path_under_or_eq")
        fails += 1

    # log_monitor 的 IO 忽略规则是这条收敛里唯一的行为修复：必须走公共实现，
    # 不许退回「只比 strlen 前缀」。
    log_monitor = (SRC_DIR / "log" / "log_monitor.c").read_text(encoding="utf-8")
    if "nsp_path_under_or_eq(path_buf, rule->path_prefix)" not in log_monitor:
        print("❌ C3 src/log/log_monitor.c 的 IO 忽略规则没有走 nsp_path_under_or_eq")
        fails += 1
    if re.search(r"strncmp\(\s*path_buf\s*,\s*rule->path_prefix", log_monitor):
        print("❌ C4 src/log/log_monitor.c 又退回 strlen 前缀比较")
        fails += 1

    # 其余已收敛的副本：一处一处盯住，退回任何一份都会让口径重新分叉。
    leftovers = (
        ("src/config/path_vars.c", r"starts_with_root", "static starts_with_root 副本"),
        ("src/daemon/fw_events.c", r"strncmp\(\s*real\s*,\s*prefix\s*,\s*pl\s*\)",
         "fw_real_to_view 的手写边界判定"),
        ("src/rule/rule_server.c", r"strncmp\(\s*real_dir\s*,\s*real_base\s*,\s*rlen\s*\)",
         "realpath 越界校验的手写前缀比较"),
        ("src/injector/ns_mountinfo.c", r"\.blen\s*=\s*strlen\(",
         "NsCollectCtx 自己缓存前缀长度"),
    )
    for rel, pattern, what in leftovers:
        path = ROOT / rel
        if not path.exists():
            print(f"❌ C5 {rel} 不存在（收敛契约过期，需同步本套件）")
            fails += 1
            continue
        if re.search(pattern, path.read_text(encoding="utf-8")):
            print(f"❌ C5 {rel} 又出现{what}，改用 nsp_path_under_or_eq")
            fails += 1

    # mount_manager 的 overlap 判定必须落在公共实现上（两个方向各一次），
    # 不许再自己算 minlen。
    mount_manager = (SRC_DIR / "injector" / "mount_manager.c").read_text(encoding="utf-8")
    if not re.search(r"nsp_path_under_or_eq\(a, b\)\s*\|\|\s*nsp_path_under_or_eq\(b, a\)",
                     mount_manager):
        print("❌ C6 src/injector/mount_manager.c 的 path_prefix_overlap 没走公共实现")
        fails += 1
    return fails


def main():
    fails = 0
    with tempfile.TemporaryDirectory(prefix="util_path_") as tmpdir:
        tmp = Path(tmpdir)
        fails += section_a(tmp)
        fails += section_b(tmp)
    fails += section_c()
    print(f"total_failures={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
