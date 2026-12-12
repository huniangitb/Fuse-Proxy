#!/usr/bin/env python3
"""nsp_mountinfo_scan_file / nsp_mountinfo_scan（src/core/nsp_util.c）的判别性用例。

收敛动机：/proc/<pid>/mountinfo 是 seq_file，每次 read 都从挂载表头部重放，
所以「读取循环 + 字段解析」必须有唯一实现。收敛前有 4 份各写一遍：ns_utils.c 的
ns_is_mounted（fgets line[2048] + sscanf）、ns_mountinfo.c 的 mi_scan（4096）、
mount_manager.c 的回退扫描（read_file_dynamic + 手写跳字段）、log_ctl.c 的
global_view_mounted（line[512] + 整行 strstr）。行缓冲与判定口径全都漂移过：
512 字节的缓冲会把长 overlay 行截断到 source 字段之前，整行 strstr 又会被路径里
的 "fuse"/"nsp_global" 字样骗过。

A 段：驱动直编真实 src/core/nsp_util.c，用临时文件喂各种 mountinfo 形态
      （精确字段、depth、前缀预筛必要非充分、超长行整行丢弃、回调提前停止、
      无 " - " 分隔符降级、打开失败 -1、自身进程真实文件）。
B 段：静态契约——三个消费点（ns_is_mounted / global_view_mounted / ns_mountinfo.c 的
      mi_scan）必须走公共扫描器，且不得再自带 fopen(mountinfo) 循环或 sscanf 解析。
C 段：声明与实现存在。
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "tests" / "fixtures" / "util_mountinfo_driver.c"
UTIL = Path(os.environ.get("MOUNTINFO_UTIL_SRC") or (ROOT / "src" / "core" / "nsp_util.c"))
HEADER = ROOT / "include" / "nsp_util.h"
# B 段的两份被检查文件可换成旧副本复验（MOUNTINFO_NS_UTILS_SRC / MOUNTINFO_LOG_CTL_SRC）
NS_UTILS = Path(os.environ.get("MOUNTINFO_NS_UTILS_SRC") or (ROOT / "src" / "injector" / "ns_utils.c"))
LOG_CTL = Path(os.environ.get("MOUNTINFO_LOG_CTL_SRC") or (ROOT / "src" / "log" / "log_ctl.c"))
# 历史实现（本文件曾是唯一解析器，自带 fgets/sscanf 循环）：换旧副本复验必红
NS_MOUNTINFO = Path(
    os.environ.get("MOUNTINFO_NS_MOUNTINFO_SRC") or (ROOT / "src" / "injector" / "ns_mountinfo.c")
)


def build(work):
    exe = work / "util_mountinfo"
    cmd = ["cc", "-std=gnu2x", "-O1", "-Wall", "-Wextra", "-Werror",
           "-I", str(ROOT / "include"), "-o", str(exe), str(DRIVER), str(UTIL),
           # 驱动用 --wrap=fopen 造"读一半报错"的流（fmemopen 无法让 ferror 置位）
           "-Wl,--wrap=fopen"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print("❌ 编译失败：")
        print((proc.stdout + proc.stderr)[-2000:])
        return None
    return exe


def section_a(exe, work):
    proc = subprocess.run([str(exe), str(work)], capture_output=True, text=True, timeout=60)
    out = proc.stdout + proc.stderr
    fails = 0
    cases = [ln for ln in out.splitlines() if ln.startswith("case ")]
    for ln in cases:
        if " ok=0 " in ln:
            print("❌", ln)
            fails += 1
    if len(cases) < 21:
        print("❌ A0 只看到 %d 个用例（期望 21）" % len(cases))
        fails += 1
    if proc.returncode != 0:
        print("❌ 驱动退出码 %d" % proc.returncode)
        fails += 1
    print("A 段：%d 项，失败 %d" % (len(cases), fails))
    return fails


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def section_b():
    """静态契约：两个消费点必须走公共扫描器，不得自带 mountinfo 读取循环。"""
    fails = 0
    ns_utils = strip_comments(NS_UTILS.read_text(encoding="utf-8"))
    body = ns_utils[ns_utils.find("int ns_is_mounted("):]
    body = body[:body.find("\n}") + 2]
    if "nsp_mountinfo_scan(" not in body:
        print("❌ B1 ns_is_mounted 未走 nsp_mountinfo_scan")
        fails += 1
    if re.search(r"fopen\(\s*path\s*,\s*\"re\"\s*\)", body):
        print("❌ B2 ns_is_mounted 仍自带 fopen(mountinfo) 循环")
        fails += 1
    # 目标那条记录超长被整行丢弃时扫描是"成功"的，表里却没有它——那是看不见，
    # 不是没挂。判别性：只判扫描返回码的实现拿不到 truncated，会把该路径当未挂载。
    if "st.truncated" not in body:
        print("❌ B2b ns_is_mounted 把超长行丢弃后的缺席当成确定没挂")
        fails += 1

    log_ctl = strip_comments(LOG_CTL.read_text(encoding="utf-8"))
    gv = log_ctl[log_ctl.find("static bool global_view_mounted("):]
    gv = gv[:gv.find("\n}") + 2]
    if "nsp_mountinfo_scan(" not in gv:
        print("❌ B3 global_view_mounted 未走 nsp_mountinfo_scan")
        fails += 1
    if '"/proc/self/mountinfo"' in gv:
        print("❌ B4 global_view_mounted 仍自己打开 /proc/self/mountinfo")
        fails += 1
    # ns_mountinfo.c 的 mi_scan 只剩「规模快照 + 告警」，解析交给公共实现：
    # 两份解析并存正是行缓冲/超长行口径漂移的源头（旧 mi_scan 用 4096，
    # ns_is_mounted 用 2048，log_ctl 用 512）
    mi_src = strip_comments(NS_MOUNTINFO.read_text(encoding="utf-8"))
    mi = mi_src[mi_src.find("static int mi_scan("):]
    mi = mi[:mi.find("\n}") + 2]
    if "nsp_mountinfo_scan(" not in mi:
        print("❌ B5 mi_scan 未走 nsp_mountinfo_scan（解析必须只有一份实现）")
        fails += 1
    if re.search(r"\bsscanf\s*\(", mi) or re.search(r"\bfopen\s*\(", mi):
        print("❌ B6 mi_scan 仍自带 fopen/sscanf 解析循环")
        fails += 1
    if fails == 0:
        print("B 段：静态契约通过")
    return fails


def section_c():
    fails = 0
    header = HEADER.read_text(encoding="utf-8")
    for fn in ("nsp_mountinfo_scan_file", "nsp_mountinfo_scan", "NspMountLine", "NspMountLineFn",
               "NspMountStats"):
        if fn not in header:
            print("❌ C1 nsp_util.h 缺声明 %s" % fn)
            fails += 1
    util = UTIL.read_text(encoding="utf-8")
    for fn in ("int nsp_mountinfo_scan_file(", "int nsp_mountinfo_scan("):
        if fn not in util:
            print("❌ C2 nsp_util.c 缺实现 %s" % fn)
            fails += 1
    if fails == 0:
        print("C 段：声明与实现齐全")
    return fails


def main():
    if not DRIVER.exists():
        print("❌ 缺驱动 %s" % DRIVER)
        return 1
    with tempfile.TemporaryDirectory(prefix="util_mountinfo_") as tmp:
        work = Path(tmp)
        exe = build(work)
        if exe is None:
            return 1
        fails = section_a(exe, work)
    fails += section_b()
    fails += section_c()
    print("total_failures=%d" % fails)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
