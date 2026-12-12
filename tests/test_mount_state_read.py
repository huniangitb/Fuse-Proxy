#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""挂载状态读取的「未知 vs 没有挂载」判据（src/injector/mount_manager.c:read_mount_state）

背景：read_mount_state 的返回值有两层含义——false 表示「这次读不出结论」，true 表示
「读到了，标志位里是结论」。调用方拿它决定要不要挂载：把「读不出」当成「没挂载」，
就会在活着的视图上再叠一层；把「没挂载」当成「读不出」，会让本来就健康的应用被反复
清理重挂。两件事必须始终可区分。

修复后的契约（本套件守护）：
  1. 读取按不设上限发起（max_size=0）：任何固定上限都会在条目多的命名空间里把目标
     行截掉，而截掉之后看起来就是「没挂载」；
  2. 读取失败一律返回 false（结论未知），绝不返回「成功且标志位全清」；
  3. 失败前先把整个结构体清零，不给调用方留下半份状态。

分层：A 段驱动直编实际源码（整体 #include mount_manager.c，同 TU 可见 static 的
read_mount_state）+ 桩喂合成 mountinfo（L0，无挂载无特权）；B 段静态契约锁住这三条
性质不被改回去。

判别性：给读取加固定上限会让 C1 失败（目标在第 5000 行之后）；把读取失败改回
「成功但标志位全清」会让 A1 失败。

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
DRIVER = ROOT / "tests" / "fixtures" / "mount_state_read_driver.c"
# MOUNT_MANAGER_SRC 换旧副本复验判别性（旧实现自带解析 → Q1/Q8 必红）
MOUNT_MANAGER = Path(
    os.environ.get("MOUNT_MANAGER_SRC") or (ROOT / "src" / "injector" / "mount_manager.c")
)
INJECT_TARGET = ROOT / "src" / "injector" / "inject_target.c"


def read(path):
    return path.read_text(encoding="utf-8")


def run_driver():
    if not DRIVER.is_file() or not MOUNT_MANAGER.is_file():
        print(f"缺少 fixture 驱动或源码（{DRIVER} / {MOUNT_MANAGER}）", file=sys.stderr)
        return 1
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory(prefix="mount_state_read_") as tmp:
        exe = Path(tmp) / "mount_state_read_driver"
        cmd = cc + [
            "-std=c23", "-O1", "-g", "-D_GNU_SOURCE",
            # 本组只调用 read_mount_state；不让无调用者的挂载执行体引入依赖。
            "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
            # 回退扫描已收口到公共扫描器（nsp_mountinfo_scan）：链接真实实现，
            # 并用 --wrap=fopen 把 /proc/<pid>/mountinfo 换成合成内容
            "-Wl,--wrap=fopen",
            "-I", str(ROOT / "include"),
            "-I", str(ROOT / "src" / "core"),
            "-I", str(ROOT / "src" / "injector"),
            # 驱动整体 #include 这份源码：不给这个宏它就退回默认的相对路径，
            # MOUNT_MANAGER_SRC 只影响文本契约、行为用例仍跑新实现（假绿）
            f'-DMOUNT_MANAGER_SRC="{MOUNT_MANAGER}"',
            str(DRIVER),
            str(ROOT / "src" / "core" / "nsp_util.c"),
            "-o", str(exe),
        ]
        build = subprocess.run(cmd, capture_output=True, text=True)
        if build.returncode != 0:
            print("编译失败：\n" + build.stderr, file=sys.stderr)
            return 1
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        sys.stdout.write(run.stdout)
        if run.stderr:
            sys.stderr.write(run.stderr)
        return run.returncode


def check(name, ok, detail=""):
    print(f"case={name:<52} ok={1 if ok else 0} {detail}")
    return 0 if ok else 1


def body_of(text, signature, span=4000):
    at = text.find(signature)
    return text[at:at + span] if at >= 0 else ""


def func_body(text, signature):
    """切到函数结尾（列 0 的 '}'）——固定长度切片会在大函数上切掉后半段，让
    「回退扫描走公共实现」这类契约假红。"""
    at = text.find(signature)
    if at < 0:
        return ""
    end = text.find("\n}\n", at)
    return text[at:end + 3] if end > 0 else text[at:]


def run_contracts():
    failures = 0
    mm = read(MOUNT_MANAGER)
    # 必须匹配定义而不是前置声明（声明的同名前缀会切出 200 多字节的空壳）
    state = func_body(
        mm, "static bool read_mount_state(int pid, const char* target, const char* backup, MountState* st) {"
    )

    # 回退扫描走公共扫描器：解析只有一份实现（旧实现在这里又手写了一遍跳字段 +
    # 整行子串匹配，行缓冲/超长行口径与别处不同），且一次扫描定性 target/backup/源
    # 指纹，不再像旧实现那样先扫一遍找全局源的 dev、再扫第二遍找目标
    failures += check("Q1_state_read_uses_public_scanner",
                      state.count("nsp_mountinfo_scan(") == 1)
    # 读取失败与「丢过超长行」都必须是未知：前者 <0，后者 stats.truncated，
    # 两者都落到同一处 return false（当成「没挂载」会让调用方在活视图上再挂一层）
    scan_at = state.find("nsp_mountinfo_scan(")
    fail_at = state.find("return false;", scan_at) if scan_at >= 0 else -1
    guarded = state[scan_at:fail_at] if scan_at >= 0 and fail_at > scan_at else ""
    failures += check("Q2_read_failure_is_unknown",
                      scan_at >= 0 and fail_at > scan_at and "< 0" in guarded and
                      "truncated" in guarded)
    # 只扫代码：注释里为了说明历史会提到被删掉的写法，别把它判成复活
    state_code = re.sub(r"/\*.*?\*/", "", state, flags=re.S)
    state_code = re.sub(r"//[^\n]*", "", state_code)
    failures += check("Q8_state_read_has_no_handwritten_parser",
                      "sscanf(" not in state_code and "read_file_dynamic" not in state_code and
                      "fast_strstr(" not in state_code)
    memset_at = state.find("memset(st, 0, sizeof(*st));")
    failures += check("Q3_state_is_cleared_before_any_failure", 0 <= memset_at < fail_at)
    failures += check("Q4_state_read_has_no_fixed_capacity",
                      "NS_MOUNTINFO_MAX" not in mm)

    # 调用方：读不出结论时不得继续当成「没挂载」往下走
    cached = body_of(mm, "bool is_project_fuse_cached(")
    failures += check("Q5_cached_probe_propagates_unknown",
                      "if (!read_mount_state(pid, target_path, \"\", &mnt)) return false;" in cached)
    mount = body_of(mm, "int perform_app_mount(const char* pkg", 2500)
    failures += check("Q6_mount_path_aborts_on_unknown",
                      "读取挂载状态失败" in mount and "return -1;" in mount)

    strict = len(re.findall(r"if \(!read_mount_state\(", mm))
    # 每次调用前面都必须带 if (!read_mount_state(…)：减去前置声明与定义两处
    all_calls = len(re.findall(r"read_mount_state\(", mm)) - 2
    failures += check("Q7_every_call_site_handles_unknown",
                      strict >= 4 and strict == all_calls,
                      f"calls={all_calls} strict={strict}")
    return failures


def main():
    failures = run_driver()
    failures += run_contracts()
    print(f"===== total_failures={failures} =====")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
