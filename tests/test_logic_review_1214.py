#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""逻辑审查回归（键行解析 / 有界行读取 / 用户层解析 / 有界命令执行）

本套件直编 src/core/nsp_ini_store.c、src/core/nsp_util.c、src/core/common.c
（不经 Meson），断言四类「读进来/跑出去」口径：

  A 组 nsp_ini_store.c
    A1-A4 整行注释里含 '=' 不是键行：曾按键行拆出 key/alt 两个虚构键名，
          配置枚举与键计数凭空多出条目（编辑路径据此可能整份重写）。
    A5-A7 超长行原样保留但不参与匹配：解析曾不设行长门，超长行照样被拆出键。
    A8-A12 新增键的组合行超长时必须先拒、再建段：曾先追段头后校验行宽，
          失败留下空段。

  B 组 nsp_util.c
    A13-A15 正文正好 max 字节并以 CRLF 结尾的行：曾按 max+2 封顶缓冲，
          填满后判超长丢弃，而同样正文用 LF 结尾却合法。
    A16-A17 半行 + 读错误：曾把已读到的半行当完整末行交付。
    A18-A19 动态格式化栈快道同样受 max 约束：曾只对纯堆路径检查上限。

  C 组 common.c
    B1-B5 FUSE 路径用户层：溢出数字只看「整段是否数字(后跟 /)」——数字前缀
          的一级名称曾被判非法而整目录 ENOENT。
    B6-B7 命令输出跨读取边界：曾按「缓冲-1」交付，第 512 个字节被丢弃。
    B8-B9 输出比命令先结束（后台子命令 / 提前关 stdout）：曾直接当成功返回，
          调用方把仍在跑的命令当成已完成。
    B10-B11 调用方 stdout 原本关闭：管道曾抢到 fd 1 又被自己 close 掉，
          命令输出全丢。

判别性：把源换成修复前版本即可（LOGIC_REVIEW_INI_SRC / LOGIC_REVIEW_UTIL_SRC /
LOGIC_REVIEW_COMMON_SRC 指向旧文件，或 git show HEAD:<path> 落地后重跑）——实测
旧实现在 A2/A6/A7/A14/A18、B2/B7/B8/B11 上失败。

前置：本机 cc（缺失则整套按 gap 跳过）。失败退出码 1。
"""

import os
import shlex
import subprocess
import sys
import tempfile

SKIP_RC = 77

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INI_DRIVER = os.path.join(ROOT, "tests", "fixtures", "logic_review_ini_driver.c")
CMD_DRIVER = os.path.join(ROOT, "tests", "fixtures", "logic_review_common_driver.c")
INI_SRC = os.environ.get("LOGIC_REVIEW_INI_SRC", os.path.join(ROOT, "src", "core", "nsp_ini_store.c"))
UTIL_SRC = os.environ.get("LOGIC_REVIEW_UTIL_SRC", os.path.join(ROOT, "src", "core", "nsp_util.c"))
COMMON_SRC = os.environ.get("LOGIC_REVIEW_COMMON_SRC", os.path.join(ROOT, "src", "core", "common.c"))
COMM_SRC = os.path.join(ROOT, "src", "core", "nsp_comm.c")
RUN_TIMEOUT = 180

GROUPS = [
    ("键行解析与有界行读取", INI_DRIVER, [INI_SRC, UTIL_SRC], True),
    ("用户层解析与有界命令执行", CMD_DRIVER, [COMMON_SRC, UTIL_SRC, COMM_SRC], False),
]


def compile_driver(cc, driver, sources, exe):
    cmd = [*shlex.split(cc), "-std=c23", "-D_GNU_SOURCE", "-O1", "-g",
           "-I", os.path.join(ROOT, "include"), "-o", exe, driver, *sources]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    return r


def main():
    cc = os.environ.get("CC", "cc")
    try:
        subprocess.run([*shlex.split(cc), "--version"], capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        print(f"缺少 C 编译器 {cc}：本机环境不具备，跳过（gap）")
        return SKIP_RC

    failed = 0
    with tempfile.TemporaryDirectory(prefix="logic_review_") as tmp:
        for name, driver, sources, needs_arg in GROUPS:
            print(f"── {name} ──")
            exe = os.path.join(tmp, os.path.basename(driver).replace(".c", ""))
            built = compile_driver(cc, driver, sources, exe)
            if built.returncode != 0:
                print(f"  [FAIL] 编译失败：{built.stderr.strip().splitlines()[-1:]}")
                failed += 1
                continue
            argv = [exe, tmp] if needs_arg else [exe]
            try:
                run = subprocess.run(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT)
            except subprocess.TimeoutExpired:
                print("  [FAIL] 运行超时")
                failed += 1
                continue
            for line in run.stdout.splitlines():
                if line.startswith("ok   "):
                    print(f"  [PASS] {line[5:]}")
                elif line.startswith("FAIL "):
                    print(f"  [FAIL] {line[5:]}")
                elif line:
                    print(f"  {line}")
            if run.returncode != 0:
                failed += 1
            if run.stderr.strip():
                print(f"  stderr: {run.stderr.strip()[:400]}")

    if failed:
        print(f"\n结果: {failed} 组失败")
        return 1
    print("\n结果: 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
