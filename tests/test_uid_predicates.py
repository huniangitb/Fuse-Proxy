#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nsp_util 的 uid 判据（nsp_uid_is_isolated / nsp_uid_is_skipped）

背景：收敛前 isolated 区这件事有 4 处口径：
  * src/injector/inject_target.c 私刻 90000/99999（is_isolated_uid）；
  * src/zygisk/zygisk_module.cpp 自己写 100000/90000（模块独立编译，共享不了函数，
    但可以共享常量）；
  * src/injector/ipc_server.c 与 src/injector/ns_utils.c 各写一份
    「uid != 0 && uid != (uid_t)-1 && !isolated」复合判定；
  * src/injector/ns_utils.c 用 app_uid / 100000 取 user_id（未走
    NSP_PER_USER_UID_STRIDE）。
判据分叉的后果是「模块上报了框架必丢的进程」或反之——白跑一次 IPC 往返。

现在语义只在 src/core/nsp_util.c，常量只在 include/nsp_constants.h。本套件：
  A 段 行为边界（15 项）：多用户换算、系统 uid、app_id 回绕、(uid_t)-1 取模后
       落在普通区、skipped 恰为 root/未知/isolated 之并；
  B 段 判别性自检：把同一份契约函数套在「收敛前形态」的合成源码树上，必须报出
       全部 5 类违规（否则正则失去判别力）；
  C 段 静态收敛契约：当前源码树零违规。

分层：L0（cc 直编 src/core/nsp_util.c + 驱动，无挂载无 daemon）。

判别性：B 段即判别性证明——合成树复刻收敛前的 5 类手写副本，契约必须全命中。
UID_SRC_ROOT=<旧源码树根> 可把 C 段指向历史源码复验（缺 nsp_uid_is_skipped 时红）。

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
DRIVER = ROOT / "tests" / "fixtures" / "uid_predicates_driver.c"
SRC_ROOT = Path(os.environ.get("UID_SRC_ROOT") or ROOT)
UTIL_SRC = Path(os.environ.get("UTIL_SRC") or (SRC_ROOT / "src" / "core" / "nsp_util.c"))
UTIL_H = SRC_ROOT / "include" / "nsp_util.h"
CONSTANTS_H = SRC_ROOT / "include" / "nsp_constants.h"

CC = shlex.split(os.environ.get("CC", "cc"))
CFLAGS = ["-std=c23", "-O1", "-g", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror",
          "-I", str(SRC_ROOT / "include")]


def parse_cases(text):
    cases = {}
    for m in re.finditer(r"^case (\S+) ok=([01])\b", text, re.MULTILINE):
        cases[m.group(1)] = m.group(2) == "1"
    return cases


def section_a(tmp):
    """新实现：15 项边界断言全绿。"""
    exe = tmp / "uid_predicates"
    cmd = CC + CFLAGS + [str(DRIVER), str(UTIL_SRC), "-o", str(exe)]
    build = subprocess.run(cmd, capture_output=True, text=True)
    if build.returncode != 0:
        print("编译失败：\n" + build.stdout + build.stderr)
        return 1
    run = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stdout.write(run.stdout)
    cases = parse_cases(run.stdout)
    fails = 0
    if len(cases) < 15:
        print(f"❌ A0 只看到 {len(cases)} 个用例（期望 15）")
        fails += 1
    for name, ok in cases.items():
        if not ok:
            print(f"❌ A1 用例 {name} 断言失败")
            fails += 1
    if run.returncode != 0:
        print(f"❌ A2 驱动退出码 {run.returncode}（期望 0）")
        fails += 1
    return fails


# 收敛前形态的合成源码树：每一条都是一处真实存在过的手写副本。
LEGACY_TREE = {
    "include/nsp_constants.h": """#define NSP_PER_USER_UID_STRIDE 100000
#define NSP_SYSTEM_APP_UID_MIN 10000
""",
    "include/nsp_util.h": """/* 收敛前没有 nsp_uid_is_isolated / nsp_uid_is_skipped */
""",
    "src/injector/inject_target.c": """bool is_isolated_uid(uid_t uid) {
    uid %= 100000;
    return uid >= 90000 && uid <= 99999;
}
""",
    "src/zygisk/zygisk_module.cpp": """    if (uid == 0) return false;
    const uint32_t app_id = uid % 100000;
    return app_id < 90000;
""",
    "src/injector/ipc_server.c": """    if (kill(arg->pid, 0) == 0 && current_uid != 0 && current_uid != (uid_t)-1 &&
        !is_isolated_uid(current_uid)) {
""",
    "src/injector/ns_utils.c": """    int user_id = (int)(app_uid / 100000u);
    bool retryable_uid = uid != 0 && uid != (uid_t)-1 && !is_isolated_uid(uid);
""",
}


def strip_comments(text):
    """去掉 // 与 /* */ 注释（保留字符串字面量里的内容）。

    契约只约束代码：注释里写「旧实现私刻 90000」是允许的，甚至正是我们要留的
    现场说明；不去注释会把说明文档判成违规。
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                if text[i] == "\\":
                    if i + 1 < n:
                        out.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_tree(files):
    """契约函数：返回违规列表（空 = 收敛到位）。files 是 相对路径 -> 文本。"""
    files = {rel: strip_comments(text) for rel, text in files.items()}
    violations = []
    constants = files.get("include/nsp_constants.h", "")
    header = files.get("include/nsp_util.h", "")

    for name in ("NSP_ISOLATED_APP_ID_MIN", "NSP_ISOLATED_APP_ID_MAX"):
        if not re.search(rf"#define\s+{name}\s+\d+", constants):
            violations.append(f"include/nsp_constants.h 缺 {name}")
    if "nsp_uid_is_isolated" not in header:
        violations.append("include/nsp_util.h 未声明 nsp_uid_is_isolated")
    if "nsp_uid_is_skipped" not in header:
        violations.append("include/nsp_util.h 未声明 nsp_uid_is_skipped")

    for rel, text in sorted(files.items()):
        if rel == "include/nsp_constants.h":
            continue
        # 字面量 90000/99999 只许出现在常量头里
        if re.search(r"\b(90000|99999)\b", text):
            violations.append(f"{rel} 私刻 isolated 区字面量 90000/99999")
        # 手写 isolated 判据
        if re.search(r"\b(is_isolated_uid|app_id\s*<\s*90000)\b", text):
            violations.append(f"{rel} 又出现手写的 isolated 判据")
        # 手写 root/未知/isolated 复合判定
        if re.search(r"!=\s*0\s*&&\s*\w+\s*!=\s*\(uid_t\)-1", text):
            violations.append(f"{rel} 又手写 root/未知/isolated 复合判定")
        # 每用户 uid 跨度不许私刻
        if re.search(r"\w+\s*/\s*100000u?\b", text):
            violations.append(f"{rel} 又私刻每用户 uid 跨度，改用 NSP_PER_USER_UID_STRIDE")
    return violations


def section_b():
    """判别性自检：契约必须把收敛前的 5 类副本全部报出来。"""
    fails = 0
    found = check_tree(LEGACY_TREE)
    if len(found) < 5:
        print(f"❌ B0 合成旧树上只报出 {len(found)} 条违规（期望 ≥5）：{found}")
        fails += 1
    for needle in ("NSP_ISOLATED_APP_ID_MIN", "nsp_uid_is_isolated", "nsp_uid_is_skipped",
                   "inject_target.c", "zygisk_module.cpp", "ipc_server.c", "ns_utils.c"):
        if not any(needle in item for item in found):
            print(f"❌ B1 契约漏报「{needle}」类违规")
            fails += 1
    return fails


def section_c():
    """当前源码树：零违规。"""
    files = {}
    for rel in ("include/nsp_constants.h", "include/nsp_util.h",
                "src/injector/inject_target.c", "src/zygisk/zygisk_module.cpp",
                "src/injector/ipc_server.c", "src/injector/ns_utils.c",
                "src/injector/injector.c", "src/core/nsp_util.c"):
        path = SRC_ROOT / rel
        if not path.exists():
            print(f"❌ C0 {rel} 不存在（契约过期，需同步本套件）")
            return 1
        files[rel] = path.read_text(encoding="utf-8")
    fails = 0
    for item in check_tree(files):
        print(f"❌ C1 {item}")
        fails += 1
    # 实现必须在 nsp_util.c 里，且 zygisk 侧用的是常量而非字面量
    util_c = files["src/core/nsp_util.c"]
    for fn in ("bool nsp_uid_is_isolated(", "bool nsp_uid_is_skipped("):
        if fn not in util_c:
            print(f"❌ C2 src/core/nsp_util.c 缺实现 {fn.strip()}")
            fails += 1
    zygisk = files["src/zygisk/zygisk_module.cpp"]
    if "NSP_ISOLATED_APP_ID_MIN" not in zygisk:
        print("❌ C3 src/zygisk/zygisk_module.cpp 没走 NSP_ISOLATED_APP_ID_MIN")
        fails += 1
    if "nsp_constants.h" not in zygisk:
        print("❌ C4 src/zygisk/zygisk_module.cpp 没 include nsp_constants.h")
        fails += 1
    return fails


def main():
    fails = 0
    with tempfile.TemporaryDirectory(prefix="uid_predicates_") as tmpdir:
        fails += section_a(Path(tmpdir))
    fails += section_b()
    fails += section_c()
    print(f"total_failures={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
