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

  D 组 rule_server 客户端（套接字桩）
    D1 服务端给出响应：按成功返回并原样输出
    D2 服务端接收后不应答：曾静默等 3 秒后按成功返回、什么都不打印，
       脚本据此把「命令没执行」当执行完了。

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
import socket
import subprocess
import sys
import tempfile
import threading

SKIP_RC = 77        # 整套跳过（环境不具备）
PARTIAL_SKIP_RC = 78  # 部分用例被跳过：跑过的那部分结果仍然有效

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INI_DRIVER = os.path.join(ROOT, "tests", "fixtures", "logic_review_ini_driver.c")
CMD_DRIVER = os.path.join(ROOT, "tests", "fixtures", "logic_review_common_driver.c")
INI_SRC = os.environ.get("LOGIC_REVIEW_INI_SRC", os.path.join(ROOT, "src", "core", "nsp_ini_store.c"))
UTIL_SRC = os.environ.get("LOGIC_REVIEW_UTIL_SRC", os.path.join(ROOT, "src", "core", "nsp_util.c"))
COMMON_SRC = os.environ.get("LOGIC_REVIEW_COMMON_SRC", os.path.join(ROOT, "src", "core", "common.c"))
COMM_SRC = os.path.join(ROOT, "src", "core", "nsp_comm.c")
RUN_TIMEOUT = 180
LOG_CTL = os.environ.get("LOG_CTL") or os.path.join(ROOT, "build_gnu", "log_ctl")
RULE_SERVER = os.environ.get("RULE_SERVER") or os.path.join(ROOT, "build_gnu", "rule_server")
# 日志服务的抽象命名空间地址（与 include/common.h 的 LOG_SOCKET_NAME 一致）
LOG_SOCKET = "\0nsp_log_socket"

GROUPS = [
    ("键行解析与有界行读取", INI_DRIVER, [INI_SRC, UTIL_SRC], True),
    ("用户层解析与有界命令执行", CMD_DRIVER, [COMMON_SRC, UTIL_SRC, COMM_SRC], False),
]


def compile_driver(cc, driver, sources, exe):
    cmd = [*shlex.split(cc), "-std=c23", "-D_GNU_SOURCE", "-O1", "-g",
           "-I", os.path.join(ROOT, "include"), "-o", exe, driver, *sources]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    return r


class _StubLogServer:
    """最小的日志服务桩：接一条命令，按需回执或直接断开。"""

    def __init__(self, reply):
        self.reply = reply
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(LOG_SOCKET)
        self.sock.listen(1)
        self.error = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError as exc:  # 桩没等到连接：让用例按失败报，不静默通过
            self.error = exc
            return
        try:
            conn.recv(256)
            if self.reply is not None:
                conn.sendall(self.reply)
        finally:
            conn.close()
            self.sock.close()

    def close(self):
        self.thread.join(timeout=10)
        if self.reply is not None:
            self.sock.close()


def run_log_ctl_group():
    """C 组：客户端必须拿到服务端回执才算成功。"""
    print("── 日志客户端回执 ──")
    if not os.access(LOG_CTL, os.X_OK):
        print(f"  [SKIP] 缺 {LOG_CTL}（先构建 build_gnu）")
        return 0, True
    failed = 0
    skipped = False
    for reply, want_ok, desc in (
            (b"OK\n", True, "C1 收到回执按成功返回"),
            (None, False, "C2 服务端断开无回执按失败返回")):
        # 日志服务地址是全机共享的固定名：并行跑全量套件时，别的用例的 log_ctl
        # 可能抢先连到这个桩（被当成唯一一次命令消费掉），本用例随后拿到空回执。
        # 这不是被测行为，重试即可——真坏了会三次都失败
        ok = None
        last_rc = None
        observed = False  # 有没有真连上过：只有一次都没连上才算跳过
        for _attempt in range(3):
            try:
                stub = _StubLogServer(reply)
            except OSError as exc:
                print(f"  [SKIP] 无法占用日志服务地址：{exc}")
                return failed, True
            try:
                run = subprocess.run([LOG_CTL, "clear-io"], capture_output=True, text=True,
                                     timeout=RUN_TIMEOUT)
            finally:
                stub.close()
            if stub.error is not None:
                # 这一轮桩没收到连接：保留此前已观察到的结论，别把它冲成跳过
                continue
            last_rc = run.returncode
            ok = last_rc == 0
            observed = True
            if ok == want_ok:
                break
        if not observed:
            print("  [SKIP] 桩未收到连接（并行负载下地址被抢占）")
            skipped = True
            continue
        if ok == want_ok:
            print(f"  [PASS] {desc}")
        else:
            print(f"  [FAIL] {desc}（rc={last_rc}）")
            failed += 1
    return failed, skipped


class _StubRuleServer:
    """最小的规则服务桩：接一条命令，按需回应或静默关闭。"""

    def __init__(self, name, reply):
        self.reply = reply
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind("\0" + name)
        self.sock.listen(1)
        self.error = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError as exc:
            self.error = exc
            return
        try:
            conn.recv(512)
            if self.reply is not None:
                conn.sendall(self.reply)
        finally:
            conn.close()

    def close(self):
        self.thread.join(timeout=RUN_TIMEOUT)
        try:
            self.sock.close()
        except OSError:
            pass


def run_rule_client_group():
    """D 组：规则服务客户端只能把「服务端应答」当成功。

    返回 (failed, skipped)：跳过不等于通过——缺二进制或桩被抢占时若只打印
    SKIP 就退出 0，本套件会在什么都没验的情况下报告「全部通过」。
    """
    print("── 规则服务客户端错误口径 ──")
    if not os.access(RULE_SERVER, os.X_OK):
        print(f"  [SKIP] 缺 {RULE_SERVER}（先构建 build_gnu）")
        return 0, True
    failed = 0
    cases = (
        (b'{"ok":true}\n', 0, True, "D1 服务端应答按成功返回并原样输出"),
        (None, 1, False, "D2 服务端不应答不得报成功"),
    )
    skipped = False
    for idx, (reply, want_rc, want_stdout, desc) in enumerate(cases):
        name = f"nsp_rule_client_test_{os.getpid()}_{idx}"
        try:
            stub = _StubRuleServer(name, reply)
        except OSError as exc:
            print(f"  [SKIP] 无法占用测试套接字地址：{exc}")
            return failed, True
        try:
            run = subprocess.run([RULE_SERVER, "--socket", name, "-c", '{"cmd":"status"}'],
                                 capture_output=True, text=True, timeout=RUN_TIMEOUT)
        finally:
            stub.close()
        if stub.error is not None:
            print(f"  [SKIP] 桩未收到连接：{stub.error}")
            skipped = True
            continue
        ok = run.returncode == want_rc and bool(run.stdout.strip()) == want_stdout
        if ok:
            print(f"  [PASS] {desc}")
        else:
            print(f"  [FAIL] {desc}（rc={run.returncode}，stdout 非空="
                  f"{bool(run.stdout.strip())}）")
            failed += 1
    return failed, skipped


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

    extra_failed, extra_skipped = run_log_ctl_group()
    failed += extra_failed
    rule_failed, rule_skipped = run_rule_client_group()
    failed += rule_failed

    if failed:
        print(f"\n结果: {failed} 组失败")
        return 1
    if extra_skipped or rule_skipped:
        # 用例被跳过＝这部分行为没验过：按部分跳过上报（--strict 下计失败），
        # 不能用 77——那会把已经跑过并通过的组也算成「整套没跑」
        print("\n结果: 有用例被跳过（未验证）")
        return PARTIAL_SKIP_RC
    print("\n结果: 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
