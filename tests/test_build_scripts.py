#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构建脚本硬化判别。

A. build-libssh2-android.sh 的输出目录白名单：脚本末尾对输出目录执行 rm -rf，
   而 rm 只保护 /（--preserve-root），不保护 $HOME、用户数据目录或项目根。
   旧实现只拒绝「项目源码树内」的路径：把 "$HOME" 当输出目录会一路走到
   rm -rf "$HOME"（参数传错一次即整目录删除）。

B. pack-module.sh 的非发布版本号：旧版把 module.prop version 写成 40 位提交哈希，
   用户不易读；现改为 git rev-list --count HEAD（当前分支提交数，递增整数），
   与 versionCode 同源。

本套件用**假 HOME + PATH 桩 + 最小模块骨架**验证（不碰真实 $HOME、不删真实路径）：

1. 危险参数（空串、/、$HOME、项目根、无 sftp/fuse-proxy-android 前缀、源码树内）
   必须在**任何 rm / 构建动作之前**被拒：退出码非 0、stderr 含拒绝原因、
   rm 桩与 cmake 桩均未被调用；
2. 合法输出目录仍能走完全流程（正对照，防止「一律拒绝」的假绿）：
   cmake 桩被调用、rm 桩恰好收到该路径、产物落到该目录。
3. pack-module.sh 在最小骨架上跑通后，输出打印的“版本号”、module.prop 的
   version/versionCode 都等于当前分支提交数（纯十进制），且非发布 -v 被忽略。

判别性：旧脚本对 A 的「空串 / $HOME」两条不做拒绝，会调用 rm（桩记录到危险
路径），故必失败；旧 pack-module 把 version 写成提交哈希，B 的「十进制整数」
与「等于提交数」断言必失败，即使传 -v 999 也无效。复验命令（把旧脚本放进独立
假根）：

    mkdir -p /tmp/oldroot/scripts
    git show HEAD:scripts/build-libssh2-android.sh \
        > /tmp/oldroot/scripts/build-libssh2-android.sh
    BUILD_SSH2_SCRIPT=/tmp/oldroot/scripts/build-libssh2-android.sh \
        python3 tests/test_build_scripts.py

前置：bash + coreutils；无网络、无 NDK、无 cmake（均由桩/假树替代）。
退出码：0 通过，1 失败。
"""

import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.environ.get("BUILD_SSH2_SCRIPT") or os.path.join(
    ROOT, "scripts", "build-libssh2-android.sh")
# 脚本用 cd "$(dirname "$0")/.." 推导项目根：判据必须跟着被测脚本走
SCRIPT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(SCRIPT)))

PASS = 0
FAIL = 0
ERRORS = []


def check(desc, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS %s" % desc)
    else:
        FAIL += 1
        print("  FAIL %s: %s" % (desc, detail))
        ERRORS.append((desc, detail))


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _write_exe(path, text):
    _write(path, text)
    os.chmod(path, 0o755)


def make_fixture(tmp):
    """假 HOME + PATH 桩（rm/cmake）+ 假 NDK/源码树：合法路径可走完全流程。"""
    home = os.path.join(tmp, "fake-home")
    os.makedirs(home)
    bindir = os.path.join(tmp, "bin")
    os.makedirs(bindir)
    log = os.path.join(tmp, "stub.log")
    # rm 桩：只记录调用（含参数），绝不删除——危险路径被拒时日志必须为空
    _write_exe(os.path.join(bindir, "rm"),
               '#!/bin/sh\nprintf "rm %s\\n" "$*" >> "$STUB_LOG"\nexit 0\n')
    # cmake 桩：记录并成功（证明拒绝发生在任何构建动作之前）
    _write_exe(os.path.join(bindir, "cmake"),
               '#!/bin/sh\nprintf "cmake %s\\n" "$*" >> "$STUB_LOG"\nexit 0\n')
    ndk = os.path.join(tmp, "ndk")
    os.makedirs(os.path.join(ndk, "toolchains/llvm/prebuilt/linux-x86_64/bin"))
    _write(os.path.join(ndk, "build/cmake/android.toolchain.cmake"), "")
    src = os.path.join(tmp, "src")
    for d in ("mbedtls/build/library", "libssh2/build/src", "libssh2/include"):
        os.makedirs(os.path.join(src, d), exist_ok=True)
    _write(os.path.join(src, "libssh2/include/libssh2.h"), "")
    for rel in ("libssh2/build/src/libssh2.a", "mbedtls/build/library/libmbedtls.a",
                "mbedtls/build/library/libmbedx509.a",
                "mbedtls/build/library/libmbedcrypto.a"):
        _write(os.path.join(src, rel), "")
    return home, bindir, log, ndk, src


def run_script(bindir, log, ndk, src, home, out_arg):
    env = {
        "PATH": bindir + ":/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "ANDROID_NDK_HOME": ndk,
        "ANDROID_SFTP_SRC": src,
        "STUB_LOG": log,
        "LANG": "C.UTF-8",
    }
    cmd = ["bash", SCRIPT] if out_arg is None else ["bash", SCRIPT, out_arg]
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)


def read_log(log):
    try:
        with open(log, encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        return ""


def check_pack_version(tmp, repo_root, git_root=None):
    """pack-module 的非发布 version 必须是当前分支提交数（递增整数），不是哈希。

    判别性：旧版把 module.prop version 写成 git rev-parse HEAD（40 位十六进制），
    对同一脚本喂 -v 999 也照样写哈希。本用例用最小骨架 + 构建目录，跑一次脚本
    即断言输出里的“版本号”、module.prop 的 version 与 git rev-list --count HEAD
    三者一致且是十进制整数，且非发布 -v 仍被忽略。
    """
    pack = os.path.join(repo_root, "scripts", "pack-module.sh")
    git_count = subprocess.run(
        ["git", "rev-list", "--count", "HEAD"], cwd=git_root or repo_root,
        capture_output=True, text=True).stdout.strip()
    if not git_count.isdigit():
        check("pack 版本号：git rev-list 可用", False, git_count)
        return

    base = os.path.join(tmp, "pack-fixture")
    module_dir = os.path.join(base, "module")
    build_dir = os.path.join(base, "build")
    rules_dir = os.path.join(base, "rules")
    conf_dir = os.path.join(base, "conf")
    os.makedirs(os.path.join(module_dir, "bin", "modules", "ftp_module"))
    os.makedirs(os.path.join(module_dir, "zygisk"))
    os.makedirs(os.path.join(build_dir, "src", "zygisk"))
    os.makedirs(os.path.join(rules_dir, "ftp"))
    os.makedirs(conf_dir)
    for abi in ("arm64-v8a", "armeabi-v7a"):
        _write(os.path.join(build_dir, "src", "zygisk", abi + ".so"), "")
    _write(os.path.join(module_dir, "module.prop"),
           "id=Namespace-Proxy\nname=Fuse-Proxy\nversion=old\nversionCode=0\n")
    # 脚本会同步这些二进制；空文件即可（只检查存在与 cp）
    for rel in ("rule_server", "injector", "fuse_daemon",
                "log_monitor", "log_ctl", "ftp_module.so"):
        _write(os.path.join(build_dir, rel), "")
    _write(os.path.join(rules_dir, "ftp", "ftp_module.rules"), "")
    # 骨架脚本与配置文件（脚本 chmod 755 时用 glob，不存在不报错）
    _write(os.path.join(module_dir, "customize.sh"), "#!/bin/sh\n")
    _write(os.path.join(module_dir, "service.sh"), "#!/bin/sh\n")
    _write(os.path.join(module_dir, "uninstall.sh"), "#!/bin/sh\n")
    _write(os.path.join(module_dir, "sepolicy.rule"), "")

    out_zip = os.path.join(base, "out.zip")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("BASH_ENV", None)
    env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env.update({
        "MODULE_DIR": module_dir, "BUILD_DIR": build_dir,
        "RULES_DIR": rules_dir, "CONF_DIR_SRC": conf_dir,
        "OUT_ZIP": out_zip, "SKIP_SYMBOLS": "1",
        "LANG": "C.UTF-8",
    })
    # -v 999 在非发布模式应被忽略；若误采纳则 version=999 而非当前分支提交数
    r = subprocess.run(["bash", pack, "-v", "999"], cwd=repo_root,
                       capture_output=True, text=True, env=env, timeout=120)
    check("pack 版本号：脚本成功", r.returncode == 0,
          (r.stderr.strip().splitlines() or ["<无 stderr>"])[-1])
    if r.returncode != 0:
        return
    prop = {}
    with open(os.path.join(module_dir, "module.prop"), encoding="utf-8") as fh:
        for line in fh:
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                prop[k] = v
    check("pack 版本号：module.prop version 为十进制整数",
          prop.get("version", "").isdigit(), prop.get("version", "<缺>"))
    check("pack 版本号：version 等于当前分支提交数",
          prop.get("version") == git_count,
          "version=%s, git_count=%s" % (prop.get("version"), git_count))
    check("pack 版本号：versionCode 与 version 同口径",
          prop.get("versionCode") == git_count,
          "versionCode=%s, git_count=%s" % (prop.get("versionCode"), git_count))
    m = re.search(r"^== 版本号:\s*(\S+)", r.stdout, re.M)
    check("pack 版本号：输出打印的也是当前分支提交数",
          bool(m) and m.group(1) == git_count,
          m.group(1) if m else "<未找到版本号行>")
    check("pack 版本号：非发布 -v 被忽略",
          prop.get("version") != "999", prop.get("version", "<缺>"))


def check_script_exec_bits():
    """仓库 .sh 的模式必须是 100755。

    docs/testing.md 与 scripts/acceptance.sh 都是**直接执行**这些脚本
    （`scripts/test-isolated.sh`、`scripts/pack-module.sh` 不带 `bash` 前缀），
    644 只在真跑时以 permission denied 暴露——G6 宿主隔离跑此前就一直是这个状态。
    """
    try:
        r = subprocess.run(["git", "ls-files", "-s", "scripts/"], cwd=ROOT,
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        print("无 git，跳过脚本权限位检查（%s）" % exc, file=sys.stderr)
        return
    if r.returncode != 0:
        print("非 git 工作树，跳过脚本权限位检查", file=sys.stderr)
        return
    bad = []
    for line in r.stdout.splitlines():
        meta, _, path = line.partition("\t")
        fields = meta.split()
        mode = fields[0] if fields else ""
        if path.endswith(".sh") and mode != "100755":
            bad.append("%s(%s)" % (path, mode))
    check("仓库 .sh 模式均为 100755", not bad, "、".join(bad))


def check_module_template():
    """CI 自动预发布用的 module-template/ 必须含 pack 脚本所需的全部路径。

    git 不跟踪空目录：conf/ 与 bin/modules/ftp_module/ 靠 .keep 占位。
    少一个目录，CI 的 cp 就会 "No such file or directory" 而预发布永久失败。
    """
    tpl = os.path.join(ROOT, "module-template")
    required_files = [
        "module.prop", "customize.sh", "service.sh", "uninstall.sh",
        "sepolicy.rule", "META-INF/com/google/android/update-binary",
        "META-INF/com/google/android/updater-script", "bin/list.sh",
    ]
    missing = [p for p in required_files
               if not os.path.isfile(os.path.join(tpl, p))]
    check("module-template 静态文件齐全", not missing, "缺 " + "、".join(missing))
    # zygisk/ 由 pack 脚本 mkdir -p 创建，不要求模板预置
    required_dirs = ["conf", "bin", "bin/modules/ftp_module"]
    missing_dirs = [p for p in required_dirs
                    if not os.path.isdir(os.path.join(tpl, p))]
    check("module-template 必需目录存在（含 .keep 占位）", not missing_dirs,
          "缺 " + "、".join(missing_dirs))


def check_gnu_subproject_header_contract():
    """GNU + 子模块 libfuse 必须让源码改引子模块的 fuse_kernel.h。

    Ubuntu 24.04 的 linux-libc-dev 6.8 没有 FUSE_DEV_IOC_BACKING_OPEN
    等定义；CI 用 -Dlibfuse_source=subproject 构建。若 meson 不定义
    NSP_LIBFUSE_SUBPROJECT，fuse_daemon.c 会走 <linux/fuse.h> 而编译失败。
    两端各断言一处“开关 + 分支”，防止只改一半。
    """
    meson = open(os.path.join(ROOT, "meson.build"), encoding="utf-8").read()
    src = open(os.path.join(ROOT, "src", "daemon", "fuse_daemon.c"),
               encoding="utf-8").read()
    check("meson 在 libfuse 子模块分支定义 NSP_LIBFUSE_SUBPROJECT",
          "'-DNSP_LIBFUSE_SUBPROJECT=1'" in meson)
    check("fuse_daemon 在子模块构建时改引子模块 fuse_kernel.h",
          "defined(NSP_LIBFUSE_SUBPROJECT)" in src and
          "#include <fuse3/fuse_kernel.h>" in src)


def main():
    check_module_template()
    check_gnu_subproject_header_contract()
    check_script_exec_bits()
    with tempfile.TemporaryDirectory(prefix="pack_version_") as tmp:
        check_pack_version(tmp, SCRIPT_ROOT)
    if not os.path.isfile(SCRIPT):
        print("缺少脚本 %s" % SCRIPT, file=sys.stderr)
        return 1
    if not os.path.isfile("/bin/bash"):
        print("缺少 bash，整套跳过", file=sys.stderr)
        return 77

    print("── 被测脚本：%s" % SCRIPT)
    with tempfile.TemporaryDirectory(prefix="build_scripts_") as tmp:
        home, bindir, log, ndk, src = make_fixture(tmp)
        dangerous = [
            ("空输出目录", "", "输出目录不能为空"),
            ("根目录", "/", "不能是根目录"),
            ("HOME 本身", home, "不能是 HOME 本身"),
            ("项目根", SCRIPT_ROOT, "不能是项目根"),
            ("最后一级无前缀", os.path.join(home, "data"), "最后一级须含"),
            ("项目源码树内", os.path.join(SCRIPT_ROOT, "sftp-out"), "项目源码树内"),
        ]
        for name, arg, reason in dangerous:
            if os.path.exists(log):
                os.unlink(log)
            r = run_script(bindir, log, ndk, src, home, arg)
            calls = read_log(log)
            check("%s：退出码非 0" % name, r.returncode != 0,
                  "rc=%d" % r.returncode)
            check("%s：stderr 给出拒绝原因" % name,
                  "拒绝危险的输出目录" in r.stderr and reason in r.stderr,
                  (r.stderr.strip().splitlines() or ["<空>"])[0])
            check("%s：rm 未被调用（拒绝发生在删除之前）" % name,
                  "rm " not in calls, calls.strip()[:200])
            check("%s：cmake 未被调用（拒绝发生在构建之前）" % name,
                  "cmake " not in calls, calls.strip()[:200])

        # 正对照：合法输出目录必须仍能走完全流程
        good = os.path.join(home, ".cache", "fuse-proxy-android", "sftp")
        if os.path.exists(log):
            os.unlink(log)
        r = run_script(bindir, log, ndk, src, home, good)
        calls = read_log(log)
        check("合法输出目录：脚本成功", r.returncode == 0,
              (r.stderr.strip().splitlines() or ["<无 stderr>"])[-1])
        check("合法输出目录：cmake 桩被调用（确实执行了构建流程）",
              "cmake " in calls, calls.strip()[:200])
        check("合法输出目录：rm 桩恰好收到该路径",
              ("rm -rf " + good) in calls, calls.strip()[:300])
        check("合法输出目录：产物落到该目录",
              os.path.isfile(os.path.join(good, "lib", "libssh2.a")) and
              os.path.isfile(os.path.join(good, "include", "libssh2.h")),
              "缺少 include/lib 产物")

    print("\n构建脚本硬化测试 | 通过 %d | 失败 %d" % (PASS, FAIL))
    if ERRORS:
        print("失败详情:")
        for desc, detail in ERRORS[:10]:
            print("  - %s: %s" % (desc, detail))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
