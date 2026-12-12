#!/usr/bin/env python3
"""存储就绪门判定表 + 接线契约（L0，纯 cc 直编 + 静态读源码）
================================================================

injector 在开机早期就会接管应用存储视图，而 /data 的解密与挂载属于 vold 的另一条
时间线。两条线错开时，替上去的视图背后是打不开的树——应用看到「存储里什么都没有」，
而且没有任何报错让它自己重试。判据一旦错锁（把「读不到」当成「未就绪」），代价是
injector 永久不挂载，比空视图更糟。所以这套判定既要有判别性，也要有「未知不当锁」
的明确语义。

本套件两段：

  A 判定表：cc 直编 src/injector/data_gate.c + tests/fixtures/data_gate_driver.c，
    逐条断言 (boot,vold,ce,root) → (ready, why)。再用旧语义副本
    （tests/fixtures/data_gate_legacy.c，恒判就绪）跑同一批用例，要求**判不就绪的行
    一律与旧实现不同**——否则这些用例证明不了任何回归。
    环境变量 DATA_GATE_SRC 可换成任意旧源码副本复验。

  B 接线契约：静态读 injector.c / mount_manager.c，锁住四处门的位置关系
    （门在重试取条目之前、在替换/还原之前、异步与同步挂载两个入口都在）。

退出码遵循 tests/run.py 约定：0 通过、1 失败。无环境依赖，不会 gap。
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
DRIVER = ROOT / "tests" / "fixtures" / "data_gate_driver.c"
LEGACY = ROOT / "tests" / "fixtures" / "data_gate_legacy.c"
GATE_SRC = Path(os.environ.get("DATA_GATE_SRC") or (ROOT / "src" / "injector" / "data_gate.c"))

# spec = boot_completed,post_fs_data_done,ce_unlocked,storage_root_readable（1/0/-1）
# 期望 = (ready, why)。why 见 include/data_gate.h 的 NspDataWhy。
OK, BOOT, VOLD, CE, ROOT_WHY = 0, 1, 2, 3, 4
CASES = [
    ("1,1,1,1", 1, OK),
    ("1,1,1,-1", 1, OK),    # 根目录读不到 ≠ 未就绪
    ("-1,-1,-1,-1", 1, OK),  # 全部读不到：未知不当锁（GNU 侧与属性名不匹配的 ROM 走这条）
    ("-1,1,1,1", 1, OK),    # 单维读不到不拖累其它维
    ("1,0,1,1", 0, VOLD),   # /data 还没挂上
    ("1,1,0,1", 0, CE),     # 该用户 CE 没解锁
    ("0,1,1,1", 0, BOOT),   # 系统还没走完启动
    ("1,1,1,0", 0, ROOT_WHY),  # 存储根打不开：视图后端不可读
    # 优先级：vold 先于 CE / BOOT / ROOT，CE 先于 BOOT / ROOT
    ("0,0,0,0", 0, VOLD),
    ("1,0,0,0", 0, VOLD),
    ("0,1,0,0", 0, CE),
    ("1,1,0,0", 0, CE),
    ("0,1,1,1", 0, BOOT),
]
# 判别性：期望「不就绪」的行必须在旧实现上给出不同答案。
DISCRIMINATING = [c for c in CASES if c[1] == 0]

SLEEP_CALLS = ("sleep(", "usleep(", "nanosleep(", "clock_nanosleep(", "poll(", "select(")


def check(name, ok, detail=""):
    print("case=%s ok=%d detail=%s" % (name, 1 if ok else 0, detail))
    return 0 if ok else 1


def run_gate(gate_src):
    """编译一份判定实现，跑全部 spec，返回 {spec: (ready, why, name)}。"""
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        print("case=cc_available ok=0 detail=没有 cc", file=sys.stderr)
        return None
    exe = os.path.join(tempfile.mkdtemp(prefix="nsp-data-gate-"), "gate")
    cmd = [cc, "-std=c23", "-O1", "-g", "-D_GNU_SOURCE", "-I", str(ROOT / "include"),
           str(DRIVER), str(gate_src), "-o", exe]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print("case=compile ok=0 detail=%s" % gate_src, file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return None
    specs = [c[0] for c in CASES]
    proc = subprocess.run([exe] + specs, capture_output=True, text=True)
    if proc.returncode != 0:
        print("case=driver ok=0 detail=rc=%d" % proc.returncode, file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return None
    out = {}
    for line in proc.stdout.splitlines():
        m = re.match(r"^(\S+) => (\d+),(-?\d+),(.+)$", line.strip())
        if m:
            out[m.group(1)] = (int(m.group(2)), int(m.group(3)), m.group(4))
    return out


def section_a():
    fails = 0
    got = run_gate(GATE_SRC)
    if got is None:
        return check("A_gate_compiles", False, str(GATE_SRC))

    for spec, want_ready, want_why in CASES:
        cur = got.get(spec)
        ok = cur is not None and cur[0] == want_ready and cur[1] == want_why
        fails += check("A_%s" % spec, ok, "want=%d,%d got=%s" % (want_ready, want_why, cur))

    # 名字表：四个非就绪理由 + 就绪，互不相同（日志靠它区分现场）
    names = {}
    for spec, _, why in CASES:
        cur = got.get(spec)
        if cur:
            names.setdefault(why, cur[2])
    fails += check("A_reason_names_distinct", len(set(names.values())) == len(names),
                   str(names))

    # 判别性：旧语义副本（恒就绪）必须与期望的就绪判定不同
    old = run_gate(LEGACY)
    if old is None:
        return fails + check("A_legacy_compiles", False, str(LEGACY))
    differ = 0
    for spec, want_ready, want_why in DISCRIMINATING:
        cur = old.get(spec)
        if cur is not None and not (cur[0] == want_ready and cur[1] == want_why):
            differ += 1
    fails += check("A_discriminating", differ == len(DISCRIMINATING),
                   "%d/%d 行与旧实现不同" % (differ, len(DISCRIMINATING)))

    # 就绪行在旧实现上也应判就绪：说明差异只来自新判据，不是把整表翻过来
    same_ready = all(old.get(spec, (9, 9, ""))[0] == 1 for spec, r, _ in CASES if r == 1)
    fails += check("A_ready_rows_agree_with_old", same_ready, "旧实现恒就绪，就绪行应一致")
    return fails


# 判别性复验用：DATA_GATE_INJECTOR_SRC 指向旧 injector.c 副本（git show <旧提交>:…），
# 接线契约必须在那份源码上失败，否则断言证明不了任何回归。
INJECTOR_SRC = Path(os.environ.get("DATA_GATE_INJECTOR_SRC") or
                    (ROOT / "src" / "injector" / "injector.c"))


def read_src(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def body_of(text, signature):
    """取函数体：从签名起按花括号配平，配平回零处结束（注释里的花括号会干扰，
    但本项目注释里不写裸花括号；真要写错会表现为断言失败而不是假通过）。"""
    # 同一签名可能出现两次：前向声明（先遇到 ';'）与定义（先遇到 '{'）。只取定义。
    # 参数表可能换行（mount_manager 的 perform_app_mount 就是），所以只看先遇到哪个。
    start = -1
    open_at = -1
    idx = 0
    while True:
        start = text.find(signature, idx)
        if start < 0:
            return ""
        brace = text.find("{", start)
        semi = text.find(";", start)
        if brace >= 0 and (semi < 0 or brace < semi):
            open_at = brace
            break
        idx = start + len(signature)
    depth = 0
    for i in range(open_at, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return text[start:]


def brace_block(text, open_at):
    """从 open_at 处的 '{' 起按花括号配平取块（含两端花括号）。"""
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_at:i + 1]
    return ""


def section_b():
    fails = 0
    injector = INJECTOR_SRC.read_text(encoding="utf-8")
    mount_mgr = read_src("src/injector/mount_manager.c")
    gate_c = GATE_SRC.read_text(encoding="utf-8")  # DATA_GATE_SRC 可换成旧副本复验
    gate_h = read_src("include/data_gate.h")

    grepl = body_of(injector, "static void maybe_reconcile_global_replace(void)")
    fails += check("B1_grepl_gate_before_replace",
                   grepl.find("data_gate_check()") >= 0 and
                   grepl.find("data_gate_check()") < grepl.find("ns_global_replace_system("),
                   "门在替换之前")
    fails += check("B2_grepl_gate_before_restore",
                   grepl.find("data_gate_check()") < grepl.find("ns_global_restore_system("),
                   "门在还原之前")
    fails += check("B3_grepl_gate_keeps_clock",
                   "GREPL_NOT_READY_SEC" in grepl[grepl.find("data_gate_check()"):],
                   "未就绪时按秒级倒计时复探，不用 sleep")

    retry = body_of(injector, "static void retry_pending_mounts(void)")
    fails += check("B4_retry_gate_before_dequeue",
                   retry.find("data_gate_check()") >= 0 and
                   retry.find("data_gate_check()") < retry.find("nsp_retry_next("),
                   "门在取条目之前：门外空转不能烧掉重试预算")

    async_body = body_of(mount_mgr, "int perform_app_mount(const char* pkg, int pid, uid_t uid")
    sync_body = body_of(mount_mgr, "int perform_app_mount_sync(const char* pkg, int pid, uid_t uid")
    fails += check("B5_async_mount_defers_to_queue",
                   "nsp_data_gate_ready(" in async_body and
                   "schedule_retry_mount(pkg, pid)" in async_body,
                   "异步入口未就绪时入重试队列")
    fails += check("B6_sync_mount_returns_deferred",
                   "nsp_data_gate_ready(" in sync_body and
                   "return NSP_MOUNT_DEFERRED;" in sync_body,
                   "同步入口未就绪时按 DEFERRED 交回调用方")
    fails += check("B7_mount_gate_per_user",
                   "NSP_PER_USER_UID_STRIDE" in async_body and
                   "NSP_PER_USER_UID_STRIDE" in sync_body,
                   "按 uid 取 user_id 判该用户的 CE/存储根")

    fails += check("B8_no_blocking_wait",
                   not any(call in gate_c for call in SLEEP_CALLS),
                   "判定里不许 sleep/poll 阻塞主循环")
    fails += check("B9_props_probed",
                   all(p in gate_c for p in ("sys.boot_completed", "vold.post_fs_data_done",
                                             "ce_available")),
                   "三个属性名")
    fails += check("B10_storage_root_probed",
                   "opendir(" in gate_c and "NSP_STORAGE_BASE" in gate_c,
                   "存储根可读性来自 opendir，不猜")
    fails += check("B11_android_only_probe",
                   "#ifdef TARGET_ANDROID" in gate_c and "(void)user_id;" in gate_c,
                   "非 Android 平台不探测（事实全未知→恒就绪）")
    fails += check("B12_unknown_is_third_state",
                   "NSP_DATA_FACT_UNKNOWN" in gate_h and "-1" in gate_h,
                   "三态事实，未知不判未就绪")
    fails += check("B13_first_verdict_logged",
                   "g_data_gate_logged_once" in injector,
                   "第一次判定留一行，现场能区分门没接上/门当场放行")

    # B14/B15：门关着时的空转回归。门外不取条目是对的（不烧重试预算），但队首
    # 条目在门关期间恒为「已到期」——nsp_retry_next_due_ms 给 0，arm_due_timer
    # 一旦把 defer 当成"另一个更早的 deadline"取 min，定时器就被臂成 1ms：
    # 主循环 1kHz 空转（每次唤醒还带 3 次属性读 + 一次 opendir），锁屏
    # direct-boot 期间门不开就是无限空转。两处缺一不可。
    m = re.search(r"if\s*\(!data_gate_check\(\)\)\s*\{", retry)
    gate_block = brace_block(retry, m.end() - 1) if m else ""
    fails += check("B14_gate_closed_defers_timer",
                   "g_retry_defer_ms" in gate_block and "arm_due_timer()" in gate_block,
                   "门外早退必须设 defer 并重臂定时器（旧写法直接 return）")
    arm = body_of(injector, "static void arm_due_timer(void)")
    fails += check("B15_defer_is_floor_not_min",
                   "dw > retry_wait" in arm and "dw < wait" not in arm,
                   "defer 必须把重试唤醒推到到期，而不是取 min（旧写法 = 1ms 空转）")

    # B16：存储根 opendir 失败的 errno 分流。旧实现把任何失败都判成「未就绪」，
    # 于是 injector 自身上下文被 SELinux 拒绝读 /data/media/<uid>（EACCES）时这道门
    # 永久关死：不挂载任何应用、现场只有一行 DEBUG。ENOENT/ENOTDIR 才是「还没建」，
    # 其它 errno 与属性读取同一口径按未知处理（未知不判未就绪，见 data_gate.h）。
    # B17/B18：defer 的两处唤醒细节。defer 是个"推迟到某时刻再跑"的闸，谁设它谁
    # 负责臂定时器——但本轮可能是被入队 eventfd / reload 窗口提前唤醒的，一次性
    # 定时器已烧掉，早退不重臂就没人按 defer 再叫醒一次（首轮快档重试要等到下一个
    # 1s tick）。反过来，队列空时设 defer 没有意义：arm_due_timer 空队列本来就把
    # 定时器解除，而留下的过期 defer 会把门开后入队的第一轮重试再拖 100ms。
    defer_block = brace_block(retry, retry.find("if (g_retry_defer_ms > 0)") + len("if (g_retry_defer_ms > 0)")) \
        if "if (g_retry_defer_ms > 0)" in retry else ""
    fails += check("B17_defer_early_return_rearms",
                   "arm_due_timer()" in defer_block,
                   "defer 未到期早退必须重臂定时器（旧写法直接 return，快档被拖到 1s tick）")
    fails += check("B18_gate_defer_needs_pending",
                   "nsp_retry_next_due_ms(" in gate_block,
                   "门外设 defer 前必须确认队列非空（否则留下过期 defer 拖慢门开后的首轮重试）")

    root_probe = gate_c[gate_c.find("static int storage_root_state"):]
    root_probe = root_probe[:root_probe.find("\n}")] if root_probe else ""
    fails += check("B16_root_probe_errno_split",
                   "errno == ENOENT" in root_probe and "errno == ENOTDIR" in root_probe and
                   "NSP_DATA_FACT_UNKNOWN" in root_probe,
                   "只有 ENOENT/ENOTDIR 算未建；EACCES 等按未知（否则门永久关死）")
    return fails


def main():
    fails = section_a() + section_b()
    print("===== total_failures=%d =====" % fails)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
