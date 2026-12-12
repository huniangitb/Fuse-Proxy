#!/usr/bin/env python3
"""日志噪声静态契约：热路径日志必须"有预算"，启动期不得刷屏。

背景（本用例守护的一批收敛，全部来自对 sys.log 的二次审计）：
  * src/core/common.c 的级别过滤是 "level < g_min_log_level && level != LOG_DEBUG"
    —— 默认 INFO 级下 **DEBUG 照样落 sys.log**，所以"把 WARN 降成 DEBUG"并不能
    止住刷屏，只能删/合并/走闸门（nsp_log_gate，src/core/nsp_util.c 的唯一限速出口）。
  * 合并挂载的后台重试通道（NSP_READINESS_QUIET）每个挂不上的应用会重试 20 次；
    三个失败出口若按权威尝试 loud，就是每应用 20 组 WARN + error.log（无轮转）。
  * rmdir 对非空目录回 -ENOTEMPTY 是 POSIX 业务答案（vfs_rmdir 故意如此），
    log_fuse_err 的静默集漏掉它 ⇒ 每次"探测空目录"落一条 ERROR。
  * chmod/chown 对结构条目的丢弃、后端落点物化的成功日志都是**结果恒定**的
    逐事件日志：文件管理器遍历目录、批量上传 N 个文件 = N 条。

做法：纯静态读源码（不编译、不挂载、无子进程），先剥注释再匹配，避免注释里的
旧口径造成假红。LOGNOISE_SRC_DIR 可指向另一份源码树（用于确认本用例对旧实现
必红）：指向收敛前的副本时 A/B/C/D/E/F/G 段应有大量失败。
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = Path(os.environ.get("LOGNOISE_SRC_DIR") or ROOT)

FILES = {
    "ns_utils": "src/injector/ns_utils.c",
    "ipc_server": "src/injector/ipc_server.c",
    "injector": "src/injector/injector.c",
    "fuse_daemon": "src/daemon/fuse_daemon.c",
    "fw_ingest": "src/daemon/fw_ingest.c",
    "ns_global_replace": "src/injector/ns_global_replace.c",
    "mount_manager": "src/injector/mount_manager.c",
    "config_parser": "src/config/config_parser.c",
    "fw_acl": "src/daemon/fw_acl.c",
    "common": "src/core/common.c",
}

fails = 0


def check(name, ok, detail=""):
    global fails
    tag = "[PASS]" if ok else "[FAIL]"
    tail = f" — {detail}" if (not ok and detail) else ""
    print(f"  {tag} {name}{tail}")
    if not ok:
        fails += 1


def read_source(key):
    path = SRC_DIR / FILES[key]
    if not path.is_file():
        print(f"缺少源码 {path}", file=sys.stderr)
        sys.exit(1)
    return path.read_text(encoding="utf-8", errors="replace")


def strip_comments(text):
    """去掉 /* */ 与 // 注释：注释里写旧口径不该假红。"""
    out = []
    i = 0
    n = len(text)
    while i < n:
        two = text[i:i + 2]
        if two == "/*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if two == "//":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def func_body(text, signature):
    """从 signature 处切到列 0 的右花括号（C 源码里函数定义的结束）。找不到返回空串。"""
    at = text.find(signature)
    if at < 0:
        return ""
    end = text.find("\n}", at)
    return "" if end < 0 else text[at:end + 2]


def main():
    src = {k: strip_comments(read_source(k)) for k in FILES}

    print("── A. 合并挂载失败按通道分档（ns_utils.c）──")
    ns = src["ns_utils"]
    check("A1 存在 combined_mount_is_quiet 助手（通道判据单一出处）",
          "static bool combined_mount_is_quiet(" in ns,
          "缺少助手定义，通道判据会各写一份")
    body = func_body(ns, "static int ns_wait_ready(")
    after_brace = body.split("{", 1)[-1] if body else ""
    inline_cmp = "readiness_ms < 0 ||" in after_brace or "readiness_ms > 0 &&" in after_brace
    check("A2 ns_wait_ready 复用同一助手（不再内联通道判定）",
          "combined_mount_is_quiet(args)" in after_brace and not inline_cmp,
          "ns_wait_ready 又自己比 readiness_ms（通道判据分叉）")

    combined = func_body(ns, "static int do_combined_mount(")
    # 三条与"通道"有关的失败结论（源预检 / bind / 挂载后校验）：它们的 log_ns_error
    # 必须落在 combined_mount_is_quiet 的 else 分支里——否则后台重试通道每轮都会
    # 写 error.log（每应用最多 20 轮）。其余 log_ns_error（mountinfo 打不开、
    # preserve 恢复失败…）是真实故障，与通道无关，照旧 loud。
    quiet_exits = ["合并挂载放弃: 源", "Combined mount FUSE source failed", "合并挂载校验失败"]
    gated = 0
    missing = []
    for msg in quiet_exits:
        at = combined.find("log_ns_error(")
        hit = -1
        while at >= 0:
            if msg in combined[at:at + 300]:
                hit = at
                break
            at = combined.find("log_ns_error(", at + 1)
        if hit < 0:
            missing.append(msg)
            continue
        window = combined[max(0, hit - 400):hit]
        quiet_ref = ("combined_mount_is_quiet(args)" in window or
                     "combined_mount_fail_is_quiet(args, err)" in window)
        if "} else {" in window and quiet_ref:
            gated += 1
    check("A3 三条与通道相关的失败结论都在 quiet 的 else 分支里",
          gated == len(quiet_exits),
          f"只有 {gated}/{len(quiet_exits)} 条按通道分档，缺: {missing or '无'}")
    check("A4 后台通道用「暂缓」措辞（与权威尝试的「放弃/失败」区分）",
          ns.count("合并挂载暂缓") >= 3,
          f"「合并挂载暂缓」只出现 {ns.count('合并挂载暂缓')} 次，应覆盖源预检/bind/校验三处")
    rb = func_body(ns, "static void ns_rollback_to_family_root(")
    check("A5 回滚成功按通道分档（quiet 只记 DEBUG），回滚失败恒 loud",
          "quiet ? LOG_DEBUG : LOG_WARN" in rb and "回滚未成功" in rb,
          "回滚成功仍恒 WARN，或回滚失败被静默")

    check("A6 bind 失败按 errno 分档：EPERM/EACCES 等非暂态仍 loud",
          "combined_mount_err_is_transient(int err)" in ns and
          "combined_mount_fail_is_quiet(args, err)" in combined and
          "EPERM" not in func_body(ns, "static bool combined_mount_err_is_transient(int err) {"),
          "权限类 errno 被当成暂态折成 DEBUG，真机上取证只剩一条不带 errno 的 WRN")

    print("── B. IPC 层不重复报挂载/还原失败（ipc_server.c）──")
    ipc = src["ipc_server"]
    check("B1 不再有「IPC挂载失败」ERROR（真失败由 mount_manager 带 errno 报）",
          "IPC挂载失败" not in ipc,
          "同一次挂载失败又落一条 ERROR")
    check("B2 「IPC还原失败」不再记 ERROR（唯一 loud 出口在 perform_app_restore）",
          'LOG_ERR("IPC还原失败' not in ipc,
          "一次还原失败被记两条 ERROR")

    print("── C. 全局替换对账与重试挂载（injector.c）──")
    inj = src["injector"]
    check("C1 对账失败经 nsp_log_gate 限速（1s tick × 退避 30s 会永不停止地刷）",
          "nsp_log_gate(&grepl_fail_gate" in inj,
          "对账失败仍逐轮 LOG_ERR")
    rl = func_body(inj, "static bool retry_log_due(int attempts) {")
    check("C2 重试挂载 DEBUG 只在进档时打（档位起点 1/11/16，加最后一次 20）",
          "retry_log_due(e.attempts)" in inj and "attempts == 1" in rl and
          "attempts == 11" in rl and "attempts == 16" in rl and "attempts == 20" in rl,
          "每次尝试都打一条 = 挂不上的应用 20 行，或档位与 retry_queue 的退避不符")
    check("C3 「拉起媒体 FUSE」只在 worker 报一次（tick 侧不再同义重复）",
          "惰性启动媒体 FUSE 实例" not in inj and "拉起专属媒体 FUSE 实例" in inj,
          "同一事实两处 INFO")

    print("── D. 内核普通 errno 与属性丢弃（fuse_daemon.c）──")
    fd = src["fuse_daemon"]
    lfe = func_body(fd, "static void log_fuse_err(")
    check("D1 log_fuse_err 静默集含 ENOTEMPTY（rmdir 非空目录是 POSIX 业务答案）",
          "ENOTEMPTY" in lfe,
          "每次探测空目录落一条 ERROR + fuse_crash.log")
    check("D2 属性丢弃按原因各自折叠（首个 + 每 1024 次）",
          "static bool setattr_drop_due(int why, unsigned long* out_n)" in fd and
          fd.count("setattr_drop_due(DROP_") >= 3 and
          "DROP_STRUCT_CHMOD = 0, DROP_STRUCT_CHOWN = 1, DROP_ACL_CHMOD = 2" in fd,
          "三种原因共用一条序列会互相淹没（高频一类吃掉另两类的首条与 1024 序列）")
    chmod_body = func_body(fd, "static int vfs_chmod(")
    chown_body = func_body(fd, "static int vfs_chown(")
    check("D3 chmod/chown 的结构条目分支不再直接 LOG_WRN",
          "setattr_drop_due(DROP_STRUCT_CHMOD, &n)" in chmod_body and
          "setattr_drop_due(DROP_STRUCT_CHOWN, &n)" in chown_body,
          "仍有无限速的丢弃日志")
    check("D4 我方合成的 rmdir 拒绝不走 log_fuse_err（它的静默集含 ENOTEMPTY）",
          'log_fuse_err("RMDIR_NOT_EMPTY"' not in fd and "rmdir 拒绝" in fd,
          "拒绝删除结构条目变成零记录")

    print("── E. 后端落点物化（fw_ingest.c）──")
    fi = src["fw_ingest"]
    check("E1 成功日志按「首个 + 每 1024 次」折叠（批量上传 = N 条）",
          "static bool ingest_ok_due(" in fi and "if (ingest_ok_due(&ok_n))" in fi,
          "每个后端写文件都打一条 DEBUG")
    fail_body = func_body(fi, "static void ingest_fail_log(int kind, const char* real, const char* op, int rc) {")
    check("E2 物化失败按后端 5 分钟一条（同因折叠并计数）",
          "nsp_log_gate(&g_ingest_fail_gate[kind]" in fail_body and
          "ingest_fail_log(INGEST_FAIL_WRITE" in fi and
          "ingest_fail_log(INGEST_FAIL_RENAME" in fi,
          "物化失败/改名失败仍逐文件 WRN")
    check("E3 闸门在 FUSE 多 worker 下加锁（nsp_log_gate 非线程安全）",
          "pthread_mutex_lock(&g_ingest_fail_mu)" in fail_body and
          "pthread_mutex_unlock(&g_ingest_fail_mu)" in fail_body,
          "并发下 last 被回退（限频失效）且 suppressed 丢更新（折叠条数少报）")
    # 闸门按「操作 × errno 类别」二维分槽：旧实现只按操作分槽，先到的哪一类
    # （例如本地 ENOSPC）就把 5 分钟静默窗口盖在其它类（后端 ENOTCONN）上，
    # 两类故障互相吞日志，另一端在现场什么都不留。
    check("E4 闸门按「操作 × errno 类别」分槽（同类折叠、跨类不互吞）",
          "static NspLogGate g_ingest_fail_gate[INGEST_FAIL_N][INGEST_ERR_CLASS_N];" in fi and
          "nsp_log_gate(&g_ingest_fail_gate[kind][cls]" in fail_body and
          "const int cls = ingest_err_class(rc);" in fail_body,
          "仍是一维闸门（不同 errno 的故障互相吞日志）")
    cls_body = func_body(fi, "static int ingest_err_class(int rc) {")
    check("E5 errno 分类覆盖空间/权限/后端三族",
          "case ENOSPC:" in cls_body and "case EDQUOT:" in cls_body and
          "case EFBIG:" in cls_body and "return INGEST_ERR_SPACE;" in cls_body and
          "case EACCES:" in cls_body and "case EPERM:" in cls_body and
          "case EROFS:" in cls_body and "return INGEST_ERR_ACCESS;" in cls_body and
          "case ENOTCONN:" in cls_body and "return INGEST_ERR_BACKEND;" in cls_body,
          "分类缺一类（该族故障会并进别的槽）")
    check("E6 未分类 errno 落到独占槽（不并进上面三族）",
          "default:" in cls_body and "return INGEST_ERR_OTHER;" in cls_body,
          "未知 errno 被并进已分类槽位，会顶掉那一族的窗口")
    check("E7 日志正文标出错误类别（折叠计数按类可读）",
          "g_ingest_fail_class[cls]" in fail_body,
          "折叠计数看不出属于哪一类故障")
    check("E8 分类前挡住 INT_MIN（取反是 signed 溢出，后端可把它当码透传）",
          "(rc == INT_MIN) ? INT_MAX" in cls_body,
          "后端返回 INT_MIN 时 -rc 是未定义行为，分类结果不可预期")

    print("── F. 对端可控输入与每进程恒定的日志（ipc_server.c）──")
    check("F1 非法 pid 拒绝经闸门（内容由对端决定）",
          "nsp_log_gate(&bad_request_gate" in ipc and "拒绝非法 pid" in ipc,
          "任意应用可刷满日志")
    check("F2 非法 uid 拒绝经同一闸门",
          "拒绝非法 uid" in ipc and ipc.count("nsp_log_gate(&bad_request_gate") >= 4,
          "非法 uid 仍逐条 WRN")
    check("F3 SCHED_FIFO 降级每进程只报首次",
          "atomic_exchange_explicit(&sched_degraded_logged" in ipc,
          "每个应用冷启动都打一条内容恒定的 DEBUG")

    print("── G. 还原失败的唯一 loud 出口 ──")
    check("G1 ns_global_replace.c 不再记「应用还原失败」ERROR（改 DEBUG 留根因）",
          'LOG_ERR("应用还原失败' not in src["ns_global_replace"],
          "一次失败三条 ERROR")
    check("G2 perform_app_restore 仍是唯一 loud 出口（带包名）",
          'LOG_ERR("非目标应用还原失败' in src["mount_manager"],
          "把唯一带包名的失败日志也删了")

    print("── H. 启动期日志（config_parser.c）──")
    check("H1 活跃用户 pm 探测不再逐条 DEBUG（默认 INFO 下 DEBUG 照样落盘）",
          "活跃用户 pm 探测: %s" not in src["config_parser"],
          "启动期每条跳过都写一行 sys.log")

    print("── I. 启动期体检的逐目录告警（fw_acl.c）──")
    fa = src["fw_acl"]
    check("I1 用户目录异常告警有折叠上限常量",
          "#define FW_ACL_TOPLEVEL_WRN_DETAIL_MAX " in fa,
          "没有上限：真机异常目录一多就是成篇 WRN")
    check("I2 用户目录判据不按 2770 硬比，只看属主 rwx 与 other 写位",
          "(cur & 0700) != 0700 || (cur & 0002) != 0" in fa,
          "真机实测 0700/2700/0770/2770 都合法，按 2770 硬比一次启动刷 27 条 WRN；"
          "other 只读（0755/2775）也不该报，文件自身权限仍管得住内容")
    acl_body = func_body(fa, "void fw_acl_repair_storage_toplevel(")
    check("I3 逐条 WRN 真的受上限约束（计数器在判据里自增）",
          "++nondefault_offenders <= FW_ACL_TOPLEVEL_WRN_DETAIL_MAX" in acl_body,
          "常量定了却没拿来限流，折叠形同虚设")
    check("I4 超出上限有一条汇总计数行（异常个数仍可得知）",
          "另有 %u 个用户顶层目录权限异常" in acl_body,
          "折叠后没有任何汇总，谁也说不清还有几个不合规")
    check("I5 折叠只动输出：用户目录仍只告警、不 chmod",
          acl_body.count("chmod(cpath") == 1,
          "把「不自动修正」改成修正了（用户自建目录的权限不归 daemon 管）")

    print("── J. 落位属性重挂（common.c）：每次 rename 进共享存储都会走到 ──")
    cm = src["common"]
    check("J1 「落位条目重挂属性」不再用 LOG（INFO）",
          'LOG("落位条目重挂属性' not in cm,
          "每次保存/搬移文件都刷一行 INFO（真机样本 mode=0660 -> 0660，零信息量）")
    check("J2 只在真改了属主或 mode 时才留痕",
          "if (owner_changed || final_mode != want)" in cm,
          "属性本来就对的绝大多数落位也照打一行")
    check("J3 用 LOG_DBG_PERF 而不是 LOG_DBG（后者不受级别过滤，恒落盘）",
          'LOG_DBG_PERF("落位条目重挂属性' in cm,
          "LOG_DBG 在 log_internal 里 level != LOG_DEBUG 恒放行，生产照样落盘")

    if fails:
        print(f"\n结果: {fails} 项失败", file=sys.stderr)
        return 1
    print("\n结果: 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
