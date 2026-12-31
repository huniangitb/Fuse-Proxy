#!/system/bin/sh
# 模块配置下发：真机最小验证（L4）
# ============================================================
# 验证目标（模块配置由框架读取并按 owner 下发）：
#   1. 框架读 <modules_dir>/<模块名>/<模块名>.conf 并把内容下发给模块——
#      模块据此注册后端前缀，FUSE 层可见行为随之改变；
#   2. 模块**不再自读**配置：旧路径 <rules 目录>/ftp.conf 完全不生效；
#   3. 模块**不再自跑 inotify**：改模块配置仍能热重载（靠框架侧 watch）。
#
# 判别信号（无需网络、无需 vsftpd）：
#   规则 `FTP /云盘 云盘` 只声明「该前缀属于 FTP」，真正分派还要
#   `module_backend_lookup` 命中（fuse_daemon.c: `rr.is_ftp && lookup()==0`）。
#   故：
#     - 后端未注册 → 回落本地 backing → 探针文件**读得到**（LOCAL_OK）；
#     - 后端已注册 → 分派给 FTP → 连 127.0.0.1:1 被拒 → **EIO**。
#   两者一读一错，肉眼可分，且不依赖任何外部服务。
#
# 四个阶段（A→D）：
#   A 无任何模块配置          → LOCAL_OK（无后端，回落本地）
#   B 写 <modules>/ftp_module/ftp_module.conf → EIO（框架读到并下发）
#   C 删掉该文件              → LOCAL_OK（框架热重载、模块清空后端）
#   D 只写旧路径 <rules>/ftp.conf             → LOCAL_OK（模块不再自读，旧路径无效）
#   B 证「框架读新路径」，C 证「框架侧 inotify」，D 证「模块不再自读」。
#
# 隔离：一切落在 $SAFE_ROOT（/data/local/tmp/nsp_safe）scratch，生产 backing/
#   路径永不进测试挂载；探针一律 `su shell` 降权执行；退出前卸挂载并清理。
#   ⚠ 日志通道是**抽象 UDS**（nsp_log_socket），scratch daemon 的日志会投给
#     正在运行的生产 log_monitor（与既有 B1 取证脚本同一处境，非用户数据）。
#
# 运行（设备 root；只推本脚本，守卫写在脚本自己身上）：
#   adb push build_android/fuse_daemon  /data/local/tmp/nsp_safe/bin/fuse_daemon
#   adb push build_android/ftp_module.so /data/local/tmp/nsp_safe/bin/ftp_module.so
#   adb push scripts/verify-module-config.sh /data/local/tmp/
#   adb shell su -c 'sh /data/local/tmp/verify-module-config.sh'
# ============================================================
set -u

# ── 设备侧约束（本脚本自带，运行时不 source 任何外部文件） ──────────────
# scratch 只在 $SAFE_ROOT 下，生产路径只读，root 只建/卸挂载，测试 I/O 一律
# `su shell`。下列检查挡的是手误（变量展开成空、路径写错），蓄意绕过由评审把关。
# 这一段在 bpf-bench.sh / verify-backing-monitor.sh / verify-module-config.sh 三处
# 逐字一致（设备脚本是单文件 push 的，不能共享库）：改一处必须同步改三处。
SAFE_ROOT=/data/local/tmp/nsp_safe
PROD_PATHS="/data/media /storage /mnt /data/user /data/data /data/app /data/adb /system /vendor /apex /data_mirror /dev /proc /sys"

die() { echo "FATAL: $*" >&2; exit 1; }
log() { echo "$*"; }

# 提权留痕：root 操作的唯一语义入口（建/卸挂载、起停 scratch daemon）
need_root() { # $1=原因（必填）
    [ -n "${1:-}" ] || die "need_root 缺少原因说明"
    [ "$(id -u)" = 0 ] || die "需要 root 才能：$1"
    log "root 提权：$1"
}

# scratch 根必须存在：下面的物理落点解析要它存在，删除/卸载的目标都在它下面
ensure_scratch() {
    [ -d "$SAFE_ROOT" ] || mkdir -p "$SAFE_ROOT" || die "建 scratch 根失败：$SAFE_ROOT"
}

# 生产路径前缀判定（字面）：空串、`/`、带 `..` 或命中 PROD_PATHS 都算生产
_prod_prefix() { # $1=路径
    [ "$1" = / ] && return 0
    for _r in $PROD_PATHS; do
        [ "$1" = "$_r" ] && return 0
        case "$1" in "$_r"/*) return 0 ;; esac
    done
    return 1
}

# 生产路径判定：字面命中即算；路径存在时再解析物理落点，软链指向生产路径同样算。
# 二进制检查（`is_prod "$BIN"`）不经过 scratch_only，物理落点必须在这里兜住，
# 否则 nsp_safe/bin/fuse_daemon 做成指向模块目录的软链就能绕过 USE_PROD_BIN 开关。
is_prod() {
    _p=${1:-}
    [ -n "$_p" ] || return 0
    case "$_p" in *..*) return 0 ;; esac
    _prod_prefix "$_p" && return 0
    # 不先判 `-e`/`-L`：末段不存在、祖先却是软链时两者都为假，跳过解析就漏了；
    # `readlink -f` 本来就只要求除末段以外存在，解析不出来就当没有物理落点。
    _q=$(readlink -f "$_p" 2>/dev/null) || _q=""
    [ -n "$_q" ] && [ "$_q" != "$_p" ] && _prod_prefix "$_q" && return 0
    return 1
}

# /proc/mounts 里该路径的条目数（以路径为单位精确到 / 边界）。读失败由 awk 非零
# 退出传出去，调用方必须 die——把「读不到挂载表」当成「没有挂载」就是事故入口。
# 路径经 ENVIRON 传入而不是 awk -v：-v 会把自己那层反斜杠转义再解释一遍，改掉路径。
_mounts_hit() { # $1=已规范化的路径
    p="$1" awk 'index($2, ENVIRON["p"]) == 1 && ($2 == ENVIRON["p"] || substr($2, length(ENVIRON["p"]) + 1, 1) == "/") { c++ } END { print c + 0 }' /proc/mounts
}

# 只碰 scratch：字面落在 $SAFE_ROOT 之下，且物理落点也在其中（软链接祖先可以指到
# 生产路径，字面检查挡不住）；解析不了就拒。$SAFE_TARGET 是交给 rm 的操作数本身，
# $SAFE_PATH 是它的物理落点——挂载表只认后者，删除只动前者（最终分量是软链接时删链，
# 不删它指向的本体）。
scratch_only() { # $1=路径 $2=用途
    _np=${1:-}
    # 空串、根、结尾斜杠、`..`、空白/控制字符/反斜杠一律拒：`$SAFE_ROOT/` 会以空后缀
    # 通过前缀检查、把整个 scratch 根当目标；`/proc/mounts` 把空白写成 \040/\011/\012、
    # 反斜杠写成 \134，带这些字符的路径没法用字面比较核对挂载。scratch 路径由脚本自己
    # 创建，不含它们，直接拒比解码转义更难出错。
    [ -n "$_np" ] || die "拒绝空路径（用途：${2:-未知}）"
    case "$_np" in
        /) die "拒绝根路径（用途：${2:-未知}）" ;;
        */) die "拒绝以 / 结尾的路径：$_np（用途：${2:-未知}）" ;;
        *..*) die "拒绝含 .. 的路径：$_np（用途：${2:-未知}）" ;;
        *[[:space:]]*|*[[:cntrl:]]*|*\\*) die "拒绝含空白/控制字符/反斜杠的路径：$_np（用途：${2:-未知}）" ;;
    esac
    case "$_np" in
        "$SAFE_ROOT"/*) ;;
        *) die "拒绝操作非 scratch 路径：$_np（用途：${2:-未知}）" ;;
    esac
    command -v readlink >/dev/null 2>&1 || die "缺 readlink，无法确认落点：$_np"
    # 末尾接哨兵再切掉，再手工去掉 readlink 自带的那一个换行：命令替换本来会吃掉所有尾随
    # 换行，落点名以换行结尾时物理路径会被截短、在下面的字符检查里看起来干净。
    # 去掉一个换行后，名字里还留着换行的落点由下面的控制字符检查拒掉。
    # 哨兵同时带上 readlink 的退出码：`; printf` 会把它的状态盖成 printf 的 0，只看输出
    # 分不清「解析成功」与「解析失败却吐出半截路径」。只有哨兵是 x0 才认这个落点。
    _o=$(readlink -f "$_np" 2>/dev/null; printf 'x%s' "$?")
    case "$_o" in *x0) _pq=${_o%x0} ;; *) _pq="" ;; esac
    _nl=$(printf '\nx')
    _nl=${_nl%x}
    _pq=${_pq%"$_nl"}
    [ -n "$_pq" ] || die "无法解析落点（readlink 失败或无输出）：$_np"
    # 物理落点同样要拒空白/控制字符/反斜杠：挂载表按字面比较，带这些字符的路径核不上，
    # 删除就会走进活挂载（字面操作数干净、链接目标带空格时正是这条）
    case "$_pq" in
        *[[:space:]]*|*[[:cntrl:]]*|*\\*) die "落点含空白/控制字符/反斜杠：$_np -> $_pq（用途：${2:-未知}）" ;;
    esac
    case "$_pq" in
        "$SAFE_ROOT"/*) ;;
        *) die "拒绝操作指到 scratch 之外的路径：$_np -> $_pq（用途：${2:-未知}）" ;;
    esac
    SAFE_TARGET=$_np
    SAFE_PATH=$_pq
}

# 删除只限 scratch，且不许跨过活挂载：rm -rf 走进活 FUSE 镜像就会删掉真实 backing
safe_rm() { # $1=路径
    [ "$#" = 1 ] || die "safe_rm 只接受一个路径（收到 $# 个）"
    scratch_only "$1" safe_rm
    _c=$(_mounts_hit "$SAFE_PATH") || die "读不到 /proc/mounts，拒绝删除：$SAFE_PATH"
    [ "$_c" = 0 ] || die "拒绝删除：$SAFE_PATH 是挂载点或有 $_c 条下级挂载（先卸载）"
    rm -rf -- "$SAFE_TARGET" || die "删除失败：$SAFE_TARGET"
    log "已删除：$SAFE_TARGET"
}

# 卸载只限 scratch，循环到挂载表里该路径的条目全部消失。umount 的报错一律打出来、
# 绝不当成功：事故就是「变量变空 + 错误被 2>/dev/null 吞掉」，随后的 rm -rf 走了
# 活挂载。目录还能列出不代表没挂载，所以只认挂载表。
safe_umount() { # $1=挂载点
    [ "$#" = 1 ] || die "safe_umount 只接受一个路径（收到 $# 个）"
    scratch_only "$1" safe_umount
    # 卸载针对物理落点：软链接本身不是挂载点，挂载表里也只有物理路径
    _mnt=$SAFE_PATH
    need_root "卸载 $_mnt"
    _n=0
    while :; do
        _c=$(_mounts_hit "$_mnt") || die "读不到 /proc/mounts：$_mnt"
        [ "$_c" = 0 ] && { log "$_mnt 已无挂载记录"; return 0; }
        _n=$((_n + 1))
        [ "$_n" -gt 10 ] && die "卸了 $_n 次挂载记录仍在（$_c 条）：$_mnt，禁止继续"
        if _err=$(umount "$_mnt" 2>&1); then
            log "卸载 $_mnt（第 $_n 次，剩 $_c 条）"
        else
            log "umount 第 $_n 次失败（剩 $_c 条）：$_err"
        fi
        sleep 0.2
    done
}

assert_mounted() { # $1=路径
    _c=$(_mounts_hit "$1") || die "读不到 /proc/mounts：$1"
    [ "$_c" -gt 0 ] || die "挂载失败（/proc/mounts 无记录）：$1"
}

# 降级断言：su shell 必须落到 uid=gid=groups=2000 且 CapEff 全零（内核强制，非约定）。
# 每个脚本在进入第一个 shell 身份测试段前调一次，不满足直接退出。
assert_downgraded() {
    _row=$(su shell -c 'id -u; id -g; id -G; grep "^CapEff:" /proc/self/status') || die "su shell 执行失败"
    set -- $_row
    [ "$#" = 5 ] || die "su shell 输出异常（期望 uid/gid/groups/CapEff 五行）：$*"
    [ "$1" = 2000 ] && [ "$2" = 2000 ] && [ "$3" = 2000 ] || die "未降级：uid=$1 gid=$2 groups=$3"
    [ "$4" = "CapEff:" ] && [ "$5" = 0000000000000000 ] || die "未降级：CapEff=$5"
    log "降级确认：uid=gid=groups=2000，CapEff=0"
}

# PID 文件只接受十进制且 >1：trap 里 `kill -9 "$(cat f)"` 拿到 -1 会波及整机
_checked_pid() { # $1=pid 文件；回显 pid
    _v=$(cat "$1" 2>/dev/null) || return 1
    case "$_v" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_v" -gt 1 ] || return 1
    printf '%s\n' "$_v"
}


BIN=${FUSE_DAEMON_BIN:-$SAFE_ROOT/bin/fuse_daemon}
MOD=${FTP_MODULE_BIN:-$SAFE_ROOT/bin/ftp_module.so}
CFG=$SAFE_ROOT/cfg
MODDIR=$CFG/modules
RULES=$CFG/injector.conf
MODCONF=$MODDIR/ftp_module/ftp_module.conf
LEGACY=$CFG/ftp.conf
MNT=$SAFE_ROOT/mnt
ROOTDIR=$SAFE_ROOT/root
DLOG=$SAFE_ROOT/daemon.log
PIDF=$SAFE_ROOT/daemon.pid
SERVER=云盘
PROBE=$MNT/0/$SERVER/probe.txt
FAILS=0

for p in "$BIN" "$MOD"; do
    is_prod "$p" && die "拒绝：scratch 二进制不得位于生产路径 $p"
done
[ -x "$BIN" ] || die "缺少可执行 daemon：$BIN（先 push build_android/fuse_daemon）"
[ -f "$MOD" ] || die "缺少模块：$MOD（先 push build_android/ftp_module.so）"

ok()   { log "  ✅ $*"; }
bad()  { log "  ❌ $*"; FAILS=$((FAILS + 1)); }

# 探针：以 shell（uid 2000）读本地 backing 里的探针文件，按结果分类
#   LOCAL_OK / BACKEND_EIO / ENOENT / UNKNOWN
probe() {
    out=$(su shell -c "cat '$PROBE' 2>&1" 2>&1)
    # 诊断走 stderr：probe 本身经 $() 取值，stdout 只允许放分类结果
    log "    原始输出：$out" >&2
    case "$out" in
        *nsp-modcfg-probe*) echo LOCAL_OK ;;
        # toybox 打印 "I/O error"，glibc 打印 "Input/output error"——两种都认
        *"I/O error"*|*"Input/output error"*) echo BACKEND_EIO ;;
        *"No such file"*) echo ENOENT ;;
        *) echo "UNKNOWN($out)" ;;
    esac
}

expect() { # $1=阶段 $2=期望 $3=实测
    if [ "$2" = "$3" ]; then ok "$1：$3（期望 $2）"; else bad "$1：实测 $3，期望 $2"; fi
}

snapshot() { # 生产侧不变量快照（前后比对用）
    echo "--- mounts ---"; grep -E 'fuse_daemon' /proc/mounts
    echo "--- procs ---"; ps -A 2>/dev/null | grep -E 'fuse_daemon|injector|rule_server|log_monitor' | awk '{print $1, $NF}'
    echo "--- prod cfg ---"; ls -l /data/Namespace-Proxy/ftp.conf /data/Namespace-Proxy/modules/ftp_module/ 2>&1
}

setup() {
    need_root "模块配置下发取证：建 scratch 布局"
    safe_umount "$MNT"
    safe_rm "$CFG"
    safe_rm "$ROOTDIR"
    safe_rm "$MNT"
    mkdir -p "$SAFE_ROOT/bin" "$MODDIR/ftp_module" "$MNT" "$ROOTDIR/0/$SERVER"
    printf 'nsp-modcfg-probe\n' > "$ROOTDIR/0/$SERVER/probe.txt"
    cp "$MOD" "$MODDIR/ftp_module/ftp_module.so" || die "复制模块失败"
    # 规则只声明 FTP 前缀归属；真正分派取决于模块是否注册了该前缀
    printf '[GLOBAL]\nFTP /%s %s\n' "$SERVER" "$SERVER" > "$RULES" || die "写规则失败"
    log "scratch 布局就绪：$CFG（初始**无**模块配置）"
}

start_daemon() {
    need_root "启动 scratch daemon（模块目录 $MODDIR）"
    safe_umount "$MNT"
    "$BIN" "$MNT" --root="$ROOTDIR" --rules="$RULES" --modules-dir="$MODDIR" -f \
        -o allow_other,auto_cache,fsname=nspcfgverify > "$DLOG" 2>&1 &
    DPID=$!
    echo "$DPID" > "$PIDF"
    n=0
    while [ $n -lt 50 ]; do
        grep -q " $MNT " /proc/mounts 2>/dev/null && break
        kill -0 "$DPID" 2>/dev/null || die "daemon 起不来，见 $DLOG：$(tail -5 "$DLOG")"
        sleep 0.2
        n=$((n + 1))
    done
    assert_mounted "$MNT"
    log "daemon 就绪 pid=$DPID"
}

stop_daemon() {
    need_root "停止 scratch daemon"
    DPID=$(_checked_pid "$PIDF") || DPID=""
    [ -n "${DPID:-}" ] && kill "$DPID" 2>/dev/null
    sleep 0.5
    if [ -n "${DPID:-}" ] && kill -0 "$DPID" 2>/dev/null; then kill -9 "$DPID" 2>/dev/null; fi
    sleep 0.3
    safe_umount "$MNT"
}

alive() { _p=$(_checked_pid "$PIDF") || { echo no; return 0; }; kill -0 "$_p" 2>/dev/null && echo yes || echo no; }

# ── 主流程 ────────────────────────────────────────────────────────────
ensure_scratch
log "===== 生产侧基线快照（测试前）====="
snapshot > "$SAFE_ROOT/before.txt" 2>&1
cat "$SAFE_ROOT/before.txt"

log "===== 降权确认 ====="
# 探针全程以 shell 身份跑：先断言确实降了级（uid/gid/groups=2000、CapEff=0），
# 不满足直接退出——降级失效时继续跑等于用 root 做「测试」
assert_downgraded

setup
start_daemon

log "===== A. 无任何模块配置 → 回落本地 backing ====="
# 对照：模块必须**确实已加载**，否则 A/C/D 的「无后端」结论都是空转
if grep -q 'nsp_module_ftp_module' "/proc/$(cat "$PIDF")/maps" 2>/dev/null; then
    ok "模块已加载（maps 见 memfd:nsp_module_ftp_module）"
else
    bad "模块未加载——A/C/D 的否定结论不成立"
fi
expect "A" LOCAL_OK "$(probe)"
[ "$(alive)" = yes ] && ok "daemon 存活" || bad "daemon 已死"

log "===== B. 写模块配置（新路径）→ 框架读到并下发，后端接管 ====="
mkdir -p "$(dirname "$MODCONF")"
printf '[%s]\nhost = 127.0.0.1\nport = 1\nremote_dir = /\n' "$SERVER" > "$MODCONF" \
    || die "写模块配置失败"
log "  已写 $MODCONF，等框架 inotify + 下发（3s）"
sleep 3
expect "B" BACKEND_EIO "$(probe)"
[ "$(alive)" = yes ] && ok "daemon 存活" || bad "daemon 已死"

log "===== C. 删模块配置 → 框架热重载、模块清空后端 ====="
safe_rm "$MODCONF"
log "  已删 $MODCONF，等热重载（3s）"
sleep 3
expect "C" LOCAL_OK "$(probe)"

log "===== D. 只写旧路径 <rules>/ftp.conf → 必须完全无效（模块不再自读）====="
printf '[%s]\nhost = 127.0.0.1\nport = 1\nremote_dir = /\n' "$SERVER" > "$LEGACY"
log "  已写旧路径 $LEGACY，等 3s"
sleep 3
expect "D" LOCAL_OK "$(probe)"
if grep -q '注册后端' "$DLOG" 2>/dev/null; then
    bad "D：daemon 日志出现「注册后端」——旧路径仍在生效"
else
    log "  （DLOG 无「注册后端」；该日志走抽象 UDS，此项仅作参考，判据以行为为准）"
fi

log "===== 清理 scratch ====="
stop_daemon
safe_rm "$CFG"
safe_rm "$ROOTDIR"
safe_rm "$MNT"
safe_rm "$DLOG"
safe_rm "$PIDF"

log "===== 生产侧不变量（测试后）====="
snapshot > "$SAFE_ROOT/after.txt" 2>&1
cat "$SAFE_ROOT/after.txt"
if diff -q "$SAFE_ROOT/before.txt" "$SAFE_ROOT/after.txt" >/dev/null 2>&1; then
    ok "生产侧零变化（挂载/进程/配置目录逐字一致）"
else
    bad "生产侧发生变化，见 before.txt 与 after.txt（保留现场）"
    KEEP=1
fi
[ "${KEEP:-0}" = 1 ] || safe_rm "$SAFE_ROOT/before.txt"
[ "${KEEP:-0}" = 1 ] || safe_rm "$SAFE_ROOT/after.txt"
[ -n "$(ls -A "$SAFE_ROOT" 2>/dev/null | grep -v '^bin$')" ] \
    && log "⚠ scratch 仍有残留：$(ls -A "$SAFE_ROOT")" || log "scratch 已清空（保留 bin/ 供下次）"

log "============================================"
if [ "$FAILS" = 0 ]; then
    log "结果：全部通过"
    exit 0
fi
log "结果：$FAILS 项失败"
exit 1
