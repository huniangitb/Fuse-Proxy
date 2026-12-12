#!/system/bin/sh
# FUSE backing 仲裁验证（设备侧 scratch 脚本）
# ============================================================
# 安全模型（规范见 docs/testing.md「设备操作」；每一条都是事故复盘的对策）：
#   1. 默认 shell 身份：除建/卸挂载外一切测试 I/O 经 `su shell` 降级执行
#      （uid 2000，与普通用户同身份），降级断言不过是直接退出。
#   2. 假 backing：backing 默认 $SAFE_ROOT 下合成 fixture，生产 backing 永不
#      进测试挂载（USE_PROD_BACKING=1 仅用于只读复现；曾有 rm 穿透活 FUSE
#      镜像删生产 backing 的事故）。
#   3. 校验后销毁：umount 循环卸直到 /proc/mounts 消失（堆叠挂载需多次），
#      失败即 die；trap 保障异常退出先杀 daemon；全程 set -u，空变量直接炸；
#      umount/rm 错误禁止重定向吞掉。
# 说明：曾尝试 unshare -m 私有 ns 隔离，但本机 toybox 不支持传播标记
# （--make-rprivate 无效，挂载仍回漏主 ns），不采用有 theater 嫌疑的方案；
# 当前以“假 backing（爆炸半径=fixture）+ 强制校验”作为隔离主体。
#
# 本脚本按单文件 push 到设备运行，守卫写在脚本自己身上（见下方「设备侧约束」）；
# 守卫内联在本脚本：不抽公共库——跨机共享的守卫会变成看不见的隐式行为。
#
# 验证内容（见 vfs_backing_setup）：全局 data/obb 永不挂接、daemon 全权仲裁。
# A/B 两档（默认参数 vs --no-bpf）行为应一致：root 按名 stat 成功、md5 一致、
# 文件数一致；另记录 lookup/readdir/顺序读基线（均为 daemon 路径耗时）。
#
# 运行（设备 root；传入路径必须是设备上的）：
#   adb push scripts/bpf-bench.sh /data/local/tmp/
#   adb shell su -c 'sh /data/local/tmp/bpf-bench.sh'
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


# ── 二进制 ────────────────────────────────────────────────────────────
# 默认**绝不**用已安装的生产二进制：/data/adb/modules/Namespace-Proxy/bin/
# fuse_daemon 是设备正在用的模块核心，拿它跑 benchmark 等于在生产进程上做实验
# （且它自带模块目录/日志路径等生产上下文）。默认只认 SAFE_ROOT 下的 scratch
# 副本；确需用生产二进制时显式 USE_PROD_BIN=1 + FUSE_DAEMON_BIN=<路径>（留痕）。
if [ "${USE_PROD_BIN:-0}" = 1 ]; then
    [ -n "${FUSE_DAEMON_BIN:-}" ] || die "USE_PROD_BIN=1 必须显式给 FUSE_DAEMON_BIN（拒绝隐式落到生产路径）"
    BIN=$FUSE_DAEMON_BIN
    need_root "以生产二进制跑 benchmark（USE_PROD_BIN=1）：$BIN"
else
    BIN=${FUSE_DAEMON_BIN:-$SAFE_ROOT/bin/fuse_daemon}
    is_prod "$BIN" && die "拒绝：scratch 二进制不得位于生产路径 $BIN（确需请设 USE_PROD_BIN=1）"
fi
[ -x "$BIN" ] || die "缺少可执行 daemon：$BIN（scratch 场景请先把它放到 $SAFE_ROOT/bin/）"

# ── 规则 ──────────────────────────────────────────────────────────────
# 默认从生产 injector.conf **快照**到 scratch 再读（语义不变，但 daemon 的
# --rules 不再指向生产路径，避免测试期间反复读生产配置）；也可用
# FUSE_BENCH_RULES= 直接指定。两者都拿不到则明确失败，不静默换一套语义。
PROD_RULES=/data/Namespace-Proxy/injector.conf
if [ -n "${FUSE_BENCH_RULES:-}" ]; then
    RULES=$FUSE_BENCH_RULES
    is_prod "$RULES" && log "警告：规则直接指向生产路径 $RULES（只读使用）"
else
    RULES=$SAFE_ROOT/bench_rules.conf
    if [ ! -f "$RULES" ]; then
        [ -r "$PROD_RULES" ] || die "无规则可用：$RULES 不存在且读不到 $PROD_RULES；请给 FUSE_BENCH_RULES=<路径>"
        mkdir -p "$SAFE_ROOT" 2>/dev/null
        cp "$PROD_RULES" "$RULES" || die "规则快照失败：$PROD_RULES → $RULES"
        log "规则已快照到 scratch：$RULES（源 $PROD_RULES）"
    fi
fi
[ -r "$RULES" ] || die "规则不可读：$RULES"

MNT=$SAFE_ROOT/bench_mnt
MODDIR=$SAFE_ROOT/bench_mod
VMNT=$MNT/0/Android/data/.bpf_bench
NFILES=200
BIGSIZE_MB=32
REPS=3
SHELL_PHASE=$SAFE_ROOT/bench_shell_phase.sh
RESULT=$SAFE_ROOT/bench.result

if [ "${USE_PROD_BACKING:-0}" = 1 ]; then
    BACKING=/data/media/0/Android/data/.bpf_bench_ro
    BENCH_ROOT=/data/media
    log "警告：使用生产 backing（只读 workload）"
    need_root "生产 backing 只读复现"
else
    BACKING=$SAFE_ROOT/bench_backing/0/Android/data/.bpf_bench
    BENCH_ROOT=$SAFE_ROOT/bench_backing
fi

# shell 降级阶段（heredoc 加引号：$ 保留到执行期，参数经位置参数传入）
gen_phase() {
    cat > "$SHELL_PHASE" <<'PHASEEOF'
# 降级断言：shell 身份的测试段必须 uid/gid/groups 全降且无权能（内核强制，
# 非约定）。ksu 的 `su shell` 实测 uid=gid=groups=2000、1078 等危险组已脱、
# CapEff=0；行为若变化，这里直接炸而不是静默放大权限。
[ "$(id -u)" = 2000 ] || { echo "FATAL 未降级：uid=$(id -u)"; exit 1; }
[ "$(id -g)" = 2000 ] || { echo "FATAL 未降级：gid=$(id -g)"; exit 1; }
[ "$(id -G)" = 2000 ] || { echo "FATAL 未降级：groups=$(id -G)"; exit 1; }
[ "$(awk '/^CapEff:/ {print $2}' /proc/self/status)" = 0000000000000000 ] \
    || { echo "FATAL 未降级：CapEff 非空"; exit 1; }
NFILES=$1
BIGSIZE_MB=$2
REPS=$3
VMNT=$4
BACKING=$5
now_ns() { date +%s%N; }
ms_diff() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%d", (b - a) / 1000000 }'; }
avg() { echo "$*" | tr ' ' '\n' | awk '{s+=$1; n++} END {printf "%.1f", n ? s/n : 0}'; }
prep_files() {
    mkdir -p "$BACKING" || { echo "FATAL 建 workload 目录失败"; exit 1; }
    i=1
    while [ $i -le $NFILES ]; do
        [ -f "$BACKING/f$i" ] || head -c 4096 /dev/urandom > "$BACKING/f$i" 2>/dev/null
        i=$((i + 1))
    done
    [ -f "$BACKING/big" ] || head -c $((BIGSIZE_MB * 1024 * 1024)) /dev/urandom > "$BACKING/big" 2>/dev/null
    echo "PREP_OK n=$(ls "$BACKING" 2>/dev/null | wc -l)"
}
check_correct() {
    n=$(ls "$VMNT" 2>/dev/null | wc -l)
    [ "$n" -eq $((NFILES + 1)) ] || { echo "FAIL 文件数=$n"; exit 1; }
    a=$(md5sum "$BACKING/big" | cut -d' ' -f1)
    b=$(md5sum "$VMNT/big" | cut -d' ' -f1)
    [ "$a" = "$b" ] || { echo "FAIL md5 不一致"; exit 1; }
    stat "$VMNT" >/dev/null 2>&1 || { echo "FAIL root-stat"; exit 1; }
    echo "GATE_OK n=$n md5=$a"
}
bench_lookup() {
    t0=$(now_ns); i=1
    while [ $i -le $NFILES ]; do stat "$VMNT/f$i" >/dev/null 2>&1; i=$((i + 1)); done
    ms_diff "$t0" "$(now_ns)"
}
bench_readdir() {
    t0=$(now_ns); ls -U "$VMNT" >/dev/null 2>&1; ms_diff "$t0" "$(now_ns)"
}
bench_read() {
    t0=$(now_ns); dd if="$VMNT/big" of=/dev/null bs=1M 2>/dev/null
    dt=$(ms_diff "$t0" "$(now_ns)"); [ "$dt" -eq 0 ] && dt=1
    echo $((BIGSIZE_MB * 1000 / dt))
}
run_rounds() {
    L=""; R=""; S=""
    r=1
    while [ $r -le $REPS ]; do
        sleep 0.3
        l=$(bench_lookup); v=$(bench_readdir); s=$(bench_read)
        L="$L $l"; R="$R $v"; S="$S $s"
        echo "ROUND r=$r lookup=${l}ms readdir=${v}ms MBps=${s}"
        r=$((r + 1))
    done
    echo "AVG lookup=$(avg $L)ms readdir=$(avg $R)ms MBps=$(avg $S)"
    echo "RAW lookup:$L | readdir:$R | MBps:$S"
}
case "$6" in
    prep) prep_files;;
    gate) check_correct;;
    bench) run_rounds;;
esac
PHASEEOF
    chmod 755 "$SHELL_PHASE"
}

as_shell() {
    su shell -c "sh $SHELL_PHASE $NFILES $BIGSIZE_MB $REPS $VMNT $BACKING $1"
}

start_daemon() {
    need_root "启动 scratch daemon（$1）"
    mkdir -p "$MNT" "$MODDIR"
    safe_umount "$MNT"
    "$BIN" "$MNT" --root="$BENCH_ROOT" --rules="$RULES" -f \
        -o allow_other,auto_cache,fsname=bpfbench $2 > "$SAFE_ROOT/bench-$1.log" 2>&1 &
    DPID=$!
    echo "$DPID" > "$SAFE_ROOT/bench-$1.pid"
    n=0
    while [ $n -lt 50 ]; do
        grep -q " $MNT " /proc/mounts 2>/dev/null && break
        kill -0 $DPID 2>/dev/null || die "daemon 起不来，见 $SAFE_ROOT/bench-$1.log"
        sleep 0.2
        n=$((n + 1))
    done
    assert_mounted "$MNT"
    log "$1 daemon 就绪 pid=$DPID（root 身份仅建挂载）"
}

stop_daemon() {
    need_root "停止 scratch daemon（$1）"
    DPID=$(_checked_pid "$SAFE_ROOT/bench-$1.pid") || DPID=""
    [ -n "$DPID" ] && kill "$DPID" 2>/dev/null
    sleep 0.5
    if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
        kill -9 "$DPID" 2>/dev/null
    fi
    sleep 0.3
    safe_umount "$MNT"
}

run_mode() {
    log "========== 模式 $1 ($2) =========="
    start_daemon "$1" "$2"
    sleep 1
    case "$BACKING" in
        /data/media/*)
            [ -d "$BACKING" ] || die "生产 backing 缺失：$BACKING"
            ;;
        *)
            log "prep（shell 身份）： $(as_shell prep)"
            ;;
    esac
    # 全局 drop_caches 会把**整机**页缓存清掉（其他应用/系统服务同受其害），
    # 默认不做。确需冷缓存基线时显式 ALLOW_DROP_CACHES=1——写入前记录，便于
    # 事后把「谁在测试期间清了整机缓存」归因到本脚本。
    if [ "${ALLOW_DROP_CACHES:-0}" = 1 ]; then
        log "警告：全局 drop_caches（影响整机，已显式授权 ALLOW_DROP_CACHES=1）"
        echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || log "drop_caches 写入失败（忽略，结果为热缓存）"
    else
        log "跳过全局 drop_caches（默认关闭；需冷缓存基线设 ALLOW_DROP_CACHES=1）"
    fi
    GATE_OUT=$(as_shell gate)
    log "门禁（shell 身份）： $GATE_OUT"
    case "$GATE_OUT" in GATE_OK*) ;; *) die "门禁失败，停止";; esac
    as_shell bench | while read -r line; do
        log "$line"
        case "$line" in RAW*) echo "$1 $line" >> "$RESULT";; esac
    done
    stop_daemon "$1"
}

main() {
    trap 'log "异常退出，打扫残留 daemon"; for f in "$SAFE_ROOT"/bench-*.pid; do _p=$(_checked_pid "$f") && kill -9 "$_p" 2>/dev/null; done; safe_umount "$MNT" || log "清理时卸载失败"' EXIT HUP INT TERM
    ensure_scratch
    safe_rm "$RESULT"
    # 降级 shell 要往 workload 目录写文件，而 scratch 根由 root 建成 755，shell 建不了
    # 子目录：由 root 先建好、只对这个私有目录放开写权限（不出 scratch，生产不走此分支）
    if [ "${USE_PROD_BACKING:-0}" != 1 ]; then
        need_root "准备 scratch workload 目录"
        mkdir -p "$BACKING" || die "建 workload 目录失败：$BACKING"
        chmod 0777 "$BACKING" || die "放开 scratch workload 权限失败：$BACKING"
    fi
    gen_phase
    run_mode "bpf-on" ""
    run_mode "bpf-off" "--no-bpf"
    log "========== 汇总 =========="
    cat "$RESULT" 2>/dev/null
    log "daemon 状态核对（sys.log）："
    grep -E "FUSE backing|会话就绪.*bpfbench" /data/Namespace-Proxy/log/sys.log 2>/dev/null | tail -4
    if [ "${USE_PROD_BACKING:-0}" != 1 ]; then
        safe_rm "$SAFE_ROOT/bench_backing"
    fi
    safe_rm "$SHELL_PHASE"
    safe_rm "$SAFE_ROOT/bench_inner.sh"
    safe_rm "$SAFE_ROOT/bench_mod"
    safe_rm "$SAFE_ROOT/bench_rules.conf"
    safe_rm "$SAFE_ROOT/bench-bpf-on.log"
    safe_rm "$SAFE_ROOT/bench-bpf-off.log"
    safe_rm "$SAFE_ROOT/bench-bpf-on.pid"
    safe_rm "$SAFE_ROOT/bench-bpf-off.pid"
    safe_rm "$RESULT"
    trap - EXIT HUP INT TERM
    log "清理完毕"
}

main
