#!/system/bin/sh
# 设备侧验证执行器（仅 root）。所有可写路径固定在 /data/local/tmp/nsp_verify 下。
# 由宿主 device-verify/host/run-verify.py 调用；不要手工执行未审阅的参数。
set -u

VR=/data/local/tmp/nsp_verify
CFG=$VR/config
BIN=$VR/bin
STAGE=$VR/staging
MODCFG=$CFG/modules/ftp_module
PLOG=$VR/probe-logs
PROD_MOD=/data/adb/modules/Namespace-Proxy
DAEMONS="rule_server log_monitor injector fuse_daemon"
EMU=/storage/emulated
PASS_THROUGH=/mnt/pass_through
PROBE_PKGS="nsp.probe.ftp nsp.probe.sftp nsp.probe.iso nsp.probe.plain nsp.probe.hide nsp.probe.unlink nsp.probe.race"

die() { echo "VERIFY-FATAL: $*" >&2; exit 1; }
log() { echo "VERIFY: $*"; }

# 外部存储视图上被替换成 FUSE 的挂载点。判据与探针一致：挂载点本身被换成 FUSE
# 文件系统（fstype 为 fuse 或 fuse.<子类型>），路径落在 vold 的视图点上；
# /mnt/nsp_global 不在判据内。判据只按 fstype+路径，认不出「是谁的 fuse」——同一
# 视图点上若有别的进程做的 fuse 挂载，也会被这个列表收进来，restore-system-view
# 会一并卸掉。本机实际只有本项目的 daemon 在该路径做替换，操作前先看 status。
fuse_view_points() {
    awk '{ for (i = 1; i < NF; i++) if ($i == "-") { ft = $(i + 1); break }
           if (ft == "fuse" || ft ~ /^fuse\./) print $5 }' /proc/self/mountinfo 2>/dev/null \
        | grep -E "^(${EMU}|/mnt/(user|installer|androidwritable)/[0-9]+/emulated)$"
}

# 挂载点当前是否有任何挂载（自底向上任一层都算）
mount_point_present() {
    awk -v mp="$1" '{ n = split($0, f, " "); if (n >= 5 && f[5] == mp) { found = 1 } } END { exit(found ? 0 : 1) }' \
        /proc/self/mountinfo 2>/dev/null
}

# 探针结果文件的候选落点，顺序即优先级：
#   1. 公共临时目录（root 预建、目录 777，文件按包预建后交给该应用 uid）
#   2. 应用内部私有目录（不经 FUSE，任何视图故障都写得进去）
#   3. 外部私有目录（经 FUSE；只作兼容兜底，视图故障时本来就写不进去）
probe_log_candidates() {
    echo "$PLOG/$1.log"
    echo "/data/data/$1/files/nsp_probe.log"
    echo "/data/media/0/Android/data/$1/files/nsp_probe.log"
}

# 探针在设备上可能留下的全部落点。每次验证结束（含异常中止）都按这张表清一遍，
# 设计目标是「跑完即净」——不需要人再手工收拾上一轮的残留。
# 只删本验证链路自己造的东西：探针根目录、竞态夹具、沙盒镜像、三条私有目录样本、
# 以及探针的结果文件。真实共享目录里的用户数据一律不碰。
clean_artifacts() {
    for _p in /data/media/0/nsp_verify /data/media/0/ftp_probe /data/media/0/sftp_probe \
              /data/media/0/nsp_race_b /data/media/0/Android/nsp_probe_allow; do
        case "$_p" in /data/media/0/*) ;; *) die "清理路径异常: $_p" ;; esac
        rm -rf "$_p"
    done
    rm -f /data/media/0/Download/nsp_probe_sandbox.txt \
          /data/media/0/Pictures/nsp_probe_sandbox.jpg \
          /data/media/0/Android/nsp_probe_sandbox.txt
    rm -f /data/media/0/Download/nsp_race_a*.txt
    for _pkg in $PROBE_PKGS; do
        _base=/data/media/0/Android/data/$_pkg
        case "$_base" in /data/media/0/*) ;; *) die "清理路径异常: $_base" ;; esac
        rm -rf "$_base/sandbox" "$_base/files/nsp_probe.log" \
               "/data/data/$_pkg/files/nsp_probe.log"
        rm -rf "/data/media/0/Android/obb/$_pkg" "/data/media/0/Android/media/$_pkg"
    done
    rm -f "$PLOG"/*.log
}

need_root() { [ "$(id -u)" = 0 ] || die "需要 root 执行"; }

pid_of() { pidof "$1" 2>/dev/null; }

wait_gone() {
    _names=$1
    _timeout=$2
    _n=0
    while [ "$_n" -lt "$_timeout" ]; do
        _left=""
        for _p in $_names; do
            _pid=$(pid_of "$_p")
            [ -n "$_pid" ] && _left="$_left $_p:$_pid"
        done
        [ -z "$_left" ] && return 0
        sleep 0.2
        _n=$((_n + 1))
    done
    echo "$_left"
    return 1
}

stop_all() {
    _names=$1
    _label=$2
    for _p in $_names; do
        _pid=$(pid_of "$_p")
        if [ -n "$_pid" ]; then
            log "停止 $_label $_p ($_pid)"
            kill -TERM $_pid 2>/dev/null
        fi
    done
    if ! _left=$(wait_gone "$_names" 50); then
        log "强制结束 $_label 残留:$_left"
        for _p in $_names; do
            _pid=$(pid_of "$_p")
            [ -n "$_pid" ] && kill -9 $_pid 2>/dev/null
        done
        sleep 0.5
    fi
    for _p in $_names; do
        _pid=$(pid_of "$_p")
        [ -n "$_pid" ] && die "$_label $_p 仍在运行 ($_pid)"
    done
    return 0
}

case "${1:-}" in
preflight)
    need_root
    echo "api=$(getprop ro.build.version.sdk)"
    echo "boot=$(getprop sys.boot_completed)"
    echo "uid=$(id -u)"
    echo "selinux=$(getenforce 2>/dev/null || echo unknown)"
    [ -e /dev/fuse ] && echo "dev_fuse=1" || echo "dev_fuse=0"
    [ -f "$PROD_MOD/module.prop" ] && echo "module=1" || echo "module=0"
    [ -f "$PROD_MOD/zygisk/arm64-v8a.so" ] && echo "zygisk64=1" || echo "zygisk64=0"
    [ -f "$PROD_MOD/zygisk/armeabi-v7a.so" ] && echo "zygisk32=1" || echo "zygisk32=0"
    echo "prod_injector=$(pid_of injector)"
    echo "prod_fuse=$(pid_of fuse_daemon)"
    echo "prod_logmon=$(pid_of log_monitor)"
    echo "prod_rulesrv=$(pid_of rule_server)"
    [ -f "$PROD_MOD/service.sh" ] && echo "prod_service=1" || echo "prod_service=0"
    echo "prod_cfg_sha=$(sha256sum /data/Namespace-Proxy/injector.conf 2>/dev/null | cut -d' ' -f1)"
    echo "view_fuse=$(fuse_view_points | tr '\n' ',' | sed 's/,$//')"
    echo "inject_method=$(cat /data/Namespace-Proxy/inject_method 2>/dev/null | tr -d '[:space:]')"
    ;;
prepare-dirs)
    need_root
    [ -L "$VR" ] && die "拒绝：$VR 是符号链接"
    mkdir -p "$VR" "$BIN" "$CFG/log" "$MODCFG" "$STAGE/bin" "$STAGE/modules/ftp_module" "$PLOG" \
        || die "mkdir 失败"
    chmod 755 "$VR"
    chmod 777 "$STAGE" "$STAGE/bin" "$STAGE/modules" "$STAGE/modules/ftp_module" "$PLOG"
    chmod 700 "$CFG"
    # 探针是 untrusted_app：/data/local/tmp 的默认标签（shell_data_file）对它只读，
    # 写结果文件会 EACCES。目录按 app_data_file 贴标后，配上 777 与逐文件 chown，
    # 探针才能以自己身份追加（改标前 EACCES、改标后可写，实测两态都验过）。
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:app_data_file:s0 "$PLOG" 2>/dev/null || true
    fi
    echo "PREPARED_DIRS probe_log_dir=$PLOG"
    ;;
prepare)
    need_root
    for _f in injector.conf modules/ftp_module/ftp_module.conf \
              modules/ftp_module/ftp_module.rules modules/ftp_module/ftp_module.so; do
        [ -f "$STAGE/$_f" ] || die "缺少 staging/$_f"
    done
    for _b in injector fuse_daemon log_monitor rule_server; do
        [ -f "$STAGE/bin/$_b" ] || die "缺少验证二进制 $_b"
        cp -f "$STAGE/bin/$_b" "$BIN/$_b" || die "复制 $_b 失败"
        chmod 755 "$BIN/$_b"
    done
    cp -f "$STAGE/modules/ftp_module/ftp_module.so" "$MODCFG/ftp_module.so" || die "复制模块 so 失败"
    cp -f "$STAGE/modules/ftp_module/ftp_module.rules" "$MODCFG/ftp_module.rules" || die "复制模块 rules 失败"
    cp -f "$STAGE/modules/ftp_module/ftp_module.conf" "$MODCFG/ftp_module.conf" || die "复制模块配置失败"
    chmod 755 "$MODCFG/ftp_module.so"
    cp -f "$STAGE/injector.conf" "$CFG/injector.conf" || die "复制 injector.conf 失败"
    chmod 600 "$CFG/injector.conf"
    if [ -f "$STAGE/id_rsa" ]; then
        cp -f "$STAGE/id_rsa" "$CFG/id_rsa" || die "复制私钥失败"
        chmod 600 "$CFG/id_rsa"
    fi
    if [ -f "$STAGE/id_rsa.pub" ]; then
        cp -f "$STAGE/id_rsa.pub" "$CFG/id_rsa.pub" || die "复制公钥失败"
        chmod 600 "$CFG/id_rsa.pub"
    fi
    if [ -f "$STAGE/known_hosts" ]; then
        cp -f "$STAGE/known_hosts" "$CFG/known_hosts" || die "复制 known_hosts 失败"
        chmod 600 "$CFG/known_hosts"
    fi
    echo "PREPARED"
    ;;
prepare-app-dirs)
    need_root
    [ -n "${2:-}" ] || die "用法: prepare-app-dirs <pkg>"
    _pkg=$2
    _uid=$(stat -c %u "/data/data/$_pkg" 2>/dev/null)
    [ -n "$_uid" ] || _uid=$(dumpsys package "$_pkg" 2>/dev/null | sed -n 's/.*userId=\([0-9][0-9]*\).*/\1/p' | head -1)
    [ -n "$_uid" ] || die "无法取得 $_pkg 的 uid"
    _base=/data/media/0/Android/data/$_pkg
    mkdir -p "$_base/files" || die "创建 $_base 失败"
    chown -R "$_uid:$_uid" "$_base" || die "chown $_base 失败"
    chmod 0771 "$_base"
    chmod 0770 "$_base/files"
    if command -v chcon >/dev/null 2>&1; then
        chcon -R u:object_r:media_rw_data_file:s0 "$_base" 2>/dev/null || true
    fi
    # 公共日志落点按包预建空文件并交给该应用 uid：目录本身是 777，探针进程以
    # 自己身份追加，宿主（root）负责取回与删除。
    : > "$PLOG/$_pkg.log" 2>/dev/null || die "预建 $_pkg 日志文件失败"
    chown "$_uid:$_uid" "$PLOG/$_pkg.log" || die "chown $_pkg 日志文件失败"
    chmod 600 "$PLOG/$_pkg.log"
    echo "APP_DIRS_READY $_pkg uid=$_uid"
    ;;
# 公共日志落点是否真能被该应用 uid 写入——SELinux 对 /data/local/tmp 下的
# untrusted_app 写入有自己的口径，这里只报事实（ls -Z 的上下文 + 目录权限），
# 能不能写由探针自己回报。
probe-log-perm)
    need_root
    [ -n "${2:-}" ] || die "用法: probe-log-perm <pkg>"
    ls -ldZ "$PLOG" "$PLOG/$2.log" 2>&1
    echo "SELINUX=$(getenforce 2>/dev/null || echo unknown)"
    ;;
clean-fixtures)
    need_root
    # 每轮开始前先清干净上一轮的落点：镜像里的旧结果不清，「有没有落真实目录」
    # 会被上一轮的残留判成命中。
    clean_artifacts
    echo "FIXTURES_CLEANED"
    ;;
race-fixture)
    need_root
    [ -n "${2:-}" ] || die "用法: race-fixture <pkg>"
    _uid=$(stat -c %u "/data/data/$2" 2>/dev/null)
    [ -n "$_uid" ] || die "无法取得 $2 的 uid"
    _d=/data/media/0/nsp_race_b
    case "$_d" in /data/media/0/*) ;; *) die "夹具路径异常: $_d" ;; esac
    rm -rf "$_d" || die "清理旧竞态夹具失败"
    # 轮次之间必须清掉上一轮的落点文件，否则扫描结果跨轮累积（会把上一轮的
    # 就绪前泄漏算到本轮头上）。
    rm -f /data/media/0/Download/nsp_race_a*.txt
    rm -f "/data/media/0/Android/data/$2/sandbox/Download"/nsp_race_a*.txt
    mkdir -p "$_d" || die "创建竞态夹具目录失败"
    chown "$_uid:$_uid" "$_d" || die "chown 竞态夹具失败"
    chmod 0777 "$_d"
    echo "RACE_FIXTURE_READY uid=$_uid"
    ;;
race-scan)
    need_root
    _pkg=${2:-nsp.probe.race}
    _list_ids() {
        _out=$(ls "$1" 2>/dev/null | grep -E "^$2[0-9]+\.txt$" | sed -E "s/^$2//; s/\.txt$//" | tr '\n' ',')
        _out=${_out%,}
        [ -n "$_out" ] && echo "$_out" || echo "-"
    }
    echo "REAL_DL=$(_list_ids /data/media/0/Download nsp_race_a)"
    echo "SB_DL=$(_list_ids "/data/media/0/Android/data/$_pkg/sandbox/Download" nsp_race_a)"
    echo "REAL_HID=$(_list_ids /data/media/0/nsp_race_b nsp_race_b)"
    ;;
iso-fixture)
    need_root
    [ -n "${2:-}" ] || die "用法: iso-fixture <pkg>"
    _pkg=$2
    _uid=$(stat -c %u "/data/data/$_pkg" 2>/dev/null)
    [ -n "$_uid" ] || _uid=$(dumpsys package "$_pkg" 2>/dev/null | sed -n 's/.*userId=\([0-9][0-9]*\).*/\1/p' | head -1)
    [ -n "$_uid" ] || die "无法取得 $_pkg 的 uid"
    # 三处私有目录：沙盒对它们让位，写进去必须落真实目录。真实设备上这些目录由
    # 系统或安装器预建，这里照同样形态造出来，免得把「目录不存在」误判成重定向错。
    for _d in "/data/media/0/Android/obb/$_pkg" "/data/media/0/Android/media/$_pkg" \
              /data/media/0/Android/nsp_probe_allow; do
        case "$_d" in /data/media/0/Android/*) ;; *) die "夹具路径异常: $_d" ;; esac
        mkdir -p "$_d" || die "创建夹具目录失败: $_d"
        chown "$_uid:$_uid" "$_d" || die "chown 夹具目录失败: $_d"
        chmod 0771 "$_d"
        if command -v chcon >/dev/null 2>&1; then
            chcon u:object_r:media_rw_data_file:s0 "$_d" 2>/dev/null || true
        fi
    done
    echo "ISO_FIXTURE_READY $_pkg uid=$_uid"
    ;;
make-hide-fixture)
    need_root
    _d=/data/media/0/nsp_verify/hide
    mkdir -p "$_d" || die "创建 HIDE 夹具目录失败"
    printf 'NSP_HIDE_CANARY\n' > "$_d/secret.txt" || die "写 HIDE 夹具失败"
    chmod 755 /data/media/0/nsp_verify "$_d"
    chmod 644 "$_d/secret.txt"
    echo "FIXTURE_READY"
    ;;
unlink-fixture)
    need_root
    # 历史残留夹具：libfuse 的隐藏名文件直接落在磁盘上。本层不再对
    # .fuse_hidden* 做列举过滤（保留取证能力），因此探针必须**看得见**它，且不得
    # 被自动清理；残留判定只看「新增」（ProbeApp.runUnlinkCase 的 hidden_open /
    # hidden_legacy 两步）。
    _d=/data/media/0/nsp_verify/unlink
    mkdir -p "$_d" || die "创建 unlink 夹具目录失败"
    printf 'NSP_LEGACY_HIDDEN\n' > "$_d/.fuse_hidden0000000000000001" || die "写隐藏名夹具失败"
    chmod 755 /data/media/0/nsp_verify "$_d"
    chmod 644 "$_d/.fuse_hidden0000000000000001"
    echo "UNLINK_FIXTURE_READY"
    ;;
reload-config)
    need_root
    [ -f "$STAGE/injector.conf" ] || die "缺少 staging/injector.conf"
    cp -f "$STAGE/injector.conf" "$CFG/.injector.conf.new" || die "暂存配置失败"
    chmod 600 "$CFG/.injector.conf.new"
    mv -f "$CFG/.injector.conf.new" "$CFG/injector.conf" || die "替换配置失败"
    echo "CONFIG_RELOADED"
    ;;
stop-prod)
    need_root
    stop_all "$DAEMONS" "生产"
    echo "PROD_STOPPED"
    ;;
# 停掉生产实例后，外部存储视图上留着的是它做的全局替换挂载：fuse_daemon 已退出，
# 这些挂载点一律 ENOTCONN，而它们又经共享传播出现在新起的应用命名空间里，探针
# 进程因此永远等不到 v1 挂载。本动作把视图恢复成 vold 的原生树（pass_through 是
# 真实 f2fs 树），验证实例随后才能在干净的底上做逐应用挂载。
# 只卸 fstype 为 fuse 的替换挂载点、只补 bind，不动任何数据；生产实例重启后会从这层
# 原生视图重新做全局替换。
restore-system-view)
    need_root
    _detached=0
    _bound=0
    _users=""
    # 四条挂载点同属一个 peer group：卸掉共享顶点后其余几条会一起消失，因此先卸
    # /storage/emulated，再按剩余列表补卸（已消失的会报 EINVAL，属预期）。
    if fuse_view_points | grep -qx "$EMU"; then
        if _e=$(umount -l "$EMU" 2>&1); then
            _detached=$((_detached + 1))
        else
            # 同组顶点已被带走时这里会报 EINVAL，属预期；错误仍要留痕，不吞
            log "umount $EMU 未成功：$_e"
        fi
    fi
    for _mp in $(fuse_view_points); do
        case "$_mp" in
            /mnt/user/*/emulated|/mnt/installer/*/emulated|/mnt/androidwritable/*/emulated)
                if _e=$(umount -l "$_mp" 2>&1); then
                    _detached=$((_detached + 1))
                else
                    log "umount $_mp 未成功：$_e"
                fi
                ;;
        esac
    done
    for _mp in $EMU /mnt/user/*/emulated /mnt/installer/*/emulated /mnt/androidwritable/*/emulated; do
        [ -d "$_mp" ] || continue
        _user=$(echo "$_mp" | sed -n 's|.*/\([0-9][0-9]*\)/emulated$|\1|p')
        [ -n "$_user" ] || _user=0
        _src=$PASS_THROUGH/$_user/emulated
        [ -d "$_src" ] || continue
        mount_point_present "$_mp" && continue
        mount --bind "$_src" "$_mp" 2>/dev/null && _bound=$((_bound + 1))
        mount --make-shared "$_mp" 2>/dev/null
        _users="$_users $_user"
    done
    _left=$(fuse_view_points | wc -l | tr -d ' ')
    _ready=0
    if [ "$_left" = 0 ] && ls "$EMU/0" >/dev/null 2>&1; then
        _ready=1
    fi
    echo "SYSTEM_VIEW_DETACHED=$_detached"
    echo "SYSTEM_VIEW_BOUND=$_bound"
    echo "SYSTEM_VIEW_FUSE_LEFT=$_left"
    echo "SYSTEM_VIEW_USERS=$(echo $_users | tr ' ' ',')"
    echo "SYSTEM_VIEW_READY=$_ready"
    [ "$_ready" = 1 ] || die "系统存储视图未能恢复（残留 FUSE 挂载 $_left 条）"
    ;;
start-verify)
    need_root
    [ -x "$BIN/injector" ] || die "缺少 $BIN/injector"
    [ -x "$BIN/fuse_daemon" ] || die "缺少 $BIN/fuse_daemon"
    for _p in $DAEMONS; do
        _pid=$(pid_of "$_p")
        [ -n "$_pid" ] && die "$_p 已在运行（验证前必须为空）"
    done
    cd "$BIN" || die "cd $BIN 失败"
    _t0=$(date +%s%N 2>/dev/null | cut -c1-13)
    if [ -x "$BIN/log_monitor" ]; then
        "$BIN/log_monitor" >/dev/null 2>&1 &
    fi
    _n=0
    while [ "$_n" -lt 50 ]; do
        [ -n "$(pid_of log_monitor)" ] && break
        sleep 0.1
        _n=$((_n + 1))
    done
    "$BIN/injector" --passive --inject-method=v1 debug >"$CFG/log/verify_injector.out" 2>&1 &
    _n=0
    while [ "$_n" -lt 200 ]; do
        if [ -n "$(pid_of injector)" ] && [ -n "$(pid_of fuse_daemon)" ]; then
            _t1=$(date +%s%N 2>/dev/null | cut -c1-13)
            echo "VERIFY_STARTED injector=$(pid_of injector) fuse=$(pid_of fuse_daemon) ready_ms=$((_t1 - _t0))"
            exit 0
        fi
        sleep 0.1
        _n=$((_n + 1))
    done
    echo "--- verify_injector.out ---" >&2
    tail -40 "$CFG/log/verify_injector.out" 2>/dev/null >&2
    die "验证实例未在 20s 内就绪"
    ;;
stop-verify)
    need_root
    stop_all "$DAEMONS" "验证"
    echo "VERIFY_STOPPED"
    ;;
start-prod)
    need_root
    [ -f "$PROD_MOD/service.sh" ] || die "未找到 $PROD_MOD/service.sh"
    _t0=$(date +%s%N 2>/dev/null | cut -c1-13)
    sh "$PROD_MOD/service.sh" >/dev/null 2>&1 &
    _n=0
    while [ "$_n" -lt 400 ]; do
        [ -n "$(pid_of injector)" ] && break
        sleep 0.1
        _n=$((_n + 1))
    done
    [ -n "$(pid_of injector)" ] || die "生产服务未在 40s 内启动"
    # 全局替换是异步补上的：注入器起来之后还要等它把视图换回去。宿主据此判断
    # 「生产服务恢复」是否真的恢复到了项目视图，而不是只有进程在。
    _view=native
    _n=0
    while [ "$_n" -lt 150 ]; do
        if fuse_view_points | grep -qx "$EMU"; then
            _view=fuse
            break
        fi
        sleep 0.1
        _n=$((_n + 1))
    done
    _t1=$(date +%s%N 2>/dev/null | cut -c1-13)
    echo "PROD_STARTED injector=$(pid_of injector) view=$_view ready_ms=$((_t1 - _t0))"
    ;;
keep-awake)
    need_root
    _to=${2:-1800000}
    _so=${3:-7}
    settings put system screen_off_timeout "$_to" || die "设置息屏超时失败"
    settings put global stay_on_while_plugged_in "$_so" || die "设置充电常亮失败"
    input keyevent KEYCODE_WAKEUP >/dev/null 2>&1
    wm dismiss-keyguard >/dev/null 2>&1
    echo "AWAKE_SET timeout=$_to stayon=$_so"
    ;;
restore-awake)
    need_root
    _to=${2:-600000}
    _so=${3:-15}
    settings put system screen_off_timeout "$_to" >/dev/null 2>&1 || true
    settings put global stay_on_while_plugged_in "$_so" >/dev/null 2>&1 || true
    echo "AWAKE_RESTORED timeout=$_to stayon=$_so"
    ;;
force-stop)
    need_root
    [ -n "${2:-}" ] || die "用法: force-stop <pkg>"
    am force-stop "$2"
    echo "FORCE_STOPPED $2"
    ;;
launch)
    need_root
    [ -n "${2:-}" ] || die "用法: launch <pkg>"
    am force-stop "$2" >/dev/null 2>&1
    # 先清掉上几轮的结果文件：不清的话宿主可能读到上一轮的 done 行，把没跑完的
    # 这一轮当成已收尾。日志逐行独立追加，进程中途被杀也留得住已产出的行。
    for _f in $(probe_log_candidates "$2"); do
        rm -f "$_f"
    done
    sleep 0.2
    # 广播触发，不起界面：进程被拉起时 Application.onCreate 就把整例检查跑完，
    # 结果写进公共临时目录里的结果文件（logcat 只留一份副本做崩溃取证）。走界面会
    # 被屏幕休眠冻结（isFrozen=true）卡在中途——广播没有这个依赖，也不占前台。
    _out=$(am broadcast -a nsp.probe.RUN -n "$2/nsp.probe.ProbeReceiver" 2>&1)
    echo "$_out"
    case "$_out" in
        *"Broadcast completed"*) echo "TRIGGERED $2" ;;
        *) die "触发 $2 失败" ;;
    esac
    ;;
# 等待探针把 done 行写进结果文件。整轮等待在设备侧完成：宿主一次调用就能拿到
# 结果，不必按秒 dump 整份 logcat（那是上一版验收路径最大的时间黑洞）。
wait-probe-log)
    need_root
    [ -n "${2:-}" ] || die "用法: wait-probe-log <pkg> [timeout_ms]"
    _pkg=$2
    _to=${3:-25000}
    _max=$((_to / 100))
    _n=0
    _gone=0
    while [ "$_n" -lt "$_max" ]; do
        for _f in $(probe_log_candidates "$_pkg"); do
            if [ -f "$_f" ] && grep -q '|step=done|' "$_f" 2>/dev/null; then
                echo "WAIT=done"
                echo "LOG=$_f"
                cat "$_f"
                exit 0
            fi
        done
        if [ -z "$(pid_of "$_pkg")" ]; then
            _gone=$((_gone + 1))
            # 进程没了、done 还没出现：可能正好在收尾，给 0.5s 宽限再判死。
            if [ "$_gone" -ge 5 ]; then
                echo "WAIT=proc_gone"
                break
            fi
        else
            _gone=0
        fi
        sleep 0.1
        _n=$((_n + 1))
    done
    if [ "$_n" -ge "$_max" ]; then
        echo "WAIT=timeout"
    fi
    for _f in $(probe_log_candidates "$_pkg"); do
        if [ -f "$_f" ]; then
            echo "LOG=$_f"
            cat "$_f"
            exit 0
        fi
    done
    echo "LOG=-"
    ;;
probe-log)
    need_root
    [ -n "${2:-}" ] || die "用法: probe-log <pkg>"
    for _f in $(probe_log_candidates "$2"); do
        [ -f "$_f" ] || continue
        echo "===== $_f ====="
        cat "$_f"
    done
    echo "===== END ====="
    ;;
# 等事件通道出现订阅者：下游（MPM）是按退避重连的，守护进程刚起来时它可能还没连上，
# 此刻发生的 media_refresh 会被直接丢弃（无活订阅者不排队）。
wait-subscriber)
    need_root
    _ms=${2:-25000}
    _ticks=$((_ms / 200))
    _i=0
    _line=""
    while [ "$_i" -lt "$_ticks" ]; do
        _line=$(grep -F "事件订阅已登记" "$CFG/log/sys.log" 2>/dev/null | tail -1)
        [ -n "$_line" ] && break
        sleep 0.2
        _i=$((_i + 1))
    done
    if [ -n "$_line" ]; then
        echo "SUBSCRIBER=yes"
        echo "SUBSCRIBER_LINE=$_line"
    else
        echo "SUBSCRIBER=no"
    fi
    ;;
# logcat 里找与事件通道相关的行（只作崩溃/链路证据，不作数据通道）。
logcat-grep)
    need_root
    [ -n "${2:-}" ] || die "用法: logcat-grep <regex>"
    echo "LOGCAT_PATTERN=$2"
    logcat -d -t 4000 2>/dev/null | grep -E "$2" | tail -25
    echo "LOGCAT_GREP_DONE"
    ;;
# 在验证实例自己的 sys.log 里找事件行（宿主断言用）。用固定字符串匹配，不当正则。
sys-log-grep)
    need_root
    [ -n "${2:-}" ] || die "用法: sys-log-grep <text>"
    echo "GREP_PATTERN=$2"
    grep -F -- "$2" "$CFG/log/sys.log" 2>/dev/null | tail -40
    echo "GREP_DONE"
    ;;
# 把验证实例的日志（sys.log / io.log / error.log / verify_injector.out …）复制到
# 一个 shell 身份读得到的目录，供宿主 adb pull 取回。cleanup 会删掉验证根目录，
# 所以这一步必须在清理之前做。
export-logs)
    need_root
    _ex=$VR/export
    rm -rf "$_ex"
    mkdir -p "$_ex" || die "创建导出目录失败"
    for _f in "$CFG"/log/*; do
        [ -f "$_f" ] || continue
        cp -f "$_f" "$_ex/" 2>/dev/null
    done
    chmod 755 "$VR"
    chmod 755 "$_ex"
    chmod 644 "$_ex"/* 2>/dev/null
    echo "EXPORT_DIR=$_ex"
    echo "EXPORT_FILES=$(ls "$_ex" 2>/dev/null | tr '
' ',' | sed 's/,$//')"
    ;;
probe-log-drop)
    need_root
    for _pkg in $PROBE_PKGS; do
        for _f in $(probe_log_candidates "$_pkg"); do
            rm -f "$_f"
        done
    done
    echo "PROBE_LOGS_DROPPED"
    ;;
get-uid)
    need_root
    [ -n "${2:-}" ] || die "用法: get-uid <pkg>"
    _uid=$(stat -c %u "/data/data/$2" 2>/dev/null)
    [ -n "$_uid" ] || _uid=$(dumpsys package "$2" 2>/dev/null | sed -n 's/.*userId=\([0-9][0-9]*\).*/\1/p' | head -1)
    [ -n "$_uid" ] || die "无法取得 $2 的 uid"
    echo "UID=$_uid"
    ;;
check-file)
    need_root
    [ -n "${2:-}" ] || die "用法: check-file <abs-path>"
    case "$2" in
        /data/local/tmp/nsp_verify/*|/data/media/*|/data/Namespace-Proxy/*) ;;
        *) die "check-file 拒绝越界路径: $2" ;;
    esac
    if [ -e "$2" ]; then
        _sz=$(stat -c %s "$2" 2>/dev/null || echo "?")
        echo "EXISTS=1 SIZE=$_sz"
    else
        echo "EXISTS=0 SIZE=0"
    fi
    ;;
read-file)
    need_root
    [ -n "${2:-}" ] || die "用法: read-file <abs-path>"
    case "$2" in
        /data/local/tmp/nsp_verify/*|/data/media/*|/data/Namespace-Proxy/*) ;;
        *) die "read-file 拒绝越界路径: $2" ;;
    esac
    cat "$2" 2>/dev/null || die "读取失败: $2"
    ;;
hash-file)
    need_root
    [ -n "${2:-}" ] || die "用法: hash-file <abs-path>"
    case "$2" in
        /data/local/tmp/nsp_verify/*|/data/media/*|/data/Namespace-Proxy/*) ;;
        *) die "hash-file 拒绝越界路径: $2" ;;
    esac
    if [ -f "$2" ]; then
        echo "SHA=$(sha256sum "$2" | cut -d' ' -f1)"
    else
        echo "SHA=-"
    fi
    ;;
# MediaStore 查询：上传链路的最后一跳（FTP STOR 之后媒体库是否真的建了行）。
# 只在验证链路里读，不写。
media-row)
    need_root
    _pat=${2:-ftp_probe}
    echo "===== media/external/file where _data like %$_pat% ====="
    content query --uri content://media/external/file \
        --projection _id:_data:_display_name:_size \
        --where "_data LIKE '%$_pat%'" 2>&1 | head -20
    echo "===== media/external/images where _data like %$_pat% ====="
    content query --uri content://media/external/images/media \
        --projection _id:_data:_display_name:_size \
        --where "_data LIKE '%$_pat%'" 2>&1 | head -20
    echo "MEDIA_QUERY_DONE"
    ;;
cleanup)
    need_root
    # 独立清理（验证根目录不存在）时，设备上跑着的是生产实例：它不能因为一次清理
    # 就停在那里不回来。先记住清理前的状态，清完再按需拉起来。
    _standalone=0
    if [ ! -d "$VR" ]; then
        _standalone=1
    fi
    stop_all "$DAEMONS" "验证" >/dev/null 2>&1 || true
    if [ -d "$VR" ] && [ ! -L "$VR" ]; then
        rm -rf "$VR" || die "清理 $VR 失败"
    fi
    clean_artifacts
    if [ "$_standalone" = 1 ] && [ -z "$(pid_of injector)" ] && [ -f "$PROD_MOD/service.sh" ]; then
        sh "$PROD_MOD/service.sh" >/dev/null 2>&1 &
        _n=0
        while [ "$_n" -lt 400 ]; do
            [ -n "$(pid_of injector)" ] && break
            sleep 0.1
            _n=$((_n + 1))
        done
        if [ -n "$(pid_of injector)" ]; then
            echo "PROD_RESTARTED injector=$(pid_of injector)"
        else
            die "清理后生产服务未恢复"
        fi
    fi
    echo "CLEANED"
    ;;
dump-logs)
    need_root
    for _f in "$CFG/log/sys.log" "$CFG/log/io.log" "$CFG/log/module_errors.log" "$CFG/log/error.log" "$CFG/log/fuse_crash.log" "$CFG/log/verify_injector.out"; do
        [ -f "$_f" ] || continue
        echo "===== $_f ====="
        tail -200 "$_f"
    done
    for _pkg in $PROBE_PKGS; do
        for _f in $(probe_log_candidates "$_pkg"); do
            [ -f "$_f" ] || continue
            echo "===== $_f ====="
            tail -60 "$_f"
        done
    done
    echo "===== logcat-NSP_PROBE ====="
    logcat -d -v threadtime -s NSP_PROBE:I 2>/dev/null | tail -60
    ;;
status)
    echo "injector=$(pid_of injector)"
    echo "fuse_daemon=$(pid_of fuse_daemon)"
    echo "log_monitor=$(pid_of log_monitor)"
    echo "rule_server=$(pid_of rule_server)"
    if [ -d "$VR" ]; then echo "verify_root=1"; else echo "verify_root=0"; fi
    echo "view_fuse=$(fuse_view_points | tr '\n' ',' | sed 's/,$//')"
    ;;
*)
    echo "用法: $0 {preflight|prepare-dirs|prepare|prepare-app-dirs <pkg>|probe-log-perm <pkg>|reload-config|stop-prod|restore-system-view|start-verify|stop-verify|start-prod|force-stop <pkg>|launch <pkg>|wait-probe-log <pkg> [ms]|probe-log <pkg>|probe-log-drop|export-logs|get-uid <pkg>|check-file <path>|read-file <path>|hash-file <path>|media-row [pat]|race-fixture <pkg>|race-scan [pkg]|keep-awake [timeout] [stayon]|restore-awake [timeout] [stayon]|cleanup|dump-logs|status}" >&2
    exit 2
    ;;
esac
