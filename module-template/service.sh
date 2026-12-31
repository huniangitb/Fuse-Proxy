#!/system/bin/sh
set -u

MODDIR=${0%/*}
CONFIG_DIR=/data/Namespace-Proxy
LOG_FILE="$CONFIG_DIR/service.log"
BIN_DIR="$MODDIR/bin"

export PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:/system/bin:/system/xbin:$PATH

if ! mkdir -p "$CONFIG_DIR"; then
    echo "FATAL: mkdir $CONFIG_DIR failed" >&2
    exit 1
fi
chmod 700 "$CONFIG_DIR" || echo "WARN: chmod 700 $CONFIG_DIR failed" >> "$LOG_FILE"

{
    echo "============================================================"
    echo "--- service.sh execution started at $(date) (pid=$$) ---"
} >> "$LOG_FILE"

boot_wait=0
while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 5
    boot_wait=$((boot_wait + 5))
    if [ $((boot_wait % 30)) -eq 0 ]; then
        echo "INFO: waiting sys.boot_completed=1 (${boot_wait}s elapsed)" >> "$LOG_FILE"
    fi
done
echo "INFO: sys.boot_completed=1 (waited ${boot_wait}s, crypto=$(getprop ro.crypto.state)/$(getprop ro.crypto.type), ce=$(getprop sys.user.0.ce_available))" >> "$LOG_FILE"

if [ ! -f "$BIN_DIR/injector" ]; then
    echo "FATAL: injector not found at $BIN_DIR/injector" >> "$LOG_FILE"
    exit 1
fi

for f in "$BIN_DIR"/*; do
    [ -f "$f" ] || continue
    chmod 755 "$f" || echo "WARN: chmod 755 $f failed" >> "$LOG_FILE"
done

if [ ! -x "$BIN_DIR/injector" ]; then
    echo "FATAL: injector is not executable at $BIN_DIR/injector" >> "$LOG_FILE"
    exit 1
fi

pids=$(pidof injector fuse_daemon log_monitor rule_server || true)
if [ -n "$pids" ]; then
    echo "INFO: stopping existing processes: $pids" >> "$LOG_FILE"
    kill $pids || echo "WARN: SIGTERM failed for pids: $pids" >> "$LOG_FILE"
    for i in 1 2 3 4 5; do
        [ -z "$(pidof injector fuse_daemon log_monitor rule_server || true)" ] && break
        sleep 1
    done
    pids=$(pidof injector fuse_daemon log_monitor rule_server || true)
    if [ -n "$pids" ]; then
        echo "WARN: force killing remaining processes: $pids" >> "$LOG_FILE"
        kill -9 $pids || echo "WARN: SIGKILL failed for pids: $pids" >> "$LOG_FILE"
        sleep 1
    fi
fi

if [ -x "$BIN_DIR/log_monitor" ]; then
    "$BIN_DIR/log_monitor" &
    echo "INFO: started log_monitor (pid=$!)" >> "$LOG_FILE"
else
    echo "WARN: log_monitor missing or not executable at $BIN_DIR/log_monitor" >> "$LOG_FILE"
fi
if [ -x "$BIN_DIR/rule_server" ]; then
    "$BIN_DIR/rule_server" &
    echo "INFO: started rule_server (pid=$!)" >> "$LOG_FILE"
else
    echo "WARN: rule_server missing or not executable at $BIN_DIR/rule_server" >> "$LOG_FILE"
fi
if [ -x "$BIN_DIR/list.sh" ]; then
    sh "$BIN_DIR/list.sh" &
    echo "INFO: started list.sh (pid=$!)" >> "$LOG_FILE"
fi

"$BIN_DIR/injector" --passive --inject-method=v3 >> "$LOG_FILE" 2>&1 &
inj_pid=$!
sleep 1
if kill -0 "$inj_pid" 2>/dev/null; then
    echo "INFO: injector running (pid=$inj_pid)" >> "$LOG_FILE"
else
    echo "ERROR: injector exited immediately after launch (pid=$inj_pid)" >> "$LOG_FILE"
fi
