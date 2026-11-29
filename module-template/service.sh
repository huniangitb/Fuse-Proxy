#!/system/bin/sh
MODDIR=${0%/*}
CONFIG_DIR=/data/Namespace-Proxy
LOG_FILE="$CONFIG_DIR/service.log"
BIN_DIR="$MODDIR/bin"

while [ "$(getprop sys.boot_completed)" != 1 ]; do
    sleep 5
done

export PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/adb/magisk:/system/bin:/system/xbin:$PATH

mkdir -p "$CONFIG_DIR"
chmod 700 "$CONFIG_DIR"

echo "--- service.sh execution started at $(date) ---" > "$LOG_FILE"

if [ ! -f "$BIN_DIR/injector" ]; then
    echo "FATAL: injector not found at $BIN_DIR/injector" >> "$LOG_FILE"
    exit 1
fi

chmod 755 "$BIN_DIR"/* 2>/dev/null

pids=$(pidof injector fuse_daemon log_monitor rule_server)
[ -n "$pids" ] && kill $pids
for i in 1 2 3 4 5; do
    [ -z "$(pidof injector fuse_daemon log_monitor rule_server)" ] && break
    sleep 1
done
pids=$(pidof injector fuse_daemon log_monitor rule_server)
[ -n "$pids" ] && kill -9 $pids
sleep 1

if [ -x "$BIN_DIR/log_monitor" ]; then
    "$BIN_DIR/log_monitor" &
fi
if [ -x "$BIN_DIR/rule_server" ]; then
    "$BIN_DIR/rule_server" &
fi
if [ -x "$BIN_DIR/list.sh" ]; then
    sh "$BIN_DIR/list.sh" &
fi

"$BIN_DIR/injector" --passive --inject-method=v3 >> "$LOG_FILE" 2>&1 &
