SKIPUNZIP=0

API=$(getprop ro.build.version.sdk)
if [ -z "$API" ] || [ "$API" -lt 31 ]; then
    abort "❌ 此模块需要 Android 12 (API 级别 31) 或更高版本。当前 API 级别: ${API:-未知}"
fi
ui_print "✓ 检测到 API 级别: $API（符合要求）"

CONF_DIR=/data/Namespace-Proxy

if [ -d "$CONF_DIR" ] && [ "$(ls -A "$CONF_DIR")" ]; then
    ui_print "检测到已有配置，跳过模板安装"
    rm -rf "$MODPATH/conf"
else
    ui_print "正在安装默认配置"
    mkdir -p "$CONF_DIR"
    mv "$MODPATH"/conf/* "$CONF_DIR/"
    chmod -R 644 "$CONF_DIR"
    rmdir "$MODPATH/conf"
fi

if [ -d "$MODPATH/bin/modules" ] && [ "$(ls -A "$MODPATH/bin/modules" 2>/dev/null)" ]; then
    ui_print "正在安装规则模块: $(ls "$MODPATH/bin/modules")"
    for d in "$MODPATH"/bin/modules/*; do
        [ -d "$d" ] || continue
        name=$(basename "$d")
        mkdir -p "$CONF_DIR/modules/$name"
        for f in "$d"/*; do
            [ -f "$f" ] || continue
            cp -f "$f" "$CONF_DIR/modules/$name/$(basename "$f")"
        done
    done
fi
rm -rf "$MODPATH/bin/modules"
rm -rf "$CONF_DIR/modules/basic_rules"

if [ -f /data/adb/magisk/magisk64 ] || [ -f /data/adb/magisk/magisk32 ]; then
    ENV_TYPE=Magisk
elif [ -f /data/adb/apd ] || [ -f /data/adb/ap/bin/apd ]; then
    ENV_TYPE=APatch
elif [ -f /data/adb/ksu/ksud ] || [ -f /data/adb/ksud ]; then
    ENV_TYPE=KernelSU
else
    ENV_TYPE=Unknown
fi
ui_print "检测到环境: $ENV_TYPE"

case "$ENV_TYPE" in
    Magisk|APatch)
        chmod 0755 "$MODPATH/bin/list.sh"
        ;;
    KernelSU)
        ui_print "KernelSU环境，跳过应用列表生成"
        rm -f "$MODPATH/bin/list.sh" "$MODPATH/bin/list_apps.dex"
        ;;
    *)
        ui_print "未检测到已知Root环境"
        rm -f "$MODPATH/bin/list.sh" "$MODPATH/bin/list_apps.dex"
        ;;
esac

ui_print "===== 注入方法选择（5 秒内） ====="
ui_print "  按【音量上键】= 全局挂载（--inject-method=v3，含系统应用）"
ui_print "  按【音量下键】或超时 = 逐应用挂载（v1）"
if command -v timeout >/dev/null 2>&1; then
    key=$(timeout 5 getevent -lqc 1 2>/dev/null | grep -oE 'KEY_VOLUME(UP|DOWN)' | head -1)
else
    key=$(getevent -lqc 1 2>/dev/null | grep -oE 'KEY_VOLUME(UP|DOWN)' | head -1)
fi
if [ "$key" = KEY_VOLUMEUP ]; then
    ui_print "✓ 已选择：全局挂载（--inject-method=v3）"
else
    ui_print "✓ 已选择：逐应用挂载（v1，音量下键/超时）"
    sed -i 's/ --inject-method=v[123]//g' "$MODPATH/service.sh"
fi

ui_print "===== 重启后生效 ====="
ui_print "  Zygisk 组件（zygisk/*.so）只在 zygote 启动时加载，"
ui_print "  安装后新的组件要等系统框架重启才会被所有应用用上，"
ui_print "  重启之前新旧组件可能并存。"
ui_print "  请先在Root管理器里软重启系统框架（或执行 su -c \"stop; start\"），"
ui_print "  不行就直接重启设备。"

ui_print "安装完成"
set_perm_recursive "$MODPATH" 0 0 0755 0755
