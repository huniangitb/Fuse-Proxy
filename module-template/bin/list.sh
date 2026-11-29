#!/system/bin/sh
DEX_FILE="$(dirname "$0")/list_apps.dex"
OUTPUT_DIR="/data/Namespace-Proxy/"
OUTPUT_FILE="$OUTPUT_DIR/list.config"
/system/bin/app_process64 -Djava.class.path="$DEX_FILE" / Main -u 2>/dev/null > "$OUTPUT_FILE"
