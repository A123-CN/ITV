#!/usr/bin/env bash
set -uo pipefail

# ===== 配置 =====
TEMPLATE="iptv.txt"
WORK="/tmp/iptv_sync"
PARALLEL=8
FFPROBE_TIMEOUT=6
MIN_LINES=5
mkdir -p "$WORK"

# ===== 工具函数 =====
normalize() {
  echo "$1" | sed 's/[[:space:]]//g' | sed 's/-//g' | tr 'A-Z' 'a-z'
}

# 检测文件格式
detect_format() {
  local f="$1"
  if head -c 200 "$f" | grep -qi '#EXTM3U\|#EXTINF'; then
    echo "m3u"
  else
    echo "txt"
  fi
}

# 自动识别编码并转换为 UTF-8
convert_to_utf8() {
  local f="$1"
  if iconv -f UTF-8 -t UTF-8 "$f" >/dev/null 2>&1; then
    cat "$f" # 本身就是 UTF-8
  else
    iconv -f GBK -t UTF-8 -c "$f" 2>/dev/null || cat "$f" # 强制转 UTF-8
  fi
}

# m3u -> "频道名,URL"
parse_m3u() {
  local f="$1"
  convert_to_utf8 "$f" | awk '
    /^#EXTINF/ {
      name=$0
      sub(/^#EXTINF[^,]*,/, "", name)
      gsub(/^[ \t]+|[ \t]+$/, "", name)
      if (name=="" && match($0, /tvg-name="[^"]*"/)) {
        name=substr($0, RSTART+10, RLENGTH-11)
      }
      pending=name
      next
    }
    /^[^#]/ && pending!="" {
      url=$0
      gsub(/\r$/, "", url)
      gsub(/^[ \t]+|[ \t]+$/, "", url)
      if (url ~ /^(https?|rtsp|rtmp):\/\//) {
        gsub(/,/, "", pending)
        print pending "," url
      }
      pending=""
    }
  '
}

# txt -> "频道名,URL"
parse_txt() {
  local f="$1"
  convert_to_utf8 "$f" | sed 's/\r$//' | awk -F',' '
    /^[[:space:]]*#/ { next }
    NF>=2 && $2 ~ /^(https?|rtsp|rtmp):\/\// {
      name=$1
      gsub(/^[ \t]+|[ \t]+$/, "", name)
      url=$2
      gsub(/^[ \t]+|[ \t]+$/, "", url)
      sub(/#.*/, "", url)
      sub(/\?$/, "", url)
      gsub(/,/, "", name)
      print name "," url
    }
  '
}

# 检测 URL（0=有效）
check_url() {
  local url="$1"
  if timeout "$FFPROBE_TIMEOUT" ffprobe -v error \
      -rw_timeout $((FFPROBE_TIMEOUT*1000000)) \
      -show_entries format=format_name -of csv=p=0 \
      "$url" 2>/dev/null | grep -q .; then
    return 0
  fi
  if echo "$url" | grep -q '^https\?://'; then
    if curl -sI -o /dev/null -w '%{http_code}' --max-time "$FFPROBE_TIMEOUT" "$url" 2>/dev/null \
        | grep -qE '^(200|206|302|301)$'; then
      return 0
    fi
  fi
  return 1
}

# ===== 1. 下载并解析 =====
echo "=== 下载源 ==="
SOURCES=(
  "https://raw.githubusercontent.com/CCSH/IPTV/refs/heads/main/live.m3u"
  "https://www.9kds.com/tool/txt/files/yiwu369/ok.txt"
)

> "$WORK/all_pairs.txt"
for src in "${SOURCES[@]}"; do
  echo "下载: $src"
  tmp="$WORK/$(echo "$src" | md5sum | cut -d' ' -f1)"
  if curl -fsSL --connect-timeout 30 --max-time 120 "$src" -o "$tmp"; then
    fmt=$(detect_format "$tmp")
    echo "  格式: $fmt"
    if [ "$fmt" = "m3u" ]; then
      parse_m3u "$tmp" >> "$WORK/all_pairs.txt"
    else
      parse_txt "$tmp" >> "$WORK/all_pairs.txt"
    fi
  else
    echo "  ⚠️ 下载失败: $src"
  fi
done

TOTAL=$(wc -l < "$WORK/all_pairs.txt")
echo "共解析出 $TOTAL 条频道-URL 记录"
if [ "$TOTAL" -eq 0 ]; then
  echo "❌ 没有任何记录，终止以免清空模板"
  exit 1
fi

# ===== 2. 并行检测 =====
echo "=== 检测 URL 有效性（并行 $PARALLEL）==="
export -f check_url
export FFPROBE_TIMEOUT

cut -d',' -f2- "$WORK/all_pairs.txt" | sort -u > "$WORK/unique_urls.txt"
> "$WORK/valid_urls.txt"

cat "$WORK/unique_urls.txt" | \
  xargs -P "$PARALLEL" -I{} bash -c '
    url="$1"
    if check_url "$url"; then echo "$url"; fi
  ' _ {} 2>/dev/null >> "$WORK/valid_urls.txt" || true

VALID_CNT=$(wc -l < "$WORK/valid_urls.txt")
echo "有效 URL: $VALID_CNT / $(wc -l < "$WORK/unique_urls.txt")"

# ===== 3. 匹配模板 =====
echo "=== 匹配模板频道 ==="
> "$WORK/url_map.txt"

awk -F',' 'NR==FNR{v[$0];next} ($2 in v){print}' \
  "$WORK/valid_urls.txt" "$WORK/all_pairs.txt" > "$WORK/valid_pairs.txt"

# 读模板，逐频道找最佳匹配（模板本身是 GBK，先转成 UTF-8 读取）
iconv -f GBK -t UTF-8 -c "$TEMPLATE" | sed 's/\r$//' | grep -v '^#' | grep -v '^$' | while IFS= read -r line; do
  tpl_name=$(echo "$line" | cut -d',' -f1 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  [ -z "$tpl_name" ] && continue
  tpl_norm=$(normalize "$tpl_name")

  # 升级版的模糊匹配：双向包含
  match=$(awk -F',' -v tn="$tpl_norm" '
    function norm(s,  r){ 
      r=s
      gsub(/[[:space:]]|-|—|_/,"",r)
      gsub(/中央/,"",r)
      gsub(/台/,"",r)
      r=tolower(r)
      return r 
    }
    {
      sn=norm($1)
      hit=0
      if (sn==tn) hit=1
      else if (index(sn,tn)>0) hit=1
      else if (index(tn,sn)>0) hit=1
      
      if (hit) {
        url=$2
        p=99
        if (url ~ /^http:\/\//) p=1
        else if (url ~ /^rtsp:\/\//) p=2
        else if (url ~ /^https:\/\//) p=3
        print p "|" url
      }
    }
  ' "$WORK/valid_pairs.txt" | sort -t'|' -k1,1n | head -1)

  if [ -n "$match" ]; then
    best_url=${match#*|}
    echo "$tpl_name,$best_url" >> "$WORK/url_map.txt"
    echo "  ✅ $tpl_name -> $best_url"
  else
    echo "  ⚠️ 未匹配，将删除: $tpl_name"
  fi
done

echo "匹配成功: $(wc -l < "$WORK/url_map.txt") 个频道"

# ===== 4. 回写（未匹配删行，保持 GBK 编码）=====
echo "=== 回写 $TEMPLATE ==="
iconv -f GBK -t UTF-8 -c "$TEMPLATE" > "$WORK/template_utf8.txt" || true
> "$WORK/template_new_utf8.txt"

while IFS= read -r line; do
  if echo "$line" | grep -qE '^[[:space:]]*(#|$)'; then
    echo "$line" >> "$WORK/template_new_utf8.txt"
    continue
  fi
  ch=$(echo "$line" | cut -d',' -f1 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  url=$(awk -F',' -v c="$ch" '$1==c{print $2; exit}' "$WORK/url_map.txt")
  if [ -n "$url" ]; then
    echo "$ch,$url" >> "$WORK/template_new_utf8.txt"
  fi
done < "$WORK/template_utf8.txt"

NEW_LINES=$(wc -l < "$WORK/template_new_utf8.txt")
if [ "$NEW_LINES" -lt "$MIN_LINES" ]; then
  echo "❌ 输出行数过少 ($NEW_LINES < $MIN_LINES)，放弃更新"
  exit 1
fi

iconv -f UTF-8 -t GBK -c "$WORK/template_new_utf8.txt" > "$TEMPLATE" || true
echo "✅ 完成，共 $NEW_LINES 行，已保存并保持 GBK 编码"
