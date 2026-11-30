import os
import re
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# 配置
TEMPLATE = "iptv.txt"
SOURCES = [
    "https://raw.githubusercontent.com/CCSH/IPTV/refs/heads/main/live.m3u",
    "https://www.9kds.com/tool/txt/files/yiwu369/ok.txt",
    "file:///github/workspace/my_sources.txt"  # 直接读取你刚建的本地源
]
FFPROBE_TIMEOUT = 6
MAX_WORKERS = 16

def normalize(name):
    name = re.sub(r'[-\s—_（）()【】]', '', name)
    name = name.replace('中央', '').replace('台', '').replace('高清', '').replace('HD', '')
    return name.lower()

def check_url(url):
    try:
        cmd = [
            "ffprobe", "-v", "error", "-rw_timeout", str(FFPROBE_TIMEOUT * 1000000),
            "-show_entries", "format=format_name", "-of", "csv=p=0", url
        ]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=FFPROBE_TIMEOUT)
        return res.returncode == 0
    except Exception:
        return False

def parse_source(url):
    pairs = []
    try:
        if url.startswith('file://'):
            filepath = url.replace('file:///github/workspace/', '')
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                raw_data = f.read().encode('utf-8')
        else:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=15) as response:
                raw_data = response.read()
            
        try:
            text = raw_data.decode('utf-8')
        except UnicodeDecodeError:
            text = raw_data.decode('gbk', errors='ignore')
            
        if '#EXTM3U' in text or '#EXTINF' in text:
            lines = text.splitlines()
            pending_name = None
            for line in lines:
                line = line.strip()
                if line.startswith('#EXTINF'):
                    match = re.search(r',(.*)', line)
                    pending_name = match.group(1) if match else "Unknown"
                elif line and not line.startswith('#') and pending_name:
                    if re.match(r'^(https?|rtsp|rtmp)://', line):
                        pairs.append((pending_name, line))
                    pending_name = None
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split(',', 1)
                if len(parts) == 2 and re.match(r'^(https?|rtsp|rtmp)://', parts[1]):
                    name = parts[0].strip()
                    url = parts[1].strip().split('#')[0].rstrip('?')
                    pairs.append((name, url))
    except Exception as e:
        print(f"下载/解析 {url} 失败: {e}")
    return pairs

def main():
    print("=== 1. 下载并解析源 ===")
    all_pairs = []
    for src in SOURCES:
        print(f"读取: {src}")
        pairs = parse_source(src)
        print(f"  提取到 {len(pairs)} 条记录")
        all_pairs.extend(pairs)

    if not all_pairs:
        print("没有提取到任何源，退出。")
        return

    print(f"总计提取 {len(all_pairs)} 条记录，开始去重和测速...")
    unique_urls = list(set([url for _, url in all_pairs]))
    print(f"去重后共有 {len(unique_urls)} 个待检测 URL")

    print(f"=== 2. 并发检测 URL 有效性 (线程数: {MAX_WORKERS}) ===")
    valid_urls = set()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        results = executor.map(check_url, unique_urls)
        for url, is_valid in zip(unique_urls, results):
            if is_valid:
                valid_urls.add(url)
                
    print(f"检测完成，有效 URL 共 {len(valid_urls)} 个")

    valid_pairs = [(name, url) for name, url in all_pairs if url in valid_urls]

    print("=== 3. 智能分组并生成全新模板 ===")
    # 定义常见的分类前缀，用于自动归类
    categories = {
        "央视频道": ["CCTV", "CGTN", "CETV"],
        "卫视频道": ["卫视", "东南", "深圳", "厦门", "三沙", "兵团", "康巴", "延边", "山东教育"],
        "港澳台": ["凤凰", "TVB", "TVBS", "ViuTV", "八大", "三立", "中天", "中视", "民视", "公视", "东森", "华视", "纬来", "靖天", "靖洋", "龙华", "台视", "无线", "HBO"],
        "影视频道": ["电影", "影院", "影视", "剧场", "港剧", "热剧", "大片", "古装", "喜剧", "动作"],
        "少儿频道": ["卡通", "少儿", "动漫", "动画"],
        "纪录片": ["Discovery", "地理", "自然", "动物", "探索", "求索", "纪实"]
    }
    
    grouped_pairs = {cat: [] for cat in categories}
    grouped_pairs["其他频道"] = []
    used_urls = set()
    final_output = []

    # 对有效源进行去重和归类
    for src_name, src_url in valid_pairs:
        if src_url in used_urls:
            continue
        
        matched_cat = "其他频道"
        for cat, keywords in categories.items():
            if any(kw.lower() in src_name.lower() for kw in keywords):
                matched_cat = cat
                break
        
        grouped_pairs[matched_cat].append((src_name, src_url))
        used_urls.add(src_url)

    # 生成最终的文本内容
    for cat, pairs in grouped_pairs.items():
        if not pairs:
            continue
        final_output.append(f"{cat},#genre#")
        for name, url in pairs:
            # 强制去掉名字里的乱码和多余符号
            clean_name = re.sub(r'[\r\n]', '', name).strip()
            final_output.append(f"{clean_name},{url}")
            print(f"  ✅ {clean_name} -> {url}")
        final_output.append("") # 分组间加空行

    if len(used_urls) < 5:
        print("有效源过少，放弃更新。")
        return

    # ===== 4. 回写全新的 iptv.txt =====
    print(f"=== 4. 生成新的 {TEMPLATE} === (共整理 {len(used_urls)} 个有效频道)")
    with open(TEMPLATE, 'w', encoding='utf-8') as f:
        f.write('\n'.join(final_output))

    print("✅ 全部完成！")

if __name__ == '__main__':
    main()
