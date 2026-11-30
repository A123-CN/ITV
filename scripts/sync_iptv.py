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
    # 加入你的本地文件
    "file:///github/workspace/my_sources.txt" 
]
FFPROBE_TIMEOUT = 6
MAX_WORKERS = 16

def normalize(name):
    # 去除空格、横杠、中文字符，转小写
    name = re.sub(r'[-\s—_]', '', name)
    name = name.replace('中央', '').replace('台', '')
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
        print(f"下载: {src}")
        pairs = parse_source(src)
        print(f"  提取到 {len(pairs)} 条记录")
        all_pairs.extend(pairs)

    if not all_pairs:
        print("没有提取到任何源，退出。")
        return

    print(f"总计提取 {len(all_pairs)} 条记录，开始去重...")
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

    print("=== 3. 匹配模板频道 ===")
    if not os.path.exists(TEMPLATE):
        print(f"找不到 {TEMPLATE}，退出。")
        return

    with open(TEMPLATE, 'r', encoding='gbk', errors='ignore') as f:
        template_lines = f.read().splitlines()

    output_lines = []
    match_count = 0
    used_urls = set() # 记录已经被使用的 URL，防止所有频道都指向同一个源

    for line in template_lines:
        line = line.strip()
        if not line or line.startswith('#'):
            output_lines.append(line)
            continue
            
        parts = line.split(',', 1)
        if len(parts) < 1:
            continue
            
        tpl_name = parts[0].strip()
        tpl_norm = normalize(tpl_name)
        
        best_url = None
        
        # 针对 CCTV 等频道进行精确匹配，避免 CCTV1 匹配到 CCTV10
        for src_name, src_url in valid_pairs:
            if src_url in used_urls:
                continue # 如果这个链接已经被前面的频道用了，跳过
                
            src_norm = normalize(src_name)
            
            # 匹配逻辑优化：
            # 1. 完全相等 (cctv1 == cctv1)
            # 2. 互相包含，但必须有边界限制（比如 cctv1 可以匹配 cctv1综合，但绝不能匹配 cctv10）
            is_match = False
            if src_norm == tpl_norm:
                is_match = True
            elif tpl_norm in src_norm:
                # 检查后面的字符是不是数字，防止 cctv1 匹配 cctv10
                idx = src_norm.find(tpl_norm)
                rest = src_norm[idx + len(tpl_norm):]
                if not rest or not rest[0].isdigit():
                    is_match = True
            elif src_norm in tpl_norm:
                is_match = True
                
            if is_match:
                best_url = src_url
                if best_url.startswith('http://'):
                    break # 优先选 http
                    
        if best_url:
            used_urls.add(best_url)
            output_lines.append(f"{tpl_name},{best_url}")
            print(f"  ✅ {tpl_name} -> {best_url}")
            match_count += 1
        else:
            print(f"  ⚠️ 未匹配或缺少有效源，删除: {tpl_name}")

    print(f"=== 4. 回写模板 === (成功匹配 {match_count} 个)")
    if match_count < 5:
        print("匹配数量过少，放弃更新以保护原文件。")
        return

    with open(TEMPLATE, 'w', encoding='gbk', errors='ignore') as f:
        for line in output_lines:
            f.write(line + '\n')

    print("✅ 全部完成！")

if __name__ == '__main__':
    main()
