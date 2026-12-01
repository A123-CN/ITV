#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
234iptv 直播逆向播放器（单文件 / 纯标准库 / 零依赖）
====================================================
逆向要点（都已在代码里实现）：
  1. 频道列表：https://m.234iptv.com/?tid=<tv|ty|ys|ws|gt>  正则取 ?act=play&tid=&id=
  2. 播放页把真实地址做了 3 层混淆：
       真实 URL --base64--> XOR(key+salt) --reverse--> base64 --> 塞进 <option value>
     变量名 / 函数名 / salt / 32 位 token 每次都随机，所以必须从 DOM 上下文反向定位：
     拿 replace("token=" ...) 那段函数找到 key 变量与 token 变量，
     再从 `var A=""; var B="...".split("").reverse().join("")...` 里还原字符串。
  3. 解密顺序（与网页 JS 完全一致）：
       v[::-1] -> 自定义 base64 解码 -> 逐字节 XOR(key+salt) -> 自定义 base64 解码
       -> token 替换 -> 去掉 key 残片
  4. 解出来的是 p.iptv200.com/play.php?token=...&tid=&id=&p=<线路号>&type=.flv
     请求它 302 跳到 t<N>.iptv200.com:8443/live/<别名>.flv?sign=<ts>-<md5>
     这就是可直接喂给 mpv / VLC / ffmpeg / 浏览器的真流（FLV 直播）。
  5. token 有时效，必须现取现用 —— 所有播放入口（本机播放器、M3U、Web、代理）
     都在请求瞬间重新解析，不做长缓存。

用法：
  python3 fj_iptv.py list                       # 频道列表
  python3 fj_iptv.py list -c tv -q 翡翠          # 分类 / 搜索
  python3 fj_iptv.py url TVB翡翠台               # 打印可播真实地址
  python3 fj_iptv.py play TVB翡翠台              # 本机播放器直接看
  python3 fj_iptv.py m3u tv.m3u                 # 播放列表（指向自建服务）
  python3 fj_iptv.py m3u tv.m3u --direct        # 播放列表（直链）
  python3 fj_iptv.py serve --port 8080          # 自建 Web 电视，手机/电视浏览器直接看
  python3 fj_iptv.py check -c tv                # 批量测活
  python3 fj_iptv.py epg TVB翡翠台               # 当天节目单
"""

import os
import re
import sys
import json
import time
import hashlib
import html as htmllib
import socket
import ipaddress
import shutil
import argparse
import threading
import subprocess
import urllib.parse
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

__version__ = "1.0"

SITE = "https://m.234iptv.com/"
HOME = SITE + "?act=home"
REFERER = SITE
UA = ("Mozilla/5.0 (Linux; Android 13; TQ3A.230805.001) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36")

CATS = [("tv", "綜合"), ("ty", "體育"), ("ys", "央視"), ("ws", "衛視"), ("gt", "港澳台")]
CATNAME = dict(CATS)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_FILE = os.path.join(BASE_DIR, "channels_cache.json")
CACHE_TTL = 3600 * 6

def proxy_allowed(url):
    """代理白名单：只挡内网/回环（防本机 SSRF），公网 CDN 一律放行"""
    try:
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        infos = socket.getaddrinfo(p.hostname, None)
        for fam, _t, _p, _c, sa in infos:
            ip = ipaddress.ip_address(sa[0].split("%")[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return False
        return True
    except Exception:
        return False

# ---------------------------------------------------------------- 基础网络

def _headers(referer=REFERER, extra=None):
    h = {
        "User-Agent": UA,
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if referer:
        h["Referer"] = referer
    if extra:
        h.update(extra)
    return h


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener()
_OPENER_NR = urllib.request.build_opener(_NoRedirect)


def open_url(url, referer=REFERER, timeout=20, redirect=True, extra=None):
    req = urllib.request.Request(url, headers=_headers(referer, extra))
    op = _OPENER if redirect else _OPENER_NR
    return op.open(req, timeout=timeout)


def get_text(url, retries=2, **kw):
    last = None
    for i in range(retries + 1):
        try:
            r = open_url(url, **kw)
            raw = r.read(12 << 20)
            enc = "utf-8"
            ct = r.headers.get("Content-Type", "")
            m = re.search(r"charset=([\w-]+)", ct, re.I)
            if m:
                enc = m.group(1)
            txt = raw.decode(enc, "replace")
            if txt.startswith("\ufeff"):
                txt = txt[1:]
            return txt
        except Exception as e:          # 网络抖动 / Cloudflare 限速
            last = e
            time.sleep(0.6 * (i + 1))
    raise last

# ------------------------------------------------- 网站自定义 base64 解码器

_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_IDX = {c: i for i, c in enumerate(_B64)}


def b64js(data):
    """完全照搬网页里那个 blidh()/oenla() 解码实现（'=' 也在字母表内）"""
    if isinstance(data, bytes):
        data = data.decode("latin1")
    out = bytearray()
    i, n = 0, len(data)
    while i + 3 < n:
        h1 = _IDX.get(data[i], -1)
        h2 = _IDX.get(data[i + 1], -1)
        h3 = _IDX.get(data[i + 2], -1)
        h4 = _IDX.get(data[i + 3], -1)
        i += 4
        if h1 < 0 or h2 < 0:
            break
        bits = ((h1 & 63) << 18) | ((h2 & 63) << 12) | ((h3 & 63) << 6) | (h4 & 63)
        a1 = (bits >> 16) & 0xFF
        a2 = (bits >> 8) & 0xFF
        a3 = bits & 0xFF
        if h3 == 64:
            out.append(a1)
        elif h4 == 64:
            out += bytes((a1, a2))
        elif h3 >= 0 and h4 >= 0:
            out += bytes((a1, a2, a3))
        else:
            break
    return bytes(out)

# --------------------------------------------------------- 混淆脚本反向定位

_LIT_RE = re.compile(r'"([^"]*)"(\s*\.split\(""\)\s*\.reverse\(\)\s*\.join\(""\))?')


def _eval_concat(expr):
    """把 "a"+"b".split("").reverse().join("")+... 求值"""
    buf = []
    for lit, rev in _LIT_RE.findall(expr):
        buf.append(lit[::-1] if rev.strip() else lit)
    return "".join(buf)


def extract_secrets(page):
    """从播放页抠出 (key, token, hukup, salt)；变量名随机，靠上下文定位"""
    scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", page)
    keyvar = tokvar = hukvar = None

    for js in scripts:
        if not re.search(r'replace\(\s*"token="', js):
            continue
        m = re.search(r"(\w+)\s*=\s*\w+\(\s*\w+\s*,\s*(\w+)\s*\)", js)
        if m:
            keyvar = m.group(2)
        m = re.search(r'replace\(\s*"token="\s*\+\s*(\w+)\s*,\s*"token="\s*\+\s*(\w+)\s*\)', js)
        if m:
            hukvar, tokvar = m.group(1), m.group(2)
        break

    concat, hexes = {}, {}
    for js in scripts:
        for m in re.finditer(r'var\s+(\w+)\s*=\s*""\s*;\s*var\s+(\w+)\s*=\s*([^;]+);', js):
            val = _eval_concat(m.group(3))
            concat[m.group(1)] = val
            concat[m.group(2)] = val
        for m in re.finditer(r'\b(\w+)\s*=\s*"([0-9a-fA-F]{32})"', js):
            hexes.setdefault(m.group(1), m.group(2))

    if keyvar not in concat:
        keyvar = next(iter(concat), None)
    if tokvar not in concat:
        pool = [k for k in concat if k != keyvar]
        tokvar = pool[-1] if pool else keyvar
    if not hukvar or hukvar not in hexes:
        hukvar = next(iter(hexes), None)

    salt = ""
    m = re.search(r'key\s*=\s*key\s*\+\s*"([^"]+)"', page)
    if m:
        salt = m.group(1)
    else:
        m = re.search(r'"([0-9a-f]{16})"\s*[;,]?\s*len\s*=', page)
        salt = m.group(1) if m else ""

    return concat.get(keyvar, ""), concat.get(tokvar, ""), hexes.get(hukvar, ""), salt


def decode_line(value, key, token, hukup, salt):
    raw = b64js(value[::-1])
    k = (key + salt).encode("latin1", "ignore")
    if not raw or not k:
        return ""
    x = bytes(b ^ k[i % len(k)] for i, b in enumerate(raw))
    url = b64js(x).decode("utf-8", "replace")
    if hukup and token:
        url = url.replace("token=" + hukup, "token=" + token)
    if key:
        url = url.replace(key, "")
    return url.strip()

# --------------------------------------------------------------- 频道/线路

def _parse_channel_links(page, tid_hint=None):
    out = []
    for m in re.finditer(r'href="\?act=play&(?:amp;)?tid=([a-z]+)&(?:amp;)?id=(\d+)"[^>]*>([^<]+)<', page):
        tid, cid, name = m.group(1), m.group(2), htmllib.unescape(m.group(3)).strip()
        if not name:
            continue
        if tid_hint and tid != tid_hint:
            continue
        out.append({"tid": tid, "id": cid, "name": name})
    seen, uniq = set(), []
    for c in out:
        k = (c["tid"], c["id"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(c)
    return uniq


def fetch_channels(force=False, verbose=True):
    """抓全部频道（带磁盘缓存）"""
    if not force and os.path.exists(CACHE_FILE):
        try:
            st = os.stat(CACHE_FILE)
            if time.time() - st.st_mtime < CACHE_TTL:
                with open(CACHE_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if data.get("channels"):
                    if verbose:
                        print("[i] 读取频道缓存 %d 个（%s）" %
                              (len(data["channels"]),
                               time.strftime("%m-%d %H:%M", time.localtime(st.st_mtime))))
                    return data["channels"]
        except Exception:
            pass

    channels = []
    jobs = [(t, "%s?tid=%s" % (SITE, t)) for t, _ in CATS] + [("tv", HOME)]

    def one(job):
        tid, url = job
        try:
            return _parse_channel_links(get_text(url))
        except Exception as e:
            if verbose:
                print("[!] %s 抓取失败: %s" % (url, e))
            return []

    with ThreadPoolExecutor(max_workers=3) as ex:
        for res in ex.map(one, jobs):
            channels.extend(res)

    seen, final = set(), []
    for c in channels:
        k = (c["tid"], c["id"])
        if k in seen:
            continue
        seen.add(k)
        c["cat"] = CATNAME.get(c["tid"], c["tid"])
        final.append(c)

    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump({"ts": int(time.time()), "channels": final}, f,
                      ensure_ascii=False, indent=1)
    except Exception:
        pass
    if verbose:
        print("[i] 抓到频道 %d 个" % len(final))
    return final


def find_channels(channels, query):
    """支持 'tv/24'、'24'、'TVB翡翠台'、模糊关键字"""
    q = (query or "").strip()
    if not q:
        return []
    m = re.match(r"^([a-z]{2})\s*/\s*(\d+)$", q, re.I)
    if m:
        return [c for c in channels if c["tid"] == m.group(1).lower() and c["id"] == m.group(2)]
    if q.isdigit():
        hit = [c for c in channels if c["id"] == q]
        if hit:
            return hit
    exact = [c for c in channels if c["name"] == q]
    if exact:
        return exact
    low = q.lower()
    sub = [c for c in channels if low in c["name"].lower()]
    if sub:
        return sub
    return [c for c in channels if all(ch in c["name"] for ch in q)]


def fetch_play_page(tid, cid):
    return get_text("%s?act=play&tid=%s&id=%s" % (SITE, tid, cid))


def play_lines(tid, cid):
    """返回 [(线路号, 线路名, play.php 地址)]"""
    page = fetch_play_page(tid, cid)
    key, token, hukup, salt = extract_secrets(page)
    if not key:
        return []
    out = []
    for i, m in enumerate(re.finditer(r'<option\s+value="([^"]+)"[^>]*>([^<]*)</option>', page)):
        name = htmllib.unescape(m.group(2)).strip() or ("线路%d" % (i + 1))
        url = decode_line(m.group(1), key, token, hukup, salt)
        if url:
            out.append((i + 1, name, url))
    return out


def parse_epg(page):
    """节目单：<li data-role="list-divider">…節目預告</li> 后跟 <li><span>HH:MM 节目</span></li>"""
    try:
        seg = page.split("節目預告", 1)
        if len(seg) < 2:
            seg = page.split("节目预告", 1)
        if len(seg) < 2:
            return []
        items = []
        for m in re.finditer(r"<li[^>]*>\s*<span>([^<]+)</span>", seg[1]):
            t = htmllib.unescape(m.group(1)).strip()
            if t:
                items.append(t)
        return items[:200]
    except Exception:
        return []


def resolve_play(play_url, timeout=15):
    """play.php -> 302 -> 真流地址"""
    try:
        r = open_url(play_url, referer=REFERER, timeout=timeout, redirect=False)
        loc = r.headers.get("Location")
        try:
            body = r.read(4096).decode("utf-8", "replace")
        except Exception:
            body = ""
        if loc:
            return urllib.parse.urljoin(play_url, loc)
        m = re.search(r'(https?://[^\s"\'<>]+?\.(?:m3u8|flv)(?:\?[^\s"\'<>]*)?)', body)
        return m.group(1) if m else ""
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location") if e.headers else None
        return urllib.parse.urljoin(play_url, loc) if loc else ""
    except Exception:
        return ""


def guess_type(url):
    p = urllib.parse.urlparse(url).path.lower()
    for ext in ("m3u8", "flv", "mp4", "ts"):
        if p.endswith("." + ext):
            return ext
    return "flv"


def probe_alive(url, timeout=8):
    """快速测活：FLV 看魔数 / M3U8 看 #EXTM3U"""
    try:
        req = urllib.request.Request(url, headers=_headers("https://p.iptv200.com/"))
        r = _OPENER.open(req, timeout=timeout)
        ctype = (r.headers.get("Content-Type") or "").lower()
        head = r.read(2048)
        r.close()
        if "mpegurl" in ctype or url.lower().split("?")[0].endswith(".m3u8"):
            return head.lstrip().startswith(b"#EXTM3U") or b"#EXTM3U" in head[:512]
        if "flv" in ctype or head[:3] == b"FLV":
            return True
        return len(head) > 0
    except Exception:
        return False


def best_stream(tid, cid, line=None, verify=True, verbose=False):
    """挑一条能播的线路 -> (真流地址, 线路号, 类型)"""
    lines = play_lines(tid, cid)
    if not lines:
        return "", 0, ""
    if line:
        picked = [l for l in lines if l[0] == line]
        if picked:
            lines = picked
    for no, name, purl in lines:
        target = resolve_play(purl)
        if not target:
            continue
        if verify and not probe_alive(target):
            if verbose:
                print("    - 线路%d 不可用" % no)
            continue
        return target, no, guess_type(target)
    target = resolve_play(lines[0][2])
    return target, lines[0][0], guess_type(target) if target else ""

# ------------------------------------------------------------------ 播放

def which_players():
    return {n: shutil.which(n) for n in ("mpv", "vlc", "cvlc", "ffplay", "mplayer")
            if shutil.which(n)}


def launch_player(url, player="auto", title=""):
    players = which_players()
    if player == "auto":
        for cand in ("mpv", "vlc", "cvlc", "ffplay"):
            if players.get(cand):
                player = cand
                break
        else:
            player = "android"
    if player == "mpv":
        cmd = ["mpv", "--force-window=yes", "--cache=yes", "--demuxer-max-bytes=64M",
               "--title=" + (title or "234iptv"), url]
    elif player in ("vlc", "cvlc"):
        cmd = [player, "--network-caching=1500", url]
    elif player == "ffplay":
        cmd = ["ffplay", "-loglevel", "error", "-autoexit", url]
    elif player == "android":
        cmd = ["am", "start", "-a", "android.intent.action.VIEW", "-d", url]
    else:
        cmd = [player, url]
    print("[>] 播放: %s" % " ".join(cmd))
    try:
        return subprocess.Popen(cmd)
    except FileNotFoundError:
        print("[!] 没有 %s；装 mpv/vlc/ffplay，或用 serve 模式在浏览器看" % player)
        return None

# ------------------------------------------------------------- M3U 播放列表

def build_m3u(channels, out_path, direct=False, host="127.0.0.1", port=8080,
              concurrency=6, limit=None, cat=None):
    pool = [c for c in channels if (not cat or c["tid"] == cat)]
    if limit:
        pool = pool[:limit]
    lines = ["#EXTM3U"]
    if direct:
        print("[i] 直链模式：逐台解析 %d 个频道（token 有时效，过期重跑即可）…" % len(pool))

        def one(c):
            try:
                url, _no, _typ = best_stream(c["tid"], c["id"], verify=False)
                return c, url
            except Exception:
                return c, ""

        done = 0
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            futs = [ex.submit(one, c) for c in pool]
            for fu in as_completed(futs):
                c, url = fu.result()
                done += 1
                if done % 10 == 0:
                    print("    …%d/%d" % (done, len(pool)))
                if not url:
                    continue
                lines.append('#EXTINF:-1 tvg-id="%s.%s" tvg-name="%s" group-title="%s",%s'
                             % (c["tid"], c["id"], c["name"], c["cat"], c["name"]))
                lines.append(url)
    else:
        base = "http://%s:%d" % (host, port)
        print("[i] 中转模式：列表指向 %s/watch/…（自动取源 + 续期 + 分片缓存，先 serve 起服务）" % base)
        for c in pool:
            lines.append('#EXTINF:-1 tvg-id="%s.%s" tvg-name="%s" group-title="%s",%s'
                         % (c["tid"], c["id"], c["name"], c["cat"], c["name"]))
            lines.append("%s/watch/%s/%s" % (base, c["tid"], c["id"]))
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("[√] 已写入 %s（%d 条）" % (out_path, sum(1 for l in lines if l.startswith("#EXTINF"))))

# -------------------------------------------------------------- Web 服务

PAGE_TMPL = r"""<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FJ-IPTV 直播</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0d1117;color:#e6edf3;font:14px/1.5 -apple-system,"PingFang SC","Microsoft Yahei",sans-serif}
header{display:flex;align-items:center;gap:10px;padding:10px 14px;background:#161b22;border-bottom:1px solid #21262d;position:sticky;top:0;z-index:9}
header h1{font-size:15px;margin:0;color:#58a6ff;font-weight:600;white-space:nowrap}
#q{flex:1;min-width:80px;padding:7px 10px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;outline:none}
.wrap{display:flex;min-height:calc(100vh - 48px)}
aside{width:270px;flex:0 0 270px;overflow:auto;border-right:1px solid #21262d;max-height:calc(100vh - 48px)}
.cat{padding:8px 14px;color:#8b949e;font-size:12px;letter-spacing:1px;background:#11161d;position:sticky;top:0}
.ch{padding:9px 14px;cursor:pointer;border-bottom:1px solid #161b22;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ch:hover{background:#1c2128}
.ch.on{background:#1f6feb33;color:#79c0ff;border-left:3px solid #58a6ff;padding-left:11px}
main{flex:1;padding:12px;min-width:0}
video{width:100%;aspect-ratio:16/9;background:#000;border-radius:10px;outline:none}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0;align-items:center}
button{padding:7px 12px;border-radius:8px;border:1px solid #30363d;background:#21262d;color:#c9d1d9;cursor:pointer;font-size:13px}
button:hover{background:#30363d}
button.on{background:#238636;border-color:#2ea043;color:#fff}
#st{color:#8b949e;font-size:12px;margin-left:6px}
#info{margin-top:8px;color:#8b949e;font-size:12px;word-break:break-all}
#info a{color:#58a6ff}
table{border-collapse:collapse;font-size:12px;color:#8b949e;width:100%;margin-top:6px}
td{padding:2px 6px;border-bottom:1px solid #161b22;vertical-align:top}
td:first-child{width:56px;color:#79c0ff;white-space:nowrap}
#epg{max-height:190px;overflow:auto;margin-top:10px}
@media(max-width:720px){.wrap{flex-direction:column}aside{width:100%;flex:none;max-height:38vh;border-right:0;border-bottom:1px solid #21262d}}
</style></head>
<body>
<header><h1>◉ FJ-IPTV</h1><input id="q" placeholder="搜索频道…"></header>
<div class="wrap">
<aside id="list"></aside>
<main>
  <video id="v" controls autoplay muted playsinline></video>
  <div class="bar">
    <button id="btnReload">重新解析</button>
    <button id="btnProxy" class="on">中转模式 ✔</button>
    <button id="btnNext">换线路</button>
    <button id="q0" class="on">原画</button>
    <button id="q720">720p</button>
    <button id="q480">480p</button>
    <span id="st">选一个频道</span>
  </div>
  <div id="info"></div>
  <div id="epg"></div>
</main>
</div>
<script src="https://cdn.jsdelivr.net/npm/mpegts.js@1.8.0/dist/mpegts.js"></script>
<script src="https://cdn.jsdelivr.net/npm/hls.js@1.5.17/dist/hls.min.js"></script>
<script>
let CH=[], cur=null, lines=[], mpeg=null, hls=null, useProxy=true, lineNo=0, curUrl='', curType='', quality=0, retries=0;
const $=s=>document.querySelector(s);
const v=$('#v');

function setStatus(t){$('#st').textContent=t;}
async function loadChannels(){
  const r=await fetch('/api/channels'); const d=await r.json(); CH=d.channels||[]; render();
}
function render(){
  const q=$('#q').value.trim().toLowerCase();
  const list=$('#list'); list.innerHTML='';
  let last='';
  CH.filter(c=>!q||c.name.toLowerCase().includes(q)).forEach(c=>{
    if(c.cat!==last){const d=document.createElement('div');d.className='cat';d.textContent=c.cat;list.appendChild(d);last=c.cat;}
    const e=document.createElement('div');e.className='ch';e.textContent=c.name;
    e.dataset.tid=c.tid;e.dataset.id=c.id;
    if(cur&&cur.tid===c.tid&&cur.id===c.id)e.classList.add('on');
    e.onclick=()=>pick(c,e);list.appendChild(e);
  });
}
async function pick(c,el){
  document.querySelectorAll('.ch').forEach(x=>x.classList.remove('on'));
  if(el)el.classList.add('on');
  cur=c; if(!lineNo)lineNo=0;
  localStorage.setItem('last',c.tid+'/'+c.id);
  setStatus('解析中…');
  try{
    const r=await fetch('/api/stream?tid='+c.tid+'&id='+c.id+(lineNo?'&p='+lineNo:''));
    const d=await r.json();
    if(!d.ok){setStatus('解析失败：'+(d.error||'未知'));return;}
    lines=d.lines||[]; lineNo=d.line||1;
    $('#info').innerHTML='<b>'+c.name+'</b> · 线路 '+(d.line||'?')+'/'+lines.length+' · '+d.type+
      ' · <a href="'+d.url+'" target="_blank">原始地址</a>';
      curUrl=d.url; curType=d.type; retries=0;
    play(playUrl(), curType);
    loadEpg(c);
  }catch(e){setStatus('异常：'+e);}
}
function playUrl(){
  if(!useProxy) return curUrl;
  let u='/watch/'+cur.tid+'/'+cur.id+'?p='+lineNo;
  if(quality) u+='&q='+quality;
  return u;
}
function recover(){
  if(!useProxy&&curUrl){
    useProxy=true; $('#btnProxy').classList.add('on'); $('#btnProxy').textContent='中转模式 ✔';
    setStatus('直连超时，自动改走本机中转…'); play(playUrl(),curType); return;
  }
  if(retries<2){                       // 服务端会续期，先原地重试一次
    retries++; setStatus('断流，自动续期重连（'+retries+'/2）…');
    setTimeout(()=>play(playUrl(),curType),800); return;
  }
  retries=0; setStatus('线路挂了，换线路'); nextLine();
}
function play(url,type){
  stop(); setStatus('加载 '+type+' …');
  if(type==='m3u8'){
    if(window.Hls&&Hls.isSupported()){
      hls=new Hls({liveDurationInfinity:true,enableWorker:true,lowLatencyMode:false});
      hls.loadSource(url); hls.attachMedia(v);
      hls.on(Hls.Events.MANIFEST_PARSED,()=>v.play().catch(()=>{}));
      hls.on(Hls.Events.ERROR,(e,d)=>{if(d.fatal)recover();});
    }else{v.src=url;v.play().catch(()=>{});}
  }else if(window.mpegts&&mpegts.isSupported()){
    mpeg=mpegts.createPlayer({type:'flv',isLive:true,url:url,cors:true},
      {enableStashBuffer:false,liveBufferLatencyChasing:true,autoCleanupSourceBuffer:true});
    mpeg.attachMediaElement(v); mpeg.load(); mpeg.play().catch(()=>{});
    mpeg.on(mpegts.Events.ERROR,()=>recover());
  }else{v.src=url;v.play().catch(()=>{});}
}
function stop(){
  try{mpeg&&mpeg.destroy();}catch(e){} mpeg=null;
  try{hls&&hls.destroy();}catch(e){} hls=null;
  try{v.pause();v.removeAttribute('src');v.load();}catch(e){}
}
function nextLine(){
  if(!cur||!lines.length)return;
  const i=lines.findIndex(l=>l.no===lineNo);
  const nx=lines[(i+1)%lines.length]; if(!nx)return; lineNo=nx.no; pick(cur,null);
}
async function loadEpg(c){
  try{
    const r=await fetch('/api/epg?tid='+c.tid+'&id='+c.id); const d=await r.json();
    const rows=(d.items||[]).map(t=>{const m=t.match(/^(\d{1,2}:\d{2})\s*(.*)$/);
      return '<tr><td>'+((m&&m[1])||'')+'</td><td>'+((m&&m[2])||t)+'</td></tr>';}).join('');
    $('#epg').innerHTML=rows?'<table>'+rows+'</table>':'';
  }catch(e){$('#epg').innerHTML='';}
}
$('#btnReload').onclick=()=>{lineNo=0;cur&&pick(cur,null);};
$('#btnNext').onclick=()=>nextLine();
$('#btnProxy').onclick=e=>{useProxy=!useProxy;e.target.classList.toggle('on',useProxy);
  e.target.textContent=useProxy?'中转模式 ✔':'直连模式';cur&&pick(cur,null);};
function setQ(q){quality=q;['q0','q720','q480'].forEach(id=>$('#'+id).classList.remove('on'));
  $('#'+(q?('q'+q):'q0')).classList.add('on');
  if(q&&!useProxy){useProxy=true;$('#btnProxy').classList.add('on');$('#btnProxy').textContent='中转模式 ✔';}
  if(q) setStatus('降码率需要服务端 --transcode 开启；未开启会回落原画');
  cur&&pick(cur,null);}
$('#q0').onclick=()=>setQ(0); $('#q720').onclick=()=>setQ(720); $('#q480').onclick=()=>setQ(480);
$('#q').oninput=render;
v.onplaying=()=>setStatus('播放中 · 线路 '+lineNo);
v.onerror=()=>recover();
loadChannels().then(()=>{const l=localStorage.getItem('last');
  if(l){const p=l.split('/');const c=CH.find(x=>x.tid===p[0]&&x.id===p[1]);if(c)pick(c,null);}});
</script>
</body></html>
"""


# ============================================================
#  自动取源 · 自动续期 · TS 分片缓存 · 局域网直连
# ============================================================

# ---------------------------------------------------------------
#  常连池：后台保持一条上游连接，把首包延迟压到 0
#  FLV 是 tag 流，客户端从最近的 keyframe 起播即可
# ---------------------------------------------------------------

class LiveBuffer(object):
    """单个频道的常连缓冲：后台线程持续读上游，客户端随时接入"""

    KEEP = 6 << 20          # 保留最近 6MB

    def __init__(self, url, opener, verbose=False):
        self.url = url
        self.opener = opener
        self.verbose = verbose
        self.cond = threading.Condition()
        self.buf = bytearray()
        self.header = b""            # FLV 头 + 首个 tag（sequence header）
        self.start_ts = 0.0
        self.total = 0               # 已产出的总字节数（用于定位客户端读指针）
        self.alive = False
        self.err = ""
        self.closed = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    # ---- 上游读取 ----
    def _run(self):
        backoff = 1.0
        while not self.closed:
            try:
                up = self.opener(self.url, timeout=15)
                self.alive = True
                self.err = ""
                while not self.closed:
                    chunk = up.read(32 * 1024)
                    if not chunk:
                        break
                    self._feed(chunk)
                try:
                    up.close()
                except Exception:
                    pass
            except Exception as e:
                self.err = str(e)[:60]
            self.alive = False
            if self.closed:
                break
            time.sleep(backoff)
            backoff = min(5.0, backoff * 1.6)

    def _feed(self, chunk):
        with self.cond:
            self.buf += chunk
            self.total += len(chunk)
            if not self.header and len(self.buf) > 1024:
                self.header = self._pick_header(bytes(self.buf[:65536]))
            if len(self.buf) > self.KEEP * 2:
                drop = len(self.buf) - self.KEEP
                del self.buf[:drop]
            self.cond.notify_all()

    @staticmethod
    def _pick_header(data):
        """从数据里找 FLV 头 + 第一个 video sequence header tag 作为起播头"""
        i = data.find(b"FLV\x01")
        if i < 0:
            return b""
        try:
            # FLV header(9) + prevTagSize(4)
            pos = i + 13
            start = i
            best = None
            while pos + 11 <= len(data):
                ttype = data[pos]
                size = (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]
                body = pos + 11
                if ttype == 9 and size > 5:
                    frame = data[body] >> 4
                    if frame == 1 and data[body + 1] == 0:      # AVC sequence header
                        best = start
                        end = body + size + 4
                        return data[best:end] if end <= len(data) else data[best:]
                pos = body + size + 4
            return data[start:start + 32] if best is None else data[best:]
        except Exception:
            return data[i:i + 13]

    # ---- 客户端接入 ----
    def attach(self, want_bytes=1 << 20):
        """返回 (起始字节, 当前指针)，之后用 wait_new(pos) 拉增量"""
        with self.cond:
            if not self.buf and not self.header:
                return b"", self.total
            n = len(self.buf)
            tail = min(n, max(64 * 1024, want_bytes))
            start = n - tail
            head = self.header or bytes(self.buf[:min(n, 32)])
            pos = self.total
            return head + bytes(self.buf[start:]), pos

    def wait_new(self, pos, timeout=20.0):
        """等 pos 之后的新数据，返回 (bytes, new_pos)"""
        with self.cond:
            end = time.time() + timeout
            while self.total <= pos and self.alive and not self.closed:
                left = end - time.time()
                if left <= 0:
                    break
                self.cond.wait(min(0.5, left))
            if self.total <= pos:
                return b"", pos
            # 客户端落后太多就跳到尾部
            n = len(self.buf)
            behind = self.total - pos
            if behind > n:
                pos = self.total - n
            off = n - (self.total - pos)
            data = bytes(self.buf[off:])
            return data, self.total

    def close(self):
        self.closed = True
        with self.cond:
            self.cond.notify_all()


class DiskCache(object):
    """TS / 分片 磁盘缓存（LRU 淘汰 + TTL）"""

    def __init__(self, root=None, ttl=1800, max_bytes=768 << 20, verbose=False):
        self.root = root or os.path.join(BASE_DIR, "segcache")
        self.ttl = ttl
        self.max_bytes = max_bytes
        self.verbose = verbose
        self.hits = 0
        self.misses = 0
        self._lock = threading.Lock()
        self._count = 0
        try:
            os.makedirs(self.root, exist_ok=True)
        except Exception:
            self.root = os.path.join("/tmp", "fjsegcache")
            os.makedirs(self.root, exist_ok=True)

    def _path(self, url):
        h = hashlib.sha1(url.encode("utf-8")).hexdigest()
        return os.path.join(self.root, h[:2], h + ".bin")

    def get(self, url):
        p = self._path(url)
        try:
            st = os.stat(p)
            if self.ttl and time.time() - st.st_mtime > self.ttl:
                return None
            with open(p, "rb") as f:
                data = f.read()
            with self._lock:
                self.hits += 1
            return data
        except Exception:
            with self._lock:
                self.misses += 1
            return None

    def put(self, url, data):
        p = self._path(url)
        try:
            d = os.path.dirname(p)
            os.makedirs(d, exist_ok=True)
            tmp = p + ".%d.tmp" % threading.get_ident()
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, p)
            self._count += 1
            if self._count % 40 == 0:
                self.sweep()
        except Exception:
            pass

    def sweep(self):
        """清过期 + 超容量按最旧淘汰"""
        total, files = 0, []
        now = time.time()
        for e in os.scandir(self.root):
            if not e.is_dir():
                continue
            for f in os.scandir(e.path):
                try:
                    st = f.stat()
                    if self.ttl and now - st.st_mtime > self.ttl:
                        if self.verbose:
                            print("[cache] 过期清理 %s" % f.name)
                        os.unlink(f.path)
                        continue
                    total += st.st_size
                    files.append((st.st_mtime, st.st_size, f.path))
                except Exception:
                    pass
        if total > self.max_bytes:
            for _mtime, size, path in sorted(files):
                if total <= self.max_bytes:
                    break
                try:
                    os.unlink(path)
                    total -= size
                except Exception:
                    pass

    def stats(self):
        try:
            n = size = 0
            for e in os.scandir(self.root):
                if not e.is_dir():
                    continue
                for f in os.scandir(e.path):
                    try:
                        n += 1
                        size += f.stat().st_size
                    except Exception:
                        pass
        except Exception:
            n = size = 0
        with self._lock:
            return {"files": n, "bytes": size, "hits": self.hits,
                    "misses": self.misses, "dir": self.root}


class Resolver(object):
    """频道 → 线路 → 真流地址；带缓存，403/404/超时自动强制续期"""

    def __init__(self, page_ttl=600, target_ttl=300, verbose=False):
        self.page_ttl = page_ttl
        self.target_ttl = target_ttl
        self.verbose = verbose
        self._lock = threading.Lock()
        self._pages = {}     # (tid,cid) -> (ts, lines)
        self._targets = {}   # (tid,cid) -> {ts,url,line,type,lines}
        self._urls = {}      # play.php地址 -> (ts, 真流地址)  省掉重复 302
        self.refreshes = 0

    def lines(self, tid, cid, force=False):
        k = (tid, cid)
        now = time.time()
        with self._lock:
            old = self._pages.get(k)
            if old and not force and now - old[0] < self.page_ttl:
                return old[1]
        lines = []
        try:
            lines = play_lines(tid, cid)
        except Exception as e:
            if self.verbose:
                print("[resolver] 页面失败 %s/%s: %s" % (tid, cid, e))
        with self._lock:
            if lines:
                self._pages[k] = (now, lines)
                return lines
            if old:
                return old[1]
        return lines

    def target(self, tid, cid, line=None, force=False, verify=False, budget=5):
        k = (tid, cid)
        now = time.time()
        with self._lock:
            t = self._targets.get(k)
            if (t and not force and now - t["ts"] < self.target_ttl
                    and (line is None or t["line"] == line)):
                return dict(t)
        lines = self.lines(tid, cid, force=force)
        if not lines:
            return None
        order = lines
        if line:
            picked = [l for l in lines if l[0] == line]
            order = picked or lines
        # 并发解析，总预算 5 秒；拿不到就返回 None（不卡死请求）
        chosen = None
        found = []
        with ThreadPoolExecutor(max_workers=min(4, len(order))) as ex:
            futs = {ex.submit(self.resolve_cached, purl): (no, name) for no, name, purl in order}
            try:
                for fu in as_completed(futs, timeout=budget):
                    no, name = futs[fu]
                    try:
                        url = fu.result()
                    except Exception:
                        url = ""
                    if url:
                        found.append((no, name, url))
            except Exception:
                pass
        found.sort(key=lambda r: 0 if (line and r[0] == line) else r[0])
        for no, name, url in found:
            if verify and not probe_alive(url):
                continue
            chosen = {"ts": time.time(), "url": url, "line": no,
                      "type": guess_type(url), "lines": lines, "name": name}
            break
        if not chosen:
            return None
        with self._lock:
            self._targets[k] = chosen
            if force:
                self.refreshes += 1
        return dict(chosen)

    def resolve_cached(self, purl):
        """play.php → 真流地址，90 秒内复用，省掉重复的 302 往返"""
        now = time.time()
        with self._lock:
            hit = self._urls.get(purl)
            if hit and now - hit[0] < 300:
                return hit[1]
        url = resolve_play(purl)
        if url:
            with self._lock:
                self._urls[purl] = (now, url)
        return url

    def invalidate(self, tid, cid):
        with self._lock:
            self._targets.pop((tid, cid), None)
            self._pages.pop((tid, cid), None)


def _is_playlist(url, ctype=""):
    c = (ctype or "").lower()
    return "mpegurl" in c or url.lower().split("?")[0].endswith(".m3u8")


def _rewrite_playlist(text, base, prefix):
    """把 m3u8 里的 URI 全部换成本地代理地址；顺手修掉源站的畸形标签"""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("##EXT-X"):      # 源站把 ##EXT-X-VERSION 写成了双井号
            s = s[1:]
        if not s:
            out.append(line)
            continue
        if s.startswith("#"):
            def _rw(m):
                absu = urllib.parse.urljoin(base, m.group(2))
                return '%s="%s%s"' % (m.group(1), prefix, urllib.parse.quote(absu, safe=""))
            out.append(re.sub(r'(URI)="([^"]+)"', _rw, s))
        else:
            absu = urllib.parse.urljoin(base, s)
            out.append(prefix + urllib.parse.quote(absu, safe=""))
    return "\n".join(out) + "\n"


class IPTVServer(threading.Thread):
    """自建电视：自动取源 / 自动续期 / 分片缓存 / 局域网直连"""

    def __init__(self, host="0.0.0.0", port=8080, verbose=True,
                 transcode=0, cache_mb=768, refresh_min=30, warm_top=60):
        super().__init__(daemon=True)
        self.host, self.port, self.verbose = host, port, verbose
        self.transcode = transcode
        self.refresh_min = refresh_min
        self.warm_top = max(0, int(warm_top))
        self.httpd = None
        self.channels = []
        self.resolver = Resolver(verbose=verbose)
        self.cache = DiskCache(ttl=1800, max_bytes=max(64, cache_mb) << 20, verbose=verbose)
        self.started = time.time()
        self.requests = 0
        self._prefetch = ThreadPoolExecutor(max_workers=3)
        self._warm = {}
        self._warm_lock = threading.Lock()
        self._cooldown = {}
        self._cool_lock = threading.Lock()
        self._gate = threading.Semaphore(4)      # 上游同时最多 4 条拉流
        self._live = {}                          # (tid,cid) -> {"buf":LiveBuffer,"ts":..}
        self._live_lock = threading.Lock()
        self.live_max = 24                       # 常连池上限
        self.live_idle = 90                      # 闲置多少秒回收
        self._stop = False

    # ---------------- 基础响应 ----------------
    @staticmethod
    def _parse(path):
        u = urllib.parse.urlparse(path)
        q = urllib.parse.parse_qs(u.query)
        return u.path, {k: v[0] for k, v in q.items()}

    def _send(self, handler, code, body=b"", ctype="text/plain; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        handler.send_response(code)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            handler.send_header(k, v)
        handler.end_headers()
        try:
            handler.wfile.write(body)
        except Exception:
            pass

    def _open_stream(self, url, timeout=18):
        req = urllib.request.Request(url, headers=_headers("https://p.iptv200.com/"))
        acquired = self._gate.acquire(timeout=max(1.0, timeout))
        try:
            resp = _OPENER.open(req, timeout=timeout)
        except Exception:
            self._gate.release()
            raise
        if not acquired:
            try:
                resp.close()
            except Exception:
                pass
            raise TimeoutError("上游并发已满")

        class _Gated(object):
            def __init__(s, r):
                s._r = r
            def read(s, *a):
                return s._r.read(*a)
            def geturl(s):
                return s._r.geturl()
            @property
            def headers(s):
                return s._r.headers
            def close(s):
                try:
                    s._r.close()
                finally:
                    self._gate.release()
        return _Gated(resp)

    # ---------------- 分片（带磁盘缓存 + 续期） ----------------
    def _serve_segment(self, handler, url, tid=None, cid=None):
        data = self.cache.get(url)
        ctype = "video/mp2t"
        if data is None:
            for attempt in range(3):
                try:
                    up = self._open_stream(url, timeout=20)
                    ctype = up.headers.get("Content-Type", "video/mp2t")
                    data = up.read(24 << 20)
                    up.close()
                    break
                except urllib.error.HTTPError as e:
                    if e.code in (403, 404, 410) and attempt == 0 and tid and cid:
                        # 地址过期 → 强制续期，让播放器下次拉新播放列表
                        self.resolver.invalidate(tid, cid)
                    time.sleep(0.25)
                    data = None
                except Exception:
                    time.sleep(0.25)
                    data = None
            if data is None:
                self._send(handler, 502, "segment failed")
                return
            if data[:7] == b"#EXTM3U" or _is_playlist(url, ctype):
                text = data.decode("utf-8", "replace")
                final = url
                body = _rewrite_playlist(text, final,
                                         "/hs?%s&u=" % urllib.parse.urlencode(
                                             {"tid": tid or "", "id": cid or ""}))
                self._send(handler, 200, body, "application/vnd.apple.mpegurl")
                return
            self.cache.put(url, data)

        if data[:7] == b"#EXTM3U":
            text = data.decode("utf-8", "replace")
            body = _rewrite_playlist(text, url,
                                     "/hs?%s&u=" % urllib.parse.urlencode(
                                         {"tid": tid or "", "id": cid or ""}))
            self._send(handler, 200, body, "application/vnd.apple.mpegurl")
            return
        low = (ctype or "").lower()
        if url.lower().split("?")[0].endswith(".ts") or "octet-stream" in low or not low:
            ctype = "video/mp2t"
        self._send(handler, 200, data, ctype, {"Cache-Control": "max-age=300"})

    # ---------------- HLS：播放列表 + 分片 ----------------
    def _serve_hls(self, handler, target, tid, cid):
        try:
            up = self._open_stream(target, timeout=6)      # 上游慢就快失败，前端会换线
            ctype = up.headers.get("Content-Type", "")
            raw = up.read(4 << 20).decode("utf-8", "replace")
            final = up.geturl() or target
            up.close()
            if "#EXTM3U" not in raw:
                self.resolver.invalidate(tid, cid)
                self._send(handler, 502, "playlist invalid")
                return
        except Exception as e:
            self.resolver.invalidate(tid, cid)
            self._send(handler, 503, "播放列表超时/失效，已作废缓存下次自动换线：%s" % e,
                       "text/plain; charset=utf-8", {"Retry-After": "3"})
            return
        body = _rewrite_playlist(raw, final,
                                 "/hs?%s&u=" % urllib.parse.urlencode({"tid": tid, "id": cid}))
        self._send(handler, 200, body, "application/vnd.apple.mpegurl")
        # 预取最后两个分片，播放器到点就能立刻拿
        segs = [l for l in body.splitlines() if l.startswith("/hs?")]
        for s in segs[-2:]:
            try:
                q = urllib.parse.parse_qs(urllib.parse.urlparse(s).query)
                absu = q["u"][0]
            except Exception:
                continue
            if self.cache.get(absu) is None:
                self._prefetch.submit(self._warm_segment, absu, tid, cid)

    def _warm_segment(self, url, tid, cid):
        try:
            up = self._open_stream(url, timeout=20)
            data = up.read(24 << 20)
            up.close()
            if data and data[:7] != b"#EXTM3U":
                self.cache.put(url, data)
        except Exception:
            pass

    # ---------------- 抢跑：多条线路并发，先出首包的赢 ----------------
    def _race_first_byte(self, tid, cid, line=None, width=4, timeout=6, _depth=0):
        """① 并发解析全部线路的 play.php ② m3u8 直接返回（毫秒级）
        ③ 否则并发抢 FLV 首包，谁先到用谁。返回 (info, up, head)"""
        cand = self.resolver.lines(tid, cid)
        if not cand:
            return None, None, None
        if line:
            cand = [l for l in cand if l[0] == line] or cand

        # ① 并发解析
        resolved = []
        with ThreadPoolExecutor(max_workers=min(4, len(cand))) as ex:
            futs = {ex.submit(self.resolver.resolve_cached, purl): (no, name)
                    for no, name, purl in cand}
            try:
                for fu in as_completed(futs, timeout=min(timeout, 4)):
                    no, name = futs[fu]
                    try:
                        url = fu.result()
                    except Exception:
                        url = ""
                    if url:
                        resolved.append((no, name, url))
            except Exception:
                pass                      # 解析超时就用已拿到的

        resolved.sort(key=lambda r: 0 if 0 else r[0])
        if not resolved:
            return None, None, None
        resolved.sort(key=lambda r: r[0])

        cached = self.resolver.target(tid, cid, line)

        def remember(winner):
            with self.resolver._lock:
                self.resolver._targets[(tid, cid)] = {
                    "ts": time.time(), "url": winner["url"], "line": winner["line"],
                    "type": guess_type(winner["url"]), "lines": cand, "name": winner["name"]}

        # ② m3u8 优先：播放列表只有几 KB，立刻能看
        for no, name, url in resolved:
            if guess_type(url) == "m3u8":
                winner = {"line": no, "name": name, "url": url, "up": None, "head": None}
                remember(winner)
                return winner, None, None

        # ③ 抢 FLV 首包
        if cached:
            resolved.sort(key=lambda r: 0 if r[0] == cached["line"] else 1)
        batch = resolved[:max(1, width)]
        state = {"winner": None}
        done = threading.Event()
        lock = threading.Lock()

        def worker(item):
            no, name, url = item
            if done.is_set():
                return
            try:
                up = self._open_stream(url, timeout=timeout)
                head = up.read(4096)
                if not head:
                    up.close()
                    return
                with lock:
                    if not done.is_set():
                        state["winner"] = {"line": no, "name": name, "url": url,
                                           "up": up, "head": head}
                        done.set()
                        return
                up.close()
            except Exception:
                return

        threads = [threading.Thread(target=worker, args=(it,), daemon=True) for it in batch]
        for t in threads:
            t.start()
        done.wait(timeout + 1)
        for t in threads:
            t.join(0.1)
        w = state["winner"]
        if not w and _depth < 1 and len(resolved) > len(batch):
            return self._race_first_byte(tid, cid, None,
                                         width=max(1, len(resolved) - len(batch)),
                                         timeout=timeout, _depth=_depth + 1)
        if w:
            remember(w)
            return w, w["up"], w["head"]
        return None, None, None

    # ---------------- 预热：解析完立刻占住首包，点播放零等待 ----------------
    def warm(self, tid, cid, line=None):
        try:
            info, up, head = self._race_first_byte(tid, cid, line, width=3)
            if not info:
                return
            key = (tid, cid)
            with self._warm_lock:
                old = self._warm.pop(key, None)
                self._warm[key] = {"info": info, "up": up, "head": head,
                                   "ts": time.time()}
            if old and old.get("up"):
                try:
                    old["up"].close()
                except Exception:
                    pass
        except Exception:
            pass

    def _take_warm(self, tid, cid):
        key = (tid, cid)
        with self._warm_lock:
            w = self._warm.pop(key, None)
        if not w:
            return None, None, None
        if time.time() - w["ts"] > 25:      # 放太久的首包会过期
            try:
                w["up"] and w["up"].close()
            except Exception:
                pass
            return None, None, None
        return w["info"], w["up"], w["head"]

    # ---------------- 常连池：点开就有数据，首包≈0 ----------------
    def _pick_flv(self, tid, cid, timeout=4):
        """只挑 FLV 线路（常连池只吃 FLV），并发解析 + 抢首包"""
        cand = self.resolver.lines(tid, cid)
        if not cand:
            return None
        resolved = []
        with ThreadPoolExecutor(max_workers=min(4, len(cand))) as ex:
            futs = {ex.submit(self.resolver.resolve_cached, purl): (no, name)
                    for no, name, purl in cand}
            try:
                for fu in as_completed(futs, timeout=min(timeout, 4)):
                    no, name = futs[fu]
                    try:
                        url = fu.result()
                    except Exception:
                        url = ""
                    if url and guess_type(url) == "flv":
                        resolved.append((no, name, url))
            except Exception:
                pass
        resolved.sort(key=lambda r: r[0])
        if not resolved:
            return None
        state = {"w": None}
        done = threading.Event()
        lock = threading.Lock()

        def worker(item):
            no, name, url = item
            if done.is_set():
                return
            try:
                up = self._open_stream(url, timeout=timeout)
                head = up.read(4096)
                up.close()
                if not head:
                    return
                with lock:
                    if not done.is_set():
                        state["w"] = (no, name, url)
                        done.set()
            except Exception:
                return

        threads = [threading.Thread(target=worker, args=(it,), daemon=True)
                   for it in resolved[:4]]
        for t in threads:
            t.start()
        done.wait(timeout + 1)
        if state["w"]:
            no, name, url = state["w"]
            with self.resolver._lock:
                self.resolver._targets[(tid, cid)] = {
                    "ts": time.time(), "url": url, "line": no,
                    "type": "flv", "lines": cand, "name": name}
            return url
        return None

    def _live_get(self, tid, cid, budget=4):
        key = (tid, cid)
        with self._live_lock:
            ent = self._live.get(key)
            if ent and not ent["buf"].closed:
                ent["ts"] = time.time()
                ent["clients"] += 1
                return ent["buf"]
        url = self._pick_flv(tid, cid, timeout=max(1.5, budget))
        if not url:
            return None
        lb = LiveBuffer(url, self._open_stream, self.verbose)
        with self._live_lock:
            if len(self._live) >= self.live_max:      # 挤掉最久没用的
                victim = min(self._live.items(), key=lambda kv: kv[1]["ts"])
                victim[1]["buf"].close()
                self._live.pop(victim[0], None)
            self._live[key] = {"buf": lb, "ts": time.time(), "clients": 1}
        return lb

    def _live_reap(self):
        while not self._stop:
            time.sleep(20)
            now = time.time()
            with self._live_lock:
                dead = [k for k, v in self._live.items()
                        if v["buf"].closed or (v["clients"] <= 0 and now - v["ts"] > self.live_idle)]
                for k in dead:
                    try:
                        self._live[k]["buf"].close()
                    except Exception:
                        pass
                    self._live.pop(k, None)

    def _serve_live_pool(self, handler, tid, cid, wait_budget=2.5, pick_budget=4):
        """从常连池吐流：起始段立刻给，后续增量跟随；池冷则快速放弃"""
        lb = self._live_get(tid, cid, budget=pick_budget)
        if not lb:
            return False
        start, pos = lb.attach()
        deadline = time.time() + max(0.5, wait_budget)
        while not start and time.time() < deadline:
            if not lb.alive and not lb.buf:      # 上游已死，别死等
                time.sleep(0.1)
                start, pos = lb.attach()
                if not start:
                    break
            time.sleep(0.08)
            start, pos = lb.attach()
        if not start:
            return False
        handler.send_response(200)
        handler.send_header("Content-Type", "video/x-flv")
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Connection", "close")
        handler.end_headers()
        try:
            handler.wfile.write(start)
            handler.wfile.flush()
            while True:
                data, pos = lb.wait_new(pos, timeout=15)
                if data:
                    handler.wfile.write(data)
                    handler.wfile.flush()
                elif not lb.alive:
                    if not lb.wait_new(pos, timeout=3)[0]:
                        break
        except Exception:
            pass
        finally:
            with self._live_lock:
                ent = self._live.get((tid, cid))
                if ent:
                    ent["clients"] = max(0, ent["clients"] - 1)
                    ent["ts"] = time.time()
        return True

    # ---------------- FLV / 直播：边拉边转，断流自动续期重连 ----------------
    def _send_fail(self, handler, msg):
        try:
            self._send(handler, 503, "✗ " + msg, "text/plain; charset=utf-8",
                       {"Retry-After": "5"})
        except Exception:
            pass

    def _serve_live(self, handler, tid, cid, line=None, quality=None):
        deadline = time.time() + 6          # 硬预算 6 秒：超时立即 503，前端自动换线
        last_err = ""
        if time.time() > deadline:
            return self._send_fail(handler, "上游太慢，请重试或换线路")

        # ① 缓存里已有 m3u8 → 立即中转播放列表（几 KB，毫秒级）
        t0 = self.resolver.target(tid, cid, line, budget=max(1.5, deadline - time.time()))
        if t0 and t0["type"] == "m3u8":
            self._serve_hls(handler, t0["url"], tid, cid)
            return

        # ② 常连池：池热直接吐；池冷给它 3.5 秒建池，仍不行才 302 直链兜底
        if not (quality and self.transcode):
            try:
                left = max(1.5, min(3.5, deadline - time.time()))
                if self._serve_live_pool(handler, tid, cid, wait_budget=left,
                                         pick_budget=max(1.5, deadline - time.time())):
                    return
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception:
                pass
            if time.time() > deadline:
                return self._send_fail(handler, "上游太慢（>6s），已放弃，稍后自动重试")
            t = self.resolver.target(tid, cid, line, budget=max(1.5, deadline - time.time()))
            if t:
                if t["type"] == "m3u8":
                    self._serve_hls(handler, t["url"], tid, cid)
                else:
                    self._send(handler, 302, b"", extra={"Location": t["url"]})
                return
        now = time.time()
        with self._cool_lock:
            cool = self._cooldown.get((tid, cid), 0)
        if now < cool:                      # 刚失败过，短暂退避，避免把源站打爆
            return self._send_fail(handler, "该频道刚失败过，%d 秒后自动重试" % int(cool - now))
        for attempt in range(2):
            if time.time() > deadline:
                last_err = last_err or "上游太慢（>12s）"
                break
            info, up, first = self._take_warm(tid, cid)      # 先用预热好的连接
            if info and (line is None or info["line"] == line):
                if not up:                                    # 预热的是 m3u8
                    self._serve_hls(handler, info["url"], tid, cid)
                    return
            else:
                if up:
                    try:
                        up.close()
                    except Exception:
                        pass
                # 先试 resolver 里还新鲜的地址（最省时），失败才并发抢跑
                info = up = first = None
                if time.time() > deadline:
                    break
                t = self.resolver.target(tid, cid, line, budget=max(1.5, deadline - time.time()))
                if t and attempt == 0:
                    try:
                        cand_up = self._open_stream(t["url"], timeout=8)
                        cand_head = cand_up.read(4096)
                        if cand_head:
                            info = {"line": t["line"], "name": t.get("name", ""), "url": t["url"]}
                            up, first = cand_up, cand_head
                        else:
                            cand_up.close()
                    except Exception:
                        info = up = first = None
                if not info:
                    left = max(1.5, min(4.0, deadline - time.time()))
                    info, up, first = self._race_first_byte(tid, cid, line, width=4,
                                                          timeout=left)
            if not info:
                self.resolver.invalidate(tid, cid)
                with self._cool_lock:
                    self._cooldown[(tid, cid)] = time.time() + 20
                last_err = "全部线路无首包"
                continue
            if up is None:
                self._serve_hls(handler, info["url"], tid, cid)
                return
            if quality and self.transcode:
                try:
                    up.close()
                except Exception:
                    pass
                if self._serve_transcode(handler, info["url"], quality):
                    return
                continue
            try:
                first = first or up.read(64 * 1024)
                if not first:
                    up.close()
                    last_err = "首包为空"
                    continue
                handler.send_response(200)
                handler.send_header("Content-Type", up.headers.get("Content-Type", "video/x-flv"))
                handler.send_header("Access-Control-Allow-Origin", "*")
                handler.send_header("Cache-Control", "no-store")
                handler.send_header("Connection", "close")
                handler.end_headers()
                handler.wfile.write(first)
                handler.wfile.flush()
            except Exception as e:
                last_err = str(e)[:60]
                try:
                    up.close()
                except Exception:
                    pass
                time.sleep(0.3)
                continue
            # 已经发出响应，之后只能靠客户端重连（前端/播放器会重试）
            try:
                while True:
                    chunk = up.read(64 * 1024)
                    if not chunk:
                        break
                    handler.wfile.write(chunk)
                    handler.wfile.flush()
            except Exception:
                pass
            finally:
                try:
                    up.close()
                except Exception:
                    pass
            return
        self._send(handler, 502, "解析失败：%s" % last_err)

    # ---------------- 可选：ffmpeg 低码率转码（省带宽） ----------------
    def _serve_transcode(self, handler, target, height):
        ff = shutil.which("ffmpeg")
        if not ff:
            return False
        bitrate = {1080: 3500, 720: 1600, 480: 900}.get(int(height), 1600)
        cmd = [ff, "-hide_banner", "-loglevel", "error", "-fflags", "nobuffer",
               "-flags", "low_delay", "-i", target,
               "-vf", "scale=-2:%d" % int(height),
               "-c:v", "libx264", "-preset", "veryfast", "-tune", "zerolatency",
               "-b:v", "%dk" % bitrate, "-maxrate", "%dk" % int(bitrate * 1.3),
               "-bufsize", "%dk" % (bitrate * 2), "-g", "50",
               "-c:a", "aac", "-b:a", "96k", "-ac", "2",
               "-f", "mpegts", "pipe:1"]
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except Exception:
            return False
        handler.send_response(200)
        handler.send_header("Content-Type", "video/mp2t")
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.send_header("Connection", "close")
        handler.end_headers()
        try:
            while True:
                chunk = p.stdout.read(64 * 1024)
                if not chunk:
                    break
                handler.wfile.write(chunk)
                handler.wfile.flush()
        except Exception:
            pass
        finally:
            try:
                p.kill()
            except Exception:
                pass
        return True

    # ---------------- 通用代理（第三方 m3u8/flv 也能过） ----------------
    def _middleware_proxy(self, handler, target):
        if not proxy_allowed(target):
            self._send(handler, 403, "host not allowed")
            return
        try:
            up = self._open_stream(target, timeout=20)
        except urllib.error.HTTPError as e:
            self._send(handler, e.code, "upstream %d" % e.code)
            return
        except Exception as e:
            self._send(handler, 502, "upstream error: %s" % e)
            return
        ctype = up.headers.get("Content-Type", "application/octet-stream")
        final = up.geturl() or target
        if _is_playlist(final, ctype):
            try:
                raw = up.read(4 << 20).decode("utf-8", "replace")
            except Exception:
                raw = ""
            self._send(handler, 200, _rewrite_playlist(raw, final, "/proxy?u="),
                       "application/vnd.apple.mpegurl")
            return
        handler.send_response(200)
        handler.send_header("Content-Type", ctype or "video/x-flv")
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Connection", "close")
        handler.end_headers()
        try:
            while True:
                chunk = up.read(64 * 1024)
                if not chunk:
                    break
                handler.wfile.write(chunk)
                handler.wfile.flush()
        except Exception:
            pass
        finally:
            try:
                up.close()
            except Exception:
                pass

    # ---------------- 路由 ----------------
    def handle(self, handler):
        self.requests += 1
        path, q = self._parse(handler.path)

        if path in ("/", "/index.html"):
            self._send(handler, 200, PAGE_TMPL, "text/html; charset=utf-8")
            return

        if path == "/api/channels":
            if q.get("refresh") not in (None, "", "0"):
                self.channels = fetch_channels(force=True, verbose=False)
            body = json.dumps({"ok": True, "channels": self.channels}, ensure_ascii=False)
            self._send(handler, 200, body, "application/json; charset=utf-8")
            return

        if path == "/api/stream":
            tid, cid = q.get("tid", ""), q.get("id", "")
            line = int(q["p"]) if q.get("p", "").isdigit() else None
            try:
                t = self.resolver.target(tid, cid, line)
                if not t:
                    self._send(handler, 200, json.dumps({"ok": False, "error": "线路全部解析失败"}),
                               "application/json; charset=utf-8")
                    return
                self._prefetch.submit(self.warm, tid, cid, line)
                body = json.dumps({
                    "ok": True, "url": t["url"], "line": t["line"], "type": t["type"],
                    "watch": "/watch/%s/%s" % (tid, cid),
                    "lines": [{"no": n, "name": nm} for n, nm, _ in t["lines"]],
                }, ensure_ascii=False)
                self._send(handler, 200, body, "application/json; charset=utf-8")
            except Exception as e:
                self._send(handler, 200, json.dumps({"ok": False, "error": str(e)}),
                           "application/json; charset=utf-8")
            return

        if path == "/api/epg":
            try:
                items = parse_epg(fetch_play_page(q.get("tid", ""), q.get("id", "")))
            except Exception:
                items = []
            self._send(handler, 200, json.dumps({"ok": True, "items": items}, ensure_ascii=False),
                       "application/json; charset=utf-8")
            return

        m = re.match(r"^/watch/([a-z]{2})/(\d+)$", path)
        if m:
            tid, cid = m.group(1), m.group(2)
            line = int(q["p"]) if q.get("p", "").isdigit() else None
            quality = int(q["q"]) if q.get("q", "").isdigit() else None
            self._serve_live(handler, tid, cid, line, quality)
            return

        m = re.match(r"^/hs$", path)
        if m:
            u = q.get("u", "")
            if not u:
                self._send(handler, 400, "missing u")
                return
            self._serve_segment(handler, u, q.get("tid"), q.get("id"))
            return

        m = re.match(r"^/live/([a-z]{2})/(\d+)$", path)
        if m:
            tid, cid = m.group(1), m.group(2)
            try:
                t = self.resolver.target(tid, cid, force=(q.get("force") == "1"))
            except Exception:
                t = None
            if not t:
                self._send(handler, 502, "resolve failed")
                return
            self._send(handler, 302, b"", extra={"Location": t["url"]})
            return

        if path == "/proxy":
            u = q.get("u", "")
            if not u:
                self._send(handler, 400, "missing u")
                return
            self._middleware_proxy(handler, u)
            return

        if path == "/playlist.m3u":
            host = handler.headers.get("Host", "127.0.0.1:%d" % self.port).split(":")[0]
            base = "http://%s:%d" % (host, self.port)
            mode = q.get("mode", "proxy")
            out = ["#EXTM3U", "# 生成于 %s · %s" %
                   (time.strftime("%Y-%m-%d %H:%M"), "中转模式" if mode == "proxy" else "直链模式")]
            for c in self.channels:
                out.append('#EXTINF:-1 tvg-id="%s.%s" tvg-name="%s" group-title="%s",%s'
                           % (c["tid"], c["id"], c["name"], c["cat"], c["name"]))
                if mode == "proxy":
                    out.append("%s/watch/%s/%s" % (base, c["tid"], c["id"]))
                else:
                    out.append("%s/live/%s/%s" % (base, c["tid"], c["id"]))
            self._send(handler, 200, "\n".join(out) + "\n", "audio/x-mpegurl; charset=utf-8")
            return

        if path == "/probe":
            tid, cid = q.get("tid", ""), q.get("id", "")
            try:
                lines = self.resolver.lines(tid, cid, force=True)
            except Exception as e:
                lines = []
                self._send(handler, 500, "lines failed: %s" % e)
                return
            rows = []

            def one(item):
                no, name, purl = item
                t0 = time.time()
                url = resolve_play(purl)
                t1 = time.time()
                if not url:
                    return {"line": no, "name": name, "ok": False, "stage": "play.php",
                            "ms": int((t1 - t0) * 1000)}
                try:
                    up = self._open_stream(url, timeout=8)
                    head = up.read(4096)
                    up.close()
                    return {"line": no, "name": name, "ok": bool(head),
                            "stage": "first-byte", "ms": int((time.time() - t0) * 1000),
                            "type": guess_type(url), "url": url,
                            "kbps": 0}
                except Exception as e:
                    return {"line": no, "name": name, "ok": False, "stage": "stream",
                            "ms": int((time.time() - t0) * 1000), "err": str(e)[:60]}

            with ThreadPoolExecutor(max_workers=8) as ex:
                rows = list(ex.map(one, lines))
            rows.sort(key=lambda r: (not r["ok"], r["ms"]))
            self._send(handler, 200, json.dumps({"ok": True, "rows": rows}, ensure_ascii=False),
                       "application/json; charset=utf-8")
            return

        if path == "/stats":
            body = json.dumps({
                "ok": True, "uptime": int(time.time() - self.started),
                "requests": self.requests, "channels": len(self.channels),
                "cache": self.cache.stats(),
                "resolver": {"pages": len(self.resolver._pages),
                             "targets": len(self.resolver._targets),
                             "refreshes": self.resolver.refreshes},
            }, ensure_ascii=False)
            self._send(handler, 200, body, "application/json; charset=utf-8")
            return

        if path == "/health":
            self._send(handler, 200, "ok")
            return

        self._send(handler, 404, "not found")

    # ---------------- 后台：全站预热（点开就秒连） ----------------
    def warm_all(self, limit=60, workers=2):
        try:
            chs = self.channels[:limit]
        except Exception:
            chs = []
        if not chs:
            return 0

        def one(c):
            try:
                lb = self._live_get(c["tid"], c["id"])       # 直接建池
                return 1 if lb else 0
            except Exception:
                return 0

        with ThreadPoolExecutor(max_workers=workers) as ex:
            hits = sum(ex.map(one, chs))
        if self.verbose:
            print("[warm] 常连池预热 %d/%d 个频道" % (hits, len(chs)))
        return hits

    def _warm_loop(self, limit):
        time.sleep(3)
        while not self._stop:
            try:
                self.warm_all(limit)
            except Exception:
                pass
            for _ in range(30 * 60):          # 每 30 分钟一轮
                if self._stop:
                    return
                time.sleep(1)

    # ---------------- 后台：频道表自动刷新 ----------------
    def _auto_refresh(self):
        while not self._stop:
            time.sleep(max(60, self.refresh_min * 60))
            if self._stop:
                break
            try:
                chs = fetch_channels(force=True, verbose=False)
                if chs:
                    self.channels = chs
                    if self.verbose:
                        print("[auto] 频道表已刷新：%d 个" % len(chs))
            except Exception as e:
                if self.verbose:
                    print("[auto] 刷新失败：%s" % e)

    def run(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                if outer.verbose:
                    try:
                        sys.stderr.write("[http] %s %s\n" % (self.address_string(), fmt % args))
                    except Exception:
                        pass

            def do_GET(self):
                try:
                    outer.handle(self)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                except Exception as e:
                    try:
                        outer._send(self, 500, "err: %s" % e)
                    except Exception:
                        pass

            do_HEAD = do_GET

        self.channels = fetch_channels(verbose=self.verbose)
        threading.Thread(target=self._auto_refresh, daemon=True).start()
        threading.Thread(target=self._warm_loop, args=(self.warm_top,), daemon=True).start()
        threading.Thread(target=self._live_reap, daemon=True).start()
        self.httpd = ThreadingHTTPServer((self.host, self.port), H)
        self.httpd.daemon_threads = True
        self.httpd.serve_forever()


# ------------------------------------------------------------------ 命令

def cmd_list(args):
    chs = fetch_channels(force=args.refresh)
    if args.cat:
        chs = [c for c in chs if c["tid"] == args.cat]
    if args.q:
        chs = [c for c in chs if args.q.lower() in c["name"].lower()]
    if not chs:
        print("[!] 没有匹配的频道")
        return 0
    last = None
    for c in chs:
        if c["cat"] != last:
            print("\n== %s ==" % c["cat"])
            last = c["cat"]
        print("   %2s/%-4s %s" % (c["tid"], c["id"], c["name"]))
    print("\n共 %d 个；播放：python3 %s play \"频道名\"" % (len(chs), os.path.basename(__file__)))
    return 0


def cmd_url(args):
    chs = fetch_channels()
    hits = find_channels(chs, args.channel)
    if not hits:
        print("[!] 找不到频道：%s" % args.channel)
        return 2
    c = hits[0]
    print("[i] %s (%s/%s)" % (c["name"], c["tid"], c["id"]))
    if args.all:
        for no, name, purl in play_lines(c["tid"], c["id"]):
            print("  线路%-2d %-6s -> %s" % (no, name, resolve_play(purl)))
        return 0
    url, no, typ = best_stream(c["tid"], c["id"], line=args.line, verbose=True)
    if not url:
        print("[!] 解析失败")
        return 3
    print("[√] 线路%d（%s）" % (no, typ))
    print(url)
    return 0


def cmd_play(args):
    chs = fetch_channels()
    hits = find_channels(chs, args.channel)
    if not hits:
        print("[!] 找不到频道：%s" % args.channel)
        return 2
    c = hits[0]
    print("[i] %s (%s/%s)" % (c["name"], c["tid"], c["id"]))
    url, no, typ = best_stream(c["tid"], c["id"], line=args.line, verbose=True)
    if not url:
        print("[!] 解析失败")
        return 3
    print("[√] 线路%d %s" % (no, url))
    p = launch_player(url, args.player, c["name"])
    if p:
        try:
            p.wait()
        except KeyboardInterrupt:
            pass
    return 0


def cmd_m3u(args):
    build_m3u(fetch_channels(), args.out, direct=args.direct, host=args.host,
              port=args.port, limit=args.limit, cat=args.cat)
    return 0


def cmd_check(args):
    chs = fetch_channels()
    if args.cat:
        chs = [c for c in chs if c["tid"] == args.cat]
    if args.limit:
        chs = chs[:args.limit]
    ok = bad = 0

    def one(c):
        try:
            url, no, typ = best_stream(c["tid"], c["id"])
            return c, url, no, typ
        except Exception:
            return c, "", 0, ""

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for fu in as_completed([ex.submit(one, c) for c in chs]):
            c, url, no, typ = fu.result()
            if url:
                ok += 1
                print("[√] %-18s %s/%-4s 线路%-2d %s" % (c["name"][:18], c["tid"], c["id"], no, typ))
            else:
                bad += 1
                print("[×] %-18s %s/%-4s" % (c["name"][:18], c["tid"], c["id"]))
    print("\n可用 %d / 失败 %d / 合计 %d" % (ok, bad, len(chs)))
    return 0


def cmd_epg(args):
    chs = fetch_channels()
    hits = find_channels(chs, args.channel)
    if not hits:
        print("[!] 找不到频道：%s" % args.channel)
        return 2
    c = hits[0]
    print("[i] %s (%s/%s) 节目单" % (c["name"], c["tid"], c["id"]))
    for t in parse_epg(fetch_play_page(c["tid"], c["id"])):
        print("  " + t)
    return 0


def cmd_serve(args):
    srv = IPTVServer(host=args.host, port=args.port, transcode=args.transcode,
                     cache_mb=args.cache_mb, refresh_min=args.refresh, warm_top=args.warm)
    srv.start()
    time.sleep(1.0)
    ip = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass
    print("=" * 62)
    print(" 234iptv 自建电视已启动 · 频道 %d 个" % len(srv.channels))
    print(" 本机    : http://127.0.0.1:%d/" % args.port)
    print(" 局域网  : http://%s:%d/          ← 电视/平板用这个" % (ip, args.port))
    print(" 播放列表: http://%s:%d/playlist.m3u   （中转模式，自动续期）" % (ip, args.port))
    print(" 直链列表: http://%s:%d/playlist.m3u?mode=direct" % (ip, args.port))
    print(" 缓存状态: http://%s:%d/stats" % (ip, args.port))
    if args.transcode:
        print(" 转码    : 已开启 %dp，播放地址追加 ?q=%d 生效" % (args.transcode, args.transcode))
    print(" ------------------------------------------------------------------")
    print(" 局域网连不上？Android 手机热点/防火墙请放行 %d 端口；" % args.port)
    print(" 播放器卡顿就换 /watch 地址（走本机中转，能自动换线路续期）。")
    print(" Ctrl+C 退出")
    print("=" * 62)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[bye]")
    return 0


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

    ap = argparse.ArgumentParser(
        description="234iptv 直播逆向播放器 v%s（纯标准库）" % __version__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""例子:
  python3 fj_iptv.py list -c tv
  python3 fj_iptv.py url TVB翡翠台
  python3 fj_iptv.py play 凤凰卫视中文台
  python3 fj_iptv.py m3u my.m3u
  python3 fj_iptv.py serve --port 8080
  python3 fj_iptv.py check -c gt --limit 20
""")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("list", help="列出频道")
    p.add_argument("-c", "--cat", choices=[c for c, _ in CATS], help="分类")
    p.add_argument("-q", "--q", help="关键字")
    p.add_argument("--refresh", action="store_true", help="强制刷新频道缓存")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("url", help="打印真实播放地址")
    p.add_argument("channel")
    p.add_argument("-l", "--line", type=int, help="指定线路号")
    p.add_argument("-a", "--all", action="store_true", help="列出全部线路")
    p.set_defaults(func=cmd_url)

    p = sub.add_parser("play", help="本机播放器播放")
    p.add_argument("channel")
    p.add_argument("-l", "--line", type=int)
    p.add_argument("-p", "--player", default="auto", help="auto/mpv/vlc/ffplay/android/其它")
    p.set_defaults(func=cmd_play)

    p = sub.add_parser("m3u", help="生成 M3U 播放列表")
    p.add_argument("out", nargs="?", default="234iptv.m3u")
    p.add_argument("--direct", action="store_true", help="直链模式（逐个解析）")
    p.add_argument("--host", default="127.0.0.1", help="自建服务模式下的主机名/IP")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--cat", choices=[c for c, _ in CATS])
    p.add_argument("--limit", type=int)
    p.set_defaults(func=cmd_m3u)

    p = sub.add_parser("serve", help="启动自建 Web 电视")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--transcode", type=int, default=0,
                   help="可选：ffmpeg 降码率转码高度（720/480），0=关闭")
    p.add_argument("--cache-mb", type=int, default=768, help="分片磁盘缓存上限(MB)")
    p.add_argument("--refresh", type=int, default=30, help="频道表自动刷新间隔(分钟)")
    p.add_argument("--warm", type=int, default=60, help="后台预热频道数，0=关闭")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("check", help="批量测活")
    p.add_argument("-c", "--cat", choices=[c for c, _ in CATS])
    p.add_argument("--limit", type=int)
    p.add_argument("--workers", type=int, default=6)
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("epg", help="节目单")
    p.add_argument("channel")
    p.set_defaults(func=cmd_epg)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 1
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        print("[!] %s: %s" % (type(e).__name__, e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
