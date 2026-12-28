#!/usr/bin/env python3
"""每6小时抓取 ProxyIP：4个源 + bestcf 72个域名检测出口，去重合并。

输出: ~/workspace/your_files/proxyip合并去重.txt  (格式 CC|IP:443, 按地区/IP排序)
统计: ~/workspace/proxyip-pool/last_run.json
规则: 按IPv4去重, 先到先得地区(Xgonce优先); 总量<100或Xgonce失败时不覆盖旧文件。
"""
import csv, io, json, os, re, sys, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0"}
OUT = Path(os.environ.get("PROXYIP_OUT", "proxyip/proxyip.txt"))
STATS = Path(os.environ.get("PROXYIP_STATS", "proxyip/last_run.json"))
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

def get(url, timeout=30, retries=3):
    import time
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8-sig", "replace")
        except Exception as e:
            last = e
            time.sleep(3 * (attempt + 1))
    raise last

def valid_ip(ip):
    return bool(IPV4.match(ip or "")) and all(int(x) <= 255 for x in ip.split("."))


NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾","MY":"马来西亚","AU":"澳大利亚","IT":"意大利","ES":"西班牙","PT":"葡萄牙","AT":"奥地利","CZ":"捷克","RO":"罗马尼亚","UN":"未知"}
def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if len(cc)==2 and cc.isalpha() else "🌐"
def write_readme(stats):
    lines = ["# ProxyIP", "", f"共 {stats['total']} 个 · 更新于 {stats['time']}", ""]
    for cc, n in stats["by_country"].items():
        lines.append(f"- {flag(cc)}{NAMES.get(cc, cc)} {n}")
    lines.append("")
    path = STATS.parent / "README.md"
    path.write_text("\n".join(lines), encoding="utf-8")

pool = {}          # ip -> country
sources = {}       # name -> {fetched, added, error}

def add_source(name, items):
    """items: list[(ip, country)] or list[(ip, country, port)]"""
    added = 0
    for item in items:
        ip, cc = item[0], item[1]
        port = int(item[2]) if len(item) > 2 else 443
        if valid_ip(ip) and ip not in pool:
            pool[ip] = ((cc or "UN").upper()[:2], port)
            added += 1
    sources[name] = {"fetched": len(items), "added": added, "error": None}
    return added

def fail(name, e):
    sources[name] = {"fetched": 0, "added": 0, "error": str(e)[:200]}

# 1) Xgonce (每6小时更新, 带国家)
try:
    text = get("https://raw.githubusercontent.com/xgonce/Cloudflare_IP/refs/heads/main/result.csv")
    rows = list(csv.DictReader(io.StringIO(text)))
    items = [(r.get("IP", "").strip(), (r.get("CF归属国") or "").strip()) for r in rows]
    add_source("xgonce", items)
except Exception as e:
    fail("xgonce", e)

# 2) Xiaobei09 (仓库 proxyip 目前被 GitHub 封禁访问, 尝试常见路径, 失败只记录)
try:
    items = []
    for path in ("proxyip.txt", "output/proxyip.txt", "data/proxyip.txt", "ips.txt"):
        try:
            text = get(f"https://raw.githubusercontent.com/Xiaobei09/proxyip/main/{path}", 10, retries=1)
            items = [(m, "") for m in re.findall(r"(?:\d{1,3}\.){3}\d{1,3}", text)]
            if items:
                break
        except Exception:
            continue
    if not items:
        raise RuntimeError("no list file reachable (repo access blocked)")
    add_source("xiaobei09", items)
except Exception as e:
    fail("xiaobei09", e)

# 3) Wshdliu (美国住宅, 计US)
try:
    text = get("https://raw.githubusercontent.com/wshdliu/cf-us-residential-edgetunnel/refs/heads/main/output/proxyip.txt")
    items = [(line.split(":")[0].strip(), "US") for line in text.splitlines() if line.strip()]
    add_source("wshdliu", items)
except Exception as e:
    fail("wshdliu", e)

# 4) Mingyu (无地区, 用 ip-api batch 补归属, 失败计UN)
try:
    text = get("https://ipdb.api.030101.xyz/?type=bestproxy")
    ips = [line.split(":")[0].strip() for line in text.splitlines() if line.strip()]
    cc_map = {}
    try:
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=query,countryCode",
            data=json.dumps(ips).encode(), headers={**UA, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            for row in json.load(r):
                cc_map[row.get("query")] = row.get("countryCode") or "UN"
    except Exception:
        pass
    add_source("mingyu", [(ip, cc_map.get(ip, "UN")) for ip in ips])
except Exception as e:
    fail("mingyu", e)

# 5) bestcf ProxyIP合集域名 (约72个) -> 检测接口取出口IP/国家
try:
    html = get("https://bestcf.pages.dev/")
    m = re.search(r"proxyList=\[(.*?)\]", html, re.S)
    domains = re.findall(r'label:"[^"]+",value:"([^"]+)"', m.group(1)) if m else []
    def check(domain):
        try:
            url = "https://api-proxyip-check.pages.dev/check?proxyip=" + urllib.parse.quote(domain)
            d = json.loads(get(url, 20))
            for probe in ("ipv6", "ipv4"):
                exit_ = (d.get("probe_results", {}).get(probe) or {}).get("exit")
                if exit_ and valid_ip(exit_.get("ip", "")):
                    return (exit_["ip"], exit_.get("country") or "UN")
        except Exception:
            pass
        return None
    with ThreadPoolExecutor(10) as ex:
        results = [r for r in ex.map(check, domains) if r]
    add_source("bestcf_domains", results)
    sources["bestcf_domains"]["domains"] = len(domains)
except Exception as e:
    fail("bestcf_domains", e)

# 6) 小池地区补充 (IN/BR/TW/MY): 静态种子 + CM中转库 + weduolijia APAC Top10,
#    逐个用检测接口验出口国家, 通过才入库; 旧小池条目一并复验, 不通过剔除。
SMALL = {"IN", "BR", "TW", "MY"}
try:
    candidates = {}  # (ip, port) -> expected cc
    seed_path = Path(__file__).with_name("small_pool_seed.json")
    if seed_path.exists():
        for row in json.loads(seed_path.read_text(encoding="utf-8")):
            if row.get("cc") in SMALL and valid_ip(row.get("ip", "")):
                candidates[(row["ip"], int(row.get("port", 443)))] = row["cc"]
    for url in ("https://zip.cm.edu.kg/all.txt",
                "https://raw.githubusercontent.com/weduolijia/-CF-IP/main/raw.all"):
        try:
            for line in get(url).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip())
                if m and m.group(3) in SMALL and valid_ip(m.group(1)):
                    candidates.setdefault((m.group(1), int(m.group(2))), m.group(3))
        except Exception:
            pass
    # 现有小池条目也纳入复验
    for ip, (cc, port) in list(pool.items()):
        if cc in SMALL:
            candidates.setdefault((ip, port), cc)
    def verify(item):
        (ip, port), cc = item
        try:
            url = "https://api-proxyip-check.pages.dev/check?proxyip=" + urllib.parse.quote(f"{ip}:{port}")
            d = json.loads(get(url, 20, retries=1))
            for probe in ("ipv4", "ipv6"):
                exit_ = (d.get("probe_results", {}).get(probe) or {}).get("exit")
                if exit_ and (exit_.get("country") or "").upper() == cc:
                    return (ip, cc, port)
        except Exception:
            pass
        return None
    with ThreadPoolExecutor(16) as ex:
        verified = [r for r in ex.map(verify, candidates.items()) if r]
    if len(verified) < 20:
        raise RuntimeError(f"small-pool verify too few: {len(verified)}/{len(candidates)}")
    verified_ips = {ip for ip, _cc, _port in verified}
    removed = 0
    for ip, (cc, _port) in list(pool.items()):
        if cc in SMALL and ip not in verified_ips:
            del pool[ip]
            removed += 1
    added = 0
    for ip, cc, port in verified:
        if pool.get(ip) != (cc, port):
            if ip not in pool:
                added += 1
            pool[ip] = (cc, port)
    sources["small_pool"] = {"fetched": len(candidates), "added": added,
                             "verified": len(verified), "removed_stale": removed, "error": None}
except Exception as e:
    fail("small_pool", e)

# 汇总与落盘 (fail-closed: Xgonce失败或总量过低不覆盖)
now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
by_country = {}
for cc, _port in pool.values():
    by_country[cc] = by_country.get(cc, 0) + 1
stats = {"time": now, "total": len(pool), "by_country": dict(sorted(by_country.items(), key=lambda x: -x[1])),
         "sources": sources, "written": False}
existing = len(OUT.read_text(encoding="utf-8").splitlines()) if OUT.exists() else 0
stats["existing"] = existing
ok = sources.get("xgonce", {}).get("error") is None and len(pool) >= 100 and len(pool) >= existing * 0.8
if ok:
    lines = [f"{cc}|{ip}:{port}" for ip, (cc, port) in sorted(pool.items(), key=lambda x: (x[1][0], x[0]))]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if OUT.exists():
        (OUT.parent / (OUT.name + ".bak")).write_bytes(OUT.read_bytes())
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tmp.replace(OUT)
    stats["written"] = True
    write_readme(stats)
STATS.parent.mkdir(parents=True, exist_ok=True)
STATS.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
print(json.dumps(stats, ensure_ascii=False))
sys.exit(0 if ok else 1)
