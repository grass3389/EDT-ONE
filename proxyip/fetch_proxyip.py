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


NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾","AU":"澳大利亚","IT":"意大利","ES":"西班牙","PT":"葡萄牙","AT":"奥地利","CZ":"捷克","RO":"罗马尼亚","UN":"未知"}
def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if len(cc)==2 and cc.isalpha() else "🌐"
def write_readme(stats):
    lines = ["# ProxyIP", "", f"共 {stats['total']} 个 · 更新于 {stats['time']} (Asia/Shanghai)", "", "每 6 小时自动抓取一次（4 个 ProxyIP 源 + bestcf 域名检测出口，去重合并）。", ""]
    for cc, n in stats["by_country"].items():
        lines.append(f"- {flag(cc)}{NAMES.get(cc, cc)} {n}")
    lines.append("")
    path = STATS.parent / "README.md"
    path.write_text("\n".join(lines), encoding="utf-8")

pool = {}          # ip -> country
sources = {}       # name -> {fetched, added, error}

def add_source(name, items):
    """items: list[(ip, country)]"""
    added = 0
    for ip, cc in items:
        if valid_ip(ip) and ip not in pool:
            pool[ip] = (cc or "UN").upper()[:2]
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

# 汇总与落盘 (fail-closed: Xgonce失败或总量过低不覆盖)
now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
by_country = {}
for cc in pool.values():
    by_country[cc] = by_country.get(cc, 0) + 1
stats = {"time": now, "total": len(pool), "by_country": dict(sorted(by_country.items(), key=lambda x: -x[1])),
         "sources": sources, "written": False}
existing = len(OUT.read_text(encoding="utf-8").splitlines()) if OUT.exists() else 0
stats["existing"] = existing
ok = sources.get("xgonce", {}).get("error") is None and len(pool) >= 100 and len(pool) >= existing * 0.8
if ok:
    lines = [f"{cc}|{ip}:443" for ip, cc in sorted(pool.items(), key=lambda x: (x[1], x[0]))]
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
