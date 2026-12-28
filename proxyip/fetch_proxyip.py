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

# 6) 地区补充 (全部已知地区, 未知UN不接入): 静态种子 + weduolijia APAC + CM中转库,
#    逐个用检测接口验出口国家, 通过才入库。
#    - 小池 IN/BR/MY: 不设上限, 现有条目一并复验, 不通过剔除 (原逻辑)。
#    - 东亚重点 HK/JP/KR/TW + 新加坡 SG: 每地区补到 100 个, 候选另加
#      weduolijia APAC 全量 all.txt (只取这五地区)。
#    - 其余地区: 每地区补到 60 个为止 (已超的不加), 现有条目不复验不剔除,
#      只验种子与新候选; 候选按 443 端口优先 + 哈希散列排序, 分批验到补满或候选耗尽。
#    这样避免 CM 库数千候选全量验活 (每轮十几分钟) 和池子膨胀到数千。
SMALL = {"IN", "BR", "MY"}
EAST = {"HK", "JP", "KR", "TW", "SG"}
SUPPLEMENT = {"DE", "US", "NL", "FI", "PL", "GB", "CH", "FR", "LV", "CA",
              "SE", "RU"} | EAST | SMALL
TARGET = 60
EAST_TARGET = 100
try:
    import hashlib
    seed_candidates = {}   # (ip, port) -> cc
    seed_path = Path(__file__).with_name("small_pool_seed.json")
    if seed_path.exists():
        for row in json.loads(seed_path.read_text(encoding="utf-8")):
            if row.get("cc") in SUPPLEMENT and valid_ip(row.get("ip", "")):
                seed_candidates[(row["ip"], int(row.get("port", 443)))] = row["cc"]
    raw_candidates = {}    # (ip, port) -> (cc, tier) 优先级: weduo精选0 > CM1 > weduo全量2(仅东亚)
    for tier, (url, allowed) in enumerate((
            ("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/raw.all", SUPPLEMENT),
            ("https://zip.cm.edu.kg/all.txt", SUPPLEMENT),
            ("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/all.txt", EAST))):
        try:
            for line in get(url).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip())
                if m and m.group(3) in allowed and valid_ip(m.group(1)):
                    raw_candidates.setdefault((m.group(1), int(m.group(2))), (m.group(3), tier))
        except Exception:
            pass
    if not raw_candidates and not seed_candidates:
        raise RuntimeError("supplement candidates empty")

    def verify(item):
        (ip, port), cc = item
        try:
            url = "https://api-proxyip-check.pages.dev/check?proxyip=" + urllib.parse.quote(f"{ip}:{port}")
            d = json.loads(get(url, 8, retries=1))
            for probe in ("ipv4", "ipv6"):
                probe_r = d.get("probe_results", {}).get(probe) or {}
                exit_ = probe_r.get("exit")
                if exit_ and (exit_.get("country") or "").upper() == cc:
                    return (ip, cc, port, probe_r.get("tls_ms"), probe_r.get("http_ms"))
        except Exception:
            pass
        return None

    def verify_batch(items):
        if not items:
            return []
        with ThreadPoolExecutor(24) as ex:
            return [r for r in ex.map(verify, items) if r]

    def sort_key(item):
        (ip, port), _cc = item
        return (port != 443, hashlib.sha1(f"{ip}:{port}".encode()).hexdigest())

    detail = {}
    total_checked = total_verified = total_added = total_removed = 0

    # 6a) 小池: 原逻辑 (种子+候选+现有条目全验, 失效剔除)
    small_candidates = {k: v for k, v in seed_candidates.items() if v in SMALL}
    for k, (v, _tier) in raw_candidates.items():
        if v in SMALL:
            small_candidates.setdefault(k, v)
    for ip, (cc, port) in list(pool.items()):
        if cc in SMALL:
            small_candidates.setdefault((ip, port), cc)
    verified = verify_batch(list(small_candidates.items()))
    if len(verified) < 20:
        raise RuntimeError(f"small-pool verify too few: {len(verified)}/{len(small_candidates)}")
    verified_ips = {r[0] for r in verified}
    removed = 0
    for ip, (cc, _port) in list(pool.items()):
        if cc in SMALL and ip not in verified_ips:
            del pool[ip]
            removed += 1
    added = 0
    for ip, cc, port, _tls, _http in verified:
        if pool.get(ip) != (cc, port):
            if ip not in pool:
                added += 1
            pool[ip] = (cc, port)
    for cc in sorted(SMALL):
        detail[cc] = {"checked": sum(1 for v in small_candidates.values() if v == cc),
                      "verified": sum(1 for r in verified if r[1] == cc)}
    total_checked += len(small_candidates)
    total_verified += len(verified)
    total_added += added
    total_removed += removed

    # 6b) 其余地区: 补到目标数 (东亚100/其余60), 只加不删, 跨地区并行分批验
    state = {}
    for cc in sorted(SUPPLEMENT - SMALL):
        before = sum(1 for c, _p in pool.values() if c == cc)
        target = EAST_TARGET if cc in EAST else TARGET
        need = max(0, target - before)
        seed_items = sorted([kv for kv in seed_candidates.items()
                             if kv[1] == cc and kv[0][0] not in pool], key=sort_key)
        cand_items = [((ip, port), cc) for (ip, port), (c, _t) in sorted(
            [(k, v) for k, v in raw_candidates.items()
             if v[0] == cc and k[0] not in pool and k not in seed_candidates],
            key=lambda kv: (kv[1][1], kv[0][1] != 443,
                            hashlib.sha1(f"{kv[0][0]}:{kv[0][1]}".encode()).hexdigest()))]
        queue, seen_ips = [], set()
        for kv in seed_items + cand_items:
            if kv[0][0] not in seen_ips:
                seen_ips.add(kv[0][0])
                queue.append(kv)
        state[cc] = {"before": before, "target": target, "need": need, "queue": queue,
                     "idx": 0, "checked": 0, "verified": 0, "added": 0, "tls": [], "http": [],
                     "max_checks": min(len(queue), need * 3 + 40) if need else 0}
    while True:
        batch = []
        for cc, st in state.items():
            remaining = st["need"] - st["added"]
            if remaining <= 0 or st["idx"] >= st["max_checks"]:
                continue
            take = min(st["max_checks"] - st["idx"],
                       remaining + 20 if st["checked"] == 0 else remaining * 2 + 10)
            batch.extend(st["queue"][st["idx"]:st["idx"] + take])
            st["idx"] += take
            st["checked"] += take
        if not batch:
            break
        for ip, cc, port, tls_ms, http_ms in verify_batch(batch):
            st = state[cc]
            st["verified"] += 1
            if st["added"] < st["need"] and ip not in pool:
                pool[ip] = (cc, port)
                st["added"] += 1
                if tls_ms is not None: st["tls"].append(tls_ms)
                if http_ms is not None: st["http"].append(http_ms)
    for cc, st in state.items():
        detail[cc] = {"before": st["before"], "target": st["target"], "need": st["need"],
                      "candidates": len(st["queue"]), "checked": st["checked"],
                      "verified": st["verified"], "added": st["added"],
                      "after": st["before"] + st["added"],
                      "tls_ms_median": sorted(st["tls"])[len(st["tls"])//2] if st["tls"] else None,
                      "http_ms_median": sorted(st["http"])[len(st["http"])//2] if st["http"] else None}
        total_checked += st["checked"]
        total_verified += st["verified"]
        total_added += st["added"]

    sources["supplement"] = {"fetched": total_checked, "added": total_added,
                             "verified": total_verified, "removed_stale": total_removed,
                             "target": TARGET, "east_target": EAST_TARGET, "by_country": detail, "error": None}
    sources["small_pool"] = sources["supplement"]
except Exception as e:
    fail("supplement", e)
    sources["small_pool"] = sources["supplement"]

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
