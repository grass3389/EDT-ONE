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


NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾","MY":"马来西亚","AU":"澳大利亚","IT":"意大利","ES":"西班牙","PT":"葡萄牙","AT":"奥地利","CZ":"捷克","RO":"罗马尼亚"}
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
    """items: list[(ip, country)] or list[(ip, country, port)]

    未知地区 (空/UN/非两位字母) 一律过滤, 不入库, 避免订阅出现 UN 节点。
    """
    added = filtered_unknown = 0
    for item in items:
        ip, cc = item[0], (item[1] or "").strip().upper()[:2]
        port = int(item[2]) if len(item) > 2 else 443
        if len(cc) != 2 or not cc.isalpha() or cc == "UN":
            filtered_unknown += 1
            continue
        if valid_ip(ip) and ip not in pool:
            pool[ip] = (cc, port)
            added += 1
    sources[name] = {"fetched": len(items), "added": added,
                     "filtered_unknown": filtered_unknown, "error": None}
    return added

def fail(name, e):
    sources[name] = {"fetched": 0, "added": 0, "error": str(e)[:200]}

# 1) Xgonce (每6小时更新, 带国家)
try:
    text = get("https://raw.githubusercontent.com/xgonce/Cloudflare_IP/refs/heads/main/result.csv")
    rows = list(csv.DictReader(io.StringIO(text)))
    items = [(r.get("IP", "").strip(), (r.get("CF归属国") or "").strip(), int(r.get("端口") or 443)) for r in rows]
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

# 4) Mingyu/IPDB bestproxy (带地区标记 ip#CC, 缺标记的用 ip-api batch 补归属)
try:
    text = get("https://ipdb.api.030101.xyz/?type=bestproxy&country=true")
    items, missing = [], []
    for line in text.splitlines():
        m = re.match(r"((?:\d{1,3}\.){3}\d{1,3})(?::(\d+))?(?:#([A-Z]{2}))?", line.strip())
        if not m: continue
        if m.group(3):
            items.append((m.group(1), m.group(3), int(m.group(2) or 443)))
        else:
            missing.append(m.group(1))
    if missing:
        cc_map = {}
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=query,countryCode",
                data=json.dumps(missing[:100]).encode(), headers={**UA, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                for row in json.load(r):
                    cc_map[row.get("query")] = row.get("countryCode") or ""
        except Exception:
            pass
        items += [(ip, cc_map.get(ip, "")) for ip in missing]
    add_source("mingyu", items)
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
                    return (exit_["ip"], exit_.get("country") or "")
        except Exception:
            pass
        return None
    with ThreadPoolExecutor(10) as ex:
        results = [r for r in ex.map(check, domains) if r]
    add_source("bestcf_domains", results)
    sources["bestcf_domains"]["domains"] = len(domains)
except Exception as e:
    fail("bestcf_domains", e)

# 5b) 优质补充源提升为基础源 (2026-12-29 抽样验活: tg按国家 72% (29/40),
#     weduo精选 48% (19/40); CM中转 100% (40/40) 但量 5230 太大,
#     保持补充源补缺口; CFnew/IPDB全量/weduo全量抽样接近 0%, 留补充池)
#     tg-proxy-fetcher 按国家 (上游已验活, 1131 条)
try:
    items = []
    for cc in ("DE", "US", "NL", "FI", "PL", "GB", "CH", "FR", "LV", "CA",
               "SE", "RU", "BR", "HK", "JP", "KR", "TW", "SG", "IN", "MY"):
        try:
            url = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/" + urllib.parse.quote(f"{cc}_{NAMES[cc]}.txt")
            for line in get(url, 15, retries=1).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)", line.strip())
                if m: items.append((m.group(1), cc, int(m.group(2))))
        except Exception:
            continue
    if not items:
        raise RuntimeError("tg-proxy-fetcher empty")
    add_source("tg_fetcher", items)
except Exception as e:
    fail("tg_fetcher", e)

# 5c) weduolijia 精选 raw.all (68 条)
try:
    items = []
    for line in get("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/raw.all").splitlines():
        m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip())
        if m: items.append((m.group(1), m.group(3), int(m.group(2))))
    add_source("weduo_curated", items)
except Exception as e:
    fail("weduo_curated", e)

# 6) 地区补充 (全部已知地区, 未知UN不接入): 静态种子 + weduolijia APAC + CM中转库,
#    逐个用检测接口验出口国家, 通过才入库。检测接口有每日请求上限, 验活分两档:
#    - 全量档 (默认 auto/full, 定时三轮 06:07/14:07/22:07 北京时间、间隔 8 小时，均为全量):
#      种子+新候选全验, 小池失效剔除, 并把验证结果回写种子文件
#      (验过且通过的收录、验过且失败的从种子删除、没验到的保留)。
#    - 轻量档 (仅手动 PROXYIP_VERIFY_MODE=light):
#      信任种子直接入库不验活, 只验少量新候选补缺口
#      (每地区最多15个、每轮总计最多60个, 按轮次轮换候选)。
#    - 小池 IN/MY: 不设上限; 全量档现有条目一并复验, 不通过剔除。
#      马来候选另加 weduolijia 全量 all.txt 的 MY 标注条目 (51 个,
#      此前只给东亚用, 马来没测到), 验出口=MY 通过才入库。
#    - 低于 5 个的地区直接过滤、不测 (如巴西 ProxyIP 只有 2 个):
#      上轮清单与本轮基础源都 <5 的地区跳过补充验活, 落盘前再兜底
#      剔除总数 <5 的地区; 基础源涨到 >=5 后自动恢复。
#    - 东亚重点 HK/JP/KR/TW + 新加坡 SG: 每地区补到 100 个, 候选另加
#      weduolijia APAC 全量 all.txt (只取这五地区 + 小池 IN/MY)。
#    - 其余地区: 每地区补到 60 个为止 (已超的不加)。
#    - 自动剔除 (全部已知地区): 全量档复验池内全部现有条目, 出口国家不对、
#      TLS 错误/超时、无响应、HTTP 状态异常任一即剔除; 失败条目进
#      failed.json 黑名单 (3 天), 轻量档来源池重新带入也会被剔除防回流,
#      过期后全量档可复验恢复。未知地区 (UN/空) 全部来源均过滤, 不入库。
#    检测接口用量约: 全量轮 ~2300 次 x 3 轮, 合计约 7000 次/天,
#    远低于每日 10 万次上限。
SMALL = {"IN", "MY"}
REVERIFY = {"US"}  # US池失效条目多: 每轮只保留验活通过的(全量验现有+种子, 轻量只信种子), 再补到60
EAST = {"HK", "JP", "KR", "TW", "SG"}
SUPPLEMENT = {"DE", "US", "NL", "FI", "PL", "GB", "CH", "FR", "LV", "CA",
              "SE", "RU", "BR"} | EAST | SMALL
MIN_REGION = 5  # 地区 ProxyIP 低于 5 个直接过滤, 不测、不入库
filtered_below_min = {}  # cc -> 过滤时数量, 记入 stats
TARGET = 60
EAST_TARGET = 100
LIGHT_PER_REGION = 15
LIGHT_TOTAL = 60
_bj = datetime.now(timezone(timedelta(hours=8)))
_mode = os.environ.get("PROXYIP_VERIFY_MODE", "auto").strip().lower()
FULL_VERIFY = _mode != "light"  # auto/full 均为全量验活, 与三轮定时更新贴合; light 仅手动
_pool_snapshot = dict(pool)
try:
    import hashlib
    seed_candidates = {}   # (ip, port) -> cc
    seed_path = Path(__file__).with_name("small_pool_seed.json")
    if seed_path.exists():
        for row in json.loads(seed_path.read_text(encoding="utf-8")):
            if row.get("cc") in SUPPLEMENT and valid_ip(row.get("ip", "")):
                seed_candidates[(row["ip"], int(row.get("port", 443)))] = row["cc"]
    raw_candidates = {}    # (ip, port) -> (cc, tier) 优先级见下, 全部验出口通过才入库
    def _cand(ip, port, cc, tier):
        if cc in SUPPLEMENT and valid_ip(ip):
            raw_candidates.setdefault((ip, int(port)), (cc, tier))
    # tier2 CFnew JP·HK·SG (抽样验活 0%)
    # tier3 OTC分类(ISP/BIZ/EDU, 与tg基础源重叠, 上游暂无GOV文件) / tier4 IPDB proxy全量 (抽样 0%)
    # tier5 CM中转 (抽样 100%, 量大保持补充补缺口) / tier6 weduo全量(东亚+小池, 抽样 2%); 全部先去重再验活
    for cc in ("JP", "HK", "SG"):
        try:
            for line in get(f"https://raw.githubusercontent.com/byJoey/cfnew-ipdb/main/country/{cc}.txt", 15, retries=1).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)", line.strip())
                if m: _cand(m.group(1), m.group(2), cc, 2)
        except Exception: pass
    for fname in ("【ISP_运营商原生宽带】.json", "【BIZ_商业企业专线】.json", "【EDU_高校教育科研】.json"):
        try:
            url = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/" + urllib.parse.quote(fname)
            for row in json.loads(get(url, 20, retries=1)):
                _cand(row.get("ip", ""), row.get("port", 443), (row.get("country") or "").upper(), 3)
        except Exception: pass
    # IPDB proxy 全量 (不带地区): 先与池内/种子/已有候选去重,
    # 再用 ip-api batch 补归属, 只留补充地区, 验出口通过才入库
    try:
        known_ips = set(pool) | {ip for ip, _p in seed_candidates} | {ip for ip, _p in raw_candidates}
        fresh = []
        for line in get("https://ipdb.api.030101.xyz/?type=proxy&country=true", 20, retries=1).splitlines():
            m = re.match(r"((?:\d{1,3}\.){3}\d{1,3})(?::(\d+))?(?:#([A-Z]{2}))?", line.strip())
            if m and m.group(1) not in known_ips:
                known_ips.add(m.group(1))
                fresh.append((m.group(1), int(m.group(2) or 443), m.group(3) or ""))
        need_cc = [ip for ip, _p, cc in fresh if not cc]
        cc_map = {}
        for i in range(0, len(need_cc), 100):
            try:
                req = urllib.request.Request(
                    "http://ip-api.com/batch?fields=query,countryCode",
                    data=json.dumps(need_cc[i:i+100]).encode(),
                    headers={**UA, "Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=20) as r:
                    for row in json.load(r):
                        cc_map[row.get("query")] = row.get("countryCode") or ""
            except Exception:
                pass
        for ip, port, cc in fresh:
            _cand(ip, port, cc or cc_map.get(ip, ""), 4)
    except Exception: pass
    for tier, (url, allowed) in ((5, ("https://zip.cm.edu.kg/all.txt", SUPPLEMENT)),
            (6, ("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/all.txt", EAST | SMALL))):
        try:
            for line in get(url).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip())
                if m and m.group(3) in allowed: _cand(m.group(1), m.group(2), m.group(3), tier)
        except Exception: pass
    if not raw_candidates and not seed_candidates:
        raise RuntimeError("supplement candidates empty")

    # 低于 5 个的地区过滤、不测: 上轮清单与本轮基础源都 <5 才跳过,
    # 基础源涨到 >=5 自动恢复补充验活。
    prev_counts = {}
    if OUT.exists():
        for line in OUT.read_text(encoding="utf-8", errors="replace").splitlines():
            if "|" in line:
                cc = line.split("|", 1)[0].strip().upper()
                prev_counts[cc] = prev_counts.get(cc, 0) + 1
    initial_counts = {}
    for cc, _port in pool.values():
        initial_counts[cc] = initial_counts.get(cc, 0) + 1
    skip_cc = {cc for cc in SUPPLEMENT
               if prev_counts and prev_counts.get(cc, 0) < MIN_REGION
               and initial_counts.get(cc, 0) < MIN_REGION}
    if skip_cc:
        for cc in sorted(skip_cc):
            filtered_below_min[cc] = max(prev_counts.get(cc, 0), initial_counts.get(cc, 0))
        seed_candidates = {k: v for k, v in seed_candidates.items() if v not in skip_cc}
        raw_candidates = {k: v for k, v in raw_candidates.items() if v[0] not in skip_cc}
        pool = {ip: v for ip, v in pool.items() if v[0] not in skip_cc}

    # 失败黑名单: 全量档验出 TLS 错误/超时/无响应的条目 3 天内不回流
    FAILED_DAYS = 3
    failed_path = Path(__file__).with_name("failed.json")
    denylist = {}          # (ip, port) -> (cc, date_str) 未过期
    if failed_path.exists():
        try:
            for row in json.loads(failed_path.read_text(encoding="utf-8")):
                try:
                    age = (_bj.date() - datetime.strptime(row["date"], "%Y-%m-%d").date()).days
                except Exception:
                    continue
                if age <= FAILED_DAYS and valid_ip(row.get("ip", "")):
                    denylist[(row["ip"], int(row.get("port", 443)))] = (row.get("cc", ""), row["date"])
        except Exception:
            denylist = {}
    denylist_removed = 0
    for ip, (cc, port) in list(pool.items()):
        hit = denylist.get((ip, port))
        if hit and hit[0] == cc:
            del pool[ip]
            denylist_removed += 1
    seed_candidates = {k: v for k, v in seed_candidates.items()
                       if denylist.get(k, ("",))[0] != v}
    raw_candidates = {k: v for k, v in raw_candidates.items()
                      if denylist.get(k, ("",))[0] != v[0]}

    # TLS/连接自动剔除阈值 (检测接口探针口径, 相对值):
    # tls/http 缺失或超时、无响应、TLS 错误、状态非 200 即不通过;
    # connect_ms 若返回则同样限时, 缺失不单独判失败。
    CONNECT_MAX_MS = 2000
    TLS_MAX_MS = 2000
    HTTP_MAX_MS = 3000
    def verify(item):
        (ip, port), cc = item
        try:
            url = "https://api-proxyip-check.pages.dev/check?proxyip=" + urllib.parse.quote(f"{ip}:{port}")
            d = json.loads(get(url, 8, retries=1))
            for probe in ("ipv4", "ipv6"):
                probe_r = d.get("probe_results", {}).get(probe) or {}
                exit_ = probe_r.get("exit")
                if not exit_ or (exit_.get("country") or "").upper() != cc:
                    continue
                if probe_r.get("ok") is not True or probe_r.get("error"):
                    continue
                if probe_r.get("status_code") not in (None, 200):
                    continue
                connect_ms = probe_r.get("connect_ms")
                tls_ms = probe_r.get("tls_ms")
                http_ms = probe_r.get("http_ms")
                if not isinstance(tls_ms, (int, float)) or tls_ms > TLS_MAX_MS:
                    continue
                if not isinstance(http_ms, (int, float)) or http_ms > HTTP_MAX_MS:
                    continue
                if isinstance(connect_ms, (int, float)) and connect_ms > CONNECT_MAX_MS:
                    continue
                return (ip, cc, port, tls_ms, http_ms)
        except Exception:
            pass
        return None

    checked_keys = set()   # 本轮实际验过的 (ip, port)
    verified_map = {}      # 本轮验过且通过的 (ip, port) -> cc
    failed_map = {}        # 本轮验过且失败的 (ip, port) -> cc (进黑名单)
    def verify_batch(items):
        if not items:
            return []
        checked_keys.update(k for k, _cc in items)
        with ThreadPoolExecutor(24) as ex:
            results = [r for r in ex.map(verify, items) if r]
        passed = set()
        for ip, cc, port, _tls, _http in results:
            verified_map[(ip, port)] = cc
            passed.add((ip, port))
        for key, cc in items:
            if key not in passed:
                failed_map[key] = cc
        return results

    def sort_key(item):
        (ip, port), _cc = item
        return (port != 443, hashlib.sha1(f"{ip}:{port}".encode()).hexdigest())

    detail = {}
    total_checked = total_verified = total_added = total_removed = total_trusted = 0

    # 6a) 小池
    if FULL_VERIFY:
        small_candidates = {k: v for k, v in seed_candidates.items() if v in SMALL}
        for k, (v, _tier) in raw_candidates.items():
            if v in SMALL:
                small_candidates.setdefault(k, v)
        for ip, (cc, port) in list(pool.items()):
            if cc in SMALL:
                small_candidates.setdefault((ip, port), cc)
        verified = verify_batch(list(small_candidates.items()))
        if small_candidates and len(verified) < len(small_candidates) * 0.5:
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
    else:
        # 轻量档: 种子直接入库, 现有条目保留, 不验活 (失效条目等全量轮清理)
        added = 0
        for (ip, port), cc in sorted(seed_candidates.items()):
            if cc in SMALL and ip not in pool:
                pool[ip] = (cc, port)
                added += 1
        for cc in sorted(SMALL):
            detail[cc] = {"checked": 0, "verified": 0,
                          "trusted_seed": sum(1 for v in seed_candidates.values() if v == cc)}
        total_added += added
        total_trusted += added

    # 6a2) US 复验剔除: 来源池(xgonce/wshdliu等)条目未经验证, 失效约1/3
    if FULL_VERIFY:
        us_candidates = {k: v for k, v in seed_candidates.items() if v in REVERIFY}
        for ip, (cc, port) in list(pool.items()):
            if cc in REVERIFY:
                us_candidates.setdefault((ip, port), cc)
        verified = verify_batch(list(us_candidates.items()))
        if us_candidates and len(verified) < len(us_candidates) * 0.5:
            raise RuntimeError(f"US verify too few: {len(verified)}/{len(us_candidates)}")
        verified_ips = {r[0] for r in verified}
        removed = 0
        for ip, (cc, _port) in list(pool.items()):
            if cc in REVERIFY and ip not in verified_ips:
                del pool[ip]
                removed += 1
        added = 0
        for ip, cc, port, _tls, _http in verified:
            if ip not in pool:
                added += 1
            pool[ip] = (cc, port)
        detail["US_reverify"] = {"checked": len(us_candidates), "verified": len(verified),
                                 "removed": removed, "added": added}
        total_checked += len(us_candidates)
        total_verified += len(verified)
        total_added += added
        total_removed += removed
    else:
        # 轻量档: US 只信种子(已验活), 来源池未验证条目一律剔除, 防失效条目回流
        seed_us = {ip: port for (ip, port), cc in seed_candidates.items() if cc in REVERIFY}
        removed = 0
        for ip, (cc, _port) in list(pool.items()):
            if cc in REVERIFY and ip not in seed_us:
                del pool[ip]
                removed += 1
        added = 0
        for ip, port in seed_us.items():
            if ip not in pool:
                pool[ip] = ("US", port)
                added += 1
        detail["US_reverify"] = {"checked": 0, "trusted_seed": len(seed_us),
                                 "removed_unverified": removed, "added": added}
        total_added += added
        total_removed += removed
        total_trusted += added

    # 6a3) 全量档全地区复验: 其余地区现有条目逐个验出口+TLS+超时, 失败剔除
    #      (小池/US 已在 6a/6a2 复验; 轻量档靠黑名单防回流, 不复验)
    if FULL_VERIFY:
        rest = SUPPLEMENT - SMALL - REVERIFY
        rest_items = [((ip, port), cc) for ip, (cc, port) in pool.items() if cc in rest]
        verified = verify_batch(rest_items)
        if rest_items and len(verified) < len(rest_items) * 0.5:
            raise RuntimeError(
                f"all-region verify too few (API outage?): {len(verified)}/{len(rest_items)}")
        verified_ips = {r[0] for r in verified}
        removed_by_cc = {}
        for ip, (cc, _port) in list(pool.items()):
            if cc in rest and ip not in verified_ips:
                del pool[ip]
                removed_by_cc[cc] = removed_by_cc.get(cc, 0) + 1
        detail["all_region_reverify"] = {
            "checked": len(rest_items), "verified": len(verified),
            "removed": sum(removed_by_cc.values()), "removed_by_cc": removed_by_cc}
        total_checked += len(rest_items)
        total_verified += len(verified)
        total_removed += sum(removed_by_cc.values())

    # 6b) 其余地区: 补到目标数 (东亚100/其余60)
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
                     "seed_items": seed_items, "cand_items": cand_items,
                     "idx": 0, "checked": 0, "verified": 0, "added": 0, "trusted": 0,
                     "tls": [], "http": [],
                     "max_checks": min(len(queue), need * 3 + 40) if need else 0}
    if FULL_VERIFY:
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
            if total_checked + sum(st["checked"] for st in state.values()) > 4000:
                break  # 全量轮全局检测上限, 防候选爆炸
            _failed_before = dict(failed_map)
            _results = verify_batch(batch)
            if len(batch) >= 50 and not _results:
                failed_map.clear(); failed_map.update(_failed_before)
                break  # 整批零通过判定检测接口故障, 不误封黑名单
            for ip, cc, port, tls_ms, http_ms in _results:
                st = state[cc]
                st["verified"] += 1
                if st["added"] < st["need"] and ip not in pool:
                    pool[ip] = (cc, port)
                    st["added"] += 1
                    if tls_ms is not None: st["tls"].append(tls_ms)
                    if http_ms is not None: st["http"].append(http_ms)
    else:
        # 轻量档: 先信任种子补缺口
        for cc, st in state.items():
            for (ip, port), _cc in st["seed_items"]:
                if st["added"] >= st["need"]:
                    break
                if ip not in pool:
                    pool[ip] = (cc, port)
                    st["added"] += 1
                    st["trusted"] += 1
            total_trusted += st["trusted"]
        # 仍有缺口的地区, 少量验新候选 (东亚优先, 候选按轮次轮换避免反复验同一批死候选)
        bucket = _bj.strftime("%Y-%m-%d") + f"-{_bj.hour // 6}"
        budget = LIGHT_TOTAL
        batch = []
        for cc in sorted(state, key=lambda c: (c not in EAST, -(state[c]["need"] - state[c]["added"]))):
            st = state[cc]
            remaining = st["need"] - st["added"]
            if remaining <= 0 or budget <= 0:
                continue
            cands = sorted(st["cand_items"],
                           key=lambda kv: hashlib.sha1(
                               f"{kv[0][0]}:{kv[0][1]}:{bucket}".encode()).hexdigest())
            take = cands[:min(LIGHT_PER_REGION, budget)]
            batch.extend(take)
            st["checked"] += len(take)
            budget -= len(take)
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
                      "trusted_seed": st["trusted"],
                      "after": st["before"] + st["added"],
                      "tls_ms_median": sorted(st["tls"])[len(st["tls"])//2] if st["tls"] else None,
                      "http_ms_median": sorted(st["http"])[len(st["http"])//2] if st["http"] else None}
        total_checked += st["checked"]
        total_verified += st["verified"]
        total_added += st["added"]

    # 6c) 全量档回写种子: 验过失败的删除, 验过通过的收录, 没验到的保留
    seed_size = len(seed_candidates)
    if not FULL_VERIFY and verified_map:
        merged = {k: v for k, v in seed_candidates.items() if k not in failed_map}
        merged.update(verified_map)
        rows = [{"cc": cc, "ip": ip, "port": port}
                for (ip, port), cc in sorted(merged.items(), key=lambda kv: (kv[1], kv[0][0], kv[0][1]))]
        seed_path.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        seed_size = len(rows)
    if FULL_VERIFY:
        new_seed = {k: v for k, v in seed_candidates.items()
                    if k not in checked_keys or k in verified_map}
        new_seed.update(verified_map)
        rows = [{"cc": cc, "ip": ip, "port": port}
                for (ip, port), cc in sorted(new_seed.items(), key=lambda kv: (kv[1], kv[0][0], kv[0][1]))]
        seed_path.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        seed_size = len(rows)

    # 6d) 回写黑名单: 本轮失败收录, 本轮通过/已过期删除, 没验到的保留
    today = _bj.strftime("%Y-%m-%d")
    new_denylist = {k: v for k, v in denylist.items() if k not in verified_map}
    for key, cc in failed_map.items():
        new_denylist[key] = (cc, today)
    rows = [{"cc": cc, "ip": ip, "port": port, "date": date}
            for (ip, port), (cc, date) in sorted(new_denylist.items(),
                                                 key=lambda kv: (kv[1][0], kv[0][0], kv[0][1]))]
    failed_path.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    sources["supplement"] = {"fetched": total_checked, "added": total_added,
                             "verified": total_verified, "removed_stale": total_removed,
                             "denylist_removed": denylist_removed,
                             "denylist_size": len(rows),
                             "verify_mode": "full" if FULL_VERIFY else "light",
                             "trusted_seed_added": total_trusted, "seed_size": seed_size,
                             "target": TARGET, "east_target": EAST_TARGET, "by_country": detail, "error": None}
    sources["small_pool"] = sources["supplement"]
except Exception as e:
    pool.clear(); pool.update(_pool_snapshot)  # 补充节异常整节回滚, 不落半成品
    fail("supplement", e)
    sources["small_pool"] = sources["supplement"]

# 汇总与落盘 (fail-closed: Xgonce失败或总量过低不覆盖)
pool = {ip: v for ip, v in pool.items() if v[0] != "UN"}  # 未知地区兜底过滤
# 低于 5 个的地区兜底过滤 (补充跳过之外的漏网, 如新地区只有 3 个)
_final_counts = {}
for cc, _port in pool.values():
    _final_counts[cc] = _final_counts.get(cc, 0) + 1
_below = {cc: n for cc, n in _final_counts.items() if n < MIN_REGION}
if _below:
    filtered_below_min.update(_below)
    pool = {ip: v for ip, v in pool.items() if v[0] not in _below}
now = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
by_country = {}
for cc, _port in pool.values():
    by_country[cc] = by_country.get(cc, 0) + 1
stats = {"time": now, "total": len(pool), "by_country": dict(sorted(by_country.items(), key=lambda x: -x[1])),
         "filtered_below_min": filtered_below_min, "min_region": MIN_REGION,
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
