#!/usr/bin/env python3
"""优选IP生成器(新加坡 Bemby 口径): 入口优先亚洲低延迟, 出口地区由 region+ProxyIP 池决定。

入口地区自动跟随 ProxyIP 出口池: 出口池新增/消失地区, 入口自动增删,
不用再手动改配额表。每地区固定 10 个; 出口池读不到时回退内置地区表。
出口池低于 5 个的地区直接过滤 (如巴西 ProxyIP 只有 2 个), 不建入口、
不测候选; 涨到 >=5 后自动恢复。
验活: 拉取上游候选后, 脚本在 GitHub Actions runner (非 CF 出口) 直连
候选 IP:port 做 TCP->TLS(SNI)->GET /cdn-cgi/trace, 通过才入优选池,
失败顺位补齐到每地区 10 个。不走任何第三方检测接口, 不限量。
  中转 IP: HTTP 200 且 trace loc 与标注地区一致;
  官方 CF 网段 IP: 只要求 HTTP 200 (loc 为 runner 所在国, 不要求对齐)。
  CF 官方 IP 不能用 CF 上的检测接口测 (Workers 出站连 CF 自有网段被禁,
  会误判), ProxyIP 出口池则用 CF 接口测, 两者分开。
防误杀: 整轮凑不满总配额一半判定 runner 出口/验活故障, 保留旧清单不覆盖。
BESTIP_VERIFY=0 可跳过验活 (仅手动调试); BESTIP_PER_REGION 可改每地区个数。
来源优先级(同地区内靠前优先, 去重):
  1. Cdngogo 带测速(过滤延迟>300ms/非443)
  2. Bigshark 分地区
  3. 天诚2 亚洲分地区(sg/hk/jp/kr/tw, 剥哨兵行)
  4. 天诚1 分地区(sg/hk/jp/kr/tw/us) + 三藏 best-cf-ip(带地区标注)
     + Gslege 分地区测速(SG/DE/US/JP/NL, 官方段)
  5. Fnxa 美国官方段 + cf-ip-screener 海外测速(只补 US/CA 入口备份)
  6. 自有 ProxyIP 出口池自喂入口(入口IP本身即中转IP, TW/MY/KR 等
     稀缺地区主要靠它补, 只取 CF HTTPS 端口)
  7. weduolijia 全量库 all.txt(只取稀缺地区 TW/MY/KR/RU/IN/HK,
     每地区上限400; 马来候选主要靠它加深, 51 个 MY 标注)
     + countrymerge 大合并库(EDT导航爬到, 同稀缺地区, 上限400)
  8. CM 中转IP库 https://zip.cm.edu.kg/all.txt 按地区补足配额(随机轮换)
全量合并 -> bestip-all.txt; VPS789 域名兜底 -> domains.txt(剥哨兵行);
输出格式 IP:port#国旗中文地区 CC, 兼容 EDT ADDAPI 自定义优选。
保护: 单源失败跳过; CM 失败或总量异常保留旧 bestip 不覆盖。
"""
import ipaddress, json, os, random, re, socket, ssl, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, OrderedDict
from datetime import datetime, timezone, timedelta
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0"}
ROOT = Path(__file__).resolve().parent
CM_URL = "https://zip.cm.edu.kg/all.txt"
NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾","MY":"马来西亚","AU":"澳大利亚","NZ":"新西兰","ID":"印度尼西亚","TH":"泰国","VN":"越南","PH":"菲律宾","IT":"意大利","ES":"西班牙","PT":"葡萄牙","AT":"奥地利","CZ":"捷克","RO":"罗马尼亚","IE":"爱尔兰","BE":"比利时","DK":"丹麦","NO":"挪威","MX":"墨西哥","AR":"阿根廷","CL":"智利","ZA":"南非","AE":"阿联酋","TR":"土耳其","UA":"乌克兰","HU":"匈牙利","GR":"希腊","IL":"以色列"}
PER_REGION = int(os.environ.get("BESTIP_PER_REGION", "10"))
# 内置地区表 (出口池读不到时回退), 每地区 PER_REGION 个, 亚洲靠前
QUOTA = OrderedDict((cc, PER_REGION) for cc in
    ["SG","HK","JP","KR","TW","MY","IN","US","DE","NL","GB","FR","FI","PL",
     "CH","LV","SE","CA","RU"])
MIN_PROXYIP = 5  # 出口池低于 5 个的地区过滤, 不建入口不测
ASIA = ["SG","HK","JP","KR","TW","MY","IN"]
ASIA_PAC = set(ASIA) | {"AU","NZ","ID","TH","VN","PH"}
EUROPE = {"DE","NL","FI","PL","GB","CH","FR","LV","SE","RU","IT","ES","PT","AT","CZ","RO","IE","BE","DK","NO","UA","HU","GR"}
ACTIVE = dict(QUOTA)  # 本轮生效配额, fetch_bestip 里按出口池重算

def active_quota(counts):
    """入口地区自动跟随出口池, 每地区固定 PER_REGION 个。counts 为空时回退内置地区表。"""
    if not counts:
        return OrderedDict(QUOTA), "fallback"
    quota = {cc: PER_REGION for cc, n in counts.items() if cc in NAMES and n >= MIN_PROXYIP}
    order = sorted(quota, key=lambda c: (c not in ASIA_PAC, -counts[c], c))
    return OrderedDict((cc, quota[cc]) for cc in order), "follow-exit-pool"
SENTINEL = {"162.159.197.1","162.159.198.1"}
CDNGOGO = "https://raw.githubusercontent.com/cdngogo/CFIP/refs/heads/main/best_ips.txt"
BIGSHARK = "https://raw.githubusercontent.com/bigshark1024/cfip/refs/heads/main/best_ips.txt"
FNXA = "https://raw.githubusercontent.com/fnxa0524/best-cf/refs/heads/main/best-cf-ipv4.txt"
SCREENER = "https://raw.githubusercontent.com/200111226011qw-debug/cf-ip-screener/refs/heads/main/result/clean-ips.txt"
VPS789 = "https://bestcf.pages.dev/vps789/top20.txt"
SANZANG = "https://raw.githubusercontent.com/sanzang-tango/best-cf-ip/main/best-cf-ipv4.txt"
CF_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})#?(.*)$", re.ASCII)
MAX_RESPONSE = 32 * 1024 * 1024
CC_RE = re.compile(r"\b([A-Z]{2})\b")

def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if re.fullmatch(r"[A-Z]{2}", cc or "", re.ASCII) else "🌐"

def get(url, timeout=30, retries=2):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read(MAX_RESPONSE + 1)
                if len(data) > MAX_RESPONSE:
                    raise ValueError(f"response too large: {url}")
                return data.decode("utf-8-sig", "replace")
        except Exception as e:
            last = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1) + random.uniform(0, 1))
    raise last

def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)

def valid(ip, port):
    try:
        if not (1 <= int(port) <= 65535):
            return False
        addr = ipaddress.ip_address(ip)
        # 私网/保留/回环/链路本地不验活不入库, 防源填内网地址让 runner 直连 (SSRF 面)
        return addr.is_global
    except (TypeError, ValueError):
        return False

def proxyip_counts():
    p = ROOT.parent / "proxyip" / "proxyip.txt"
    try:
        text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else \
            get("https://raw.githubusercontent.com/grass3389/EDT-ONE/main/proxyip/proxyip.txt")
    except Exception:
        return {}
    counts = Counter()
    for line in text.splitlines():
        if "|" in line:
            counts[line.split("|", 1)[0].strip().upper()] += 1
    return {cc: n for cc, n in counts.items() if cc in NAMES}

def parse_cc(remark):
    for cc in CC_RE.findall(remark.upper()):
        if cc in NAMES:
            return cc
    return None

def add(groups, seen, cc, ip, port, source):
    if cc not in ACTIVE or not valid(ip, port) or ip in SENTINEL:
        return False
    key = (ip, int(port))
    if key in seen:
        return False
    seen.add(key)
    groups[cc].append((ip, int(port), source))
    return True

# ---- 直连验活 (Actions runner 非 CF 出口, 不走第三方接口) ----
TRACE_HOSTS = ("www.cloudflare.com", "one.one.one.one")
CF_RANGES_FALLBACK = ["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22",
    "103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20",
    "188.114.96.0/20","197.234.240.0/22","198.41.128.0/17","162.158.0.0/15",
    "104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"]
_cf_nets = None
_cf_nets_lock = threading.Lock()

def cf_nets():
    global _cf_nets
    if _cf_nets is not None:
        return _cf_nets
    with _cf_nets_lock:  # 96 线程并发首查只抓一次 ips-v4
        if _cf_nets is not None:
            return _cf_nets
        lines = CF_RANGES_FALLBACK
        try:
            fetched = [l.strip() for l in get("https://www.cloudflare.com/ips-v4", 15, retries=1).splitlines() if "/" in l]
            if len(fetched) >= 10:
                lines = fetched
        except Exception:
            pass
        _cf_nets = [ipaddress.ip_network(x) for x in lines]
        return _cf_nets

def is_official_cf(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in cf_nets())

class TraceError(Exception):
    def __init__(self, stage, cause):
        super().__init__(f"{stage}:{type(cause).__name__}")
        self.stage = stage  # connect / tls / response

def _trace_once(ip, port, host, timeout):
    """直连 ip:port, TLS SNI=host, GET /cdn-cgi/trace。返回 (status, loc);
    失败抛 TraceError 带阶段, 响应阶段异常不等于节点死了。"""
    ctx = ssl.create_default_context()
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except Exception as e:
        raise TraceError("connect", e)
    with sock:
        sock.settimeout(timeout)
        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except Exception as e:
            raise TraceError("tls", e)
        with tls:
            tls.settimeout(timeout)
            try:
                tls.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                            "User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while len(data) < 16384:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if b"\r\n\r\n" in data and b"loc=" in data:
                        break
            except Exception as e:
                raise TraceError("response", e)
    text = data.decode("utf-8", "replace")
    m = re.match(r"HTTP/\S+ (\d+)", text)
    status = int(m.group(1)) if m else 0
    loc_m = re.search(r"(?m)^loc=([A-Z]{2})", text)
    return status, (loc_m.group(1) if loc_m else None)

def check_one(item):
    """item=(cc, ip, port, source)。返回 (item, ok, reason, ms)。"""
    cc, ip, port, _src = item
    t0 = time.time()
    official = is_official_cf(ip)
    last = "error"
    for host in TRACE_HOSTS:
        try:
            status, loc = _trace_once(ip, port, host, timeout=5)
        except TraceError as e:
            last = str(e)
            if e.stage != "response":
                break  # TCP/TLS 都不通, 换 SNI 无意义; 响应阶段异常换 SNI 再试
            continue
        if status == 200 and (official or loc == cc):
            return item, True, "official" if official else "loc-ok", int((time.time()-t0)*1000)
        last = f"http-{status}" if status != 200 else "loc-mismatch"  # 归一化分类, 防 reasons 键膨胀
        # TLS 通但 HTTP/loc 不对, 换一个 SNI 再试
    return item, False, last, int((time.time()-t0)*1000)

def verify_pick(merged_by_cc, quota_by_cc):
    """按优先级顺序分批并发验活, 通过才入池, 失败顺位补齐。
    返回 (picked_by_cc, verify_stats)。"""
    picked = {cc: [] for cc in merged_by_cc}
    cursor = {cc: 0 for cc in merged_by_cc}
    tested = passed = 0
    reasons = Counter()
    max_test_per_region = 400
    cf_nets()  # 主线程预热官方网段, 防 96 线程并发重复抓取
    with ThreadPoolExecutor(max_workers=96) as pool:
        while True:
            batch = []
            for cc, merged in merged_by_cc.items():
                need = quota_by_cc[cc] - len(picked[cc])
                if need <= 0 or cursor[cc] >= min(len(merged), max_test_per_region):
                    continue
                take = merged[cursor[cc]:cursor[cc] + need * 2]
                cursor[cc] += len(take)
                batch += [(cc, ip, port, src) for ip, port, src in take]
            if not batch:
                break
            batch_passed = 0
            for item, ok, reason, _ms in pool.map(check_one, batch):
                tested += 1
                reasons[reason] += 1  # 分类完整落盘 (official/loc-ok/各失败阶段)
                if ok:
                    passed += 1
                    batch_passed += 1
                    cc = item[0]
                    if len(picked[cc]) < quota_by_cc[cc]:
                        picked[cc].append(item[1:])
            if len(batch) >= 50 and batch_passed == 0:
                # 单批全死只跳过该批继续顺位补; runner 出口真故障时
                # 最终 picked<配额一半的 guard 会整轮拦截保留旧清单
                reasons["zero-pass-batch"] += 1
    return picked, {"tested": tested, "passed": passed, "reasons": dict(reasons)}


def fetch_bestip(now):
    global ACTIVE
    counts = proxyip_counts()
    ACTIVE, quota_mode = active_quota(counts)
    groups = {cc: [] for cc in ACTIVE}   # cc -> [(ip,port,source)] 按优先级
    seen, src_stats = set(), {}
    def run(name, fn):
        try:
            src_stats[name] = fn()
        except Exception as e:
            src_stats[name] = {"added": 0, "error": str(e)[:120]}
    def cdngogo():
        added = 0
        for line in get(CDNGOGO).splitlines():
            m = LINE.match(line.strip())
            if not m: continue
            ip, port, remark = m.groups()
            lat = re.search(r"([\d.]+)ms", remark)
            if int(port) != 443 or (lat and float(lat.group(1)) > 300): continue
            added += add(groups, seen, parse_cc(remark), ip, port, "cdngogo")
        return {"added": added}
    def bigshark():
        added = 0
        for line in get(BIGSHARK).splitlines():
            m = LINE.match(line.strip())
            if m: added += add(groups, seen, parse_cc(m.group(3)), m.group(1), m.group(2), "bigshark")
        return {"added": added}
    def tiancheng():
        added = 0
        for cc in ("sg","hk","jp","kr","tw"):
            try: text = get(f"https://bestcf.pages.dev/tiancheng2/{cc}.txt")
            except Exception: continue
            for line in text.splitlines():
                m = LINE.match(line.strip())
                if m and int(m.group(2)) in (443,8443,2053):
                    added += add(groups, seen, cc.upper(), m.group(1), m.group(2), "tiancheng2")
        return {"added": added}
    def us_official():
        added = 0
        for url, src in ((FNXA,"fnxa"),(SCREENER,"screener")):
            try: text = get(url)
            except Exception: continue
            for line in text.splitlines():
                m = LINE.match(line.strip())
                if not m: continue
                cc = parse_cc(m.group(3)) or "US"
                if cc in ("US","CA"):
                    added += add(groups, seen, cc, m.group(1), m.group(2), src)
        return {"added": added}
    def tiancheng1():
        added = 0
        for cc in ("sg","hk","jp","kr","tw","us"):
            try: text = get(f"https://bestcf.pages.dev/tiancheng/{cc}.txt")
            except Exception: continue
            for line in text.splitlines():
                m = LINE.match(line.strip())
                if m and int(m.group(2)) in CF_PORTS:
                    added += add(groups, seen, cc.upper(), m.group(1), m.group(2), "tiancheng1")
        return {"added": added}
    def sanzang():
        added = 0
        for line in get(SANZANG).splitlines():
            m = LINE.match(line.strip())
            if m and int(m.group(2)) in CF_PORTS:
                added += add(groups, seen, parse_cc(m.group(3)), m.group(1), m.group(2), "sanzang")
        return {"added": added}
    def gslege():
        added = 0
        for cc in ("SG","DE","US","JP","NL"):
            try: text = get(f"https://bestcf.pages.dev/gslege/{cc}.txt")
            except Exception: continue
            for line in text.splitlines():
                m = LINE.match(line.strip())
                if m and int(m.group(2)) in CF_PORTS:
                    added += add(groups, seen, cc, m.group(1), m.group(2), "gslege")
        return {"added": added}
    def proxyip_pool():
        # 入口IP本身即中转IP: 自有出口池(已验出口地区)自喂入口候选,
        # 稀缺地区 TW/MY/KR 等主要靠它补深度; 验活仍走直连 trace。
        p = ROOT.parent / "proxyip" / "proxyip.txt"
        text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else \
            get("https://raw.githubusercontent.com/grass3389/EDT-ONE/main/proxyip/proxyip.txt")
        added = 0
        for line in text.splitlines():
            if "|" not in line: continue
            cc, v = line.split("|", 1)
            m = LINE.match(v.strip())
            if m and int(m.group(2)) in CF_PORTS:
                added += add(groups, seen, cc.strip().upper(), m.group(1), m.group(2), "proxyip-pool")
        return {"added": added}
    def weduolijia():
        # weduolijia 全量库, 只补稀缺地区 (马来候选 51 个主要靠它加深)
        scarce = {"TW","MY","KR","RU","IN","HK"}
        added, per = 0, Counter()
        for line in get("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/all.txt").splitlines():
            m = LINE.match(line.strip())
            if not m or int(m.group(2)) not in CF_PORTS: continue
            cc = parse_cc(m.group(3))
            if cc not in scarce or per[cc] >= 400: continue
            if add(groups, seen, cc, m.group(1), m.group(2), "weduolijia"):
                added += 1; per[cc] += 1
        return {"added": added, "by_region": dict(per)}
    def countrymerge():
        # EDT导航大合并库, 只补稀缺地区, 每地区上限400防 bestip-all 膨胀
        scarce = {"TW","MY","KR","RU","IN","HK"}
        added, per = 0, Counter()
        for line in get("https://countrymerge.pages.dev/all.txt").splitlines():
            m = LINE.match(line.strip())
            if not m or int(m.group(2)) not in CF_PORTS: continue
            cc = parse_cc(m.group(3))
            if cc not in scarce or per[cc] >= 400: continue
            if add(groups, seen, cc, m.group(1), m.group(2), "countrymerge"):
                added += 1; per[cc] += 1
        return {"added": added, "by_region": dict(per)}
    run("cdngogo", cdngogo); run("bigshark", bigshark)
    run("tiancheng2", tiancheng); run("tiancheng1", tiancheng1)
    run("sanzang", sanzang); run("gslege", gslege)
    run("us_official", us_official); run("proxyip_pool", proxyip_pool)
    run("weduolijia", weduolijia); run("countrymerge", countrymerge)
    # CM 底座补足 (单点容错: CM 挂不拖整轮, 其余源够数照常出池)
    cm = {cc: [] for cc in ACTIVE}; total = 0
    try:
        text = get(CM_URL)
    except Exception as e:
        text = ""
        src_stats["cm"] = {"added": 0, "error": str(e)[:120]}
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if not m: continue
        total += 1
        cc = parse_cc(m.group(3))
        if (cc in cm and m.group(1) not in SENTINEL and valid(m.group(1), m.group(2))
                and (m.group(1), int(m.group(2))) not in seen
                and len(cm[cc]) < 2000):  # 收集上限防 bestip-all 无界膨胀
            cm[cc].append((m.group(1), int(m.group(2))))
    filtered = sum(len(v) for v in groups.values()) + sum(len(v) for v in cm.values())
    if filtered < 100:
        raise RuntimeError(f"filtered too few: {filtered}")
    seed = now.strftime("%Y%m%d") + str(now.hour // 6)
    rng = random.Random(seed)
    merged_by_cc = {}
    for cc in ACTIVE:
        cm_items = sorted(set(cm[cc]))
        rng.shuffle(cm_items)
        cm_items = cm_items[:400]  # 每地区 cap, 随机轮换保留
        merged_by_cc[cc] = groups[cc] + [(ip, port, "cm") for ip, port in cm_items]
    if os.environ.get("BESTIP_VERIFY", "1") == "0" and not os.environ.get("GITHUB_ACTIONS"):
        # CI 里不许跳过验活 (fail-open 后门守卫), 仅本地手动调试可用
        picked_by_cc = {cc: merged_by_cc[cc][:ACTIVE[cc]] for cc in ACTIVE}
        verify_stats = {"skipped": True}
    else:
        picked_by_cc, verify_stats = verify_pick(merged_by_cc, ACTIVE)
        quota_total = sum(ACTIVE.values())
        picked_total = sum(len(v) for v in picked_by_cc.values())
        # 防误杀: 凑不满一半判定 runner 出口/验活故障, 保留旧清单
        if picked_total < quota_total // 2:
            raise RuntimeError(f"verify guard: picked {picked_total}/{quota_total}, "
                               f"tested {verify_stats['tested']} passed {verify_stats['passed']}")
    sampled, full, stats = [], [], {}
    for cc, quota in ACTIVE.items():
        merged, pick = merged_by_cc[cc], picked_by_cc[cc]
        for ip, port, _ in merged:
            full.append(f"{ip}:{port}#{flag(cc)}{NAMES[cc]} {cc}")
        for ip, port, _ in pick:
            sampled.append(f"{ip}:{port}#{flag(cc)}{NAMES[cc]} {cc}")
        stats[cc] = {"full": len(merged), "picked": len(pick), "quota": quota,
                     "proxyip": counts.get(cc, 0),
                     "sources": dict(Counter(s for _,_,s in pick))}
    for name, rows in (("bestip.txt", sampled), ("bestip-all.txt", full)):
        tmp = ROOT / (name + ".tmp")
        tmp.write_text("\n".join(rows) + "\n", encoding="utf-8")
        tmp.replace(ROOT / name)
    return {"upstream_total": total, "filtered": filtered, "picked": len(sampled),
            "filtered_below_min": {cc: n for cc, n in counts.items() if n < MIN_PROXYIP},
            "min_proxyip": MIN_PROXYIP,
            "quota_mode": quota_mode, "quota_total": sum(ACTIVE.values()),
            "regions": list(ACTIVE), "sources": src_stats, "by_region": stats,
            "verify": verify_stats}

def fetch_domains():
    out, seen_domains = [], set()
    for line in get(VPS789).splitlines():
        # remark 不透传上游原文 (防注入任意内容进订阅), 只取域名:端口重建
        m = re.match(r"^([a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+):(\d{1,5})(?:#.*)?$",
                     line.strip().lower(), re.ASCII)
        if not m: continue
        domain, port = m.group(1), int(m.group(2))
        if domain in SENTINEL or domain in seen_domains or not (1 <= port <= 65535):
            continue
        seen_domains.add(domain)
        out.append(f"{domain}:{port}#VPS789优选 | {domain}")
        if len(out) >= 100:
            break
    if len(out) < 5: raise RuntimeError(f"domains too few: {len(out)}")
    atomic_write(ROOT / "domains.txt", "\n".join(out) + "\n")
    return {"total": len(out)}

def write_docs(now, region, domains):
    if region is None and (ROOT / "README.md").exists():
        return  # 入口抓取失败保留旧统计, 不重写成无地区表版本
    lines = ["# 优选IP生成器", "", f"更新于 {now.strftime('%Y-%m-%d %H:%M:%S')}", ""]
    if region:
        lines += [f"## 入口优选 bestip.txt（每地区 {PER_REGION} 个，直连验活通过才入池，地区自动跟随出口池，共 {region['picked']} 个）", ""]
        for cc, s in region["by_region"].items():
            lines.append(f"- {flag(cc)}{NAMES[cc]} 优选 {s['picked']}/{s['full']} · ProxyIP {s['proxyip']}")
        lines.append("")
    if domains:
        lines += [f"## 域名兜底 domains.txt（共 {domains['total']} 个）", ""]
    atomic_write(ROOT / "README.md", "\n".join(lines))

def main():
    now = datetime.now(timezone(timedelta(hours=8)))
    result = {"time": now.strftime("%Y-%m-%d %H:%M:%S"), "region": None, "domains": None, "errors": {}}
    for key, fn in (("region", lambda: fetch_bestip(now)), ("domains", fetch_domains)):
        try: result[key] = fn()
        except Exception as e: result["errors"][key] = str(e)[:200]
    if result["region"] is not None:
        # 主产物 region 成功才覆盖统计/README (domains 单源失败只记录不阻断 region 提交);
        # region 失败保留上次成功版统计, 且非零退出让 workflow 不 commit 残缺版
        write_docs(now, result["region"], result["domains"])
        atomic_write(ROOT / "bestip_stats.json", json.dumps(result, ensure_ascii=False, indent=2))
    print(json.dumps({k: result[k] for k in ("time","errors")}, ensure_ascii=False))
    if result["region"]: print("bestip picked", result["region"]["picked"], result["region"]["sources"])
    if result["domains"]: print("domains", result["domains"]["total"])
    return 1 if result["region"] is None else 0

if __name__ == "__main__":
    sys.exit(main())
