#!/usr/bin/env python3
"""每6小时抓取 ProxyIP：4个源 + bestcf 72个域名检测出口，去重合并。

输出: ~/workspace/your_files/proxyip合并去重.txt  (格式 CC|IP:443, 按地区/IP排序)
统计: ~/workspace/proxyip-pool/last_run.json
规则: 按IPv4去重, 先到先得地区(Xgonce优先); 总量<100或Xgonce失败时不覆盖旧文件。
"""
import csv, io, ipaddress, json, os, random, re, sys, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0"}
OUT = Path(os.environ.get("PROXYIP_OUT", "proxyip/proxyip.txt"))
STATS = Path(os.environ.get("PROXYIP_STATS", "proxyip/last_run.json"))
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$", re.ASCII)
CC_RE = re.compile(r"^[A-Z]{2}$", re.ASCII)
MAX_RESPONSE = 32 * 1024 * 1024  # 第三方源响应大小上限, 防异常大响应撑爆内存

def get(url, timeout=30, retries=3):
    import time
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
                time.sleep(3 * (attempt + 1) + random.uniform(0, 1))  # jitter 防重试同步撞车
    raise last

def valid_ip(ip):
    if not IPV4.match(ip or "") or not all(int(x) <= 255 for x in ip.split(".")):
        return False
    try:
        return ipaddress.ip_address(ip).is_global  # 私网/保留/回环不入库
    except ValueError:
        return False

def valid_port(port):
    try:
        return 1 <= int(port) <= 65535
    except (TypeError, ValueError):
        return False

def atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)

def load_json_rows(path):
    """逐行容错读 JSON 数组: 整体解析失败时逐个对象 salvage, 一行坏不清空整表。"""
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        rows = json.loads(text)
        return rows if isinstance(rows, list) else []
    except Exception:
        rows = []
        for m in re.finditer(r"\{[^{}]*\}", text):
            try:
                row = json.loads(m.group(0))
                if isinstance(row, dict):
                    rows.append(row)
            except Exception:
                continue
        return rows


NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾","MY":"马来西亚","AU":"澳大利亚","IT":"意大利","ES":"西班牙","PT":"葡萄牙","AT":"奥地利","CZ":"捷克","RO":"罗马尼亚"}
def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if CC_RE.match(cc or "") else "🌐"
def write_readme(stats):
    lines = ["# ProxyIP", "", f"共 {stats['total']} 个 · 更新于 {stats['time']}", ""]
    for cc, n in stats["by_country"].items():
        lines.append(f"- {flag(cc)}{NAMES.get(cc, cc)} {n}")
    lines.append("")
    path = STATS.parent / "README.md"
    atomic_write(path, "\n".join(lines))

pool = {}          # ip -> country
sources = {}       # name -> {fetched, added, error}

def add_source(name, items):
    """items: list[(ip, country)] or list[(ip, country, port)]

    未知地区 (空/UN/非两位字母) 一律过滤, 不入库, 避免订阅出现 UN 节点。
    """
    added = filtered_unknown = filtered_invalid = 0
    for item in items:
        try:
            ip, cc = item[0], (item[1] or "").strip().upper()[:2]
            port = int(item[2]) if len(item) > 2 and str(item[2]).strip() else 443
        except (TypeError, ValueError, IndexError):
            filtered_invalid += 1  # 单行脏数据只丢该行, 不报废整源
            continue
        if not CC_RE.match(cc) or cc == "UN":
            filtered_unknown += 1
            continue
        if not valid_port(port) or not valid_ip(ip):
            filtered_invalid += 1
            continue
        if ip not in pool:
            pool[ip] = (cc, port)
            added += 1
    sources[name] = {"fetched": len(items), "added": added,
                     "filtered_unknown": filtered_unknown,
                     "filtered_invalid": filtered_invalid, "error": None}
    return added

def fail(name, e):
    sources[name] = {"fetched": 0, "added": 0, "error": str(e)[:200]}

# 1) Xgonce (每6小时更新, 带国家)
try:
    text = get("https://raw.githubusercontent.com/xgonce/Cloudflare_IP/refs/heads/main/result.csv")
    rows = list(csv.DictReader(io.StringIO(text)))
    items = [(r.get("IP", "").strip(), (r.get("CF归属国") or "").strip(), (r.get("端口") or "443").strip()) for r in rows]
    if add_source("xgonce", items) == 0:
        raise RuntimeError("xgonce added 0 (header changed or empty?)")
except Exception as e:
    fail("xgonce", e)

# 2) bestcf ProxyIP合集域名 (约72个) -> 检测接口取出口IP/国家
try:
    html = get("https://bestcf.pages.dev/")
    m = re.search(r"proxyList=\[(.*?)\]", html, re.S)
    domains = list(dict.fromkeys(re.findall(r'label:"[^"]+",value:"([^"]+)"', m.group(1))))[:200] if m else []  # 条数上限防源膨胀
    def check(domain):
        try:
            url = "https://api-proxyip-check.pages.dev/check?proxyip=" + urllib.parse.quote(domain)
            d = json.loads(get(url, 20))
            for probe in ("ipv4", "ipv6"):  # 与 verify() 探针顺序统一, 防归属抖动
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

# 5b) 优质补充源提升为基础源 (2026-12-29 按比例抽样复测, 每源10%上限200下限20:
#     xgonce 98.5%(65/66)/bestcf域名 100%(20/20)/tg按国家 82.5%(94/114)/
#     CM精选 97.1%(135/139) 保留基础; weduo精选 45%/wshdliu 45%/
#     mingyu全量2.5%(3/119)/IPDB全量1.7%(12/723)/CFnew全量0/8573 已全移除(2026-12-29);
#     weduo精选38.2%/weduo全量17.1% 入候选补充池;
#     Xiaobei09 源已断移除)
#     tg-proxy-fetcher 按国家 (上游已验活, 1131 条)
try:
    items = []
    for cc in ("DE", "US", "NL", "FI", "PL", "GB", "CH", "FR", "LV", "CA",
               "SE", "RU", "BR", "HK", "JP", "KR", "TW", "SG", "IN", "MY"):
        try:
            url = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/" + urllib.parse.quote(f"{cc}_{NAMES[cc]}.txt")
            for line in get(url, 15, retries=1).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)", line.strip(), re.ASCII)
                if m: items.append((m.group(1), cc, int(m.group(2))))
        except Exception:
            continue
    if not items:
        raise RuntimeError("tg-proxy-fetcher empty")
    add_source("tg_fetcher", items)
except Exception as e:
    fail("tg_fetcher", e)

# 5c) CM中转提升为基础源 (2026-12-29 按比例抽样全量 98.5% 197/200; 量5332太大,
#     每地区上限100条入基础, 其余留补充tier5补缺口)
try:
    import hashlib as _hl
    _by_cc = {}
    for line in get("https://zip.cm.edu.kg/all.txt").splitlines():
        m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip(), re.ASCII)
        if m: _by_cc.setdefault(m.group(3), []).append((m.group(1), m.group(3), int(m.group(2))))
    items = []
    for cc, lst in _by_cc.items():
        if cc not in ("DE","US","NL","FI","PL","GB","CH","FR","LV","CA","SE","RU","BR","HK","JP","KR","TW","SG","IN","MY"): continue
        lst.sort(key=lambda x: _hl.sha1(f"{x[0]}:{x[2]}".encode()).hexdigest())
        items += lst[:100]
    add_source("cm_curated", items)
except Exception as e:
    fail("cm_curated", e)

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
#    - 全部地区: 每地区补到 100 个为止 (已超的不加); 东亚重点
#      HK/JP/KR/TW + 新加坡 SG 候选另加 weduolijia APAC 全量
#      all.txt (只取这五地区 + 小池 IN/MY)。
#    - 自动剔除 (全部已知地区): 全量档复验池内全部现有条目, 出口国家不对、
#      TLS 错误/超时、无响应、HTTP 状态异常任一即剔除; 失败条目进
#      failed.json 黑名单 (3 天), 轻量档来源池重新带入也会被剔除防回流,
#      过期后全量档可复验恢复。未知地区 (UN/空) 全部来源均过滤, 不入库。
#    检测接口用量约: 全量轮 ~2600 次 x 3 轮, 合计约 8000 次/天,
#    远低于每日 10 万次上限。
SMALL = {"IN", "MY"}
REVERIFY = {"US"}  # US池失效条目多: 每轮只保留验活通过的(全量验现有+种子, 轻量只信种子), 再补到100
EAST = {"HK", "JP", "KR", "TW", "SG"}
SUPPLEMENT = {"DE", "US", "NL", "FI", "PL", "GB", "CH", "FR", "LV", "CA",
              "SE", "RU", "BR"} | EAST | SMALL
MIN_REGION = 5  # 地区 ProxyIP 低于 5 个直接过滤, 不测、不入库
filtered_below_min = {}  # cc -> 过滤时数量, 记入 stats
TARGET = 100  # 全地区统一目标 (2027-01-01 由其余60上调)
EAST_TARGET = 100  # 与 TARGET 一致; 保留分开便于日后东亚单独调整, stats 亦分开记录
LIGHT_PER_REGION = 15
LIGHT_TOTAL = 60
_bj = datetime.now(timezone(timedelta(hours=8)))
_mode = os.environ.get("PROXYIP_VERIFY_MODE", "auto").strip().lower()
FULL_VERIFY = _mode != "light"  # auto/full 均为全量验活, 与三轮定时更新贴合; light 仅手动
_pool_snapshot = dict(pool)
_denylist_ips = set()  # 补充节异常回滚时仍剔除黑名单, 不复活已剔条目
try:
    import hashlib
    seed_candidates = {}   # (ip, port) -> cc
    seed_verified = {}     # (ip, port) -> 上次验活通过日期 (过期淘汰用)
    seed_path = Path(__file__).with_name("small_pool_seed.json")
    if seed_path.exists():
        for row in load_json_rows(seed_path):
            try:
                if row.get("cc") in SUPPLEMENT and valid_ip(row.get("ip", "")) and valid_port(row.get("port", 443)):
                    key = (row["ip"], int(row.get("port", 443)))
                    seed_candidates[key] = row["cc"]
                    # 旧格式无 verified 字段: 以今天起算, 30 天后未复验自动淘汰
                    seed_verified[key] = row.get("verified") or _bj.strftime("%Y-%m-%d")
            except Exception:
                continue  # 单行坏只丢该行
    raw_candidates = {}    # (ip, port) -> (cc, tier) 优先级见下, 全部验出口通过才入库
    def _cand(ip, port, cc, tier):
        if cc in SUPPLEMENT and valid_ip(ip) and valid_port(port):
            raw_candidates.setdefault((ip, int(port)), (cc, tier))
    # tier0 weduo精选(比例抽样45%) / tier1 wshdliu(45%)
    # tier2 FarelRA/proxyip-tracker Oracle网段扫描(2027-01-01全量验活84% 994/1180,
    #     colo与出口国家对齐好; 只收未满100地区, 大池地区不占验活配额)
    # tier3 OTC分类(68.4%, 与tg基础源同批数据重叠) / CFnew全量0/8573已移除(2026-12-29)
    # mingyu/IPDB/CFnew 已全移除(2026-12-29 全量测通过率2.5%/1.7%/0%)
    # tier5 CM中转 (98.5%, 量大保持补充补缺口) / tier6 weduo全量(东亚+小池, 12%); 全部先去重再验活
    try:
        for line in get("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/raw.all").splitlines():
            m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip(), re.ASCII)
            if m: _cand(m.group(1), m.group(2), m.group(3), 0)
    except Exception: pass
    try:
        for line in get("https://raw.githubusercontent.com/wshdliu/cf-us-residential-edgetunnel/refs/heads/main/output/proxyip.txt").splitlines():
            m = re.match(r"((?:\d{1,3}\.){3}\d{1,3})(?::(\d+))?", line.strip(), re.ASCII)
            if m: _cand(m.group(1), m.group(2) or 443, "US", 1)
    except Exception: pass
    try:
        _colo_cc = {"YYZ": "CA", "YUL": "CA", "ZRH": "CH", "ARN": "SE",
                    "GRU": "BR", "ICN": "KR", "NRT": "JP", "KIX": "JP",
                    "SIN": "SG", "HKG": "HK", "KUL": "MY", "BOM": "IN", "FRA": "DE",
                    "MUC": "DE", "AMS": "NL", "LHR": "GB", "CDG": "FR",
                    "MRS": "FR", "LAX": "US", "SJC": "US", "IAD": "US",
                    "ORD": "US", "EWR": "US", "MIA": "US"}
        _pool_counts = {}
        for _cc, _port in pool.values():
            _pool_counts[_cc] = _pool_counts.get(_cc, 0) + 1
        _farelra = get("https://raw.githubusercontent.com/FarelRA/proxyip-tracker/main/result/ips.csv")
        for row in csv.DictReader(io.StringIO(_farelra)):
            cc = _colo_cc.get((row.get("Colo") or "").strip().upper())
            # 只收未满目标地区 (小池IN/MY不设上限); 已满地区候选不入队,
            # 免大池(US/JP/SG等数百条)占验活配额。复验后跌破目标的地区
            # 本轮由其余源补, 下轮自动纳入本源。
            if cc and (cc in SMALL or _pool_counts.get(cc, 0) < TARGET):
                _cand((row.get("IP") or "").strip(), 443, cc, 2)
    except Exception: pass
    for fname in ("【ISP_运营商原生宽带】.json", "【BIZ_商业企业专线】.json", "【EDU_高校教育科研】.json"):
        try:
            url = "https://raw.githubusercontent.com/sinspired/tg-proxy-fetcher/main/data/proxyip/" + urllib.parse.quote(fname)
            for row in json.loads(get(url, 20, retries=1)):
                _cand(row.get("ip", ""), row.get("port", 443), (row.get("country") or "").upper(), 3)
        except Exception: pass
    for tier, (url, allowed) in ((5, ("https://zip.cm.edu.kg/all.txt", SUPPLEMENT)),
            (6, ("https://raw.githubusercontent.com/weduolijia/-CF-IP/main/all.txt", EAST | SMALL))):
        try:
            for line in get(url).splitlines():
                m = re.match(r"((?:\d{1,3}\.){3}\d{1,3}):(\d+)#([A-Z]{2})\b", line.strip(), re.ASCII)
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
    denylist = {}          # ip -> (cc, port, date_str) 未过期; 按 IP 封, 换端口/换标签不能绕过
    if failed_path.exists():
        for row in load_json_rows(failed_path):
            try:
                age = (_bj.date() - datetime.strptime(row["date"], "%Y-%m-%d").date()).days
            except Exception:
                continue
            if age <= FAILED_DAYS and valid_ip(row.get("ip", "")) and valid_port(row.get("port", 443)):
                denylist[row["ip"]] = (row.get("cc", ""), int(row.get("port", 443)), row["date"])
    _denylist_ips.update(denylist)
    denylist_removed = 0
    for ip in list(pool):
        if ip in denylist:
            del pool[ip]
            denylist_removed += 1
    seed_candidates = {k: v for k, v in seed_candidates.items() if k[0] not in denylist}
    raw_candidates = {k: v for k, v in raw_candidates.items() if k[0] not in denylist}

    # TLS/连接自动剔除阈值 (检测接口探针口径, 相对值):
    # tls/http 缺失或超时、无响应、TLS 错误、状态非 200 即不通过;
    # connect_ms 若返回则同样限时, 缺失不单独判失败。
    CONNECT_MAX_MS = 2000
    TLS_MAX_MS = 2000
    HTTP_MAX_MS = 3000
    def verify(item):
        """返回 (status, result): pass=通过 / fail=确定失败(进黑名单) /
        skip=接口异常或字段缺失, 不判死不拉黑 (防接口降级批量误杀)。"""
        (ip, port), cc = item
        try:
            url = "https://api-proxyip-check.pages.dev/check?proxyip=" + urllib.parse.quote(f"{ip}:{port}")
            d = json.loads(get(url, 8, retries=1))
        except Exception:
            return ("skip", None)
        probes = d.get("probe_results") if isinstance(d, dict) else None
        if not isinstance(probes, dict) or not probes:
            return ("skip", None)
        saw_definitive = False
        for probe in ("ipv4", "ipv6"):
            probe_r = probes.get(probe) or {}
            if not isinstance(probe_r, dict):
                continue
            exit_ = probe_r.get("exit")
            if exit_ is not None and not isinstance(exit_, dict):
                continue
            if not exit_:
                # 实测死节点口径: exit=null + ok=false + error 有值 -> 确定失败;
                # exit 缺失但无 error/ok 不为 false 才疑似接口异常, 按跳过
                if probe_r.get("ok") is False or probe_r.get("error"):
                    saw_definitive = True
                continue
            if "country" not in exit_ or "ok" not in probe_r:
                continue  # 字段缺失按跳过, 不判死
            if (exit_.get("country") or "").upper() != cc:
                saw_definitive = True
                continue
            if probe_r.get("ok") is not True or probe_r.get("error"):
                saw_definitive = True
                continue
            if probe_r.get("status_code") not in (None, 200):
                saw_definitive = True
                continue
            connect_ms = probe_r.get("connect_ms")
            tls_ms = probe_r.get("tls_ms")
            http_ms = probe_r.get("http_ms")
            if not isinstance(tls_ms, (int, float)) or not isinstance(http_ms, (int, float)):
                continue  # 计时字段缺失疑似接口降级, 跳过不判死
            if tls_ms > TLS_MAX_MS or http_ms > HTTP_MAX_MS:
                saw_definitive = True
                continue
            if isinstance(connect_ms, (int, float)) and connect_ms > CONNECT_MAX_MS:
                saw_definitive = True
                continue
            return ("pass", (ip, cc, port, tls_ms, http_ms))
        return ("fail", None) if saw_definitive else ("skip", None)

    checked_keys = set()   # 本轮实际验过的 (ip, port)
    verified_map = {}      # 本轮验过且通过的 (ip, port) -> cc
    failed_map = {}        # 本轮验过且确定失败的 (ip, port) -> cc (进黑名单)
    skipped_keys = set()   # 接口异常跳过的, 不进黑名单也不删种子
    def verify_batch(items, guard=False):
        """批级断路器: skip 比例 >20% (接口降级) 时本批失败不拉黑;
        guard=True 的复验批直接抛错整节回滚, 防健康条目批量误杀。"""
        if not items:
            return []
        checked_keys.update(k for k, _cc in items)
        with ThreadPoolExecutor(24) as ex:
            outcomes = list(ex.map(verify, items))
        results, batch_failed, batch_skipped = [], [], 0
        for (key, cc), (status, result) in zip(items, outcomes):
            if status == "pass":
                verified_map[key] = cc
                skipped_keys.discard(key)
                results.append(result)
            elif status == "fail":
                skipped_keys.discard(key)
                batch_failed.append((key, cc))
            else:
                batch_skipped += 1
                skipped_keys.add(key)
                checked_keys.discard(key)  # 没验成不算验过, 种子保留
        if len(items) >= 20 and batch_skipped > len(items) * 0.2:
            if guard:
                raise RuntimeError(
                    f"verify API degraded: skipped {batch_skipped}/{len(items)}")
            # 非 guard 批: 失败可能混入接口故障, 本批不拉黑、不删种子
            for key, _cc in batch_failed:
                checked_keys.discard(key)
            return results
        for key, cc in batch_failed:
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
        verified = verify_batch(list(small_candidates.items()), guard=True)
        if small_candidates and len(verified) < len(small_candidates) * 0.5:
            raise RuntimeError(f"small-pool verify too few: {len(verified)}/{len(small_candidates)}")
        verified_ips = {r[0] for r in verified}
        removed = 0
        for ip, (cc, _port) in list(pool.items()):
            if cc in SMALL and ip not in verified_ips and ip not in {k[0] for k in skipped_keys}:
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
        verified = verify_batch(list(us_candidates.items()), guard=True)
        if us_candidates and len(verified) < len(us_candidates) * 0.5:
            raise RuntimeError(f"US verify too few: {len(verified)}/{len(us_candidates)}")
        verified_ips = {r[0] for r in verified}
        removed = 0
        for ip, (cc, _port) in list(pool.items()):
            if cc in REVERIFY and ip not in verified_ips and ip not in {k[0] for k in skipped_keys}:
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
        verified = verify_batch(rest_items, guard=True)
        if rest_items and len(verified) < len(rest_items) * 0.5:
            raise RuntimeError(
                f"all-region verify too few (API outage?): {len(verified)}/{len(rest_items)}")
        verified_ips = {r[0] for r in verified}
        removed_by_cc = {}
        for ip, (cc, _port) in list(pool.items()):
            if cc in rest and ip not in verified_ips and ip not in {k[0] for k in skipped_keys}:
                del pool[ip]
                removed_by_cc[cc] = removed_by_cc.get(cc, 0) + 1
        detail["all_region_reverify"] = {
            "checked": len(rest_items), "verified": len(verified),
            "removed": sum(removed_by_cc.values()), "removed_by_cc": removed_by_cc}
        total_checked += len(rest_items)
        total_verified += len(verified)
        total_removed += sum(removed_by_cc.values())

    # 6a4) 非 SUPPLEMENT 地区 (xgonce/bestcf 带入的 AU/IT 等) 全量档同样验活,
    #      不再零验活直接入库; 失败剔除, 接口降级时 guard 回滚整节
    if FULL_VERIFY:
        other_items = [((ip, port), cc) for ip, (cc, port) in pool.items()
                       if cc not in SUPPLEMENT]
        if other_items:
            verified = verify_batch(other_items, guard=True)
            if len(verified) < len(other_items) * 0.5:
                raise RuntimeError(
                    f"non-supplement verify too few: {len(verified)}/{len(other_items)}")
            verified_ips = {r[0] for r in verified}
            removed = 0
            for ip, (cc, _port) in list(pool.items()):
                if cc not in SUPPLEMENT and ip not in verified_ips and ip not in {k[0] for k in skipped_keys}:
                    del pool[ip]
                    removed += 1
            detail["non_supplement_reverify"] = {
                "checked": len(other_items), "verified": len(verified), "removed": removed}
            total_checked += len(other_items)
            total_verified += len(verified)
            total_removed += removed

    # 6b) 其余地区: 补到目标数 (全地区100)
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
            if total_checked + sum(st["checked"] for st in state.values()) > 6000:
                break  # 全量轮全局检测上限, 防候选爆炸
            _failed_before = dict(failed_map)
            _checked_before = set(checked_keys)
            _results = verify_batch(batch)
            if not _results:
                # 整批零通过 (含小批) 判定检测接口故障: 失败与已验标记一并回滚,
                # 不误封黑名单、不误删种子
                failed_map.clear(); failed_map.update(_failed_before)
                checked_keys.clear(); checked_keys.update(_checked_before)
                break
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
    SEED_EXPIRE_DAYS = 30  # 种子 30 天未复验通过自动淘汰, 防只增不减
    def _seed_rows(merged):
        today = _bj.strftime("%Y-%m-%d")
        rows = []
        for (ip, port), cc in sorted(merged.items(), key=lambda kv: (kv[1], kv[0][0], kv[0][1])):
            if cc not in SUPPLEMENT:
                continue  # 非补充地区不进种子
            verified_date = today if (ip, port) in verified_map else seed_verified.get((ip, port), today)
            try:
                age = (_bj.date() - datetime.strptime(verified_date, "%Y-%m-%d").date()).days
            except Exception:
                age = 0
            if age > SEED_EXPIRE_DAYS:
                continue
            rows.append({"cc": cc, "ip": ip, "port": port, "verified": verified_date})
        return rows
    if not FULL_VERIFY and verified_map:
        merged = {k: v for k, v in seed_candidates.items() if k not in failed_map}
        merged.update(verified_map)
        rows = _seed_rows(merged)
        atomic_write(seed_path, json.dumps(rows, ensure_ascii=False, indent=1) + "\n")
        seed_size = len(rows)
    if FULL_VERIFY:
        new_seed = {k: v for k, v in seed_candidates.items()
                    if k not in checked_keys or k in verified_map}
        new_seed.update(verified_map)
        rows = _seed_rows(new_seed)
        atomic_write(seed_path, json.dumps(rows, ensure_ascii=False, indent=1) + "\n")
        seed_size = len(rows)

    # 6d) 回写黑名单: 本轮失败收录, 本轮通过/已过期删除, 没验到的保留
    today = _bj.strftime("%Y-%m-%d")
    verified_ips = {ip for ip, _port in verified_map}
    new_denylist = {ip: v for ip, v in denylist.items() if ip not in verified_ips}
    for (ip, port), cc in failed_map.items():
        new_denylist[ip] = (cc, port, today)
    rows = [{"cc": cc, "ip": ip, "port": port, "date": date}
            for ip, (cc, port, date) in sorted(new_denylist.items(),
                                               key=lambda kv: (kv[1][0], kv[0], kv[1][1]))]
    atomic_write(failed_path, json.dumps(rows, ensure_ascii=False, indent=1) + "\n")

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
    for ip in list(pool):
        if ip in _denylist_ips:
            del pool[ip]  # 回滚不复活黑名单已剔条目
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
existing_lines = OUT.read_text(encoding="utf-8", errors="replace").splitlines() if OUT.exists() else []
existing = len(existing_lines)
stats["existing"] = existing
_prev_region = {}
for _line in existing_lines:
    if "|" in _line:
        _cc = _line.split("|", 1)[0].strip().upper()
        if _cc:
            _prev_region[_cc] = _prev_region.get(_cc, 0) + 1
# 单地区清零拦截: 上轮 >=20 的地区本轮跌破 MIN_REGION 判定异常, 不覆盖
_wiped = {cc: n for cc, n in _prev_region.items()
          if n >= 20 and by_country.get(cc, 0) < MIN_REGION}
stats["wiped_regions"] = _wiped
ok = (sources.get("xgonce", {}).get("error") is None and len(pool) >= 100
      and len(pool) >= existing * 0.8 and not _wiped)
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
atomic_write(STATS, json.dumps(stats, ensure_ascii=False, indent=2))
print(json.dumps(stats, ensure_ascii=False))
sys.exit(0 if ok else 1)
