#!/usr/bin/env python3
"""优选IP生成器(新加坡 Bemby 口径): 入口优先亚洲低延迟, 出口地区由 region+ProxyIP 池决定。

入口地区自动跟随 ProxyIP 出口池: 出口池新增/消失地区, 入口自动增删,
不用再手动改配额表。限制: 单地区配额不超过出口池数量、硬上限 22,
总配额上限 220, 新地区按大洲给默认配额; 出口池读不到时回退内置配额表。
不再追求入口地区=出口地区。bestip.txt 按新加坡出发适用性排序配额:
  亚洲 SG/HK/JP/KR/TW/MY/IN 大配额, 美欧只作备份小配额。
来源优先级(同地区内靠前优先, 去重):
  1. Cdngogo 带测速(过滤延迟>300ms/非443)
  2. Bigshark 分地区
  3. 天诚2 亚洲分地区(sg/hk/jp/kr/tw, 剥哨兵行)
  4. Fnxa 美国官方段 + cf-ip-screener 海外测速(只补 US/CA 入口备份)
  5. CM 中转IP库 https://zip.cm.edu.kg/all.txt 按地区补足配额(随机轮换)
全量合并 -> bestip-all.txt; VPS789 域名兜底 -> domains.txt(剥哨兵行);
输出格式 IP:port#国旗中文地区 CC, 兼容 EDT ADDAPI 自定义优选。
保护: 单源失败跳过; CM 失败或总量异常保留旧 bestip 不覆盖。
"""
import json, random, re, sys, urllib.request
from collections import Counter, OrderedDict
from datetime import datetime, timezone, timedelta
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0"}
ROOT = Path(__file__).resolve().parent
CM_URL = "https://zip.cm.edu.kg/all.txt"
NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾","MY":"马来西亚","AU":"澳大利亚","NZ":"新西兰","ID":"印度尼西亚","TH":"泰国","VN":"越南","PH":"菲律宾","IT":"意大利","ES":"西班牙","PT":"葡萄牙","AT":"奥地利","CZ":"捷克","RO":"罗马尼亚","IE":"爱尔兰","BE":"比利时","DK":"丹麦","NO":"挪威","MX":"墨西哥","AR":"阿根廷","CL":"智利","ZA":"南非","AE":"阿联酋","TR":"土耳其","UA":"乌克兰","HU":"匈牙利","GR":"希腊","IL":"以色列"}
# 新加坡出发配额: 亚洲大配额, 美欧备份
QUOTA = OrderedDict([("SG",22),("HK",22),("JP",22),("KR",16),("TW",16),("MY",12),("IN",12),
                     ("US",12),("DE",9),("NL",9),("GB",7),("FR",6),("FI",6),("PL",6),
                     ("CH",5),("LV",5),("SE",5),("CA",5),("RU",4),("BR",2)])
ASIA = ["SG","HK","JP","KR","TW","MY","IN"]
ASIA_PAC = set(ASIA) | {"AU","NZ","ID","TH","VN","PH"}
EUROPE = {"DE","NL","FI","PL","GB","CH","FR","LV","SE","RU","IT","ES","PT","AT","CZ","RO","IE","BE","DK","NO","UA","HU","GR"}
MAX_PER_REGION = 22   # 单地区入口硬上限
MAX_TOTAL = 220       # 入口总配额上限
ACTIVE = dict(QUOTA)  # 本轮生效配额, fetch_bestip 里按出口池重算

def active_quota(counts):
    """入口地区自动跟随出口池, 并加限制。counts 为空时回退内置配额。"""
    if not counts:
        return OrderedDict(QUOTA), "fallback"
    quota = {}
    for cc, exit_n in counts.items():
        if cc not in NAMES or exit_n < 1:
            continue
        tier = QUOTA.get(cc, 12 if cc in ASIA_PAC else 6 if cc in EUROPE else 5)
        quota[cc] = max(1, min(tier, MAX_PER_REGION, exit_n))
    # 总量限制: 超限先削非亚洲、出口少的地区, 最低保留 2 (出口不足时保留出口数)
    while sum(quota.values()) > MAX_TOTAL:
        cand = [cc for cc in quota if quota[cc] > min(2, counts[cc])]
        if not cand:
            break
        cc = min(cand, key=lambda c: (c in ASIA_PAC, counts[c]))
        quota[cc] -= 1
    order = sorted(quota, key=lambda c: (c not in ASIA_PAC, -quota[c], -counts[c], c))
    return OrderedDict((cc, quota[cc]) for cc in order), "follow-exit-pool"
SENTINEL = {"162.159.197.1","162.159.198.1"}
CDNGOGO = "https://raw.githubusercontent.com/cdngogo/CFIP/refs/heads/main/best_ips.txt"
BIGSHARK = "https://raw.githubusercontent.com/bigshark1024/cfip/refs/heads/main/best_ips.txt"
FNXA = "https://raw.githubusercontent.com/fnxa0524/best-cf/refs/heads/main/best-cf-ipv4.txt"
SCREENER = "https://raw.githubusercontent.com/200111226011qw-debug/cf-ip-screener/refs/heads/main/result/clean-ips.txt"
VPS789 = "https://bestcf.pages.dev/vps789/top20.txt"
LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})#?(.*)$")
CC_RE = re.compile(r"\b([A-Z]{2})\b")

def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if len(cc) == 2 and cc.isalpha() else "🌐"

def get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8-sig", "replace")

def valid(ip, port):
    return all(int(x) <= 255 for x in ip.split(".")) and 1 <= int(port) <= 65535

def proxyip_counts():
    p = ROOT.parent / "proxyip" / "proxyip.txt"
    try:
        text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else \
            get("https://raw.githubusercontent.com/grass3389/velorix8472/main/proxyip/proxyip.txt")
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
    run("cdngogo", cdngogo); run("bigshark", bigshark)
    run("tiancheng2", tiancheng); run("us_official", us_official)
    # CM 底座补足
    text = get(CM_URL)
    cm = {cc: [] for cc in ACTIVE}; total = 0
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if not m: continue
        total += 1
        cc = parse_cc(m.group(3))
        if cc in cm and valid(m.group(1), m.group(2)) and (m.group(1), int(m.group(2))) not in seen:
            cm[cc].append((m.group(1), int(m.group(2))))
    filtered = sum(len(v) for v in groups.values()) + sum(len(v) for v in cm.values())
    if filtered < 100:
        raise RuntimeError(f"filtered too few: {filtered}")
    seed = now.strftime("%Y%m%d") + str(now.hour // 6)
    rng = random.Random(seed)
    sampled, full, stats = [], [], {}
    for cc, quota in ACTIVE.items():
        prio = groups[cc]
        cm_items = sorted(set(cm[cc]))
        rng.shuffle(cm_items)
        merged = prio + [(ip, port, "cm") for ip, port in cm_items]
        for ip, port, _ in merged:
            full.append(f"{ip}:{port}#{flag(cc)}{NAMES[cc]} {cc}")
        pick = merged[:quota]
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
            "quota_mode": quota_mode, "quota_total": sum(ACTIVE.values()),
            "regions": list(ACTIVE), "sources": src_stats, "by_region": stats}

def fetch_domains():
    out = []
    for line in get(VPS789).splitlines():
        line = line.strip()
        if not line or line.split(":")[0] in SENTINEL: continue
        if re.match(r"^[\w.-]+:\d+#", line): out.append(line)
    if len(out) < 5: raise RuntimeError(f"domains too few: {len(out)}")
    (ROOT / "domains.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
    return {"total": len(out)}

def write_docs(now, region, domains):
    if region is None and (ROOT / "README.md").exists():
        return  # 入口抓取失败保留旧统计, 不重写成无地区表版本
    lines = ["# 优选IP生成器", "", f"更新于 {now.strftime('%Y-%m-%d %H:%M:%S')}", ""]
    if region:
        lines += [f"## 入口优选 bestip.txt（新加坡口径：亚洲优先，地区自动跟随出口池，共 {region['picked']} 个）", ""]
        for cc, s in region["by_region"].items():
            lines.append(f"- {flag(cc)}{NAMES[cc]} 优选 {s['picked']}/{s['full']} · ProxyIP {s['proxyip']}")
        lines.append("")
    if domains:
        lines += [f"## 域名兜底 domains.txt（共 {domains['total']} 个）", ""]
    (ROOT / "README.md").write_text("\n".join(lines), encoding="utf-8")

def main():
    now = datetime.now(timezone(timedelta(hours=8)))
    result = {"time": now.strftime("%Y-%m-%d %H:%M:%S"), "region": None, "domains": None, "errors": {}}
    for key, fn in (("region", lambda: fetch_bestip(now)), ("domains", fetch_domains)):
        try: result[key] = fn()
        except Exception as e: result["errors"][key] = str(e)[:200]
    write_docs(now, result["region"], result["domains"])
    (ROOT / "bestip_stats.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("time","errors")}, ensure_ascii=False))
    if result["region"]: print("bestip picked", result["region"]["picked"], result["region"]["sources"])
    if result["domains"]: print("domains", result["domains"]["total"])
    return 0

if __name__ == "__main__":
    sys.exit(main())
