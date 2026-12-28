#!/usr/bin/env python3
"""优选IP生成器(新加坡 Bemby 口径): 入口优先亚洲低延迟, 出口地区由 region+ProxyIP 池决定。

不再追求入口地区=出口地区。bestip.txt 按新加坡出发适用性排序配额:
  亚洲 SG/HK/JP/KR/TW/IN 大配额, 美欧只作备份小配额。
来源优先级(同地区内靠前优先, 去重):
  1. Cdngogo 带测速(过滤延迟>300ms/非443)
  2. Bigshark 分地区
  3. 天诚2 亚洲分地区(sg/hk/jp/kr/tw, 剥哨兵行)
  4. Fnxa 美国官方段 + cf-ip-screener 海外测速(只补 US/CA 入口备份)
  5. CM 中转IP库 https://zip.cm.edu.kg/all.txt 按地区补足配额(随机轮换)
全量合并 -> bestip-all.txt; VPS789 域名兜底 -> domains.txt(剥哨兵行);
CMIN2 移动优选 -> cmin2.txt(国内口径, Bemby 降级保留兼容)。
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
NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾"}
# 新加坡出发配额: 亚洲大配额, 美欧备份
QUOTA = OrderedDict([("SG",22),("HK",22),("JP",22),("KR",16),("TW",16),("IN",12),
                     ("US",12),("DE",9),("NL",9),("GB",7),("FR",6),("FI",6),("PL",6),
                     ("CH",5),("LV",5),("SE",5),("CA",5),("RU",4),("BR",2)])
ASIA = ["SG","HK","JP","KR","TW","IN"]
SENTINEL = {"162.159.197.1","162.159.198.1"}
CDNGOGO = "https://raw.githubusercontent.com/cdngogo/CFIP/refs/heads/main/best_ips.txt"
BIGSHARK = "https://raw.githubusercontent.com/bigshark1024/cfip/refs/heads/main/best_ips.txt"
FNXA = "https://raw.githubusercontent.com/fnxa0524/best-cf/refs/heads/main/best-cf-ipv4.txt"
SCREENER = "https://raw.githubusercontent.com/200111226011qw-debug/cf-ip-screener/refs/heads/main/result/clean-ips.txt"
VPS789 = "https://bestcf.pages.dev/vps789/top20.txt"
CMIN2_SOURCES = [
    ("090227-cmcc", "https://090227.pages.dev/bestcf?isp=cmcc&ips=50", None),
    ("wetest-mobile", "https://bestcf.pages.dev/wetest/ipv4.txt", "移动"),
    ("cfyes-mobile", "https://bestcf.pages.dev/cfyes/ipv4.txt", "移动"),
    ("ss-mobile", "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/best_ips.txt", None),
]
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
    if cc not in QUOTA or not valid(ip, port) or ip in SENTINEL:
        return False
    key = (ip, int(port))
    if key in seen:
        return False
    seen.add(key)
    groups[cc].append((ip, int(port), source))
    return True

def fetch_bestip(now):
    groups = {cc: [] for cc in QUOTA}   # cc -> [(ip,port,source)] 按优先级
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
    cm = {cc: [] for cc in QUOTA}; total = 0
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if not m: continue
        total += 1
        cc = m.group(3).strip().upper()[:2]
        if cc in cm and valid(m.group(1), m.group(2)) and (m.group(1), int(m.group(2))) not in seen:
            cm[cc].append((m.group(1), int(m.group(2))))
    filtered = sum(len(v) for v in groups.values()) + sum(len(v) for v in cm.values())
    if filtered < 100:
        raise RuntimeError(f"filtered too few: {filtered}")
    seed = now.strftime("%Y%m%d") + str(now.hour // 6)
    rng = random.Random(seed)
    counts = proxyip_counts()
    sampled, full, stats = [], [], {}
    for cc, quota in QUOTA.items():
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
    (ROOT / "bestip.txt").write_text("\n".join(sampled) + "\n", encoding="utf-8")
    (ROOT / "bestip-all.txt").write_text("\n".join(full) + "\n", encoding="utf-8")
    return {"upstream_total": total, "filtered": filtered, "picked": len(sampled),
            "sources": src_stats, "by_region": stats}

def fetch_domains():
    out = []
    for line in get(VPS789).splitlines():
        line = line.strip()
        if not line or line.split(":")[0] in SENTINEL: continue
        if re.match(r"^[\w.-]+:\d+#", line): out.append(line)
    if len(out) < 5: raise RuntimeError(f"domains too few: {len(out)}")
    (ROOT / "domains.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
    return {"total": len(out)}

def fetch_cmin2():
    seen, out, sources = set(), [], {}
    for name, url, must in CMIN2_SOURCES:
        try: text = get(url)
        except Exception as e:
            sources[name] = {"fetched": 0, "added": 0, "error": str(e)[:120]}; continue
        fetched = added = 0
        for line in text.splitlines():
            m = LINE.match(line.strip())
            if not m: continue
            ip, port, remark = m.groups(); remark = remark.strip()
            if (must and must not in remark) or not valid(ip, port): continue
            fetched += 1
            if (ip, int(port)) in seen: continue
            seen.add((ip, int(port)))
            out.append(f"{ip}:{port}#CMIN2移动 {re.sub(r'\s+',' ',remark)[:60]}".rstrip()); added += 1
        sources[name] = {"fetched": fetched, "added": added, "error": None}
    if len(out) < 10: raise RuntimeError(f"cmin2 too few: {len(out)}")
    (ROOT / "cmin2.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
    return {"total": len(out), "sources": sources}

def write_docs(now, region, domains, cmin2):
    lines = ["# 优选IP生成器", "", f"更新于 {now.strftime('%Y-%m-%d %H:%M:%S')}", ""]
    if region:
        lines += [f"## 入口优选 bestip.txt（新加坡口径：亚洲优先，共 {region['picked']} 个）", ""]
        for cc, s in region["by_region"].items():
            lines.append(f"- {flag(cc)}{NAMES[cc]} 优选 {s['picked']}/{s['full']} · ProxyIP {s['proxyip']}")
        lines.append("")
    if domains:
        lines += [f"## 域名兜底 domains.txt（共 {domains['total']} 个）", ""]
    if cmin2:
        lines += [f"## CMIN2 移动优选 cmin2.txt（共 {cmin2['total']} 个）", ""]
    (ROOT / "README.md").write_text("\n".join(lines), encoding="utf-8")

def main():
    now = datetime.now(timezone(timedelta(hours=8)))
    result = {"time": now.strftime("%Y-%m-%d %H:%M:%S"), "region": None, "domains": None, "cmin2": None, "errors": {}}
    for key, fn in (("region", lambda: fetch_bestip(now)), ("domains", fetch_domains), ("cmin2", fetch_cmin2)):
        try: result[key] = fn()
        except Exception as e: result["errors"][key] = str(e)[:200]
    write_docs(now, result["region"], result["domains"], result["cmin2"])
    (ROOT / "bestip_stats.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("time","errors")}, ensure_ascii=False))
    if result["region"]: print("bestip picked", result["region"]["picked"], result["region"]["sources"])
    if result["domains"]: print("domains", result["domains"]["total"])
    if result["cmin2"]: print("cmin2", result["cmin2"]["total"])
    return 0

if __name__ == "__main__":
    sys.exit(main())
