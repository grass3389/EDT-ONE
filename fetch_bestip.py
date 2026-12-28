#!/usr/bin/env python3
"""优选IP生成器: 只抓 ProxyIP 所在地区的优选IP, 兼容 CMIN2/ADDAPI 格式 (IP:port#备注)。

来源:
  - 地区优选: CM 中转IP库 https://zip.cm.edu.kg/all.txt (IP:port#CC)
    只保留 proxyip.txt 里出现的地区, 每地区随机抽 10 个 -> bestip.txt
    全量过滤结果 -> bestip-all.txt
  - CMIN2(移动精品网)优选: 090227 cmcc / WeTest移动 / CFYes移动 / SS移动
    合并去重 -> cmin2.txt
输出格式统一 IP:port#备注, 可直接填 EDT 的 ADDAPI / 优选订阅生成。
统计 -> bestip_stats.json, 说明 -> BESTIP.md, README 追加统计段。
保护: 源失败或数量异常时保留旧文件不覆盖, 退出码 0 不阻断 proxyip 提交。
"""
import json, random, re, sys, urllib.request
from collections import Counter, OrderedDict
from datetime import datetime, timezone, timedelta
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0"}
ROOT = Path(__file__).resolve().parent
CM_URL = "https://zip.cm.edu.kg/all.txt"
PER_REGION = 10
NAMES = {"DE":"德国","US":"美国","NL":"荷兰","FI":"芬兰","PL":"波兰","GB":"英国","CH":"瑞士","FR":"法国","LV":"拉脱维亚","CA":"加拿大","JP":"日本","SG":"新加坡","SE":"瑞典","KR":"韩国","HK":"香港","RU":"俄罗斯","IN":"印度","BR":"巴西","TW":"台湾"}
CMIN2_SOURCES = [
    ("090227-cmcc", "https://090227.pages.dev/bestcf?isp=cmcc&ips=50", None),
    ("wetest-mobile", "https://bestcf.pages.dev/wetest/ipv4.txt", "移动"),
    ("cfyes-mobile", "https://bestcf.pages.dev/cfyes/ipv4.txt", "移动"),
    ("ss-mobile", "https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/best_ips.txt", None),
]
LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})#?(.*)$")

def flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc) if len(cc) == 2 and cc.isalpha() else "🌐"

def get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8-sig", "replace")

def valid(ip, port):
    return all(int(x) <= 255 for x in ip.split(".")) and 1 <= int(port) <= 65535

def proxyip_regions():
    """proxyip.txt 地区按数量降序; 本地无文件时拉仓库 raw。"""
    p = ROOT / "proxyip.txt"
    if p.exists():
        text = p.read_text(encoding="utf-8", errors="replace")
    else:
        text = get("https://raw.githubusercontent.com/grass3389/velorix8472/main/proxyip.txt")
    counts = Counter()
    for line in text.splitlines():
        if "|" in line:
            counts[line.split("|", 1)[0].strip().upper()] += 1
    counts = {cc: n for cc, n in counts.items() if cc in NAMES}  # 排除 UN 未知地区
    return OrderedDict(sorted(counts.items(), key=lambda kv: -kv[1]))

def fetch_region_bestip(regions, now):
    text = get(CM_URL)
    groups = {cc: {} for cc in regions}  # cc -> {(ip,port): None}
    total = 0
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if not m:
            continue
        total += 1
        ip, port, remark = m.groups()
        cc = remark.strip().upper()[:2]
        if cc in groups and valid(ip, port):
            groups[cc][(ip, int(port))] = None
    filtered = sum(len(v) for v in groups.values())
    if filtered < 100:
        raise RuntimeError(f"filtered too few: {filtered}")
    # 每6小时轮换抽样: 种子=北京时间日期+小时段
    seed = now.strftime("%Y%m%d") + str(now.hour // 6)
    rng = random.Random(seed)
    sampled, full = [], []
    stats = {}
    for cc in regions:
        items = sorted(groups[cc].keys())
        for ip, port in items:
            full.append(f"{ip}:{port}#{flag(cc)}{NAMES.get(cc, cc)} {cc}")
        pick = items if len(items) <= PER_REGION else sorted(rng.sample(items, PER_REGION))
        for ip, port in pick:
            sampled.append(f"{ip}:{port}#{flag(cc)}{NAMES.get(cc, cc)} {cc}")
        stats[cc] = {"full": len(items), "picked": len(pick), "proxyip": regions[cc]}
    (ROOT / "bestip.txt").write_text("\n".join(sampled) + "\n", encoding="utf-8")
    (ROOT / "bestip-all.txt").write_text("\n".join(full) + "\n", encoding="utf-8")
    return {"upstream_total": total, "filtered": filtered, "picked": len(sampled), "by_region": stats}

def fetch_cmin2():
    seen, out, sources = set(), [], {}
    for name, url, must in CMIN2_SOURCES:
        try:
            text = get(url)
        except Exception as e:
            sources[name] = {"fetched": 0, "added": 0, "error": str(e)[:120]}
            continue
        fetched = added = 0
        for line in text.splitlines():
            m = LINE.match(line.strip())
            if not m:
                continue
            ip, port, remark = m.groups()
            remark = remark.strip()
            if must and must not in remark:
                continue
            if not valid(ip, port):
                continue
            fetched += 1
            key = (ip, int(port))
            if key in seen:
                continue
            seen.add(key)
            note = re.sub(r"\s+", " ", remark)[:60]
            out.append(f"{ip}:{port}#CMIN2移动 {note}".rstrip())
            added += 1
        sources[name] = {"fetched": fetched, "added": added, "error": None}
    if len(out) < 10:
        raise RuntimeError(f"cmin2 too few: {len(out)}")
    (ROOT / "cmin2.txt").write_text("\n".join(out) + "\n", encoding="utf-8")
    return {"total": len(out), "sources": sources}

def write_docs(now, region_stats, cmin2_stats):
    lines = ["# 优选IP生成器", "",
             f"更新于 {now.strftime('%Y-%m-%d %H:%M:%S')} (Asia/Shanghai) · 每 6 小时自动抓取一次（00/06/12/18）", "",
             "格式兼容 CMIN2 / EDT ADDAPI：`IP:port#备注`，可直接填优选订阅生成。", ""]
    if region_stats:
        lines += [f"## 地区优选 bestip.txt（每地区 {PER_REGION} 个，共 {region_stats['picked']} 个）", "",
                  f"上游 CM 中转IP库 {region_stats['upstream_total']} 条，只保留 ProxyIP 所在地区过滤后 {region_stats['filtered']} 条（全量见 bestip-all.txt）。", ""]
        for cc, s in region_stats["by_region"].items():
            lines.append(f"- {flag(cc)}{NAMES.get(cc, cc)} 优选 {s['picked']}/{s['full']} · ProxyIP {s['proxyip']}")
        lines.append("")
    if cmin2_stats:
        lines += [f"## CMIN2 移动优选 cmin2.txt（共 {cmin2_stats['total']} 个）", ""]
        for name, s in cmin2_stats["sources"].items():
            lines.append(f"- {name}: 抓取 {s['fetched']} 新增 {s['added']}" + (f"（{s['error']}）" if s["error"] else ""))
        lines.append("")
    (ROOT / "BESTIP.md").write_text("\n".join(lines), encoding="utf-8")
    # README 追加段 (fetch_proxyip.py 每轮重写 README, 这里在其后追加, 不会重复)
    readme = ROOT / "README.md"
    if readme.exists() and region_stats:
        sec = ["", "## 优选IP（bestip.txt / cmin2.txt）", "",
               f"每地区 {PER_REGION} 个共 {region_stats['picked']} 个"
               + (f"，CMIN2 移动 {cmin2_stats['total']} 个" if cmin2_stats else "")
               + f" · 更新于 {now.strftime('%Y-%m-%d %H:%M:%S')} (Asia/Shanghai)，格式 IP:port#备注，兼容 CMIN2/ADDAPI。", ""]
        for cc, s in region_stats["by_region"].items():
            sec.append(f"- {flag(cc)}{NAMES.get(cc, cc)} {s['picked']}")
        text = readme.read_text(encoding="utf-8")
        if "## 优选IP" not in text:
            readme.write_text(text.rstrip() + "\n" + "\n".join(sec) + "\n", encoding="utf-8")

def main():
    now = datetime.now(timezone(timedelta(hours=8)))
    result = {"time": now.strftime("%Y-%m-%d %H:%M:%S"), "region": None, "cmin2": None, "errors": {}}
    try:
        regions = proxyip_regions()
        result["region"] = fetch_region_bestip(regions, now)
    except Exception as e:
        result["errors"]["region"] = str(e)[:200]
    try:
        result["cmin2"] = fetch_cmin2()
    except Exception as e:
        result["errors"]["cmin2"] = str(e)[:200]
    write_docs(now, result["region"], result["cmin2"])
    (ROOT / "bestip_stats.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("time", "errors")}, ensure_ascii=False))
    if result["region"]:
        print("bestip picked", result["region"]["picked"], "filtered", result["region"]["filtered"])
    if result["cmin2"]:
        print("cmin2", result["cmin2"]["total"])
    return 0

if __name__ == "__main__":
    sys.exit(main())
