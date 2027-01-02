#!/usr/bin/env python3
"""ProxyIP 纯净住宅筛选。

口径（2027-01-02 全量筛查 2514 -> 112 的复现）：
1. ip-api 批量查标记，只留 hosting=false 且 proxy=false；
2. 运营商白名单（已知电信/宽带）且剔除转接/机房误分类；
3. ipquery 二次交叉，剔除 datacenter/vpn/tor/proxy 标记；
4. 连通验证：直连该 IP:port 请求 Cloudflare /cdn-cgi/trace，
   出口 ip 与 ProxyIP 一致才算通（需直连环境，CI/VPS 可用；
   本地走代理出站时请加 --no-verify）。

注意：这是双源标记+住宅运营商的纯净候选口径，估计纯净度 90 以上；
ping0/Scamalytics 精确分未实测，不能当保证分。ProxyIP 只对
Cloudflare 站点走该出口，非 CF 站仍走 CF IP。

用法：
  python3 proxyip/filter_pure.py                 # 全量，含连通验证
  python3 proxyip/filter_pure.py --no-verify     # 跳过连通验证
  python3 proxyip/filter_pure.py --limit 200     # 只筛前 200 个（测试）

输出（与输入同目录）：
  pure.txt   CC|IP:port，可直接作 ProxyIP 清单
  pure.json  明细（城市/运营商/trace 耗时）
  pure.md    按地区分组报告
"""
import argparse
import concurrent.futures
import json
import re
import subprocess
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

# 已知电信/宽带运营商（子串匹配，大小写不敏感）
RESIDENTIAL_ISP = [
    # 香港 / 台湾 / 韩国 / 日本 / 新加坡
    "pccw", "hong kong broadband", "hkbn", "hkt", "netvigator",
    "hgc global", "hong kong cable", "chunghwa", "hinet",
    "korea telecom", "sk broadband", "lg dacom", "lg uplus",
    "softbank", "ntt", "singtel", "starhub", "m1 limited",
    # 北美 / 欧洲宽带
    "at&t", "comcast", "charter", "spectrum", "verizon", "cox",
    "cincinnati bell", "wave broadband", "shaw", "rogers", "bell canada",
    "telus", "hyperoptic", "bahnhof", "virgin media", "bt broadband",
    "deutsche telekom", "orange", "fastweb", "telefonica", "vodafone",
    "ziggo", "kpn", "telenor", "telia", "elisa", "dna oy",
]
# 转接/机房误分类黑名单（命中即剔除，优先于白名单）
TRANSIT_BLACKLIST = [
    "netlab", "cogent", "gtt", "ntt america", "level 3", "lumen",
    "datacamp", "m247", "contabo", "digitalocean", "leaseweb",
    "hetzner", "ovh", "vultr", "linode", "amazon", "google",
    "microsoft", "cloudflare", "tor exit", "windscribe", "performive",
    "web.com", "hosting", "datacenter", "data center", "server",
]

IP_API_BATCH = "http://ip-api.com/batch?fields=status,query,countryCode,city,isp,org,hosting,proxy,mobile"
IPQUERY = "https://api.ipquery.io/{}"


def http_json(url, data=None, timeout=30):
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json", "User-Agent": "filter_pure/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def parse_pool(path):
    entries = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        m = re.match(r"^([A-Z]{2})\|(.+):(\d+)$", line)
        if m:
            entries.append({"cc": m.group(1), "ip": m.group(2), "port": int(m.group(3))})
    return entries


def ip_api_lookup(ips):
    """ip-api 批量查询，免费额度 15 次/分钟，每批 100 个。"""
    out = {}
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        for attempt in range(3):
            try:
                for row in http_json(IP_API_BATCH, batch):
                    if row.get("status") == "success":
                        out[row["query"]] = row
                break
            except Exception as e:  # 限流/网络错误退避重试
                print(f"ip-api batch {i // 100} attempt {attempt}: {e}", file=sys.stderr)
                time.sleep(20 * (attempt + 1))
        if i + 100 < len(ips):
            time.sleep(4.5)  # 15/min 上限留余量
    return out


def is_residential(isp, org):
    text = f"{isp} {org}".lower()
    if any(k in text for k in TRANSIT_BLACKLIST):
        return False
    return any(k in text for k in RESIDENTIAL_ISP)


def ipquery_clean(ip):
    try:
        risk = http_json(IPQUERY.format(ip), timeout=15).get("risk", {})
    except Exception:
        return False
    return not any(risk.get(k) for k in ("is_datacenter", "is_vpn", "is_tor", "is_proxy"))


def trace_ok(entry, timeout=12):
    """直连 IP:port 请求 CF trace，出口 ip 一致才算通。返回耗时 ms 或 None。"""
    host = "www.cloudflare.com"
    cmd = [
        "curl", "-sk", "--max-time", str(timeout),
        "--connect-to", f"{host}:443:{entry['ip']}:{entry['port']}",
        f"https://{host}/cdn-cgi/trace",
    ]
    start = time.time()
    try:
        text = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5).stdout
    except Exception:
        return None
    m = re.search(r"^ip=(.+)$", text, re.M)
    if m and m.group(1).strip() == entry["ip"]:
        return round((time.time() - start) * 1000)
    return None


def main():
    ap = argparse.ArgumentParser(description="ProxyIP 纯净住宅筛选")
    ap.add_argument("--input", default=str(Path(__file__).with_name("proxyip.txt")))
    ap.add_argument("--limit", type=int, default=0, help="只筛前 N 个（测试）")
    ap.add_argument("--no-verify", action="store_true", help="跳过 trace 连通验证")
    ap.add_argument("--workers", type=int, default=20)
    args = ap.parse_args()

    pool = parse_pool(args.input)
    if args.limit:
        pool = pool[:args.limit]
    print(f"pool: {len(pool)}")

    meta = ip_api_lookup(sorted({e["ip"] for e in pool}))
    stage1 = [e for e in pool
              if (m := meta.get(e["ip"])) and not m.get("hosting") and not m.get("proxy")]
    print(f"ip-api hosting=false & proxy=false: {len(stage1)}")

    stage2 = []
    for e in stage1:
        m = meta[e["ip"]]
        if is_residential(m.get("isp", ""), m.get("org", "")):
            stage2.append({**e, "city": m.get("city", ""), "isp": m.get("isp", "")})
    print(f"residential ISP whitelist: {len(stage2)}")

    with concurrent.futures.ThreadPoolExecutor(args.workers) as ex:
        clean = list(ex.map(lambda e: ipquery_clean(e["ip"]), stage2))
    stage3 = [e for e, ok in zip(stage2, clean) if ok]
    print(f"ipquery non-datacenter/vpn/tor/proxy: {len(stage3)}")

    if args.no_verify:
        final = [{**e, "trace_ms": None} for e in stage3]
    else:
        with concurrent.futures.ThreadPoolExecutor(args.workers) as ex:
            times = list(ex.map(trace_ok, stage3))
        final = [{**e, "trace_ms": t} for e, t in zip(stage3, times) if t is not None]
    print(f"final: {len(final)}")

    final.sort(key=lambda e: (e["cc"], e["trace_ms"] is None, e["trace_ms"] or 0))
    outdir = Path(args.input).parent
    (outdir / "pure.txt").write_text(
        "".join(f"{e['cc']}|{e['ip']}:{e['port']}\n" for e in final), encoding="utf-8")
    (outdir / "pure.json").write_text(
        json.dumps(final, ensure_ascii=False, indent=2), encoding="utf-8")

    counts = Counter(e["cc"] for e in final)
    by_cc = defaultdict(list)
    for e in final:
        by_cc[e["cc"]].append(e)
    lines = [
        "# ProxyIP 纯净住宅筛选",
        "",
        f"池子 {len(pool)} 个 -> 纯净候选 {len(final)} 个"
        f"（{'未做' if args.no_verify else '含'} trace 连通验证）。"
        "口径：ip-api 非机房/非代理 + 住宅运营商白名单 + ipquery 交叉，"
        "估计纯净度 90 以上，精确分未实测，不能当保证分。",
        "",
        "地区分布：" + "、".join(f"{cc} {n}" for cc, n in counts.most_common()),
    ]
    for cc in sorted(by_cc, key=lambda c: -counts[c]):
        lines += ["", f"## {cc}（{counts[cc]}）", "",
                  "| ProxyIP | 城市 | 运营商 | trace 耗时 |", "|---|---|---|---|"]
        for e in by_cc[cc]:
            ms = f"{e['trace_ms']}ms" if e["trace_ms"] is not None else "-"
            lines.append(f"| {e['ip']}:{e['port']} | {e['city']} | {e['isp']} | {ms} |")
    (outdir / "pure.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote pure.txt / pure.json / pure.md")


if __name__ == "__main__":
    main()
