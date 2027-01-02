#!/usr/bin/env python3
"""ProxyIP 纯净住宅筛选（在上游拉取、验活入全量池 proxyip.txt 之后运行）。

口径（2027-01-02 全量筛查 2514 -> 112 的复现）：
1. ip-api 批量查标记，只留 hosting=false 且 proxy=false；
2. 运营商白名单（已知电信/宽带）且剔除转接/机房误分类；
3. ipquery 二次交叉，剔除 datacenter/vpn/tor/proxy 标记；
   ipquery 不可用时自动切候选备用接口 proxycheck.io（再不行切 ipapi.is），
   也可用 --backup 指定；备用接口 key 走环境变量，不进仓库；
4. 出口实测纯净分：直连该 IP:port 请求 my.ippure.com/v1/info
   （Cloudflare 站点，经 ProxyIP 出口），返回 ip 与 ProxyIP 一致且
   fraudScore<=10（纯净度=100-fraudScore>=90）才入池；低于 90、
   查不到分、出口不一致一律剔除。需直连环境（CI/VPS 可用）；
   本地走代理出站时请加 --no-verify（跳过实测，仅供测试）。
   实测接口全挂（一个分都查不到）时保留旧 pure.txt，不降级。

注意：纯净版不应用单地区少于 5 个剔除规则，地区只有 1 个
90 分以上出口也保留。ProxyIP 只对 Cloudflare 站点走该出口，
非 CF 站仍走 CF IP。

用法：
  python3 proxyip/filter_pure.py                 # 全量，含连通验证
  python3 proxyip/filter_pure.py --no-verify     # 跳过连通验证
  python3 proxyip/filter_pure.py --limit 200     # 只筛前 200 个（测试）
  PROXYCHECK_KEY=xxx python3 proxyip/filter_pure.py --backup proxycheck
  IPAPI_IS_KEY=xxx python3 proxyip/filter_pure.py --backup ipapi

输出（与输入同目录）：
  pure.txt   CC|IP:port，可直接作 ProxyIP 清单
  pure.json  明细（城市/运营商/trace 耗时）
  pure.md    按地区分组报告
"""
import argparse
import concurrent.futures
import json
import os
import urllib.parse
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
# 候选备用接口：ipquery 挂了/限流时顶上。key 可选（无 key 有免费额度），
# 走环境变量 PROXYCHECK_KEY / IPAPI_IS_KEY，禁止把 key 写进仓库。
PROXYCHECK = "https://proxycheck.io/v2/{}?vpn=1&asn=1&risk=1"
IPAPI_IS = "https://api.ipapi.is/?q={}"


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
    """返回 True/False；接口不可用时返回 None，交给备用接口。"""
    try:
        risk = http_json(IPQUERY.format(ip), timeout=15).get("risk", {})
    except Exception:
        return None
    return not any(risk.get(k) for k in ("is_datacenter", "is_vpn", "is_tor", "is_proxy"))


def proxycheck_clean(ip, score_max=10):
    """备用1 proxycheck.io：risk<=score_max 且非 proxy/vpn/hosting。
    无 key 100 次/天，注册免费 1000 次/天。不可用返回 None。"""
    url = PROXYCHECK.format(ip)
    key = os.environ.get("PROXYCHECK_KEY", "")
    if key:
        url += "&key=" + urllib.parse.quote(key)
    try:
        row = http_json(url, timeout=15).get(ip, {})
    except Exception:
        return None
    if not row or row.get("proxy") == "yes" or row.get("type") != "Residential":
        return False
    try:
        return int(row.get("risk", 100)) <= score_max
    except (TypeError, ValueError):
        return False


def ipapi_is_clean(ip):
    """备用2 ipapi.is：非 datacenter/vpn/proxy/tor/abuser。
    无 key 30 次/天且标记不全，建议设 IPAPI_IS_KEY（免费 1000 次/天）。"""
    url = IPAPI_IS.format(ip)
    key = os.environ.get("IPAPI_IS_KEY", "")
    if key:
        url += "&key=" + urllib.parse.quote(key)
    try:
        row = http_json(url, timeout=15)
    except Exception:
        return None
    return not any(row.get(k) for k in
                   ("is_datacenter", "is_vpn", "is_proxy", "is_tor", "is_abuser"))


BACKUPS = {"proxycheck": proxycheck_clean, "ipapi": ipapi_is_clean}


def cross_clean(ip, backup="auto", score_max=10):
    """主接口 ipquery；不可用（None）时按 backup 切候选备用接口。
    backup=proxycheck/ipapi 时直接用该接口（跳过 ipquery）。
    返回 (是否干净, 实际用的接口名)。"""
    if backup in BACKUPS:
        fn = BACKUPS[backup]
        ok = fn(ip, score_max) if backup == "proxycheck" else fn(ip)
        return bool(ok), backup
    ok = ipquery_clean(ip)
    if ok is not None:
        return ok, "ipquery"
    for name in ("proxycheck", "ipapi"):  # auto：依次顶上
        fn = BACKUPS[name]
        ok = fn(ip, score_max) if name == "proxycheck" else fn(ip)
        if ok is not None:
            return ok, name
    return False, "none"


def trace_ok(entry, timeout=12):
    """直连 IP:port 请求 CF trace，出口 ip 一致才算通。返回耗时 ms 或 None。"""
    host = "www.cloudflare.com"
    cmd = [
        "curl", "-sk", "--noproxy", "*", "--max-time", str(timeout),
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


def purity_measured(entry, timeout=12):
    """经 ProxyIP 出口查 ippure 纯净分。返回 (纯净度, 耗时ms) 或 None。

    纯净度 = 100 - fraudScore；要求返回 ip 与候选一致、fraudScore
    为 0-100 数值、isResidential 不为 False。查不到一律 None（剔除）。
    """
    host = "my.ippure.com"
    cmd = [
        "curl", "-sk", "--noproxy", "*", "--max-time", str(timeout),
        "--connect-to", f"{host}:443:{entry['ip']}:{entry['port']}",
        f"https://{host}/v1/info",
    ]
    start = time.time()
    row = None
    for attempt in range(2):  # one retry: transient interface jitter != impure
        try:
            text = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 5).stdout
            row = json.loads(text)
            break
        except Exception:
            if attempt == 0:
                time.sleep(2)
    if row is None:
        return None
    if row.get("ip") != entry["ip"] or row.get("isResidential") is False:
        return None
    score = row.get("fraudScore")
    if not isinstance(score, (int, float)) or not 0 <= score <= 100:
        return None
    return 100 - score, round((time.time() - start) * 1000)


def main():
    ap = argparse.ArgumentParser(description="ProxyIP 纯净住宅筛选")
    ap.add_argument("--input", default=str(Path(__file__).with_name("proxyip.txt")))
    ap.add_argument("--limit", type=int, default=0, help="只筛前 N 个（测试）")
    ap.add_argument("--no-verify", action="store_true", help="跳过 trace 连通验证")
    ap.add_argument("--workers", type=int, default=20)
    ap.add_argument("--backup", choices=["auto", "proxycheck", "ipapi"], default="auto",
                    help="候选备用交叉接口：auto=ipquery 不可用时切 proxycheck->ipapi；"
                         "proxycheck/ipapi=直接用该接口")
    ap.add_argument("--score-max", type=int, default=10,
                    help="proxycheck risk 上限，10≈纯净度90+，20≈80+")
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
        clean = list(ex.map(
            lambda e: cross_clean(e["ip"], args.backup, args.score_max), stage2))
    stage3 = [{**e, "cross": src} for e, (ok, src) in zip(stage2, clean) if ok]
    print(f"cross-check clean: {len(stage3)} "
          f"({dict(Counter(src for _, src in clean))})")

    if args.no_verify:
        final = [{**e, "trace_ms": None, "purity": None} for e in stage3]
    else:
        with concurrent.futures.ThreadPoolExecutor(args.workers) as ex:
            measured = list(ex.map(purity_measured, stage3))
        scored = [(e, m) for e, m in zip(stage3, measured) if m is not None]
        print(f"purity measured: {len(scored)}/{len(stage3)} scored, "
              f"{sum(1 for _, m in scored if m[0] >= 90)} at >=90")
        # Interface outage: no score at all -> keep previous pure pool,
        # never downgrade to the unmeasured candidate list.
        outdir = Path(args.input).parent
        if stage3 and not scored and (outdir / "pure.txt").exists():
            print("guard: purity interface unreachable, keeping previous pure.txt")
            return
        final = [{**e, "purity": m[0], "trace_ms": m[1]}
                 for e, m in scored if m[0] >= 90]
    print(f"final: {len(final)}")

    final.sort(key=lambda e: (e["cc"], e["trace_ms"] is None, e["trace_ms"] or 0))
    outdir = Path(args.input).parent
    # Guard: a screening-interface outage must not replace a good pure pool
    # with a handful of rows (the Worker ignores pools under 50 lines).
    # Keep the previous pure.txt/json/md untouched in that case.
    if len(final) < 50 and (outdir / "pure.txt").exists():
        print(f"guard: only {len(final)} pure candidates (<50), keeping previous pure.txt")
        return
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
        f"池子 {len(pool)} 个 -> 纯净 {len(final)} 个"
        f"（{'未做出口实测，仅测试' if args.no_verify else '含出口实测纯净分'}）。"
        "口径：ip-api 非机房/非代理 + 住宅运营商白名单 + ipquery/备用接口交叉筛候选，"
        "再经出口实测纯净度 90 以上才入池；单地区不设最低数量。",
        "",
        "地区分布：" + "、".join(f"{cc} {n}" for cc, n in counts.most_common()),
    ]
    for cc in sorted(by_cc, key=lambda c: -counts[c]):
        lines += ["", f"## {cc}（{counts[cc]}）", "",
                  "| ProxyIP | 城市 | 运营商 | trace 耗时 |", "|---|---|---|---|"]
        for e in by_cc[cc]:
            ms = f"{e['trace_ms']}ms" if e["trace_ms"] is not None else "-"
            purity = e.get("purity")
            lines.append(f"| {e['ip']}:{e['port']} | {e['city']} | {e['isp']} | "
                         f"{purity if purity is not None else '-'} | {ms} |")
    (outdir / "pure.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote pure.txt / pure.json / pure.md")


if __name__ == "__main__":
    main()
