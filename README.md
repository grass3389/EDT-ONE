# EDT-ONE

Cloudflare 优选入口 IP + ProxyIP 出口池，GitHub Actions 定时抓取、验证、提交。

仅限个人特殊用途，并不适合日常使用。

## 目录

- [`Cloudflare/`](Cloudflare/) — 优选入口：`bestip.txt` 地区优选、`bestip-all.txt` 全量候选、`domains.txt` 域名兜底、地区统计、生成脚本
- [`proxyip/`](proxyip/) — ProxyIP 出口：`proxyip.txt` 全量清单、`pure.txt` 纯净清单、地区统计、抓取验证与纯净筛选脚本、种子与失败黑名单
- [`.github/workflows/`](.github/workflows/) — 两条流水线：`fetch.yml`（ProxyIP 出口）、`bestip.yml`（优选入口）

## 池文件与格式

直接消费用下面三个文件的 raw 地址（本仓库公开，无需 token）：

- 全量 ProxyIP 出口池（订阅 `pool=full`）：`https://raw.githubusercontent.com/grass3389/EDT-ONE/main/proxyip/proxyip.txt`
- 纯净 ProxyIP 出口池（订阅 `pool=pure`，纯净度 90 口径）：`https://raw.githubusercontent.com/grass3389/EDT-ONE/main/proxyip/pure.txt`
- CF 优选入口池（两份订阅共用）：`https://raw.githubusercontent.com/grass3389/EDT-ONE/main/Cloudflare/bestip.txt`

| 文件 | 格式（每行一条） | 说明 |
| :--- | :--- | :--- |
| `proxyip/proxyip.txt` | `地区代码\|IP:端口`，如 `JP\|203.0.113.10:443` | 全量出口池，按地区代码、IP 排序；地区代码为两位大写国家码，未知地区（UN/空）不入库 |
| `proxyip/pure.txt` | 同 `proxyip.txt` | 纯净出口池：全量池验活入池后筛候选（非机房/非代理 + 住宅运营商白名单 + ipquery/备用接口交叉），再经出口实测纯净度 90 以上才入池，低于 90 或查不到分剔除；单地区不设最低数量，1 个出口也保留；实测接口全挂或结果少于 50 行保留旧版不降级 |
| `proxyip/pure.json`、`proxyip/pure.md` | JSON / Markdown | 纯净筛选明细与按地区分组报告，脚本生成 |
| `Cloudflare/bestip.txt` | `IP:端口#国旗中文地区 地区代码`，如 `203.0.113.10:443#🇯🇵日本 JP` | 入口优选，每地区 10 个（凑不满时少于 10），全部直连验活通过；兼容 EDT 自定义优选（ADD.txt）格式 |
| `Cloudflare/bestip-all.txt` | 同 `bestip.txt` | 全量合并候选，**未经逐个验活**，只作候选库/排查用，不要直接当优选池消费 |
| `Cloudflare/domains.txt` | `域名:端口#备注` | 域名兜底，IP 入口全挂时切换 |
| `proxyip/last_run.json` | JSON | ProxyIP 最近一轮统计：总量、地区分布、各来源抓取/新增/过滤/错误、验活档位与种子/黑名单规模、是否落盘（`written`） |
| `Cloudflare/bestip_stats.json` | JSON | 优选入口最近一轮统计：各地区配额/入选数、各来源新增/错误、验活 `verify.tested`/`passed`（通过率 = passed/tested） |
| `proxyip/small_pool_seed.json` | JSON 数组 | 已验活通过的出口种子（带最近验证日期，30 天未复验通过自动淘汰），脚本自动回写，勿手改 |
| `proxyip/failed.json` | JSON 数组 | 失败黑名单（验出失效的条目记 3 天防回流），脚本自动回写，勿手改 |
| `proxyip/README.md`、`Cloudflare/README.md` | Markdown | 脚本自动生成的地区统计（仅本轮成功落盘时重写，失败保留旧版），勿手改 |

## 工作流程

### 1. 优选入口

- 定时：每天 06:53、14:53、22:53（北京时间，间隔 8 小时）各一轮，优选在 ProxyIP
  脚本（06:23/14:23/22:23）后半小时跑，入口跟随最新出口池地区
  （含晚轮新出口/新地区），两脚本错开。
- 候选：多路子上游候选按优先级排序（见下「来源分层」），稀缺地区
  台湾/马来西亚/韩国/俄罗斯/印度/香港另加深度候选（每地区上限 400），
  自有 ProxyIP 出口池也可自喂入口补深度，最后由中转库补足。
- 口径：每地区固定 10 个，亚洲地区靠前。
  出口池低于 5 个的地区直接过滤，不建入口、
  不测候选；涨到 5 个以上自动恢复。
  入口地区不要求与出口地区一致，出口地区由 ProxyIP 池决定。
- 地区自动跟随：入口地区以 ProxyIP 出口池为准，出口池新增/消失地区，
  入口自动增删，不用手动改配额表；出口池读不到时回退内置地区表。
- 验活：拉取上游候选后，脚本在 Actions runner 直连候选
  IP:port 做 TCP→TLS→GET /cdn-cgi/trace，通过才入优选池，失败顺位
  补齐到每地区 10 个；不走第三方检测接口。中转 IP 要求 HTTP 200 且
  trace loc 与标注地区一致；官方 CF 网段 IP 只要求 HTTP 200。
  整轮凑不满总配额一半判定验活故障，保留旧清单不覆盖。
- 过滤：哨兵行全源剔除；延迟 >300ms/非 443 端口只过滤 cdngogo 测速源，
  其余源多限 CF HTTPS 端口（443/2053/2083/2087/2096/8443），CM 中转库不限端口，
  故优选池里会有非 443 条目；同地区内测速源排前面。
- 域名兜底：域名写入 `domains.txt`，IP 入口全挂时切换。
- 消费：EDT 后台自定义优选（ADD.txt）指向 `bestip.txt`，换清单只改一行；
  edgetunnel 则用 `BESTIP_URL` 环境变量对接（见下）。

### 2. ProxyIP 出口

- 定时：每天 06:23、14:23、22:23（北京时间，间隔 8 小时）各一轮，贴合
  上游更新后抓取。
- 基础候选：多路子上游清单 + ProxyIP 域名检测出口（见下「来源分层」）
  直接进池；默认全量档随后逐个复验剔除失效，轻量档不复验、靠黑名单防回流。
- 地区补充：入口 IP 本身就是 ProxyIP。用静态种子 + 全量候选库 +
  中转库作候选，逐个用检测接口验出口国家，通过才入库。
  目标：全部地区补到 100/地区（已超的不加），小池印度/马来西亚
  不设上限；低于 5 个的地区直接过滤不测；未知地区（UN/空）全部候选一律过滤，不入库。
- 清单格式：`CC|IP:端口`，按地区/IP 排序；Worker 每小时拉取覆盖
  REGIONS 地区池，拉取失败或少于 50 行回退环境变量兜底。
- 纯净筛选：验活入全量池之后，同一流水线再跑
  `proxyip/filter_pure.py`，输入就是刚更新的 `proxyip.txt`。
  候选先经 ip-api + ipquery（备用 proxycheck.io / ipapi.is）交叉，
  再逐个经出口实测纯净分，90 以上才入 `pure.txt`，低于 90 或
  查不到分剔除；纯净版不应用单地区少于 5 个剔除规则。
  实测接口全挂或新结果少于 50 行保留旧 `pure.txt` 不降级，
  不阻断全量池更新。产物 `pure.txt/pure.json/pure.md` 随全量池一起提交。

### 3. 自动剔除（TLS / 超时 / 无响应）

- 验证标准（检测接口探针）：出口国家与标注一致，且连接、TLS、HTTP
  全部成功——`ok` 为真、无错误、HTTP 状态 200（状态码缺失不单独判失败），
  connect ≤2000ms、TLS ≤2000ms、HTTP ≤3000ms。只有「确定失败」
  （国家不对、TLS/超时/无响应等）才剔除并进黑名单；接口异常或字段
  缺失按跳过处理，不判死、不拉黑、不删种子。
- 全量档（默认，三轮均为全量）：复验池内全部已知地区现有条目
  + 种子 + 新候选，
  失效条目自动剔除，剔除后按目标数补位；验证结果回写种子文件
  （通过收录、失败删除、没验到保留）。
- 轻量档（仅手动触发可选）：信任种子直接入库，只验少量新候选补缺口
  （每地区 ≤15、每轮 ≤60，候选按轮次轮换）。例外是美国：失效条目多，
  全量档每轮强制复验，轻量档只保留种子条目、来源池未验证条目一律剔除，
  本地跑一次 light 美国池会退到只剩种子，属预期行为。
- 失败黑名单 `failed.json`：验出失效的条目记 3 天，轻量档候选池
  重新带入也会被剔除防回流；过期后全量档可复验，恢复则移出黑名单。
- 防误杀：全量复验通过率低于 50%，或单批（≥20 条）跳过比例 >20%，
  判定检测接口故障：补充节整节回滚到基础源快照（复验批直接抛错回滚，
  非复验批该批失败不拉黑），不批量剔除；基础源部分仍按落盘 guard
  判断是否覆盖。主力源（xgonce）失败、总量 <100、总量骤降 >20%，或
  上轮 ≥20 个的地区本轮跌破 5 个，整轮不覆盖旧清单。

### 4. 消费与生效

- EDT 改版 Worker 每小时拉池覆盖地区池：`pool=full` 拉
  `proxyip/proxyip.txt` 全量池，`pool=pure` 拉 `proxyip/pure.txt`
  纯净池，同一 Worker 两份订阅、同一套参数
  （`pool/region/count/mode=sticky|rotate`）与失活重试标记机制，
  区别只在池子。入口优选池两份订阅共用，不随纯净池增减；
  纯净池某地区出口全失效时，该地区节点从纯净订阅消失。
  改入口/出口配置后需更新订阅才生效。
- 订阅参数语义（消费端 Worker 实现，本仓库只供池文件）：如
  `pool=pure&region=hk&count=2&mode=sticky`。`count`
  为每地区节点数，地区出口少于 `count` 时自动降到实际出口数，
  零出口地区不生成节点。`mode=sticky` 粘性出口同地区多节点互斥
  分配，活出口不少于节点数时各节点首选出口互不相同；活出口
  少于节点数时多余节点无可用出口、连接失败，严格不共用。
  `mode=rotate` 轮换出口每次连接独立随机，多节点可能落到同一
  出口，互斥只对粘性成立。Worker 侧设 `OFF_LOG=1` 可关闭 KV
  日志写入（省 KV 写入次数，代价是面板看不到订阅拉取日志）。
- 两条流水线共用 Actions concurrency 组串行，避免推送撞车；
  手动触发 ProxyIP 流水线可选验活档位 auto/full/light。

## 来源分层

分层依据：2026-12-29 对各源按比例抽样复测的验活通过率（下表为各源对应口径，如 CM 为精选抽样口径）。高通过率的作
基础源直接进池（全量档逐个复验剔除失效，轻量档靠黑名单防回流）；低通过率的只作候选源，验出口
通过才入库、按 tier 顺序补缺口；通过率接近 0 的源已移除。所有来源均为
第三方公开清单，质量随上游波动，单源失败只跳过该源、不拖整轮。

### ProxyIP 出口（`proxyip/fetch_proxyip.py`）

基础源（先到先得地区、按 IP 去重）：

| 来源 | 内容 | 抽样通过率 |
| :--- | :--- | :--- |
| xgonce/Cloudflare_IP `result.csv` | 带国家标注的 ProxyIP 清单（主力源，失败则整轮不覆盖旧清单） | 98.5% |
| bestcf ProxyIP 合集域名 | 合集页域名逐个经检测接口取真实出口 IP/国家 | ~100% |
| sinspired/tg-proxy-fetcher 按国家文件 | 上游已验活、按国家拆分的清单 | 82.5% |
| CM 中转库 `zip.cm.edu.kg/all.txt`（精选） | 量大，每地区上限 100 条哈希抽样入基础源，其余留候选 tier5 | 97.1% |

候选源（全部先去重、验出口国家通过才入库，按 tier 顺序补到地区目标数；
tier 编号沿用历史分层，缺号为已移除的源）：

| tier | 来源 | 范围 |
| :--- | :--- | :--- |
| — | 静态种子 `small_pool_seed.json` | 历史验活通过条目，优先复验/补位 |
| 0 | weduolijia/-CF-IP `raw.all`（精选） | 全部补充地区 |
| 1 | wshdliu/cf-us-residential-edgetunnel `proxyip.txt` | 仅美国 |
| 2 | FarelRA/proxyip-tracker `result/ips.csv`（Oracle 网段扫描，colo 映射国家，全量验活通过率 84%） | 仅未满 100 的地区 |
| 3 | tg-proxy-fetcher 分类 JSON（ISP/BIZ/EDU） | 全部补充地区 |
| 5 | CM 中转库 `all.txt` 全量 | 全部补充地区 |
| 6 | weduolijia/-CF-IP `all.txt` 全量 | 仅东亚 + 印度/马来西亚小池 |

出口验活统一走检测接口 `api-proxyip-check.pages.dev`：全量轮约 2300 次、
每天三轮约 7000 次。接口故障时有防误杀 guard（见上），不会批量剔除。
该接口是第三方公开服务、有限额，fork 后请保持默认节奏、勿滥用或转售调用。

### 优选入口（`Cloudflare/fetch_bestip.py`）

候选按下面优先级合并去重（同地区内靠前优先），再直连验活顺位补齐
每地区 10 个：

1. cdngogo/CFIP 带测速清单（过滤延迟 >300ms、非 443 端口）
2. bigshark1024/cfip 分地区清单
3. bestcf 天诚2 亚洲分地区（新加坡/香港/日本/韩国/台湾，剥哨兵行）
4. bestcf 天诚1 分地区 + sanzang-tango/best-cf-ip（带地区标注）
   + bestcf Gslege 分地区测速（官方段）
5. fnxa0524/best-cf 美国官方段 + cf-ip-screener 海外测速（只补美国/加拿大）
6. 自有 ProxyIP 出口池自喂入口（入口 IP 本身即中转 IP，稀缺地区主要靠它补深度）
7. weduolijia 全量库 + countrymerge 大合并库（只补稀缺地区，每地区上限 400）
8. CM 中转库按地区补足配额（每地区上限 400，随机轮换）

域名兜底 `domains.txt` 来自 bestcf VPS789 top20（剥哨兵行、备注重建，
不透传上游原文；抓到少于 5 个时保留旧文件）。

## 本地运行

两个脚本都只用 Python 标准库，无需 pip 安装任何包；CI 用 Python 3.12，
本地建议同版本。在**仓库根目录**运行（ProxyIP 脚本的默认输出路径相对
当前目录，优选脚本按脚本所在目录定位、并读同仓库的 `proxyip/proxyip.txt`
决定入口地区）：

```bash
git clone https://github.com/grass3389/EDT-ONE.git
cd EDT-ONE

# ProxyIP 出口池（默认全量验活，耗时较长；CI 超时上限 45 分钟）
python3 proxyip/fetch_proxyip.py

# 快速试跑：轻量档，信任种子、只验少量新候选
PROXYIP_VERIFY_MODE=light python3 proxyip/fetch_proxyip.py

# 优选入口池（直连候选验活；CI 超时上限 30 分钟）
python3 Cloudflare/fetch_bestip.py

# 本地调试跳过验活（只看候选合并结果，CI 里此开关被强制忽略）
BESTIP_VERIFY=0 python3 Cloudflare/fetch_bestip.py
```

可选环境变量：

| 变量 | 作用 |
| :--- | :--- |
| `PROXYIP_VERIFY_MODE` | `auto`/`full` 全量验活（默认），`light` 轻量档 |
| `PROXYIP_OUT` / `PROXYIP_STATS` | 覆盖 ProxyIP 清单/统计输出路径（默认 `proxyip/proxyip.txt`、`proxyip/last_run.json`） |
| `BESTIP_PER_REGION` | 每地区优选个数（默认 10） |
| `BESTIP_VERIFY` | 设 `0` 跳过直连验活，仅本地调试；Actions 里不生效 |

注意：

- 运行会直接覆盖仓库内的池文件、统计和种子/黑名单（ProxyIP 旧清单另存 `proxyip.txt.bak`），
  跑完用 `git status`/`git diff` 检查后再决定是否提交。
- 需要能访问上游清单和检测接口。抓清单走 urllib，会读取
  `http_proxy`/`https_proxy` 等代理环境变量；优选验活是 socket 直连
  候选 IP:port、不走代理，本地网络出口位置会影响中转 IP 的地区判定
  结果，本地产物与 Actions 产物不完全一致属正常。
- 退出码：ProxyIP 整轮被 guard 拦截（主力源失败/总量骤降等）时不覆盖
  旧清单且退出码非 0，统计仍写入 `last_run.json`；优选入口主产物失败
  时保留旧清单且退出码非 0，仅域名兜底失败不阻断入口池更新。

## GitHub Actions 定时与手动触发

| Workflow | 定时（北京时间） | cron（UTC） | 手动触发 |
| :--- | :--- | :--- | :--- |
| `fetch-proxyip`（`fetch.yml`） | 06:23 / 14:23 / 22:23 | `23 6,14,22 * * *` | 可选验活档位 `verify_mode`：auto/full/light |
| `fetch-bestip`（`bestip.yml`） | 06:53 / 14:53 / 22:53 | `53 6,14,22 * * *` | 无参数 |

- cron 一律是 UTC，上表已换算；改时间时注意换算，分钟选冷门值避开整点拥堵。
- 手动触发：仓库 Actions 页选对应 workflow → Run workflow；或用 GitHub CLI
  `gh workflow run fetch.yml -f verify_mode=light` / `gh workflow run bestip.yml`。
- 两条流水线共用 concurrency 组 `fetch` 串行排队（不取消进行中的一轮），
  产物无变化时不产生空提交；推送冲突自动 rebase 重试 3 次。
- GitHub 定时任务可能延迟、极端情况下被丢弃，属平台行为；判断池文件
  新鲜度看统计 JSON 的时间，但注意 `last_run.json` 的 `time` 在被 guard
  拦截未落盘时也会更新，须同时确认 `written=true` 才代表清单已更新。
- workflow 只需要 `contents: write` 权限（已在 yml 里声明），用内置
  `GITHUB_TOKEN` 提交产物，不需要配置任何 secret。

## Fork 自建池

想完全自控（不依赖本仓库的池内容）时 fork 一份自己跑：

1. Fork 本仓库。保持**公开**：消费端 Worker 用 raw 地址无 token 拉取，
   私有仓库的 raw 地址需要鉴权、拉不到；若必须私有，把池文件另行托管到
   可公开 HTTPS 访问的位置，再把地址填给消费端。
2. 启用 Actions：fork 后定时 workflow 默认禁用，进 fork 的 Actions 页
   点启用；之后每轮自动抓取、验证并把产物提交回 fork 的 `main`。
   公开仓库 60 天无活动会自动停用定时任务，停了回 Actions 页重新启用即可。
3. 确认 workflow 写权限：yml 已声明 `permissions: contents: write`；
   若运行日志报推送 403，到 Settings → Actions → General →
   Workflow permissions 选 **Read and write permissions**。
4. 改掉写死的回退地址：`Cloudflare/fetch_bestip.py` 里有两处
   `raw.githubusercontent.com/grass3389/EDT-ONE/...` 回退地址，只在本地
   `proxyip/proxyip.txt` 缺失时才用；正常 checkout 里文件都在、不会触发，
   但为免文件被删时静默拉回上游池，建议改成你 fork 的 raw 地址。
5. 种子与黑名单：fork 会带上当时的 `small_pool_seed.json`/`failed.json`
   快照，保留可加速冷启动（种子会逐轮复验、过期自动淘汰）；想从零自建
   可清空这两个文件，代价是头几轮池子较浅、验活量更大。
6. 按需改口径：地区目标数、每地区优选数、定时等都在两个脚本和
   workflow 顶部（常量与 cron），改完先手动触发一轮验证再等定时。
   上游来源也可以增删，但新增源建议先抽样测通过率再定分层。
   两个 workflow 的提交推送写死了 `main` 分支，fork 若改默认分支名
   需同步改 yml，否则推送失败。
7. 验证产物：手动触发 `fetch-proxyip` 后再触发 `fetch-bestip`
   （顺序与定时一致，入口跟随出口地区），确认 fork 里池文件已更新、
   统计 JSON 时间为本轮，再把消费端地址切到 fork。

## 与 edgetunnel 对接

[grass3389/edgetunnel](https://github.com/grass3389/edgetunnel) 的 `main`
分支默认就拉本仓库的全量池、纯净池和入口池，开箱即用。用自建 fork 时，在 Worker 变量里
覆盖地址（Settings → Variables，或 `wrangler secret put`）：

```text
PROXYIP_URL=https://raw.githubusercontent.com/<你的账号>/EDT-ONE/main/proxyip/proxyip.txt
PURE_PROXYIP_URL=https://raw.githubusercontent.com/<你的账号>/EDT-ONE/main/proxyip/pure.txt
BESTIP_URL=https://raw.githubusercontent.com/<你的账号>/EDT-ONE/main/Cloudflare/bestip.txt
```

- 格式须与上表一致，池子至少 50 行才生效；拉取失败自动回退到 env
  `REGIONS`/面板优选，不影响代理流量。
- 任一变量设为 `off` 关闭该池的自动拉取（出口改用 env `REGIONS`，
  入口改用面板手动优选）；面板手动保存的优选（ADD.txt）优先于
  `BESTIP_URL` 池，手动优选存空即恢复用池。
- 池子在 Worker 内存缓存 1 小时、边缘缓存 30 分钟，仓库更新后最多
  1 小时自动生效；改完变量或池内容后需更新订阅才看到新节点。

> ⚠️ 信任提示：池内容直接决定节点入口与出口。用默认池即信任本仓库
> 维护者及其上游来源；不信任或想完全自控时，按上节 fork 自建并把
> `PROXYIP_URL`/`BESTIP_URL` 指向自己的池，或设为 `off`。
