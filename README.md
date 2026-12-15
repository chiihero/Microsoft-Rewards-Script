<div align="center">

# 微软奖励脚本（V4-china）

[![Version](https://img.shields.io/badge/version-4.3.2.4-blue.svg)](./package.json)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](./LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D24-green.svg)](./package.json)
[![Last Sync](https://img.shields.io/badge/最后同步-2026--09--29-orange.svg)](#-同步与致谢)
[![Upstream](https://img.shields.io/badge/上游-TheNetsky/Microsoft--Rewards--Script-informational.svg)](https://github.com/TheNetsky/Microsoft-Rewards-Script)

**基于 TypeScript · Patchright(Playwright) 的新一代架构 · 微软奖励自动化脚本**

针对国内用户深度本地化：✅ 中国热搜查询源（百度/头条/抖音/微博/知乎） · ✅ 日志中文化 · ✅ PushPlus / 微信 ClawBot 推送 · ✅ Chromium 下载走国内镜像源

</div>

> ℹ️ **分支选择建议**
>
> - **`V4-china` 分支（本分支，默认主力）**：v4 新架构 + 国内本地化，搜索、活动、签到、Read-to-Earn、微信推送（PushPlus / ClawBot）等核心功能实测稳定运行中，**新用户直接用这个**。
> - **`v3` 分支（旧版存档）**：v3 老架构，仅建议还在用旧版 Bing Rewards 面板、或 v3 老配置不想迁移的用户继续使用。
>
> 两分支配置文件结构不同，**互不兼容**；本分支账号改用 `.env` 环境变量配置（不再使用 `accounts.json`），从 v3 迁移请按本文档重新配置 `.env` / `config.json`。

> [!TIP]
> 本分支仅支持**新版（modern）Bing Rewards 面板**，不支持旧版面板。账户还在旧版面板的请使用本仓库 [`v3` 分支](https://github.com/chiihero/Microsoft-Rewards-Script/tree/v3)。

---

---

## 📑 目录

- [✨ 核心特性](#-核心特性)
- [🚀 快速开始](#-快速开始)
- [📦 Windows 部署](#-windows-部署)
- [🐳 Docker 部署](#-docker-部署)
- [🖥️ 控制 API 与面板](#️-控制-api-与面板)
- [⚙️ 配置参考](#️-配置参考)
- [🔔 通知渠道](#-通知渠道)
- [❓ 常见问题](#-常见问题)
- [⚠️ 注意事项](#-注意事项)
- [📜 同步与致谢](#-同步与致谢)
- [⚠️ 免责声明](#-免责声明)

---

## ✨ 核心特性

**账户管理**

- ✅ 多账户支持（`.env` 中 `ACCOUNT_N_*` 环境变量，编号无需连续）
- ✅ 会话存储与持久化（`sessions/`，含指纹持久化）
- ✅ 2FA 支持（TOTP 自动生成并填入验证码）
- ✅ 无密码登录支持
- ✅ 每账户独立代理（HTTP/HTTPS/SOCKS4/SOCKS5）

**自动化与控制**

- ✅ 无头浏览器操作（Patchright 反检测内核）
- ✅ 集群支持（同时多个账户）
- ✅ 可配置任务开关
- ✅ 控制 API + Web 面板（启动/停止/日志/积分/调度管理）
- ✅ 自动调度（Docker 内置 cron）
- ✅ 每日签到防重复与失败隔离（签到出错不中断后续任务，状态如实计入汇总）
- ✅ 空任务阶段自动跳过等待（子任务全部已完成时不再空等 1–4 分钟）

**搜索与活动**

- ✅ 桌面与移动搜索（配额独立跟踪，互不阻塞）
- ✅ 加成搜索（超过上限后继续刷，可选）
- ✅ 每日集 / 更多促销 / 打卡 / App 活动 / 每日签到 / 阅读赚取（Read-to-Earn）
- ✅ 搜索加成 perk 激活（"再搜 N 次得积分"）/ 视觉搜索（可选）
- ✅ 连击保护 & 自动领取 dashboard 奖励积分
- ✅ 模拟滚动与随机点击，降低风控风险

**搜索词来源（国内推荐 china + local）**

- ✅ 中国热搜（百度/头条/抖音/微博/知乎，gmya.net 聚合，多源随机 + 限流退避）
- ✅ 本地查询词兜底（`search-queries.json` 中文词库）
- ✅ Bing 建议聚类扩展（`clusterSearch`，每个主词扩展一组相关词再搜索）
- ✅ 亦可选 google / wikipedia / reddit / hackernews / RSS 源（国内需代理）

**通知与监控**

- ✅ PushPlus 微信推送（国内推荐，无需翻墙）
- ✅ Server酱 微信推送（Turbo 版，扫码获取 SendKey 即用）
- ✅ 微信 ClawBot 推送（腾讯官方 iLink 直连，免费无第三方服务；不推荐，后期会下线）
- ✅ Discord / Telegram / ntfy 推送
- ✅ 全面日志记录（日志过滤 + 落盘 `logs/` 按天分文件，自动清理 90 天前旧日志）

---

## 🚀 快速开始

本脚本支持两种部署方式，**按你的场景二选一即可**：

| 维度           | 📦 Windows 直跑                       | 🐳 Docker                                            |
| -------------- | ------------------------------------- | ---------------------------------------------------- |
| **配置方式**   | `.env`（账号）+ `config.json`（行为） | `.env`（账号）+ `compose.yaml` 的 `CONFIG_*`（行为） |
| **调度**       | 手动 / 计划任务                       | 内置 cron + API 改调度                               |
| **headless**   | 可选（可见窗口）                      | 强制 `true`（无显示器）                              |
| **数据持久化** | `sessions/` 目录                      | `./config/` + `./sessions/` 挂载                     |
| **升级方式**   | `git pull` + `npm run build`          | `pull && up -d`（拉镜像）/ `--build`（本地构建）     |
| **前置要求**   | Node.js 24+                           | Docker + Docker Compose                              |

> ⚠️ 与 v3（`main` 分支）不同：**账号统一在 `.env` 中配置**（`ACCOUNT_1_EMAIL` 等），不再使用 `accounts.json`；行为配置仍在 `config.json`（Docker 下用 `CONFIG_*` 环境变量）。

---

## 📦 Windows 部署

> ⚠️ 本项目所有改动基于 Win11 与 Docker（Linux 容器）实测，其他系统请参考[原项目](https://github.com/TheNetsky/Microsoft-Rewards-Script)相关配置。

<details>
<summary><b>🔧 自动设置（推荐，一键部署）</b></summary>

1. 下载或克隆源代码：

    ```bash
    git clone -b V4-china https://github.com/chiihero/Microsoft-Rewards-Script.git
    ```

    > 国内无法直连 GitHub 时可用镜像加速：在 URL 前加 `https://gh-proxy.com/`，或在本仓库页面 "Code → Download ZIP" 下载。

2. 双击运行 `setup.bat`：自动安装 Node.js 24、生成 `.env` 与 `config.json`、安装依赖并构建
3. 编辑 `.env`，填入账户信息（`ACCOUNT_1_EMAIL` / `ACCOUNT_1_PASSWORD` 等）
4. 按需修改 `config.json`
5. 运行 `run.bat` 或执行 `npm start` 启动脚本

</details>

<details>
<summary><b>🛠 手动设置（自动设置失败时使用）</b></summary>

1. 克隆源代码（同上）
2. 安装 Node.js 24+
3. 安装依赖包：

    ```bash
    npm install
    ```

4. 若出现 `Error: browserType.launch: Executable doesn't exist` 报错，执行：

    ```bash
    npx patchright install chromium
    ```

5. 复制 `.env.example` 为 `.env`，填入账户信息；国内账号推荐保留默认的 `ACCOUNT_1_LANG_CODE=zh-CN`、`ACCOUNT_1_GEO_LOCALE=CN`
6. 复制 `config.example.json` 为 `config.json`（项目根目录），按需修改
7. 预构建（安装依赖与浏览器）：

    ```bash
    npm run pre-build
    ```

8. 构建：

    ```bash
    npm run build
    ```

9. 启动：

    ```bash
    npm start
    ```

> 💡 调试时可直接源码运行：`npm run dev`（带 `-dev` 参数输出 DEBUG 日志）。

</details>

---

## 🐳 Docker 部署

<details open>
<summary><b>部署步骤</b></summary>

> [!IMPORTANT]
> 本仓库 `compose.yaml` 默认 `build: .` 本地构建（运行本分支代码）。**不要**改回 `ghcr.io/thenetsky/...` 官方镜像——那是原作者的原版代码，不含中国热搜 / PushPlus 等国内适配。

### 1. 准备账号文件（.env）

```bash
cp .env.example .env
```

编辑 `.env`，至少填一个账号：

```dotenv
ACCOUNT_1_EMAIL=you@example.com
ACCOUNT_1_PASSWORD=your_password
```

> 多账号按 `ACCOUNT_2_*`、`ACCOUNT_3_*` 递增（编号无需连续，按编号升序运行）。完整字段见 `.env.example`。

> ⚠️ **Docker 用户注意：`.env` 不会自动传入容器**。Compose 只把同目录 `.env` 用于变量替换；若你自行编写/裁剪了 `compose.yaml`，必须保留 `env_file` 段（本仓库模板已内置），否则容器里一个账号都读不到：
>
> ```yaml
> services:
>     microsoft-rewards-script:
>         env_file:
>             - path: .env
> ```
>
> 另外用**列表式** `environment:`（`- KEY=value`）时值**不要加引号**——引号会成为值的一部分（如 `- CRON_SCHEDULE="0 9 * * *"` 会让 cron 表达式带引号而失效）；映射式（`KEY: value`）则按 YAML 规则正常加引号。

### 2. 编辑 compose.yaml（可选）

默认配置开箱即用，如需调整取消对应行注释即可：

- `TZ`：时区（默认 `Asia/Shanghai`）
- `CRON_SCHEDULE`：调度（默认 `0 7 * * *`，每天 7 点）
- `RUN_ON_START`：容器启动时是否立即跑一次（默认 `true`）
- `CONFIG_SEARCH_QUERY_ENGINES`：查询源，国内推荐 `china,local`
- `CONFIG_CHINA_API_APPKEY`：gmya.net appkey，解除免费档限流（留空走免费档）
- `CONFIG_PUSHPLUS_*` / `CONFIG_SERVERCHAN_*` / `CONFIG_CLAWBOT_*`：微信推送

> 完整的 `CONFIG_*` 环境变量列表见[配置参考](#️-配置参考)各表格。`CONFIG_*` 每次启动都会覆盖 `./config/config.json`。

### 3. 构建并启动

```bash
docker compose up -d --build
```

> **重要**：改了代码或 Dockerfile 后必须加 `--build` 重建镜像，否则跑的还是旧镜像。

### 4. 数据持久化

容器挂载了两个目录，重建容器不丢数据：

- `./config/`：配置文件（首次运行自动生成 `config.json`）
- `./sessions/`：登录会话（首次登录后 cookie 存这里，后续自动复用）

> ⚠️ 微信 ClawBot 通知渠道不推荐使用（登录凭证约一天就过期，每天要重新扫码），后期会下线，建议改用 PushPlus 或 Server酱。

### 常用命令

```bash
docker compose up -d --build   # 构建+启动
docker compose logs -f          # 查看日志
docker compose down             # 停止并删除容器
docker compose restart          # 重启（不重建）
```

</details>

<details open>
<summary><b>直接拉取镜像（免本地构建）</b></summary>

Release 发版时会自动构建并推送镜像到 ghcr.io，无需本地构建代码。把 `compose.yaml` 中 `build: .` 和 `image: microsoft-rewards-script:china` 两行换成：

```yaml
services:
    microsoft-rewards-script:
        # 直接使用 Release 自动构建的本仓库镜像（非原作者官方镜像），其余配置保持不变
        image: ghcr.io/chiihero/microsoft-rewards-script:4
```

- **版本 tag**：与 Release 版本号一致（去掉开头的 `v`，如 Release `v4.3.7` → `:4.3.7`）；另有跟随 v4 最新版本的主版本 tag `:4`。`latest` 属于 v5 分支镜像，本分支不使用
- `.env` 账号、`environment` 覆盖、数据持久化等配置与上方本地构建方式完全相同（见步骤 1、2、4）
- 启动 / 升级：

```bash
docker compose up -d                         # 首次启动，自动拉取镜像
docker compose pull && docker compose up -d   # 升级：拉取新版本镜像并重建容器
```

> 💡 镜像从包含自动构建 workflow 之后的第一个 Release 才开始提供，更早版本请用上方的本地构建方式。

</details>

---

## 🖥️ 控制 API 与面板

可选的控制 API 允许本地面板或其他受信工具通过 HTTP 监控和控制脚本（`API_MODE=true` + `API_TOKEN` 开启）：

- 查询健康状态 / 运行状态 / 实时积分 / 日志 / 账户摘要 / 运行历史
- `POST /start` 启动全部或指定账户，`POST /stop`、`POST /restart` 控制
- `GET /events` SSE 实时日志流；会话查询与删除
- 完整文档见 [`scripts/api/README.md`](scripts/api/README.md)

配套 Web 面板推荐 [Rewards Dashboard](https://github.com/mgrimace/rewards-dashboard)，可管理运行、账户、调度、日志、积分。

---

## ⚙️ 配置参考

> 编辑 `config.json`（Windows）或通过 `CONFIG_*` 环境变量（Docker）自定义行为。数组类 `CONFIG_*` 值用逗号分隔（如 `"china,local"`）；正则类只能写在 `config.json`。
> 下面按功能分组，**点击各 summary 展开详情**。

<details>
<summary><b>🔵 Core / 核心配置</b></summary>

| 设置                        | 描述                                                                                                                                                                                                                      | 默认值          | Docker 环境变量                       |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | ------------------------------------- |
| `sessionPath`               | 存储浏览器会话的目录                                                                                                                                                                                                      | `sessions`      | —                                     |
| `headless`                  | 在后台运行浏览器                                                                                                                                                                                                          | `false`（可见） | Docker 强制 `true`                    |
| `browserChannel`            | `chromium`（内置补丁版，推荐）或 `msedge`（系统真实 Edge；⚠️ 实验性：Edge 152 + Playwright 1.6x 访问 rewards.bing.com 会崩溃，见 [playwright#41438](https://github.com/microsoft/playwright/issues/41438)，修复后可重试） | `chromium`      | `CONFIG_BROWSER_CHANNEL`              |
| `clusters`                  | 并发账户集群数                                                                                                                                                                                                            | `1`             | `CONFIG_CLUSTERS`                     |
| `errorDiagnostics`          | 出错时保存诊断信息到 `diagnostics/`                                                                                                                                                                                       | `false`         | `CONFIG_ERROR_DIAGNOSTICS`            |
| `ensureStreakProtection`    | 确保连击保护已开启                                                                                                                                                                                                        | `true`          | `CONFIG_ENSURE_STREAK_PROTECTION`     |
| `autoClaimPunchcardRewards` | 自动领取已完成的打卡奖励                                                                                                                                                                                                  | `false`         | `CONFIG_AUTO_CLAIM_PUNCHCARD_REWARDS` |
| `contintueOnBotWarning`     | 账户收到机器人评分警告（Fraud_UserWarning_BotScore_UX）时仍继续运行；默认跳过该账户并建议暂停几天（不推荐开启。键名为上游历史拼写，保留以兼容）                                                                           | `false`         | `CONFIG_CONTINTUE_ON_BOT_WARNING`     |
| `skipNonPointTasks`         | 跳过无积分奖励的任务                                                                                                                                                                                                      | `true`          | `CONFIG_SKIP_NON_POINT_TASKS`         |
| `prewarmDesktopLogin`       | 移动端登录后立即完成桌面端登录并保存会话（需要手机批准的账户可把两次批准集中在运行开头），之后桌面阶段直接复用会话；预热失败时自动跳过本轮桌面阶段，移动端任务照常                                                        | `false`         | `CONFIG_PREWARM_DESKTOP_LOGIN`        |
| `accountDelay.min` / `.max` | 下一账户开始前的延迟                                                                                                                                                                                                      | `1min` - `3min` | `CONFIG_ACCOUNT_DELAY_MIN` / `_MAX`   |
| `searchOnBingLocalQueries`  | ExploreOnBing 活动使用本地词库                                                                                                                                                                                            | `false`         | `CONFIG_SEARCH_ON_BING_LOCAL`         |
| `globalTimeout`             | 所有操作的超时时间                                                                                                                                                                                                        | `30sec`         | `CONFIG_GLOBAL_TIMEOUT`               |

</details>

<details>
<summary><b>🗂 Workers / 任务开关</b></summary>

| 设置                           | 描述                         | 默认值  | Docker 环境变量                      |
| ------------------------------ | ---------------------------- | ------- | ------------------------------------ |
| `workers.doDailySet`           | 完成每日集活动               | `true`  | `CONFIG_WORKER_DAILY_SET`            |
| `workers.doClaimBonusPoints`   | 领取 dashboard 奖励积分      | `true`  | `CONFIG_WORKER_CLAIM_BONUS_POINTS`   |
| `workers.doMorePromotions`     | 完成更多促销活动             | `true`  | `CONFIG_WORKER_MORE_PROMOTIONS`      |
| `workers.doPunchCards`         | 完成打卡活动                 | `true`  | `CONFIG_WORKER_PUNCH_CARDS`          |
| `workers.doAppPromotions`      | 完成 App 端活动              | `true`  | `CONFIG_WORKER_APP_PROMOTIONS`       |
| `workers.doDesktopSearch`      | 执行桌面搜索                 | `true`  | `CONFIG_WORKER_DESKTOP_SEARCH`       |
| `workers.doMobileSearch`       | 执行移动搜索                 | `true`  | `CONFIG_WORKER_MOBILE_SEARCH`        |
| `workers.doBonusSearches`      | 超过上限后继续刷加成搜索     | `false` | `CONFIG_WORKER_BONUS_SEARCHES`       |
| `workers.doDailyCheckIn`       | 完成每日签到                 | `true`  | `CONFIG_WORKER_DAILY_CHECKIN`        |
| `workers.doReadToEarn`         | 完成阅读赚取（Read-to-Earn） | `true`  | `CONFIG_WORKER_READ_TO_EARN`         |
| `workers.doActivateSearchPerk` | 激活"再搜 N 次"加成 perk     | `true`  | `CONFIG_WORKER_ACTIVATE_SEARCH_PERK` |
| `workers.doVisualSearch`       | 视觉搜索连击与搜索           | `false` | `CONFIG_WORKER_VISUAL_SEARCH`        |

| 设置（activities）        | 描述                    | 默认值 | Docker 环境变量                  |
| ------------------------- | ----------------------- | ------ | -------------------------------- |
| `activities.urlReward`    | 完成 URL 奖励活动       | `true` | `CONFIG_ACTIVITY_URL_REWARD`     |
| `activities.searchOnBing` | 完成 ExploreOnBing 活动 | `true` | `CONFIG_ACTIVITY_SEARCH_ON_BING` |

</details>

<details>
<summary><b>🔍 Search / 搜索配置</b></summary>

| 设置                                      | 描述                              | 默认值               | Docker 环境变量                         |
| ----------------------------------------- | --------------------------------- | -------------------- | --------------------------------------- |
| `searchSettings.scrollRandomResults`      | 随机滚动搜索结果                  | `true`               | `CONFIG_SEARCH_SCROLL_RANDOM`           |
| `searchSettings.clickRandomResults`       | 点击随机结果链接                  | `true`               | `CONFIG_SEARCH_CLICK_RANDOM`            |
| `searchSettings.runOnZeroPoints`          | 无剩余搜索积分时仍执行搜索        | `false`              | `CONFIG_SEARCH_RUN_ON_ZERO_POINTS`      |
| `searchSettings.maxBonusSearches`         | 单次运行最多加成搜索数            | `110`                | `CONFIG_SEARCH_MAX_BONUS_SEARCHES`      |
| `searchSettings.parallelSearching`        | 桌面/移动搜索并行执行             | `false`              | `CONFIG_SEARCH_PARALLEL`                |
| `searchSettings.clusterSearch`            | Bing 建议聚类扩展主词             | `true`               | `CONFIG_SEARCH_CLUSTER`                 |
| `searchSettings.queryEngines`             | 查询源数组                        | `["china", "local"]` | `CONFIG_SEARCH_QUERY_ENGINES`           |
| `searchSettings.searchResultVisitTime`    | 搜索结果页停留时间                | `20sec`              | `CONFIG_SEARCH_VISIT_TIME`              |
| `searchSettings.searchDelay.min` / `.max` | 搜索之间的延迟                    | `6min` - `12min`     | `CONFIG_SEARCH_DELAY_MIN` / `_MAX`      |
| `searchSettings.readDelay.min` / `.max`   | 阅读赚取的阅读间隔                | `6min` - `11min`     | `CONFIG_SEARCH_READ_DELAY_MIN` / `_MAX` |
| `searchSettings.chinaApi.appkey`          | gmya.net appkey（解除免费档限流） | `""`                 | `CONFIG_CHINA_API_APPKEY`               |

> 📌 **注**：以上默认值为本仓库 `config.example.json` 的国内防风控调优值（官方上游默认更激进：30sec-1min 间隔、并行开启）。

#### 国内推荐配置

```jsonc
// config.json 关键项（.env 中账号 LANG_CODE=zh-CN、GEO_LOCALE=CN）
{
    "searchSettings": {
        "queryEngines": ["china", "local"],
        "chinaApi": { "appkey": "" } // 留空走免费档；填 appkey 解除限流
    }
}
```

</details>

<details>
<summary><b>🌐 queryEngines 查询源说明（含国内可用性）</b></summary>

`searchSettings.queryEngines` 决定搜索主词来源，多源词池合并去重；开启 `clusterSearch` 时每个主词再经 Bing 建议扩展成一组，完成一组才进入下一主词。

**核心源：**

| 值           | 来源                                           | 国内可用性    |
| ------------ | ---------------------------------------------- | ------------- |
| `china`      | 中国热搜（gmya.net：百度/头条/抖音/微博/知乎） | ✅ 直连，推荐 |
| `local`      | 本地查询词（`search-queries.json` 中文词库）   | ✅ 离线       |
| `google`     | Google Trends 热搜                             | ❌ 需代理     |
| `wikipedia`  | 维基百科热门条目                               | ❌ 需代理     |
| `wikirandom` | 随机维基百科条目                               | ❌ 需代理     |
| `hackernews` | Hacker News 首页                               | ❌ 需代理     |
| `reddit`     | Reddit r/popular                               | ❌ 需代理     |

**RSS 源**（点分路径：`rss` 全部 / `rss.<site>` 站点 / `rss.<site>.<endpoint>` 单源）：

| 值                                 | 内容                                                        |
| ---------------------------------- | ----------------------------------------------------------- |
| `rss.googleTrends`                 | Google Trends（`gb`、`us`）                                 |
| `rss.googleNews`                   | Google News（`gb`/`us`/`world`/`technology`/`business`）    |
| `rss.bbc`                          | BBC News（`top`/`world`/`technology`/`business`/`science`） |
| `rss.guardian`                     | The Guardian（`international`/`world`/`technology`）        |
| `rss.theVerge` / `rss.arsTechnica` | The Verge / Ars Technica 全部                               |
| `rss.reddit`                       | Reddit 列表源（`popular`/`worldnews`/`technology`）         |

自定义 RSS 源在 `src/constants/rssFeeds.ts` 中添加。

**china 源策略：**

- 随机选取热榜源聚合（免费档 1 个、配置 appkey 2 个），单源失败自动 fallback 到其余源
- 命中免费档限流（403）时自动退避，并提示配置 `chinaApi.appkey`
- 主源优先：主源原始词累计达 20 即停止请求后续源；主源不足时后续源随机抽样 50 条补充

> [!NOTE]
> `google` / `wikipedia` / `reddit` / `hackernews` 源及多数 RSS 源在国内网络不可直连，选了也会静默失败降级到其他源；无代理环境直接用 `china,local` 即可。

</details>

<details>
<summary><b>🧪 Experimental / 实验特性（默认关闭，可能变化）</b></summary>

| 设置                           | 描述                                 | 默认值  | Docker 环境变量                          |
| ------------------------------ | ------------------------------------ | ------- | ---------------------------------------- |
| `experimental.apiSearch`       | 用 HTTP 请求代替浏览器执行 Bing 搜索 | `false` | `CONFIG_EXPERIMENTAL_API_SEARCH`         |
| `experimental.apiSearchOnBing` | 用 HTTP 完成 ExploreOnBing 活动      | `false` | `CONFIG_EXPERIMENTAL_API_SEARCH_ON_BING` |
| `experimental.blockMedia`      | 拦截浏览器图片/媒体请求省流量        | `false` | `CONFIG_EXPERIMENTAL_BLOCK_MEDIA`        |
| `experimental.edgeBrowsing`    | 后台 HTTP 上报 30 分钟 Edge 浏览活动 | `false` | `CONFIG_EXPERIMENTAL_EDGE_BROWSING`      |

> 💡 API 路径更快但依赖新版面板接口；若 ExploreOnBing 活动积分未到账，关闭 `apiSearchOnBing` 回退浏览器路径。

</details>

<details>
<summary><b>📝 Logging / 日志</b></summary>

| 设置                             | 描述                                | 默认值                 | Docker 环境变量              |
| -------------------------------- | ----------------------------------- | ---------------------- | ---------------------------- |
| `debugLogs`                      | 输出 DEBUG 级别日志                 | `false`                | `CONFIG_DEBUG_LOGS`          |
| `consoleLogFilter.enabled`       | 启用控制台日志过滤                  | `false`                | `CONFIG_LOG_FILTER_ENABLED`  |
| `consoleLogFilter.mode`          | 过滤模式（`whitelist`/`blacklist`） | `whitelist`            | `CONFIG_LOG_FILTER_MODE`     |
| `consoleLogFilter.levels`        | 过滤的日志级别                      | `["error", "warn"]`    | `CONFIG_LOG_FILTER_LEVELS`   |
| `consoleLogFilter.keywords`      | 过滤关键词                          | `["starting account"]` | `CONFIG_LOG_FILTER_KEYWORDS` |
| `consoleLogFilter.regexPatterns` | 过滤正则                            | `[]`                   | 仅 config.json               |

> 📌 日志默认全量写入 `logs/YYYY-MM-DD.log`（按本地日期分文件），进程启动时自动清理 90 天前的旧文件（`src/logging/Logger.ts` 中的 `LOG_RETENTION_DAYS` 可调整）。

</details>

<details>
<summary><b>🧬 Humanize / 拟人化运行策略（V4-china 特有，默认关闭）</b></summary>

降低风控特征的运行策略集合。`humanize.enabled=false`（默认）时以下全部不生效，行为与原版一致。

| 设置                                       | 描述                                                                                                  | 默认值         | Docker 环境变量                                    |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------- | -------------- | -------------------------------------------------- |
| `humanize.enabled`                         | 总开关                                                                                                | `false`        | `CONFIG_HUMANIZE_ENABLED`                          |
| `humanize.skipWhenCompletedToday`          | 当天已成功运行过（`logs/last-success.txt`）则再次启动时直接退出，配合早晚两次定时实现"兜底轮自动跳过" | `false`        | `CONFIG_HUMANIZE_SKIP_WHEN_COMPLETED`              |
| `humanize.quietHours`                      | 静默时段数组；运行中进入时段自动挂起到结束，启动时落在时段内也等待后再跑。支持 `start > end` 跨午夜   | `[]`           | 仅 config.json                                     |
| `humanize.searchTargetRatio.min` / `.max`  | 每轮搜索目标完成度随机区间（移动/桌面各自抽取），保留分向下取整到 3 的倍数                            | `0.85` - `1.0` | `CONFIG_HUMANIZE_SEARCH_TARGET_RATIO_MIN` / `_MAX` |
| `humanize.readToEarnArticles.min` / `.max` | Read-to-Earn 每轮随机阅读篇数上限区间                                                                 | `7` - `10`     | `CONFIG_HUMANIZE_READ_TO_EARN_MIN` / `_MAX`        |

`quietHours` 规则示例（days 支持全名或缩写，未列出的天不静默）：

```json
"quietHours": [
    { "days": ["monday", "tuesday", "wednesday", "thursday", "friday"], "start": "12:00", "end": "14:30" },
    { "days": ["saturday"], "start": "12:00", "end": "19:00" }
]
```

> 💡 想手动强制重跑当天已成功的任务：临时把 `skipWhenCompletedToday` 改为 `false`（或删除 `logs/last-success.txt`）。
> 拟人化参数不分轮次：无论第几次运行都用同一套随机规则，作用于"当时的剩余额度"。

</details>

<details>
<summary><b>🌍 Proxy / 代理</b></summary>

| 设置                            | 描述                                | 默认值  | Docker 环境变量                          |
| ------------------------------- | ----------------------------------- | ------- | ---------------------------------------- |
| `proxy.queryEngine`             | 查询源 HTTP 请求走账户代理          | `true`  | `CONFIG_PROXY_QUERY_ENGINE`              |
| `proxy.ignoreCertificateErrors` | 关闭浏览器 TLS 校验（拦截型代理用） | `false` | `CONFIG_PROXY_IGNORE_CERTIFICATE_ERRORS` |

**账户级代理**（`.env` 中按账号配置）：

- 浏览器代理：`ACCOUNT_N_PROXY_URL`（支持 `http://`、`https://`、`socks4://`、`socks5://`，裸主机名视为 HTTP）
- HTTP 代理认证：`ACCOUNT_N_PROXY_USERNAME` / `ACCOUNT_N_PROXY_PASSWORD`（Patchright 不支持 SOCKS 浏览器认证）
- 查询源请求代理：`ACCOUNT_N_PROXY_HTTP=true` 并配置 `ACCOUNT_N_PROXY_*`

**按账户自动切换 Clash 地区节点**（可选，适合 Clash / mihomo / OpenClash）：

脚本会在处理每个账户前调用 Clash 控制 API，把指定 selector 分组切换到该账户 `ACCOUNT_N_REGION` 对应的地区节点，然后再启动浏览器。

- **路由器透明代理**（TUN / redir / tproxy）：只切换分组即可，不需要配置 `ACCOUNT_N_PROXY_URL`。
- **浏览器代理模式**：额外把 `ACCOUNT_N_PROXY_URL` / `ACCOUNT_N_PROXY_PORT` 指向 Clash 的 mixed-port。

```dotenv
CLASH_API=http://192.168.1.1:9090
CLASH_SECRET=your_secret
# 必须换成 Microsoft 流量实际命中的 selector 分组
CLASH_PROXY_GROUP=Ⓜ️ 微软服务
# 值可为完整节点名，也可为逗号分隔的多个关键字；cn 使用分组内的直连项
REGION_MAP={"cn":"🎯 全球直连","us":"美国,US,United States","hk":"香港,Hong Kong,HK"}

# ── 账户 1：国内直连 ──
ACCOUNT_1_REGION=cn

# ── 账户 2：美国节点 ──
ACCOUNT_2_REGION=us
```

| 变量                    | 描述                                                                 | 默认值   |
| ----------------------- | -------------------------------------------------------------------- | -------- |
| `CLASH_API`             | Clash 控制 API（OpenClash / mihomo 的 external-controller）          | 未设置   |
| `CLASH_SECRET`          | 控制 API 密钥，填写后请求携带 `Authorization: Bearer`                | 空       |
| `CLASH_ENABLED`         | 显式开关；不设置时由 `CLASH_API` 是否存在决定                        | 自动     |
| `CLASH_PROXY_GROUP`     | 默认 selector 分组名，必须是 Microsoft 流量实际命中的分组            | `GLOBAL` |
| `REGION_MAP`            | 地区代码到节点名/关键字的 JSON 映射；支持逗号分隔的多个候选          | `{}`     |
| `REGION_KEYWORDS`       | 追加地区关键字，与内置别名合并                                       | `{}`     |
| `ACCOUNT_N_REGION`      | 账户地区代码，设置后才触发切换                                       | 未设置   |
| `ACCOUNT_N_PROXY_GROUP` | 账户专用 selector 分组，覆盖 `CLASH_PROXY_GROUP`                     | 未设置   |
| `CLASH_TIMEOUT_MS`      | 控制 API 请求超时（毫秒）                                            | `5000`   |
| `CLASH_SWITCH_DELAY_MS` | 切换后等待时间（毫秒）                                               | `1000`   |
| `CLASH_VERIFY`          | 切换后回读分组确认已生效                                             | `true`   |
| `CLASH_STRICT`          | 切换失败时让该账户失败；`false` 则告警并沿用当前节点                 | `false`  |

匹配规则：

- `CLASH_PROXY_GROUP` / `ACCOUNT_N_PROXY_GROUP` 支持弱匹配：忽略大小写、emoji、空格和标点。例如配置 `微软服务` 也能命中实际分组 `Ⓜ️ 微软服务`，配置 `手动切换` 能命中 `🚀 手动切换`。
- `REGION_MAP` 的值优先按完整节点名匹配，其次按逗号分隔的候选逐个匹配，最后按关键字模糊匹配。
- 内置关键字已覆盖 `us/USA/United States/美国/美國/美区/美服/北美`、`hk/Hong Kong/香港`、`jp/Japan/日本`、`sg/新加坡`、`tw/台湾/臺灣`、`kr/韩国/韓國`、`gb/uk/英国`、`de/德国`、`fr/法国`、`nl/荷兰`、`ca/加拿大`、`tr/土耳其`、`in/印度`、`vn/越南`、`cn/中国/大陆/直连`、`os/海外` 等。
- ASCII 关键字按"非字母"边界匹配：`us` 能命中 `US01`、`US-Node`、`🇺🇸 US`，但不会误中 `Russia`、`Australia`；`ca` 不会误中 `Canada`（由 `canada` 关键字命中）。中文按子串匹配。
- 节点名匹配忽略大小写；自定义节点命名可用 `REGION_KEYWORDS` 追加，例如 `{"us":["美区","美服"],"hk":["港","深港"]}`。
- `CLASH_PROXY_GROUP` 必须是 Microsoft Rewards 流量**实际命中**的 selector 分组；使用规则分流时 `GLOBAL` 可能不生效，请改成 `Ⓜ️ 微软服务`、`🚀 节点选择` 等实际策略组。
- `clusters > 1` 且多个账户共用同一分组时无法并行切换，脚本会自动降为串行；为每个账户配置独立的 `ACCOUNT_N_PROXY_GROUP` 可保持并行。
- Docker 中访问宿主机 Clash：Linux 用宿主机局域网 IP（如 `192.168.1.1`），macOS / Windows 可用 `host.docker.internal`。
- 可用 `npm run region:list` 查看分组与当前节点，`npm run region:switch -- us` 手动切换，`npm run region:switch -- us --dry-run` 只解析不切换（需先 `npm run build`）。

> ⚠️ `ignoreCertificateErrors` 会削弱整个浏览器上下文的 TLS 保护，仅在受信拦截代理无法出示有效证书时开启。

</details>

---

## 🔔 通知渠道

均在 `webhook` 对象下，**可同时开启多个**：

| 设置                                                                        | 描述                                            | 默认值  | Docker 环境变量                                     |
| --------------------------------------------------------------------------- | ----------------------------------------------- | ------- | --------------------------------------------------- |
| `webhook.discord.enabled` / `.url`                                          | Discord 推送                                    | `false` | `CONFIG_DISCORD_ENABLED` / `_URL`                   |
| `webhook.telegram.enabled` / `.botToken` / `.chatId`                        | Telegram 推送                                   | `false` | `CONFIG_TELEGRAM_ENABLED` / `_BOTTOKEN` / `_CHATID` |
| `webhook.ntfy.enabled` / `.url` / `.topic` / `.token` 等                    | ntfy 推送                                       | `false` | `CONFIG_NTFY_*`                                     |
| `webhook.pushplus.enabled` / `.token` / `.title` / `.template` / `.channel` | PushPlus 微信推送                               | `false` | `CONFIG_PUSHPLUS_*`                                 |
| `webhook.serverchan.enabled` / `.sendKey` / `.title`                        | Server酱 微信推送（Turbo）                      | `false` | `CONFIG_SERVERCHAN_ENABLED` / `_SENDKEY` / `_TITLE` |
| `webhook.clawbot.enabled` / `.authFile`                                     | 微信 ClawBot 推送                               | `false` | `CONFIG_CLAWBOT_ENABLED` / `_AUTHFILE`              |
| `webhook.webhookLogFilter.*`                                                | Webhook 逐条日志过滤（结构同 consoleLogFilter） | `false` | `CONFIG_WEBHOOK_LOG_FILTER_*`                       |

> 💡 **国内推荐**：**PushPlus** 或 **Server酱**（均直达微信，无需翻墙）。Discord / Telegram / ntfy 需要能访问对应服务。
> 运行结束的中文积分摘要会一次性推送（不逐条推日志）。

<details>
<summary><b>🤖 微信 ClawBot 推送（V4-china 特有）</b></summary>

> ⚠️ **不推荐使用**：ClawBot 登录凭证约一天就过期，每天都要重新扫码，后期会下线该渠道。微信推送建议改用 **PushPlus** 或 **Server酱**（配置见上方表格）。

基于腾讯官方微信 ClawBot（iLink 灰度接口）直连推送，**免费、无第三方服务、消息直达微信聊天列表**。需要你的微信号有 ClawBot 灰度资格（微信 → 我 → 设置 → 插件）。

使用只需三步：

1. `config.json` 中开启：`"webhook": { "clawbot": { "enabled": true } }`
2. 正常启动脚本（如 `npm start`）——检测到未登录时，终端会**自动弹出二维码**，手机微信扫码确认（等待 5 分钟，超时则本次跳过推送，任务照常运行）
3. 登录后终端提示激活时，在手机微信里给「微信 ClawBot」**发送一条任意消息**（等待 2 分钟）——脚本会自动抓取激活凭证并回发一条"✅ 通知已接通"

之后每次运行结束，积分摘要会自动推送到你的微信。凭证保存在项目根 `clawbot-auth.json`（已加入 .gitignore），多台机器可直接复制该文件共用。也可用 `npm run clawbot:login` 手动完成登录+激活。凭证过期（服务端 -14）时自动清除、下次运行重新扫码；推送上下文失效（-2）时下次运行会重新等待激活消息。

</details>

---

## ❓ 常见问题

<details>
<summary><b>报错 <code>Error: browserType.launch: Executable doesn't exist</code> 怎么办？</b></summary>

Chromium 没装上，手动安装：

```bash
npx patchright install chromium
```

</details>

<details>
<summary><b>登录失败 / 卡住 / 每次都要重新登录？</b></summary>

首次运行时请**手动完成网页登录**一次，等待脚本自动接管剩余流程。登录后的 cookie 会保存到 `sessions/` 目录，后续运行会自动复用。

⚠️ `sessions/` 目录**需要多备份**，丢了就要重新登录。

也可用会话管理命令查看/清理：

```bash
npm run clear-sessions -- list          # 列出所有账户会话
npm run clear-sessions -- email user@example.com   # 删除指定账户会话
npm run clear-sessions -- all           # 删除全部会话
```

也可以用 `manual-login` 命令手动登录指定账户：它会打开有界面的浏览器（不走自动登录流程），你手动完成微软登录后，脚本检测到浏览器在 `rewards.bing.com` 停留 5 秒即自动保存会话并关闭浏览器：

```bash
npm run manual-login -- --email user@example.com                # 创建/刷新移动端会话
npm run manual-login -- --email user@example.com --platform desktop   # 仅桌面端会话
npm run manual-login -- --email user@example.com --platform both      # 桌面+移动依次创建
npm run manual-login -- --email user@example.com --fresh        # 忽略已有 cookie 全新登录
```

**需要手机 Authenticator 批准登录的账户**，桌面端会话失效时第二次批准会出现在运行后段（几小时后），容易错过。开启 `"prewarmDesktopLogin": true` 后，桌面端登录会提前到移动端登录完成后立刻执行并保存会话（两次批准集中在运行开头几分钟内），后续桌面任务直接复用会话不再触发批准：

```json
{
    "prewarmDesktopLogin": true
}
```

</details>

<details>
<summary><b>修改 <code>.env</code> / <code>config.json</code> 后怎么生效？</b></summary>

- **Win 环境**：`.env` 在脚本启动时读取，改完重新 `npm start` 即可；`config.json` 改完建议 `npm run build` 后再启动
- **Docker 环境**：改 `.env` 或 `compose.yaml` 后用 `docker compose up -d --build` 生效；不要手动改容器内配置文件

</details>

<details>
<summary><b>改了 <code>config/schedule.json</code> 为什么不生效？</b></summary>

`config/schedule.json` 只在 `API_MODE=true` 时才会被读取（面板/API 改调度也写回这个文件）。普通模式只认 `compose.yaml` 里的 `CRON_SCHEDULE` 环境变量，改完 `docker compose up -d` 重建容器生效。

</details>

<details>
<summary><b>Docker 改了配置为什么不生效？</b></summary>

改完 `compose.yaml` 或代码后，必须加 `--build` 重建镜像：

```bash
docker compose up -d --build
```

不加 `--build` 跑的是旧镜像。

</details>

<details>
<summary><b>国内查询词被限流（403）怎么办？</b></summary>

gmya.net 免费档对连续请求有频率限制。解决方法：

到 [gmya.net](https://gmya.net) 申请 appkey，填入 `searchSettings.chinaApi.appkey`（Docker 用 `CONFIG_CHINA_API_APPKEY` 环境变量），即可解除限流。

</details>

<details>
<summary><b>v3 的 <code>accounts.json</code> / <code>config.json</code> 能直接用吗？</b></summary>

不能。本分支与 v3 及更早版本**均不兼容**：

- 账号迁移到 `.env`（`ACCOUNT_1_EMAIL` 等，参考 `.env.example`）
- 配置文件基于本分支 `config.example.json` 重新生成

</details>

<details>
<summary><b>ClawBot 推送没收到 / 提示凭证过期？</b></summary>

- 确认微信号有 ClawBot 灰度资格（微信 → 我 → 设置 → 插件），且首次扫码后给「微信 ClawBot」发过一条消息激活
- 凭证过期（服务端 -14）会自动清除，下次运行重新扫码；或手动 `npm run clawbot:login`
- iLink 服务端限频约 7 条 / 5 分钟，摘要为一次性推送，一般不会触发

</details>

---

## ⚠️ 注意事项

- `.env` 含账户密码，**严禁提交或分享**（已加入 `.gitignore`）；`clawbot-auth.json` 含推送凭证，同样勿提交。
- 如果出现无法自动登录的情况，请在代码执行登录过程中**手动完成网页登录**，等待代码自动完成剩余流程。登录信息保存在 `sessions/` 目录（需要多备份）。
- **Win 环境**：复制或重命名 `config.example.json` 为 `config.json`（项目根目录）并自定义偏好；修改后运行 `npm run build` 重新构建。
- **Docker 环境**：账号和行为配置通过 `.env` 和 `compose.yaml` 传入；`CONFIG_*` 每次启动都会覆盖 `./config/config.json`。
- 之前的 `accounts.json` 和旧版 `config.json` 与本分支不兼容。

---

## 📜 同步与致谢

本项目 fork 自 [TheNetsky/Microsoft-Rewards-Script](https://github.com/TheNetsky/Microsoft-Rewards-Script)，`V4-china` 分支基于上游 **v4 分支**（新版 dashboard 架构）做国内本地化：

- 中国热搜查询源（gmya.net 聚合百度/头条/抖音/微博/知乎，多源随机 + 限流退避 + appkey 解限流）
- PushPlus / 微信 ClawBot 微信推送渠道
- 国内默认值调优（china+local 引擎、搜索间隔 6-12min、防风控默认项）
- 中文词库（`search-queries.json`）与全量日志中文化
- Docker 基础镜像走官方 Docker Hub（daocloud 镜像源 2026-09 起匿名拉取 401 已回退）；chromium 下载走 npmmirror 国内镜像；浏览器版本接口不可达时自动回退内置版本

> 📌 **上游现状**：上游 v4 分支已冻结（最后提交 2026-09-01），主力开发已转向 v5（2026-10-31 发布 v5.0.0，大规模重构，配置与目录结构不兼容）。本分支继续基于 v4 维护国内特性，暂不跟进 v5。

若有侵权请联系删除。

**本项目所有改动基于 Win11 与 Docker（Linux 容器）实测。其他系统未测试，请根据原项目相关配置设置。**

| 项目         | 信息                                                                                                      |
| ------------ | --------------------------------------------------------------------------------------------------------- |
| 上游仓库     | [TheNetsky/Microsoft-Rewards-Script](https://github.com/TheNetsky/Microsoft-Rewards-Script)（v4 分支）    |
| 本仓库       | [chiihero/Microsoft-Rewards-Script](https://github.com/chiihero/Microsoft-Rewards-Script) `V4-china` 分支 |
| 当前版本     | 4.3.2.4                                                                                                   |
| 最后同步上游 | 2026-09-29                                                                                                |

---

## ⚠️ 免责声明

**风险自负！** 使用自动化脚本时，您的 Microsoft Rewards 账户可能会被暂停或禁止。

此脚本仅供教育目的。作者对 Microsoft 采取的任何账户操作不承担责任。
