<div align="center">

# 微软奖励脚本（V5-cn）

[![Version](https://img.shields.io/badge/version-5.0.0-blue.svg)](./package.json)
[![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](./LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D24-green.svg)](./package.json)
[![Last Sync](https://img.shields.io/badge/最后同步-2026--12--16-orange.svg)](#-同步与致谢)
[![Upstream](https://img.shields.io/badge/上游-TheNetsky/Microsoft--Rewards--Script-informational.svg)](https://github.com/TheNetsky/Microsoft-Rewards-Script)

**基于 TypeScript · Patchright(Playwright) 的 V5 架构 · 微软奖励自动化脚本**

针对国内用户本地化：✅ 中国热搜查询源（百度/头条/抖音/微博/知乎） · ✅ 常用日志中文显示 · ✅ PushPlus / Server酱运行汇总 · ✅ 按天文件日志 · ✅ Docker 支持 npmmirror 与可切换 Debian 镜像源

</div>

> ℹ️ **分支选择建议**
>
> - **`V4-cn` 分支（默认主力）**：v4 架构 + 较完整的国内本地化，已有国内查询源、微信推送、Humanize 等完整适配，**新用户优先使用**。
> - **`v5-cn` 分支（本分支，V5 国内适配版）**：跟随上游 v5 大重构，国内适配仍在持续补齐和回归；**想尝鲜 V5、协助适配或有 V5 需求选它**。
> - **`v3` 分支（旧版存档）**：仅历史参考，不建议新部署。
>
> V4 与 V5 的配置结构不兼容，**不要直接复用 V4 的 `config.json`**；会话也建议重新登录。切换分支请按对应分支的 README 重新准备。

> [!IMPORTANT]
> V5-cn 当前**不包含** V4-cn 的 ClawBot、Edge 浏览器通道、桌面登录预热等专属扩展，也**不附带 Web 面板**（只有 Control API）。V5 上游代码和配置仍在演进，已知缺口见 [docs/v5-cn.md](docs/v5-cn.md)。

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
- [⚠️ 注意事项](#️-注意事项)
- [📜 同步与致谢](#-同步与致谢)
- [⚠️ 免责声明](#️-免责声明)

---

## ✨ 核心特性

**账户与会话**

- ✅ 多账户支持：`.env` 中使用 `ACCOUNT_N_*` 环境变量，编号可以跳过
- ✅ 会话持久化：登录会话默认保存在 `sessions/`，支持按账户保存浏览器指纹
- ✅ 密码 / 无密码登录、TOTP 二次验证、恢复邮箱验证流程
- ✅ 每账户独立代理（HTTP / HTTPS / 无认证 SOCKS）

**自动化与控制**

- ✅ 浏览器（Patchright）和 API 两种 `rewardsMode`
- ✅ 无头运行（`headless`）、多账户并发（`clusters`）、按任务启停（`workers`）
- ✅ 每日集、更多促销、打卡、App 活动、每日签到、Read-to-Earn、桌面 / 移动搜索、视觉搜索、加成搜索（可选）
- ✅ 连击保护、自动领取打卡奖励
- ✅ 可选 Control API（状态、日志、运行控制、会话、调度、配置权限）
- ✅ Docker 内置 cron 调度

**搜索与查询源**

- ✅ 桌面和移动搜索配额独立跟踪；搜索、阅读、任务间隔可配置
- ✅ 默认查询源 `china` + `local`：中国热搜聚合（百度 / 头条 / 抖音 / 微博 / 知乎）和内置中文查询词库
- ✅ 国内查询源限流退避与回退；可选 gmya.net appkey
- ✅ Bing 建议聚类扩展（`clusterSearch`），也可使用 google / wikipedia / reddit / hackernews / RSS 等上游查询源

**国内本地化**

- ✅ 常用日志短语中文显示，`logLanguage` 可在 `zh` 和 `en` 之间切换
- ✅ PushPlus 和 Server酱（ServerChan）每轮运行汇总微信推送
- ✅ 精简版 Humanize：静默时段、搜索目标比例、Read-to-Earn 篇数范围、当天已完成后跳过
- ✅ 控制台 + 按天文件日志（90 天清理）；Docker 构建时 Chromium 走 npmmirror，默认时区 `Asia/Shanghai`
- ✅ 国内查询源、推送端点、签到和登录识别等适配，详见 [docs/v5-cn.md](docs/v5-cn.md)

**通知**

- ✅ PushPlus、Server酱接收每轮运行汇总；Discord、Telegram、ntfy 接收逐条日志，可同时开启多个
- ✅ 控制台日志过滤、Webhook 日志过滤

---

## 🚀 快速开始

本脚本支持两种部署方式，**按你的场景二选一即可**：

| 维度           | 📦 Windows 直跑                         | 🐳 Docker                                                  |
| -------------- | --------------------------------------- | ---------------------------------------------------------- |
| **配置方式**   | `.env`（账号）+ 根目录 `config.json`    | `.env`（账号）+ `config/config.json`（行为）               |
| **调度**       | 手动 / Windows 计划任务                 | 内置 cron + Control API 保存的调度                         |
| **headless**   | 可配置（模板默认 `false`）              | 自动无头运行                                               |
| **数据持久化** | `sessions/`                             | `./config/` + `./sessions/` + `./diagnostics/` + `./logs/` |
| **升级方式**   | `git pull` + `npm ci` + `npm run build` | 更新代码后 `docker compose up -d --build`                  |
| **前置要求**   | Node.js 24+                             | Docker + Docker Compose                                    |

> ⚠️ **本地运行和 Docker 读取的配置文件不同**：根目录 `config.json` 供 `npm start` 使用；Docker 使用 `config/config.json`。修改其中一份不会同步到另一份。

---

## 📦 Windows 部署

> ℹ️ 根目录提供与 V4-cn 对齐的 [setup.bat](setup.bat)（安装 Node.js / 依赖 / Chromium 并构建，首次运行需要联网）和 [run.bat](run.bat)（启动）。也可按下面的手动步骤操作。命令以 PowerShell 为例；Git Bash 或 macOS / Linux 可将复制命令换成 `cp`。

<details open>
<summary><b>🛠 手动部署（PowerShell）</b></summary>

1. **克隆本分支**：

    ```bash
    git clone --branch v5-cn https://github.com/chiihero/Microsoft-Rewards-Script.git
    cd Microsoft-Rewards-Script
    ```

2. **安装 Node.js 24+**（低于 24 会被 `package.json` 的 `engines` 拒绝），然后安装依赖和 Chromium：

    ```powershell
    npm ci
    npm run install:browser
    ```

    > `npm run pre-build` 等价于一次执行 `npm ci --include=dev && npm run install:browser`，可以代替上面两条命令。

3. **复制配置模板**：

    ```powershell
    Copy-Item env.example .env
    Copy-Item config.example.json config.json
    ```

4. **编辑 `.env`**，至少填写一个账户。国内账号推荐：

    ```dotenv
    ACCOUNT_1_EMAIL=you@example.com
    ACCOUNT_1_PASSWORD=your_password
    ACCOUNT_1_LANG_CODE=zh-CN
    ACCOUNT_1_GEO_LOCALE=CN
    ```

    > 密码可以留空以使用无密码 / Authenticator 登录；TOTP 使用 `ACCOUNT_N_TOTP_SECRET`。更多账号按 `ACCOUNT_2_*`、`ACCOUNT_3_*` 递增，编号可以不连续。完整字段见 [env.example](env.example)。

5. **编辑根目录 `config.json`**：

    - 模板默认 `rewardsMode: "browser"`、`headless: false`、`queryEngines: ["china", "local"]`、`logLanguage: "zh"`。
    - 没有图形桌面的环境将 `headless` 设为 `true`。
    - 其他行为配置见[配置参考](#️-配置参考)。

6. **构建并补齐配置默认值**：

    ```powershell
    npm run build
    node dist/config/ConfigSync.js sync --patch
    ```

    > `ConfigSync` 会补充缺失的默认值，不覆盖已有设置；配置文件缺失时也会生成。

7. **启动**：

    ```powershell
    npm start
    ```

> 💡 调试时可以直接源码运行：`npm run dev`（带 `-dev`，输出 DEBUG 日志）。

</details>

<a id="manual-login"></a>

<details>
<summary><b>🔐 首次登录与会话管理</b></summary>

首次运行会自动尝试登录。遇到邮箱验证码、Passkey 或需要人工确认的登录时，可在有图形桌面的终端中执行：

```bash
npm run manual-login -- your@email.com --platform both --fresh
```

- `--platform desktop`：仅桌面端会话；`mobile`：仅移动端（默认）；`both`：依次创建桌面端和移动端会话。
- `--fresh`：忽略已保存的 Cookie，从头登录。
- 在打开的浏览器中完成微软登录，等待终端提示会话已保存，浏览器会自动关闭。
- 人工登录失败或取消时，已有会话不会被覆盖。
- 后台运行的 API / Docker 任务无法通过 stdin 交互输入邮箱验证码；请先在有桌面的环境完成人工登录，再将 `sessions/` 交给运行环境。

会话默认保存在 `sessions/`（由 `sessionPath` 配置）。它是登录凭据，**需要备份且不要分享**；失效时可删除对应会话后重新登录：

```bash
npm run clear-sessions -- list
npm run clear-sessions -- email user@example.com
npm run clear-sessions -- all
```

</details>

---

## 🐳 Docker 部署

> [!IMPORTANT]
> [compose.yaml](compose.yaml) 默认 `build: .` 从当前源码构建镜像（`microsoft-rewards-script:${IMAGE_TAG:-china-v5}`）。**不要**换成 `ghcr.io/thenetsky/microsoft-rewards-script:5`：那是上游原版镜像，不包含本分支的国内适配。本分支目前只使用本地构建，不提供预构建镜像。

<details open>
<summary><b>部署步骤</b></summary>

### 1. 准备账号文件（`.env`）

```powershell
Copy-Item env.example .env
```

编辑 `.env`，至少填写一个账号：

```dotenv
ACCOUNT_1_EMAIL=you@example.com
ACCOUNT_1_PASSWORD=your_password
ACCOUNT_1_LANG_CODE=zh-CN
ACCOUNT_1_GEO_LOCALE=CN
```

> 多账号按 `ACCOUNT_2_*`、`ACCOUNT_3_*` 递增，编号可以不连续。`.env` 已包含在 `.gitignore` 中，不要提交或分享。

### 2. 准备容器配置（`config/config.json`）

```powershell
New-Item -ItemType Directory -Force config | Out-Null
Copy-Item config.example.json config/config.json
```

> 若 `config/config.json` 已存在请**先备份，不要直接覆盖**。文件不存在时，容器首次启动也会从内置默认值生成它；推荐提前准备好并编辑。
>
> 容器内的配置路径是 `/usr/src/microsoft-rewards-script/config/config.json`，对应宿主机的 `./config/config.json`。

### 3. 按需调整 `compose.yaml`

默认配置基本开箱即用，可按需取消注释或修改：

- `TZ`：时区，默认 `Asia/Shanghai`
- `CRON_SCHEDULE`：初始调度，默认 `0 7 * * *`（每天 07:00）
- `RUN_ON_START`：容器启动时立即跑一次，默认 `true`
- `SKIP_RANDOM_SLEEP`：是否跳过定时运行前的随机延迟，默认 `false`
- `MIN_SLEEP_MINUTES` / `MAX_SLEEP_MINUTES` / `STUCK_PROCESS_TIMEOUT_HOURS`：可选的调度延迟和进程超时
- `CONFIG_*`：覆盖 `config/config.json` 中的同名设置，例如 `CONFIG_SEARCH_QUERY_ENGINES=china,local`、`CONFIG_CHINA_API_APPKEY=...`、`CONFIG_PUSHPLUS_*`、`CONFIG_SERVERCHAN_*`、`CONFIG_HUMANIZE_*`
- `API_MODE`、`API_TOKEN` 等：可选 Control API，默认关闭，见[下一节](#️-控制-api-与面板)
- `DEBIAN_MIRROR`：Docker 构建时 Debian apt 源的 hostname，默认 `deb.debian.org`（同时用于替换 `security.debian.org`）；国内构建可用 `DEBIAN_MIRROR=mirrors.tuna.tsinghua.edu.cn` 等镜像源，例如 `docker build --build-arg DEBIAN_MIRROR=mirrors.tuna.tsinghua.edu.cn -t ms-rewards:local .`

> `env_file` 段已加载同目录 `.env`；若自行裁剪 `compose.yaml`，不要删除 `env_file`，否则容器读不到账号。`CONFIG_*` 环境变量会在启动时覆盖 `config/config.json` 中的对应值。

### 4. 构建并启动

```powershell
docker compose up -d --build
docker compose logs -f
```

> 修改代码、`Dockerfile` 或 `compose.yaml` 后必须加 `--build` 重建镜像，否则可能继续使用旧镜像。

### 5. 数据持久化

以下目录由 Compose 挂载，重建容器后不会丢失：

- `./config/`：配置文件和 API 保存的调度（例如 `config/schedule.json`）
- `./sessions/`：登录会话
- `./diagnostics/`：错误诊断
- `./logs/`：按天日志（保留 90 天）和 `humanize-state.json`

</details>

<details open>
<summary><b>常用命令</b></summary>

```bash
docker compose up -d --build   # 构建并启动
docker compose logs -f          # 查看日志
docker compose down             # 停止并删除容器
docker compose restart          # 重启（不重建）
docker compose up -d           # 使用已有镜像启动
```

</details>

---

## 🖥️ 控制 API 与面板

Control API 是一个可选的外部 HTTP 接口，**与 `rewardsMode` 无关**：`rewardsMode=api` 或 `browser` 只决定奖励任务如何执行，Control API 可在任一模式下启用。它默认关闭。

**本地启动：**

1. 在 `.env` 中设置 `API_TOKEN`（可用下面命令生成），`API_HOST` 默认 `127.0.0.1`，`API_PORT` 默认 `3010`：

    ```powershell
    node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
    ```

2. 构建完成后执行：

    ```powershell
    npm run api
    ```

**Docker 启用：** 按 [compose.yaml](compose.yaml) 注释取消 `API_MODE: 'true'`、设置 `API_TOKEN` 并映射 `127.0.0.1:3010:3010`（容器入口默认 `API_HOST=0.0.0.0`，宿主机端口只绑定回环地址）。API 的配置写入、配置读取和调度写入权限（`API_ALLOW_SCHEDULE_WRITE`、`API_ALLOW_ENV_OVERRIDES`、`API_ALLOW_CONFIG_REVEAL`、`API_ALLOW_CONFIG_WRITE`）默认关闭，按需逐项开启；不要把 API 端口直接暴露到公网。

Control API 提供运行状态 / 积分 / 运行历史 / 日志、启动 / 停止运行、SSE 实时事件、登录会话生成与清理、调度管理，以及可选的配置读写。完整接口、鉴权与 Docker 用法见 [docs/control-api.md](docs/control-api.md)。

> [!NOTE]
> **本仓库不包含 Web 控制面板或仪表盘。** 上游把前端作为独立项目，Control API 文档中的“dashboard”指外部调用方。V4-cn 文档提到的第三方 Rewards Dashboard 未在 V5-cn 上验证兼容性，请自行确认后再接入。

---

## ⚙️ 配置参考

> 编辑 `config.json`（本地）或 `config/config.json`（Docker），也可用 `.env` / Compose `environment` 中的 `CONFIG_*` 环境变量覆盖。数组类值用逗号分隔（如 `china,local`）；正则表达式只能写在 JSON 中。`CONFIG_*` 的优先级高于 JSON。
>
> 下面的默认值取自本仓库的 [config.example.json](config.example.json)（V5-cn 模板），与上游内置默认值或文档可能不同。点击各 summary 展开详情。

<details>
<summary><b>👤 账户环境变量（.env）</b></summary>

把 `N` 换成账户编号，例如 `ACCOUNT_1_EMAIL`：

| 环境变量                                 | 默认值  | 用途                                           |
| ---------------------------------------- | ------- | ---------------------------------------------- |
| `ACCOUNT_N_EMAIL`                        | 必填    | Microsoft 账户邮箱                             |
| `ACCOUNT_N_PASSWORD`                     | 空      | 密码；无密码 / Authenticator 登录时可省略      |
| `ACCOUNT_N_TOTP_SECRET`                  | 未设置  | Authenticator 的 TOTP 密钥                     |
| `ACCOUNT_N_RECOVERY_EMAIL`               | 空      | 受支持验证流程使用的恢复邮箱                   |
| `ACCOUNT_N_LANG_CODE`                    | `en`    | 浏览器语言，BCP 47 格式（如 `zh-CN`）          |
| `ACCOUNT_N_GEO_LOCALE`                   | `auto`  | 账户国家（如 `CN`）；`auto` 会缓存账户资料国家 |
| `ACCOUNT_N_SAVE_FINGERPRINT_DESKTOP`     | `true`  | 复用已保存的桌面端浏览器指纹                   |
| `ACCOUNT_N_SAVE_FINGERPRINT_MOBILE`      | `true`  | 复用已保存的移动端浏览器指纹                   |
| `ACCOUNT_N_PROXY_URL`                    | 空      | 浏览器代理 URL                                 |
| `ACCOUNT_N_PROXY_PORT`                   | `0`     | 需要时单独指定代理端口                         |
| `ACCOUNT_N_PROXY_USERNAME` / `_PASSWORD` | 空      | HTTP / HTTPS 代理认证                          |
| `ACCOUNT_N_PROXY_HTTP`                   | `false` | 是否同时代理支持的 HTTP 请求                   |

> `useAccountLocale=true` 时，查询语言 / 国家根据账户国家推导，和浏览器语言 `LANG_CODE` 是两套设置。浏览器代理支持 HTTP、HTTPS 和无认证 SOCKS；需要认证的 SOCKS 不支持浏览器代理认证。

</details>

<details>
<summary><b>🔵 核心配置</b></summary>

| 设置                        | 说明                                                     | 默认值            | 环境变量                              |
| --------------------------- | -------------------------------------------------------- | ----------------- | ------------------------------------- |
| `rewardsMode`               | 奖励任务方式：`browser`（页面操作）或 `api`（HTTP 任务） | `browser`         | `CONFIG_REWARDS_MODE`                 |
| `sessionPath`               | 保存浏览器会话的目录                                     | `sessions`        | —                                     |
| `headless`                  | 隐藏浏览器窗口                                           | `false`           | `CONFIG_HEADLESS`                     |
| `clusters`                  | 并发账户数（正整数）                                     | `1`               | `CONFIG_CLUSTERS`                     |
| `accountDelay.min` / `.max` | 相邻账户开始之间的间隔                                   | `1min` – `3min`   | `CONFIG_ACCOUNT_DELAY_MIN` / `_MAX`   |
| `taskDelay.min` / `.max`    | 单个奖励任务之间的间隔                                   | `15sec` – `30sec` | `CONFIG_TASK_DELAY_MIN` / `_MAX`      |
| `globalTimeout`             | 浏览器操作和账户数据请求的超时                           | `30sec`           | `CONFIG_GLOBAL_TIMEOUT`               |
| `ensureStreakProtection`    | 启用账号可用的连击保护                                   | `true`            | `CONFIG_ENSURE_STREAK_PROTECTION`     |
| `autoClaimPunchcardRewards` | 自动领取已完成的打卡奖励                                 | `false`           | `CONFIG_AUTO_CLAIM_PUNCHCARD_REWARDS` |
| `continueOnBotWarning`      | 收到微软明确的机器人警告后是否继续运行                   | `false`           | `CONFIG_CONTINUE_ON_BOT_WARNING`      |
| `skipNonPointTasks`         | 跳过没有广告积分的活动                                   | `true`            | `CONFIG_SKIP_NON_POINT_TASKS`         |
| `searchOnBingLocalQueries`  | Explore on Bing 使用本地查询词                           | `false`           | `CONFIG_SEARCH_ON_BING_LOCAL`         |
| `debugLogs`                 | 输出额外调试信息                                         | `false`           | `CONFIG_DEBUG_LOGS`                   |
| `errorDiagnostics`          | 保存可用的脱敏错误诊断                                   | `false`           | `CONFIG_ERROR_DIAGNOSTICS`            |

> 环境变量同时兼容旧拼写 `CONFIG_CONTINTUE_ON_BOT_WARNING`。`continueOnBotWarning=true` 不推荐使用；收到明确的风控警告时，默认更安全的行为是停止该账户并暂停一段时间。

</details>

<details>
<summary><b>🗂 Workers / 任务开关</b></summary>

以下字段位于 `workers` 对象内：

| 设置                           | 说明                           | 模板默认值 | 环境变量                             |
| ------------------------------ | ------------------------------ | ---------- | ------------------------------------ |
| `workers.doDailySet`           | 每日集活动                     | `true`     | `CONFIG_WORKER_DAILY_SET`            |
| `workers.doClaimBonusPoints`   | 领取可用奖励积分               | `true`     | `CONFIG_WORKER_CLAIM_BONUS_POINTS`   |
| `workers.doMorePromotions`     | 更多促销活动                   | `true`     | `CONFIG_WORKER_MORE_PROMOTIONS`      |
| `workers.doPunchCards`         | 打卡活动步骤                   | `true`     | `CONFIG_WORKER_PUNCH_CARDS`          |
| `workers.doAppPromotions`      | App 端活动                     | `true`     | `CONFIG_WORKER_APP_PROMOTIONS`       |
| `workers.doDesktopSearch`      | 桌面搜索配额                   | `true`     | `CONFIG_WORKER_DESKTOP_SEARCH`       |
| `workers.doMobileSearch`       | 移动搜索配额                   | `true`     | `CONFIG_WORKER_MOBILE_SEARCH`        |
| `workers.doBonusSearches`      | 加成搜索（超过日常配额后继续） | `false`    | `CONFIG_WORKER_BONUS_SEARCHES`       |
| `workers.doDailyCheckIn`       | 每日签到                       | `true`     | `CONFIG_WORKER_DAILY_CHECKIN`        |
| `workers.doReadToEarn`         | Read-to-Earn 文章阅读          | `true`     | `CONFIG_WORKER_READ_TO_EARN`         |
| `workers.doActivateSearchPerk` | 搜索加成 perk 激活             | `true`     | `CONFIG_WORKER_ACTIVATE_SEARCH_PERK` |
| `workers.doVisualSearch`       | 视觉搜索连击与搜索             | `false`    | `CONFIG_WORKER_VISUAL_SEARCH`        |

> 上游内置默认与本仓库模板都将 `doVisualSearch` 设为 `false`；需要时可自行改为 `true`。

以下字段位于 `activities` 对象内：

| 设置                      | 说明                 | 模板默认值 | 环境变量                         |
| ------------------------- | -------------------- | ---------- | -------------------------------- |
| `activities.urlReward`    | URL 奖励活动         | `true`     | `CONFIG_ACTIVITY_URL_REWARD`     |
| `activities.searchOnBing` | Explore on Bing 活动 | `true`     | `CONFIG_ACTIVITY_SEARCH_ON_BING` |

</details>

<details>
<summary><b>🔍 搜索配置</b></summary>

以下字段位于 `searchSettings` 对象内：

| 设置                       | 说明                                          | 模板默认值           | 环境变量                                |
| -------------------------- | --------------------------------------------- | -------------------- | --------------------------------------- |
| `queryEngines`             | 查询源数组，按顺序尝试                        | `["china", "local"]` | `CONFIG_SEARCH_QUERY_ENGINES`           |
| `chinaApi.appkey`          | gmya.net appkey（可选，免费档限流时建议配置） | `""`                 | `CONFIG_CHINA_API_APPKEY`               |
| `maxBonusSearches`         | 加成搜索上限；`0` 关闭，最大 `1000`           | `110`                | `CONFIG_SEARCH_MAX_BONUS_SEARCHES`      |
| `parallelSearching`        | 桌面 / 移动搜索重叠并行执行                   | `false`              | `CONFIG_SEARCH_PARALLEL`                |
| `clusterSearch`            | 用 Bing 建议为每个主题扩展一组相关词          | `true`               | `CONFIG_SEARCH_CLUSTER`                 |
| `useAccountLocale`         | 根据账户国家推导查询语言 / 国家               | `true`               | `CONFIG_SEARCH_USE_ACCOUNT_LOCALE`      |
| `maxSearchOnBingAttempts`  | 每个 Explore on Bing 活动的搜索次数           | `3`                  | `CONFIG_SEARCH_ON_BING_MAX_ATTEMPTS`    |
| `runOnZeroPoints`          | 没有搜索积分时仍执行有界搜索                  | `false`              | `CONFIG_SEARCH_RUN_ON_ZERO_POINTS`      |
| `scrollRandomResults`      | 可选：随机滚动结果页（仅浏览器模式）          | `true`               | `CONFIG_SEARCH_SCROLL_RANDOM`           |
| `clickRandomResults`       | 可选：随机打开结果链接（仅浏览器模式）        | `true`               | `CONFIG_SEARCH_CLICK_RANDOM`            |
| `searchResultVisitTime`    | 可选结果访问的停留时间                        | `20sec`              | `CONFIG_SEARCH_VISIT_TIME`              |
| `searchDelay.min` / `.max` | 搜索之间的间隔                                | `6min` – `12min`     | `CONFIG_SEARCH_DELAY_MIN` / `_MAX`      |
| `readDelay.min` / `.max`   | 阅读文章之间的间隔                            | `6min` – `11min`     | `CONFIG_SEARCH_READ_DELAY_MIN` / `_MAX` |

> 📌 模板将 `scrollRandomResults`、`clickRandomResults` 和 `searchResultVisitTime` 对齐 V4-cn（默认开启、停留 20 秒），`parallelSearching` 仍关闭；搜索间隔 6–12 分钟、阅读间隔 6–11 分钟。如不需要随机结果访问，可在 `config.json` 中关闭；不建议为了速度把间隔降得过低。

**国内推荐配置**（模板已内置，仅作关键字段示意）：

```jsonc
// config.json 关键项（.env 中账号可设 ACCOUNT_1_LANG_CODE=zh-CN、ACCOUNT_1_GEO_LOCALE=CN）
{
    "searchSettings": {
        "queryEngines": ["china", "local"],
        "chinaApi": { "appkey": "" } // 留空走免费档；填写 appkey 降低限流概率
    }
}
```

</details>

<details>
<summary><b>🌐 queryEngines 查询源说明</b></summary>

`searchSettings.queryEngines` 决定搜索词来源；开启 `clusterSearch` 时，每个主词还会通过 Bing 建议扩展成一组相关词。

**核心来源：**

| 值           | 来源                                                      | 国内使用建议        |
| ------------ | --------------------------------------------------------- | ------------------- |
| `china`      | 中国热搜（gmya.net 聚合百度 / 头条 / 抖音 / 微博 / 知乎） | ✅ 直连，推荐       |
| `local`      | 本地查询词（`src/data/search-queries.json` 中文词库）     | ✅ 离线可用         |
| `google`     | Google Trends 热搜                                        | ⚠️ 国内通常需要代理 |
| `wikipedia`  | 维基百科热门条目                                          | ⚠️ 国内通常需要代理 |
| `wikirandom` | 随机维基百科条目                                          | ⚠️ 国内通常需要代理 |
| `hackernews` | Hacker News 首页                                          | ⚠️ 国内通常需要代理 |
| `reddit`     | Reddit 热门内容                                           | ⚠️ 国内通常需要代理 |

**RSS 来源**（点分路径：`rss` 全部 / `rss.<site>` 站点 / `rss.<site>.<feed>` 单个源）：

| 值                                    | 内容                                 |
| ------------------------------------- | ------------------------------------ |
| `rss`                                 | 全部已配置的区域 Google 和美国源     |
| `rss.googleTrends` / `rss.googleNews` | Google Trends / Google News 区域内容 |
| `rss.bbc`                             | 所有已配置的 BBC 源                  |
| `rss.bbc.technology`                  | 指定的 BBC 单个源                    |

更多选择器和源列表见 `src/constants/rssFeeds.ts` 以及 [docs/usage.md](docs/usage.md#查询来源)。

- `china` 源请求 gmya.net 热榜接口；免费档限流时会退避，并在有可用来源时回退到其他查询源。建议申请 appkey 填入 `searchSettings.chinaApi.appkey`。
- `useAccountLocale=false` 时会回落到英文 / 美国查询偏好。
- 无代理环境直接用默认 `china,local` 即可；其他源在国内可能静默失败并自动降级到可用来源。

</details>

<details>
<summary><b>🧬 Humanize / 拟人化运行策略（精简版，默认关闭）</b></summary>

`humanize.enabled=false`（默认）时，以下设置全部不生效。可通过 `config.json` 配置；除 `quietHours` 外均支持 `CONFIG_HUMANIZE_*` 环境变量覆盖。

| 设置                                       | 说明                                                 | 模板默认值                      | 环境变量                                           |
| ------------------------------------------ | ---------------------------------------------------- | ------------------------------- | -------------------------------------------------- |
| `humanize.enabled`                         | 总开关                                               | `false`                         | `CONFIG_HUMANIZE_ENABLED`                          |
| `humanize.quietHours`                      | 静默时段数组；运行中进入或启动时落在时段内会挂起等待 | 工作日 `12:00`–`14:30` 一条示例 | 仅 `config.json`                                   |
| `humanize.searchTargetRatio.min` / `.max`  | 每轮搜索目标完成比例随机区间（`0`–`1`）              | `0.85` – `1`                    | `CONFIG_HUMANIZE_SEARCH_TARGET_RATIO_MIN` / `_MAX` |
| `humanize.readToEarnArticles.min` / `.max` | 每轮 Read to Earn 的尝试篇数随机区间（整数）         | `7` – `10`                      | `CONFIG_HUMANIZE_READ_TO_EARN_MIN` / `_MAX`        |
| `humanize.skipWhenCompletedToday`          | 账户当天已成功跑完后，再次调度时跳过该账户           | `false`                         | `CONFIG_HUMANIZE_SKIP_WHEN_COMPLETED`              |

静默时段示例：

```json
"quietHours": [
    { "days": ["monday", "tuesday", "wednesday", "thursday", "friday"], "start": "12:00", "end": "14:30" },
    { "days": ["saturday"], "start": "23:00", "end": "07:00" }
]
```

- `days` 只支持**小写英文全名** `sunday` 到 `saturday`（不支持缩写，大小写需一致）；`start`、`end` 使用 `HH:MM`。
- 使用本地时间判断；Docker 调度时区由 `TZ` 决定。`start > end` 表示跨午夜，`days` 指窗口开始的那一天。
- `readToEarnArticles` 对齐 V4-cn：浏览器尝试与随后的 API 回退**共用同一轮尝试预算**（失败、未确认和成功都计入）；未启用 Humanize 时仍使用 V5 默认的每轮最多 20 次。
- `skipWhenCompletedToday` 的成功记录保存在 `logs/humanize-state.json`。Compose 已挂载 `./logs/`，重建容器后仍保留。

</details>

<details>
<summary><b>🧪 Experimental / 代理</b></summary>

`experimental` 下的字段默认均为 `false`：

| 设置                                  | 说明                                                                                     | 环境变量                                        |
| ------------------------------------- | ---------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `experimental.blockMedia`             | 拦截浏览器图片 / 视频 / 音频请求，减少流量                                               | `CONFIG_EXPERIMENTAL_BLOCK_MEDIA`               |
| `experimental.edgeBrowsing`           | 在后台运行 Edge API 浏览任务（两种 `rewardsMode` 均可用）                                | `CONFIG_EXPERIMENTAL_EDGE_BROWSING`             |
| `experimental.browserSearchApiReport` | 验证今日 Bing Search Streak，未确认完成时补发一次桌面 API 搜索；`rewardsMode=api` 时忽略 | `CONFIG_EXPERIMENTAL_BROWSER_SEARCH_API_REPORT` |

> `edgeBrowsing` 是上游 V5 的后台 Edge API 任务，和 V4 的 `browserChannel: "msedge"` 不是同一功能；后者未移植到 V5-cn。

`proxy` 对象：

| 设置                            | 说明                                                        | 默认值  | 环境变量                                 |
| ------------------------------- | ----------------------------------------------------------- | ------- | ---------------------------------------- |
| `proxy.queryEngine`             | 支持的查询源 HTTP 请求是否应用账户代理                      | `true`  | `CONFIG_PROXY_QUERY_ENGINE`              |
| `proxy.ignoreCertificateErrors` | 为受信拦截代理关闭浏览器 TLS 校验；会削弱整个上下文的安全性 | `false` | `CONFIG_PROXY_IGNORE_CERTIFICATE_ERRORS` |

</details>

<details>
<summary><b>📝 日志显示与过滤</b></summary>

| 设置                             | 说明                                      | 默认值 / 模板值                                                                                                          | 环境变量                                                                |
| -------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------- |
| `logLanguage`                    | 日志显示语言：`zh` 或 `en`                | `zh`                                                                                                                     | `CONFIG_LOG_LANGUAGE`                                                   |
| `consoleLogFilter.enabled`       | 是否启用控制台日志过滤                    | `false`                                                                                                                  | `CONFIG_LOG_FILTER_ENABLED`                                             |
| `consoleLogFilter.mode`          | `whitelist` 保留匹配项 / `blacklist` 排除 | `whitelist`                                                                                                              | `CONFIG_LOG_FILTER_MODE`                                                |
| `consoleLogFilter.levels`        | 匹配的日志级别                            | `["error", "warn"]`                                                                                                      | `CONFIG_LOG_FILTER_LEVELS`                                              |
| `consoleLogFilter.keywords`      | 匹配关键词                                | `["starting account", "Fraud_UserWarning_BotScore_UX"]`                                                                  | `CONFIG_LOG_FILTER_KEYWORDS`                                            |
| `consoleLogFilter.regexPatterns` | 匹配正则表达式                            | `[]`                                                                                                                     | 仅 `config.json`                                                        |
| `webhook.webhookLogFilter.*`     | Webhook 日志过滤，结构同控制台过滤        | 默认关闭；级别 `["error"]`；关键词 `["starting account", "select number", "collected", "Fraud_UserWarning_BotScore_UX"]` | `CONFIG_WEBHOOK_LOG_FILTER_ENABLED` / `_MODE` / `_LEVELS` / `_KEYWORDS` |

- 过滤规则按**英文原文**匹配，日志显示成中文不会改变关键字匹配；一条日志只要命中级别、关键词或正则中的任意一种规则就算匹配。
- `debugLogs=true` 或 `npm run dev` 才会显示调试输出。
- 日志仍输出到控制台、Control API 事件和 Webhook，同时写入 `logs/` 下的按天文件：主进程为 `logs/YYYY-MM-DD.log`，cluster 工作进程为 `logs/YYYY-MM-DD.worker-<pid>.log`。日志保留 90 天；文件内容为显示译文，调试日志仍需 `debugLogs=true` 或 `npm run dev`。`logs/humanize-state.json` 是 Humanize 的当天状态，不是日志文件。
- 正则表达式只能写在 `config.json` 中；数组类环境变量用逗号分隔。

</details>

---

## 🔔 通知渠道

全部在 `webhook` 对象下配置，**可同时开启多个**；所有渠道默认关闭：

| 设置                                                                        | 说明                                              | 模板默认值 | 环境变量                                              |
| --------------------------------------------------------------------------- | ------------------------------------------------- | ---------- | ----------------------------------------------------- |
| `webhook.discord.enabled` / `.url`                                          | Discord Webhook 推送                              | `false`    | `CONFIG_DISCORD_ENABLED` / `_URL`                     |
| `webhook.telegram.enabled` / `.botToken` / `.chatId`                        | Telegram 推送                                     | `false`    | `CONFIG_TELEGRAM_ENABLED` / `_BOTTOKEN` / `_CHATID`   |
| `webhook.ntfy.enabled` / `.url` / `.topic` / `.token` 等                    | ntfy 推送                                         | `false`    | `CONFIG_NTFY_ENABLED`、`CONFIG_NTFY_URL` 等           |
| `webhook.pushplus.enabled` / `.token` / `.title` / `.template` / `.channel` | PushPlus 微信运行汇总（每轮一条，不接收逐条日志） | `false`    | `CONFIG_PUSHPLUS_ENABLED`、`CONFIG_PUSHPLUS_TOKEN` 等 |
| `webhook.serverchan.enabled` / `.sendKey` / `.title`                        | Server酱（ServerChan）运行汇总（每轮一条）        | `false`    | `CONFIG_SERVERCHAN_ENABLED` / `_SENDKEY` / `_TITLE`   |
| `webhook.webhookLogFilter.*`                                                | Webhook 逐条日志过滤，结构同 `consoleLogFilter`   | `false`    | `CONFIG_WEBHOOK_LOG_FILTER_*`                         |

> 💡 **国内推荐**：**PushPlus** 或 **Server酱**，两者都直达微信，不需要访问 Discord / Telegram。Discord、Telegram、ntfy 需要能访问对应服务。
>
> ⚠️ V5-cn **没有 ClawBot 推送**（V4-cn 已标注不推荐并计划下线，V5 未移植）；请使用 PushPlus 或 Server酱。
>
> ℹ️ PushPlus / Server酱只在每轮结束时发送一条整体运行汇总，不受 `webhook.webhookLogFilter` 的逐条日志过滤影响；需要逐条日志通知时可启用 Discord / Telegram / ntfy。

<details>
<summary><b>💬 微信推送配置示例（PushPlus / Server酱）</b></summary>

两者可以只开一个，也可以同时开启。使用 `.env` 时：

```dotenv
CONFIG_PUSHPLUS_ENABLED=true
CONFIG_PUSHPLUS_TOKEN=你的PushPlusToken

CONFIG_SERVERCHAN_ENABLED=true
CONFIG_SERVERCHAN_SENDKEY=SCT你的Server酱SendKey
```

或直接写入 `config.json`：

```jsonc
{
    "webhook": {
        "pushplus": {
            "enabled": true,
            "token": "你的PushPlusToken",
            "template": "txt",
            "channel": ""
        },
        "serverchan": {
            "enabled": true,
            "sendKey": "SCT你的Server酱SendKey"
        }
    }
}
```

- PushPlus：`token` 必填；`title` 默认 `Microsoft-Rewards-Script`，`template` 默认 `txt`，`channel` 默认空。
- Server酱：`sendKey` 必填；`title` 默认 `Microsoft-Rewards-Script`。
- 每轮正常结束、部分失败或被取消而进入收尾时，主进程只发送一条最终汇总；内容包含运行状态、处理账户数、积分变化和耗时、未完成账号及原因。`webhook.webhookLogFilter` 只控制 Discord / Telegram / ntfy 的逐条日志推送，不影响微信汇总。

</details>

---

## ❓ 常见问题

<details>
<summary><b>报错 <code>Error: browserType.launch: Executable doesn't exist</code> 怎么办？</b></summary>

Chromium 尚未安装或版本不匹配。在仓库根目录执行：

```bash
npm run install:browser
```

等价于 `npx patchright install chromium`。Linux 无桌面环境需要系统依赖时，可执行 `npx patchright install --with-deps chromium`（或直接使用 Docker 部署）。

</details>

<details>
<summary><b>登录失败 / 卡住 / 每次都要重新登录？</b></summary>

首次登录或遇到验证码时，可用[人工登录命令](#manual-login)在有桌面的环境创建会话；登录成功后的 Cookie 保存在 `sessions/`，后续运行会复用。**不要删除或丢失 `sessions/`，并注意保密。**

- 需要忽略旧 Cookie 全新登录时加 `--fresh`。
- 需要手机 Authenticator 批准时，推荐 `--platform both` 并在终端中及时完成两次确认。
- 某账户会话失效时，可执行 `npm run clear-sessions -- email user@example.com` 后重新登录。
- 后台 API / Docker 任务不能交互输入邮箱验证码；先在本地完成人工登录，再复制 `sessions/` 过去。

</details>

<details>
<summary><b>修改 <code>.env</code> 或 <code>config.json</code> 后怎么生效？</b></summary>

- `.env` 在脚本启动时读取，修改后重新启动 `npm start` 或重启容器。
- `config.json` 的修改在下一次运行时生效（`npm start` 是一次运行）；不需要重新编译。
- 修改了代码或依赖：先 `npm ci`（锁文件变化时）、`npm run build`，再启动。旧 V5 配置升级后，可执行 `node dist/config/ConfigSync.js sync --patch` 补默认值。
- 若在 `.env` 中设置了 `CONFIG_*` 覆盖项，它会覆盖 `config.json` 中的同名设置。

</details>

<details>
<summary><b>Docker 改了配置为什么不生效？</b></summary>

先确认改的是哪份文件：

- 容器读取宿主机 `./config/config.json`，**不是**仓库根目录的 `config.json`；改错了路径不会生效。
- `.env` 通过 `compose.yaml` 的 `env_file` 传入；若设置了 `CONFIG_*`（Compose `environment` 或 `.env`），它们会覆盖 `config/config.json`。
- `.env`、`compose.yaml` 或代码修改后，执行 `docker compose up -d --build` 重建并启动最稳妥；只改 `config/config.json` 时，重启容器或等待下一次调度即可读取新值。
- `docker compose logs -f` 查看当前输出；如果改了代码或 Dockerfile 不加 `--build`，可能仍在运行旧镜像。

</details>

<details>
<summary><b>国内查询词被限流（403）怎么办？</b></summary>

gmya.net 免费档有限流。可到 [gmya.net](https://gmya.net) 获取 appkey，然后二选一：

- 写入 `config.json`：`searchSettings.chinaApi.appkey = "你的 appkey"`。
- 写入 `.env`：`CONFIG_CHINA_API_APPKEY=你的appkey`（Docker 也可写在 Compose `environment`）。

仍被限流时会自动退避，其他查询源可用时也会回退；不需要为了测试把间隔调得很短。

</details>

<details>
<summary><b>V5-cn 能用 V4 的配置、ClawBot 或 Rewards Dashboard 吗？</b></summary>

- V4 的 `config.json` 结构与 V5 不同，**不能直接复用**；请以本仓库的 `config.example.json` 重新配置。
- V4-cn 的 ClawBot、Edge 浏览器通道、桌面登录预热等扩展**未移植到 V5-cn**；V5-cn 保留的是 PushPlus、Server酱、Humanize 精简版、中文日志显示等已适配功能。
- V5 **不自带 Web 面板**，只有 Control API；V4 README 中提到的第三方 Rewards Dashboard 未在 V5 上验证兼容性。

</details>

<details>
<summary><b>为什么调度没有按 <code>CRON_SCHEDULE</code> 执行？</b></summary>

启用 Control API 并保存过调度后，保存的调度会覆盖 `CRON_SCHEDULE`（文件位于宿主机的 `./config/schedule.json`）。删除该文件可恢复到 Compose 的基础 `CRON_SCHEDULE`。Compose 注释也把它标为“初始默认调度”。

</details>

<details>
<summary><b>日志文件在哪里？</b></summary>

V5-cn 现在会写入 `logs/YYYY-MM-DD.log` 按天日志；cluster 模式下每个工作进程另写成 `logs/YYYY-MM-DD.worker-<pid>.log`。日志保留 90 天，运行输出还在控制台、Control API 的实时事件和 Webhook 中。排查时可开 `debugLogs=true` 或使用 `npm run dev`；错误诊断在 `diagnostics/`。`logs/humanize-state.json` 是 Humanize 的“当天已成功”状态，不是日志文件。Docker 部署的日志在宿主机 `./logs/`。

</details>

---

## ⚠️ 注意事项

- `.env` 含账号密码或 TOTP 密钥，**严禁提交或分享**；`sessions/`、`logs/`（日志和 humanize 状态）、`diagnostics/` 可能含账号、Cookie、邮箱或截图，也不要公开贴出。提交 Issue 前先脱敏。
- 人工登录需要交互终端和图形桌面；**不要**在后台 API 或 Docker 容器中等待输入邮箱验证码，先在本地创建并备份 `sessions/`。
- V4 与 V5 配置不兼容；不要把 V4 的 `config.json` 复制给 V5。**不要在同一天用 V4 和 V5 跑同一个账号**（迁移状态文档建议两个版本隔天运行）。
- 国内适配仍处于验证阶段：本仓库已通过 `npm ci`、38 个单元测试（Humanize / Read-to-Earn 预算与回退合并 / 中文日志短语 / 运行汇总、通知路由与文件日志）和 `npm run check`，但**还没有完成真实账号的 V5 主链路回归**（搜索、签到、offer 解析、推送）。首次使用请先用测试账号观察，完整状态见 [docs/v5-cn.md](docs/v5-cn.md)。
- 本地运行保留默认 `headless: false` 可直接看到浏览器；无桌面环境改 `true` 或使用 Docker。修改配置前备份 `config.json`，升级前备份 `sessions/`、`.env` 和 `config/`。
- 不要为了追求速度缩小搜索 / 阅读 / 任务延迟；遇到明确的机器人警告时，建议停止并暂停使用该账号，不要开启 `continueOnBotWarning`。

---

## 📜 同步与致谢

本项目 fork 自 [TheNetsky/Microsoft-Rewards-Script](https://github.com/TheNetsky/Microsoft-Rewards-Script)。`v5-cn` 分支基于上游 **v5 分支**做国内适配，当前版本为 `5.0.0`：

- 国内查询源：gmya.net 聚合百度 / 头条 / 抖音 / 微博 / 知乎，免费档限流退避与多源回退；392 条中文查询词
- 国内默认值：`queryEngines` 默认 `china,local`，搜索 / 阅读间隔采用较保守的值
- PushPlus / Server酱每轮运行汇总（只发汇总，不逐条转发日志）；Discord / Telegram / ntfy 继续接收逐条日志
- 出口层常用日志中文显示（`logLanguage` 可在 `zh` / `en` 切换）
- 按天日志文件（主进程 / cluster worker 分文件，保留 90 天）
- 精简版 Humanize：静默时段、搜索目标比例、Read-to-Earn 篇数范围、当天已完成后跳过；支持 6 个 `CONFIG_HUMANIZE_*` 环境变量
- 签到状态识别、FIDO 登录域识别的本地修正
- Windows `setup.bat` / `run.bat` 快捷脚本；Docker 构建时 Chromium 走 npmmirror、可用 `DEBIAN_MIRROR` 切换 Debian 镜像源，默认 `TZ=Asia/Shanghai`、`IMAGE_TAG` 可自定义；`logs/` 持久化

> 📌 **上游与适配状态**：已同步上游 `upstream/v5`（截至 2026-12-16 包含 #652、#653 更新）。V5 对配置和目录结构做了大重构，`v4` 与 `v5` 互不兼容；上游仍在持续演进，V5-cn 的适配缺口记录在 [docs/v5-cn.md](docs/v5-cn.md)。`V4-cn` 仍是默认主力分支，`v5-cn` 当前是持续适配 / 验证分支。

| 项目         | 信息                                                                                                   |
| ------------ | ------------------------------------------------------------------------------------------------------ |
| 上游仓库     | [TheNetsky/Microsoft-Rewards-Script](https://github.com/TheNetsky/Microsoft-Rewards-Script)（v5 分支） |
| 本仓库       | [chiihero/Microsoft-Rewards-Script](https://github.com/chiihero/Microsoft-Rewards-Script) `v5-cn` 分支 |
| 当前版本     | 5.0.0                                                                                                  |
| 最后同步上游 | 2026-12-16（`upstream/v5` @ `bbfd47a`）                                                                |
| 许可证       | GPL-3.0-or-later，详见 [LICENSE](LICENSE)                                                              |

若有侵权请联系删除。

---

## ⚠️ 免责声明

**风险自负！** 使用自动化脚本时，您的 Microsoft Rewards 账户可能会被暂停或禁止。

此脚本仅供教育目的。作者对 Microsoft 采取的任何账户操作不承担责任。
