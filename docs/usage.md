# 安装与使用

[概览](../README.md) · [Control API](control-api.md)

## 目录

- [快速安装](#快速安装)：本地 Node.js、[Nix](#nix) 或 [Docker](#docker)。
- [账号设置与登录会话](#账号与会话)。
- [配置示例](#配置示例)和[设置参考](#设置参考)。
- [命令](#命令)与[更新与故障排查](#更新与故障排查)。

## 快速安装

1. 安装 **Node.js 24+**。
2. 解压源码 ZIP，或克隆项目：

```bash
git clone --branch v5-cn https://github.com/chiihero/Microsoft-Rewards-Script.git
cd Microsoft-Rewards-Script
```

3. 将 `env.example` 复制为 `.env` 并填入你的账号。
4. 安装依赖、Chromium 和编译后的运行时：

```bash
npm ci
npm run install:browser
npm run build
node dist/config/ConfigSync.js sync --patch
```

5. 编辑 `config.json`；如有需要可参考[配置示例](#配置示例)。
6. 启动机器人：

```bash
npm start
```

- 配置同步会创建缺失的配置或补充缺失的默认值；已有值保持不变。
- 手动配置时可以将 `config.example.json` 重命名为 `config.json`。它只是一个模板，可以不存在。
- Linux 安装依赖：`npx patchright install --with-deps chromium`。
- 可见浏览器需要图形桌面。无显示环境的 Linux 将以无头模式运行。

### Nix

启用 Nix flakes，并在项目目录中运行命令。

1. 将 `env.example` 复制为 `.env` 并添加你的账号。
2. 保留现有的 `config.json`，或使用下方的[配置示例](#配置示例)。
3. 运行启动脚本；无需单独安装 Node.js。

| 命令                                                                    | 启动内容                           |
| ----------------------------------------------------------------------- | ---------------------------------- |
| `bash scripts/nix/run.sh`                                               | Rewards 机器人，使用已配置的模式。 |
| `bash scripts/nix/run.sh api`                                           | Control API。                      |
| `bash scripts/nix/run.sh manual-login user@example.com --platform both` | 交互式登录。                       |

启动脚本会安装锁定版本的依赖和 Chromium，然后进行构建。它在 Linux 上提供 Chromium 所需的库；macOS 使用原生运行时。

## Docker

1. 将 `env.example` 复制为 `.env` 并添加你的账号。
2. 编辑 `compose.yaml` 中已有的服务。
3. 启动：

```bash
docker compose up -d --build
docker compose logs -f
```

| Compose `environment` 中的选项 | 示例               | 含义                                   |
| ------------------------------ | ------------------ | -------------------------------------- |
| `TZ`                           | `Europe/Amsterdam` | 调度器时区。                           |
| `CRON_SCHEDULE`                | `0 7 * * *`        | 每天 07:00 运行。                      |
| `RUN_ON_START`                 | `false`            | 容器启动时立即运行。                   |
| `SKIP_RANDOM_SLEEP`            | `false`            | 为 true 时跳过计划运行前的随机延迟。   |
| `MIN_SLEEP_MINUTES`            | `5`（默认）        | 计划运行延迟的最小值。                 |
| `MAX_SLEEP_MINUTES`            | `50`（默认）       | 计划运行延迟的最大值。                 |
| `STUCK_PROCESS_TIMEOUT_HOURS`  | `8`（默认）        | 已有进程的超时时间。                   |
| `CONFIG_REWARDS_MODE`          | `browser`          | Rewards 任务通道：`browser` 或 `api`。 |
| `API_MODE`                     | `true`             | 在调度器之外同时启用 Control API。     |
| `CONFIG_AUTO_SYNC`             | `true`             | 启动时补充缺失的配置默认值。           |

- Docker 在两种 rewards 模式下均以无头模式运行。
- 配置文件位于**宿主机的 `config/config.json`**。
- 首次启动时会根据内置默认值创建该文件。
- 要复用本地配置，请在启动前将其放到 `config/config.json`。
- 保留随附的 `config`、`sessions` 和 `diagnostics` 卷挂载。
- 已保存的计划会覆盖 `CRON_SCHEDULE`；参见 [API 调度](control-api.md#定时调度)。
- 若要手动进行仅 API 的运行，请禁用已保存的计划，设置 `RUN_ON_START=false` 并清空 `CRON_SCHEDULE`。

使用 [Docker API 设置](control-api.md#docker)连接控制面板。

> [compose.yaml](../compose.yaml) 默认 `build: .` 从当前源码构建镜像（`microsoft-rewards-script:${IMAGE_TAG:-china-v5}`）。**不要**换成 `ghcr.io/thenetsky/microsoft-rewards-script:5`：那是上游原版镜像，不包含本分支的国内适配。本分支目前只使用本地构建，不提供预构建镜像。

## 账号与会话

在 `.env` 中为每个账号添加一个编号块：

```dotenv
ACCOUNT_1_EMAIL=user@example.com
# 使用无密码/Authenticator 登录时省略密码。
#ACCOUNT_1_PASSWORD=your-password
ACCOUNT_1_LANG_CODE=en
ACCOUNT_1_GEO_LOCALE=NL

ACCOUNT_2_EMAIL=another@example.com
#ACCOUNT_2_PASSWORD=another-password
```

- 使用 `ACCOUNT_3_*`、`ACCOUNT_4_*` 等继续添加。
- 允许槽位编号不连续。
- 账号按槽位顺序选取；`clusters` 控制并发数。
- 请妥善保管 `.env` 和已保存的会话，不要泄露。

### 账号选项

将 `N` 替换为账号槽位编号。

| 环境变量                             | 默认值  | 用途                                    |
| ------------------------------------ | ------- | --------------------------------------- |
| `ACCOUNT_N_EMAIL`                    | 必填    | Microsoft 账号邮箱。                    |
| `ACCOUNT_N_PASSWORD`                 | 空      | 密码；无密码登录时可省略。              |
| `ACCOUNT_N_TOTP_SECRET`              | 未设置  | 使用 Authenticator 时的 TOTP 密钥。     |
| `ACCOUNT_N_RECOVERY_EMAIL`           | 空      | 用于受支持的验证流程的恢复邮箱。        |
| `ACCOUNT_N_LANG_CODE`                | `en`    | 浏览器语言；示例：`nl`、`en`、`pt-BR`。 |
| `ACCOUNT_N_GEO_LOCALE`               | `auto`  | 账号所在国家/地区；示例：`NL`、`US`。   |
| `ACCOUNT_N_SAVE_FINGERPRINT_DESKTOP` | `true`  | 复用已保存的桌面端浏览器身份。          |
| `ACCOUNT_N_SAVE_FINGERPRINT_MOBILE`  | `true`  | 复用已保存的移动端浏览器身份。          |
| `ACCOUNT_N_PROXY_URL`                | 空      | 浏览器代理 URL。                        |
| `ACCOUNT_N_PROXY_PORT`               | `0`     | 需要时单独指定代理端口。                |
| `ACCOUNT_N_PROXY_USERNAME`           | 空      | HTTP/HTTPS 代理用户名。                 |
| `ACCOUNT_N_PROXY_PASSWORD`           | 空      | HTTP/HTTPS 代理密码。                   |
| `ACCOUNT_N_PROXY_HTTP`               | `false` | 同时代理受支持的 HTTP 请求。            |

- `auto` 会在 Microsoft 配置文件的国家/地区可用后将其缓存。
- 浏览器语言适用于新标签页、弹窗和手动会话；网站的语言设置可能优先生效。
- 查询语言是单独设置的：`useAccountLocale=true` 会根据账号所在国家/地区推导。
- 浏览器为 rewards 运行时提供时区；Docker 调度使用 `TZ`。
- 支持 HTTP、HTTPS 及无需认证的 SOCKS 代理。

### 仅登录而不执行任务

**通过 API：**为所有账号或单个槽位[重新生成会话](control-api.md#重新生成会话)。

**在图形桌面上：**

```bash
npm run manual-login -- user@example.com --platform both --fresh
```

1. 在每个浏览器中完成登录。
2. 等待会话已保存的提示消息。
3. 验证完成后浏览器会自动关闭。

| 选项                 | 行为                                  |
| -------------------- | ------------------------------------- |
| `--platform desktop` | 仅桌面端会话。                        |
| `--platform mobile`  | 仅移动端会话；manual-login 的默认值。 |
| `--platform both`    | 两种会话，逐个进行。                  |
| `--fresh`            | 登录时忽略已保存的 cookie。           |

- 验证失败或取消会保留现有的已保存会话。
- 自动化运行会复用兼容的会话，并在需要时重新登录。
- API 模式的浏览器会在执行 rewards 任务前关闭。
- 后台 API/Docker 任务无法通过 stdin 提示输入邮件验证码；此类交互请使用手动登录。
- 删除会话前请先停止正在运行的任务。

## 配置示例

将列出的值复制到 `config.json` 中对应的字段。在嵌套对象中保留其他设置和同级字段。

对于新建的 `config.json`，代码片段可以作为整个起始文件。缺失的设置使用内置默认值。

### 浏览器模式，顺序会话

```json
{
    "rewardsMode": "browser",
    "headless": false,
    "clusters": 1,
    "searchSettings": {
        "parallelSearching": false,
        "maxSearchOnBingAttempts": 3
    }
}
```

### API 模式，顺序会话

```json
{
    "rewardsMode": "api",
    "headless": true,
    "clusters": 1,
    "searchSettings": {
        "parallelSearching": false,
        "maxSearchOnBingAttempts": 3
    }
}
```

### 仅活动

禁用常规、奖励和 Explore 搜索工作器、Visual Search 以及可选的搜索实验。

```json
{
    "workers": {
        "doDailySet": true,
        "doClaimBonusPoints": true,
        "doMorePromotions": true,
        "doPunchCards": true,
        "doAppPromotions": true,
        "doDailyCheckIn": true,
        "doReadToEarn": true,
        "doDesktopSearch": false,
        "doMobileSearch": false,
        "doBonusSearches": false,
        "doActivateSearchPerk": false,
        "doVisualSearch": false
    },
    "activities": {
        "searchOnBing": false
    },
    "experimental": {
        "edgeBrowsing": false,
        "browserSearchApiReport": false
    }
}
```

### 更长的暂停

可与任意一种 rewards 模式组合使用。

```json
{
    "accountDelay": { "min": "2min", "max": "5min" },
    "taskDelay": { "min": "30sec", "max": "1min" },
    "searchSettings": {
        "searchDelay": { "min": "45sec", "max": "90sec" },
        "readDelay": { "min": "30sec", "max": "1min" }
    }
}
```

## 设置参考

以下默认值来自内置配置。环境变量列可在 `.env` 或 Compose 的 `environment:` 中使用。

- 编辑 `config.json`；更改在**下一次运行**时生效。
- 时长接受诸如 `"30sec"` 的字符串或以毫秒为单位的数字。
- 延迟的 `max` 必须不小于 `min`。
- 缺失/无效的设置会回退并给出警告；格式错误的 JSON 必须修复。

### 通用设置

| 设置                        | 默认值        | 用途                                          | 环境变量覆盖                                            |
| --------------------------- | ------------- | --------------------------------------------- | ------------------------------------------------------- |
| `rewardsMode`               | `"browser"`   | 渲染界面控件或 `"api"` HTTP 任务。            | `CONFIG_REWARDS_MODE`                                   |
| `sessionPath`               | `"sessions"`  | 已保存会话的目录。                            | -                                                       |
| `headless`                  | `false`       | 隐藏浏览器窗口。                              | `CONFIG_HEADLESS`                                       |
| `clusters`                  | `1`           | 并发账号数；正整数。                          | `CONFIG_CLUSTERS`                                       |
| `accountDelay`              | `1min–3min`   | 顺序执行的账号之间的间隔。                    | `CONFIG_ACCOUNT_DELAY_MIN` / `CONFIG_ACCOUNT_DELAY_MAX` |
| `taskDelay`                 | `15sec–30sec` | 单个 rewards 任务之间的间隔。                 | `CONFIG_TASK_DELAY_MIN` / `CONFIG_TASK_DELAY_MAX`       |
| `globalTimeout`             | `"30sec"`     | 浏览器操作和账号数据请求的时间预算。          | `CONFIG_GLOBAL_TIMEOUT`                                 |
| `ensureStreakProtection`    | `true`        | 启用可用的连续记录保护。                      | `CONFIG_ENSURE_STREAK_PROTECTION`                       |
| `autoClaimPunchcardRewards` | `false`       | 自动领取已完成的打卡卡奖励。                  | `CONFIG_AUTO_CLAIM_PUNCHCARD_REWARDS`                   |
| `continueOnBotWarning`      | `false`       | 允许在收到 Microsoft 明确的机器人警告后继续。 | `CONFIG_CONTINUE_ON_BOT_WARNING`                        |
| `skipNonPointTasks`         | `true`        | 跳过未标明积分的活动。                        | `CONFIG_SKIP_NON_POINT_TASKS`                           |
| `searchOnBingLocalQueries`  | `false`       | 使用内置的 Explore on Bing 查询。             | `CONFIG_SEARCH_ON_BING_LOCAL`                           |
| `debugLogs`                 | `false`       | 额外的诊断输出。                              | `CONFIG_DEBUG_LOGS`                                     |
| `errorDiagnostics`          | `false`       | 保存可用的脱敏诊断信息。                      | `CONFIG_ERROR_DIAGNOSTICS`                              |

两种模式下都会通过 API 为每个账号检查一次连续记录保护。如果无法启用或验证（包括已无保护天数的情况），会记录一条警告，其他任务继续执行。

**任务节奏**

- 每日任务集的每一项都有各自的 `taskDelay`。
- 该间隔同样适用于促销、打卡卡步骤和应用任务之间。
- 失败的任务保留间隔；跳过的任务不增加新的间隔。
- 并行的桌面端/移动端工作保持各自的节奏。
- 将两个延迟边界都设为 `0` 可禁用任务间隔。
- 搜索和文章阅读使用下方各自的延迟。

### 工作器

在 `workers` 内设置这些字段。启用的工作器会在账号支持时运行。

| 工作器                 | 默认值  | 活动                         | 环境变量覆盖                         |
| ---------------------- | ------- | ---------------------------- | ------------------------------------ |
| `doDailySet`           | `true`  | 每日任务集条目。             | `CONFIG_WORKER_DAILY_SET`            |
| `doMorePromotions`     | `true`  | 额外促销。                   | `CONFIG_WORKER_MORE_PROMOTIONS`      |
| `doPunchCards`         | `true`  | 打卡卡步骤。                 | `CONFIG_WORKER_PUNCH_CARDS`          |
| `doClaimBonusPoints`   | `true`  | 领取可用的奖励积分。         | `CONFIG_WORKER_CLAIM_BONUS_POINTS`   |
| `doAppPromotions`      | `true`  | 应用平台促销。               | `CONFIG_WORKER_APP_PROMOTIONS`       |
| `doDailyCheckIn`       | `true`  | 每日签到。                   | `CONFIG_WORKER_DAILY_CHECKIN`        |
| `doReadToEarn`         | `true`  | Read to Earn 文章。          | `CONFIG_WORKER_READ_TO_EARN`         |
| `doDesktopSearch`      | `true`  | 桌面端搜索额度。             | `CONFIG_WORKER_DESKTOP_SEARCH`       |
| `doMobileSearch`       | `true`  | 移动端搜索额度。             | `CONFIG_WORKER_MOBILE_SEARCH`        |
| `doBonusSearches`      | `false` | 奖励搜索优惠。               | `CONFIG_WORKER_BONUS_SEARCHES`       |
| `doActivateSearchPerk` | `true`  | 搜索特权激活。               | `CONFIG_WORKER_ACTIVATE_SEARCH_PERK` |
| `doVisualSearch`       | `false` | Visual Search 连续记录活动。 | `CONFIG_WORKER_VISUAL_SEARCH`        |

每日签到在每个账号的 Read to Earn 之前运行一次。重新检查连续记录/促销会跳过已完成的签到（包括重启之后）；完成情况通过刷新后的状态或余额进行验证。
奖励积分仅在已知可领取的总数为正数时才提交领取。浏览器卡片使用 flyout、`/earn` 和 `/dashboard` 作为回退；仍然匹配不明确的控件会保持不动。

在 `activities` 内：

| 设置           | 默认值 | 控制                   | 环境变量覆盖                     |
| -------------- | ------ | ---------------------- | -------------------------------- |
| `urlReward`    | `true` | URL 奖励活动。         | `CONFIG_ACTIVITY_URL_REWARD`     |
| `searchOnBing` | `true` | Explore on Bing 活动。 | `CONFIG_ACTIVITY_SEARCH_ON_BING` |

### 搜索设置

在 `searchSettings` 内设置这些字段。

| 设置                      | 默认值               | 用途                                               | 环境变量覆盖                                                    |
| ------------------------- | -------------------- | -------------------------------------------------- | --------------------------------------------------------------- |
| `parallelSearching`       | `false`              | 让桌面端和移动端工作重叠进行。                     | `CONFIG_SEARCH_PARALLEL`                                        |
| `searchDelay`             | `6min–12min`         | 搜索之间的间隔。                                   | `CONFIG_SEARCH_DELAY_MIN` / `CONFIG_SEARCH_DELAY_MAX`           |
| `readDelay`               | `6min–11min`         | 文章阅读的停顿。                                   | `CONFIG_SEARCH_READ_DELAY_MIN` / `CONFIG_SEARCH_READ_DELAY_MAX` |
| `maxSearchOnBingAttempts` | `3`                  | 每个优惠的 Explore 搜索次数；正整数。              | `CONFIG_SEARCH_ON_BING_MAX_ATTEMPTS`                            |
| `maxBonusSearches`        | `110`                | 奖励搜索上限；`0` 表示禁用，最大 `1000`。          | `CONFIG_SEARCH_MAX_BONUS_SEARCHES`                              |
| `runOnZeroPoints`         | `false`              | 在没有剩余搜索积分时允许有限次数的搜索。           | `CONFIG_SEARCH_RUN_ON_ZERO_POINTS`                              |
| `clusterSearch`           | `true`               | 为每个主题添加相关的 Bing 建议。                   | `CONFIG_SEARCH_CLUSTER`                                         |
| `useAccountLocale`        | `true`               | 优先使用根据账号所在国家/地区推导的查询语言/国家。 | `CONFIG_SEARCH_USE_ACCOUNT_LOCALE`                              |
| `queryEngines`            | `["china", "local"]` | 主题来源；至少一个。                               | `CONFIG_SEARCH_QUERY_ENGINES`                                   |
| `scrollRandomResults`     | `true`               | 浏览器模式下可选的结果页滚动。                     | `CONFIG_SEARCH_SCROLL_RANDOM`                                   |
| `clickRandomResults`      | `true`               | 浏览器模式下可选的结果访问。                       | `CONFIG_SEARCH_CLICK_RANDOM`                                    |
| `searchResultVisitTime`   | `"20sec"`            | 可选的结果访问所停留的时间。                       | `CONFIG_SEARCH_VISIT_TIME`                                      |

**搜索行为**

- Explore 的预算在 flyout、earn 和移动端轮次之间共享；失败也计入。
- 预算会在下一次账号运行时重置。
- 常规/奖励的浏览器提交对每个查询最多允许五次尝试。
- 浏览器积分检查每**四次搜索**执行一次，最后再做一次检查。
- 崩溃的 Bing 标签页会在同一会话中被替换。
- 崩溃的可选结果访问会关闭其弹窗并产生一条警告。
- 浏览器点击使用 Ghostclick；滚动使用共享的鼠标滚轮例程。
- 同意消息会在操作控件之前处理；被阻止的同意会使任务保持未完成状态。

### Humanize（v5-cn，默认关闭）

`humanize.enabled=false` 时以下设置不生效。除 `quietHours` 只能写在 JSON 中外，其余字段均可用 `.env` / Compose 环境变量覆盖。

| 字段                              | 默认值                        | 说明                                                                    | 环境变量                                           |
| --------------------------------- | ----------------------------- | ----------------------------------------------------------------------- | -------------------------------------------------- |
| `enabled`                         | `false`                       | 总开关。                                                                | `CONFIG_HUMANIZE_ENABLED`                          |
| `quietHours`                      | 工作日 `12:00–14:30` 一条示例 | 运行中进入或启动时位于静默时段会挂起等待。                              | 仅 JSON                                            |
| `searchTargetRatio.min` / `.max`  | `0.85`–`1`                    | 每轮搜索目标完成比例随机区间。                                          | `CONFIG_HUMANIZE_SEARCH_TARGET_RATIO_MIN` / `_MAX` |
| `readToEarnArticles.min` / `.max` | `7`–`10`                      | 每轮 Read to Earn 尝试篇数随机区间（整数）；浏览器与 API 回退共用预算。 | `CONFIG_HUMANIZE_READ_TO_EARN_MIN` / `_MAX`        |
| `skipWhenCompletedToday`          | `false`                       | 当天已成功跑完后跳过该账户。                                            | `CONFIG_HUMANIZE_SKIP_WHEN_COMPLETED`              |

- `quietHours` 的 `days` 只支持小写英文全名，`start` / `end` 使用 `HH:MM` 本地时间；`start > end` 表示跨午夜。
- 关闭 Humanize 时 Read to Earn 沿用 V5 默认的每轮最多 20 次；开启后随机区间内的尝试预算同时覆盖浏览器尝试和随后的 API 回退。
- `logs/humanize-state.json` 记录当天已成功的账号；由主进程在运行收尾时写入。

### 查询来源

| 值                                    | 主题                                                |
| ------------------------------------- | --------------------------------------------------- |
| `google`                              | Google 热门趋势主题。                               |
| `local`                               | 内置的[本地查询](../src/data/search-queries.json)。 |
| `wikipedia`                           | Wikipedia 主题来源。                                |
| `wikirandom`                          | 随机 Wikipedia 主题。                               |
| `hackernews`                          | Hacker News 主题。                                  |
| `reddit`                              | Reddit 主题。                                       |
| `rss`                                 | 各地区的 Google 订阅源和已配置的 RSS 订阅源。       |
| `rss.googleTrends` / `rss.googleNews` | 各地区的 Google 趋势/新闻。                         |
| `rss.bbc`                             | 所有已配置的 BBC 订阅源。                           |
| `rss.bbc.technology`                  | 单个指定的订阅源。                                  |

RSS 选择器遵循 `rss`、`rss.<site>` 或 `rss.<site>.<feed>`；参见[订阅源列表](../src/constants/rssFeeds.ts)。

- `useAccountLocale=false` 使用英语/美国的查询偏好。
- 来源可能返回其他语言，或语言元数据未知。
- 普通搜索日志会显示所选查询的语言和来源。
- 调试日志会额外显示父主题和来源 URL。

```text
[SEARCH-BING] Searching | search=1 | query="alexander zverev" | language=nl | source=rss.googleTrends | progressCheckEvery=4
```

### 实验与代理

在 `experimental` 内设置实验字段；全部默认为 `false`。

| 设置                     | 行为                                                                            | 环境变量覆盖                                    |
| ------------------------ | ------------------------------------------------------------------------------- | ----------------------------------------------- |
| `blockMedia`             | 拦截浏览器的图片/视频/音频请求。                                                | `CONFIG_EXPERIMENTAL_BLOCK_MEDIA`               |
| `edgeBrowsing`           | 在任一 rewards 模式下运行后台 Edge API 工作器。                                 | `CONFIG_EXPERIMENTAL_EDGE_BROWSING`             |
| `browserSearchApiReport` | 检查当天的 Bing Search 连续记录；若未确认完成，则发送一次桌面端 API 搜索/报告。 | `CONFIG_EXPERIMENTAL_BROWSER_SEARCH_API_REPORT` |

- 报告在桌面端搜索阶段之后运行，包括额度已满或桌面端搜索工作器已禁用的情况。
- 重新检查 Bing Search 连续记录会跳过当天已完成的连续记录（包括重启之后）。
  否则最多只发送一次请求。验证不会重新提交。
- 被取消/推迟的账号会停止，不再执行更多工作。
- API rewards 模式会忽略此实验。

在 `proxy` 内：

| 设置                      | 默认值  | 用途                                   | 环境变量覆盖                             |
| ------------------------- | ------- | -------------------------------------- | ---------------------------------------- |
| `queryEngine`             | `true`  | 将账号代理应用于受支持的主题来源请求。 | `CONFIG_PROXY_QUERY_ENGINE`              |
| `ignoreCertificateErrors` | `false` | 为特意配置的拦截代理禁用 TLS 验证。    | `CONFIG_PROXY_IGNORE_CERTIFICATE_ERRORS` |

### 日志与通知

已完成的 Bing Search、Daily Set、Edge Browsing、Bing App 和 Visual Search 连续记录会产生绿色的完成日志。
当 Rewards 提供周期计数时，消息中会包含 `streak=4/7`（已完成天数 / 总天数）。
同一完成记录不会在每次快照轮询时重复；日志会在每次账号运行时重置。
浏览器模式会在关闭其活动浏览器前刷新连续记录。不可用或未完成的连续记录不会被记录为已完成。

| 结果          | 含义                             |
| ------------- | -------------------------------- |
| `confirmed`   | 已验证完成；入账金额可能仍未知。 |
| `unconfirmed` | 预期的工作无法被确认。           |
| `failed`      | 操作失败。                       |
| `skipped`     | 已完成、不可用、已禁用或不适用。 |

- 绿色日志表示已确认的完成或已验证的入账。
- Read to Earn 会显示每次已验证的入账；待处理的检查仅为提示信息。
- 缺少积分证据时显示 `unknown`，而不是猜测的奖励金额。
- API 会区分未完成的工作与不可用/不适用的活动。
- 由 rewards、结果访问和 MSN 阅读打开的弹窗会按点击逐个清理。
- 诊断信息保存在 `diagnostics/` 下；分享前请先检查。
- 日志同时写入 `logs/YYYY-MM-DD.log`（主进程）或 `logs/YYYY-MM-DD.worker-<pid>.log`（cluster 工作进程），保留 90 天；文件内容为显示译文，调试日志仍需 `debugLogs=true` 或 `-dev`。
- Docker Compose 已挂载 `./logs/`，包括日志文件和 `humanize-state.json`。

**日志过滤**

使用 `consoleLogFilter` 控制台输出，使用 `webhook.webhookLogFilter` 控制通知。

| 字段            | 取值或示例                                           |
| --------------- | ---------------------------------------------------- |
| `enabled`       | 默认为 `false`；`true` 表示启用过滤器。              |
| `mode`          | `"whitelist"` 保留匹配项；`"blacklist"` 移除匹配项。 |
| `levels`        | `["info", "warn", "error"]`；也支持 `"debug"`。      |
| `keywords`      | `["Finished account"]`                               |
| `regexPatterns` | `["SEARCH-.*"]`                                      |

级别、关键字或正则规则中任意一项匹配即算作匹配。调试控制台输出仍需要 `debugLogs=true` 或 `-dev`。

- 控制台过滤器覆盖：`CONFIG_LOG_FILTER_ENABLED`、`CONFIG_LOG_FILTER_MODE`、`CONFIG_LOG_FILTER_LEVELS`、`CONFIG_LOG_FILTER_KEYWORDS`。
- Webhook 过滤器覆盖：`CONFIG_WEBHOOK_LOG_FILTER_ENABLED`、`CONFIG_WEBHOOK_LOG_FILTER_MODE`、`CONFIG_WEBHOOK_LOG_FILTER_LEVELS`、`CONFIG_WEBHOOK_LOG_FILTER_KEYWORDS`。
- 请将 `regexPatterns` 保留在 JSON 中。

**通知服务**

在 `webhook` 下设置各个服务。

环境变量名使用 `CONFIG_DISCORD_*`、`CONFIG_TELEGRAM_*`、`CONFIG_NTFY_*`、`CONFIG_PUSHPLUS_*` 或 `CONFIG_SERVERCHAN_*`；参见下方示例。

| 服务         | 启用与配置                      | 可选字段                                      |
| ------------ | ------------------------------- | --------------------------------------------- |
| `discord`    | `enabled`、`url`                | -                                             |
| `telegram`   | `enabled`、`botToken`、`chatId` | -                                             |
| `ntfy`       | `enabled`、`url`                | `topic`、`token`、`title`、`tags`、`priority` |
| `pushplus`   | `enabled`、`token`              | `title`、`template`、`channel`                |
| `serverchan` | `enabled`、`sendKey`            | `title`                                       |

- 所有服务默认禁用。
- ntfy 默认值：标题 `Microsoft-Rewards-Script`，标签 `["bot", "notify"]`，优先级 `3`（范围 `1–5`）。
- 技术性调试输出不会发送到通知 webhook。
- Discord / Telegram / ntfy 接收逐条日志，并受 `webhook.webhookLogFilter` 控制。
- PushPlus / ServerChan **只接收每轮结束时的运行汇总**（正常结束、部分失败或被取消收尾时各最多一条），不接收逐条日志，也不受 `webhook.webhookLogFilter` 影响。汇总由主进程唯一生成，包含状态、处理账户数、积分与耗时、未完成账号及原因。

Discord 设置示例：

```json
{
    "webhook": {
        "discord": {
            "enabled": true,
            "url": "https://discord.com/api/webhooks/WEBHOOK_ID/WEBHOOK_TOKEN"
        }
    }
}
```

等效的 Discord 环境变量设置：

```dotenv
CONFIG_DISCORD_ENABLED=true
CONFIG_DISCORD_URL=https://discord.com/api/webhooks/WEBHOOK_ID/WEBHOOK_TOKEN
```

其他通知示例：

```dotenv
CONFIG_TELEGRAM_ENABLED=true
CONFIG_TELEGRAM_BOTTOKEN=your-bot-token
CONFIG_TELEGRAM_CHATID=your-chat-id

CONFIG_NTFY_ENABLED=true
CONFIG_NTFY_URL=https://ntfy.sh
CONFIG_NTFY_TOPIC=your-topic
```

### 环境变量覆盖

`.env` 或进程环境中的 `CONFIG_*` 值会覆盖 JSON 设置。

```dotenv
CONFIG_REWARDS_MODE=browser
CONFIG_GLOBAL_TIMEOUT=60sec
CONFIG_TASK_DELAY_MIN=15sec
CONFIG_TASK_DELAY_MAX=30sec
CONFIG_SEARCH_ON_BING_MAX_ATTEMPTS=3
CONFIG_SEARCH_PARALLEL=false
CONFIG_SEARCH_QUERY_ENGINES=google,local,wikipedia,rss.googleNews
```

- 数组使用逗号分隔的值。
- 对于自动化运行，`FORCE_HEADLESS=true` 会强制使用隐藏的浏览器。
- 请将正则过滤器放在 JSON 中。
- Compose 的 `environment:` 值优先于 `env_file` 值。
- 更改账号/环境变量后请重启 API；环境变量更改后请重新创建 Docker 容器。
- API 的配置写入无法覆盖处于活动状态的 `CONFIG_*` 值。

列出所有受支持的覆盖项：

```bash
node dist/config/ConfigEnvOverrides.js list
node dist/config/ConfigEnvOverrides.js list --format env
```

## 命令

| 命令                                                          | 用途                                          |
| ------------------------------------------------------------- | --------------------------------------------- |
| `npm start`                                                   | 运行一次编译后的机器人。                      |
| `npm run ts-start`                                            | 直接从 TypeScript 运行。                      |
| `npm run dev`                                                 | 以调试日志运行 TypeScript。                   |
| `npm run api`                                                 | 启动 Control API。                            |
| `npm run dev:api`                                             | 构建并启动 API。                              |
| `npm run manual-login -- user@example.com --platform both`    | 创建会话而不执行任务。                        |
| `npm run open-session -- user@example.com --platform desktop` | 查看已保存的会话。                            |
| `npm run clear-sessions -- list`                              | 列出已保存的会话。                            |
| `npm run clear-sessions -- email user@example.com`            | 删除一个账号的会话。                          |
| `npm run clear-sessions -- all`                               | 删除所有已保存的会话。                        |
| `npm run clear-diagnostics`                                   | 删除已捕获的诊断信息。                        |
| `npm run kill-chrome-win`                                     | Windows：关闭内置 Chromium 可执行文件的实例。 |
| `npm run install:browser`                                     | 安装匹配的 Chromium。                         |
| `npm run build`                                               | 编译并复制运行时资源。                        |
| `npm run pre-build`                                           | 安装锁文件中的依赖和匹配的 Chromium。         |
| `npm run create-docker`                                       | 构建 Docker 镜像。                            |
| `npm run check`                                               | 构建、API 类型检查、lint 和格式化。           |
| `npm run check:api`                                           | 对 API 的 JavaScript 进行类型检查。           |
| `npm run lint` / `npm run lint:fix`                           | 检查/修复代码风格。                           |
| `npm run format:check` / `npm run format`                     | 检查/应用格式化。                             |

## 更新与故障排查

1. 保留 `.env`、`config.json`、`config/` 和 `sessions/`。
2. 替换源码文件。
3. 重新安装并构建：

```bash
npm ci
npm run install:browser
npm run build
node dist/config/ConfigSync.js sync --patch
```

4. 重启机器人/API。对于 Docker，运行 `docker compose up -d --build`。

配置同步使用内置默认值，并在修补已有配置时先进行备份。

| 问题                       | 下一步                                                |
| -------------------------- | ----------------------------------------------------- |
| 找不到 Chromium 可执行文件 | 运行 `npm run install:browser`。                      |
| 登录需要交互               | 使用 `manual-login` 创建会话。                        |
| 已保存的登录已失效         | 删除该账号的会话，然后重新登录。                      |
| 任务不可用                 | 查看其类别/原因；不可用的跳过仅为提示信息。           |
| 任务始终未完成             | 检查其原因和日志；仅请求成功并不能确认任务已完成。    |
| 页面/请求超时              | 增大 `globalTimeout`；如有需要可启用调试日志。        |
| 渲染器反复崩溃             | 检查宿主机内存和容器限制；搜索标签页恢复是自动的。    |
| API/控制面板无法连接       | 检查 [API 指南](control-api.md)中的主机、端口和令牌。 |
