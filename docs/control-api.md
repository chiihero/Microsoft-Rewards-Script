# 控制 API

[概述](../README.md) · [安装与设置](usage.md)

控制 API 一次管理一个奖励运行或会话生成任务。仪表盘通过 HTTP 连接；前端是一个独立项目。

## 目录

- [启动](#启动-api)：本地服务器或 [Docker](#docker)。
- [认证与选项](#认证与服务器选项)。
- [请求示例](#请求示例)和[全部端点](#端点)。
- [运行控制](#运行控制)和[登录会话生成](#重新生成会话)。
- [配置](#配置)与[定时调度](#定时调度)。
- [仪表盘数据](#仪表盘数据)、[实时事件](#实时事件)和[错误](#错误与限制)。

> [!NOTE]
> `rewardsMode=api` 决定奖励任务的运行方式。控制 API 是一个独立的服务器，在两种奖励模式下均可工作。

## 启动 API

先完成[本地安装](usage.md#快速安装)，然后生成一个令牌：

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

将令牌添加到 `.env`：

```dotenv
API_TOKEN=replace-with-generated-token
API_HOST=127.0.0.1
API_PORT=3010
```

启动服务器：

```bash
npm run api
```

- 本地 API 启动后会等待请求；它不会启动任何奖励运行或调度器。
- `rewardsMode` 仍然决定使用 `browser` 还是 `api` 任务。
- Nix：`bash scripts/nix/run.sh api`。
- 重新构建并启动：`npm run dev:api`。
- CLI 选项：`--host`、`--port`、`--token`；参见 `npm run api -- --help`。

### Docker

编辑 `compose.yaml` 中已有的服务；保留其卷和 `env_file`。

```yaml
environment:
    API_MODE: 'true'
    API_TOKEN: '${API_TOKEN}'
    RUN_ON_START: 'false'
    CRON_SCHEDULE: ''
    # 仅启用你需要的写入能力：
    # API_ALLOW_CONFIG_WRITE: 'true'
    # API_ALLOW_SCHEDULE_WRITE: 'true'
ports:
    - '127.0.0.1:3010:3010'
```

```bash
docker compose up -d --build
```

- 宿主机上的仪表盘地址：`http://127.0.0.1:3010`。
- 同一 Compose 网络内的仪表盘后端地址：`http://microsoft-rewards-script:3010`。
- 在仪表盘中配置相同的令牌。
- Docker 在容器内监听 `0.0.0.0`；上面的端口映射只暴露宿主机回环地址。
- 保持 Compose 的 `stop_grace_period` 大于配置的 API 停止超时。
- `API_MODE` 不会禁用定时调度。若只希望手动运行，请禁用已保存的调度计划。

## 认证与服务器选项

发送以下任一请求头：

```text
Authorization: Bearer YOUR_TOKEN
X-API-Key: YOUR_TOKEN
```

- 配置令牌后，所有应用端点都受保护。
- 绑定到远程/非回环地址时必须提供令牌。
- 未配置令牌时，只接受受信任的回环主机和配置的本地来源。
- CORS 预检 `OPTIONS` 不需要令牌。
- 浏览器 EventSource 可以只在 `/events` 上使用 `?token=`。
- 跨机器访问请使用受信任的 HTTPS 反向代理。

在 `.env` 或 Compose 中设置服务器选项，然后重启/重新创建服务器。

| 变量                       | 默认值                                         | 用途                                    |
| -------------------------- | ---------------------------------------------- | --------------------------------------- |
| `API_HOST`                 | 本地 `127.0.0.1`；Docker `0.0.0.0`             | 监听地址。                              |
| `API_PORT`                 | `3010`                                         | 监听端口，`1–65535`。                   |
| `API_TOKEN`                | 未设置                                         | 共享令牌。                              |
| `API_CORS_ORIGIN`          | 有令牌时为 `*`；否则为 `http://localhost:3000` | 允许的浏览器来源。                      |
| `API_LOG_BUFFER`           | `2000`                                         | 保留的日志条目数。                      |
| `API_RUN_HISTORY`          | `20`                                           | 保留的已完成运行摘要数。                |
| `API_STOP_TIMEOUT_MS`      | `15000`                                        | 强制退出前的优雅停止时限。              |
| `API_DIAGNOSTICS_DIR`      | 项目的 `diagnostics/`                          | 诊断目录。                              |
| `API_ALLOW_CONFIG_WRITE`   | `false`                                        | 配置写入与默认值同步。                  |
| `API_ALLOW_SCHEDULE_WRITE` | `false`                                        | 调度写入；需要 Docker cron。            |
| `API_ALLOW_CONFIG_REVEAL`  | `false`                                        | 读取未脱敏配置；还需要令牌。            |
| `API_ALLOW_ENV_OVERRIDES`  | `false`                                        | 受支持的单任务环境变量覆盖。            |
| `API_RUN_COMMAND`          | 未设置                                         | 高级：自定义奖励可执行文件。            |
| `API_RUN_ARGS`             | 未设置                                         | 高级：JSON 数组或以空格分隔的奖励参数。 |

- 正常启动使用已编译的机器人；自定义启动设置只影响奖励运行。
- 环境变量中的 host/token 值优先于对应的 CLI 选项。
- 显式指定的 CLI `--port` 优先于 `API_PORT`。

## 请求示例

Bash、Git Bash 或 WSL：

```bash
API_URL='http://127.0.0.1:3010'
API_TOKEN='replace-with-your-api-token'

curl "$API_URL/health" -H "Authorization: Bearer $API_TOKEN"
curl "$API_URL/accounts" -H "Authorization: Bearer $API_TOKEN"
curl "$API_URL/status" -H "Authorization: Bearer $API_TOKEN"
```

PowerShell：

```powershell
$api = 'http://127.0.0.1:3010'
$headers = @{ Authorization = 'Bearer replace-with-your-api-token' }
Invoke-RestMethod "$api/health" -Headers $headers
Invoke-RestMethod "$api/start" -Method Post -Headers $headers -ContentType 'application/json' -Body '{}'
```

运行控制和重新生成请求返回 **202 Accepted**。

- 通过 status/events 检查是否完成。
- 响应丢失后，在重复 start、restart 或 regenerate 之前先检查 `/status`。
- 将未知/省略的响应字段视为未知；对新增字段保持兼容。

## 端点

`GET /` 列出全部 **28 种方法/路径组合**。除特别说明外，JSON 读取返回 200；`/events` 以 SSE 流式传输，诊断下载返回文件。

### 监控

| 方法 | 路径          | 返回内容                                                      |
| ---- | ------------- | ------------------------------------------------------------- |
| GET  | `/`           | 版本、认证要求以及端点列表。                                  |
| GET  | `/health`     | 健康状态、进程状态和运行时长。                                |
| GET  | `/status`     | 进程状态、活动/已结束的运行以及 `lastExit`。                  |
| GET  | `/plan`       | 生效的执行计划和配置警告。                                    |
| GET  | `/points`     | 余额、已验证/未知的收益以及账户详情。                         |
| GET  | `/logs`       | 保留的日志和游标元数据。                                      |
| GET  | `/errors`     | 错误，以及默认包含的警告。                                    |
| GET  | `/history`    | 已持久化的已完成运行摘要。                                    |
| GET  | `/accounts`   | 账户槽位、元数据和保留的统计信息。                            |
| GET  | `/events`     | 实时 SSE 状态、日志和退出事件。                               |
| POST | `/docker-log` | 内部 Docker 包装器日志接收；返回 202 `{ "accepted": true }`。 |

| 读取选项                           | 默认值 / 行为                                      |
| ---------------------------------- | -------------------------------------------------- |
| `/logs?limit=200`                  | 最新的条目。                                       |
| `/logs?afterId=123&limit=200`      | 该日志 ID 之后的首批匹配条目。                     |
| `/logs?level=info`                 | 最低严重级别：`debug`、`info`、`warn` 或 `error`。 |
| `/errors?limit=100&warnings=false` | 排除警告。                                         |
| `/history?limit=10`                | 最多到保留的历史上限。                             |
| `/events?replay=100`               | 实时更新之前的近期日志回放。                       |

日志分页时，从**最后返回的日志 ID**继续。`latestLogId` 标识整个缓冲区中最新的条目。

### 运行端点

| 方法 | 路径        | 操作                 |
| ---- | ----------- | -------------------- |
| POST | `/start`    | 启动一次奖励运行。   |
| POST | `/stop`     | 停止活动任务。       |
| POST | `/restart`  | 停止并替换活动运行。 |
| POST | `/shutdown` | 停止任务并关闭 API。 |

### 设置

| 方法  | 路径           | 操作                                          |
| ----- | -------------- | --------------------------------------------- |
| GET   | `/config`      | 脱敏后的配置、修订版本和 ETag。               |
| GET   | `/config/diff` | 缺失的内置默认值。                            |
| POST  | `/config/sync` | 补充缺失的默认值；需要配置写入标志。          |
| PUT   | `/config`      | 替换配置，然后校验/填充默认值；需要写入标志。 |
| PATCH | `/config`      | 合并配置字段；需要写入标志。                  |
| GET   | `/schedule`    | 调度计划、后端和写入能力。                    |
| PUT   | `/schedule`    | 更新提供的调度字段；需要调度写入标志。        |
| PATCH | `/schedule`    | 更新提供的调度字段；需要调度写入标志。        |

### 会话与诊断

| 方法   | 路径                       | 操作                                    |
| ------ | -------------------------- | --------------------------------------- |
| GET    | `/sessions`                | 会话元数据，不包含 cookie/令牌。        |
| POST   | `/sessions/regenerate`     | 仅登录任务；不执行奖励任务。            |
| DELETE | `/sessions/:email`         | 删除该账户的桌面/移动会话；仅限空闲时。 |
| GET    | `/diagnostics`             | 可用的诊断捕获。                        |
| GET    | `/diagnostics/:name/:file` | 下载一个可用的诊断文件。                |

诊断文件名：`screenshot.png`、`error.txt`、`metadata.json`、`dump.html`。

### 响应字段

| 读取           | 顶层字段                                                                                                                                                                                                                           |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/`            | `name`、`version`、`message`、`authRequired`、`stateless`、`endpoints`。                                                                                                                                                           |
| `/health`      | `ok`、`name`、`version`、`state`、`uptimeSec`、`authRequired`。                                                                                                                                                                    |
| `/status`      | `name`、`version`、`state`、`shuttingDown`、`runId`、`pid`、`startedAt`、`operation`、`command`、`lastExit`、`logCount`、`logBufferSize`、`latestLogId`、`run`。                                                                   |
| `/points`      | `state`、`operation`、`runId`、`running`、`live`、`startedAt`、`currentAccount`、`balance`、`collected`、`pointsKnown`、`completion`、`updatedAt`、`finished`、`totals`、`accountsTotal`、`accountsSeen`、`accounts`、`lastExit`。 |
| `/history`     | `runs`、`count`、`inMemoryOnly: false`。最近的运行排在前面。                                                                                                                                                                       |
| `/accounts`    | `accounts`、`count`。每个已配置的账户槽位一行。                                                                                                                                                                                    |
| `/logs`        | `logs`、`latestLogId`、`count`。                                                                                                                                                                                                   |
| `/errors`      | `errors`、`accountErrors`、`count`；`accountErrors` 行包含 `email` 和 `error`。                                                                                                                                                    |
| `/sessions`    | `databaseExists`、`sessions`、`count`（平台行数）、`accounts`（去重后的账户数）。                                                                                                                                                  |
| `/diagnostics` | `dir`、`count`、`entries`。                                                                                                                                                                                                        |

- 日志行包含 `id`、`ts`、`receivedAt`、`level`、`color`、`user`、`platform`、`title`、
  `message`、`source`、`parsed` 和 `raw`。结构化行可能额外包含 `version`、`runId`、
  `consoleAllowed` 和 `data`。未解析的字段可能为 null；日志 ID 会随 API 重启而重新开始。
- 会话行包含 `email`、`platform`、`updatedAt`、`hasStorageState`、`hasFingerprint`
  和 `cookieCount`。平台为 `desktop` 或 `mobile`；无法读取的 cookie 数量为 null。
- 诊断行包含 `name`、`createdAt`、`hasScreenshot`、`hasHtml`、`hasError` 和 `error`
  （最多 2,000 个字符）。下载返回文件字节。
- `/plan` 返回 `version`、`mode`、`enabledWorkers`、`appApiWorkers`、`unsupportedWorkers`、
  `browserRequirements`、`desktopProfile`、`pointClaims`、`edgeBrowsing`、`browserSearchApiReport`、
  `browserTaskOrder`、`globalTimeout`、`ignoredSettings`、`desktopSession`、`mobileSession`、
  `searchQuota`、`queryLocale`、`queryEngines`、`changesApply` 和 `configWarnings`。
  `browserRequirements` 包含 `desktop` 和 `mobile` 原因数组。计划读取的是生效的
  配置；经认证的配额会在运行期间到达。
- `/docker-log` 只接受受支持的、单行的 Docker 包装器日志，格式为 `{ "line": "..." }`。
  需要正常认证。它只记录一条日志，不会启动运行。

## 运行控制

发送一个 JSON 对象。空请求体为 `{}`；未知的运行控制字段返回 400。

| 字段                     | 允许用于                   | 含义                                                     |
| ------------------------ | -------------------------- | -------------------------------------------------------- |
| `accountIndex`           | Start、restart、regenerate | 单个已配置的槽位；正整数 JSON 整数。                     |
| `excludedAccountIndexes` | Start、restart、regenerate | 跳过已配置的槽位；至少必须保留一个账户。                 |
| `args`                   | Start、restart             | `[]` 或 `["-dev"]`；其他标志会被拒绝。                   |
| `env`                    | Start、restart、regenerate | 受支持的 `CONFIG_*` / `ACCOUNT_N_*` 覆盖；需要覆盖标志。 |
| `force`                  | Stop、restart、shutdown    | 布尔值；默认 `false`。                                   |
| `runId`                  | Stop                       | 只停止该任务；若活动运行已变更则拒绝。                   |

- 槽位编号即 `ACCOUNT_N_*` 的编号，包括中间的空缺。
- 在一个请求中只能使用 `accountIndex` 或 `excludedAccountIndexes` 之一。
- 覆盖值接受字符串、数字或布尔值；null 会被忽略。
- 任意的进程环境变量键会被拒绝。
- Restart 在停止当前运行之前先校验替换选项。

| 成功的请求      | 响应字段                                                                                                                                  |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Start / restart | `started: true` / `restarted: true`、`selectedAccount`、`excludedAccounts`、`runId`、`pid`、`startedAt`、`operation`、`command`、`args`。 |
| Stop            | `stopping: true`、`force`；完成是异步的。                                                                                                 |
| Shutdown        | `shuttingDown: true`、`stoppingBot`；API 在停止任务后关闭。                                                                               |
| Regenerate      | `regenerating: true`、`platform`、`fresh`、`accounts`、`selectedAccount`、`excludedAccounts`，以及 start 返回的任务字段。                 |

选中/排除的账户行使用 `{ "index": 2, "email": "user@example.com" }` 格式。
未选中单个槽位时 `selectedAccount` 为 null。

**启动全部账户：**

```bash
curl "$API_URL/start" -X POST \
  -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' -d '{}'
```

其他启动请求体：

```json
{ "accountIndex": 2 }
```

```json
{ "excludedAccountIndexes": [2, 4], "args": ["-dev"] }
```

**停止由 start 响应标识的任务：**

```bash
curl "$API_URL/stop" -X POST \
  -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"runId":"RUN_ID_FROM_START","force":false}'
```

- 空闲时停止：409 `NOT_RUNNING`。
- 不同的活动任务：409 `RUN_CHANGED`。
- 在活动任务期间启动：409 `ALREADY_RUNNING`。
- Restart 没有 `runId` 防护；它会替换当前的活动运行。

## 重新生成会话

预先登录，而不执行搜索、领取积分或启动奖励工作进程。

```bash
curl "$API_URL/sessions/regenerate" -X POST \
  -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' -d '{}'
```

| 字段                     | 默认值   | 选项                                              |
| ------------------------ | -------- | ------------------------------------------------- |
| `accountIndex`           | 全部账户 | 单个已配置的槽位。                                |
| `excludedAccountIndexes` | `[]`     | 跳过已配置的槽位；与 `accountIndex` 互斥。        |
| `platform`               | `"both"` | `"desktop"`、`"mobile"`、`"both"`。               |
| `fresh`                  | `true`   | 忽略已保存的 cookie；`false` 允许复用兼容的会话。 |
| `env`                    | 省略     | 受支持的覆盖；需要覆盖标志。                      |

单个账户的移动会话：

```json
{ "accountIndex": 2, "platform": "mobile", "fresh": true }
```

1. 账户依次运行，先桌面后移动。
2. 通过 `/logs` 或 `/events` 跟进 Authenticator 审批/数字匹配。
3. 已验证的会话会被保存；每个浏览器随后关闭。
4. 任务退出；通过 `/status` 或 `exit` 查看其结果。

- 全新登录不需要单独删除。
- 失败/取消的登录会保留已保存的现有会话。
- 浏览器可见性取决于 `headless` 和宿主环境。
- 无头/后台任务无法接受通过 stdin 输入的邮箱验证码；需要时请使用[手动登录](usage.md#仅登录而不执行任务)。
- 失败的会话会逐个报告；其余会话继续。
- 常规的聚类和账户/任务延迟不适用于此仅登录任务。
- 奖励任务和重新生成任务不能重叠。

**进度：** `/status.run.sessionGeneration.steps` 列出每个账户/平台的状态、时间戳和错误。状态包括：`pending`、`running`、`completed`、`failed`、`cancelled`。

`sessionGeneration` 还包含 `fresh`、`platforms` 和选中的 `accounts`。每个步骤包含
`email`、`platform`、`status`、`startedAt`、`endedAt` 和 `error`。历史会保留同样的进度。

**取消：** 带重新生成 `runId` 的 `POST /stop`；已保存的会话会保留。

**删除：** 空闲时的 `DELETE /sessions/user%40example.com`。没有全部删除的端点；不存在时返回 404 `SESSION_NOT_FOUND`。

删除成功返回 `deleted: true`、`found: true`、`removed`（会话行）、`email`
和 `platforms`。

## 配置

启用 `API_ALLOW_CONFIG_WRITE=true` 以写入设置。

1. 读取 `GET /config`。
2. 复制返回的 ETag，包括其引号。
3. 使用 `If-Match` 对配置对象执行 PATCH。
4. 检查返回的 `warnings`；更改在下一次运行时生效。

```bash
curl -i "$API_URL/config" -H "Authorization: Bearer $API_TOKEN"

curl "$API_URL/config" -X PATCH \
  -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'If-Match: "REVISION_HASH_FROM_GET"' \
  -d '{"taskDelay":{"min":"30sec","max":"1min"}}'
```

| 行为         | 详情                                                  |
| ------------ | ----------------------------------------------------- |
| PATCH        | 将提供的字段合并到已保存的设置中。                    |
| PUT          | 在校验/填充默认值之前替换设置。                       |
| 密钥         | `***REDACTED***` 保留现有值；空字符串清除字符串设置。 |
| 显示明文     | `?reveal=1` 仅在具备显示标志和令牌时有效。            |
| ETag 过期    | 412；重新加载后再保存。                               |
| 并发校验变更 | 409；重新加载并重试。                                 |
| 校验警告     | 无效字段可能回退；未知字段可能被移除。                |
| 环境变量覆盖 | 处于活动状态的 `CONFIG_*` 值仍然优先。                |

**补充缺失的默认值：** 发送带 `{}` 和可选 `If-Match` 的 `POST /config/sync`。现有值会保留；不会读取示例配置。

| 请求                  | 响应字段                                                                                              |
| --------------------- | ----------------------------------------------------------------------------------------------------- |
| GET `/config`         | `path`、`redacted`、`config`、`revision`；ETag 头与 `revision` 一致。                                 |
| GET `/config/diff`    | `addedKeys`、`upToDate`。                                                                             |
| PUT / PATCH `/config` | `ok`、`path`、`via`、`appliesOnNextRun: true`、`warnings`、脱敏后的 `config`、`revision`；新的 ETag。 |
| POST `/config/sync`   | `addedKeys`、`patched`、`revision`、`appliesOnNextRun: true`；新的 ETag。                             |

`If-Match` 是可选的；提供返回的 ETag 可防止过期写入。同步返回
变更的键列表，不包含配置对象。配置载荷字段在[设置参考](usage.md#设置参考)中有文档说明。

## 定时调度

调度写入需要 **Docker cron** 和 `API_ALLOW_SCHEDULE_WRITE=true`。

```bash
curl "$API_URL/schedule" -X PATCH \
  -H "Authorization: Bearer $API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"enabled":true,"cron":"0 7 * * *","skipIfRunning":true,"excludedAccountIndexes":[]}'
```

| 字段                     | 含义                                            |
| ------------------------ | ----------------------------------------------- |
| `enabled`                | 布尔值；使用 `false` 禁用。                     |
| `cron`                   | 五段表达式；启用时必填。                        |
| `skipIfRunning`          | `true` 跳过重叠；`false` 在卡死进程超时内等待。 |
| `excludedAccountIndexes` | 要跳过的账户槽位。                              |
| `timezone`               | 只读；通过调度器的 `TZ` 配置。                  |

- PUT 和 PATCH 都会更新提供的字段。
- 更改持久保存在 `config/schedule.json`；`SCHEDULE_FILE` 可以覆盖该路径。
- 已保存的值优先于初始的 `CRON_SCHEDULE`。
- `GET /schedule` 报告 `supported`、`backend` 和 `writable`。
- 不支持的后端：503 `SCHEDULER_UNAVAILABLE`；不会保存任何内容。
- 调度计划损坏和 cron 安装失败会报告错误，同时保留现有已保存的设置。

调度读取返回 `enabled`、`cron`、`skipIfRunning`、`excludedAccountIndexes`、`updatedAt`、
`timezone`、`source`（`env` 或 `override`）、`supported`、`backend` 和 `writable`。
写入返回已保存的调度字段，且 `source: "override"`、`writable: true`；
`supported` 和 `backend` 是读取响应中的字段。

## 仪表盘数据

### 进程与结束信号

| 字段           | 用途                                                      |
| -------------- | --------------------------------------------------------- |
| `state`        | `idle`、`starting`、`running`、`stopping`；控制运行按钮。 |
| `runId`        | 活动任务 ID；退出后为 null。                              |
| `run.runId`    | 所显示运行的 ID；退出后保留，直到下一次运行或 API 重启。  |
| `pid`          | 活动进程；退出后为 null。                                 |
| `operation`    | `rewards` 或 `session-regeneration`。                     |
| `lastExit`     | 已结束任务的 ID、结果和退出详情。                         |
| `run.finished` | 最终运行数据可用。                                        |
| `shuttingDown` | 拒绝/禁用新的 start 和 restart。                          |

1. 加载 `/status` 或 SSE 的 `hello` 快照。
2. 当 `state === "idle"` 且 shutdown 为 false 时启用 Start。
3. 在带 `reason: "exit"` 的最终 `status` 事件上，匹配 `lastExit.runId`。
4. 下一个 `exit` 事件携带相同的已结束任务记录。
5. 重连时，使用当前快照恢复错过的结束事件。

账户结果：`completed`、`partial`、`skipped`、`failed`、`cancelled`。会话生成结果不包含 `skipped`。

| 运行结果      | 含义                             |
| ------------- | -------------------------------- |
| `completed`   | 执行完成，且报告的活动已完成。   |
| `partial`     | 执行完成；部分活动失败或未确认。 |
| `interrupted` | 执行未完成，即使进程以 0 退出。  |
| `cancelled`   | 运行被停止。                     |
| `failed`      | 运行器启动或会话重新生成失败。   |

- `run.executionComplete` 和 `lastExit.executionComplete` 将执行完成与活动结果区分开。
- 一次奖励运行需要有 `RUN-END` 和全部预期账户的最终结果才算完成。
- 未完成的账户变为 `failed` 或 `cancelled`；已完成的账户结果会被保留。
- 已完成的奖励运行以 0 退出，包括 `partial`；中断的执行仍视为失败。
- 会话重新生成在所有会话尝试都完成但部分失败时使用 `partial`；未完成的尝试使任务变为 `interrupted`。
- 历史记录包含 `executionComplete`；较旧的记录可能为 null/缺失。

### 运行与账户字段

`/status.run` 包含：

| 字段                                                    | 含义                                                        |
| ------------------------------------------------------- | ----------------------------------------------------------- |
| `runId`、`operation`、`version`、`clusters`             | 所显示的任务标识和观察到的运行器详情。                      |
| `accountsTotal`、`accountsSeen`、`accounts`             | 预期数量、观察到的数量以及按启动顺序排列的账户行。          |
| `status`、`finished`、`executionComplete`、`completion` | 当前/最终结果和任务明细。                                   |
| `collected`、`pointsKnown`、`totals`                    | 总收益；在运行器报告结果之前 `totals` 为 null。             |
| `live`                                                  | `currentAccount`、`currentBalance`、`gained`、`updatedAt`。 |
| `pendingDelay`                                          | null 或 `seconds`、`nextEmail`、`sinceTs`。                 |
| `sessionGeneration`                                     | 奖励运行时为 null；否则为仅登录进度。                       |

`totals` 包含 `accountsProcessed`、`collected`、`pointsKnown`、`oldTotal`、`newTotal`
和 `runtimeMinutes`。`lastExit` / 历史中的 `exit` 包含 `runId`、`operation`、`code`、
`signal`、`at`、`status`、`executionComplete` 以及可选的 `error`。

| `/status.run.accounts[]` 中的账户字段                                            | 含义                                                                                  |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `email`、`geoLocale`、`locale`、`cachedRegion`                                   | 账户标识和观察到的区域。                                                              |
| `level`、`pointsProgress`、`pointsRemaining`、`lifetimeEarn`、`accountUpdatedAt` | 会员等级观测值；不可用的值为 null。                                                   |
| `resetAt`、`resetAtSource`                                                       | 下一次重置时间，以及它来自服务端还是估算。                                            |
| `endedAt`、`durationSeconds`、`status`、`success`、`error`                       | 账户执行情况；部分字段只在其里程碑之后出现。                                          |
| `initialPoints`、`finalPoints`、`collectedPoints`、`pointsKnown`                 | 起始/最终余额和运行收益。                                                             |
| `live`                                                                           | 最新的 `balance`、`gained`、`bySource`、`lastUpdateTs`，以及观察到的 `unattributed`。 |
| `earnable`、`appQuotaState`、`searchSummary`                                     | 搜索/应用积分池和运行的搜索结果。                                                     |
| `activities`、`completion`                                                       | 近期活动结果和分组的任务结果。                                                        |
| `streaks`、`streakProtection`、`punchCards`、`edgeBrowsing`                      | 最新观察到的功能进度。                                                                |
| `attribution`                                                                    | 可选的内部积分追踪映射；显示时请使用 `live.bySource`。                                |

`/points.accounts[]` 提供 `email`、会员等级/重置字段、`collected`、`pointsKnown`、
`balance`、`initialPoints`、`bySource`、`earnable`、`searchSummary`、`appQuotaState`、`streaks`、
`streakProtection`、`punchCards`、`edgeBrowsing`、`status`、`done`、`success`、`error` 和 `completion`。
这里，顶层的 `live` 在 `starting`/`running` 时为布尔值 true；顶层的 `running` 也包含 `stopping`。

每条 `/history.runs[]` 记录包含 `runId`、`operation`、`sessionGeneration`、`startedAt`、
`endedAt`、`exit`、`version`、`status`、`executionComplete`、`collected`、`pointsKnown`、`completion`
和 `accounts`。历史账户行保留 `email`、上述会员等级/重置和功能字段，
以及 `status`、`durationSeconds`、`initialPoints`、`currentBalance`、`collected`、`pointsKnown`、
`success`、`error`、`completion`、`bySource`、`unattributed`、`earnable`、`appQuotaState`、
`searchSummary` 和 `activities`。

`/accounts.accounts[]` 包含 `index`、`email`、`geoLocale`、`langCode`、`hasRecoveryEmail`、
`hasTotp`、`proxy`、会员等级/重置和功能观测值、`runs`、`totalCollected`、
`pointsKnown`、`verifiedCollected`、`successStreak`、`lastRunAt`、`lastCollected`、`lastSuccess`、
`lastError`、`lastCompletion` 和 `lastPointsBySource`。`proxy` 为 null 或包含经过脱敏的 `url`、
`port` 和 `hasCredentials`。不会返回凭据。

### 任务明细

| 活动 `category`  | 显示                                     |
| ---------------- | ---------------------------------------- |
| `completed`      | 已确认或已完成/已激活的工作。            |
| `incomplete`     | 预期的工作失败或仍未确认。               |
| `unavailable`    | 服务端证据表明它未提供、已锁定或不可用。 |
| `not-applicable` | 因配置、任务类型或平台而跳过。           |

活动 `status` 另行取值为 `confirmed`、`unconfirmed`、`skipped` 或 `failed`。

| 详情位置                                | 可用数据                     |
| --------------------------------------- | ---------------------------- |
| `/status.run.accounts[].completion`     | 当前/最终的账户明细。        |
| `/points.accounts[].completion`         | 同样的明细，与积分总计并列。 |
| `/history.runs[].accounts[].completion` | 已保存的明细。               |
| `/accounts.accounts[].lastCompletion`   | 最近一次奖励运行的明细。     |

完成情况列表：`completed`、`incomplete`、`unavailable`、`notApplicable`。各行在可用时携带原因、标题/消息和积分证据。

每个 completion 包含 `counts`、四个详情列表、`accountReason` 以及每个列表的 `omitted`
计数。详情行包含 `activity`、`label`、`platform`（`desktop`、`mobile` 或 null）、`status`、
`category`、`reason`、`message`、`pointsGained`、`pointsKnown`、`balanceBefore`、`balanceAfter`，
以及可选的 `title`、`offerId`、`operationId`、`errorCode`、`activation`。
近期的 `activities` 列表携带原始结果，包括 `kind`、`activity`、`category`、
`ts`、`platform`、`summary` 和 `message`；其平台使用 `MAIN`、`DESKTOP` 或 `MOBILE`。

- 使用账户/运行的 `status` 作为完成徽章。
- 显著地展示 `incomplete` 和 `accountReason`。
- 不可用/不适用的跳过不会使账户变为 partial。
- 后续的确认会解决之前未完成的任务/优惠。
- 缺失/失败的读取保持为未完成或未知；它们不能证明不可用。
- 不会从缺失的优惠或 HTTP 403 推断地理原因。
- 列表有长度上限；请展示 `omitted` 计数。
- 计数覆盖观察到的工作，而非所有可能的 Microsoft 优惠。
- 较旧的历史可能缺少详情；请处理 null/缺失的 completion 数据。

来自 partial 账户的部分选中字段示例：

```json
{
    "status": "partial",
    "completion": {
        "counts": {
            "completed": 1,
            "incomplete": 1,
            "unavailable": 1,
            "notApplicable": 0
        },
        "incomplete": [
            {
                "activity": "search",
                "status": "unconfirmed",
                "category": "incomplete",
                "reason": "quota-incomplete",
                "pointsGained": null,
                "pointsKnown": false
            }
        ]
    }
}
```

**激活详情：** Visual Search、Edge 和 API Search Perk 可以包含 `activation.status`、`reason`、`attempted`、`offerId`、`message`、`acknowledged`、`verified`、`httpStatus` 和 `errorCode`。

激活状态：`activated`、`already-active`、`unavailable`、`unconfirmed`、`failed`。激活被接受并不意味着积分已到账。

### 连胜

`/status`、`/points`、`/accounts` 和 `/history` 中的账户对象包含 `streaks`。
每个观测值包含 `partner`、`label`、`completedToday`、`completedDays`、`currentDay`、
`totalDays`、`isEnabled`、`dailyPoints`、`activitiesCompleted`、`activitiesTotal`、`resetAt`
和 `updatedAt`。日期索引和奖励数组遵循服务端的值。

展示历史完成情况前请检查观测/重置时间戳。连胜观测
不计入积分。较旧的记录可能缺少较新的字段。

`streakProtection` 为 null，或包含 `enabled`、`remainingDays`、`streakCounter` 和 `updatedAt`。
剩余天数为零是一个有效的观测值，与保护是否启用无关。

### 打卡卡券

`/status.run.accounts[]`、`/points.accounts[]`、`/accounts.accounts[]` 和
`/history.runs[].accounts[]` 中的账户暴露 `punchCards`。每张观察到的每周/活动卡券一行，
按 `offerId` 在桌面/移动观测之间去重：

```json
{
    "punchCards": [
        {
            "offerId": "weekly_pcparent_example_punchcard",
            "title": "Weekly quest",
            "completedSteps": 6,
            "totalSteps": 8,
            "lockedSteps": 2,
            "pointsGained": null,
            "pointsAvailable": 100,
            "pointsKnown": false,
            "complete": false
        }
    ]
}
```

| 字段                           | 含义                                                                       |
| ------------------------------ | -------------------------------------------------------------------------- |
| `offerId`、`title`             | 服务端卡券 ID 和标题；该 ID 是后备标题。                                   |
| `completedSteps`、`totalSteps` | 观察到的任务计数；不可用时为 null。                                        |
| `lockedSteps`                  | 观察到的未完成的已锁定/已禁用步骤；没有完整步骤列表时为 null，完成时为零。 |
| `pointsGained`                 | 最后一次明确的卡券积分进度，包括本次运行之前的进度；未暴露时为 null。      |
| `pointsAvailable`              | 公布的卡券总奖励；未暴露时为 null。这不是剩余积分的计算结果。              |
| `pointsKnown`                  | 服务端是否暴露了 `pointsGained`；与公布的奖励无关。                        |
| `complete`                     | 从服务端观察到的卡券完成情况，或所有已知步骤已完成。                       |

- API 和浏览器模式报告发现、刷新后的步骤进度和最终完成情况，包括 `8/8`。
- 已完成的卡券保留在运行快照/历史中。之后的桌面/移动发现
  不会用较旧的未完成快照替换已完成的卡券。
- 后续缺失的字段保留同一卡券之前的观测值。进度观测
  不会给账户/运行总计增加积分；仅完成并不能证明已赚取积分。
- 空数组表示未观察到卡券。它不区分没有提供的卡券和
  数据不可用。较旧的历史返回 `[]`，除非它已经包含保存的卡券数据。
- `/accounts` 在存在时使用当前运行观察到的卡券，否则使用最近保存的
  卡券观测值。`/history` 保留每次运行自己的快照，不刷新 Microsoft 页面。

### Edge 浏览

`edgeBrowsing` 在观察到之前为 null。它包含 `status`（`pending`、`running`、`complete`、
`partial`、`skipped`、`failed`、`cancelled`）、`targetMinutes`、`serverIntervalMinutes`、
`reportsCompleted`、`reportsTotal`、`reportsRemaining`、`scheduledMinutesCovered`、
`nextReportInSeconds`、`estimatedRemainingMinutes`、`elapsedMinutes`、`accepted`、`duplicates`、
`failed`、`waitingForBackground` 和 `updatedAt`。未知的时间/计数值可能为 null。
报告和 ETA 描述的是后台工作；赚取的积分请使用已验证的活动/账户字段。

### 积分与历史

| 字段            | 含义                                                        |
| --------------- | ----------------------------------------------------------- |
| `pointsKnown`   | 金额是否已经验证。                                          |
| `pointsGained`  | 活动积分；请参考 `pointsKnown`。                            |
| `balanceBefore` | 活动前最后观察到的账户余额；不可用时为 null。               |
| `balanceAfter`  | 活动执行/验证期间观察到的余额；不可用时为 null。            |
| `bySource`      | 归属于各活动的已验证积分。                                  |
| `unattributed`  | 没有已验证来源的观察到的收益。                              |
| `earnable`      | 每个账户的 `mobile`、`browser`（桌面）和 `app` 积分池。     |
| `appQuotaState` | `pending`、`available`、`unavailable`、`disabled` 或 null。 |
| `searchSummary` | 运行的搜索结果，包括可选的 `apiReport`。                    |
| `resetAt`       | 账户级别的下一次重置时间戳（UTC），与是否存在连胜无关。     |
| `resetAtSource` | `service`、`estimated` 或 null。                            |

`/history.runs[].accounts[]` 保留 `searchSummary`、`earnable`、`appQuotaState` 和最近 200 条
`activities`。活动和 completion 行包含可为 null 的 `balanceBefore` 和 `balanceAfter`，
复用现有读取。余额差异可能包含并发或延迟的奖励，不能
确立已验证的活动积分。缺失的历史观测无法重建。

当已知有效的浏览器时区时，即使没有连胜也会暴露账户的 `resetAt`。
`resetAtSource: "service"` 使用未来的连胜截止时间；`"estimated"` 使用下一个本地午夜
作为显示后备。两个来源都不可用时，这两个字段均为 null。

`/status`、`/points`、`/history` 和 `/accounts` 中的账户对象还暴露数字类型的 `level`、
`pointsProgress`、`pointsRemaining`、`lifetimeEarn` 和 `accountUpdatedAt`。缺失的会员等级值
为 `null`；不完整的更新保留之前观察到的值。等级从 Rewards 的
`levelInfo.activeLevel` 或页面会员数据中读取，包括 `Level2`、`newLevel3` 和数字值。
`/accounts` 在运行期间使用实时的会员等级、连胜保护和 Edge 浏览观测值；
其运行统计只计算历史中的奖励任务。会员等级进度描述的是当前
等级周期，与今天的搜索配额和可消费积分余额是分开的。

- 未知的账户/运行总计为 **null**；停止/崩溃的任务单独保留其最后观察到的余额。
- 活动事件可能携带兼容用的 `pointsGained: 0` 和 `pointsKnown: false`；应显示为未知。
- 完成情况和已到账积分是相互独立的。
- 总体收益请使用账户总计；来源总计可能更早到达。
- 按操作 ID 去重操作；进度日志不会再次增加积分。
- 公布的积分、HTTP 成功和 `sessionBalanceDelta` 不能确立新的积分。
- Read to Earn 的每次阅读日志描述的是整体活动；不要重复计算。
- API Search Report 摘要可以包含 `apiReport`；传输成功可能获得零积分。
- `/accounts` 暴露 `lastPointsBySource` 和 `lastCompletion`；较旧的记录可能返回 null。
- 如果任何保留的结果未知，历史 `totalCollected` 为 null；`verifiedCollected` 是已知的分项合计。
- 已完成的摘要持久保存在 `config/run-history.json`；实时状态/日志缓冲在 API 重启时重置。
- 会话生成任务在历史中保留其进度，但不计入奖励统计。

运行级别的 `completion` 聚合账户状态和活动类别；`detailsKnown` 表示是否存在完整的账户详情。

## 实时事件

```bash
curl -N "$API_URL/events?replay=100" \
  -H "Authorization: Bearer $API_TOKEN"
```

| 事件     | 客户端操作                                                          |
| -------- | ------------------------------------------------------------------- |
| `hello`  | 从当前状态快照初始化。                                              |
| `log`    | 追加/去重数字日志 ID。                                              |
| `status` | 刷新进程/运行状态。                                                 |
| `exit`   | 匹配 `runId` 并完成任务。                                           |
| `reset`  | 重新加载 `/status` 和 `/points`；日志游标已过期或属于更早的服务器。 |

- 使用 `Last-Event-ID: <last received ID>` 重连。
- 过期的游标会收到近期回放和 `reset`。
- 浏览器 EventSource 可以使用 `/events?token=<encoded-token>`；fetch 客户端使用授权请求头。
- 版本 2 的领域类型：`activity`、`quota`、`balance`、`account-info`、`account`、`run`、`session`、`punchcard`。
- `account-info` 携带会员等级、重置和连胜观测值，不增加已到账积分。
- `punchcard` 携带上述卡券字段；对应的 `status` 事件具有 `reason: "punchcard"`。
- 状态/积分请使用结构化字段；可读文本用于显示。
- 纯 `color` 值（如 `green`、`yellow`、`red`）与控制台结果颜色对应。
- 常规追踪事件可以在 `consoleAllowed: false` 时更新状态/积分。
- 正常的用户输出请使用 `/logs?level=info`。
- 心跳每 15 秒到达一次；慢速客户端可能被断开。上限：50 个流。

## 错误与限制

| HTTP 状态码 | 含义 / 操作                                     |
| ----------- | ----------------------------------------------- |
| 400         | 无效的 JSON、字段、游标、邮箱或路径；修正请求。 |
| 401         | 缺失/错误的令牌。                               |
| 403         | 已禁用的写入/覆盖能力，或不受信任的本地来源。   |
| 404         | 路由、配置、会话或诊断不存在。                  |
| 405         | 设置路由上不支持的方法。                        |
| 408         | 请求体超时。                                    |
| 409         | 运行冲突、删除活动会话或并发配置变更。          |
| 412         | 配置 ETag 过期；写入前重新加载。                |
| 413         | 请求体超过 1,000,000 字节。                     |
| 422         | 配置校验失败。                                  |
| 500         | 内部故障或存储状态损坏；检查代码/日志。         |
| 503         | 关闭中、调度器/会话运行器不可用或流容量已满。   |
