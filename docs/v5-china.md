# v5-china 迁移状态

> 分支：`v5-china`，基于 `upstream/v5` @ `46a6fda`
> 更新：2026-11-19

## 已完成

| 领域 | 内容 | 位置 |
|---|---|---|
| 查询源 | 中国热搜 gmya.net 五源聚合、免费档退避、fallback | `src/rewards/shared/query/QuerySources.ts` |
| 查询源注册 | `queryEngines` 新增 `china`，默认 `china,local` | `QueryEngine.ts`、`config/Defaults.ts` |
| 词库 | 392 条中文查询词并入 `zh` | `src/data/search-queries.json` |
| 推送 | PushPlus、ServerChan（端点修正 `ftqq`） | `src/logging/PushPlus.ts`、`ServerChan.ts` |
| 推送注册 | 接入 `sendNotifications` / `flushNotifications` | `src/logging/Notifications.ts` |
| 配置 | `searchSettings.chinaApi.appkey`、`webhook.pushplus/serverchan`、`humanize` | `config/Config.ts`、`Validator.ts` |
| 环境变量 | `CONFIG_PUSHPLUS_*`、`CONFIG_SERVERCHAN_*`、`CONFIG_CHINA_API_APPKEY` | `config/ConfigEnvOverrides.ts` |
| 签到 | 去掉 `last_updated` 与连胜前置跳过；改用 `activity.p`/`isDuplicate` | `rewards/app/actions/DailyCheckIn.ts` |
| 登录 | `/consumers/fido` 按 URL 兜底识别，限定登录域且无输入框 | `browser/auth/LoginStateDetector.ts` |
| 拟人化 | 静默时段挂起、搜索目标比例 | `src/util/Humanize.ts`、`RunCoordinator.ts`、`BrowserSearch.ts` |
| 部署 | Chromium 走 npmmirror、TZ Asia/Shanghai、`IMAGE_TAG` | `Dockerfile`、`compose.yaml` |
| 测试 | 11 个用例（静默时段含跨午夜、目标比例、配置校验） | `scripts/test/humanize.test.cjs` |

## 未完成

- **中文日志**：v5 的日志是结构化事件（`logger.event`）且被 `control-api` 解析，逐条翻译会牵连面板解析，建议单独做 i18n 层，不与功能移植混在一个 PR。
- **ClawBot 推送**：按需求跳过。
- **面板 / control-api 国内适配**：未做。
- **ZHCN 每日任务解析**：代码上未发现硬编码英文 offer 名，需真实运行验证。
- **回归测试**：11 个用例仅覆盖新增工具（静默时段、目标比例、配置校验），未覆盖签到/搜索主链路。

## 测试步骤

1. 干跑（不发任务）：确认配置能加载、登录成功、`BOOTSTRAP` 日志出现 `actions>0` 与 `offers>0`。
2. 全流程：与 V4 隔天跑（同一账号同一天只能一个版本运行）。
3. 观察：
   - `SEARCH-CHINA-TRENDS` 是否拿到词；
   - `Search target ratio active` 是否按比例收工；
   - 签到 `activity.p` 与余额变化；
   - PushPlus / ServerChan 是否收到汇总。

## 注意事项

- 本地 `node_modules` 已按 v5 的 lock 重装；切回 V4 分支需重新 `npm ci`。
- v5 要求 Node ≥ 24，本地为 22；本地运行需 `npx node@24`，并安装 Chromium 1248。
