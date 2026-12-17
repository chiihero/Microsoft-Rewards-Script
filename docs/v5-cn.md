# v5-cn 迁移状态

> 分支：`v5-cn`，基于 `upstream/v5` @ `bbfd47a`
> 更新：2026-12-16（已同步上游 #652、#653）

## 已完成

| 领域       | 内容                                                                                                       | 位置                                                          |
| ---------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| 查询源     | 中国热搜 gmya.net 五源聚合、免费档退避、fallback                                                           | `src/rewards/shared/query/QuerySources.ts`                    |
| 查询源注册 | `queryEngines` 新增 `china`，默认 `china,local`                                                            | `QueryEngine.ts`、`config/Defaults.ts`                        |
| 词库       | 392 条中文查询词并入 `zh`                                                                                  | `src/data/search-queries.json`                                |
| 推送       | PushPlus、ServerChan 运行汇总（端点修正 `ftqq`；每轮一条）                                                 | `src/logging/PushPlus.ts`、`ServerChan.ts`                    |
| 推送注册   | 微信运行汇总走独立队列；Discord / Telegram / ntfy 继续接收逐条日志                                         | `src/logging/Notifications.ts`、`RunFinalizer.ts`             |
| 配置       | `searchSettings.chinaApi.appkey`、`webhook.pushplus/serverchan`、`humanize`（含 `readToEarnArticles`）     | `config/Config.ts`、`Validator.ts`                            |
| 环境变量   | `CONFIG_PUSHPLUS_*`、`CONFIG_SERVERCHAN_*`、`CONFIG_CHINA_API_APPKEY`、6 个 `CONFIG_HUMANIZE_*`            | `config/ConfigEnvOverrides.ts`                                |
| 签到       | 去掉 `last_updated` 与连胜前置跳过；改用 `activity.p`/`isDuplicate`                                        | `rewards/app/actions/DailyCheckIn.ts`                         |
| 登录       | `/consumers/fido` 按 URL 兜底识别，限定登录域且无输入框                                                    | `browser/auth/LoginStateDetector.ts`                          |
| 拟人化     | 静默时段挂起、搜索目标比例、当天已跑过可跳过、Read-to-Earn 篇数范围（浏览器与 API 回退共用预算）           | `src/util/Humanize.ts`、`RunFinalizer.ts`、`BrowserSearch.ts` |
| 中文日志   | 出口层短语翻译：句式 + `key=value` 键名 + 状态值；按天文件日志（保留 90 天）                               | `src/logging/I18n.ts`、`Logger.ts`、`LogFile.ts`              |
| 运行汇总   | 主进程唯一汇总器：缺失结果、失败、取消、cluster 异常均只生成一次最终汇总；PushPlus / ServerChan 只发汇总   | `src/core/RunFinalizer.ts`、`src/logging/RunSummary.ts`       |
| Windows    | `setup.bat` 安装 / 构建，`run.bat` 启动                                                                    | 仓库根目录                                                    |
| 部署       | Chromium 走 npmmirror；`DEBIAN_MIRROR` 可切换 Debian apt 源；`logs/` 持久化；TZ Asia/Shanghai、`IMAGE_TAG` | `Dockerfile`、`compose.yaml`                                  |
| 测试       | 38 个用例（Humanize / Read-to-Earn 预算与回退合并 / 中文日志 / 汇总 / 通知路由 / 日志文件 / 队列）         | `scripts/test/`                                               |

## 未完成

- **ClawBot 推送**：按需求跳过。
- **面板 / Control API 国内适配**：未做（v5 不自带网页面板，只有 Control API，由独立的 dashboard 前端连接；接口文档翻译不等于后端做了国内适配）。
- **ZHCN 每日任务解析**：代码上未发现硬编码英文 offer 名，需真实运行验证。
- **主链路回归测试**：现有 38 个用例只覆盖新增工具、Read-to-Earn 预算逻辑与非真实浏览器链路，签到/搜索/offer 解析和真实推送仍未覆盖。
- **桌面登录预热、Edge 浏览器通道、ClawBot**：桌面登录预热按评审结论继续暂缓（V5 的桌面登录是后续步骤，需要独立设计）；Edge 浏览器通道与 ClawBot 按需求跳过。

## 测试步骤

1. 干跑（不发任务）：确认配置能加载、登录成功、`BOOTSTRAP` 日志出现 `actions>0` 与 `offers>0`。
2. 全流程：与 V4 隔天跑（同一账号同一天只能一个版本运行）。
3. 观察：
    - `SEARCH-CHINA-TRENDS` 是否拿到词；
    - `Search target ratio active` 是否按比例收工；
    - 签到 `activity.p` 与余额变化；
    - PushPlus / ServerChan 是否收到汇总。

## 注意事项

- 切换分支后按当前分支的 lock 执行 `npm ci`；切回 V4 分支需重新安装依赖。
- v5 要求 Node ≥ 24；本次验证使用 Node v24.12.0、npm 11.2.0。Chromium 1248 如未安装，按需执行 `npx patchright install chromium`。
