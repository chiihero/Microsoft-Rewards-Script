/**
 * 日志中文化。只处理「人看的句子」，不碰任何业务数据：
 * - `key=value` 段：只翻键名与已知状态值，值原样保留（ID、URL、数字不动）
 * - 纯句子段：按句式表整句替换，未命中的保留英文
 *
 * 设计取舍：v5 有 700+ 处日志调用、561 条唯一文案，逐条改调用点既慢又容易漏。
 * 在 Logger 出口做一次短语级翻译，调用点零改动；新增文案只要往下面两张表加规则。
 */
export type LogLanguage = 'en' | 'zh'

/** `key=value` 里的键名 */
const KEY_LABELS: Record<string, string> = {
    currentBalance: '当前余额',
    initialPoints: '原余额',
    previousBalance: '原余额',
    finalPoints: '现余额',
    responseBalance: '响应余额',
    pointsGained: '获得积分',
    pointsRemaining: '剩余积分',
    pointsKnown: '积分已知',
    pointsProgress: '积分进度',
    lifetimeEarn: '累计获得',
    availablePoints: '可用积分',
    totalPoints: '总积分',
    accountsProcessed: '处理账户数',
    runtimeMinutes: '运行分钟',
    durationSeconds: '耗时秒',
    status: '状态',
    reason: '原因',
    offerId: '任务ID',
    activity: '活动',
    activityType: '活动类型',
    channel: '通道',
    geo: '地区',
    geoLocale: '地区',
    locale: '语言区域',
    email: '邮箱',
    level: '等级',
    platform: '平台',
    source: '来源',
    via: '通道',
    pump: '批次',
    batch: '批次',
    attempt: '尝试',
    retries: '重试',
    elapsedMs: '耗时毫秒',
    remainingMs: '剩余毫秒',
    waitMs: '等待毫秒',
    remaining: '剩余',
    edge: 'Edge',
    desktop: '桌面端',
    mobile: '移动端',
    app: 'App端',
    search: '搜索次数',
    progressCheckEvery: '进度检查间隔',
    ratio: '比例',
    stopAtRemaining: '剩余到该值即停',
    confirmed: '已确认',
    unconfirmed: '未确认',
    skipped: '已跳过',
    failed: '失败',
    completed: '完成',
    incomplete: '未完成',
    unavailable: '不可用',
    acknowledged: '已回执',
    isDuplicate: '是否重复',
    timezone: '时区',
    accounts: '账户',
    clusters: '进程数',
    accountsProcessedTotal: '累计处理账户'
}

/** 状态值 / 原因码 */
const VALUE_LABELS: Record<string, string> = {
    completed: '已完成',
    partial: '部分完成',
    failed: '失败',
    skipped: '已跳过',
    cancelled: '已取消',
    interrupted: '已中断',
    pending: '待处理',
    unknown: '未知',
    unavailable: '不可用',
    available: '可用',
    confirmed: '已确认',
    unconfirmed: '未确认',
    'already-complete': '今日已完成',
    'offer-already-complete': '任务已完成',
    'already-active': '已激活',
    'check-in-awarded': '签到已加分',
    'check-in-unconfirmed': '签到未确认',
    'quota-complete': '额度已完成',
    'quota-incomplete': '额度未完成',
    'humanize-target-reached': '达到拟人化目标',
    'bounded-zero-point-run': '零积分有界运行',
    'app-token-unavailable': 'App 令牌不可用',
    'not-applicable': '不适用',
    'no-offer': '无任务'
}

/** 整句 / 半句替换：按顺序匹配，先长后短 */
const SEGMENT_RULES: Array<[RegExp, string]> = [
    // 启动与收尾
    [/^Starting Microsoft Rewards Script$/i, '启动微软奖励脚本'],
    [/^Completed all accounts$/i, '全部账户处理完成'],
    [/^Run interrupted$/i, '运行被中断'],
    [/^Starting account:\s*(.*)$/i, '开始处理账户：$1'],
    [/^Finished account:\s*(.*)$/i, '账户处理完成：$1'],
    [/^Primary process started$/i, '主进程已启动'],
    [/^Worker spawned$/i, '工作进程已启动'],
    [/^Worker (\S+) disconnected$/i, '工作进程 $1 已断开'],
    [/^Worker (\S+) received (\d+) accounts\.?$/i, '工作进程 $1 收到 $2 个账户'],
    [/^Worker task crash:\s*(.*)$/i, '工作进程任务崩溃：$1'],
    [/^Account flow failed for\s*(.*)$/i, '账户流程失败：$1'],
    [/^Account error:\s*(.*)$/i, '账户错误：$1'],
    [/^An error occurred:\s*(.*)$/i, '发生错误：$1'],
    [/^Fatal error:\s*(.*)$/i, '致命错误：$1'],
    [/^Waiting (\d+) seconds before starting the next account$/i, '等待 $1 秒后开始下一个账户'],

    // 账户数据
    [/^Account balance observed$/i, '账户余额已读取'],
    [/^Account information observed$/i, '账户信息已读取'],
    [/^User data source unavailable$/i, '账户数据源不可用'],
    [/^Rewards user data unavailable$/i, '无法获取奖励账户数据'],
    [/^User data received$/i, '账户数据已获取'],
    [/^App data unavailable; skipping app activities$/i, 'App 数据不可用，跳过 App 任务'],
    [/^App points available$/i, 'App 可赚积分'],
    [/^App points unavailable$/i, 'App 可赚积分不可用'],
    [/^App access token received$/i, '已获取 App 访问令牌'],

    // 搜索
    [/^Starting Bing searches$/i, '开始 Bing 搜索'],
    [/^Search points remaining$/i, '剩余搜索积分'],
    [/^Search measurement unavailable$/i, '搜索积分测量不可用'],
    [/^Search session error$/i, '搜索会话出错'],
    [/^Search target ratio active$/i, '拟人化目标比例生效'],
    [
        /^Bing search tab crashed; a fresh tab is required before continuing$/i,
        'Bing 搜索标签页崩溃，需要新标签页才能继续'
    ],
    [/^Replaced crashed Bing tab; continuing searches$/i, '已替换崩溃的 Bing 标签页，继续搜索'],
    [/^Search-result tab crashed; skipping optional visit$/i, '搜索结果标签页崩溃，跳过可选访问'],
    [
        /^No search points reported, but runOnZeroPoints is enabled, searching anyway$/i,
        '未读取到搜索积分，但已启用零积分运行，仍继续搜索'
    ],
    [
        /^No search points to earn, skipping \(runOnZeroPoints is disabled\)$/i,
        '没有可赚取的搜索积分，跳过（未启用零积分运行）'
    ],
    [/^Skipped optional result visit$/i, '跳过可选结果页访问'],
    [/^Skipped optional results scroll$/i, '跳过可选结果页滚动'],
    [/^Optional result click failed$/i, '可选结果点击失败'],
    [/^Searching$/i, '搜索中'],

    // 汇总
    [
        /^activities: (\d+) completed, (\d+) incomplete, (\d+) unavailable, (\d+) not applicable$/i,
        '活动汇总：完成 $1，未完成 $2，不可用 $3，不适用 $4'
    ],

    // 签到
    [/^Daily Check-In absent from iOS baseline; point baseline is unknown$/i, 'iOS 基线中缺少每日签到，积分基线未知'],
    [/^Daily Check-In iOS baseline unavailable; point baseline is unknown$/i, 'iOS 基线不可用，积分基线未知'],
    [/^Daily Check-In offer verification unavailable$/i, '每日签到任务校验不可用'],
    [/^Submission uncertain; verifying without resubmitting$/i, '提交结果不确定，只校验不重复提交'],
    [/^Already completed today$/i, '今日已完成'],

    // 移动端
    [/^Mobile opened for:\s*(.*)$/i, '已为账户打开移动端：$1'],
    [
        /^Mobile skipped: no remaining tasks, mobile searches or app work$/i,
        '跳过移动端：没有剩余任务、移动搜索或 App 工作'
    ],

    // 登录
    [/^Accepting KMSI prompt$/i, '接受“保持登录”提示'],
    [/^KMSI prompt accepted$/i, '已接受“保持登录”提示'],
    [/^Could not accept KMSI prompt$/i, '无法接受“保持登录”提示'],
    [/^Entering email$/i, '输入邮箱'],
    [/^Email entered successfully$/i, '邮箱输入成功'],
    [/^Entering password$/i, '输入密码'],
    [/^Current state:\s*(.*)$/i, '当前状态：$1'],
    [/^Available sign-in methods:\s*(.*)$/i, '可用登录方式：$1'],
    [/^Continuing with primary sign-in method$/i, '继续使用主要登录方式'],
    [/^Could not continue with primary sign-in method$/i, '无法继续主要登录方式'],
    [/^Could not open alternative sign-in methods$/i, '无法打开其他登录方式'],
    [/^Could not select password sign-in method$/i, '无法选择密码登录'],
    [/^Could not select email-code sign-in method$/i, '无法选择邮箱验证码登录'],
    [/^Could not select Microsoft Authenticator$/i, '无法选择 Microsoft Authenticator'],
    [/^Could not send Microsoft Authenticator request$/i, '无法发送 Authenticator 请求'],
    [/^Could not skip Passkey prompt$/i, '无法跳过通行密钥提示'],
    [/^Login redirect is still in progress, waiting$/i, '登录跳转尚未完成，等待中'],
    [/^Document readiness timeout:\s*(.*)$/i, '页面就绪超时：$1'],
    [/^Email verification input detected$/i, '检测到邮箱验证码输入框'],
    [/^Email verification input detected; checking alternatives$/i, '检测到邮箱验证码输入框，检查其他登录方式'],
    [/^Email verification requires a configured password or interactive stdin$/i, '邮箱验证需要已配置密码或交互式输入'],
    [/^Falling back to interactive email verification$/i, '回退到交互式邮箱验证'],
    [/^Handling passwordless authentication$/i, '处理免密码登录'],
    [/^Initiating recovery email handler$/i, '启动备用邮箱登录'],
    [
        /^No supported non-interactive sign-in method is available; email-code fallback requires interactive input$/i,
        '没有可用的非交互登录方式，邮箱验证码回退需要人工输入'
    ],
    [/^chromewebdata error detected, attempting recovery$/i, '检测到页面数据错误，尝试恢复']
]

const CACHE_LIMIT = 4000
const cache = new Map<string, string>()

function translateValue(value: string): string {
    const label = VALUE_LABELS[value.toLowerCase()]
    return label ?? value
}

function translateSegment(segment: string): string {
    const trimmed = segment.trim()
    if (!trimmed) return segment

    // key=value：翻键名和已知状态值，其余原样
    const eq = trimmed.indexOf('=')
    if (eq > 0 && /^[A-Za-z][\w.]*$/.test(trimmed.slice(0, eq))) {
        const key = trimmed.slice(0, eq)
        const value = trimmed.slice(eq + 1)
        const label = KEY_LABELS[key]
        if (label) return `${label}=${translateValue(value)}`
        return segment
    }

    for (const [pattern, replacement] of SEGMENT_RULES) {
        if (pattern.test(trimmed)) {
            const replaced = trimmed.replace(pattern, replacement)
            return segment.replace(trimmed, replaced)
        }
    }
    return segment
}

/** 把一条英文日志转成中文；未命中的部分保持原样，不会丢信息 */
export function translateLogText(text: string, language: LogLanguage = 'en'): string {
    if (language !== 'zh' || !text) return text

    const cached = cache.get(text)
    if (cached !== undefined) return cached

    const translated = text.split(' | ').map(translateSegment).join(' | ')

    if (cache.size < CACHE_LIMIT) cache.set(text, translated)
    return translated
}

/** 供测试使用：清空缓存，避免用例之间互相影响 */
export function resetI18nCache(): void {
    cache.clear()
}
