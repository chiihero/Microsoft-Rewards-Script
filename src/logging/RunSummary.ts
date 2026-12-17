import type { BotContext } from '../core/BotContext'
import type { AccountStats } from '../core/RunTypes'
import type { Logger } from './Logger'
import type { RunCompletion } from '../rewards/shared/ActivityCompletion'
import { activityKey, summarizeCompletion, summarizeRunCompletion } from '../rewards/shared/ActivityCompletion'
import { sanitizeLogMessage } from './LogMessage'

type SummaryContext = Pick<BotContext, 'logger' | 'userData' | 'activityResults' | 'accountIssues'>

export type RunStatus = 'completed' | 'partial' | 'interrupted'

/** One immutable view of a finished run, shared by the log event, WeChat summary and exit code. */
export interface RunSnapshot {
    status: RunStatus
    expectedAccounts: number
    accountsProcessed: number
    stats: AccountStats[]
    pointsGained: number
    pointsKnown: boolean
    initialPoints: number
    currentBalance: number
    runtimeMinutes: number
    completion: RunCompletion
}

export function buildRunSnapshot(
    expectedAccounts: number,
    stats: readonly AccountStats[],
    runStartTime: number,
    interrupted = false,
    now = Date.now()
): RunSnapshot {
    const snapshotStats = [...stats]
    const completion = summarizeRunCompletion(snapshotStats)
    const pointsKnown =
        snapshotStats.length === expectedAccounts && snapshotStats.every(stat => stat.pointsKnown !== false)
    const pointsGained = snapshotStats.reduce((sum, stat) => sum + stat.collectedPoints, 0)
    const initialPoints = snapshotStats.reduce((sum, stat) => sum + stat.initialPoints, 0)
    const currentBalance = snapshotStats.reduce((sum, stat) => sum + stat.finalPoints, 0)
    const runtimeMinutes = Math.max(0, Number(((now - runStartTime) / 60000).toFixed(1)))
    const status: RunStatus =
        interrupted || snapshotStats.length !== expectedAccounts
            ? 'interrupted'
            : snapshotStats.some(stat => !stat.success)
              ? 'partial'
              : 'completed'

    return {
        status,
        expectedAccounts,
        accountsProcessed: snapshotStats.length,
        stats: snapshotStats,
        pointsGained,
        pointsKnown,
        initialPoints,
        currentBalance,
        runtimeMinutes,
        completion
    }
}

export function logRunResult(logger: Pick<Logger, 'event'>, snapshot: RunSnapshot): void {
    logger.event(
        'main',
        'RUN-END',
        `${snapshot.status === 'interrupted' ? 'Run interrupted' : 'Completed all accounts'} | accountsProcessed=${snapshot.accountsProcessed} | pointsGained=${snapshot.pointsKnown ? snapshot.pointsGained : 'unknown'}` +
            ` | previousBalance=${snapshot.initialPoints} | currentBalance=${snapshot.currentBalance} | runtimeMinutes=${snapshot.runtimeMinutes} | status=${snapshot.status}`,
        {
            kind: 'run',
            status: snapshot.status,
            accountsProcessed: snapshot.accountsProcessed,
            pointsGained: snapshot.pointsGained,
            pointsKnown: snapshot.pointsKnown,
            initialPoints: snapshot.initialPoints,
            currentBalance: snapshot.currentBalance,
            runtimeMinutes: snapshot.runtimeMinutes,
            completion: snapshot.completion
        }
    )
}

export function logAccountResult(context: SummaryContext, stats: AccountStats): void {
    const status = stats.status ?? (stats.success ? 'completed' : 'partial')
    const pointsKnown = stats.pointsKnown !== false
    if (!stats.completion) {
        const results = context.userData.userName === stats.email ? context.activityResults : []
        const keys = new Set(results.map(result => activityKey(result.activity, result, result.platform)))
        const otherIssues =
            context.userData.userName === stats.email
                ? [...context.accountIssues].filter(([key]) => !keys.has(key)).map(([, reason]) => reason)
                : []
        const accountReason =
            status === 'failed' || status === 'cancelled' || status === 'skipped' ? stats.error : otherIssues.join('; ')
        stats.completion = summarizeCompletion(results, accountReason || null)
    }
    const counts = stats.completion.counts
    const reason = stats.error ? sanitizeLogMessage(stats.error).slice(0, 2000) : undefined
    context.logger.event(
        'main',
        status === 'skipped' ? 'ACCOUNT-SKIP' : 'ACCOUNT-END',
        `Finished account: ${stats.email} | pointsGained=${pointsKnown ? stats.collectedPoints : 'unknown'}` +
            ` | previousBalance=${stats.initialPoints} | currentBalance=${stats.finalPoints}` +
            ` | durationSeconds=${stats.duration} | status=${status}` +
            (reason ? ` | reason=${JSON.stringify(reason)}` : '') +
            ` | activities: ${counts.completed} completed, ${counts.incomplete} incomplete, ${counts.unavailable} unavailable, ${counts.notApplicable} not applicable`,
        {
            kind: 'account',
            email: stats.email,
            status,
            initialPoints: stats.initialPoints,
            currentBalance: stats.finalPoints,
            pointsGained: stats.collectedPoints,
            pointsKnown,
            durationSeconds: stats.duration,
            reason,
            completion: stats.completion
        }
    )
}

const STATUS_LABELS: Record<NonNullable<AccountStats['status']>, string> = {
    completed: '完成',
    partial: '部分完成',
    failed: '失败',
    skipped: '跳过',
    cancelled: '已取消'
}

const RUN_STATUS_LABELS: Record<RunStatus, string> = {
    completed: '完成',
    partial: '部分完成',
    interrupted: '已中断'
}

/** Keep one WeChat message; detailed accounts are dropped before failed/partial account details. */
export const MAX_WECHAT_SUMMARY_LENGTH = 4000

function clip(value: string, limit: number): string {
    const clean = sanitizeLogMessage(value).replace(/\s+/g, ' ').trim()
    return clean.length > limit ? `${clean.slice(0, limit)}…` : clean
}

function accountStatus(stat: AccountStats): NonNullable<AccountStats['status']> {
    return stat.status ?? (stat.success ? 'completed' : 'partial')
}

function formatWechatSummary(
    snapshot: RunSnapshot,
    options: { includeCompleted: boolean; includeIncomplete: boolean }
): string {
    const completion = snapshot.completion
    const accounts = completion.accounts
    const lines: string[] = [
        '📊 Microsoft Rewards 运行汇总',
        `状态：${RUN_STATUS_LABELS[snapshot.status]}`,
        `账户：${snapshot.accountsProcessed}/${snapshot.expectedAccounts} 已处理（完成 ${accounts.completed}，部分 ${accounts.partial}，失败 ${accounts.failed}，跳过 ${accounts.skipped}，取消 ${accounts.cancelled}）`,
        snapshot.pointsKnown
            ? `积分：${snapshot.pointsGained >= 0 ? '+' : ''}${snapshot.pointsGained} | 余额：${snapshot.initialPoints} → ${snapshot.currentBalance}`
            : `积分：部分未知 | 已知余额合计：${snapshot.initialPoints} → ${snapshot.currentBalance}`,
        `耗时：${snapshot.runtimeMinutes} 分钟`,
        completion.detailsKnown
            ? `活动：完成 ${completion.activities.completed}，未完成 ${completion.activities.incomplete}，不可用 ${completion.activities.unavailable}，不适用 ${completion.activities.notApplicable}`
            : `活动：明细不完整（仅统计已回报的活动）`,
        '',
        '账户明细：'
    ]

    const allStats = snapshot.stats
    const completedCount = allStats.filter(stat => accountStatus(stat) === 'completed').length
    const visible = options.includeCompleted ? allStats : allStats.filter(stat => accountStatus(stat) !== 'completed')

    if (!visible.length) lines.push('无异常账号。')

    for (const [index, stat] of visible.entries()) {
        const status = accountStatus(stat)
        const points =
            stat.pointsKnown === false ? '积分未知' : `${stat.collectedPoints >= 0 ? '+' : ''}${stat.collectedPoints}`
        const balances = stat.pointsKnown === false ? '余额未知' : `${stat.initialPoints} → ${stat.finalPoints}`
        lines.push(
            `${index + 1}. ${stat.email} | ${STATUS_LABELS[status]} | ${points} | 余额：${balances} | ${stat.duration} 秒`
        )
        if (stat.completion) {
            const counts = stat.completion.counts
            lines.push(
                `   活动：完成 ${counts.completed}，未完成 ${counts.incomplete}，不可用 ${counts.unavailable}，不适用 ${counts.notApplicable}`
            )
        }
        const rawReason = stat.error ?? stat.completion?.accountReason ?? ''
        if (rawReason.trim()) lines.push(`   原因：${clip(rawReason, 300)}`)
        if (options.includeIncomplete && stat.completion?.incomplete.length) {
            for (const detail of stat.completion.incomplete) {
                const platform = detail.platform ? `（${detail.platform === 'desktop' ? '桌面' : '手机'}）` : ''
                const message = detail.message || detail.reason
                lines.push(`   未完成：${clip(`${detail.label}${platform}：${message}`, 220)}`)
            }
            if ((stat.completion.omitted.incomplete ?? 0) > 0)
                lines.push(`   未完成：另有 ${stat.completion.omitted.incomplete} 项详见日志`)
        }
    }

    if (!options.includeCompleted && completedCount > 0)
        lines.push(`已完成账号 ${completedCount} 个（超长时省略明细，仅计数）。`)

    return lines.join('\n')
}

/** One-message PushPlus / ServerChan run summary. Keeps failed/partial accounts when trimming. */
export function formatRunSummaryForWeChat(snapshot: RunSnapshot): string {
    const full = formatWechatSummary(snapshot, { includeCompleted: true, includeIncomplete: true })
    if (full.length <= MAX_WECHAT_SUMMARY_LENGTH) return full

    const compact = formatWechatSummary(snapshot, { includeCompleted: false, includeIncomplete: true })
    if (compact.length <= MAX_WECHAT_SUMMARY_LENGTH) {
        const suffix = '\n…（内容过长，已完成账号明细已省略）'
        if (compact.length + suffix.length <= MAX_WECHAT_SUMMARY_LENGTH) return compact + suffix
        return compact
    }

    const minimal = formatWechatSummary(snapshot, { includeCompleted: false, includeIncomplete: false })
    if (minimal.length <= MAX_WECHAT_SUMMARY_LENGTH) return minimal

    const suffix = '\n…（内容过长，已截断）'
    return minimal.slice(0, MAX_WECHAT_SUMMARY_LENGTH - suffix.length) + suffix
}
