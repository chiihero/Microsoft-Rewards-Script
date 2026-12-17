import fs from 'node:fs'
import path from 'node:path'
import type { Config } from '../config/Config'
import type { Platform } from '../logging/Logger'
import { getProjectRoot } from '../../scripts/lib/projectFiles.cjs'

const DAY_KEYS = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'] as const

type HumanizeSource = Pick<Config, 'humanize'>

function humanizeConfig(config: HumanizeSource) {
    return config.humanize
}

function enabled(config: HumanizeSource): boolean {
    return Boolean(humanizeConfig(config)?.enabled)
}

function parseHHMM(value: string): number | null {
    const match = /^(\d{1,2}):(\d{2})$/.exec(String(value).trim())
    if (!match) return null
    const hours = Number(match[1])
    const minutes = Number(match[2])
    if (hours > 23 || minutes > 59) return null
    return hours * 60 + minutes
}

function normalizeDays(days: string[] | undefined): Set<string> {
    const set = new Set<string>()
    for (const day of days ?? []) {
        const normalized = String(day).trim().toLowerCase()
        if ((DAY_KEYS as readonly string[]).includes(normalized)) set.add(normalized)
    }
    return set
}

/** 返回需要挂起的毫秒数；不在静默时段返回 0。跨午夜规则按「昨晚到今天凌晨」处理 */
export function quietWaitMs(config: HumanizeSource, now = new Date()): number {
    const rules = enabled(config) ? humanizeConfig(config)?.quietHours : undefined
    if (!rules?.length) return 0

    const todayKey = DAY_KEYS[now.getDay()] ?? ''
    const yesterdayKey = DAY_KEYS[(now.getDay() + 6) % 7] ?? ''
    const nowMinutes = now.getHours() * 60 + now.getMinutes() + now.getSeconds() / 60
    let best = Number.POSITIVE_INFINITY

    for (const rule of rules) {
        const days = normalizeDays(rule.days)
        const start = parseHHMM(rule.start)
        const end = parseHHMM(rule.end)
        if (start === null || end === null || start === end || !days.size) continue

        if (start < end) {
            if (days.has(todayKey) && nowMinutes >= start && nowMinutes < end) {
                best = Math.min(best, end - nowMinutes)
            }
            continue
        }

        // 跨午夜：晚间段属于今天，凌晨段属于昨天
        if (days.has(todayKey) && nowMinutes >= start) best = Math.min(best, 1440 - nowMinutes + end)
        if (days.has(yesterdayKey) && nowMinutes < end) best = Math.min(best, end - nowMinutes)
    }

    return Number.isFinite(best) ? Math.max(Math.round(best * 60_000), 1000) : 0
}

export async function waitForQuietHours(
    config: HumanizeSource,
    logger: { info: (platform: Platform, title: string, message: string) => void },
    signal?: AbortSignal
): Promise<void> {
    // 连续相接的多个窗口需要多轮等待；上限只是防御，正常 1-2 轮
    for (let attempt = 0; attempt < 12; attempt++) {
        signal?.throwIfAborted?.()
        const waitMs = quietWaitMs(config)
        if (waitMs <= 0) return
        const resumeAt = new Date(Date.now() + waitMs)
        const clock = `${String(resumeAt.getHours()).padStart(2, '0')}:${String(resumeAt.getMinutes()).padStart(2, '0')}`
        logger.info('main', 'HUMANIZE', `Quiet hours active; sleeping until ${clock} (humanize.quietHours)`)
        await new Promise<void>((resolve, reject) => {
            const onAbort = (): void => {
                clearTimeout(timer)
                reject(new Error('aborted while waiting for quiet hours'))
            }
            const timer = setTimeout(() => {
                signal?.removeEventListener('abort', onAbort)
                resolve()
            }, waitMs)
            signal?.addEventListener('abort', onAbort, { once: true })
        })
    }
}

/** 本次运行的目标完成比例（0-1），1 表示打满 */
export function getSearchTargetRatio(config: HumanizeSource): number {
    const range = enabled(config) ? humanizeConfig(config)?.searchTargetRatio : undefined
    if (!range) return 1
    const min = Math.min(Math.max(Number(range.min) || 0, 0), 1)
    const max = Math.min(Math.max(Number(range.max) || 0, min), 1)
    return min + Math.random() * (max - min)
}

/** 每轮 Read to Earn 的尝试篇数；Humanize 关闭时保持 V5 的 20 次上限 */
export function getReadToEarnArticleLimit(config: HumanizeSource, defaultLimit = 20): number {
    const fallback = Math.max(1, Math.floor(Number(defaultLimit) || 20))
    if (!enabled(config)) return fallback
    const range = humanizeConfig(config)?.readToEarnArticles
    if (!range) return fallback

    const rawMin = Number(range.min)
    const rawMax = Number(range.max)
    const min = Number.isFinite(rawMin) ? Math.max(1, Math.floor(rawMin)) : fallback
    const max = Number.isFinite(rawMax) ? Math.max(min, Math.floor(rawMax)) : Math.max(min, fallback)
    return min + Math.floor(Math.random() * (max - min + 1))
}

// ---------- 当天去重（skipWhenCompletedToday） ----------

/** 记录「某账户今天已成功跑完」的状态文件，可用 HUMANIZE_STATE_FILE 覆盖（便于测试） */
function stateFile(): string {
    return process.env.HUMANIZE_STATE_FILE || path.join(getProjectRoot(__dirname), 'logs', 'humanize-state.json')
}

function localDateKey(now: Date): string {
    const month = String(now.getMonth() + 1).padStart(2, '0')
    const day = String(now.getDate()).padStart(2, '0')
    return `${now.getFullYear()}-${month}-${day}`
}

function readState(): Record<string, string> {
    try {
        const raw = JSON.parse(fs.readFileSync(stateFile(), 'utf8')) as unknown
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {}
        const state: Record<string, string> = {}
        for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
            if (typeof value === 'string') state[key] = value
        }
        return state
    } catch {
        return {}
    }
}

/** 该账户今天是否已经成功跑过；配置关闭时永远返回 false */
export function shouldSkipAccountToday(config: HumanizeSource, email: string, now = new Date()): boolean {
    if (!enabled(config) || !humanizeConfig(config)?.skipWhenCompletedToday) return false
    const key = String(email).trim().toLowerCase()
    if (!key) return false
    return readState()[key] === localDateKey(now)
}

/** 账户跑完后记录日期；写失败不影响主流程 */
export function markAccountCompleted(email: string, now = new Date()): void {
    const key = String(email).trim().toLowerCase()
    if (!key) return
    try {
        const file = stateFile()
        const state = readState()
        state[key] = localDateKey(now)
        fs.mkdirSync(path.dirname(file), { recursive: true })
        fs.writeFileSync(file, `${JSON.stringify(state, null, 2)}\n`)
    } catch {
        // 状态文件写入失败不影响主流程
    }
}
