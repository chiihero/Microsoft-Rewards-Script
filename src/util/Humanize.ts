import type { Config } from '../config/Config'
import type { Platform } from '../logging/Logger'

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

function ruleAppliesToday(rule: { days?: string[] }, dayKey: string): boolean {
    return (rule.days ?? []).some(day => {
        const normalized = String(day).trim().toLowerCase()
        return normalized !== '' && dayKey.startsWith(normalized)
    })
}

/** 返回需要挂起的毫秒数；不在静默时段返回 0 */
export function quietWaitMs(config: HumanizeSource, now = new Date()): number {
    const rules = enabled(config) ? humanizeConfig(config)?.quietHours : undefined
    if (!rules?.length) return 0

    const dayKey = DAY_KEYS[now.getDay()] ?? ''
    const nowMinutes = now.getHours() * 60 + now.getMinutes() + now.getSeconds() / 60
    let best = Number.POSITIVE_INFINITY

    for (const rule of rules) {
        if (!ruleAppliesToday(rule, dayKey)) continue
        const start = parseHHMM(rule.start)
        const end = parseHHMM(rule.end)
        if (start === null || end === null || start === end) continue

        let wait = -1
        if (start < end) {
            if (nowMinutes >= start && nowMinutes < end) wait = end - nowMinutes
        } else if (nowMinutes >= start || nowMinutes < end) {
            wait = nowMinutes >= start ? 1440 - nowMinutes + end : end - nowMinutes
        }
        if (wait > 0) best = Math.min(best, wait)
    }

    return Number.isFinite(best) ? Math.max(Math.round(best * 60_000), 1000) : 0
}

export async function waitForQuietHours(
    config: HumanizeSource,
    logger: { info: (platform: Platform, title: string, message: string) => void },
    signal?: AbortSignal & { throwIfAborted?: () => void }
): Promise<void> {
    for (let attempt = 0; attempt < 3; attempt++) {
        const waitMs = quietWaitMs(config)
        if (waitMs <= 0) return
        const resumeAt = new Date(Date.now() + waitMs)
        const clock = `${String(resumeAt.getHours()).padStart(2, '0')}:${String(resumeAt.getMinutes()).padStart(2, '0')}`
        logger.info('main', 'HUMANIZE', `Quiet hours active; sleeping until ${clock} (humanize.quietHours)`)
        await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(resolve, waitMs)
            signal?.addEventListener?.(
                'abort',
                () => {
                    clearTimeout(timer)
                    reject(new Error('aborted while waiting for quiet hours'))
                },
                { once: true }
            )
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

