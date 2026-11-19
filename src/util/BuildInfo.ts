import fs from 'node:fs'
import path from 'node:path'

export interface BuildInfo {
    version: string
    commit: string
    builtAt: string
}

let cached: BuildInfo | null | undefined

/** 读取构建时写入的 dist/build-info.json；源码直跑（ts-node）时通常不存在，返回 null。 */
export function readBuildInfo(): BuildInfo | null {
    if (cached !== undefined) return cached
    try {
        const file = path.join(__dirname, '..', 'build-info.json')
        const parsed: unknown = JSON.parse(fs.readFileSync(file, 'utf8'))
        if (parsed && typeof parsed === 'object') {
            const raw = parsed as Record<string, unknown>
            const version = typeof raw.version === 'string' ? raw.version : ''
            if (version) {
                cached = {
                    version,
                    commit: typeof raw.commit === 'string' ? raw.commit : '',
                    builtAt: typeof raw.builtAt === 'string' ? raw.builtAt : ''
                }
                return cached
            }
        }
    } catch {
        // build-info.json 缺失或损坏时退回 package.json 版本，不阻断启动
    }
    cached = null
    return cached
}

/** 形如 4.3.4 或 4.3.4+abc1234；commit 未知时只返回版本号 */
export function formatBuildVersion(fallbackVersion: string): string {
    const info = readBuildInfo()
    if (!info) return fallbackVersion
    const commit = info.commit && info.commit !== 'unknown' ? `+${info.commit.slice(0, 7)}` : ''
    return `${info.version}${commit}`
}

/** 构建时间，用于确认容器里跑的是哪次构建；没有则返回空串 */
export function formatBuildTime(): string {
    const info = readBuildInfo()
    if (!info?.builtAt) return ''
    const parsed = Date.parse(info.builtAt)
    if (!Number.isFinite(parsed)) return info.builtAt
    return new Date(parsed).toISOString().replace('T', ' ').slice(0, 16) + 'Z'
}
