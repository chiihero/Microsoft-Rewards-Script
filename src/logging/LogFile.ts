import cluster from 'node:cluster'
import fs from 'node:fs'
import path from 'node:path'
import { getProjectRoot } from '../../scripts/lib/projectFiles.cjs'

export const LOG_RETENTION_DAYS = 90

const LOG_FILE_NAME_PATTERN = /^(\d{4})-(\d{2})-(\d{2})(?:\.worker-(\d+))?\.log$/
let lastCleanupDate: string | undefined

export function formatLocalLogDate(date = new Date()): string {
    const year = date.getFullYear()
    const month = String(date.getMonth() + 1).padStart(2, '0')
    const day = String(date.getDate()).padStart(2, '0')
    return `${year}-${month}-${day}`
}

export function getLogFileName(date = new Date(), workerPid: number | null | undefined = undefined): string {
    const pid = workerPid === undefined ? (cluster.isWorker ? process.pid : null) : workerPid
    return `${formatLocalLogDate(date)}${pid === null ? '' : `.worker-${pid}`}.log`
}

export function resolveLogsDir(): string {
    return path.join(getProjectRoot(__dirname), 'logs')
}

export function getLogFilePath(
    date = new Date(),
    options: { workerPid?: number | null; logDir?: string } = {}
): string {
    return path.join(options.logDir ?? resolveLogsDir(), getLogFileName(date, options.workerPid))
}

export function appendLogFileLine(
    line: string,
    date = new Date(),
    options: { workerPid?: number | null; logDir?: string } = {}
): string {
    const file = getLogFilePath(date, options)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.appendFileSync(file, `${line}\n`, 'utf8')
    return file
}

export function cleanOldLogFiles(
    logDir: string = resolveLogsDir(),
    now = new Date(),
    retentionDays = LOG_RETENTION_DAYS
): string[] {
    let entries: fs.Dirent[]
    try {
        entries = fs.readdirSync(logDir, { withFileTypes: true })
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []
        throw error
    }

    const cutoff = new Date(now.getFullYear(), now.getMonth(), now.getDate() - retentionDays).getTime()
    const removed: string[] = []
    for (const entry of entries) {
        if (!entry.isFile()) continue
        const match = LOG_FILE_NAME_PATTERN.exec(entry.name)
        if (!match) continue
        const fileDate = new Date(Number(match[1]), Number(match[2]) - 1, Number(match[3]))
        if (fileDate.getTime() >= cutoff) continue
        try {
            fs.unlinkSync(path.join(logDir, entry.name))
            removed.push(entry.name)
        } catch {
            // Log retention is best-effort and must never block the run.
        }
    }
    return removed
}

export function cleanupOldLogsIfPrimary(now = new Date()): void {
    if (!cluster.isPrimary) return
    const today = formatLocalLogDate(now)
    if (lastCleanupDate === today) return
    lastCleanupDate = today
    try {
        cleanOldLogFiles(resolveLogsDir(), now)
    } catch {
        // Log retention is best-effort and must never block the run.
    }
}
