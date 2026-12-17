import cluster from 'node:cluster'
import type { BotContext } from './BotContext'
import type { AccountStats } from './RunTypes'
import {
    buildRunSnapshot,
    formatRunSummaryForWeChat,
    logAccountResult,
    logRunResult,
    type RunSnapshot
} from '../logging/RunSummary'
import { sendWeChatRunSummary } from '../logging/Notifications'
import { markAccountCompleted } from '../util/Humanize'

export interface FinalizeRunOptions {
    interrupted?: boolean
    reason?: string
}

function accountKey(email: string): string {
    return email.trim().toLowerCase()
}

function abortReason(signal: AbortSignal): string | undefined {
    if (!signal.aborted) return undefined
    const reason = signal.reason as unknown
    if (reason instanceof Error) return reason.message
    return typeof reason === 'string' && reason ? reason : 'Run cancelled'
}

/**
 * The primary process is the only owner of the run totals. Workers report stats and
 * never write the final summary. Once finalized, later records are intentionally ignored.
 */
export class RunFinalizer {
    private readonly primary = cluster.isPrimary
    private expectedEmails: string[] | null = null
    private runStartTime = 0
    private readonly stats = new Map<string, AccountStats>()
    private snapshot: RunSnapshot | null = null
    private forcedPartial = false

    constructor(private readonly bot: BotContext) {}

    get isPrimary(): boolean {
        return this.primary
    }

    get finalized(): RunSnapshot | null {
        return this.snapshot
    }

    /** Called by the primary only, immediately before accounts start running. */
    begin(emails: readonly string[], runStartTime: number): void {
        if (!this.primary) return
        if (this.expectedEmails) throw new Error('RunFinalizer has already begun for this process')
        this.expectedEmails = emails.map(email => String(email))
        this.runStartTime = runStartTime
        this.stats.clear()
        this.snapshot = null
        this.forcedPartial = false
    }

    /** Record a first result for an expected account. Late/duplicate results are ignored. */
    record(stats: AccountStats): void {
        if (!this.primary || !this.expectedEmails || this.snapshot) return
        const key = accountKey(stats.email)
        if (!this.expectedEmails.some(email => accountKey(email) === key) || this.stats.has(key)) return
        this.stats.set(key, stats)
    }

    /** Primary-side placeholder for an account that never reported its own result. */
    recordMissing(email: string, error: string, status: 'failed' | 'cancelled' = 'failed'): void {
        if (!this.primary || !this.expectedEmails || this.snapshot) return
        const key = accountKey(email)
        if (!this.expectedEmails.some(item => accountKey(item) === key) || this.stats.has(key)) return
        const stats: AccountStats = {
            email,
            initialPoints: 0,
            finalPoints: 0,
            collectedPoints: 0,
            pointsKnown: false,
            duration: 0,
            success: false,
            status,
            error
        }
        this.stats.set(key, stats)
        try {
            logAccountResult(this.bot, stats)
        } catch (error) {
            this.bot.logger.warn(
                'main',
                'RUN-SUMMARY',
                `Could not log a missing account result: ${error instanceof Error ? error.message : String(error)}`
            )
        }
    }

    /** A worker exited abnormally even though every assigned account may have reported success. */
    flagPartial(): void {
        if (this.primary && this.expectedEmails && !this.snapshot) this.forcedPartial = true
    }

    /**
     * Idempotent. Logs exactly one RUN-END, files the one WeChat summary and returns
     * the immutable snapshot. No network await happens here; the caller flushes queues.
     */
    finalize(options: FinalizeRunOptions = {}): RunSnapshot | undefined {
        if (!this.primary || !this.expectedEmails) return undefined
        if (this.snapshot) return this.snapshot

        const interrupted = Boolean(options.interrupted) || this.bot.cancellation.signal.aborted
        const reason = options.reason ?? abortReason(this.bot.cancellation.signal)
        const missingReason = interrupted
            ? `Run interrupted before this account reported a result${reason ? `: ${reason}` : ''}`
            : 'Account result was not reported'
        for (const email of this.expectedEmails)
            this.recordMissing(email, missingReason, interrupted ? 'cancelled' : 'failed')

        const orderedStats = this.expectedEmails.map(email => this.stats.get(accountKey(email))!)
        const snapshot = buildRunSnapshot(
            this.expectedEmails.length,
            orderedStats,
            this.runStartTime,
            interrupted,
            Date.now()
        )
        if (this.forcedPartial && snapshot.status === 'completed') snapshot.status = 'partial'
        this.snapshot = snapshot

        try {
            logRunResult(this.bot.logger, snapshot)
        } catch (error) {
            this.bot.logger.error(
                'main',
                'RUN-SUMMARY',
                `Could not emit the run summary: ${error instanceof Error ? error.message : String(error)}`
            )
        }
        for (const stats of orderedStats) {
            if (stats.status !== 'completed' || !stats.success) continue
            try {
                markAccountCompleted(stats.email)
            } catch (error) {
                this.bot.logger.warn(
                    'main',
                    'HUMANIZE',
                    `Could not mark an account as completed: ${error instanceof Error ? error.message : String(error)}`
                )
            }
        }

        try {
            void sendWeChatRunSummary(this.bot.config.webhook, snapshot).catch(error => {
                this.bot.logger.error(
                    'main',
                    'RUN-SUMMARY',
                    `Could not queue the run summary: ${error instanceof Error ? error.message : String(error)}`
                )
            })
        } catch (error) {
            this.bot.logger.error(
                'main',
                'RUN-SUMMARY',
                `Could not queue the run summary: ${error instanceof Error ? error.message : String(error)}`
            )
        }
        return snapshot
    }
}

export function getRunExitCode(snapshot: RunSnapshot | undefined, fallback = 0): number {
    if (!snapshot) return fallback
    if (snapshot.status === 'completed') return 0
    if (snapshot.status === 'interrupted') return 143
    return 1
}

export { formatRunSummaryForWeChat }
