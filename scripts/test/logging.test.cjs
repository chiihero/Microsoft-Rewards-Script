const assert = require('node:assert/strict')
const test = require('node:test')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
require('../../node_modules/ts-node/register/transpile-only.js')

const {
    MAX_WECHAT_SUMMARY_LENGTH,
    buildRunSnapshot,
    formatRunSummaryForWeChat,
    logAccountResult
} = require('../../src/logging/RunSummary.ts')
const { getRunExitCode, RunFinalizer } = require('../../src/core/RunFinalizer.ts')
const { summarizeCompletion } = require('../../src/rewards/shared/ActivityCompletion.ts')
const {
    appendLogFileLine,
    cleanOldLogFiles,
    formatLocalLogDate,
    getLogFileName,
    getLogFilePath
} = require('../../src/logging/LogFile.ts')
const { enqueueNotification, flushQueue } = require('../../src/logging/Queue.ts')

function makeStats(overrides = {}) {
    return {
        email: 'a@example.com',
        initialPoints: 100,
        finalPoints: 110,
        collectedPoints: 10,
        pointsKnown: true,
        duration: 12.3,
        success: true,
        status: 'completed',
        completion: summarizeCompletion([]),
        ...overrides
    }
}

test('run snapshot aggregates accounts and keeps failed-account reasons', () => {
    const start = new Date(2026, 11, 16, 8, 0, 0).getTime()
    const failed = makeStats({
        email: 'b@example.com',
        initialPoints: 80,
        finalPoints: 75,
        collectedPoints: -5,
        success: false,
        status: 'failed',
        error: 'important failure / token expired'
    })
    const snapshot = buildRunSnapshot(2, [makeStats(), failed], start, false, start + 10 * 60_000)
    assert.equal(snapshot.status, 'partial')
    assert.equal(snapshot.accountsProcessed, 2)
    assert.equal(snapshot.pointsGained, 5)
    assert.equal(snapshot.initialPoints, 180)
    assert.equal(snapshot.currentBalance, 185)
    assert.equal(snapshot.runtimeMinutes, 10)
    assert.equal(snapshot.completion.accounts.completed, 1)
    assert.equal(snapshot.completion.accounts.failed, 1)

    const text = formatRunSummaryForWeChat(snapshot)
    assert.match(text, /运行汇总/)
    assert.match(text, /状态：部分完成/)
    assert.match(text, /积分：\+5 \| 余额：180 → 185/)
    assert.match(text, /b@example\.com \| 失败 \| -5/)
    assert.match(text, /重要失败|important failure/)
})

test('missing results are interrupted snapshots and exit codes distinguish the outcomes', () => {
    const now = Date.now()
    const interrupted = buildRunSnapshot(2, [makeStats()], now - 60_000, true, now)
    assert.equal(interrupted.status, 'interrupted')
    assert.equal(interrupted.accountsProcessed, 1)
    assert.equal(interrupted.pointsKnown, false)
    assert.equal(getRunExitCode(interrupted), 143)

    const completed = buildRunSnapshot(1, [makeStats()], now - 60_000, false, now)
    const partial = buildRunSnapshot(1, [makeStats({ success: false, status: 'failed' })], now - 60_000, false, now)
    assert.equal(getRunExitCode(completed), 0)
    assert.equal(getRunExitCode(partial), 1)
    assert.equal(getRunExitCode(undefined), 0)
})

test('long summaries drop completed-account details before failed-account details', () => {
    const completed = Array.from({ length: 90 }, (_, index) =>
        makeStats({
            email: `completed-${String(index).padStart(3, '0')}-long-address@example.com`
        })
    )
    const failed = makeStats({
        email: 'failed@example.com',
        success: false,
        status: 'failed',
        error: 'important failure stays visible'
    })
    const snapshot = buildRunSnapshot(completed.length + 1, [...completed, failed], Date.now() - 60_000)
    assert.ok(snapshot.stats.length > 0)
    const text = formatRunSummaryForWeChat(snapshot)
    assert.ok(text.length <= MAX_WECHAT_SUMMARY_LENGTH, `summary was ${text.length} characters`)
    assert.match(text, /failed@example\.com/)
    assert.match(text, /important failure stays visible/)
    assert.match(text, /已完成账号 90 个/)
    assert.ok(!text.includes('completed-000-long-address@example.com'))
    assert.match(text, /已完成账号明细已省略/)
})

test('near-limit summaries keep their last failed detail instead of slicing a fitting message', () => {
    const completed = makeStats({
        email: 'good@example.com',
        completion: summarizeCompletion([
            {
                activity: 'good-task',
                platform: 'desktop',
                status: 'confirmed',
                reason: 'offer-progress-verified',
                message: 'ok',
                pointsGained: 1,
                pointsKnown: true
            }
        ])
    })
    const failedDetails = Array.from({ length: 20 }, (_, index) => ({
        activity: `task-${index}`,
        platform: 'desktop',
        status: 'unconfirmed',
        reason: 'not-confirmed',
        message: 'x'.repeat(167),
        pointsGained: 0,
        pointsKnown: true
    }))
    const failed = makeStats({
        email: 'failed@example.com',
        success: false,
        status: 'failed',
        error: 'outer failure',
        completion: summarizeCompletion(failedDetails, 'outer failure')
    })
    const snapshot = buildRunSnapshot(2, [completed, failed], Date.now() - 60_000)
    const text = formatRunSummaryForWeChat(snapshot)
    assert.ok(text.length <= MAX_WECHAT_SUMMARY_LENGTH)
    assert.ok(!text.includes('good@example.com'))
    assert.match(text, /Task 19（桌面）：x{167}\n已完成账号 1 个（超长时省略明细，仅计数）。$/)
    assert.ok(!text.includes('已完成账号明细已省略'))
})

test('run finalizer owns one summary, fills missing accounts and is idempotent', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'run-finalizer-'))
    const previous = process.env.HUMANIZE_STATE_FILE
    process.env.HUMANIZE_STATE_FILE = path.join(dir, 'state.json')
    try {
        const events = []
        const logger = {
            event: (...args) => events.push(args),
            error: (...args) => events.push(['error', ...args])
        }
        const bot = {
            logger,
            userData: { userName: 'MAIN' },
            activityResults: [],
            accountIssues: new Map(),
            config: { webhook: {} },
            cancellation: { signal: new AbortController().signal }
        }
        const finalizer = new RunFinalizer(bot)
        finalizer.begin(['a@example.com', 'b@example.com'], Date.now() - 60_000)
        finalizer.record(makeStats())
        const snapshot = finalizer.finalize()
        assert.equal(finalizer.finalize(), snapshot)
        assert.equal(snapshot.status, 'partial')
        assert.equal(snapshot.accountsProcessed, 2)
        assert.equal(snapshot.completion.accounts.completed, 1)
        assert.equal(snapshot.completion.accounts.failed, 1)
        assert.equal(events.filter(event => event[1] === 'RUN-END').length, 1)
        assert.equal(events.filter(event => event[1] === 'ACCOUNT-END').length, 1)
        assert.equal(getRunExitCode(snapshot), 1)
        finalizer.record(makeStats({ email: 'b@example.com' }))
        assert.equal(finalizer.finalized, snapshot)
        assert.equal(snapshot.completion.accounts.failed, 1)

        const cancelled = new RunFinalizer(bot)
        cancelled.begin(['c@example.com', 'd@example.com'], Date.now() - 60_000)
        const interrupted = cancelled.finalize({ interrupted: true, reason: 'SIGINT received' })
        assert.equal(interrupted.status, 'interrupted')
        assert.equal(interrupted.completion.accounts.cancelled, 2)
        assert.match(formatRunSummaryForWeChat(interrupted), /状态：已中断/)
        assert.equal(getRunExitCode(interrupted), 143)

        const workerFailure = new RunFinalizer(bot)
        workerFailure.begin(['a@example.com'], Date.now() - 60_000)
        workerFailure.record(makeStats())
        workerFailure.flagPartial()
        const flagged = workerFailure.finalize()
        assert.equal(flagged.status, 'partial')
        assert.equal(getRunExitCode(flagged), 1)
    } finally {
        if (previous === undefined) delete process.env.HUMANIZE_STATE_FILE
        else process.env.HUMANIZE_STATE_FILE = previous
        fs.rmSync(dir, { recursive: true, force: true })
    }
})

test('account results get a completion fallback when a worker did not attach one', () => {
    const events = []
    const bot = {
        userData: { userName: 'a@example.com' },
        activityResults: [],
        accountIssues: new Map(),
        logger: { event: (...args) => events.push(args) }
    }
    const stats = makeStats({ completion: undefined })
    logAccountResult(bot, stats)
    assert.ok(stats.completion)
    assert.equal(events[0][1], 'ACCOUNT-END')
})

test('daily log filenames separate the primary process and cluster workers', () => {
    const date = new Date(2026, 11, 16, 12, 0, 0)
    assert.equal(formatLocalLogDate(date), '2026-12-16')
    assert.equal(getLogFileName(date, null), '2026-12-16.log')
    assert.equal(getLogFileName(date, 12345), '2026-12-16.worker-12345.log')
    assert.equal(
        getLogFilePath(date, { workerPid: 12345, logDir: 'C:\\temp\\logs' }),
        path.join('C:\\temp\\logs', '2026-12-16.worker-12345.log')
    )
})

test('log file appends and retention only removes matching logs older than 90 days', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'reward-logs-'))
    try {
        const date = new Date(2026, 11, 16, 12, 0, 0)
        const file = appendLogFileLine('first line', date, { workerPid: 123, logDir: dir })
        appendLogFileLine('second line', date, { workerPid: 123, logDir: dir })
        assert.equal(path.basename(file), '2026-12-16.worker-123.log')
        assert.equal(fs.readFileSync(file, 'utf8'), 'first line\nsecond line\n')

        for (const name of [
            '2026-09-16.log',
            '2026-09-16.worker-42.log',
            '2026-09-17.log',
            '2026-09-17.worker-42.log',
            'humanize-state.json',
            '2026-09-16.txt'
        ])
            fs.writeFileSync(path.join(dir, name), 'x')
        const removed = cleanOldLogFiles(dir, date).sort()
        assert.deepEqual(removed, ['2026-09-16.log', '2026-09-16.worker-42.log'])
        assert.ok(fs.existsSync(path.join(dir, '2026-09-17.log')))
        assert.ok(fs.existsSync(path.join(dir, '2026-09-17.worker-42.log')))
        assert.ok(fs.existsSync(path.join(dir, 'humanize-state.json')))
        assert.ok(fs.existsSync(path.join(dir, '2026-09-16.txt')))
    } finally {
        fs.rmSync(dir, { recursive: true, force: true })
    }
})

test('summary notifications bypass the ordinary queue cap and are prioritized', async () => {
    const calls = []
    const queue = {
        size: 120,
        add: async (_task, options) => {
            calls.push(options)
        }
    }
    const request = { method: 'POST', url: 'https://example.invalid' }
    await enqueueNotification(queue, 'Discord', 'ordinary', 'info', request)
    await enqueueNotification(queue, 'PushPlus', 'whole summary', 'info', request, { summary: true })
    assert.equal(calls.length, 1)
    assert.equal(calls[0].priority, 20)

    const errorCalls = []
    const emptyQueue = {
        size: 0,
        add: async (_task, options) => {
            errorCalls.push(options)
        }
    }
    await enqueueNotification(emptyQueue, 'Discord', 'error', 'error', request)
    assert.equal(errorCalls[0].priority, 5)
})

test('queue flush respects its timeout for an idle source that never settles', async () => {
    const started = Date.now()
    await flushQueue({ onIdle: () => new Promise(() => {}) }, 20)
    assert.ok(Date.now() - started >= 15)
})

test('WeChat channels receive only the once-per-run summary', async () => {
    const pushPlus = require('../../src/logging/PushPlus.ts')
    const serverChan = require('../../src/logging/ServerChan.ts')
    const notifications = require('../../src/logging/Notifications.ts')
    const originalPushPlus = pushPlus.sendPushPlus
    const originalServerChan = serverChan.sendServerChan
    const calls = []
    pushPlus.sendPushPlus = async (config, content, level, options) => {
        calls.push({ channel: 'pushplus', content, level, options })
    }
    serverChan.sendServerChan = async (config, content, level, options) => {
        calls.push({ channel: 'serverchan', content, level, options })
    }
    try {
        const config = {
            pushplus: { enabled: true, token: 'test-token' },
            serverchan: { enabled: true, sendKey: 'test-key' }
        }
        await notifications.sendNotifications(config, 'ordinary log line', 'info')
        assert.equal(calls.length, 0)

        const snapshot = buildRunSnapshot(1, [makeStats()], Date.now() - 60_000)
        await notifications.sendWeChatRunSummary(config, snapshot)
        assert.deepEqual(calls.map(call => call.channel).sort(), ['pushplus', 'serverchan'])
        assert.ok(calls.every(call => call.options?.summary === true))
        assert.ok(calls.every(call => call.content.includes('Microsoft Rewards 运行汇总')))
    } finally {
        pushPlus.sendPushPlus = originalPushPlus
        serverChan.sendServerChan = originalServerChan
    }
})
