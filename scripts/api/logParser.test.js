import assert from 'node:assert/strict'
import test from 'node:test'

import { applyLogToRunState, createRunState, parseLogLine, summarizeRunState } from './logParser.js'

function line(user, title, message, level = 'INFO', platform = 'MAIN') {
    return `[8/6/2026, 11:20:01 AM] [${user}] [${level}] ${platform} [${title}] ${message}`
}

function apply(state, raw, receivedAt) {
    const entry = parseLogLine(raw)
    entry.receivedAt = receivedAt
    applyLogToRunState(state, entry)
    return entry
}

test('parses the logger envelope and strips ANSI formatting', () => {
    const entry = parseLogLine(`\u001b[32m${line('account.n', 'LOGIN', '开始登录流程', 'INFO', 'MOBILE')}\u001b[39m`)

    assert.equal(entry.parsed, true)
    assert.equal(entry.user, 'account.n')
    assert.equal(entry.level, 'info')
    assert.equal(entry.platform, 'MOBILE')
    assert.equal(entry.title, 'LOGIN')
    assert.equal(entry.message, '开始登录流程')
})

test('keeps account geoLocale, resolved locale, and cached region as separate fields', () => {
    const state = createRunState()

    apply(
        state,
        line(
            'account.n',
            'ACCOUNT-START',
            '开始处理账户: account.n@example.com | geoLocale: auto | locale: nl-NL | 缓存区域: NL'
        ),
        '2026-08-06T09:20:01.000Z'
    )

    assert.equal(state.accounts['account.n@example.com'].geoLocale, 'auto')
    assert.equal(state.accounts['account.n@example.com'].locale, 'nl-NL')
    assert.equal(state.accounts['account.n@example.com'].cachedRegion, 'NL')
})

test('keeps mobile and desktop browser search pools separate in earnable points', () => {
    const state = createRunState()

    apply(
        state,
        line(
            'account.n',
            'POINTS',
            '今日可赚取 | 移动端: 60 | 浏览器: 90 | App: 0 | account.n@example.com | locale: nl-NL'
        ),
        '2026-08-06T09:20:01.000Z'
    )

    assert.deepEqual(state.accounts['account.n@example.com'].earnable, {
        mobile: 60,
        browser: 90,
        app: 0
    })
})

test('attributes per-account summaries by logger user when cluster output is interleaved', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-06T09:20:01.000Z'
    )
    apply(
        state,
        line('beta', 'ACCOUNT-START', '开始处理账户: beta@example.com | geoLocale: GB | locale: en-GB'),
        '2026-08-06T09:20:02.000Z'
    )
    apply(
        state,
        line('alpha', 'SEARCH-MANAGER', '搜索汇总 | 移动端=30 | 桌面端=90 | 额外=0 | 总计=120'),
        '2026-08-06T09:20:03.000Z'
    )

    assert.deepEqual(state.accounts['alpha@example.com'].searchSummary, {
        mobile: 30,
        desktop: 90,
        bonus: 0,
        total: 120
    })
    assert.equal(state.accounts['beta@example.com'].searchSummary, null)
})

test('tracks the most recently received point update across interleaved accounts', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-06T09:20:01.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'SEARCH-BING',
            '必应搜索完成 | 获得积分=3 | 当前余额=1003 | 之前余额=1000 | 搜索次数=1 | remaining=570',
            'INFO',
            'DESKTOP'
        ),
        '2026-08-06T09:20:02.000Z'
    )
    apply(
        state,
        line('beta', 'ACCOUNT-START', '开始处理账户: beta@example.com | geoLocale: GB | locale: en-GB'),
        '2026-08-06T09:20:03.000Z'
    )
    apply(
        state,
        line(
            'beta',
            'SEARCH-BING',
            '必应搜索完成 | 获得积分=3 | 当前余额=2003 | 之前余额=2000 | 搜索次数=1 | remaining=570',
            'INFO',
            'DESKTOP'
        ),
        '2026-08-06T09:20:04.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'SEARCH-BING',
            '必应搜索完成 | 获得积分=3 | 当前余额=1006 | 之前余额=1003 | 搜索次数=1 | remaining=567',
            'INFO',
            'DESKTOP'
        ),
        '2026-08-06T09:20:05.000Z'
    )

    const summary = summarizeRunState(state)
    assert.equal(summary.live.updatedAt, '2026-08-06T09:20:05.000Z')
    assert.equal(state.accounts['alpha@example.com'].live.gained, 6)
    assert.equal(state.accounts['beta@example.com'].live.gained, 3)
})

test('recognizes every activity format used for live point accumulation', () => {
    const state = createRunState()
    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-06T09:20:00.000Z'
    )

    const events = [
        [
            'SEARCH-BING',
            '必应搜索完成 | 获得积分=3 | 当前余额=1003 | 之前余额=1000 | 搜索次数=1 | remaining=570',
            'search'
        ],
        [
            'SEARCH-BONUS',
            '必应搜索完成 | 获得积分=3 | 当前余额=1006 | 之前余额=1003 | 搜索次数=1 | progress=3/30',
            'bonus'
        ],
        ['READ-TO-EARN', '已阅读第 1/10 篇文章 | status=200 | pointsGained=3 | currentBalance=1009', 'read'],
        ['DAILY-CHECK-IN', '每日签到完成 | type=103 | pointsGained=3 | currentBalance=1012', 'checkIn'],
        [
            'CLAIM-BONUS-POINTS',
            '领取奖励积分完成 | acknowledged=true | pointsGained=3 | currentBalance=1015',
            'claimBonus'
        ],
        [
            'CLAIM-REWARD',
            '奖励已领取 | offerId=test | status=200 | pointsGained=3 | currentBalance=1018',
            'claimReward'
        ],
        ['URL-REWARD', 'UrlReward 完成 | offerId=test | pointsGained=3 | currentBalance=1021', 'urlReward'],
        ['VISUAL-SEARCH', '每日视觉搜索完成 | pointsGained=3 | currentBalance=1024 | query="test"', 'visualSearch'],
        ['APP-REWARD', 'AppReward 完成 | offerId=test | pointsGained=3 | currentBalance=1027', 'appReward'],
        ['PUNCHCARD', '任务 "test" COMPLETE | reported=6 | pointsGained=3 | currentBalance=1030', 'punchcard'],
        [
            'SEARCH-ON-BING-SEARCH',
            'SearchOnBing 活动完成 | 获得积分=3 | 当前余额=1033 | 查询="test" | 活动进度=1',
            'searchOnBing'
        ]
    ]

    events.forEach(([title, message], index) => {
        apply(state, line('alpha', title, message), `2026-08-06T09:20:${String(index + 1).padStart(2, '0')}.000Z`)
    })

    const account = state.accounts['alpha@example.com']
    assert.equal(account.live.gained, events.length * 3)
    assert.deepEqual(Object.fromEntries(events.map(([, , source]) => [source, 3])), account.live.bySource)

    apply(
        state,
        line('alpha', 'FLOW', '积分已收集 | 获得积分=40 | 现余额=1040 | 账户=alpha@example.com'),
        '2026-08-06T09:21:00.000Z'
    )
    assert.equal(account.live.gained, 40)
    assert.equal(account.live.balance, 1040)
})

test('tracks background Edge browsing progress and ETA for the correct account', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-06T09:20:00.000Z'
    )
    apply(
        state,
        line('beta', 'ACCOUNT-START', '开始处理账户: beta@example.com | geoLocale: GB | locale: en-GB'),
        '2026-08-06T09:20:01.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '开始后台 Edge 浏览活动 | offerId=DailyCheckIn_Edge | type=29 | targetMinutes=30 | reports=6 | serverIntervalMinutes=5 | jitterSeconds=5-20 | estimatedDurationMinutes=31.2',
            'INFO',
            'MOBILE'
        ),
        '2026-08-06T09:20:02.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            'Edge 浏览进度 | reportsCompleted=0/6 | reportsRemaining=6 | scheduledMinutesCovered=0/30 | nextReportInSeconds=311.4 | accepted=0 | duplicates=0 | failed=0 | elapsedMinutes=0 | estimatedRemainingMinutes=31.2',
            'INFO',
            'MOBILE'
        ),
        '2026-08-06T09:20:03.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '已提交 Edge 浏览报告 | report=1/6 | status=200 | duplicate=false | cookies=MUID,MC1 | reportsRemaining=5 | scheduledMinutesCovered=5/30 | accepted=1 | duplicates=0 | failed=0 | elapsedMinutes=5.2 | estimatedRemainingMinutes=26',
            'INFO',
            'MOBILE'
        ),
        '2026-08-06T09:25:14.000Z'
    )
    apply(
        state,
        line('alpha', 'EDGE-BROWSING', '前台活动已完成；正在等待后台 Edge 浏览活动', 'INFO', 'MOBILE'),
        '2026-08-06T09:26:00.000Z'
    )

    assert.deepEqual(state.accounts['alpha@example.com'].edgeBrowsing, {
        status: 'running',
        targetMinutes: 30,
        serverIntervalMinutes: 5,
        reportsCompleted: 1,
        reportsTotal: 6,
        reportsRemaining: 5,
        scheduledMinutesCovered: 5,
        nextReportInSeconds: null,
        estimatedRemainingMinutes: 26,
        elapsedMinutes: 5.2,
        accepted: 1,
        duplicates: 0,
        failed: 0,
        waitingForBackground: true,
        updatedAt: '2026-08-06T09:26:00.000Z'
    })
    assert.equal(state.accounts['beta@example.com'].edgeBrowsing, null)

    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '后台 Edge 浏览活动结束 | reports=6 | reportsCompleted=6/6 | reportsRemaining=0 | scheduledMinutesCovered=30/30 | serverComplete=true | accepted=6 | duplicates=0 | failed=0 | elapsedMinutes=31.2 | estimatedRemainingMinutes=0',
            'INFO',
            'MOBILE'
        ),
        '2026-08-06T09:51:14.000Z'
    )

    const finished = state.accounts['alpha@example.com'].edgeBrowsing
    assert.equal(finished.status, 'complete')
    assert.equal(finished.reportsCompleted, 6)
    assert.equal(finished.reportsRemaining, 0)
    assert.equal(finished.scheduledMinutesCovered, 30)
    assert.equal(finished.estimatedRemainingMinutes, 0)
    assert.equal(finished.elapsedMinutes, 31.2)
    assert.equal(finished.waitingForBackground, false)
})

test('marks Edge browsing complete when Microsoft completes before the local maximum report count', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-13T09:20:00.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '开始后台 Edge 浏览活动 | offerId=DailyCheckIn_Edge | type=29 | targetMinutes=30 | reports=6 | serverIntervalMinutes=5 | jitterSeconds=5-20 | estimatedDurationMinutes=31.2',
            'INFO',
            'MOBILE'
        ),
        '2026-08-13T09:20:01.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '后台 Edge 浏览活动结束 | reports=3 | reportsCompleted=3/6 | reportsRemaining=0 | scheduledMinutesCovered=15/30 | serverComplete=true | accepted=3 | duplicates=0 | failed=0 | elapsedMinutes=15.6 | estimatedRemainingMinutes=0',
            'INFO',
            'MOBILE'
        ),
        '2026-08-13T09:35:37.000Z'
    )

    const finished = state.accounts['alpha@example.com'].edgeBrowsing
    assert.equal(finished.status, 'complete')
    assert.equal(finished.reportsCompleted, 3)
    assert.equal(finished.reportsTotal, 6)
    assert.equal(finished.reportsRemaining, 0)
    assert.equal(finished.scheduledMinutesCovered, 15)
})

test('marks Edge browsing partial when the local maximum ends before Microsoft reports completion', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-13T09:20:00.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '开始后台 Edge 浏览活动 | offerId=DailyCheckIn_Edge | type=29 | targetMinutes=30 | reports=6 | serverIntervalMinutes=5 | jitterSeconds=5-20 | estimatedDurationMinutes=31.2',
            'INFO',
            'MOBILE'
        ),
        '2026-08-13T09:20:01.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'EDGE-BROWSING',
            '后台 Edge 浏览活动结束 | reports=6 | reportsCompleted=6/6 | reportsRemaining=0 | scheduledMinutesCovered=30/30 | serverComplete=false | accepted=6 | duplicates=0 | failed=0 | elapsedMinutes=31.2 | estimatedRemainingMinutes=0',
            'WARN',
            'MOBILE'
        ),
        '2026-08-13T09:51:13.000Z'
    )

    const finished = state.accounts['alpha@example.com'].edgeBrowsing
    assert.equal(finished.status, 'partial')
    assert.equal(finished.reportsCompleted, 6)
    assert.equal(finished.reportsTotal, 6)
})

// ApiSearch.ts: `开始 Bing 搜索 | 当前余额=${startBalance}` (line 19) and
// `Bing 搜索完成 | 获得积分=${totalGained} | 当前余额=... | 原余额=... | 搜索次数=...` (line 158)
test('recognizes the ApiSearch wording for search start and completion', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-13T09:20:00.000Z'
    )
    apply(
        state,
        line('alpha', 'SEARCH-BING', '开始 Bing 搜索 | 当前余额=1000', 'INFO', 'DESKTOP'),
        '2026-08-13T09:20:01.000Z'
    )
    // per-query line (ApiSearch.ts line 117) must not be counted; the session end carries the total
    apply(
        state,
        line(
            'alpha',
            'SEARCH-BING',
            '获得积分=3 | 当前余额=1003 | 查询="ms rewards" | 剩余=57 | 搜索积分=3/5',
            'INFO',
            'DESKTOP'
        ),
        '2026-08-13T09:20:02.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'SEARCH-BING',
            'Bing 搜索完成 | 获得积分=30 | 当前余额=1030 | 原余额=1000 | 搜索次数=10',
            'INFO',
            'DESKTOP'
        ),
        '2026-08-13T09:20:03.000Z'
    )

    const account = state.accounts['alpha@example.com']
    assert.equal(account.live.balance, 1030)
    assert.equal(account.live.gained, 30)
    assert.deepEqual(account.live.bySource, { search: 30 })
    assert.equal(account.live.lastUpdateTs, '2026-08-13T09:20:03.000Z')
})

// ApiSearch.ts bonus session end: `加成搜索刷分 完成/中止 (${reason}) | 获得积分=... | 当前余额=... | progress=... | 搜索次数=...`
// (line 258, title SEARCH-BONUS) duplicates the SearchManager.bonusMobile rollup
// `奖励搜索汇总 | 获得积分=... | 当前余额=...` (SearchManager.ts line 97, title SEARCH-MANAGER),
// so only the rollup is counted to keep the bonus from being added twice.
test('counts the bonus search once via the SearchManager rollup in both search modes', () => {
    const state = createRunState()

    apply(
        state,
        line('alpha', 'ACCOUNT-START', '开始处理账户: alpha@example.com | geoLocale: US | locale: en-US'),
        '2026-08-13T09:30:00.000Z'
    )
    apply(
        state,
        line(
            'alpha',
            'SEARCH-BONUS',
            '加成搜索刷分 完成 (活动完成) | 获得积分=15 | 当前余额=1045 | progress=3/3 | 搜索次数=10',
            'INFO',
            'MOBILE'
        ),
        '2026-08-13T09:30:01.000Z'
    )
    apply(
        state,
        line('alpha', 'SEARCH-MANAGER', '奖励搜索汇总 | 获得积分=15 | 当前余额=1045'),
        '2026-08-13T09:30:02.000Z'
    )

    let account = state.accounts['alpha@example.com']
    assert.equal(account.live.gained, 15)
    assert.deepEqual(account.live.bySource, { bonus: 15 })
    assert.equal(account.live.balance, 1045)
    assert.equal(account.live.lastUpdateTs, '2026-08-13T09:30:02.000Z')

    apply(
        state,
        line(
            'alpha',
            'SEARCH-BONUS',
            '加成搜索刷分 中止 (达到最大加成搜索次数) | 获得积分=9 | 当前余额=1054 | progress=3/5 | 搜索次数=15',
            'INFO',
            'MOBILE'
        ),
        '2026-08-13T09:30:03.000Z'
    )
    apply(
        state,
        line('alpha', 'SEARCH-MANAGER', '奖励搜索汇总 | 获得积分=9 | 当前余额=1054'),
        '2026-08-13T09:30:04.000Z'
    )

    account = state.accounts['alpha@example.com']
    assert.equal(account.live.gained, 24)
    assert.deepEqual(account.live.bySource, { bonus: 24 })
    assert.equal(account.live.balance, 1054)
    assert.equal(account.live.lastUpdateTs, '2026-08-13T09:30:04.000Z')
})
