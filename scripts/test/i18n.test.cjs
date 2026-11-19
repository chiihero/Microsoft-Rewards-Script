require('ts-node/register/transpile-only')
const test = require('node:test')
const assert = require('node:assert')
const { translateLogText, resetI18nCache } = require('../../src/logging/I18n.ts')

test.beforeEach(() => resetI18nCache())

test('translates the startup line and keeps numeric values intact', () => {
    const out = translateLogText('Starting Bing searches | currentBalance=15617', 'zh')
    assert.equal(out, '开始 Bing 搜索 | 当前余额=15617')
})

test('translates account summary with enum status values', () => {
    const out = translateLogText(
        'Finished account: a@b.com | pointsGained=5 | status=completed | durationSeconds=120',
        'zh'
    )
    assert.equal(out, '账户处理完成：a@b.com | 获得积分=5 | 状态=已完成 | 耗时秒=120')
})

test('translates the activity count summary sentence', () => {
    const out = translateLogText(
        'account | activities: 5 completed, 1 incomplete, 2 unavailable, 0 not applicable',
        'zh'
    )
    assert.match(out, /活动汇总：完成 5，未完成 1，不可用 2，不适用 0/)
})

test('keeps unknown sentences in English instead of dropping them', () => {
    const raw = 'Some brand new message | unknownKey=42'
    assert.equal(translateLogText(raw, 'zh'), raw)
})

test('leaves messages untouched when language is english', () => {
    const raw = 'Starting Bing searches | currentBalance=1'
    assert.equal(translateLogText(raw, 'en'), raw)
})

test('unknown reason codes are preserved verbatim', () => {
    const out = translateLogText('Finished account: x | reason=brand-new-reason', 'zh')
    assert.equal(out, '账户处理完成：x | 原因=brand-new-reason')
})

test('translation is cached but stays correct after reset', () => {
    const raw = 'Search points remaining | edge=0 | desktop=3 | mobile=0'
    assert.equal(translateLogText(raw, 'zh'), '剩余搜索积分 | Edge=0 | 桌面端=3 | 移动端=0')
    resetI18nCache()
    assert.equal(translateLogText(raw, 'zh'), '剩余搜索积分 | Edge=0 | 桌面端=3 | 移动端=0')
})
