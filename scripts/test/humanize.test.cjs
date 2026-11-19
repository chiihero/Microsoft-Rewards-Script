const assert = require('node:assert/strict')
const test = require('node:test')
require('../../node_modules/ts-node/register/transpile-only.js')

const { quietWaitMs, getSearchTargetRatio } = require('../../src/util/Humanize.ts')
const { validateConfig } = require('../../src/config/Validator.ts')

function humanizeConfig(overrides = {}) {
    return {
        humanize: {
            enabled: true,
            quietHours: [{ days: ['monday'], start: '12:00', end: '14:30' }],
            searchTargetRatio: { min: 0.5, max: 0.5 },
            ...overrides
        }
    }
}

test('quiet hours return the remaining wait time inside the window', () => {
    const monday13 = new Date(2026, 10, 16, 13, 0, 0) // 2026-11-16 is a Monday
    assert.equal(monday13.getDay(), 1)
    const wait = quietWaitMs(humanizeConfig(), monday13)
    assert.ok(wait > 89 * 60_000 && wait <= 90 * 60_000, `unexpected wait ${wait}`)
})

test('quiet hours do not apply outside the window or on other days', () => {
    assert.equal(quietWaitMs(humanizeConfig(), new Date(2026, 10, 16, 15, 0, 0)), 0)
    assert.equal(quietWaitMs(humanizeConfig(), new Date(2026, 10, 17, 13, 0, 0)), 0)
})

test('quiet hours are ignored when humanize is disabled', () => {
    const config = humanizeConfig()
    config.humanize.enabled = false
    assert.equal(quietWaitMs(config, new Date(2026, 10, 16, 13, 0, 0)), 0)
})

test('oversized quiet window spanning midnight is handled', () => {
    const config = humanizeConfig({
        quietHours: [{ days: ['monday'], start: '23:00', end: '01:00' }]
    })
    const wait = quietWaitMs(config, new Date(2026, 10, 16, 23, 30, 0))
    assert.ok(wait > 89 * 60_000 && wait <= 90 * 60_000, `unexpected wait ${wait}`)
})

test('cross-midnight window still applies after midnight via the previous day', () => {
    const config = humanizeConfig({
        quietHours: [{ days: ['monday'], start: '23:00', end: '01:00' }]
    })
    const wait = quietWaitMs(config, new Date(2026, 10, 17, 0, 30, 0)) // Tuesday 00:30
    assert.ok(wait > 29 * 60_000 && wait <= 30 * 60_000, `unexpected wait ${wait}`)
})

test('day names are matched exactly, not by prefix', () => {
    const config = humanizeConfig({ quietHours: [{ days: ['s'], start: '12:00', end: '14:30' }] })
    assert.equal(quietWaitMs(config, new Date(2026, 10, 16, 13, 0, 0)), 0)
})

test('invalid clock values fall back to the default window instead of crashing', () => {
    const config = structuredClone(require('../../config.example.json'))
    config.humanize = {
        enabled: true,
        quietHours: [{ days: ['monday'], start: '25:00', end: '14:30' }],
        searchTargetRatio: { min: 0.85, max: 1 }
    }
    const parsed = validateConfig(config)
    assert.deepEqual(parsed.humanize.quietHours, [
        { days: ['monday', 'tuesday', 'wednesday', 'thursday', 'friday'], start: '12:00', end: '14:30' }
    ])
})

test('search target ratio falls back to 1 when disabled and clamps to the range', () => {
    const disabled = humanizeConfig()
    disabled.humanize.enabled = false
    assert.equal(getSearchTargetRatio(disabled), 1)
    assert.equal(getSearchTargetRatio(humanizeConfig()), 0.5)
    assert.equal(getSearchTargetRatio({}), 1)
})

test('config example passes validation with the china additions', () => {
    const config = structuredClone(require('../../config.example.json'))
    const parsed = validateConfig(config)
    assert.deepEqual(parsed.searchSettings.queryEngines.slice(0, 2), ['china', 'local'])
    assert.equal(parsed.searchSettings.chinaApi.appkey, '')
    assert.equal(parsed.webhook.pushplus.enabled, false)
    assert.equal(parsed.webhook.serverchan.enabled, false)
    assert.equal(parsed.humanize.enabled, false)
})

test('legacy config without the new sections is filled from defaults', () => {
    const config = structuredClone(require('../../config.example.json'))
    delete config.humanize
    delete config.searchSettings.chinaApi
    delete config.webhook.pushplus
    delete config.webhook.serverchan
    const parsed = validateConfig(config)
    assert.equal(parsed.searchSettings.chinaApi.appkey, '')
    assert.equal(parsed.humanize.searchTargetRatio.min, 0.85)
})

test('unknown query engine falls back to the china defaults', () => {
    const config = structuredClone(require('../../config.example.json'))
    config.searchSettings.queryEngines = ['china', 'not-a-source']
    const parsed = validateConfig(config)
    assert.deepEqual(parsed.searchSettings.queryEngines, ['china', 'local'])
})

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { shouldSkipAccountToday, markAccountCompleted } = require('../../src/util/Humanize.ts')

function withStateFile(fn) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'humanize-'))
    process.env.HUMANIZE_STATE_FILE = path.join(dir, 'state.json')
    try {
        return fn()
    } finally {
        delete process.env.HUMANIZE_STATE_FILE
        fs.rmSync(dir, { recursive: true, force: true })
    }
}

test('same-day dedupe is disabled unless explicitly enabled', () => {
    withStateFile(() => {
        const now = new Date(2026, 10, 20, 8, 0, 0)
        markAccountCompleted('a@b.com', now)
        assert.equal(shouldSkipAccountToday(humanizeConfig(), 'a@b.com', now), false)
    })
})

test('a completed account is skipped only on the same local day', () => {
    withStateFile(() => {
        const config = humanizeConfig({ skipWhenCompletedToday: true })
        const today = new Date(2026, 10, 20, 8, 0, 0)
        assert.equal(shouldSkipAccountToday(config, 'A@B.com', today), false)
        markAccountCompleted('a@b.com', today)
        assert.equal(shouldSkipAccountToday(config, 'a@b.com', today), true)
        assert.equal(shouldSkipAccountToday(config, 'other@b.com', today), false)
        assert.equal(shouldSkipAccountToday(config, 'a@b.com', new Date(2026, 10, 21, 8, 0, 0)), false)
    })
})

test('a corrupt state file is treated as empty instead of throwing', () => {
    withStateFile(() => {
        const config = humanizeConfig({ skipWhenCompletedToday: true })
        const file = process.env.HUMANIZE_STATE_FILE
        fs.mkdirSync(path.dirname(file), { recursive: true })
        fs.writeFileSync(file, '{not-json')
        assert.equal(shouldSkipAccountToday(config, 'a@b.com', new Date(2026, 10, 20, 8, 0, 0)), false)
        markAccountCompleted('a@b.com', new Date(2026, 10, 20, 8, 0, 0))
        assert.equal(shouldSkipAccountToday(config, 'a@b.com', new Date(2026, 10, 20, 8, 0, 0)), true)
    })
})
