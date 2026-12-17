const assert = require('node:assert/strict')
const test = require('node:test')
require('../../node_modules/ts-node/register/transpile-only.js')

const { ApiReadToEarn } = require('../../src/rewards/api/actions/ApiReadToEarn.ts')
const {
    BrowserReadToEarn,
    mergeBrowserFallbackResult
} = require('../../src/rewards/browser/actions/BrowserReadToEarn.ts')
const { BrowserTaskPage } = require('../../src/browser/BrowserTaskPage.ts')
const { activityResult } = require('../../src/rewards/shared/ActivityResult.ts')

const OFFER_ID = 'ENUS_readarticle3_30points'

function readPromotion(progress = 0, max = 50) {
    return {
        name: OFFER_ID,
        attributes: {
            offerid: OFFER_ID,
            type: 'msnreadearn',
            pointprogress: String(progress),
            pointmax: String(max),
            complete: progress >= max ? 'true' : 'false'
        }
    }
}

function makeApiBot({ humanizeEnabled = false, range = { min: 7, max: 10 } } = {}) {
    const state = { progress: 0, balance: 100, submissions: [] }
    const bot = {
        isMobile: true,
        accessTokens: { mobile: 'mobile-token', desktop: '' },
        appIdentity: { channel: 'SAAndroid' },
        signal: new AbortController().signal,
        userData: { geoLocale: 'US', langCode: 'en', currentPoints: state.balance },
        config: {
            humanize: { enabled: humanizeEnabled, readToEarnArticles: range },
            searchSettings: { readDelay: { min: 0, max: 0 } }
        },
        logger: { info() {}, debug() {}, success() {}, warn() {}, error() {} },
        utils: { randomDelay: () => 0, wait: async () => {} },
        appPlatform: {
            async getDashboard() {
                return {
                    code: 0,
                    response: { balance: state.balance, promotions: [readPromotion(state.progress)] }
                }
            },
            async submitActivity(data) {
                state.submissions.push(data)
                state.progress++
                state.balance++
                return { status: 200, data: {} }
            },
            async verifyActivity() {
                return activityResult('confirmed', 'offer-progress-verified', OFFER_ID, 1)
            }
        }
    }
    return { bot, state }
}

function makeBrowserBot({ range = { min: 7, max: 10 } } = {}) {
    const state = { progress: 0, balance: 100 }
    const bot = {
        isMobile: true,
        accessTokens: { mobile: 'mobile-token', desktop: '' },
        appIdentity: { channel: 'SAAndroid' },
        signal: new AbortController().signal,
        userData: { geoLocale: 'US', langCode: 'en', currentPoints: state.balance },
        config: {
            humanize: { enabled: true, readToEarnArticles: range },
            searchSettings: { readDelay: { min: 0, max: 0 } }
        },
        logger: { info() {}, debug() {}, success() {}, warn() {}, error() {} },
        utils: { randomDelay: () => 0, wait: async () => {} },
        requirePage: () => ({}),
        appPlatform: {
            async getDashboard() {
                return {
                    code: 0,
                    response: { balance: state.balance, promotions: [readPromotion(state.progress)] }
                }
            },
            async verifyActivity() {
                return activityResult('confirmed', 'offer-progress-verified', OFFER_ID, 1)
            }
        }
    }
    return { bot, state }
}

async function withBrowserStubs(options, run) {
    const calls = { apiBudgets: [], readAttempts: 0, closed: 0 }
    const original = {
        openFeed: BrowserReadToEarn.prototype.openFeed,
        ensureFeed: BrowserReadToEarn.prototype.ensureFeed,
        findFeedArticle: BrowserReadToEarn.prototype.findFeedArticle,
        readArticle: BrowserReadToEarn.prototype.readArticle,
        apiRun: ApiReadToEarn.prototype.run,
        createTask: BrowserTaskPage.create
    }
    BrowserReadToEarn.prototype.openFeed = async () => {}
    BrowserReadToEarn.prototype.ensureFeed = async () => {}
    BrowserReadToEarn.prototype.findFeedArticle = async (_page, seen) => ({
        heading: {},
        key: `article-${seen.size + 1}`,
        title: 'Stub article'
    })
    BrowserReadToEarn.prototype.readArticle = async function () {
        calls.readAttempts++
        if (options.onRead) await options.onRead(calls.readAttempts)
    }
    ApiReadToEarn.prototype.run = async function (_promotion, maxReports) {
        calls.apiBudgets.push(maxReports)
        return options.apiResult || activityResult('confirmed', 'read-to-earn-progressed', OFFER_ID, 1)
    }
    BrowserTaskPage.create = async () => ({
        page: {},
        close: async () => {
            calls.closed++
        }
    })
    try {
        await run(calls)
    } finally {
        for (const [name, value] of Object.entries(original)) {
            if (name === 'apiRun') ApiReadToEarn.prototype.run = value
            else if (name === 'createTask') BrowserTaskPage.create = value
            else BrowserReadToEarn.prototype[name] = value
        }
    }
}

test('API Read to Earn respects an explicit report budget and the Humanize random range', async () => {
    const explicit = makeApiBot()
    const explicitResult = await new ApiReadToEarn(explicit.bot).run(readPromotion(), 3)
    assert.equal(explicit.state.submissions.length, 3)
    assert.equal(explicitResult.status, 'confirmed')
    assert.equal(explicitResult.pointsGained, 3)
    assert.equal(explicitResult.reason, 'read-to-earn-progressed')

    const randomized = makeApiBot({ humanizeEnabled: true, range: { min: 2, max: 2 } })
    const randomizedResult = await new ApiReadToEarn(randomized.bot).run(readPromotion())
    assert.equal(randomized.state.submissions.length, 2)
    assert.equal(randomizedResult.status, 'confirmed')
    assert.equal(randomizedResult.pointsGained, 2)

    const exhausted = makeApiBot()
    const exhaustedResult = await new ApiReadToEarn(exhausted.bot).run(readPromotion(), 0)
    assert.equal(exhausted.state.submissions.length, 0)
    assert.equal(exhaustedResult.status, 'unconfirmed')
    assert.equal(exhaustedResult.reason, 'read-to-earn-no-progress')
})

test('browser failures consume the shared budget and API fallback only gets the remainder', async () => {
    await withBrowserStubs(
        {
            onRead(attempt) {
                if (attempt === 2) throw new Error('simulated browser read failure')
            }
        },
        async calls => {
            const { bot, state } = makeBrowserBot({ range: { min: 3, max: 3 } })
            bot.appPlatform.getDashboard = async () => ({
                code: 0,
                response: { balance: state.balance, promotions: [readPromotion(state.progress)] }
            })
            // The first browser article succeeded; the second failed after a real attempt started.
            const originalVerify = bot.appPlatform.verifyActivity
            bot.appPlatform.verifyActivity = async (...args) => {
                state.progress = 1
                state.balance = 101
                return originalVerify(...args)
            }
            const result = await new BrowserReadToEarn(bot).run(readPromotion())
            assert.deepEqual(calls.apiBudgets, [1])
            assert.equal(calls.readAttempts, 2)
            assert.equal(calls.closed, 1)
            assert.equal(result.status, 'confirmed')
            assert.equal(result.reason, 'browser-fallback-read-to-earn-progressed')
            assert.equal(result.pointsGained, 2)
            assert.equal(result.pointsKnown, true)
        }
    )
})

test('unverified browser attempts consume the budget and an exhausted browser success stays confirmed', async () => {
    await withBrowserStubs({}, async calls => {
        const { bot, state } = makeBrowserBot({ range: { min: 3, max: 3 } })
        bot.appPlatform.getDashboard = async () => ({
            code: 0,
            response: { balance: state.balance, promotions: [readPromotion(state.progress)] }
        })
        let verifications = 0
        bot.appPlatform.verifyActivity = async () => {
            verifications++
            if (verifications === 1) {
                state.progress = 1
                return activityResult('confirmed', 'offer-progress-verified', OFFER_ID, 1)
            }
            return activityResult('unconfirmed', 'offer-progress-unchanged', OFFER_ID, 0)
        }
        const result = await new BrowserReadToEarn(bot).run(readPromotion())
        assert.deepEqual(calls.apiBudgets, [])
        assert.equal(calls.readAttempts, 3)
        assert.equal(result.status, 'confirmed')
        assert.equal(result.reason, 'read-to-earn-budget-reached')
        assert.equal(result.pointsGained, 1)
    })
})

test('browser fallback keeps failed/unconfirmed issues visible and never turns browser progress into skipped', () => {
    const skipped = mergeBrowserFallbackResult(activityResult('skipped', 'already-complete', OFFER_ID, 0), 1, 1, true)
    assert.equal(skipped.status, 'confirmed')
    assert.equal(skipped.reason, 'browser-fallback-already-complete')
    assert.equal(skipped.pointsGained, 1)

    const unconfirmed = mergeBrowserFallbackResult(
        activityResult('unconfirmed', 'read-to-earn-no-progress', OFFER_ID, 0),
        1,
        1,
        true
    )
    assert.equal(unconfirmed.status, 'unconfirmed')
    assert.equal(unconfirmed.reason, 'browser-fallback-read-to-earn-no-progress')
    assert.equal(unconfirmed.pointsGained, 1)

    const failed = mergeBrowserFallbackResult(activityResult('failed', 'activity-error', OFFER_ID, 0), 0, 0, true)
    assert.equal(failed.status, 'failed')
})
