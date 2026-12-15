const assert = require('node:assert/strict')
const test = require('node:test')
require('../../node_modules/ts-node/register/transpile-only.js')
const { Login, isCookieConsentText } = require('../../src/browser/auth/Login.ts')
const { createBot, account } = require('./rewardsPoints.fixture.cjs')

const COOKIE_ALERT =
    '我们使用可选的 Cookie，通过社交媒体连接等方式改善你在我们网站上的体验，并且根据你的在线活动投放个性化的广告。' +
    '如果你拒绝可选 Cookie，则我们将仅使用为你提供服务所必须的 Cookie。你可以单击页面底部的“管理 Cookie”更改你的选择。' +
    '隐私声明 第三方 Cookie\n接受拒绝管理 Cookie'
const REAL_ERROR = 'The account name or password that you have entered is incorrect.'

for (const [text, expected] of [
    [COOKIE_ALERT, true],
    ['We use optional cookies to improve your experience. Accept Reject Manage Cookies', true],
    [REAL_ERROR, false],
    ['Your account has been locked. Contact support.', false]
]) {
    test(`cookie consent text classification: ${expected}`, () => {
        assert.equal(isCookieConsentText(text), expected)
    })
}

function pageStub(t, { alertText = '', bannerVisible = true, emailInputVisible = false } = {}) {
    const { bot } = createBot(t)
    bot.browser.utils = { ghostClick: t.mock.fn(async () => true) }
    const page = {
        waitForLoadState: async () => {},
        waitForSelector: async selector => {
            if (selector === 'input#usernameEntry' && emailInputVisible) return {}
            if (selector === 'div[role="alert"]' && alertText) return {}
            throw new Error('selector not found')
        },
        locator: selector => {
            if (selector === '#wcpConsentBannerCtrl') {
                return { first: () => ({ isVisible: async () => bannerVisible }) }
            }
            return {
                first: () => ({ innerText: async () => '' }),
                count: async () => (alertText ? 1 : 0),
                nth: () => ({
                    innerText: async () => alertText,
                    isVisible: async () => true,
                    evaluate: async () => false
                })
            }
        },
        url: () => 'https://login.live.com/oauth20_authorize.srf?client_id=x'
    }
    return { bot, page }
}

test('issue #88: cookie consent banner is not treated as a login error', async t => {
    const { bot, page } = pageStub(t, { alertText: COOKIE_ALERT, emailInputVisible: true })
    const login = new Login(bot)

    assert.equal(await login.detectCurrentState(page), 'EMAIL_INPUT')
})

test('a real role=alert login error is still detected', async t => {
    const { bot, page } = pageStub(t, { alertText: REAL_ERROR })
    const login = new Login(bot)

    assert.equal(await login.detectCurrentState(page), 'ERROR_ALERT')
})

test('cookie consent alert in handleState is dismissed instead of aborting login', async t => {
    const { bot, page } = pageStub(t, { alertText: COOKIE_ALERT })
    const login = new Login(bot)

    assert.equal(await login.handleState('ERROR_ALERT', page, account), true)
    assert.equal(bot.browser.utils.ghostClick.mock.callCount(), 1)
    assert.match(bot.browser.utils.ghostClick.mock.calls[0].arguments[1], /wcpConsentBannerCtrl/)
})

test('a real login error still throws', async t => {
    const { bot, page } = pageStub(t, { alertText: REAL_ERROR })
    const login = new Login(bot)

    await assert.rejects(login.handleState('ERROR_ALERT', page, account), /Microsoft login error/)
    assert.equal(bot.browser.utils.ghostClick.mock.callCount(), 0)
})
