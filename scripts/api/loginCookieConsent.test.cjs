const assert = require('node:assert/strict')
const test = require('node:test')
require('../../node_modules/ts-node/register/transpile-only.js')
const { Login, isCookieConsentBannerText } = require('../../src/browser/auth/Login.ts')
const BrowserUtils = require('../../src/browser/BrowserUtils.ts').default
const { createBot, account } = require('./rewardsPoints.fixture.cjs')

// issue #88 日志里的Cookie同意横幅原文（结尾是「接受拒绝管理 Cookie」按钮文字）
const ISSUE_BANNER_TEXT =
    '我们使用可选的 Cookie，通过社交媒体连接等方式改善你在我们网站上的体验，并且根据你的在线活动投放个性化的广告。 ' +
    '如果你拒绝可选 Cookie，则我们将仅使用为你提供服务所必须的 Cookie。 ' +
    '你可以单击页面底部的“管理 Cookie”更改你的选择。隐私声明 第三方 Cookie\n接受拒绝管理 Cookie'
const ENGLISH_BANNER_TEXT =
    'We use optional cookies to improve your experience on our website and show personalized ads. ' +
    'You can manage your choices at the bottom of the page. Privacy statement Third-party cookies\nAcceptRejectManage cookies'
const REAL_ERROR_TEXT = '你的帐户或密码不正确。请检查你的凭据并重试。'

for (const [text, expected] of [
    [ISSUE_BANNER_TEXT, true],
    [ENGLISH_BANNER_TEXT, true],
    ['我们使用 Cookie 来改善体验。接受 全部 Cookie', true],
    ['We use cookies. Reject all', true],
    [REAL_ERROR_TEXT, false],
    ['Your account or password is incorrect. Please try again.', false],
    ['需要身份验证', false],
    ['', false]
]) {
    test(`cookie consent text classification: ${expected ? 'banner' : 'error'} -> ${text.slice(0, 24)}...`, () => {
        assert.equal(isCookieConsentBannerText(text), expected)
    })
}

// role=alert 存根 - 只模拟 ERROR_ALERT 处理路径用到的 locator API
function alertPageStub(t, text) {
    const page = {
        locator: selector => {
            assert.equal(selector, 'div[role="alert"]')
            return {
                count: async () => (text === undefined ? 0 : 1),
                nth: () => ({ innerText: async () => text })
            }
        }
    }
    return page
}

function errorAlertLogin(t, text, { dismisses = true } = {}) {
    const { bot } = createBot(t)
    const page = alertPageStub(t, text)
    bot.browser.utils = {
        dismissCookieConsent: t.mock.fn(async () => dismisses)
    }
    return { bot, page, login: new Login(bot) }
}

test('issue #88 cookie banner alert is dismissed and does not abort the login', async t => {
    const { bot, page, login } = errorAlertLogin(t, ISSUE_BANNER_TEXT)

    assert.equal(await login.handleState('ERROR_ALERT', page, account), true)
    assert.equal(bot.browser.utils.dismissCookieConsent.mock.callCount(), 1)
    assert.equal(bot.logger.error.mock.callCount(), 0)
})

test('an undismissable cookie banner still continues instead of throwing', async t => {
    const { bot, page, login } = errorAlertLogin(t, ISSUE_BANNER_TEXT, { dismisses: false })

    assert.equal(await login.handleState('ERROR_ALERT', page, account), true)
    assert.equal(bot.logger.error.mock.callCount(), 0)
})

test('an English cookie banner alert is not treated as an account error', async t => {
    const { bot, page, login } = errorAlertLogin(t, ENGLISH_BANNER_TEXT)

    assert.equal(await login.handleState('ERROR_ALERT', page, account), true)
    assert.equal(bot.browser.utils.dismissCookieConsent.mock.callCount(), 1)
})

test('a real account error alert still fails the login and never touches the banner', async t => {
    const { bot, page, login } = errorAlertLogin(t, REAL_ERROR_TEXT)

    await assert.rejects(login.handleState('ERROR_ALERT', page, account), /Microsoft login error/)
    assert.equal(bot.browser.utils.dismissCookieConsent.mock.callCount(), 0)
})

test('an English real error alert still fails the login', async t => {
    const { page, login } = errorAlertLogin(t, 'Your account or password is incorrect.')

    await assert.rejects(login.handleState('ERROR_ALERT', page, account), /Microsoft login error/)
})

test('an empty alert container remains a transient state', async t => {
    const { bot, page, login } = errorAlertLogin(t, '')

    assert.equal(await login.handleState('ERROR_ALERT', page, account), true)
    assert.equal(bot.browser.utils.dismissCookieConsent.mock.callCount(), 0)
})

// Cookie同意横幅存根 - 按 dismissCookieConsent 实际访问的 locator API 建模
function consentPageStub(t, { bannerVisible = false, rejectVisible = true, dismissesOnClick = true } = {}) {
    const state = { bannerVisible }
    const ghostClick = t.mock.fn(async () => {
        if (dismissesOnClick) state.bannerVisible = false
        return true
    })
    const banner = {
        isVisible: async () => state.bannerVisible,
        waitFor: async ({ state: target }) => {
            if (target === 'hidden' && state.bannerVisible) throw new Error('banner still visible')
            return {}
        },
        locator: selector => ({
            first: () => ({
                isVisible: async () => {
                    if (!state.bannerVisible) return false
                    if (selector.includes('bnp_btn_reject')) return rejectVisible
                    if (selector.includes('bnp_btn_accept')) return !rejectVisible
                    return false
                }
            })
        })
    }
    const page = {
        locator: selector => {
            assert.match(selector, /wcpConsentBannerCtrl/)
            return { first: () => banner }
        },
        isClosed: () => false
    }
    return { page, ghostClick, state }
}

function browserUtilsWithStub(t, stub) {
    const { bot } = createBot(t)
    const utils = Object.create(BrowserUtils.prototype)
    utils.bot = bot
    utils.ghostClick = stub.ghostClick
    return { bot, utils, ...stub }
}

test('no cookie banner means no clicks and an immediate true', async t => {
    const { bot, utils, page, ghostClick } = browserUtilsWithStub(t, consentPageStub(t, { bannerVisible: false }))

    assert.equal(await utils.dismissCookieConsent(page), true)
    assert.equal(ghostClick.mock.callCount(), 0)
    assert.equal(bot.logger.warn.mock.callCount(), 0)
})

test('a visible banner is dismissed with the reject button first', async t => {
    const { bot, utils, page, ghostClick } = browserUtilsWithStub(t, consentPageStub(t, { bannerVisible: true }))

    assert.equal(await utils.dismissCookieConsent(page), true)
    assert.equal(ghostClick.mock.callCount(), 1)
    assert.match(ghostClick.mock.calls[0].arguments[1], /bnp_btn_reject/)
    assert.equal(bot.logger.debug.mock.callCount(), 1)
    assert.match(bot.logger.debug.mock.calls[0].arguments[2], /拒绝/)
})

test('a banner without a reject button falls back to accept', async t => {
    const { bot, utils, page, ghostClick } = browserUtilsWithStub(
        t,
        consentPageStub(t, { bannerVisible: true, rejectVisible: false })
    )

    assert.equal(await utils.dismissCookieConsent(page), true)
    assert.equal(ghostClick.mock.callCount(), 1)
    assert.match(ghostClick.mock.calls[0].arguments[1], /bnp_btn_accept/)
    assert.match(bot.logger.debug.mock.calls[0].arguments[2], /接受/)
})

test('an undismissable banner retries twice then reports false', async t => {
    const { bot, utils, page, ghostClick } = browserUtilsWithStub(
        t,
        consentPageStub(t, { bannerVisible: true, dismissesOnClick: false })
    )

    assert.equal(await utils.dismissCookieConsent(page), false)
    assert.equal(ghostClick.mock.callCount(), 2)
    assert.equal(bot.logger.warn.mock.callCount(), 1)
    assert.match(bot.logger.warn.mock.calls[0].arguments[2], /仍可见/)
})
