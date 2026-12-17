import type { Config } from './Config'

export const defaultConfig: Config = {
    sessionPath: 'sessions',
    headless: false,
    clusters: 1,
    rewardsMode: 'browser',
    errorDiagnostics: false,
    ensureStreakProtection: true,
    autoClaimPunchcardRewards: false,
    continueOnBotWarning: false,
    skipNonPointTasks: true,
    accountDelay: { min: '1min', max: '3min' },
    taskDelay: { min: '15sec', max: '30sec' },
    workers: {
        doDailySet: true,
        doClaimBonusPoints: true,
        doMorePromotions: true,
        doPunchCards: true,
        doAppPromotions: true,
        doDesktopSearch: true,
        doMobileSearch: true,
        doBonusSearches: false,
        doDailyCheckIn: true,
        doReadToEarn: true,
        doActivateSearchPerk: true,
        doVisualSearch: false
    },
    activities: { urlReward: true, searchOnBing: true },
    searchOnBingLocalQueries: false,
    globalTimeout: '30sec',
    searchSettings: {
        scrollRandomResults: false,
        clickRandomResults: false,
        runOnZeroPoints: false,
        maxBonusSearches: 110,
        maxSearchOnBingAttempts: 3,
        parallelSearching: false,
        clusterSearch: true,
        useAccountLocale: true,
        // v5-cn：默认国内直连词源（gmya.net 热搜 + 本地中文词库），无需代理
        queryEngines: ['china', 'local'],
        searchResultVisitTime: '10sec',
        // 国内防风控节奏：沿用 V4-cn 调优值（官方上游更激进）
        searchDelay: { min: '6min', max: '12min' },
        readDelay: { min: '6min', max: '11min' },
        chinaApi: { appkey: '' }
    },
    experimental: { blockMedia: false, edgeBrowsing: false, browserSearchApiReport: false },
    debugLogs: false,
    // v5-cn：日志默认中文（技术字段与数值保持原样）
    logLanguage: 'zh',
    consoleLogFilter: {
        enabled: false,
        mode: 'whitelist',
        levels: ['error', 'warn'],
        keywords: ['starting account', 'Fraud_UserWarning_BotScore_UX'],
        regexPatterns: []
    },
    proxy: { queryEngine: true, ignoreCertificateErrors: false },
    humanize: {
        enabled: false,
        quietHours: [{ days: ['monday', 'tuesday', 'wednesday', 'thursday', 'friday'], start: '12:00', end: '14:30' }],
        searchTargetRatio: { min: 0.85, max: 1 },
        readToEarnArticles: { min: 7, max: 10 },
        skipWhenCompletedToday: false
    },
    webhook: {
        discord: { enabled: false, url: '' },
        telegram: { enabled: false, botToken: '', chatId: '' },
        ntfy: {
            enabled: false,
            url: '',
            topic: '',
            token: '',
            title: 'Microsoft-Rewards-Script',
            tags: ['bot', 'notify'],
            priority: 3
        },
        pushplus: { enabled: false, token: '', title: 'Microsoft-Rewards-Script', template: 'txt', channel: '' },
        serverchan: { enabled: false, sendKey: '', title: 'Microsoft-Rewards-Script' },
        webhookLogFilter: {
            enabled: false,
            mode: 'whitelist',
            levels: ['error'],
            keywords: ['starting account', 'select number', 'collected', 'Fraud_UserWarning_BotScore_UX'],
            regexPatterns: []
        }
    }
}
