import type { ConfigWebhook } from '../config/Config'
import type { LogLevel } from './Logger'
import { sendDiscord, flushDiscordQueue } from './Discord'
import { sendNtfy, flushNtfyQueue } from './Ntfy'
import { sendTelegram, flushTelegramQueue } from './Telegram'
import { sendPushPlus, flushPushPlusQueue } from './PushPlus'
import { sendServerChan, flushServerChanQueue } from './ServerChan'
import { logSystemMessage } from './LogEvent'
import type { LogColor } from './LogStyle'
import { formatRunSummaryForWeChat, type RunSnapshot } from './RunSummary'

/** Long enough for the final summary plus ordinary queued pushes to drain during shutdown. */
export const NOTIFICATION_FLUSH_TIMEOUT_MS = 30000

export async function sendNotifications(
    config: ConfigWebhook,
    content: string,
    level: LogLevel,
    color?: LogColor
): Promise<void> {
    const requests: Promise<void>[] = []
    if (config.discord?.enabled && config.discord.url)
        requests.push(sendDiscord(config.discord.url, content, level, color))
    if (config.ntfy?.enabled && config.ntfy.url) requests.push(sendNtfy(config.ntfy, content, level))
    if (config.telegram?.enabled && config.telegram.botToken && config.telegram.chatId)
        requests.push(sendTelegram(config.telegram, content, level))
    for (const result of await Promise.allSettled(requests))
        if (result.status === 'rejected') logSystemMessage('warn', 'NOTIFICATIONS', 'Could not queue notification.')
}

/** WeChat channels are only used for the once-per-run summary, never for ordinary log lines. */
export async function sendWeChatRunSummary(config: ConfigWebhook, snapshot: RunSnapshot): Promise<void> {
    const requests: Promise<void>[] = []
    const content = formatRunSummaryForWeChat(snapshot)
    if (config.pushplus?.enabled && config.pushplus.token)
        requests.push(sendPushPlus(config.pushplus, content, 'info', { summary: true }))
    if (config.serverchan?.enabled && config.serverchan.sendKey)
        requests.push(sendServerChan(config.serverchan, content, 'info', { summary: true }))
    for (const result of await Promise.allSettled(requests))
        if (result.status === 'rejected')
            logSystemMessage('warn', 'NOTIFICATIONS', 'Could not deliver the run summary to WeChat.')
}

export async function flushNotifications(timeoutMs = NOTIFICATION_FLUSH_TIMEOUT_MS): Promise<void> {
    await Promise.allSettled([
        flushDiscordQueue(timeoutMs),
        flushNtfyQueue(timeoutMs),
        flushTelegramQueue(timeoutMs),
        flushPushPlusQueue(timeoutMs),
        flushServerChanQueue(timeoutMs)
    ])
}
