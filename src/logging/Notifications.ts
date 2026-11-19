import type { ConfigWebhook } from '../config/Config'
import type { LogLevel } from './Logger'
import { sendDiscord, flushDiscordQueue } from './Discord'
import { sendNtfy, flushNtfyQueue } from './Ntfy'
import { sendTelegram, flushTelegramQueue } from './Telegram'
import { sendPushPlus, flushPushPlusQueue } from './PushPlus'
import { sendServerChan, flushServerChanQueue } from './ServerChan'
import { logSystemMessage } from './LogEvent'
import type { LogColor } from './LogStyle'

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
    // 国内渠道（V5-china）：直达微信，无需代理
    if (config.pushplus?.enabled && config.pushplus.token)
        requests.push(sendPushPlus(config.pushplus, content, level))
    if (config.serverchan?.enabled && config.serverchan.sendKey)
        requests.push(sendServerChan(config.serverchan, content, level))
    for (const result of await Promise.allSettled(requests))
        if (result.status === 'rejected') logSystemMessage('warn', 'NOTIFICATIONS', 'Could not queue notification.')
}

export async function flushNotifications(timeoutMs: number): Promise<void> {
    await Promise.allSettled([
        flushDiscordQueue(timeoutMs),
        flushNtfyQueue(timeoutMs),
        flushTelegramQueue(timeoutMs),
        flushPushPlusQueue(timeoutMs),
        flushServerChanQueue(timeoutMs)
    ])
}
