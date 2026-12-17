import type { HttpRequestConfig } from '../network/HttpClient'
import type { WebhookPushPlusConfig } from '../config/Config'
import type { LogLevel } from './Logger'
import { createNotificationQueue, enqueueNotification, flushQueue, type EnqueueNotificationOptions } from './Queue'

const pushPlusQueue = createNotificationQueue()

export async function sendPushPlus(
    config: WebhookPushPlusConfig,
    content: string,
    level: LogLevel,
    options: EnqueueNotificationOptions = {}
): Promise<void> {
    if (!config?.token) return

    const request: HttpRequestConfig = {
        method: 'POST',
        url: 'https://www.pushplus.plus/send',
        headers: { 'Content-Type': 'application/json' },
        data: {
            token: config.token,
            title: config.title ?? 'Microsoft-Rewards-Script',
            content,
            template: config.template ?? 'txt',
            channel: config.channel || undefined
        },
        timeout: 10000
    }

    await enqueueNotification(pushPlusQueue, 'PushPlus', content, level, request, options)
}

export function flushPushPlusQueue(timeoutMs = 5000): Promise<void> {
    return flushQueue(pushPlusQueue, timeoutMs)
}
