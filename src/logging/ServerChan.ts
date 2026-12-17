import type { HttpRequestConfig } from '../network/HttpClient'
import type { WebhookServerChanConfig } from '../config/Config'
import type { LogLevel } from './Logger'
import { createNotificationQueue, enqueueNotification, flushQueue, type EnqueueNotificationOptions } from './Queue'

const serverChanQueue = createNotificationQueue()

export async function sendServerChan(
    config: WebhookServerChanConfig,
    content: string,
    level: LogLevel,
    options: EnqueueNotificationOptions = {}
): Promise<void> {
    if (!config?.sendKey) return

    const request: HttpRequestConfig = {
        method: 'POST',
        url: `https://sctapi.ftqq.com/${config.sendKey}.send`,
        headers: { 'Content-Type': 'application/json' },
        data: {
            title: config.title ?? 'Microsoft-Rewards-Script',
            desp: content
        },
        timeout: 10000
    }

    await enqueueNotification(serverChanQueue, 'ServerChan', content, level, request, options)
}

export function flushServerChanQueue(timeoutMs = 5000): Promise<void> {
    return flushQueue(serverChanQueue, timeoutMs)
}
