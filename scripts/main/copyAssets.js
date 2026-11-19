import logging from '../lib/logging.cjs'
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
for (const folder of ['data', 'control-api']) {
    const source = path.join(root, 'src', folder)
    if (!fs.existsSync(source)) throw new Error(`Required build assets are missing: ${source}`)
    fs.cpSync(source, path.join(root, 'dist', folder), { recursive: true })
    logging.logMessage('BUILD', 'info', `Copied ${folder} -> dist/${folder}/`)
}

// 构建戳：让运行日志能证明"跑的是哪份代码"，避免出现 tag 对、代码不对
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))
let commit = (process.env.BUILD_COMMIT || '').trim()
if (!commit) {
    try {
        commit = execFileSync('git', ['rev-parse', '--short=7', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()
    } catch {
        // Docker 构建上下文已排除 .git，必须靠 BUILD_COMMIT 传入
        commit = 'unknown'
    }
}
const buildInfo = { version: pkg.version, commit: commit || 'unknown', builtAt: new Date().toISOString() }
fs.writeFileSync(path.join(root, 'dist', 'build-info.json'), `${JSON.stringify(buildInfo, null, 4)}\n`)
logging.logMessage('BUILD', 'info', `build-info | v${buildInfo.version}+${buildInfo.commit} | ${buildInfo.builtAt}`)
