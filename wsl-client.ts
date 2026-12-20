/**
 * 统一两栖沙箱客户端：
 * - 在 Linux / WSL 原生环境：直接本地调用 createSandbox()（零进程开销）
 * - 在 Windows 宿主机环境  ：拉起 1 个长驻 WSL 2 子进程运行 rpc-server.ts，
 *                            走 NDJSON over stdio，支持流式 onData、Esc Abort 与路径自动转换
 */

import { spawn } from 'node:child_process'
import type { ChildProcessWithoutNullStreams } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import type { OverlayDiff } from './overlay.ts'
import type { ExecOptions, ExecResult, QuotaBackend, SandboxBackend, SandboxOptions } from './sandbox.ts'

export interface SandboxInfo {
  transport: 'local' | 'wsl'
  backend: SandboxBackend
  quotaBackend: QuotaBackend
  policy: {
    workspaceDir: string
    readOnly: boolean
    protectGit: boolean
    overlay: boolean
    seccomp: boolean
    network: unknown
    timeoutMs: number
    maxCpuCores: number
    memoryLimitBytes: number
    maxProcesses: number
  }
}

export interface SandboxClient {
  readonly info: SandboxInfo
  reconfigure(options: SandboxOptions): Promise<SandboxInfo>
  exec(command: string, args?: string[], execOptions?: ExecOptions): Promise<ExecResult>
  readFileBuffer(targetPath: string): Promise<Buffer>
  writeFile(targetPath: string, content: string): Promise<void>
  access(targetPath: string, mode?: 'read' | 'write'): Promise<void>
  mkdir(targetPath: string): Promise<void>
  diff(): Promise<OverlayDiff>
  rollback(): Promise<void>
  commit(): Promise<OverlayDiff>
  close(): Promise<void>
}

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url))
const RPC_SERVER_HOST_PATH = resolve(CURRENT_DIR, 'rpc-server.ts')

/**
 * 将 Windows 路径转换为 WSL /mnt/<drive>/... 路径；
 * 相对路径与已是 POSIX 的路径仅统一斜杠，保持语义不变。
 */
export function windowsPathToWsl(inputPath: string): string {
  const trimmed = inputPath.trim()
  // 处理像 D:\foo\bar 或 D:/foo/bar 或 D:
  const driveMatch = /^([a-zA-Z]):(?:[\\/](.*))?$/.exec(trimmed)
  if (driveMatch) {
    const drive = driveMatch[1].toLowerCase()
    const rest = (driveMatch[2] ?? '').replace(/\\/g, '/')
    return rest ? `/mnt/${drive}/${rest}` : `/mnt/${drive}`
  }
  return trimmed.replace(/\\/g, '/')
}

/** 构造远程 WSL 的 NDJSON 长驻客户端 */
async function createWslRpcClient(
  initialOptions: SandboxOptions,
  distro: string,
): Promise<SandboxClient> {
  const wslServerScript = windowsPathToWsl(RPC_SERVER_HOST_PATH)
  const escapedScript = wslServerScript.replace(/'/g, "'\\''")

  const proc: ChildProcessWithoutNullStreams = spawn(
    'wsl',
    [
      '-d',
      distro,
      '--',
      'bash',
      '-lc',
      `export PATH="$HOME/.local/node/bin:$PATH"; exec node '${escapedScript}'`,
    ],
    {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    },
  )

  let nextId = 1
  const pending = new Map<
    number,
    {
      resolve: (data: any) => void
      reject: (err: Error) => void
      onData?: (chunk: Buffer) => void
    }
  >()
  const stderrLines: string[] = []
  let closed = false

  proc.stderr.on('data', (chunk: Buffer) => {
    const text = chunk.toString('utf-8').trim()
    if (text) {
      stderrLines.push(text)
      if (stderrLines.length > 20) stderrLines.shift()
    }
  })

  const failAllPending = (reason: string) => {
    for (const entry of pending.values()) {
      entry.reject(new Error(reason))
    }
    pending.clear()
  }

  proc.on('error', (err) => {
    closed = true
    failAllPending(`WSL 沙箱守护进程启动失败: ${err.message}`)
  })

  proc.on('exit', (code, signal) => {
    closed = true
    const tail = stderrLines.length > 0 ? ` (${stderrLines.slice(-3).join(' | ')})` : ''
    failAllPending(`WSL 沙箱守护进程异常退出 (code=${code}, signal=${signal})${tail}`)
  })

  const rl = createInterface({ input: proc.stdout, crlfDelay: Infinity })
  rl.on('line', (line) => {
    const trimmed = line.trim()
    if (!trimmed) return
    let msg: any
    try {
      msg = JSON.parse(trimmed)
    } catch {
      return
    }
    const entry = pending.get(msg.id)
    if (!entry) return

    if (msg.type === 'data' && typeof msg.chunkBase64 === 'string') {
      entry.onData?.(Buffer.from(msg.chunkBase64, 'base64'))
      return
    }

    if (msg.type === 'result') {
      pending.delete(msg.id)
      if (msg.ok) {
        entry.resolve(msg.data)
      } else {
        const err = new Error(msg.error || 'WSL 沙箱执行出错') as NodeJS.ErrnoException
        if (msg.code) err.code = msg.code
        entry.reject(err)
      }
    }
  })

  function sendRaw(frame: Record<string, unknown>): void {
    if (closed || !proc.stdin.writable) {
      throw new Error('WSL 沙箱守护进程已关闭')
    }
    proc.stdin.write(`${JSON.stringify(frame)}\n`)
  }

  function call<T>(
    method: string,
    params?: Record<string, unknown>,
    hooks?: { onData?: (chunk: Buffer) => void; signal?: AbortSignal },
  ): Promise<T> {
    return new Promise<T>((resolvePromise, rejectPromise) => {
      if (closed) {
        rejectPromise(new Error('WSL 沙箱守护进程已关闭'))
        return
      }
      const id = nextId++
      const onAbort = () => {
        try {
          sendRaw({ id: nextId++, method: 'abort', params: { targetId: id } })
        } catch {
          // 进程已关闭则忽略
        }
      }

      if (hooks?.signal) {
        if (hooks.signal.aborted) {
          onAbort()
        } else {
          hooks.signal.addEventListener('abort', onAbort, { once: true })
        }
      }

      pending.set(id, {
        onData: hooks?.onData,
        resolve: (data) => {
          hooks?.signal?.removeEventListener('abort', onAbort)
          resolvePromise(data as T)
        },
        reject: (err) => {
          hooks?.signal?.removeEventListener('abort', onAbort)
          rejectPromise(err)
        },
      })

      try {
        sendRaw({ id, method, params })
      } catch (err) {
        pending.delete(id)
        hooks?.signal?.removeEventListener('abort', onAbort)
        rejectPromise(err as Error)
      }
    })
  }

  function translateOptions(options: SandboxOptions): SandboxOptions {
    return {
      ...options,
      workspaceDir: options.workspaceDir ? windowsPathToWsl(options.workspaceDir) : undefined,
    }
  }

  let currentInfo: SandboxInfo
  try {
    const initData = await call<Omit<SandboxInfo, 'transport'>>(
      'init',
      translateOptions(initialOptions) as Record<string, unknown>,
    )
    currentInfo = { transport: 'wsl', ...initData }
  } catch (err) {
    proc.kill()
    throw err
  }

  return {
    get info() {
      return currentInfo
    },

    async reconfigure(options: SandboxOptions) {
      const initData = await call<Omit<SandboxInfo, 'transport'>>(
        'init',
        translateOptions(options) as Record<string, unknown>,
      )
      currentInfo = { transport: 'wsl', ...initData }
      return currentInfo
    },

    exec(command: string, args: string[] = [], execOptions: ExecOptions = {}) {
      if (execOptions.signal?.aborted) {
        return Promise.resolve({
          status: 'aborted',
          backend: currentInfo.backend,
          quotaBackend: currentInfo.quotaBackend,
          exitCode: null,
          signal: null,
          stdout: '',
          stderr: '',
          stdoutTruncated: false,
          stderrTruncated: false,
          timedOut: false,
          aborted: true,
        })
      }
      return call<ExecResult>(
        'exec',
        { command, args, timeoutMs: execOptions.timeoutMs },
        { onData: execOptions.onData, signal: execOptions.signal },
      )
    },

    async readFileBuffer(targetPath: string) {
      const res = await call<{ base64: string }>('readFileBuffer', {
        path: windowsPathToWsl(targetPath),
      })
      return Buffer.from(res.base64, 'base64')
    },

    async writeFile(targetPath: string, content: string) {
      await call('writeFile', { path: windowsPathToWsl(targetPath), content })
    },

    async access(targetPath: string, mode: 'read' | 'write' = 'read') {
      await call('access', { path: windowsPathToWsl(targetPath), mode })
    },

    async mkdir(targetPath: string) {
      await call('mkdir', { path: windowsPathToWsl(targetPath) })
    },

    diff() {
      return call<OverlayDiff>('diff')
    },

    async rollback() {
      await call('rollback')
    },

    commit() {
      return call<OverlayDiff>('commit')
    },

    async close() {
      if (closed) return
      try {
        await call('dispose')
      } catch {
        // 忽略关闭期错误
      }
      closed = true
      proc.stdin.end()
      proc.kill()
    },
  }
}

/** 构造本地 Linux 零延迟客户端（运行在 Linux / WSL 原生环境时使用） */
async function createLocalClient(initialOptions: SandboxOptions): Promise<SandboxClient> {
  const { createSandbox } = await import('./sandbox.ts')
  let sb = createSandbox(initialOptions)

  const makeInfo = (): SandboxInfo => ({
    transport: 'local',
    backend: sb.backend,
    quotaBackend: sb.quotaBackend,
    policy: {
      workspaceDir: sb.policy.workspaceDir,
      readOnly: sb.policy.readOnly,
      protectGit: sb.policy.protectGit,
      overlay: sb.policy.overlay,
      seccomp: sb.policy.seccomp,
      network: sb.policy.network,
      timeoutMs: sb.policy.timeoutMs,
      maxCpuCores: sb.policy.maxCpuCores,
      memoryLimitBytes: sb.policy.memoryLimitBytes,
      maxProcesses: sb.policy.maxProcesses,
    },
  })

  let currentInfo = makeInfo()

  return {
    get info() {
      return currentInfo
    },

    async reconfigure(options: SandboxOptions) {
      sb.dispose()
      sb = createSandbox(options)
      currentInfo = makeInfo()
      return currentInfo
    },

    exec(command: string, args: string[] = [], execOptions: ExecOptions = {}) {
      return sb.exec(command, args, execOptions)
    },

    async readFileBuffer(targetPath: string) {
      return sb.readFileBuffer(targetPath)
    },

    async writeFile(targetPath: string, content: string) {
      sb.writeFile(targetPath, content)
    },

    async access(targetPath: string, mode: 'read' | 'write' = 'read') {
      sb.access(targetPath, mode)
    },

    async mkdir(targetPath: string) {
      sb.mkdir(targetPath)
    },

    async diff() {
      return sb.diff()
    },

    async rollback() {
      sb.rollback()
    },

    async commit() {
      return sb.commit()
    },

    async close() {
      sb.dispose()
    },
  }
}

/**
 * 统一入口：在 Windows 下自动桥接 WSL 2，在 Linux 下直接本地运行。
 */
export async function createSandboxClient(
  options: SandboxOptions = {},
  wslOptions?: { distro?: string },
): Promise<SandboxClient> {
  if (process.platform === 'win32') {
    const distro = wslOptions?.distro ?? process.env.NANO_SANDBOX_WSL_DISTRO ?? 'Ubuntu'
    return createWslRpcClient(options, distro)
  }
  return createLocalClient(options)
}
