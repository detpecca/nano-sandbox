/**
 * 统一两栖沙箱客户端：
 * - 在 Linux / WSL 原生环境：直接本地调用 createSandbox()（零进程开销，事务化 reconfigure）
 * - 在 Windows 宿主机环境  ：拉起 1 个长驻 WSL 2 子进程运行 rpc-server.ts，
 *                            走 NDJSON over stdio，支持流式 onData、Esc Abort、背压控制与帧上限保护
 */

import { spawn } from 'node:child_process'
import type { ChildProcessWithoutNullStreams } from 'node:child_process'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { OverlayDiff } from './overlay.ts'
import type { ExecOptions, ExecResult, QuotaBackend, SandboxBackend, SandboxOptions } from './sandbox.ts'

const MAX_RPC_LINE_BYTES = 32 * 1024 * 1024 // 32MB 单帧硬上限

export interface SandboxInfo {
  transport: 'local' | 'wsl'
  backend: SandboxBackend
  quotaBackend: QuotaBackend
  seccompRequested: boolean
  seccompApplied: boolean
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
    maxReadFileBytes: number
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
 * 将 Windows 路径转换为 WSL POSIX 路径（完整保留合法的首尾空格！）：
 * - `\\?\D:\foo` / `D:\foo`                  -> `/mnt/d/foo`
 * - `\\wsl.localhost\<Distro>\home\u\proj`   -> `/home/u/proj`
 * - `\\wsl$\<Distro>\home\u\proj`            -> `/home/u/proj`
 * - 相对路径与已是 POSIX 的路径仅统一反斜杠为正斜杠
 */
export function windowsPathToWsl(inputPath: string): string {
  let p = inputPath
  // 剥离 Windows 扩展长路径前缀 \\?\UNC\... 与 \\?\D:\...
  if (/^\\\\\?\\UNC\\/i.test(p)) {
    p = `\\\\${p.slice(8)}`
  } else if (/^\\\\\?\\[a-zA-Z]:/.test(p)) {
    p = p.slice(4)
  }

  // 处理 WSL UNC 共享路径：\\wsl.localhost\<Distro>\... 或 \\wsl$\<Distro>\...
  const wslUncMatch = /^(?:\\\\|\/\/)(?:wsl\.localhost|wsl\$)[\\/][^\\/]+(?:[\\/](.*))?$/i.exec(p)
  if (wslUncMatch) {
    const rest = (wslUncMatch[1] ?? '').replace(/\\/g, '/').replace(/^\/+/, '')
    return rest ? `/${rest}` : '/'
  }

  // 处理标准 Windows 盘符路径：D:\foo 或 D:/foo
  const driveMatch = /^([a-zA-Z]):(?:[\\/](.*))?$/.exec(p)
  if (driveMatch) {
    const drive = driveMatch[1].toLowerCase()
    const rest = (driveMatch[2] ?? '').replace(/\\/g, '/')
    return rest ? `/mnt/${drive}/${rest}` : `/mnt/${drive}`
  }

  return p.replace(/\\/g, '/')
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
  let writeChain: Promise<void> = Promise.resolve()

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

  const handleResponseLine = (line: string) => {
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
  }

  // 实时流式字节上限按行解码器（取代 node:readline，防止无换行符异常大流撑爆内存）
  let outChunks: Buffer[] = []
  let outBytes = 0
  proc.stdout.on('data', (chunk: Buffer) => {
    let offset = 0
    while (offset < chunk.length) {
      const nlIdx = chunk.indexOf(0x0a, offset)
      if (nlIdx === -1) {
        const slice = chunk.subarray(offset)
        if (outBytes + slice.length > MAX_RPC_LINE_BYTES) {
          outChunks = []
          outBytes = 0
          failAllPending(`收到超过 ${MAX_RPC_LINE_BYTES} bytes 的异常 RPC 响应帧，已断开连接`)
          proc.kill()
          return
        }
        outChunks.push(slice)
        outBytes += slice.length
        break
      }

      const slice = chunk.subarray(offset, nlIdx)
      offset = nlIdx + 1
      if (outBytes + slice.length > MAX_RPC_LINE_BYTES) {
        outChunks = []
        outBytes = 0
        failAllPending(`收到超过 ${MAX_RPC_LINE_BYTES} bytes 的异常 RPC 响应帧，已断开连接`)
        proc.kill()
        return
      }
      outChunks.push(slice)
      outBytes += slice.length
      const fullLine = Buffer.concat(outChunks, outBytes).toString('utf-8').replace(/\r$/, '')
      outChunks = []
      outBytes = 0
      handleResponseLine(fullLine)
    }
  })

  /** 带单帧上限与 drain 背压控制的串行 stdin 写入（同时监听 close/error/exit 杜绝背压死锁） */
  function sendRaw(frame: Record<string, unknown>): Promise<void> {
    if (closed || !proc.stdin.writable) {
      return Promise.reject(new Error('WSL 沙箱守护进程已关闭'))
    }
    const payload = `${JSON.stringify(frame)}\n`
    if (Buffer.byteLength(payload, 'utf-8') > MAX_RPC_LINE_BYTES) {
      return Promise.reject(new Error(`RPC 请求帧超过上限 (${MAX_RPC_LINE_BYTES} bytes)`))
    }
    const writePromise = writeChain.then(
      () =>
        new Promise<void>((resolveWrite, rejectWrite) => {
          if (closed || !proc.stdin.writable || proc.stdin.destroyed) {
            rejectWrite(new Error('WSL 沙箱守护进程已关闭'))
            return
          }
          if (proc.stdin.write(payload)) {
            resolveWrite()
            return
          }
          const cleanup = () => {
            proc.stdin.removeListener('drain', onDrain)
            proc.stdin.removeListener('error', onFail)
            proc.stdin.removeListener('close', onFail)
            proc.removeListener('exit', onFail)
          }
          const onDrain = () => {
            cleanup()
            resolveWrite()
          }
          const onFail = () => {
            cleanup()
            rejectWrite(new Error('WSL 沙箱守护进程在写入背压等待期间已关闭'))
          }
          proc.stdin.once('drain', onDrain)
          proc.stdin.once('error', onFail)
          proc.stdin.once('close', onFail)
          proc.once('exit', onFail)
        }),
    )
    // 防止单次写入失败永久毒化后续 writeChain
    writeChain = writePromise.catch(() => {})
    return writePromise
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
        void sendRaw({ id: nextId++, method: 'abort', params: { targetId: id } }).catch(() => {
          // 进程已关闭则忽略
        })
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

      void sendRaw({ id, method, params }).catch((err) => {
        if (pending.delete(id)) {
          hooks?.signal?.removeEventListener('abort', onAbort)
          rejectPromise(err as Error)
        }
      })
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
      // 先通过 dispose 优雅通知 WSL 端 abort 全部活跃进程并等待进程组清理完成
      try {
        await Promise.race([
          call('dispose'),
          new Promise((r) => setTimeout(r, 2500)),
        ])
      } catch {
        // 忽略关闭期错误
      }
      closed = true
      proc.stdin.end()
      await new Promise<void>((resolveExit) => {
        if (proc.exitCode !== null || proc.killed) {
          resolveExit()
          return
        }
        const timer = setTimeout(() => {
          proc.kill()
          resolveExit()
        }, 1000)
        proc.once('exit', () => {
          clearTimeout(timer)
          resolveExit()
        })
      })
    },
  }
}

/** 构造本地 Linux 零延迟客户端（运行在 Linux / WSL 原生环境时使用，事务化重配置 + 优雅停机） */
async function createLocalClient(initialOptions: SandboxOptions): Promise<SandboxClient> {
  const { createSandbox } = await import('./sandbox.ts')
  let sb = createSandbox(initialOptions)
  const activeAborts = new Set<AbortController>()
  const activeTasks = new Set<Promise<void>>()
  let closed = false

  const makeInfo = (): SandboxInfo => ({
    transport: 'local',
    backend: sb.backend,
    quotaBackend: sb.quotaBackend,
    seccompRequested: sb.seccompRequested,
    seccompApplied: sb.seccompApplied,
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
      maxReadFileBytes: sb.policy.maxReadFileBytes,
      maxProcesses: sb.policy.maxProcesses,
    },
  })

  let currentInfo = makeInfo()

  return {
    get info() {
      return currentInfo
    },

    async reconfigure(options: SandboxOptions) {
      if (closed) throw new Error('沙箱已关闭')
      if (activeAborts.size > 0) {
        throw new Error(`当前有 ${activeAborts.size} 个命令正在执行，请先等待完成或中止后再重配置沙箱`)
      }
      // 事务化创建：新实例创建并过探针后，再切换引用并销毁旧实例
      const next = createSandbox(options)
      const prev = sb
      sb = next
      prev.dispose()
      currentInfo = makeInfo()
      return currentInfo
    },

    async exec(command: string, args: string[] = [], execOptions: ExecOptions = {}) {
      if (closed) throw new Error('沙箱已关闭')
      const internalAc = new AbortController()
      const externalSignal = execOptions.signal
      const onExternalAbort = () => internalAc.abort()

      if (externalSignal) {
        if (externalSignal.aborted) {
          internalAc.abort()
        } else {
          externalSignal.addEventListener('abort', onExternalAbort, { once: true })
        }
      }

      activeAborts.add(internalAc)
      let taskResolve!: () => void
      const taskDone = new Promise<void>((r) => {
        taskResolve = r
      })
      activeTasks.add(taskDone)

      try {
        return await sb.exec(command, args, {
          ...execOptions,
          signal: internalAc.signal,
        })
      } finally {
        externalSignal?.removeEventListener('abort', onExternalAbort)
        activeAborts.delete(internalAc)
        activeTasks.delete(taskDone)
        taskResolve()
      }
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
      if (activeAborts.size > 0) throw new Error('命令正在执行中，禁止并发 rollback')
      sb.rollback()
    },

    async commit() {
      if (activeAborts.size > 0) throw new Error('命令正在执行中，禁止并发 commit')
      return sb.commit()
    },

    async close() {
      if (closed) return
      closed = true
      // 主动中止全部正在运行的命令，并等待进程组清理结束后再 dispose
      for (const ac of activeAborts) {
        ac.abort()
      }
      if (activeTasks.size > 0) {
        await Promise.race([
          Promise.allSettled([...activeTasks]),
          new Promise((r) => setTimeout(r, 2500)),
        ])
      }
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
