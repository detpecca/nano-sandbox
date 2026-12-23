/**
 * nano-sandbox 长驻 JSON-RPC 服务端（跑在 WSL 2 / Linux 中）
 *
 * 通信协议：NDJSON over stdio（每行一条 JSON）
 * - stdin  (fd 0): 接收来自宿主机客户端的请求帧 / abort 帧
 * - stdout (fd 1): 仅用于输出严格 JSON 帧（data 流式帧 / result 响应帧）
 * - stderr (fd 2): 所有日志、警告全部走 stderr，绝不污染 stdout 协议通道！
 *
 * 生命周期与资源安全保证：
 * 1. 事务化 init/reconfigure：先校验无活跃 exec，再创建新沙箱探针通过后才切换并 dispose 旧实例；
 * 2. 优雅停机：stdin 关闭时先 abort 全部活跃任务、等待进程组清理与回收完成再 dispose 退出；
 * 3. 背压与帧上限：单帧上限 32MB、stdout 写入遵循 drain 背压、校验请求参数合法性。
 */

import { createSandbox } from './sandbox.ts'
import type { Sandbox, SandboxOptions } from './sandbox.ts'

// 关键防污染：把误写的 console.log 全部重定向到 stderr，保护 stdout JSON 通道
console.log = (...args: unknown[]) => console.error(...args)

const MAX_RPC_LINE_BYTES = 32 * 1024 * 1024 // 32MB 单帧硬上限（足以容纳 16MB 文件 Base64 编码）
const SHUTDOWN_DRAIN_TIMEOUT_MS = 2000

interface RpcRequest {
  id: number
  method: string
  params?: Record<string, unknown>
}

const rawStdoutWrite = process.stdout.write.bind(process.stdout)
let writeChain: Promise<void> = Promise.resolve()

/** 安全等待 stdout drain，同时监听 error/close 防止宿主机意外断开时 writeChain 永久挂死 */
function writeStdoutWithBackpressure(payload: string): Promise<void> {
  return new Promise<void>((resolve) => {
    if (!process.stdout.writable || process.stdout.destroyed) {
      resolve()
      return
    }
    if (rawStdoutWrite(payload)) {
      resolve()
      return
    }
    const cleanup = () => {
      process.stdout.removeListener('drain', onDone)
      process.stdout.removeListener('error', onDone)
      process.stdout.removeListener('close', onDone)
    }
    const onDone = () => {
      cleanup()
      resolve()
    }
    process.stdout.once('drain', onDone)
    process.stdout.once('error', onDone)
    process.stdout.once('close', onDone)
  })
}

/** 带背压等待（drain）和单帧上限保护的串行 JSON 帧发送 */
function sendFrame(frame: Record<string, unknown>): Promise<void> {
  const payload = `${JSON.stringify(frame)}\n`
  if (Buffer.byteLength(payload, 'utf-8') > MAX_RPC_LINE_BYTES) {
    const fallback = `${JSON.stringify({
      id: frame.id,
      type: 'result',
      ok: false,
      error: `RPC 响应帧超过上限 (${MAX_RPC_LINE_BYTES} bytes)`,
      code: 'EMSGSIZE',
    })}\n`
    writeChain = writeChain.then(() => writeStdoutWithBackpressure(fallback))
    return writeChain
  }

  writeChain = writeChain.then(() => writeStdoutWithBackpressure(payload))
  return writeChain
}

let sandbox: Sandbox | undefined
let shuttingDown = false
let reconfiguring = false
const activeExecAborts = new Map<number, AbortController>()
const activeExecPromises = new Set<Promise<void>>()

function buildInfoPayload(sb: Sandbox) {
  return {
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
  }
}

async function handleRequest(req: RpcRequest): Promise<void> {
  const { id, method, params = {} } = req

  // 中断指令：立即触发对应正在运行的 exec 的 AbortController
  if (method === 'abort') {
    const targetId = Number(params.targetId ?? id)
    activeExecAborts.get(targetId)?.abort()
    return
  }

  if (shuttingDown) {
    await sendFrame({ id, type: 'result', ok: false, error: 'RPC 服务端正在关闭', code: 'ESHUTDOWN' })
    return
  }

  try {
    if (method === 'init') {
      if (reconfiguring) {
        throw new Error('沙箱正在重配置中，请勿并发调用 init')
      }
      if (activeExecAborts.size > 0) {
        throw new Error(`当前有 ${activeExecAborts.size} 个命令正在执行，请先等待完成或中止后再重配置沙箱`)
      }

      reconfiguring = true
      try {
        // 事务化创建：先构造新实例并跑通全部启动探针；失败时旧 sandbox 保持完好！
        const nextSandbox = createSandbox(params as SandboxOptions)
        const prevSandbox = sandbox
        sandbox = nextSandbox
        prevSandbox?.dispose()
        await sendFrame({ id, type: 'result', ok: true, data: buildInfoPayload(nextSandbox) })
      } finally {
        reconfiguring = false
      }
      return
    }

    if (reconfiguring) {
      throw new Error('沙箱正在重配置中，请稍后重试')
    }

    if (!sandbox) {
      throw new Error('沙箱尚未初始化，请先调用 init')
    }

    switch (method) {
      case 'exec': {
        const command = String(params.command ?? '')
        if (!command) throw new Error('exec 缺少 command 参数')
        const args = Array.isArray(params.args) ? params.args.map(String) : []
        const timeoutMs = typeof params.timeoutMs === 'number' ? params.timeoutMs : undefined
        const ac = new AbortController()
        activeExecAborts.set(id, ac)
        const currentSb = sandbox

        const task = (async () => {
          try {
            const res = await currentSb.exec(command, args, {
              timeoutMs,
              signal: ac.signal,
              onData: (chunk) => {
                void sendFrame({
                  id,
                  type: 'data',
                  chunkBase64: chunk.toString('base64'),
                })
              },
            })
            await sendFrame({ id, type: 'result', ok: true, data: res })
          } catch (err) {
            const e = err as NodeJS.ErrnoException
            await sendFrame({
              id,
              type: 'result',
              ok: false,
              error: e.message || String(err),
              code: e.code,
            })
          } finally {
            activeExecAborts.delete(id)
          }
        })()

        activeExecPromises.add(task)
        void task.finally(() => activeExecPromises.delete(task))
        return
      }

      case 'readFileBuffer': {
        const buf = sandbox.readFileBuffer(String(params.path ?? ''))
        await sendFrame({
          id,
          type: 'result',
          ok: true,
          data: { base64: buf.toString('base64') },
        })
        return
      }

      case 'writeFile': {
        sandbox.writeFile(String(params.path ?? ''), String(params.content ?? ''))
        await sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'access': {
        const mode = params.mode === 'write' ? 'write' : 'read'
        sandbox.access(String(params.path ?? ''), mode)
        await sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'mkdir': {
        sandbox.mkdir(String(params.path ?? ''))
        await sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'diff': {
        await sendFrame({ id, type: 'result', ok: true, data: sandbox.diff() })
        return
      }

      case 'rollback': {
        if (activeExecAborts.size > 0) {
          throw new Error('命令正在执行中，禁止并发 rollback')
        }
        sandbox.rollback()
        await sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'commit': {
        if (activeExecAborts.size > 0) {
          throw new Error('命令正在执行中，禁止并发 commit')
        }
        await sendFrame({ id, type: 'result', ok: true, data: sandbox.commit() })
        return
      }

      case 'dispose': {
        for (const ac of activeExecAborts.values()) ac.abort()
        if (activeExecPromises.size > 0) {
          await Promise.race([
            Promise.allSettled([...activeExecPromises]),
            new Promise((r) => setTimeout(r, SHUTDOWN_DRAIN_TIMEOUT_MS)),
          ])
        }
        sandbox.dispose()
        sandbox = undefined
        await sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      default:
        throw new Error(`未知 RPC 方法: ${method}`)
    }
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    await sendFrame({
      id,
      type: 'result',
      ok: false,
      error: e.message || String(err),
      code: e.code,
    })
  }
}

function processRpcLine(line: string): void {
  const trimmed = line.trim()
  if (!trimmed) return
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch (err) {
    console.error('[rpc-server] 收到非法 JSON 行:', err)
    return
  }

  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    typeof (parsed as RpcRequest).id !== 'number' ||
    !Number.isFinite((parsed as RpcRequest).id) ||
    typeof (parsed as RpcRequest).method !== 'string' ||
    !(parsed as RpcRequest).method
  ) {
    console.error('[rpc-server] 拒绝格式无效的 RPC 请求帧')
    return
  }

  void handleRequest(parsed as RpcRequest)
}

// 实时流式字节上限按行解码器（取代 node:readline，避免无换行符的恶意大流撑爆 V8 堆内存）
let lineChunks: Buffer[] = []
let lineBytes = 0
let lineOverflowing = false

process.stdin.on('data', (chunk: Buffer) => {
  let offset = 0
  while (offset < chunk.length) {
    const nlIdx = chunk.indexOf(0x0a, offset)
    if (nlIdx === -1) {
      const slice = chunk.subarray(offset)
      if (!lineOverflowing) {
        if (lineBytes + slice.length > MAX_RPC_LINE_BYTES) {
          lineOverflowing = true
          lineChunks = []
          lineBytes = 0
          console.error(`[rpc-server] 实时拦截超长请求帧 (> ${MAX_RPC_LINE_BYTES} bytes)`)
        } else {
          lineChunks.push(slice)
          lineBytes += slice.length
        }
      }
      break
    }

    const slice = chunk.subarray(offset, nlIdx)
    offset = nlIdx + 1

    if (lineOverflowing) {
      lineOverflowing = false
      lineChunks = []
      lineBytes = 0
      continue
    }

    if (lineBytes + slice.length > MAX_RPC_LINE_BYTES) {
      lineChunks = []
      lineBytes = 0
      console.error(`[rpc-server] 拒绝超长请求帧 (> ${MAX_RPC_LINE_BYTES} bytes)`)
      continue
    }

    lineChunks.push(slice)
    lineBytes += slice.length
    const fullBuf = Buffer.concat(lineChunks, lineBytes)
    lineChunks = []
    lineBytes = 0
    const text = fullBuf.toString('utf-8').replace(/\r$/, '')
    processRpcLine(text)
  }
})

// 优雅停机：宿主机断开 stdin 时先 abort 所有活跃任务、等待进程组清理完成后再 dispose 退出
let shutdownStarted = false
const handleStdinClose = async () => {
  if (shutdownStarted) return
  shutdownStarted = true
  if (!lineOverflowing && lineBytes > 0) {
    const tail = Buffer.concat(lineChunks, lineBytes).toString('utf-8').replace(/\r$/, '')
    lineChunks = []
    lineBytes = 0
    processRpcLine(tail)
  }
  shuttingDown = true
  for (const ac of activeExecAborts.values()) {
    ac.abort()
  }
  if (activeExecPromises.size > 0) {
    await Promise.race([
      Promise.allSettled([...activeExecPromises]),
      new Promise((r) => setTimeout(r, SHUTDOWN_DRAIN_TIMEOUT_MS)),
    ])
  }
  sandbox?.dispose()
  sandbox = undefined
  await writeChain
  process.exit(0)
}

process.stdin.on('end', () => void handleStdinClose())
process.stdin.on('close', () => void handleStdinClose())
