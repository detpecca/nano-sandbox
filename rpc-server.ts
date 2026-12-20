/**
 * nano-sandbox 长驻 JSON-RPC 服务端（跑在 WSL 2 / Linux 中）
 *
 * 通信协议：NDJSON over stdio（每行一条 JSON）
 * - stdin  (fd 0): 接收来自宿主机客户端的请求帧 / abort 帧
 * - stdout (fd 1): 仅用于输出严格 JSON 帧（data 流式帧 / result 响应帧）
 * - stderr (fd 2): 所有日志、警告全部走 stderr，绝不污染 stdout 协议通道！
 */

import { createInterface } from 'node:readline'
import { createSandbox } from './sandbox.ts'
import type { Sandbox, SandboxOptions } from './sandbox.ts'

// 关键防污染：把误写的 console.log 全部重定向到 stderr，保护 stdout JSON 通道
console.log = (...args: unknown[]) => console.error(...args)

interface RpcRequest {
  id: number
  method: string
  params?: Record<string, unknown>
}

const rawStdoutWrite = process.stdout.write.bind(process.stdout)

function sendFrame(frame: Record<string, unknown>): void {
  rawStdoutWrite(`${JSON.stringify(frame)}\n`)
}

let sandbox: Sandbox | undefined
const activeExecAborts = new Map<number, AbortController>()

async function handleRequest(req: RpcRequest): Promise<void> {
  const { id, method, params = {} } = req

  // 中断指令：立即触发对应正在运行的 exec 的 AbortController（不需要单独回 result）
  if (method === 'abort') {
    const targetId = Number(params.targetId ?? id)
    activeExecAborts.get(targetId)?.abort()
    return
  }

  try {
    if (method === 'init') {
      sandbox?.dispose()
      sandbox = createSandbox(params as SandboxOptions)
      sendFrame({
        id,
        type: 'result',
        ok: true,
        data: {
          backend: sandbox.backend,
          quotaBackend: sandbox.quotaBackend,
          policy: {
            workspaceDir: sandbox.policy.workspaceDir,
            readOnly: sandbox.policy.readOnly,
            protectGit: sandbox.policy.protectGit,
            overlay: sandbox.policy.overlay,
            seccomp: sandbox.policy.seccomp,
            network: sandbox.policy.network,
            timeoutMs: sandbox.policy.timeoutMs,
            maxCpuCores: sandbox.policy.maxCpuCores,
            memoryLimitBytes: sandbox.policy.memoryLimitBytes,
            maxProcesses: sandbox.policy.maxProcesses,
          },
        },
      })
      return
    }

    if (!sandbox) {
      throw new Error('沙箱尚未初始化，请先调用 init')
    }

    switch (method) {
      case 'exec': {
        const command = String(params.command ?? '')
        const args = Array.isArray(params.args) ? params.args.map(String) : []
        const timeoutMs = typeof params.timeoutMs === 'number' ? params.timeoutMs : undefined
        const ac = new AbortController()
        activeExecAborts.set(id, ac)
        try {
          const res = await sandbox.exec(command, args, {
            timeoutMs,
            signal: ac.signal,
            onData: (chunk) => {
              sendFrame({
                id,
                type: 'data',
                chunkBase64: chunk.toString('base64'),
              })
            },
          })
          sendFrame({ id, type: 'result', ok: true, data: res })
        } finally {
          activeExecAborts.delete(id)
        }
        return
      }

      case 'readFileBuffer': {
        const buf = sandbox.readFileBuffer(String(params.path ?? ''))
        sendFrame({
          id,
          type: 'result',
          ok: true,
          data: { base64: buf.toString('base64') },
        })
        return
      }

      case 'writeFile': {
        sandbox.writeFile(String(params.path ?? ''), String(params.content ?? ''))
        sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'access': {
        const mode = params.mode === 'write' ? 'write' : 'read'
        sandbox.access(String(params.path ?? ''), mode)
        sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'mkdir': {
        sandbox.mkdir(String(params.path ?? ''))
        sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'diff': {
        sendFrame({ id, type: 'result', ok: true, data: sandbox.diff() })
        return
      }

      case 'rollback': {
        sandbox.rollback()
        sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      case 'commit': {
        sendFrame({ id, type: 'result', ok: true, data: sandbox.commit() })
        return
      }

      case 'dispose': {
        sandbox.dispose()
        sandbox = undefined
        sendFrame({ id, type: 'result', ok: true, data: null })
        return
      }

      default:
        throw new Error(`未知 RPC 方法: ${method}`)
    }
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    sendFrame({
      id,
      type: 'result',
      ok: false,
      error: e.message || String(err),
      code: e.code,
    })
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity })

rl.on('line', (line) => {
  const trimmed = line.trim()
  if (!trimmed) return
  let req: RpcRequest
  try {
    req = JSON.parse(trimmed) as RpcRequest
  } catch (err) {
    console.error('[rpc-server] 收到非法 JSON 行:', trimmed, err)
    return
  }
  void handleRequest(req)
})

// 宿主机断开 stdin（如 Pi 退出）时自动清理所有正在运行的命令与 OverlayFS 临时目录
rl.on('close', () => {
  for (const ac of activeExecAborts.values()) {
    ac.abort()
  }
  activeExecAborts.clear()
  sandbox?.dispose()
  process.exit(0)
})
