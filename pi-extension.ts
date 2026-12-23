/**
 * nano-sandbox Pi Coding Agent Extension (v1.3)
 *
 * 默认安全策略：
 * - 工作区直接可写（overlay: false，.git 目录自动只读锁死，宿主机其他盘/目录彻底隐身）
 * - 默认彻底断网（network: false，可通过 ~/.pi/agent/nano-sandbox.json 或 /sandbox-net 动态放行）
 * - Windows 上自动通过长驻 WSL 2 守护进程运行 bwrap + Cgroups v2 + Seccomp-BPF；
 *   Linux / WSL 上零延迟本地直连运行。
 *
 * 内置斜杠命令：
 * - /sandbox-status       查看隔离状态、配额、网络与配置文件摘要
 * - /sandbox-off / -on    一键临时暂停 / 恢复沙箱（方便临时允许宿主机操作如 git push）
 * - /sandbox-git          一键切换 .git 只读保护（🔒 ↔ 🔓）
 * - /sandbox-ro           一键切换工作区只读模式
 * - /sandbox-net          查看或动态切换网络白名单（off / allow / preset dev|github|python|npm / clear）
 * - /sandbox-overlay      一键开关 OverlayFS 透明描图纸模式
 * - /sandbox-diff         查看透明纸未落盘改动
 * - /sandbox-rollback     一键撕掉透明纸还原工作区
 * - /sandbox-commit       确认后将透明纸改动落盘回原项目
 * - /sandbox-init-config  一键在 ~/.pi/agent/nano-sandbox.json 生成配置模板
 */

import { existsSync, lstatSync, readlinkSync, realpathSync } from 'node:fs'
import path from 'node:path'
import type {
  BashOperations,
  EditOperations,
  ExtensionAPI,
  ExtensionContext,
  ReadOperations,
  WriteOperations,
} from '@earendil-works/pi-coding-agent'
import {
  createBashToolDefinition,
  createEditToolDefinition,
  createReadToolDefinition,
  createWriteToolDefinition,
  getAgentDir,
} from '@earendil-works/pi-coding-agent'
import {
  getDefaultGlobalConfigPath,
  loadSandboxConfig,
  NETWORK_HOST_PRESETS,
  writeStarterConfig,
} from './config.ts'
import type { LoadedConfigResult } from './config.ts'
import type { OverlayDiff } from './overlay.ts'
import type { NetworkPolicy } from './policy.ts'
import type { GatewayRoute, NetworkProxyConfig } from './proxy.ts'
import type { SandboxOptions } from './sandbox.ts'
import { createSandboxClient } from './wsl-client.ts'
import type { SandboxClient, SandboxInfo } from './wsl-client.ts'

const IMAGE_MIME_BY_EXT: Record<string, string> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
}

const SIGNAL_NUMBERS: Record<string, number> = {
  SIGHUP: 1,
  SIGINT: 2,
  SIGQUIT: 3,
  SIGKILL: 9,
  SIGTERM: 15,
  SIGXCPU: 24,
  SIGXFSZ: 25,
}

function escapeSingleQuotes(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

const GUARDED_BUILTIN_TOOLS = new Set(['read', 'write', 'edit', 'bash', 'powershell', 'grep', 'find', 'ls'])
const HOST_SEARCH_TOOLS = new Set(['grep', 'find', 'ls'])

/** 穿透软链解析宿主机路径，用于兜底守护未接管的只读检索工具（grep / find / ls） */
function resolveHostRealPath(absPath: string, depth = 0): string {
  if (depth > 16) throw new Error(`软链接嵌套过深 (${absPath})`)
  if (existsSync(absPath)) return realpathSync(absPath)
  try {
    const st = lstatSync(absPath)
    if (st.isSymbolicLink()) {
      const next = path.resolve(path.dirname(absPath), readlinkSync(absPath))
      return resolveHostRealPath(next, depth + 1)
    }
  } catch {
    // 继续向上回溯
  }
  const parent = path.dirname(absPath)
  if (parent === absPath) return absPath
  const realParent = resolveHostRealPath(parent, depth)
  return path.join(realParent, path.basename(absPath))
}

function isHostPathInsideWorkspace(
  workspaceDir: string,
  rawInputPath?: string,
): { ok: true } | { ok: false; reason: string } {
  const realWorkspace = realpathSync(path.resolve(workspaceDir))
  // Pi 1.11.0+ 不再剥离路径开头的 `@`（如 `@types/global.d.ts`），沙箱路径校验必须与工具实际路径严格一致
  const trimmed = (rawInputPath ?? '.').trim() || '.'
  const absTarget = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(realWorkspace, trimmed)
  const realTarget = resolveHostRealPath(absTarget)
  const rel = path.relative(realWorkspace, realTarget)
  if (rel !== '' && (rel.startsWith('..') || path.isAbsolute(rel))) {
    return {
      ok: false,
      reason: `安全拦截：路径越出沙箱工作区 (${trimmed} -> ${realTarget})`,
    }
  }
  try {
    const st = lstatSync(realTarget)
    if (!st.isFile() && !st.isDirectory()) {
      return {
        ok: false,
        reason: `安全拦截：禁止检索非普通文件/目录（如 FIFO / 设备） (${trimmed})`,
      }
    }
  } catch {
    // 路径不存在交给工具自身按 ENOENT 处理
  }
  return { ok: true }
}

function getRelativeSubdir(workspaceHostPath: string, targetCwd: string): string | null {
  const rel = path.relative(workspaceHostPath, targetCwd)
  if (!rel) return ''
  if (rel.startsWith('..') || path.isAbsolute(rel)) return null
  return rel.split(path.sep).join('/')
}

function formatNetworkTag(net: unknown): string {
  if (net === false || net === undefined) return 'offline'
  if (net === true) return 'net:open'
  const cfg = net as NetworkProxyConfig
  const hosts = cfg.allowedHosts?.length ?? 0
  const gws = cfg.gateways ? Object.keys(cfg.gateways).length : 0
  const parts: string[] = []
  if (hosts > 0) parts.push(`${hosts}h`)
  if (gws > 0) parts.push(`${gws}gw`)
  return parts.length > 0 ? `proxy(${parts.join('+')})` : 'offline'
}

function formatStatusLabel(info: SandboxInfo): string {
  const via = info.transport === 'wsl' ? 'wsl→' : ''
  const mode = info.policy.readOnly ? 'RO' : info.policy.overlay ? 'CoW' : 'RW'
  const net = formatNetworkTag(info.policy.network)
  const gitLock = info.policy.protectGit ? ' .git🔒' : ' .git🔓'
  return `🛡 nano-sandbox [${via}${info.backend} | ${info.quotaBackend} | ${mode} | ${net}${gitLock}]`
}

function countDiffChanges(d: OverlayDiff): number {
  return d.added.length + d.modified.length + d.deleted.length
}

function formatDiffSummary(d: OverlayDiff): string {
  if (countDiffChanges(d) === 0) return '透明纸干干净净，暂无未提交改动。'
  const lines: string[] = []
  if (d.added.length > 0) lines.push(`+ 新增 (${d.added.length}): ${d.added.join(', ')}`)
  if (d.modified.length > 0) lines.push(`~ 修改 (${d.modified.length}): ${d.modified.join(', ')}`)
  if (d.deleted.length > 0) lines.push(`- 删除 (${d.deleted.length}): ${d.deleted.join(', ')}`)
  return lines.join('\n')
}

function createSandboxBashOps(client: SandboxClient, localCwd: string): BashOperations {
  return {
    exec: async (command, cwd, { onData, signal, timeout }) => {
      if (signal?.aborted) throw new Error('aborted')

      const relSubdir = getRelativeSubdir(localCwd, cwd)
      if (relSubdir === null) {
        throw new Error(`安全拦截 [bash]：工作目录越出沙箱工作区 (${cwd})`)
      }
      const wrappedCmd = relSubdir ? `cd ${escapeSingleQuotes(relSubdir)} && ${command}` : command
      const timeoutMs = timeout && timeout > 0 ? timeout * 1000 : undefined

      const res = await client.exec('sh', ['-c', wrappedCmd], {
        onData,
        signal,
        timeoutMs,
      })

      if (res.aborted) {
        throw new Error('aborted')
      }
      if (res.timedOut) {
        const secs = timeout && timeout > 0 ? timeout : Math.ceil(client.info.policy.timeoutMs / 1000)
        throw new Error(`timeout:${secs}`)
      }
      if (res.status === 'sandbox_failed') {
        throw new Error(res.sandboxError || `沙箱基础设施故障: ${res.stderr}`)
      }

      if (res.exitCode === null && res.signal) {
        const sigNum = SIGNAL_NUMBERS[res.signal]
        return { exitCode: sigNum ? 128 + sigNum : 1 }
      }
      return { exitCode: res.exitCode }
    },
  }
}

function createSandboxReadOps(client: SandboxClient): ReadOperations {
  return {
    readFile: (absolutePath) => client.readFileBuffer(absolutePath),
    access: (absolutePath) => client.access(absolutePath, 'read'),
    detectImageMimeType: async (absolutePath) => {
      const ext = path.extname(absolutePath).toLowerCase()
      return IMAGE_MIME_BY_EXT[ext] ?? null
    },
  }
}

function createSandboxWriteOps(client: SandboxClient): WriteOperations {
  return {
    writeFile: (absolutePath, content) => client.writeFile(absolutePath, content),
    mkdir: (dirPath) => client.mkdir(dirPath),
  }
}

function createSandboxEditOps(client: SandboxClient): EditOperations {
  return {
    readFile: (absolutePath) => client.readFileBuffer(absolutePath),
    writeFile: (absolutePath, content) => client.writeFile(absolutePath, content),
    access: (absolutePath) => client.access(absolutePath, 'write'),
  }
}

type SandboxState = 'active' | 'paused' | 'failed'

export default function (pi: ExtensionAPI) {
  const agentDir = getAgentDir()
  let localCwd = process.cwd()
  // 严格 3 态安全状态机：
  // - 'active' : 沙箱运行中，所有工具受隔离保护
  // - 'paused' : 仅用户通过 /sandbox-off 明确弹窗确认后才进入，允许宿主机直跑
  // - 'failed' : 启动/恢复探针失败，严格 Fail-Closed 阻断所有工具，绝不静默回退宿主机！
  let state: SandboxState = 'active'
  let lastFailureReason = ''
  let loadedConfig: LoadedConfigResult = {
    options: {},
    loadedFiles: [],
    activeGateways: [],
    skippedGateways: [],
  }

  let currentOptions: SandboxOptions = {
    workspaceDir: localCwd,
    readOnly: false,
    protectGit: true,
    overlay: false,
    network: false,
    seccomp: true,
    timeoutMs: 30_000,
  }

  // 保存全局配置加载出的 gateways，便于 /sandbox-net 动态增减 allowedHosts 时不丢失网关
  let configuredGateways: Readonly<Record<string, GatewayRoute>> | undefined

  let client: SandboxClient | undefined
  let starting: Promise<SandboxClient> | undefined
  // 代际编号：防止 session_shutdown / /sandbox-off 后，晚到的 starting Promise 写回僵尸连接
  let generation = 0

  function applyGlobalConfig(cwd: string, ctx?: ExtensionContext): boolean {
    localCwd = cwd
    try {
      // 安全铁律：只加载用户全局 ~/.pi/agent/nano-sandbox.json，绝不读取项目仓库内配置
      loadedConfig = loadSandboxConfig(agentDir)
    } catch (err) {
      loadedConfig = { options: {}, loadedFiles: [], activeGateways: [], skippedGateways: [] }
      // 严守 Fail-Closed：全局配置语法错误绝不静默回退到可写默认策略（防止误将 readOnly: true 降级为可写！）
      const msg = `全局配置文件解析失败 (${getDefaultGlobalConfigPath(agentDir)}): ${(err as Error).message}`
      if (state !== 'paused') {
        state = 'failed'
        lastFailureReason = msg
        refreshStatus(ctx)
        ctx?.ui.notify(`Fail-Closed 阻断：${msg}。请修复配置后执行 /sandbox-on。`, 'error')
      }
      return false
    }

    const netOpt = loadedConfig.options.network
    configuredGateways =
      typeof netOpt === 'object' && netOpt !== null ? netOpt.gateways : undefined

    currentOptions = {
      workspaceDir: localCwd,
      readOnly: false,
      protectGit: true,
      overlay: false,
      network: false,
      seccomp: true,
      timeoutMs: 30_000,
      ...loadedConfig.options,
    }
    return true
  }

  /** 事务化热切换配置：只有 active.reconfigure(nextOptions) 成功后才更新 currentOptions，防止失败导致状态撕裂 */
  async function applyReconfigureTransaction(
    active: SandboxClient,
    nextOptions: SandboxOptions,
    ctx: ExtensionContext,
    actionLabel: string,
  ): Promise<boolean> {
    try {
      await active.reconfigure(nextOptions)
      currentOptions = nextOptions
      refreshStatus(ctx)
      return true
    } catch (err) {
      ctx.ui.notify(`${actionLabel}失败，已保持原有沙箱策略不变: ${(err as Error).message}`, 'error')
      return false
    }
  }

  function buildFailClosedError(): Error {
    return new Error(
      `Fail-Closed 阻断：nano-sandbox 启动或恢复失败 (${lastFailureReason || 'unknown error'})，已阻止所有内置工具与 !命令回退到宿主机运行（注：MCP 与其他第三方扩展工具不在保护范围内）。请排查后执行 /sandbox-on 重试，或明确确认风险后手动执行 /sandbox-off。`,
    )
  }

  function assertNotFailed(): void {
    if (state === 'failed') {
      throw buildFailClosedError()
    }
  }

  function requireActiveState(ctx: ExtensionContext): boolean {
    if (state === 'paused') {
      ctx.ui.notify('沙箱当前已暂停，请先执行 /sandbox-on。', 'warning')
      return false
    }
    if (state === 'failed') {
      ctx.ui.notify(
        `沙箱当前处于 Fail-Closed 阻断状态 (${lastFailureReason})。请修复环境后执行 /sandbox-on 重试，或手动 /sandbox-off。`,
        'error',
      )
      return false
    }
    return true
  }

  function refreshStatus(ctx?: ExtensionContext): void {
    if (!ctx) return
    if (state === 'paused') {
      ctx.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('warning', '⚠ nano-sandbox [PAUSED - direct host]'))
      return
    }
    if (state === 'failed') {
      ctx.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('error', '🛑 nano-sandbox [FAILED - built-ins blocked]'))
      return
    }
    if (!client) {
      ctx.ui.setStatus('nano-sandbox', undefined)
      return
    }
    ctx.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('accent', formatStatusLabel(client.info)))
  }

  async function ensureClient(ctx?: ExtensionContext): Promise<SandboxClient> {
    assertNotFailed()
    if (ctx?.cwd && ctx.cwd !== localCwd && !client) {
      if (!applyGlobalConfig(ctx.cwd, ctx)) {
        throw buildFailClosedError()
      }
    }
    if (client) return client
    if (!starting) {
      const myGen = generation
      ctx?.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('muted', '🛡 nano-sandbox: starting...'))
      starting = createSandboxClient(currentOptions)
        .then(async (created) => {
          // 代际检查：如果在启动途中发生了 session_shutdown 或 /sandbox-off，立即回收新连接绝不写回
          if (myGen !== generation || state !== 'active') {
            await created.close()
            throw new Error('沙箱启动已被取消（会话已关闭或暂停）')
          }
          client = created
          state = 'active'
          lastFailureReason = ''
          refreshStatus(ctx)
          return created
        })
        .catch((err) => {
          if (myGen === generation && state === 'active') {
            state = 'failed'
            lastFailureReason = (err as Error).message || String(err)
            refreshStatus(ctx)
          }
          throw err
        })
        .finally(() => {
          if (myGen === generation) {
            starting = undefined
          }
        })
    }
    return starting
  }

  async function confirmSwitchIfDirtyOverlay(
    active: SandboxClient,
    ctx: ExtensionContext,
    actionLabel: string,
  ): Promise<boolean> {
    if (!active.info.policy.overlay) return true
    const pending = await active.diff()
    const total = countDiffChanges(pending)
    if (total === 0) return true

    return ctx.ui.confirm(
      `发现 ${total} 处未提交的 Overlay 改动`,
      `${formatDiffSummary(pending)}\n\n${actionLabel}会重建或暂停沙箱并丢弃这些未提交改动（建议先执行 /sandbox-commit）。确认丢弃并继续吗？`,
    )
  }

  function getCurrentAllowedHosts(): string[] {
    if (typeof currentOptions.network === 'object' && currentOptions.network !== null) {
      return [...(currentOptions.network.allowedHosts ?? [])]
    }
    return []
  }

  function buildNetworkPolicyFromHosts(hosts: string[], includeConfiguredGateways: boolean): NetworkPolicy {
    const uniqueHosts = [...new Set(hosts.map((h) => h.trim()).filter(Boolean))]
    const gateways = includeConfiguredGateways ? configuredGateways : undefined
    const hasGateways = Boolean(gateways && Object.keys(gateways).length > 0)
    if (uniqueHosts.length === 0 && !hasGateways) {
      return false
    }
    return {
      allowedHosts: uniqueHosts,
      gateways,
    }
  }

  // 会话启动时加载用户全局配置并预热沙箱守护进程
  pi.on('session_start', async (_event, ctx) => {
    if (!applyGlobalConfig(ctx.cwd, ctx)) {
      return
    }
    if (state === 'paused') {
      refreshStatus(ctx)
      return
    }
    try {
      const active = await ensureClient(ctx)
      const cfgHint = loadedConfig.loadedFiles.length > 0 ? '，已加载全局配置' : ''
      ctx.ui.notify(
        `nano-sandbox 已启用 (${active.info.transport}→${active.info.backend}, ${active.info.quotaBackend}, ${formatNetworkTag(active.info.policy.network)}${cfgHint})`,
        'info',
      )
    } catch (err) {
      ctx.ui.notify(
        `nano-sandbox 启动失败，已进入 Fail-Closed 阻断状态（所有内置工具与 !命令已阻止，MCP/第三方工具不在保护范围内）: ${(err as Error).message}`,
        'error',
      )
    }
  })

  pi.on('session_shutdown', async (_event, ctx) => {
    generation++
    const active = client
    client = undefined
    starting = undefined
    ctx.ui.setStatus('nano-sandbox', undefined)
    if (active) {
      await active.close()
    }
  })

  // ==========================================
  // 统一 tool_call 安全兜底：封堵未接管的内置工具（powershell / grep / find / ls）绕过口
  // ==========================================
  pi.on('tool_call', async (event, ctx) => {
    if (state === 'paused') return undefined

    if (state === 'failed') {
      if (GUARDED_BUILTIN_TOOLS.has(event.toolName)) {
        return { block: true, reason: buildFailClosedError().message }
      }
      return undefined
    }

    // 激活态下直接禁用宿主机 PowerShell，引导统一走受沙箱隔离的 bash
    if (event.toolName === 'powershell') {
      return {
        block: true,
        reason: '安全拦截 [powershell]：nano-sandbox 已禁用宿主机 PowerShell，请改用受沙箱隔离的 bash 工具。',
      }
    }

    // 对 grep / find / ls 做工作区路径守卫（穿透软链 + 拒 FIFO）；Overlay 模式下引导改走 bash 以看到透明纸视图
    if (HOST_SEARCH_TOOLS.has(event.toolName)) {
      const overlayActive = client?.info.policy.overlay ?? currentOptions.overlay
      if (overlayActive) {
        return {
          block: true,
          reason: `安全提示 [${event.toolName}]：OverlayFS 透明纸模式下请改用沙箱 bash 执行检索，以免直接扫宿主机漏看透明纸变更。`,
        }
      }
      const inputObj = (event.input ?? {}) as Record<string, unknown>
      const rawPath = typeof inputObj.path === 'string' ? inputObj.path : '.'
      const check = isHostPathInsideWorkspace(localCwd, rawPath)
      if (!check.ok) {
        return { block: true, reason: `${check.reason} (tool=${event.toolName})` }
      }
    }

    return undefined
  })

  // ==========================================
  // 接管 4 大内置工具（仅 state==='paused' 回退原生；state==='failed' 严格 Fail-Closed 阻断！）
  // ==========================================
  const baseRead = createReadToolDefinition(localCwd)
  const baseWrite = createWriteToolDefinition(localCwd)
  const baseEdit = createEditToolDefinition(localCwd)
  const baseBash = createBashToolDefinition(localCwd)

  // 展开 ...baseTool 以自动透传 Pi 1.11.0+ 的 prepareArguments / renderShell / outputSchema / constrainedSampling 等新字段
  pi.registerTool({
    ...baseRead,
    async execute(id, params, signal, onUpdate, ctx) {
      if (state === 'paused') {
        return createReadToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx)
      }
      const active = await ensureClient(ctx)
      return createReadToolDefinition(ctx.cwd, {
        operations: createSandboxReadOps(active),
      }).execute(id, params, signal, onUpdate, ctx)
    },
  })

  pi.registerTool({
    ...baseWrite,
    async execute(id, params, signal, onUpdate, ctx) {
      if (state === 'paused') {
        return createWriteToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx)
      }
      const active = await ensureClient(ctx)
      return createWriteToolDefinition(ctx.cwd, {
        operations: createSandboxWriteOps(active),
      }).execute(id, params, signal, onUpdate, ctx)
    },
  })

  pi.registerTool({
    ...baseEdit,
    async execute(id, params, signal, onUpdate, ctx) {
      if (state === 'paused') {
        return createEditToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx)
      }
      const active = await ensureClient(ctx)
      return createEditToolDefinition(ctx.cwd, {
        operations: createSandboxEditOps(active),
      }).execute(id, params, signal, onUpdate, ctx)
    },
  })

  pi.registerTool({
    ...baseBash,
    async execute(id, params, signal, onUpdate, ctx) {
      if (state === 'paused') {
        return createBashToolDefinition(ctx.cwd).execute(id, params, signal, onUpdate, ctx)
      }
      const active = await ensureClient(ctx)
      return createBashToolDefinition(ctx.cwd, {
        operations: createSandboxBashOps(active, localCwd),
        exposeSessionEnvironment: false,
      }).execute(id, params, signal, onUpdate, ctx)
    },
  })

  // 接管用户手动敲的 !命令（paused 放回原生；failed 同样严格 Fail-Closed 阻断！）
  pi.on('user_bash', async (_event, ctx) => {
    if (state === 'paused') return undefined
    if (state === 'failed') {
      return {
        operations: {
          exec: async () => {
            throw buildFailClosedError()
          },
        },
      }
    }
    const active = await ensureClient(ctx)
    return { operations: createSandboxBashOps(active, localCwd) }
  })

  // 动态向模型注入当前沙箱环境信息
  pi.on('before_agent_start', async (event, ctx) => {
    if (state === 'paused') {
      return undefined
    }
    if (state === 'failed') {
      return {
        systemPrompt: `${event.systemPrompt}\n\n## nano-sandbox Runtime Environment\n- FAIL-CLOSED: Sandbox initialization failed (${lastFailureReason}). All built-in tools (bash/read/write/edit/powershell/grep/find/ls) and ! commands are blocked (note: MCP and third-party extension tools are outside nano-sandbox scope) until the user fixes the environment and runs /sandbox-on (or explicitly runs /sandbox-off).`,
      }
    }
    const active = await ensureClient(ctx)
    const p = active.info.policy
    const netSummary =
      p.network === false
        ? 'DISABLED (offline)'
        : p.network === true
          ? 'ENABLED (unrestricted)'
          : (() => {
              const cfg = p.network as NetworkProxyConfig
              const parts: string[] = []
              if (cfg.allowedHosts && cfg.allowedHosts.length > 0) {
                parts.push(`allowedHosts=[${cfg.allowedHosts.join(', ')}]`)
              }
              if (cfg.gateways && Object.keys(cfg.gateways).length > 0) {
                parts.push(`gateways=[${Object.keys(cfg.gateways).map((h) => `http://${h}`).join(', ')}]`)
              }
              return `CONTROLLED PROXY (${parts.join('; ')})`
            })()

    const lines = [
      '',
      '## nano-sandbox Runtime Environment',
      `- The \`bash\` tool executes inside an isolated Linux sandbox (${active.info.backend} + ${active.info.quotaBackend}${active.info.seccompApplied ? ' + seccomp' : ''}).`,
      `- Inside \`bash\`, the workspace is mounted at \`/workspace\` (POSIX/Linux shell). Always use POSIX commands and relative paths rather than Windows drive paths.`,
      `- File tools (\`read\`, \`write\`, \`edit\`) share the same sandbox policy: access is strictly confined to the workspace directory.`,
      `- Mode: ${p.readOnly ? 'READ-ONLY (writes blocked)' : p.overlay ? 'OVERLAY Copy-on-Write (changes staged in isolated upper layer)' : 'READ-WRITE workspace'}${p.protectGit ? '; `.git` is read-only protected' : '; `.git` is writable'}.`,
      `- Network: ${netSummary}.`,
    ]
    return { systemPrompt: `${event.systemPrompt}\n${lines.join('\n')}` }
  })

  // ==========================================
  // 斜杠命令控制面板
  // ==========================================
  pi.registerCommand('sandbox-status', {
    description: '查看 nano-sandbox 当前隔离状态、网络策略与配置文件信息',
    handler: async (_args, ctx) => {
      if (state === 'paused') {
        ctx.ui.notify(
          'nano-sandbox 当前处于【已暂停 (PAUSED)】状态，所有工具正在宿主机直接运行。\n输入 /sandbox-on 可立即重新启用沙箱隔离。',
          'warning',
        )
        return
      }
      if (state === 'failed') {
        ctx.ui.notify(
          `nano-sandbox 当前处于【Fail-Closed 阻断 (FAILED)】状态！\n失败原因 : ${lastFailureReason}\n所有内置工具与 !命令已阻止（注：MCP 与其他第三方扩展工具不在保护范围内）。请排查环境后执行 /sandbox-on 重试，或确认风险后手动执行 /sandbox-off。`,
          'error',
        )
        return
      }
      const active = await ensureClient(ctx)
      const { info } = active
      const p = info.policy
      const lines = [
        `传输方式 : ${info.transport === 'wsl' ? 'Windows → WSL 2 (长驻 JSON-RPC)' : 'Linux 本地直连'}`,
        `隔离后端 : ${info.backend} (Seccomp: ${info.seccompApplied ? 'APPLIED' : 'OFF'} / requested=${info.seccompRequested})`,
        `硬件配额 : ${info.quotaBackend} (${p.maxCpuCores} 核 / ${Math.round(p.memoryLimitBytes / 1024 / 1024)}MB / ${p.maxProcesses} 进程 / 单文件读上限 ${Math.round(p.maxReadFileBytes / 1024 / 1024)}MB)`,
        `工作目录 : ${p.workspaceDir}`,
        `写入模式 : ${p.readOnly ? '只读 (readOnly)' : p.overlay ? 'OverlayFS 透明纸 (CoW)' : '直写工作区 (RW)'}`,
        `.git 保护: ${p.protectGit ? '已锁只读 🔒 (/sandbox-git 可切换)' : '已解锁可写 🔓 (/sandbox-git 可重锁)'}`,
        `网络策略 : ${formatNetworkTag(p.network)} (/sandbox-net 查看或开关)`,
        `全局配置 : ${loadedConfig.loadedFiles.length > 0 ? loadedConfig.loadedFiles.join(', ') : '未配置 (/sandbox-init-config 可一键生成；出于安全严禁读取项目内配置)'}`,
      ]
      if (p.overlay) {
        lines.push('', formatDiffSummary(await active.diff()))
      }
      ctx.ui.notify(lines.join('\n'), 'info')
    },
  })

  pi.registerCommand('sandbox-off', {
    description: '临时暂停沙箱（恢复宿主机直跑，便于执行 git push 等宿主机操作）',
    handler: async (_args, ctx) => {
      if (state === 'paused') {
        ctx.ui.notify('nano-sandbox 已经处于暂停状态。', 'info')
        return
      }
      if (client && !(await confirmSwitchIfDirtyOverlay(client, ctx, '暂停沙箱'))) {
        ctx.ui.notify('已取消暂停，Overlay 改动已保留。', 'info')
        return
      }
      const ok = await ctx.ui.confirm(
        '确认临时暂停 nano-sandbox？',
        '暂停后，bash / read / write / edit 将直接在宿主机以你的账号权限运行（无隔离）。\n完成后可随时输入 /sandbox-on 一键重新开启隔离。',
      )
      if (!ok) {
        ctx.ui.notify('已取消，沙箱状态保持不变。', 'info')
        return
      }
      generation++
      state = 'paused'
      lastFailureReason = ''
      const active = client
      client = undefined
      starting = undefined
      if (active) await active.close()
      refreshStatus(ctx)
      ctx.ui.notify('nano-sandbox 已暂停（宿主机直跑模式）。需要恢复时请输入 /sandbox-on。', 'warning')
    },
  })

  pi.registerCommand('sandbox-on', {
    description: '重新启用已暂停或启动失败的 nano-sandbox 隔离',
    handler: async (_args, ctx) => {
      if (state === 'active' && client) {
        ctx.ui.notify('nano-sandbox 正在运行保护中。', 'info')
        return
      }
      // 准备重新初始化：递增代际并清除旧状态，若后续失败将严格进入 'failed' (Fail-Closed)，绝不退回 'paused'！
      generation++
      starting = undefined
      state = 'active'
      lastFailureReason = ''
      if (!applyGlobalConfig(ctx.cwd, ctx)) {
        return
      }
      try {
        const active = await ensureClient(ctx)
        refreshStatus(ctx)
        ctx.ui.notify(
          `nano-sandbox 已重新开启保护！(${active.info.transport}→${active.info.backend}, ${formatNetworkTag(active.info.policy.network)})`,
          'info',
        )
      } catch (err) {
        // 关键安全修复：失败时严格保持 state='failed'，阻断所有内置工具与 !命令，绝不静默 Fail-Open！
        state = 'failed'
        lastFailureReason = (err as Error).message || String(err)
        refreshStatus(ctx)
        ctx.ui.notify(
          `重新开启失败，已进入 Fail-Closed 阻断状态（所有内置工具与 !命令已阻止，MCP/第三方工具不在保护范围内）: ${lastFailureReason}`,
          'error',
        )
      }
    },
  })

  pi.registerCommand('sandbox-git', {
    description: '一键切换 .git 目录只读保护（锁死防误删 ↔ 解锁允许 git commit）',
    handler: async (_args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      const nextProtectGit = !active.info.policy.protectGit
      if (!(await confirmSwitchIfDirtyOverlay(active, ctx, '切换 .git 保护'))) {
        ctx.ui.notify('已取消切换，Overlay 改动已保留。', 'info')
        return
      }
      const nextOptions = { ...currentOptions, protectGit: nextProtectGit }
      if (!(await applyReconfigureTransaction(active, nextOptions, ctx, '切换 .git 保护'))) {
        return
      }
      ctx.ui.notify(
        nextProtectGit
          ? '.git 目录已重新锁死为只读 🔒（防误删与篡改历史）。'
          : '.git 目录已临时解锁 🔓（现在可在沙箱内执行 git commit；用完建议再敲 /sandbox-git 锁上）。',
        nextProtectGit ? 'info' : 'warning',
      )
    },
  })

  pi.registerCommand('sandbox-net', {
    description: '管理沙箱网络白名单与网关：/sandbox-net [off | preset dev|github|python|npm | allow <host...> | clear]',
    handler: async (args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      const tokens = args.trim().split(/\s+/).filter(Boolean)

      // 无参数：展示当前网络策略与实用示例
      if (tokens.length === 0) {
        const net = active.info.policy.network
        const lines: string[] = [`当前网络状态: ${formatNetworkTag(net)}`]
        if (typeof net === 'object' && net !== null) {
          const cfg = net as NetworkProxyConfig
          lines.push(`放行域名白名单: ${(cfg.allowedHosts ?? []).length > 0 ? (cfg.allowedHosts ?? []).join(', ') : '(无)'}`)
          const gwNames = cfg.gateways ? Object.keys(cfg.gateways) : []
          lines.push(`激活协议网关  : ${gwNames.length > 0 ? gwNames.map((g) => `http://${g}`).join(', ') : '(无)'}`)
        }
        if (loadedConfig.skippedGateways.length > 0) {
          lines.push(
            `未激活网关(缺环境变量): ${loadedConfig.skippedGateways.map((s) => `${s.host} (需 ${s.missingEnv})`).join(', ')}`,
          )
        }
        lines.push(
          '',
          '常用指令：',
          '  /sandbox-net preset dev     → 一键放行 GitHub + PyPI + npm',
          '  /sandbox-net preset github  → 一键放行 GitHub 相关域名',
          '  /sandbox-net allow a.com    → 追加单个或多个白名单域名',
          '  /sandbox-net off            → 立即彻底断网',
        )
        ctx.ui.notify(lines.join('\n'), 'info')
        return
      }

      const sub = tokens[0].toLowerCase()
      let nextNetwork: NetworkPolicy

      if (sub === 'off' || sub === 'clear') {
        nextNetwork = false
      } else if (sub === 'preset') {
        const presetName = (tokens[1] ?? '').toLowerCase()
        const presetHosts = NETWORK_HOST_PRESETS[presetName]
        if (!presetHosts) {
          ctx.ui.notify(
            `未知网络预设 "${presetName}"。可用预设：${Object.keys(NETWORK_HOST_PRESETS).join(', ')}`,
            'warning',
          )
          return
        }
        nextNetwork = buildNetworkPolicyFromHosts([...getCurrentAllowedHosts(), ...presetHosts], true)
      } else if (sub === 'allow') {
        const newHosts = tokens.slice(1)
        if (newHosts.length === 0) {
          ctx.ui.notify('请提供至少一个域名，例如：/sandbox-net allow github.com pypi.org', 'warning')
          return
        }
        nextNetwork = buildNetworkPolicyFromHosts([...getCurrentAllowedHosts(), ...newHosts], true)
      } else {
        ctx.ui.notify(
          `未知子命令 "${sub}"。用法：/sandbox-net [off | clear | preset dev|github|python|npm | allow <host...>]`,
          'warning',
        )
        return
      }

      if (!(await confirmSwitchIfDirtyOverlay(active, ctx, '切换网络策略'))) {
        ctx.ui.notify('已取消切换，Overlay 改动已保留。', 'info')
        return
      }

      const nextOptions = { ...currentOptions, network: nextNetwork }
      if (!(await applyReconfigureTransaction(active, nextOptions, ctx, '切换网络策略'))) {
        return
      }

      if (nextNetwork === false) {
        ctx.ui.notify('沙箱网络已彻底关闭 (offline)。', 'info')
      } else {
        const cfg = nextNetwork as NetworkProxyConfig
        ctx.ui.notify(
          `已更新沙箱审查代理白名单 (${(cfg.allowedHosts ?? []).length} 个域名)：\n${(cfg.allowedHosts ?? []).join(', ')}`,
          'info',
        )
      }
    },
  })

  pi.registerCommand('sandbox-init-config', {
    description: '在 ~/.pi/agent/nano-sandbox.json 一键生成配置模板（白名单与 HTTPS 网关示例）',
    handler: async (_args, ctx) => {
      const targetPath = getDefaultGlobalConfigPath(agentDir)
      if (existsSync(targetPath)) {
        ctx.ui.notify(`配置文件已存在：${targetPath}\n直接编辑该文件后敲 /reload 即可生效。`, 'info')
        return
      }
      writeStarterConfig(targetPath)
      ctx.ui.notify(
        [
          `已生成起步配置模板：${targetPath}`,
          '你可以在里面修改 networkPresets（如改为 ["github"] 或 ["dev"]），或在宿主机设置 GITHUB_TOKEN / DEEPSEEK_API_KEY 环境变量以激活零凭据 HTTPS 网关，改完敲 /reload 即生效！',
        ].join('\n'),
        'info',
      )
    },
  })

  pi.registerCommand('sandbox-ro', {
    description: '一键切换工作区只读模式 (readOnly)',
    handler: async (_args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      const nextReadOnly = !active.info.policy.readOnly
      if (!(await confirmSwitchIfDirtyOverlay(active, ctx, '切换只读模式'))) {
        ctx.ui.notify('已取消切换，Overlay 改动已保留。', 'info')
        return
      }
      const nextOptions = {
        ...currentOptions,
        readOnly: nextReadOnly,
        overlay: nextReadOnly ? false : currentOptions.overlay,
      }
      if (!(await applyReconfigureTransaction(active, nextOptions, ctx, '切换只读模式'))) {
        return
      }
      ctx.ui.notify(
        nextReadOnly ? '已切换为只读模式 (readOnly: ON)，工作区禁止一切写入。' : '已关闭只读模式，恢复可写工作区。',
        'info',
      )
    },
  })

  pi.registerCommand('sandbox-overlay', {
    description: '一键开关 OverlayFS 透明描图纸模式 (支持 diff / rollback / commit)',
    handler: async (_args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      const nextOverlay = !active.info.policy.overlay
      if (!nextOverlay && !(await confirmSwitchIfDirtyOverlay(active, ctx, '关闭 OverlayFS 模式'))) {
        ctx.ui.notify('已取消关闭，Overlay 改动已保留。可先用 /sandbox-diff 查看或 /sandbox-commit 落盘。', 'info')
        return
      }
      const nextOptions = {
        ...currentOptions,
        overlay: nextOverlay,
        readOnly: nextOverlay ? false : currentOptions.readOnly,
      }
      if (!(await applyReconfigureTransaction(active, nextOptions, ctx, '切换 OverlayFS 模式'))) {
        return
      }
      ctx.ui.notify(
        nextOverlay
          ? '已开启 OverlayFS 透明纸模式 (CoW)！所有修改均在隔离层，原项目纹丝不动。可用 /sandbox-diff、/sandbox-rollback、/sandbox-commit 管理变更。'
          : '已关闭 OverlayFS，切回直写工作区模式（.git 仍受只读保护）。',
        'info',
      )
    },
  })

  pi.registerCommand('sandbox-diff', {
    description: '查看 OverlayFS 透明纸上尚未落盘的所有改动',
    handler: async (_args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      if (!active.info.policy.overlay) {
        ctx.ui.notify('当前未开启 OverlayFS 模式，请先执行 /sandbox-overlay 开启。', 'warning')
        return
      }
      ctx.ui.notify(formatDiffSummary(await active.diff()), 'info')
    },
  })

  pi.registerCommand('sandbox-rollback', {
    description: '一键撕掉 OverlayFS 透明纸，瞬间还原工作区',
    handler: async (_args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      if (!active.info.policy.overlay) {
        ctx.ui.notify('当前未开启 OverlayFS 模式，无法回滚。', 'warning')
        return
      }
      const pending = await active.diff()
      const total = countDiffChanges(pending)
      if (total === 0) {
        ctx.ui.notify('透明纸当前没有任何改动，无需回滚。', 'info')
        return
      }
      const ok = await ctx.ui.confirm(
        '确认一键回滚工作区？',
        `将丢弃以下 ${total} 处改动，恢复到原项目状态：\n\n${formatDiffSummary(pending)}`,
      )
      if (!ok) {
        ctx.ui.notify('已取消回滚。', 'info')
        return
      }
      await active.rollback()
      ctx.ui.notify('工作区已瞬间回滚还原，透明纸已清空！', 'info')
    },
  })

  pi.registerCommand('sandbox-commit', {
    description: '确认将 OverlayFS 透明纸上的改动同步落盘回原项目',
    handler: async (_args, ctx) => {
      if (!requireActiveState(ctx)) return
      const active = await ensureClient(ctx)
      if (!active.info.policy.overlay) {
        ctx.ui.notify('当前未开启 OverlayFS 模式，当前改动已直接写入工作区。', 'warning')
        return
      }
      const pending = await active.diff()
      const total = countDiffChanges(pending)
      if (total === 0) {
        ctx.ui.notify('透明纸当前没有任何改动需要落盘。', 'info')
        return
      }
      const ok = await ctx.ui.confirm(
        '确认将改动落盘到原项目？',
        `以下 ${total} 处改动将同步写入宿主机原项目：\n\n${formatDiffSummary(pending)}`,
      )
      if (!ok) {
        ctx.ui.notify('已取消落盘，改动仍安全留在透明纸上。', 'info')
        return
      }
      const committed = await active.commit()
      ctx.ui.notify(`已成功落盘 ${countDiffChanges(committed)} 处改动并清空透明纸！\n${formatDiffSummary(committed)}`, 'info')
    },
  })
}
