/**
 * nano-sandbox Pi Extension（第 3 关：接管 4 大核心工具 + !命令 + 状态栏）
 *
 * 默认策略：
 * - 工作区直接可写（overlay: false，.git 目录自动只读锁死，宿主机其他盘/目录彻底隐身）
 * - 默认彻底断网（network: false）
 * - Windows 上自动通过长驻 WSL 2 守护进程运行 bwrap + Cgroups v2 + Seccomp-BPF；
 *   Linux / WSL 上零延迟本地直连运行。
 *
 * 加载方式：
 *   pi -e D:/StopTheWorld/nano-sandbox/pi-extension.ts
 */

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
} from '@earendil-works/pi-coding-agent'
import type { OverlayDiff } from './overlay.ts'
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

/** 计算 cwd 相对于工作区根目录的 POSIX 子路径（若不在工作区内则返回 null） */
function getRelativeSubdir(workspaceHostPath: string, targetCwd: string): string | null {
  const rel = path.relative(workspaceHostPath, targetCwd)
  if (!rel) return ''
  if (rel.startsWith('..') || path.isAbsolute(rel)) return null
  return rel.split(path.sep).join('/')
}

/** 生成 Pi 底部状态栏的护甲摘要文本 */
function formatStatusLabel(info: SandboxInfo): string {
  const via = info.transport === 'wsl' ? 'wsl→' : ''
  const mode = info.policy.readOnly ? 'RO' : info.policy.overlay ? 'CoW' : 'RW'
  const net = info.policy.network === false ? 'offline' : 'net'
  const gitLock = info.policy.protectGit ? ' .git🔒' : ''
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

      // 若 Pi 传入工作区子目录，在沙箱内先安全 cd 进去
      const relSubdir = getRelativeSubdir(localCwd, cwd)
      if (relSubdir === null) {
        throw new Error(`安全拦截 [bash]：工作目录越出沙箱工作区 (${cwd})`)
      }
      const wrappedCmd = relSubdir ? `cd ${escapeSingleQuotes(relSubdir)} && ${command}` : command

      // Pi 的 timeout 单位是秒，nano-sandbox 的 timeoutMs 单位是毫秒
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

export default function (pi: ExtensionAPI) {
  let localCwd = process.cwd()
  let currentOptions: SandboxOptions = {
    workspaceDir: localCwd,
    readOnly: false,
    protectGit: true,
    overlay: false,
    network: false,
    seccomp: true,
    timeoutMs: 30_000, // 交互开发场景给足默认 30 秒单命令超时
  }

  let client: SandboxClient | undefined
  let starting: Promise<SandboxClient> | undefined

  function refreshStatus(ctx?: ExtensionContext): void {
    if (!ctx) return
    if (!client) {
      ctx.ui.setStatus('nano-sandbox', undefined)
      return
    }
    ctx.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('accent', formatStatusLabel(client.info)))
  }

  async function ensureClient(ctx?: ExtensionContext): Promise<SandboxClient> {
    if (ctx?.cwd && ctx.cwd !== localCwd && !client) {
      localCwd = ctx.cwd
      currentOptions = { ...currentOptions, workspaceDir: localCwd }
    }
    if (client) return client
    if (!starting) {
      ctx?.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('muted', '🛡 nano-sandbox: starting...'))
      starting = createSandboxClient(currentOptions)
        .then((created) => {
          client = created
          refreshStatus(ctx)
          return created
        })
        .catch((err) => {
          ctx?.ui.setStatus('nano-sandbox', ctx.ui.theme.fg('error', '🛡 nano-sandbox: failed'))
          throw err
        })
        .finally(() => {
          starting = undefined
        })
    }
    return starting
  }

  // 会话启动时预热 WSL 2 / 本地沙箱守护进程并点亮状态栏
  pi.on('session_start', async (_event, ctx) => {
    localCwd = ctx.cwd
    currentOptions = { ...currentOptions, workspaceDir: localCwd }
    try {
      const active = await ensureClient(ctx)
      ctx.ui.notify(
        `nano-sandbox 已启用 (${active.info.transport}→${active.info.backend}, ${active.info.quotaBackend}, offline, .git🔒)`,
        'info',
      )
    } catch (err) {
      ctx.ui.notify(`nano-sandbox 启动失败 (Fail-Closed): ${(err as Error).message}`, 'error')
    }
  })

  // 会话退出时自动关闭长驻守护进程并清理 OverlayFS 临时层
  pi.on('session_shutdown', async (_event, ctx) => {
    const active = client
    client = undefined
    starting = undefined
    ctx.ui.setStatus('nano-sandbox', undefined)
    if (active) {
      await active.close()
    }
  })

  // 接管 4 大内置工具（保留 Pi 原生 schema、Prompt 指南与 TUI 彩色高亮/Diff 渲染）
  const baseRead = createReadToolDefinition(localCwd)
  const baseWrite = createWriteToolDefinition(localCwd)
  const baseEdit = createEditToolDefinition(localCwd)
  const baseBash = createBashToolDefinition(localCwd)

  pi.registerTool({
    name: baseRead.name,
    label: baseRead.label,
    description: baseRead.description,
    promptSnippet: baseRead.promptSnippet,
    promptGuidelines: baseRead.promptGuidelines,
    parameters: baseRead.parameters,
    async execute(id, params, signal, onUpdate, ctx) {
      const active = await ensureClient(ctx)
      const tool = createReadToolDefinition(ctx.cwd, {
        operations: createSandboxReadOps(active),
      })
      return tool.execute(id, params, signal, onUpdate, ctx)
    },
  })

  pi.registerTool({
    name: baseWrite.name,
    label: baseWrite.label,
    description: baseWrite.description,
    promptSnippet: baseWrite.promptSnippet,
    promptGuidelines: baseWrite.promptGuidelines,
    parameters: baseWrite.parameters,
    async execute(id, params, signal, onUpdate, ctx) {
      const active = await ensureClient(ctx)
      const tool = createWriteToolDefinition(ctx.cwd, {
        operations: createSandboxWriteOps(active),
      })
      return tool.execute(id, params, signal, onUpdate, ctx)
    },
  })

  pi.registerTool({
    name: baseEdit.name,
    label: baseEdit.label,
    description: baseEdit.description,
    promptSnippet: baseEdit.promptSnippet,
    promptGuidelines: baseEdit.promptGuidelines,
    parameters: baseEdit.parameters,
    async execute(id, params, signal, onUpdate, ctx) {
      const active = await ensureClient(ctx)
      const tool = createEditToolDefinition(ctx.cwd, {
        operations: createSandboxEditOps(active),
      })
      return tool.execute(id, params, signal, onUpdate, ctx)
    },
  })

  pi.registerTool({
    name: baseBash.name,
    label: baseBash.label,
    description: baseBash.description,
    promptSnippet: baseBash.promptSnippet,
    promptGuidelines: baseBash.promptGuidelines,
    parameters: baseBash.parameters,
    async execute(id, params, signal, onUpdate, ctx) {
      const active = await ensureClient(ctx)
      const tool = createBashToolDefinition(ctx.cwd, {
        operations: createSandboxBashOps(active, ctx.cwd),
        exposeSessionEnvironment: false,
      })
      return tool.execute(id, params, signal, onUpdate, ctx)
    },
  })

  // 接管用户手动敲的 !命令，同样受沙箱保护
  pi.on('user_bash', async (_event, ctx) => {
    const active = await ensureClient(ctx)
    return { operations: createSandboxBashOps(active, ctx.cwd) }
  })

  // 在每次对话前向系统提示词注入当前沙箱环境信息，防止模型误用 Windows 盘符或撞墙
  pi.on('before_agent_start', async (event, ctx) => {
    const active = await ensureClient(ctx)
    const p = active.info.policy
    const lines = [
      '',
      '## nano-sandbox Runtime Environment',
      `- The \`bash\` tool executes inside an isolated Linux sandbox (${active.info.backend} + ${active.info.quotaBackend}${p.seccomp ? ' + seccomp' : ''}).`,
      `- Inside \`bash\`, the workspace is mounted at \`/workspace\` (POSIX/Linux shell). Always use POSIX commands and relative paths rather than Windows drive paths.`,
      `- File tools (\`read\`, \`write\`, \`edit\`) share the same sandbox policy: access is strictly confined to the workspace directory.`,
      `- Mode: ${p.readOnly ? 'READ-ONLY (writes blocked)' : p.overlay ? 'OVERLAY Copy-on-Write (changes staged in isolated upper layer)' : 'READ-WRITE workspace'}${p.protectGit ? '; `.git` is read-only protected' : ''}.`,
      `- Network: ${p.network === false ? 'DISABLED (offline)' : p.network === true ? 'ENABLED' : 'CONTROLLED PROXY'}.`,
    ]
    return { systemPrompt: `${event.systemPrompt}\n${lines.join('\n')}` }
  })

  // ==========================================
  // 辅助函数：模式热切换前检查 Overlay 未提交改动（防呆保护）
  // ==========================================
  async function confirmSwitchIfDirtyOverlay(
    active: SandboxClient,
    ctx: ExtensionContext,
    actionLabel: string,
  ): Promise<boolean> {
    if (!active.info.policy.overlay) return true
    const pending = await active.diff()
    const total = countDiffChanges(pending)
    if (total === 0) return true

    const ok = await ctx.ui.confirm(
      `发现 ${total} 处未提交的 Overlay 改动`,
      `${formatDiffSummary(pending)}\n\n${actionLabel}会重建沙箱并丢弃这些未提交改动（建议先执行 /sandbox-commit）。确认丢弃并继续吗？`,
    )
    return ok
  }

  // ==========================================
  // 第 4 关：6 个 Pi 斜杠命令控制面板
  // ==========================================
  pi.registerCommand('sandbox', {
    description: '查看 nano-sandbox 当前隔离状态与硬件配额',
    handler: async (_args, ctx) => {
      const active = await ensureClient(ctx)
      const { info } = active
      const p = info.policy
      const lines = [
        `传输方式 : ${info.transport === 'wsl' ? 'Windows → WSL 2 (长驻 JSON-RPC)' : 'Linux 本地直连'}`,
        `隔离后端 : ${info.backend} (Seccomp: ${p.seccomp ? 'ON' : 'OFF'})`,
        `硬件配额 : ${info.quotaBackend} (${p.maxCpuCores} 核 / ${Math.round(p.memoryLimitBytes / 1024 / 1024)}MB / ${p.maxProcesses} 进程)`,
        `工作目录 : ${p.workspaceDir}`,
        `写入模式 : ${p.readOnly ? '只读 (readOnly)' : p.overlay ? 'OverlayFS 透明纸 (CoW)' : '直写工作区 (RW)'}`,
        `.git 保护: ${p.protectGit ? '已锁只读 🔒' : '未开启'}`,
        `网络策略 : ${p.network === false ? '彻底断网 (offline)' : p.network === true ? '直连放开' : '受控代理'}`,
      ]
      if (p.overlay) {
        lines.push('', formatDiffSummary(await active.diff()))
      }
      ctx.ui.notify(lines.join('\n'), 'info')
    },
  })

  pi.registerCommand('sandbox-ro', {
    description: '一键切换工作区只读模式 (readOnly)',
    handler: async (_args, ctx) => {
      const active = await ensureClient(ctx)
      const nextReadOnly = !active.info.policy.readOnly
      if (!(await confirmSwitchIfDirtyOverlay(active, ctx, '切换只读模式'))) {
        ctx.ui.notify('已取消切换，Overlay 改动已保留。', 'info')
        return
      }
      currentOptions = {
        ...currentOptions,
        readOnly: nextReadOnly,
        // 只读模式下自动关闭 overlay
        overlay: nextReadOnly ? false : currentOptions.overlay,
      }
      await active.reconfigure(currentOptions)
      refreshStatus(ctx)
      ctx.ui.notify(
        nextReadOnly ? '已切换为只读模式 (readOnly: ON)，工作区禁止一切写入。' : '已关闭只读模式，恢复可写工作区。',
        'info',
      )
    },
  })

  pi.registerCommand('sandbox-overlay', {
    description: '一键开关 OverlayFS 透明描图纸模式 (支持 diff / rollback / commit)',
    handler: async (_args, ctx) => {
      const active = await ensureClient(ctx)
      const nextOverlay = !active.info.policy.overlay
      if (!nextOverlay && !(await confirmSwitchIfDirtyOverlay(active, ctx, '关闭 OverlayFS 模式'))) {
        ctx.ui.notify('已取消关闭，Overlay 改动已保留。可先用 /sandbox-diff 查看或 /sandbox-commit 落盘。', 'info')
        return
      }
      currentOptions = {
        ...currentOptions,
        overlay: nextOverlay,
        // 开启 overlay 时自动退出只读模式
        readOnly: nextOverlay ? false : currentOptions.readOnly,
      }
      await active.reconfigure(currentOptions)
      refreshStatus(ctx)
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
