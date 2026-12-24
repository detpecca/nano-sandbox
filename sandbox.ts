import { spawn, spawnSync } from 'node:child_process'
import {
  accessSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  rmSync,
  statSync,
} from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  createOverlayWorkspace,
  readRegularFileSafe,
  writeRegularFileSafe,
} from './overlay.ts'
import type { OverlayDiff, OverlayWorkspace } from './overlay.ts'
import { createPolicy, isPathInside } from './policy.ts'
import type { PolicyInput, SandboxPolicy } from './policy.ts'
import { startSandboxProxy } from './proxy.ts'
import type { RunningProxy } from './proxy.ts'
import { isSeccompSupportedArch, writeTempSeccompFile } from './seccomp.ts'

export type { OverlayDiff } from './overlay.ts'
export type { GatewayPresetName, GatewayRoute, NetworkProxyConfig } from './proxy.ts'
export { buildGatewayPreset, GATEWAY_PRESETS } from './proxy.ts'
export { BLOCKED_SYSCALLS_X86_64 } from './seccomp.ts'

export type SandboxBackend = 'bwrap' | 'landlock' | 'plain'
export type QuotaBackend = 'cgroup-v2' | 'rlimit'
export type ExecStatus = 'ok' | 'command_failed' | 'timeout' | 'aborted' | 'sandbox_failed'

export interface ExecOptions {
  /** 实时流式输出回调（合并推送 stdout 与 stderr，供 Pi TUI 实时滚动显示） */
  onData?: (chunk: Buffer) => void
  /** 外部中断信号（如用户在 Pi 按下 Esc，触发后立即整组强杀进程） */
  signal?: AbortSignal
  /** 单次命令超时覆盖（毫秒），未传时使用 policy.timeoutMs */
  timeoutMs?: number
}

export interface SandboxOptions extends PolicyInput {
  backend?: 'auto' | SandboxBackend
  /** 硬件配额后端：默认 auto（优先 systemd-run Cgroups v2，不可用时自动降级 rlimit） */
  quotaBackend?: 'auto' | QuotaBackend
  /**
   * Fail-Closed 保护开关（默认 false）：
   * 只有显式设为 true 时，才允许在内核隔离不可用时降级到无隔离的 plain 模式。
   */
  allowUnsafePlain?: boolean
  /** 可选自定义 bwrap 可执行文件路径（默认 'bwrap'） */
  bwrapBin?: string
}

export interface ExecResult {
  status: ExecStatus
  backend: SandboxBackend
  quotaBackend: QuotaBackend
  exitCode: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  stdoutTruncated: boolean
  stderrTruncated: boolean
  timedOut: boolean
  aborted: boolean
  /** 仅当 status === 'sandbox_failed' 时有值，明确告知这是沙箱基础设施故障而非业务报错 */
  sandboxError?: string
}

export interface Sandbox {
  readonly policy: SandboxPolicy
  readonly backend: SandboxBackend
  readonly quotaBackend: QuotaBackend
  /** 调用方策略是否请求启用 Seccomp */
  readonly seccompRequested: boolean
  /** 当前内核/后端是否真实装载了 Seccomp-BPF（绝不虚报） */
  readonly seccompApplied: boolean
  /** 通道 1：在内核隔离沙箱中执行外部命令（支持流式输出 onData 与 AbortSignal 强杀） */
  exec(command: string, args?: string[], execOptions?: ExecOptions): Promise<ExecResult>
  /** 通道 2：进程内受控文件工具，与 exec 共享同一份 SandboxPolicy（及同一张 Overlay 透明纸） */
  readFile(targetPath: string): string
  readFileBuffer(targetPath: string): Buffer
  access(targetPath: string, mode?: 'read' | 'write'): void
  mkdir(targetPath: string): void
  writeFile(targetPath: string, content: string): void
  editFile(targetPath: string, oldText: string, newText: string): void
  /** OverlayFS 交易式工作区方法（需开启 overlay: true） */
  diff(): OverlayDiff
  rollback(): void
  commit(): OverlayDiff
  dispose(): void
}

interface Invocation {
  bin: string
  argv: string[]
  tmpDir: string
  cwd?: string
  extraPathDir?: string
  hostEnv?: Record<string, string>
  /** 若使用 systemd-run --user --scope，记录 unit 名用于超时/中断时整 Cgroup 灭口（防 setsid 逃逸） */
  cgroupUnit?: string
  /** 若存在，作为第 4 个 stdio (fd 3) 透传给 bwrap --seccomp 3 */
  seccompFd?: number
  cleanup: () => void
}

interface ProbeResult {
  ok: boolean
  reason?: string
}

export interface RunnerFailureRule {
  backend: SandboxBackend
  pattern: RegExp
  reason: string
}

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url))
const LANDLOCK_HELPER = resolve(CURRENT_DIR, 'landlock-exec.py')
const PROXY_BRIDGE = resolve(CURRENT_DIR, 'proxy-bridge.py')
const SANDBOX_PROXY_SOCK = '/run/nano-proxy/proxy.sock'
const SANDBOX_PROXY_BRIDGE = '/run/nano-proxy/bridge.py'
const SANDBOX_NODE_MOUNT = '/opt/node'

/** 穷举 `.git` 全部 2^3 = 8 种 ASCII 大小写变体，彻底封死 WSL DrvFS 大小写 VFS dentry 绕过只读挂载点 */
const GIT_CASE_VARIANTS = [
  '.git',
  '.giT',
  '.gIt',
  '.gIT',
  '.Git',
  '.GiT',
  '.GIt',
  '.GIT',
] as const

/** 非 Overlay 且工作区初始无 .git 时的临时只读占位挂载点引用计数（防并发 exec 互删，退出后自动清理零残留） */
const ephemeralGitPlaceholders = new Map<string, number>()

function acquireEphemeralGitPlaceholder(
  workspaceDir: string,
): { kind: 'acquired'; release: () => void } | { kind: 'existing' } | { kind: 'readonly_host' } {
  const gitPath = resolve(workspaceDir, '.git')
  const count = ephemeralGitPlaceholders.get(workspaceDir) ?? 0
  if (count === 0) {
    try {
      mkdirSync(gitPath)
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code
      if (code === 'EEXIST') return { kind: 'existing' }
      if (code === 'EACCES' || code === 'EROFS' || code === 'EPERM') return { kind: 'readonly_host' }
      throw err
    }
  }
  ephemeralGitPlaceholders.set(workspaceDir, count + 1)

  let released = false
  return {
    kind: 'acquired',
    release: () => {
      if (released) return
      released = true
      const cur = (ephemeralGitPlaceholders.get(workspaceDir) ?? 1) - 1
      if (cur <= 0) {
        ephemeralGitPlaceholders.delete(workspaceDir)
        try {
          // 仅删除空占位目录，绝不递归删除以免误伤宿主机外部新建的真实 .git
          rmdirSync(gitPath)
        } catch {
          // 忽略（已被删除或非空）
        }
      } else {
        ephemeralGitPlaceholders.set(workspaceDir, cur)
      }
    },
  }
}

export type ExternalNodeMount =
  | { kind: 'dir'; rootDir: string }
  | { kind: 'file'; binPath: string }

/** 绝不能整目录作为 Node 根目录挂载的宽泛公共/根路径（精确命中时降级单文件挂载） */
const FORBIDDEN_NODE_EXACT_ROOTS = new Set([
  '/',
  '/bin',
  '/sbin',
  '/usr',
  '/lib',
  '/lib64',
  '/etc',
  '/opt',
  '/var',
  '/tmp',
  '/home',
  '/root',
  '/proc',
  '/sys',
  '/dev',
  '/boot',
  '/run',
  '/mnt',
])

/** 绝不能从其子树整目录挂载的系统敏感路径 */
const FORBIDDEN_NODE_SYSTEM_TREES = [
  '/bin',
  '/sbin',
  '/usr',
  '/lib',
  '/lib64',
  '/etc',
  '/root',
  '/proc',
  '/sys',
  '/dev',
  '/boot',
  '/run',
]

/**
 * 若当前 Node 运行时安装在 /usr 之外（如 ~/.local/node、~/.nvm、~/.fnm），
 * 计算最小权限只读挂载方案：
 * - 若位于独立工具根目录（如 ~/.local/node），整目录只读挂到 /opt/node（保留 npm/npx 可用）；
 * - 若位于宽泛公共/用户目录（如 ~/bin/node、~/.local/bin/node、/bin/node），严禁把整个 $HOME、~/.local 或 /
 *   挂载进沙箱！自动退化为仅只读挂载单个 node 二进制文件！
 */
export function detectExternalNodeMount(
  execBin = process.execPath,
  homeDir = process.env.HOME,
): ExternalNodeMount | undefined {
  if (!execBin || execBin.startsWith('/usr/')) return undefined
  if (!existsSync(execBin)) return undefined

  let realBin: string
  try {
    realBin = realpathSync(execBin)
  } catch {
    realBin = execBin
  }
  if (realBin.startsWith('/usr/')) return undefined

  const binDir = dirname(realBin)
  const rootDir = dirname(binDir)

  const forbidden = new Set<string>(FORBIDDEN_NODE_EXACT_ROOTS)
  if (homeDir && existsSync(homeDir)) {
    try {
      const realHome = realpathSync(homeDir)
      forbidden.add(realHome)
      forbidden.add(resolve(realHome, '.local'))
      forbidden.add(resolve(realHome, '.config'))
      forbidden.add(resolve(realHome, '.cache'))
    } catch {
      forbidden.add(homeDir)
      forbidden.add(resolve(homeDir, '.local'))
    }
  }

  // 仅当 binDir 名为 'bin' 且其父目录不是任何公共/敏感根目录或系统子树时，才允许整目录挂载
  if (
    binDir.endsWith('/bin') &&
    !forbidden.has(rootDir) &&
    !FORBIDDEN_NODE_SYSTEM_TREES.some((p) => isPathInside(rootDir, p))
  ) {
    return { kind: 'dir', rootDir }
  }

  return { kind: 'file', binPath: realBin }
}

// ==========================================
// 沙箱故障识别规则（区分“沙箱启动坏了” vs “业务脚本报错”）
// ==========================================
const RUNNER_FAILURE_RULES: readonly RunnerFailureRule[] = [
  {
    backend: 'bwrap',
    // bwrap: execvp ... 是业务命令不存在（业务失败）；其他 bwrap/prlimit/taskset/systemd-run 报错才是沙箱自身故障
    pattern: /^(?:bwrap:\s+(?!execvp\b)|(?:prlimit|taskset|systemd-run):|Failed to connect to bus).+/im,
    reason: 'bwrap 沙箱运行时初始化失败（可能是 User Namespace、挂载或配额受限）',
  },
  {
    backend: 'landlock',
    pattern: /\[landlock-runner\]|landlock_(create_ruleset|add_rule|restrict_self)|prctl\(NO_NEW_PRIVS\)|^(?:(?:prlimit|taskset|systemd-run):|Failed to connect to bus)/im,
    reason: 'Landlock 沙箱加锁失败（可能是内核不支持或目录所在文件系统不兼容）',
  },
]

export function matchRunnerFailure(
  backend: SandboxBackend,
  exitCode: number | null,
  stderr: string,
): string | undefined {
  if (exitCode === 0) return undefined
  for (const rule of RUNNER_FAILURE_RULES) {
    if (rule.backend === backend && rule.pattern.test(stderr)) {
      const firstLine = stderr.split('\n').find((line) => rule.pattern.test(line))?.trim()
      return firstLine ? `${rule.reason}: ${firstLine}` : rule.reason
    }
  }
  return undefined
}

// ==========================================
// 积木 1：环境清洗（最小白名单）
// ==========================================
function buildSafeEnv(
  tmpDir: string,
  extraEnv?: Readonly<Record<string, string>>,
  extraPathDir?: string,
): Record<string, string> {
  const basePath = '/usr/local/bin:/usr/bin:/bin'
  return {
    PATH: extraPathDir ? `${extraPathDir}:${basePath}` : basePath,
    HOME: tmpDir,
    TMPDIR: tmpDir,
    LANG: 'C.UTF-8',
    TERM: 'xterm-256color',
    ...extraEnv,
  }
}

// ==========================================
// 积木 1.5：有界输出收集器（防止日志炸弹撑爆 Node 内存和 LLM 上下文）
// ==========================================
function createBoundedCollector(maxBytes: number) {
  const chunks: Buffer[] = []
  let keptBytes = 0
  let totalBytes = 0
  let truncated = false

  return {
    push(chunk: Buffer): void {
      totalBytes += chunk.length
      if (keptBytes >= maxBytes) {
        truncated = true
        return
      }
      const remaining = maxBytes - keptBytes
      if (chunk.length <= remaining) {
        chunks.push(chunk)
        keptBytes += chunk.length
      } else {
        chunks.push(chunk.subarray(0, remaining))
        keptBytes += remaining
        truncated = true
      }
    },
    finish(): { text: string; truncated: boolean } {
      // 仅去除末尾空白/换行，绝不裁剪首列空格（避免破坏 `git status --porcelain` 的 ' M foo.ts' 等格式语义）
      const raw = Buffer.concat(chunks, keptBytes).toString('utf-8').trimEnd()
      if (!truncated) {
        return { text: raw, truncated: false }
      }
      const notice = `[output truncated: kept ${keptBytes}/${totalBytes} bytes, limit=${maxBytes}]`
      return {
        text: raw ? `${raw}\n${notice}` : notice,
        truncated: true,
      }
    },
  }
}

// ==========================================
// 积木 2：Linux 进程组 + Cgroup Scope 整组清理（防 setsid 孙进程逃逸与孤儿进程泄漏）
// ==========================================
function killProcessGroup(
  pid: number,
  cgroupUnit?: string,
  runtimeDir?: string,
): void {
  try {
    process.kill(-pid, 'SIGTERM')
  } catch {
    // 进程组可能已退出
  }

  if (cgroupUnit) {
    // 直接通过 systemd-user 对整个 Cgroup scope 内所有进程（含 setsid 逃逸孙进程）内核级灭口
    try {
      spawnSync(
        'systemctl',
        ['--user', 'kill', '--kill-whom=all', '-s', 'SIGKILL', cgroupUnit],
        {
          env: runtimeDir
            ? { PATH: '/usr/local/bin:/usr/bin:/bin', XDG_RUNTIME_DIR: runtimeDir }
            : { PATH: '/usr/local/bin:/usr/bin:/bin' },
          stdio: 'ignore',
          timeout: 1000,
        },
      )
    } catch {
      // 忽略 unit 已自然退出
    }
  }

  const forceTimer = setTimeout(() => {
    try {
      process.kill(-pid, 'SIGKILL')
    } catch {
      // 进程组已退出
    }
  }, 500)

  forceTimer.unref()
}

/** 读取当前容器/进程实际允许运行的 CPU 核心 ID 列表（修复非 0 核 cpuset 容器硬编码 taskset -c 0 失败） */
function detectAllowedCpuList(maxCores: number): string {
  try {
    const status = readFileSync('/proc/self/status', 'utf-8')
    const match = /^Cpus_allowed_list:\s*(.+)$/m.exec(status)
    if (match) {
      const ids: number[] = []
      for (const part of match[1].trim().split(',')) {
        const range = part.trim().split('-')
        if (range.length === 1) {
          const n = Number(range[0])
          if (Number.isInteger(n) && n >= 0) ids.push(n)
        } else if (range.length === 2) {
          const start = Number(range[0])
          const end = Number(range[1])
          if (Number.isInteger(start) && Number.isInteger(end) && start >= 0 && end >= start) {
            for (let c = start; c <= end && ids.length < maxCores; c++) {
              ids.push(c)
            }
          }
        }
        if (ids.length >= maxCores) break
      }
      if (ids.length > 0) {
        return ids.slice(0, maxCores).join(',')
      }
    }
  } catch {
    // 非 Linux 或无法读取 /proc/self/status 时回退
  }
  return maxCores === 1 ? '0' : `0-${maxCores - 1}`
}

let scopeUnitSeq = 0

/**
 * 严格判定当前后端能否满足 Seccomp 策略（Fail-Closed，绝不静默跳过后虚报 ON）：
 * 1) 若用户请求 seccomp: true 但架构不支持内置 cBPF（非 Linux x86_64），直接 Fail-Closed 抛错；
 * 2) 若处于 Landlock 后端且 network: false，断网强依赖 Seccomp 参数过滤，未启用 Seccomp 时强制 Fail-Closed。
 */
export function resolveSeccompApplied(
  backend: SandboxBackend,
  policy: Pick<SandboxPolicy, 'seccomp' | 'network'>,
  archSupported = isSeccompSupportedArch(),
): { seccompRequested: boolean; seccompApplied: boolean } {
  const seccompRequested = policy.seccomp

  if (backend === 'plain') {
    return { seccompRequested, seccompApplied: false }
  }

  if (seccompRequested && !archSupported) {
    throw new Error(
      `Fail-Closed 拦截：已请求 seccomp: true，但当前架构 (${process.platform}/${process.arch}) 不支持内置 x86_64 Seccomp-BPF 策略。如确认降级，请显式设置 seccomp: false`,
    )
  }

  const seccompApplied = seccompRequested && archSupported
  if (backend === 'landlock' && policy.network === false && !seccompApplied) {
    throw new Error(
      'Fail-Closed 拦截：Landlock 后端在 network: false 断网模式下强依赖 Seccomp 拦截 AF_INET/AF_INET6，禁止在无 Seccomp 状态下静默放开网络',
    )
  }

  return { seccompRequested, seccompApplied }
}

// ==========================================
// Tier 1 后端：从同一份 SandboxPolicy 派生 bwrap 参数
// ==========================================
function buildBwrapInvocation(
  command: string,
  args: string[],
  policy: SandboxPolicy,
  bwrapBin: string,
  applySeccomp: boolean,
  proxySocketPath?: string,
  overlay?: OverlayWorkspace,
  isProbe = false,
): Invocation {
  const bwrapArgs: string[] = [
    '--ro-bind', '/usr', '/usr',
    '--symlink', 'usr/bin', '/bin',
    '--symlink', 'usr/sbin', '/sbin',
    '--symlink', 'usr/lib', '/lib',
    '--symlink', 'usr/lib64', '/lib64',
    '--ro-bind-try', '/etc/alternatives', '/etc/alternatives',
    '--ro-bind-try', '/etc/ld.so.cache', '/etc/ld.so.cache',
    '--dev', '/dev',
    '--proc', '/proc',
    '--size', String(policy.tmpfsSizeBytes),
    '--tmpfs', '/tmp',
  ]

  // 若宿主机 Node 安装在 /usr 外（如 ~/.local/node），按最小权限只读挂载进 /opt/node（绝不暴露 $HOME / ~/.local / /）
  const externalNode = detectExternalNodeMount()
  let extraPathDir: string | undefined
  if (externalNode?.kind === 'dir') {
    bwrapArgs.push('--ro-bind', externalNode.rootDir, SANDBOX_NODE_MOUNT)
    extraPathDir = `${SANDBOX_NODE_MOUNT}/bin`
  } else if (externalNode?.kind === 'file') {
    bwrapArgs.push('--ro-bind', externalNode.binPath, `${SANDBOX_NODE_MOUNT}/bin/node`)
    extraPathDir = `${SANDBOX_NODE_MOUNT}/bin`
  }

  if (overlay && !policy.readOnly) {
    // OverlayFS 写时复制：原项目只读底层 + 透明差异层 upper，原项目纹丝不动！
    bwrapArgs.push(
      '--overlay-src', overlay.lowerDir,
      '--overlay', overlay.upperDir, overlay.workDir, '/workspace',
    )
  } else {
    bwrapArgs.push(policy.readOnly ? '--ro-bind' : '--bind', policy.workspaceDir, '/workspace')
  }

  // 嵌套只读挂载锁死 .git（先用 lstatSync 校验禁止软链！彻底堵死 .git -> ../tmp 越界挂载、WSL .GIT 绕过及无 .git 时偷建 hooks）
  let cleanupGitGuard = () => {}
  if (!policy.readOnly && policy.protectGit) {
    const mountPlaceholder = (): boolean => {
      const acquired = acquireEphemeralGitPlaceholder(policy.workspaceDir)
      if (acquired.kind === 'acquired') {
        const emptyGuardDir = mkdtempSync('/tmp/nano-git-guard-')
        cleanupGitGuard = () => {
          acquired.release()
          rmSync(emptyGuardDir, { recursive: true, force: true })
        }
        const mountTargets = policy.isCaseInsensitive ? GIT_CASE_VARIANTS : ['.git']
        for (const variant of mountTargets) {
          bwrapArgs.push('--ro-bind', emptyGuardDir, `/workspace/${variant}`)
        }
        return true
      }
      // readonly_host 表示宿主目录本身不可写，无需占位；existing 返回 false 回落按真实 .git 挂载
      return acquired.kind === 'readonly_host'
    }

    // 关键修复：先判断当前是否已有并发 exec 持有临时 .git 占位，防止把并发临时占位误认成真实 .git 漏增引用计数导致竞争失败！
    const hasActivePlaceholder = !overlay && (ephemeralGitPlaceholders.get(policy.workspaceDir) ?? 0) > 0
    if (hasActivePlaceholder) {
      if (!isProbe) {
        mountPlaceholder()
      }
    } else {
      let existingGitPath: string | undefined
      let existingGitName: string | undefined

      if (policy.isCaseInsensitive) {
        try {
          for (const entry of readdirSync(policy.workspaceDir)) {
            if (entry.toLowerCase() === '.git') {
              existingGitName = entry
              existingGitPath = resolve(policy.workspaceDir, entry)
              break
            }
          }
        } catch {
          // 忽略
        }
      } else {
        const candidate = resolve(policy.workspaceDir, '.git')
        try {
          lstatSync(candidate)
          existingGitName = '.git'
          existingGitPath = candidate
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        }
      }

      if (existingGitPath && existingGitName) {
        const st = lstatSync(existingGitPath)
        if (st.isSymbolicLink()) {
          throw new Error(
            `安全拦截 [bwrap]：检测到工作区内的 "${existingGitName}" 为符号链接，在 protectGit: true 下拒绝越界只读挂载`,
          )
        }
        if (st.isDirectory() || st.isFile()) {
          // 在大小写不敏感挂载盘（WSL DrvFS）上将全部 8 种 .git 大小写变体一并只读挂载，杜绝 VFS dentry 绕过！
          const mountTargets = policy.isCaseInsensitive ? GIT_CASE_VARIANTS : [existingGitName]
          for (const variant of mountTargets) {
            bwrapArgs.push('--ro-bind', existingGitPath, `/workspace/${variant}`)
          }
        }
      } else if (!overlay && !isProbe) {
        // 非 Overlay、非启动探针且工作区初始无 .git：挂临时只读空目录占死 /workspace/.git（退出后引用计数归零自动 rmdir 零残留）
        mountPlaceholder()
      }
    }
  }

  bwrapArgs.push(
    '--chdir', '/workspace',
    '--unshare-all',
    '--die-with-parent',
    // 擦除可能传给外层 systemd-run 的宿主机运行时目录变量，防止泄露进沙箱
    '--unsetenv', 'XDG_RUNTIME_DIR',
  )

  // Seccomp-BPF 高危系统调用黑名单（通过 fd 3 传给 bwrap --seccomp 3）
  // 注：bwrap 的断网已由 --unshare-net 彻底保证，此处不拦截沙箱内回环 AF_INET 以兼容代理桥接
  let seccompFd: number | undefined
  let cleanupSeccomp = () => {}
  if (applySeccomp) {
    const bpf = writeTempSeccompFile({ blockInetSockets: false })
    seccompFd = openSync(bpf.filePath, 'r')
    let fdClosed = false
    cleanupSeccomp = () => {
      if (!fdClosed && seccompFd !== undefined) {
        fdClosed = true
        try {
          closeSync(seccompFd)
        } catch {
          // 忽略已关闭
        }
      }
      bpf.cleanup()
    }
    bwrapArgs.push('--seccomp', '3')
  }

  if (policy.network === true) {
    // 完全放开直连网络（仅在显式 network: true 时启用）
    bwrapArgs.push(
      '--share-net',
      '--ro-bind-try', '/etc/resolv.conf', '/etc/resolv.conf',
      '--ro-bind-try', '/etc/ssl', '/etc/ssl',
    )
    bwrapArgs.push('--', command, ...args)
  } else if (proxySocketPath) {
    // 代理模式：保持 --unshare-all（彻底断直连网！），仅挂载唯一 Unix Socket + 只读桥接脚本
    bwrapArgs.push(
      '--ro-bind-try', '/etc/ssl', '/etc/ssl',
      '--ro-bind', PROXY_BRIDGE, SANDBOX_PROXY_BRIDGE,
      '--bind', proxySocketPath, SANDBOX_PROXY_SOCK,
      '--',
      'python3', SANDBOX_PROXY_BRIDGE,
      '--sock', SANDBOX_PROXY_SOCK,
      '--',
      command, ...args,
    )
  } else {
    bwrapArgs.push('--', command, ...args)
  }

  return {
    bin: bwrapBin,
    argv: bwrapArgs,
    tmpDir: '/tmp',
    extraPathDir,
    seccompFd,
    cleanup: () => {
      cleanupSeccomp()
      cleanupGitGuard()
    },
  }
}

// ==========================================
// Tier 2 后端：从同一份 SandboxPolicy 派生 Landlock 参数
// ==========================================
function buildLandlockInvocation(
  command: string,
  args: string[],
  policy: SandboxPolicy,
  applySeccomp: boolean,
  quotaBackend: QuotaBackend,
  warnOnGit = true,
  proxySocketPath?: string,
): Invocation {
  const scratchDir = mkdtempSync('/tmp/nano-sandbox-')

  if (
    warnOnGit &&
    !policy.readOnly &&
    policy.protectGit &&
    existsSync(resolve(policy.workspaceDir, '.git'))
  ) {
    console.warn(
      '[nano-sandbox] 提示：Landlock 的 exec 通道不支持对可写父目录的 .git 子目录单独降只读（进程内 writeFile/editFile 仍会拦截）',
    )
  }

  if (warnOnGit && proxySocketPath) {
    console.warn(
      '[nano-sandbox] 提示：Landlock 无独立 Network Namespace，代理模式仅提供白名单与 Token 注入，无法阻止恶意进程主动绕过 HTTP_PROXY 直连网络',
    )
  }

  const llArgs: string[] = [
    LANDLOCK_HELPER,
    '--ro', '/usr',
    '--ro', '/etc/ld.so.cache',
    '--ro', '/etc/alternatives',
    '--ro', '/dev/zero',
    '--ro', '/dev/urandom',
    '--ro', '/dev/random',
    policy.readOnly ? '--ro' : '--rw', policy.workspaceDir,
    '--rw', scratchDir,
    '--rw', '/dev/null',
  ]

  // 联网或代理模式补齐 CA 证书与 DNS 解析配置只读白名单（修复 Landlock 联网 HTTPS / DNS 被 EACCES 拒死）
  if (policy.network === true || proxySocketPath) {
    for (const roNetPath of ['/etc/ssl', '/etc/ca-certificates', '/usr/share/ca-certificates']) {
      if (existsSync(roNetPath)) llArgs.push('--ro', roNetPath)
    }
  }
  if (policy.network === true) {
    for (const dnsPath of ['/etc/resolv.conf', '/etc/hosts', '/etc/nsswitch.conf']) {
      if (existsSync(dnsPath)) {
        llArgs.push('--ro', dnsPath)
        try {
          const realDns = realpathSync(dnsPath)
          if (realDns !== dnsPath) {
            llArgs.push('--ro', realDns)
          }
        } catch {
          // 忽略无法解析的软链
        }
      }
    }
  }

  const externalNode = detectExternalNodeMount()
  let extraPathDir: string | undefined
  if (externalNode?.kind === 'dir') {
    llArgs.push('--ro', externalNode.rootDir)
    extraPathDir = `${externalNode.rootDir}/bin`
  } else if (externalNode?.kind === 'file') {
    llArgs.push('--ro', externalNode.binPath)
    extraPathDir = dirname(externalNode.binPath)
  }

  // 断网模式下开启 Landlock ABI v4+ TCP 拦截（与 Seccomp 形成纵深双保险）
  if (policy.network === false) {
    llArgs.push('--no-net')
  }

  // Landlock 降级模式叠加 Seccomp-BPF：
  // 1) 封禁高危系统调用、clone 命名空间、新挂载 API、x32 ABI 及 AF_NETLINK/AF_PACKET/AF_VSOCK
  // 2) network === false 时同时封禁 AF_INET/AF_INET6 与 AF_UNIX（堵死直连宿主机 systemd D-Bus / docker.sock！）
  // 3) 无 Cgroups v2 (rlimit) 时封禁 setsid/setpgid，防止后台孙进程脱离进程组泄漏孤儿进程！
  let cleanupSeccomp = () => {}
  if (applySeccomp) {
    const bpf = writeTempSeccompFile({
      blockInetSockets: policy.network === false,
      blockUnixSockets: policy.network === false,
      blockProcessGroupEscape: quotaBackend === 'rlimit',
    })
    llArgs.push('--seccomp-bpf', bpf.filePath)
    cleanupSeccomp = bpf.cleanup
  }

  if (proxySocketPath) {
    llArgs.push(
      '--ro', PROXY_BRIDGE,
      '--rw', proxySocketPath,
      '--chdir', policy.workspaceDir,
      '--',
      'python3', PROXY_BRIDGE,
      '--sock', proxySocketPath,
      '--',
      command, ...args,
    )
  } else {
    llArgs.push('--chdir', policy.workspaceDir, '--', command, ...args)
  }

  return {
    bin: 'python3',
    argv: llArgs,
    tmpDir: scratchDir,
    extraPathDir,
    cleanup: () => {
      cleanupSeccomp()
      rmSync(scratchDir, { recursive: true, force: true })
    },
  }
}

// ==========================================
// 积木 2.5：硬件资源配额包装（优先无特权 Cgroups v2，自动降级 taskset + prlimit）
// ==========================================
function getUserRuntimeDir(): string | undefined {
  if (process.env.XDG_RUNTIME_DIR) return process.env.XDG_RUNTIME_DIR
  if (typeof process.getuid === 'function') {
    const candidate = `/run/user/${process.getuid()}`
    if (existsSync(candidate)) return candidate
  }
  return undefined
}

function detectQuotaBackend(): QuotaBackend {
  const runtimeDir = getUserRuntimeDir()
  if (!runtimeDir) return 'rlimit'

  const probe = spawnSync(
    'systemd-run',
    [
      '--user', '--scope', '--quiet',
      '-p', 'MemoryMax=64M',
      '-p', 'TasksMax=16',
      '--', '/usr/bin/true',
    ],
    {
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', XDG_RUNTIME_DIR: runtimeDir },
      stdio: 'ignore',
      timeout: 2000,
    },
  )
  return probe.status === 0 ? 'cgroup-v2' : 'rlimit'
}

function wrapWithResourceLimits(
  inv: Invocation,
  policy: SandboxPolicy,
  quotaBackend: QuotaBackend,
  effectiveTimeoutMs = policy.timeoutMs,
): Invocation {
  const cpuList = detectAllowedCpuList(policy.maxCpuCores)
  const cpuTimeSec = Math.max(1, Math.ceil(effectiveTimeoutMs / 1000) * policy.maxCpuCores)

  if (quotaBackend === 'cgroup-v2') {
    const runtimeDir = getUserRuntimeDir()
    const cgroupUnit = `nano-sandbox-${process.pid}-${++scopeUnitSeq}.scope`
    // Cgroups v2 负责整棵进程树总物理内存(MemoryMax)、总进程数防 Fork 炸弹(TasksMax)、CPU 算力(CPUQuota)
    // 分配唯一 unit 名以便超时/中断时用 systemctl --user kill 灭杀包括 setsid 孙进程在内的整组进程
    return {
      ...inv,
      bin: 'systemd-run',
      argv: [
        '--user', '--scope', '--quiet',
        `--unit=${cgroupUnit}`,
        '-p', `MemoryMax=${policy.memoryLimitBytes}`,
        '-p', 'MemorySwapMax=0',
        '-p', `CPUQuota=${policy.maxCpuCores * 100}%`,
        '-p', `TasksMax=${policy.maxProcesses}`,
        '--',
        'taskset', '-c', cpuList,
        'prlimit',
        `--cpu=${cpuTimeSec}`,
        `--fsize=${policy.maxFileSizeBytes}`,
        '--',
        inv.bin,
        ...inv.argv,
      ],
      cgroupUnit,
      hostEnv: runtimeDir ? { XDG_RUNTIME_DIR: runtimeDir } : undefined,
    }
  }

  // 无 systemd 降级方案：使用 --data (RLIMIT_DATA) 限制堆/可写私有匿名内存而非 --as (RLIMIT_AS)，
  // 既可拦截内存炸弹，又不会误杀 Node.js/V8 的 PROT_NONE 虚拟地址笼预留！
  return {
    ...inv,
    bin: 'taskset',
    argv: [
      '-c', cpuList,
      'prlimit',
      `--data=${policy.memoryLimitBytes}`,
      `--cpu=${cpuTimeSec}`,
      `--fsize=${policy.maxFileSizeBytes}`,
      '--',
      inv.bin,
      ...inv.argv,
    ],
  }
}

// ==========================================
// 积木 3：真实配置启动探针（Fail-Closed）
// 用真实 policy 试跑一次 /usr/bin/true，确保当前内核、挂载与硬件配额均可用
// ==========================================
function runStartupProbe(
  backend: 'bwrap' | 'landlock',
  policy: SandboxPolicy,
  bwrapBin: string,
  quotaBackend: QuotaBackend,
  overlay?: OverlayWorkspace,
): ProbeResult {
  if (backend === 'landlock' && !existsSync(LANDLOCK_HELPER)) {
    return { ok: false, reason: `缺少 Landlock 启动器: ${LANDLOCK_HELPER}` }
  }

  let applySeccomp: boolean
  try {
    applySeccomp = resolveSeccompApplied(backend, policy).seccompApplied
  } catch (err) {
    return { ok: false, reason: (err as Error).message }
  }

  const rawInv =
    backend === 'bwrap'
      ? buildBwrapInvocation('/usr/bin/true', [], policy, bwrapBin, applySeccomp, undefined, overlay, true)
      : buildLandlockInvocation('/usr/bin/true', [], policy, applySeccomp, quotaBackend, false)
  const inv = wrapWithResourceLimits(rawInv, policy, quotaBackend)

  try {
    const res = spawnSync(inv.bin, inv.argv, {
      env: { ...buildSafeEnv(inv.tmpDir, policy.extraEnv, inv.extraPathDir), ...inv.hostEnv },
      stdio: inv.seccompFd !== undefined ? ['ignore', 'pipe', 'pipe', inv.seccompFd] : ['ignore', 'pipe', 'pipe'],
      encoding: 'utf-8',
      timeout: 2000,
    })

    if (res.error) {
      return { ok: false, reason: `${inv.bin} 启动失败: ${res.error.message}` }
    }
    if (res.status !== 0) {
      const detail = (res.stderr || '').trim() || `exit code ${res.status}`
      return { ok: false, reason: `${backend} 探针失败: ${detail}` }
    }
    return { ok: true }
  } finally {
    inv.cleanup()
  }
}

function selectBackendFailClosed(
  requested: 'auto' | SandboxBackend,
  policy: SandboxPolicy,
  allowUnsafePlain: boolean,
  bwrapBin: string,
  quotaBackend: QuotaBackend,
  overlay?: OverlayWorkspace,
): SandboxBackend {
  // OverlayFS 依赖 Mount Namespace (bwrap)，绝不允许静默降级成直接修改原项目！
  if (policy.overlay) {
    if (requested !== 'auto' && requested !== 'bwrap') {
      throw new Error(
        `Fail-Closed 拦截：overlay: true 仅支持 bwrap 后端，禁止降级至 ${requested}（防止直接篡改原项目）`,
      )
    }
    const bwrapProbe = runStartupProbe('bwrap', policy, bwrapBin, quotaBackend, overlay)
    if (!bwrapProbe.ok) {
      throw new Error(
        `Fail-Closed 拦截：OverlayFS 启动探针未通过，拒绝退化为直接修改原项目 (${bwrapProbe.reason})`,
      )
    }
    return 'bwrap'
  }

  if (requested === 'plain') {
    if (!allowUnsafePlain) {
      throw new Error(
        'Fail-Closed 拦截：禁止静默使用无隔离的 plain 模式；如确需无隔离执行，请显式传入 allowUnsafePlain: true',
      )
    }
    return 'plain'
  }

  if (requested === 'bwrap' || requested === 'landlock') {
    const probe = runStartupProbe(requested, policy, bwrapBin, quotaBackend)
    if (!probe.ok) {
      throw new Error(`Fail-Closed 拦截：指定的 ${requested} 后端启动探针未通过 (${probe.reason})`)
    }
    return requested
  }

  // auto 模式：严格按 Tier 1 (bwrap) -> Tier 2 (landlock) 探针探测
  const bwrapProbe = runStartupProbe('bwrap', policy, bwrapBin, quotaBackend)
  if (bwrapProbe.ok) return 'bwrap'

  const landlockProbe = runStartupProbe('landlock', policy, bwrapBin, quotaBackend)
  if (landlockProbe.ok) return 'landlock'

  if (allowUnsafePlain) {
    console.warn(
      `[nano-sandbox] 警告：内核隔离均不可用，按 allowUnsafePlain=true 降级为 plain 模式 (${bwrapProbe.reason}; ${landlockProbe.reason})`,
    )
    return 'plain'
  }

  throw new Error(
    `Fail-Closed 拦截：当前环境无可用内核隔离后端（bwrap: ${bwrapProbe.reason}；landlock: ${landlockProbe.reason}）。如确需无隔离降级，请显式设置 allowUnsafePlain: true`,
  )
}

// ==========================================
// 核心工厂：基于单一事实来源 + Fail-Closed 探针创建统一沙箱
// ==========================================
export function createSandbox(options: SandboxOptions = {}): Sandbox {
  const policy = createPolicy(options)
  const bwrapBin = options.bwrapBin ?? 'bwrap'
  const allowUnsafePlain = options.allowUnsafePlain ?? false
  const requested = options.backend ?? 'auto'
  const quotaBackend: QuotaBackend =
    options.quotaBackend && options.quotaBackend !== 'auto'
      ? options.quotaBackend
      : detectQuotaBackend()

  // 若启用了代理模式，初始化阶段即 Fail-Closed 检查桥接脚本存在
  if (typeof policy.network === 'object' && !existsSync(PROXY_BRIDGE)) {
    throw new Error(`Fail-Closed 拦截：缺少沙箱代理桥接脚本 ${PROXY_BRIDGE}`)
  }

  const overlay = policy.overlay
    ? createOverlayWorkspace(policy.workspaceDir, { protectGit: policy.protectGit })
    : undefined

  // 初始化即执行启动探针，过不了直接 Fail-Closed 拒绝启动（并回收已建的 overlay 临时目录）
  let backend: SandboxBackend
  let seccompRequested: boolean
  let seccompApplied: boolean
  try {
    backend = selectBackendFailClosed(
      requested,
      policy,
      allowUnsafePlain,
      bwrapBin,
      quotaBackend,
      overlay,
    )
    const sec = resolveSeccompApplied(backend, policy)
    seccompRequested = sec.seccompRequested
    seccompApplied = sec.seccompApplied
  } catch (err) {
    overlay?.dispose()
    throw err
  }

  async function exec(
    command: string,
    args: string[] = [],
    execOptions: ExecOptions = {},
  ): Promise<ExecResult> {
    const abortSignal = execOptions.signal
    if (abortSignal?.aborted) {
      return {
        status: 'aborted',
        backend,
        quotaBackend,
        exitCode: null,
        signal: null,
        stdout: '',
        stderr: '',
        stdoutTruncated: false,
        stderrTruncated: false,
        timedOut: false,
        aborted: true,
      }
    }

    const effectiveTimeoutMs =
      execOptions.timeoutMs && execOptions.timeoutMs > 0
        ? execOptions.timeoutMs
        : policy.timeoutMs

    let runningProxy: RunningProxy | undefined
    let invocation: Invocation | undefined
    try {
      if (typeof policy.network === 'object') {
        runningProxy = await startSandboxProxy(policy.network)
      }

      let rawInvocation: Invocation

      if (backend === 'bwrap') {
        rawInvocation = buildBwrapInvocation(
          command,
          args,
          policy,
          bwrapBin,
          seccompApplied,
          runningProxy?.socketPath,
          overlay,
        )
      } else if (backend === 'landlock') {
        rawInvocation = buildLandlockInvocation(
          command,
          args,
          policy,
          seccompApplied,
          quotaBackend,
          true,
          runningProxy?.socketPath,
        )
      } else if (runningProxy) {
        rawInvocation = {
          bin: 'python3',
          argv: [PROXY_BRIDGE, '--sock', runningProxy.socketPath, '--', command, ...args],
          tmpDir: '/tmp',
          cwd: policy.workspaceDir,
          cleanup: () => {},
        }
      } else {
        rawInvocation = {
          bin: command,
          argv: args,
          tmpDir: '/tmp',
          cwd: policy.workspaceDir,
          cleanup: () => {},
        }
      }

      // 统一在最外层套上硬件资源配额（优先 Cgroups v2 整组配额，无 systemd 时降级 rlimit）
      invocation = wrapWithResourceLimits(rawInvocation, policy, quotaBackend, effectiveTimeoutMs)
    } catch (err) {
      invocation?.cleanup()
      if (runningProxy) {
        await runningProxy.close().catch(() => {})
      }
      throw err
    }

    const activeInvocation = invocation
    const runtimeDir = activeInvocation.hostEnv?.XDG_RUNTIME_DIR

    return new Promise((resolvePromise) => {
      const stdoutCollector = createBoundedCollector(policy.maxOutputBytes)
      const stderrCollector = createBoundedCollector(policy.maxOutputBytes)
      let timedOut = false
      let aborted = false
      let settled = false
      let forceSettleTimer: ReturnType<typeof setTimeout> | undefined
      let exitDrainTimer: ReturnType<typeof setTimeout> | undefined

      const finish = (result: ExecResult) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (forceSettleTimer) clearTimeout(forceSettleTimer)
        if (exitDrainTimer) clearTimeout(exitDrainTimer)
        abortSignal?.removeEventListener('abort', onAbort)
        activeInvocation.cleanup()
        if (runningProxy) {
          runningProxy.close().finally(() => resolvePromise(result))
        } else {
          resolvePromise(result)
        }
      }

      let child: ReturnType<typeof spawn>
      try {
        child = spawn(activeInvocation.bin, activeInvocation.argv, {
          env: {
            ...buildSafeEnv(activeInvocation.tmpDir, policy.extraEnv, activeInvocation.extraPathDir),
            ...activeInvocation.hostEnv,
          },
          cwd: activeInvocation.cwd,
          // 关闭 stdin ('ignore')，防止需要读取标准输入 EOF 的命令永远挂死至超时
          stdio:
            activeInvocation.seccompFd !== undefined
              ? ['ignore', 'pipe', 'pipe', activeInvocation.seccompFd]
              : ['ignore', 'pipe', 'pipe'],
          detached: true,
        })
      } catch (err) {
        finish({
          status: backend === 'plain' ? 'command_failed' : 'sandbox_failed',
          backend,
          quotaBackend,
          exitCode: null,
          signal: null,
          stdout: '',
          stderr: (err as Error).message,
          stdoutTruncated: false,
          stderrTruncated: false,
          timedOut: false,
          aborted: false,
          sandboxError: backend === 'plain' ? undefined : `沙箱进程启动失败: ${(err as Error).message}`,
        })
        return
      }

      /** 终止进程组 + Cgroup scope，并设置流回收兜底定时器防止 setsid 逃逸进程永久挂起 exec() */
      const triggerKill = (reason: 'aborted' | 'timeout') => {
        if (reason === 'aborted') aborted = true
        else timedOut = true
        if (child.pid) {
          killProcessGroup(child.pid, activeInvocation.cgroupUnit, runtimeDir)
        }
        if (!forceSettleTimer) {
          forceSettleTimer = setTimeout(() => {
            if (settled) return
            child.stdout?.destroy()
            child.stderr?.destroy()
            const out = stdoutCollector.finish()
            const err = stderrCollector.finish()
            finish({
              status: aborted ? 'aborted' : 'timeout',
              backend,
              quotaBackend,
              exitCode: child.exitCode,
              signal: child.signalCode,
              stdout: out.text,
              stderr: err.text,
              stdoutTruncated: out.truncated,
              stderrTruncated: err.truncated,
              timedOut,
              aborted,
            })
          }, 700)
          forceSettleTimer.unref()
        }
      }

      const onAbort = () => triggerKill('aborted')

      if (abortSignal) {
        if (abortSignal.aborted) {
          onAbort()
        } else {
          abortSignal.addEventListener('abort', onAbort, { once: true })
        }
      }

      const timer = setTimeout(() => triggerKill('timeout'), effectiveTimeoutMs)

      // 关键修复：必须监听 error 事件，防止 ENOENT/EACCES 变成未捕获异常崩掉主进程
      child.on('error', (err) => {
        const out = stdoutCollector.finish()
        if (backend === 'plain') {
          finish({
            status: 'command_failed',
            backend,
            quotaBackend,
            exitCode: null,
            signal: null,
            stdout: out.text,
            stderr: err.message,
            stdoutTruncated: out.truncated,
            stderrTruncated: false,
            timedOut: false,
            aborted: false,
          })
          return
        }

        finish({
          status: 'sandbox_failed',
          backend,
          quotaBackend,
          exitCode: null,
          signal: null,
          stdout: out.text,
          stderr: err.message,
          stdoutTruncated: out.truncated,
          stderrTruncated: false,
          timedOut: false,
          aborted: false,
          sandboxError: `沙箱进程启动失败 (${activeInvocation.bin}): ${err.message}`,
        })
      })

      // 流式 onData 总字节熔断：防止无限日志炸弹把上层 RPC / UI 管道塞爆
      const maxStreamBytes = policy.maxOutputBytes * 2
      let streamedBytes = 0
      let streamCapped = false
      const forwardStreamChunk = (chunk: Buffer) => {
        if (!execOptions.onData || streamCapped) return
        const remaining = maxStreamBytes - streamedBytes
        if (chunk.length <= remaining) {
          streamedBytes += chunk.length
          execOptions.onData(chunk)
        } else {
          if (remaining > 0) {
            streamedBytes += remaining
            execOptions.onData(chunk.subarray(0, remaining))
          }
          streamCapped = true
          execOptions.onData(
            Buffer.from(`\n[stream truncated: exceeded ${maxStreamBytes} bytes]\n`, 'utf-8'),
          )
        }
      }

      child.stdout.on('data', (chunk: Buffer) => {
        forwardStreamChunk(chunk)
        stdoutCollector.push(chunk)
      })

      child.stderr.on('data', (chunk: Buffer) => {
        forwardStreamChunk(chunk)
        stderrCollector.push(chunk)
      })

      const settleFromExit = (code: number | null, signal: NodeJS.Signals | null) => {
        const out = stdoutCollector.finish()
        const err = stderrCollector.finish()

        if (aborted) {
          finish({
            status: 'aborted',
            backend,
            quotaBackend,
            exitCode: code,
            signal,
            stdout: out.text,
            stderr: err.text,
            stdoutTruncated: out.truncated,
            stderrTruncated: err.truncated,
            timedOut: false,
            aborted: true,
          })
          return
        }

        if (timedOut) {
          finish({
            status: 'timeout',
            backend,
            quotaBackend,
            exitCode: code,
            signal,
            stdout: out.text,
            stderr: err.text,
            stdoutTruncated: out.truncated,
            stderrTruncated: err.truncated,
            timedOut: true,
            aborted: false,
          })
          return
        }

        const sandboxError = matchRunnerFailure(backend, code, err.text)
        if (sandboxError) {
          finish({
            status: 'sandbox_failed',
            backend,
            quotaBackend,
            exitCode: code,
            signal,
            stdout: out.text,
            stderr: err.text,
            stdoutTruncated: out.truncated,
            stderrTruncated: err.truncated,
            timedOut: false,
            aborted: false,
            sandboxError,
          })
          return
        }

        finish({
          status: code === 0 ? 'ok' : 'command_failed',
          backend,
          quotaBackend,
          exitCode: code,
          signal,
          stdout: out.text,
          stderr: err.text,
          stdoutTruncated: out.truncated,
          stderrTruncated: err.truncated,
          timedOut: false,
          aborted: false,
        })
      }

      // 关键修复 (#5)：主命令已退出但仍有后台孙进程占着 stdout/stderr 管道不放时，
      // 最多等待 150ms 读完缓冲输出后立刻清理进程组并按主命令真实退出码结算，绝不拖死成 timeout！
      child.on('exit', (code, signal) => {
        if (settled || exitDrainTimer) return
        exitDrainTimer = setTimeout(() => {
          if (settled) return
          if (child.pid) {
            killProcessGroup(child.pid, activeInvocation.cgroupUnit, runtimeDir)
          }
          child.stdout?.destroy()
          child.stderr?.destroy()
          settleFromExit(code, signal)
        }, 150)
        exitDrainTimer.unref()
      })

      child.on('close', (code, signal) => {
        settleFromExit(code, signal)
      })
    })
  }

  function readFileBuffer(targetPath: string): Buffer {
    const safePath = policy.assertPathAccess(targetPath, 'read')
    if (overlay) {
      return overlay.readOverlayBuffer(policy.relativeToWorkspace(safePath), policy.maxReadFileBytes)
    }
    return readRegularFileSafe(safePath, policy.maxReadFileBytes)
  }

  function readFile(targetPath: string): string {
    return readFileBuffer(targetPath).toString('utf-8')
  }

  function access(targetPath: string, mode: 'read' | 'write' = 'read'): void {
    const safePath = policy.assertPathAccess(targetPath, mode)
    if (overlay) {
      overlay.accessOverlay(policy.relativeToWorkspace(safePath), mode)
      return
    }
    const flags = mode === 'write' ? fsConstants.R_OK | fsConstants.W_OK : fsConstants.R_OK
    accessSync(safePath, flags)
  }

  function mkdir(targetPath: string): void {
    const safePath = policy.assertPathAccess(targetPath, 'write')
    if (overlay) {
      overlay.mkdirOverlay(policy.relativeToWorkspace(safePath))
      return
    }
    mkdirSync(safePath, { recursive: true })
  }

  function writeFile(targetPath: string, content: string): void {
    const safePath = policy.assertPathAccess(targetPath, 'write')
    if (overlay) {
      overlay.writeOverlayFile(policy.relativeToWorkspace(safePath), content)
      return
    }
    mkdirSync(dirname(safePath), { recursive: true })
    writeRegularFileSafe(safePath, content)
  }

  function editFile(targetPath: string, oldText: string, newText: string): void {
    const safePath = policy.assertPathAccess(targetPath, 'write')
    if (overlay) {
      overlay.editOverlayFile(policy.relativeToWorkspace(safePath), oldText, newText)
      return
    }
    const current = readRegularFileSafe(safePath, policy.maxReadFileBytes).toString('utf-8')
    if (!current.includes(oldText)) {
      throw new Error(`editFile 失败：在 ${targetPath} 中找不到要替换的文本`)
    }
    // 使用函数替换，避免 newText 中的 $$ / $& / $` / $' 被 String.replace 篡改
    writeRegularFileSafe(safePath, current.replace(oldText, () => newText))
  }

  function requireOverlay(method: string): OverlayWorkspace {
    if (!overlay) {
      throw new Error(`${method}() 需要开启 overlay: true 才能使用`)
    }
    return overlay
  }

  return {
    policy,
    backend,
    quotaBackend,
    seccompRequested,
    seccompApplied,
    exec,
    readFile,
    readFileBuffer,
    access,
    mkdir,
    writeFile,
    editFile,
    diff: () => requireOverlay('diff').diff(),
    rollback: () => requireOverlay('rollback').rollback(),
    commit: () => requireOverlay('commit').commit(),
    dispose: () => overlay?.dispose(),
  }
}
