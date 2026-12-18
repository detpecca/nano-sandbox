import { spawn, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createPolicy } from './policy.ts'
import type { PolicyInput, SandboxPolicy } from './policy.ts'

export type SandboxBackend = 'bwrap' | 'landlock' | 'plain'

export interface SandboxOptions extends PolicyInput {
  backend?: 'auto' | SandboxBackend
}

export interface ExecResult {
  backend: SandboxBackend
  exitCode: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  timedOut: boolean
}

export interface Sandbox {
  readonly policy: SandboxPolicy
  readonly backend: SandboxBackend
  /** 通道 1：在内核隔离沙箱中执行外部命令（bwrap / Landlock / plain） */
  exec(command: string, args?: string[]): Promise<ExecResult>
  /** 通道 2：进程内受控文件工具，与 exec 共享同一份 SandboxPolicy */
  readFile(targetPath: string): string
  writeFile(targetPath: string, content: string): void
  editFile(targetPath: string, oldText: string, newText: string): void
}

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url))
const LANDLOCK_HELPER = resolve(CURRENT_DIR, 'landlock-exec.py')

// ==========================================
// 积木 1：环境清洗（最小白名单）
// ==========================================
function buildSafeEnv(
  tmpDir: string,
  extraEnv?: Readonly<Record<string, string>>,
): Record<string, string> {
  return {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    HOME: tmpDir,
    TMPDIR: tmpDir,
    LANG: 'C.UTF-8',
    TERM: 'xterm-256color',
    ...extraEnv,
  }
}

// ==========================================
// 积木 2：Linux 进程组清理（通用超时刹车）
// ==========================================
function killProcessGroup(pid: number): void {
  try {
    process.kill(-pid, 'SIGTERM')
  } catch {
    return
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

// ==========================================
// 积木 3：运行时能力探测（bwrap → landlock → plain）
// ==========================================
function canUseBwrap(): boolean {
  const probe = spawnSync('bwrap', [
    '--ro-bind', '/usr', '/usr',
    '--symlink', 'usr/lib', '/lib',
    '--symlink', 'usr/lib64', '/lib64',
    '--unshare-all',
    '--', '/usr/bin/true',
  ], { stdio: 'ignore', timeout: 2000 })
  return probe.status === 0
}

function canUseLandlock(): boolean {
  if (!existsSync(LANDLOCK_HELPER)) return false
  const probe = spawnSync('python3', [LANDLOCK_HELPER, '--probe'], {
    stdio: 'ignore',
    timeout: 2000,
  })
  return probe.status === 0
}

export function detectBackend(): SandboxBackend {
  if (canUseBwrap()) return 'bwrap'
  if (canUseLandlock()) return 'landlock'
  return 'plain'
}

// ==========================================
// Tier 1 后端：从同一份 SandboxPolicy 派生 bwrap 参数
// ==========================================
function buildBwrapInvocation(command: string, args: string[], policy: SandboxPolicy) {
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
    policy.readOnly ? '--ro-bind' : '--bind', policy.workspaceDir, '/workspace',
  ]

  // 嵌套只读挂载锁死 .git：内部文件只读 (EROFS)，目录挂载点本身无法 rm/mv (EBUSY)
  if (!policy.readOnly && policy.protectGit) {
    const gitPath = resolve(policy.workspaceDir, '.git')
    if (existsSync(gitPath)) {
      bwrapArgs.push('--ro-bind', gitPath, '/workspace/.git')
    }
  }

  bwrapArgs.push(
    '--chdir', '/workspace',
    '--unshare-all',
    '--die-with-parent',
  )

  if (policy.network) {
    bwrapArgs.push(
      '--share-net',
      '--ro-bind-try', '/etc/resolv.conf', '/etc/resolv.conf',
      '--ro-bind-try', '/etc/ssl', '/etc/ssl',
    )
  }

  bwrapArgs.push('--', command, ...args)
  return { bin: 'bwrap', argv: bwrapArgs, tmpDir: '/tmp', cleanup: () => {} }
}

// ==========================================
// Tier 2 后端：从同一份 SandboxPolicy 派生 Landlock 参数
// ==========================================
function buildLandlockInvocation(command: string, args: string[], policy: SandboxPolicy) {
  const scratchDir = mkdtempSync('/tmp/nano-sandbox-')

  if (!policy.readOnly && policy.protectGit && existsSync(resolve(policy.workspaceDir, '.git'))) {
    console.warn(
      '[nano-sandbox] 提示：Landlock 的 exec 通道不支持对可写父目录的 .git 子目录单独降只读（进程内 writeFile/editFile 仍会拦截）',
    )
  }

  const llArgs: string[] = [
    LANDLOCK_HELPER,
    '--ro', '/usr',
    '--ro', '/etc/ld.so.cache',
    '--ro', '/etc/alternatives',
    policy.readOnly ? '--ro' : '--rw', policy.workspaceDir,
    '--rw', scratchDir,
    '--rw', '/dev/null',
    '--chdir', policy.workspaceDir,
    '--', command, ...args,
  ]

  return {
    bin: 'python3',
    argv: llArgs,
    tmpDir: scratchDir,
    cleanup: () => rmSync(scratchDir, { recursive: true, force: true }),
  }
}

// ==========================================
// 核心工厂：基于单一事实来源创建统一沙箱（exec + 文件工具同源）
// ==========================================
export function createSandbox(options: SandboxOptions = {}): Sandbox {
  const policy = createPolicy(options)
  const backend: SandboxBackend =
    options.backend && options.backend !== 'auto'
      ? options.backend
      : detectBackend()

  function exec(command: string, args: string[] = []): Promise<ExecResult> {
    let invocation: {
      bin: string
      argv: string[]
      tmpDir: string
      cleanup: () => void
      cwd?: string
    }

    if (backend === 'bwrap') {
      invocation = buildBwrapInvocation(command, args, policy)
    } else if (backend === 'landlock') {
      invocation = buildLandlockInvocation(command, args, policy)
    } else {
      console.warn('[nano-sandbox] 警告：bwrap 和 Landlock 均不可用，已降级为 plain 模式')
      invocation = {
        bin: command,
        argv: args,
        tmpDir: '/tmp',
        cwd: policy.workspaceDir,
        cleanup: () => {},
      }
    }

    return new Promise((resolvePromise) => {
      let stdout = ''
      let stderr = ''
      let timedOut = false

      const child = spawn(invocation.bin, invocation.argv, {
        env: buildSafeEnv(invocation.tmpDir, policy.extraEnv),
        cwd: invocation.cwd,
        detached: true,
      })

      child.stdout.on('data', (chunk: Buffer) => {
        stdout += chunk.toString()
      })

      child.stderr.on('data', (chunk: Buffer) => {
        stderr += chunk.toString()
      })

      const timer = setTimeout(() => {
        timedOut = true
        if (child.pid) {
          killProcessGroup(child.pid)
        }
      }, policy.timeoutMs)

      child.on('close', (code, signal) => {
        clearTimeout(timer)
        invocation.cleanup()
        resolvePromise({
          backend,
          exitCode: code,
          signal,
          stdout: stdout.trim(),
          stderr: stderr.trim(),
          timedOut,
        })
      })
    })
  }

  function readFile(targetPath: string): string {
    const safePath = policy.assertPathAccess(targetPath, 'read')
    return readFileSync(safePath, 'utf-8')
  }

  function writeFile(targetPath: string, content: string): void {
    const safePath = policy.assertPathAccess(targetPath, 'write')
    mkdirSync(dirname(safePath), { recursive: true })
    writeFileSync(safePath, content, 'utf-8')
  }

  function editFile(targetPath: string, oldText: string, newText: string): void {
    const safePath = policy.assertPathAccess(targetPath, 'write')
    const current = readFileSync(safePath, 'utf-8')
    if (!current.includes(oldText)) {
      throw new Error(`editFile 失败：在 ${targetPath} 中找不到要替换的文本`)
    }
    writeFileSync(safePath, current.replace(oldText, newText), 'utf-8')
  }

  return {
    policy,
    backend,
    exec,
    readFile,
    writeFile,
    editFile,
  }
}
