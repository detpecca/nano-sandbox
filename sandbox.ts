import { spawn, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  existsSync,
  readFileSync,
  realpathSync,
  statSync,
  symlinkSync,
} from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

type SandboxBackend = 'bwrap' | 'landlock' | 'plain'

interface RunOptions {
  backend?: 'auto' | SandboxBackend
  workspaceDir?: string
  readOnly?: boolean
  protectGit?: boolean
  timeoutMs?: number
  network?: boolean
  tmpfsSizeBytes?: number
  extraEnv?: Record<string, string>
}

interface RunResult {
  backend: SandboxBackend
  exitCode: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  timedOut: boolean
}

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url))
const LANDLOCK_HELPER = resolve(CURRENT_DIR, 'landlock-exec.py')

// ==========================================
// 积木 0：工作区路径真实化 + 防软链接越界校验
// ==========================================
const FORBIDDEN_PREFIXES = [
  '/bin',
  '/sbin',
  '/usr',
  '/lib',
  '/lib64',
  '/etc',
  '/proc',
  '/sys',
  '/dev',
  '/boot',
  '/root',
]

function prepareSafeWorkspace(inputDir: string): string {
  const resolved = resolve(inputDir)
  if (!existsSync(resolved)) {
    mkdirSync(resolved, { recursive: true })
  }

  // 穿透所有软链接，还原出真正的物理路径
  const realPath = realpathSync(resolved)

  if (!statSync(realPath).isDirectory()) {
    throw new Error(`工作区必须是目录: ${realPath}`)
  }

  // 1. 禁止挂载根目录或系统核心目录（及其子目录）
  if (
    realPath === '/' ||
    FORBIDDEN_PREFIXES.some((p) => realPath === p || realPath.startsWith(`${p}/`))
  ) {
    throw new Error(`安全拦截：禁止将系统敏感路径作为工作区挂载 (${inputDir} -> ${realPath})`)
  }

  // 2. 禁止挂载整个用户家目录或高危凭据目录
  const home = process.env.HOME ? realpathSync(process.env.HOME) : null
  if (home) {
    const sensitiveHomeDirs = ['.ssh', '.aws', '.gnupg', '.kube'].map((d) => `${home}/${d}`)
    if (
      realPath === home ||
      sensitiveHomeDirs.some((d) => realPath === d || realPath.startsWith(`${d}/`))
    ) {
      throw new Error(`安全拦截：禁止将用户敏感目录作为工作区挂载 (${inputDir} -> ${realPath})`)
    }
  }

  return realPath
}

// ==========================================
// 积木 1：环境清洗（最小白名单）
// ==========================================
function buildSafeEnv(tmpDir: string, extraEnv?: Record<string, string>): Record<string, string> {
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

function detectBackend(): SandboxBackend {
  if (canUseBwrap()) return 'bwrap'
  if (canUseLandlock()) return 'landlock'
  return 'plain'
}

// ==========================================
// Tier 1 后端：bwrap（重塑世界：Namespace + 挂载 + 限额 tmpfs）
// ==========================================
function buildBwrapInvocation(
  command: string,
  args: string[],
  workspaceDir: string,
  readOnly: boolean,
  protectGit: boolean,
  network: boolean,
  tmpfsSizeBytes: number,
) {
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
    '--size', String(tmpfsSizeBytes),
    '--tmpfs', '/tmp',
    // 工作区支持只读模式（查代码/审计）或可写模式（开发/修改）
    readOnly ? '--ro-bind' : '--bind', workspaceDir, '/workspace',
  ]

  // 即使工作区可写，也通过“嵌套只读挂载”把 .git 锁死：
  // 1) 内部文件只读（EROFS）  2) .git 本身作为挂载点无法被 rm/mv（EBUSY）
  if (!readOnly && protectGit) {
    const gitPath = resolve(workspaceDir, '.git')
    if (existsSync(gitPath)) {
      bwrapArgs.push('--ro-bind', gitPath, '/workspace/.git')
    }
  }

  bwrapArgs.push(
    '--chdir', '/workspace',
    '--unshare-all',
    '--die-with-parent',
  )

  if (network) {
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
// Tier 2 后端：Landlock（无 UserNS 降级：原地加文件白名单锁）
// ==========================================
function buildLandlockInvocation(
  command: string,
  args: string[],
  workspaceDir: string,
  readOnly: boolean,
  protectGit: boolean,
) {
  // Landlock 不能改挂载表（没法挂 tmpfs 到 /tmp），
  // 所以给本次执行建一个专属草稿目录，退出后自动销毁
  const scratchDir = mkdtempSync('/tmp/nano-sandbox-')

  // 说明：Linux Landlock 是纯白名单叠加模型（不支持对已放行的父目录做子目录 deny 扣减），
  // 因此在可写模式下无法单独撤销 .git 的写权限；但 readOnly 模式下整个工作区（含 .git）都是只读的。
  if (!readOnly && protectGit && existsSync(resolve(workspaceDir, '.git'))) {
    console.warn('[nano-sandbox] 提示：Landlock 不支持对可写父目录的子目录(.git)单独降为只读；如需保护 .git 请使用 bwrap 或 readOnly 模式')
  }

  const llArgs: string[] = [
    LANDLOCK_HELPER,
    // 只读放行：系统工具与动态链接库
    '--ro', '/usr',
    '--ro', '/etc/ld.so.cache',
    '--ro', '/etc/alternatives',
    // 工作区：支持 readOnly (--ro) 或可写 (--rw)
    readOnly ? '--ro' : '--rw', workspaceDir,
    // 可写放行：本次专属草稿目录、/dev/null
    '--rw', scratchDir,
    '--rw', '/dev/null',
    '--chdir', workspaceDir,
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
// 核心执行器：极简 Linux Sandbox v0.3（自动探测 + 分层降级）
// ==========================================
function runInSandbox(
  command: string,
  args: string[],
  options: RunOptions = {},
): Promise<RunResult> {
  const {
    backend: requested = 'auto',
    workspaceDir: rawWorkspaceDir = './workspace',
    readOnly = false,
    protectGit = true,
    timeoutMs = 3000,
    network = false,
    tmpfsSizeBytes = 64 * 1024 * 1024,
    extraEnv,
  } = options

  // 先把路径还原为真实物理路径，并拦截指向敏感目录的软链接
  const workspaceDir = prepareSafeWorkspace(rawWorkspaceDir)

  const backend: SandboxBackend = requested === 'auto' ? detectBackend() : requested

  let invocation: { bin: string; argv: string[]; tmpDir: string; cleanup: () => void; cwd?: string }
  if (backend === 'bwrap') {
    invocation = buildBwrapInvocation(
      command,
      args,
      workspaceDir,
      readOnly,
      protectGit,
      network,
      tmpfsSizeBytes,
    )
  } else if (backend === 'landlock') {
    invocation = buildLandlockInvocation(command, args, workspaceDir, readOnly, protectGit)
  } else {
    console.warn('[nano-sandbox] 警告：bwrap 和 Landlock 均不可用，已降级为 plain 模式（无文件系统隔离）')
    invocation = { bin: command, argv: args, tmpDir: '/tmp', cwd: workspaceDir, cleanup: () => {} }
  }

  return new Promise((resolvePromise) => {
    let stdout = ''
    let stderr = ''
    let timedOut = false

    const child = spawn(invocation.bin, invocation.argv, {
      env: buildSafeEnv(invocation.tmpDir, extraEnv),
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
    }, timeoutMs)

    child.on('close', (code, signal) => {
      clearTimeout(timer)
      invocation.cleanup() // 清理 Landlock 模式的专属草稿目录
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

// ==========================================
// 对比实验：自动探测(bwrap) vs 降级兜底(Landlock)
// ==========================================
async function main() {
  process.env.DEEPSEEK_API_KEY = 'sk-super-secret-123'

  // 注意：使用 Linux 原生文件系统目录作为工作区（ext4/tmpfs），
  // 避开 WSL 跨 Windows 盘的 9p/drvfs（Landlock 规则绑定在内核 inode 上）
  const linuxWorkDir = '/tmp/nano-sandbox-demo-work'
  rmSync(linuxWorkDir, { recursive: true, force: true })
  mkdirSync(linuxWorkDir, { recursive: true })

  console.log('=== 实验 1：auto 自动探测（当前环境支持 bwrap，首选 Tier 1） ===')
  console.log(await runInSandbox('sh', ['-c', 'pwd; ls /; ls /home 2>&1 || true'], {
    workspaceDir: linuxWorkDir,
  }))

  console.log('\n=== 实验 2：模拟 bwrap 失效 → 降级使用 Landlock（Tier 2） ===')
  const llRes = await runInSandbox('sh', ['-c', [
    'echo "1) 当前工作区: $(pwd)"',
    'echo "2) 偷看宿主机 ~/.bashrc:" && (cat /home/liting/.bashrc 2>&1 || true)',
    'echo "3) 篡改系统文件 /usr/bin/hacked:" && (touch /usr/bin/hacked 2>&1 || true)',
    'echo "4) 往宿主机公共 /tmp 乱写:" && (touch /tmp/outside.txt 2>&1 || true)',
    'echo "5) 往专属草稿纸 $TMPDIR 写草稿:" && echo "临时笔记" > "$TMPDIR/draft.txt" && cat "$TMPDIR/draft.txt"',
    'echo "6) 往工作区写项目文件:" && echo "Landlock 成果" > ./output.txt && cat ./output.txt',
    'echo "7) 验证 API_KEY=$DEEPSEEK_API_KEY"',
    'echo "8) 尝试列宿主机根目录 /:" && (ls / 2>&1 || true)',
  ].join('\n')], {
    backend: 'landlock',
    workspaceDir: linuxWorkDir,
  })
  console.log(llRes)

  console.log('\n退出后检查工作区成果：', readFileSync(`${linuxWorkDir}/output.txt`, 'utf-8').trim())
  console.log('退出后检查宿主机 /tmp/outside.txt 存在吗？', existsSync('/tmp/outside.txt'))

  console.log('\n=== 实验 3：软链接越界攻击拦截（企图用软链把 /etc 伪装成工作区） ===')
  const evilLink = '/tmp/nano-sandbox-evil-link'
  rmSync(evilLink, { force: true })
  symlinkSync('/etc', evilLink)
  try {
    await runInSandbox('sh', ['-c', 'ls'], { workspaceDir: evilLink })
  } catch (err) {
    console.log('成功拦截！错误信息：', (err as Error).message)
  } finally {
    rmSync(evilLink, { force: true })
  }

  // 准备一个带 .git 目录的模拟项目，用来测 readOnly 和 protectGit
  const repoDir = '/tmp/nano-sandbox-git-repo'
  rmSync(repoDir, { recursive: true, force: true })
  mkdirSync(`${repoDir}/.git`, { recursive: true })
  spawnSync('sh', ['-c', `echo "console.log('v1')" > ${repoDir}/app.ts && echo "ref: refs/heads/main" > ${repoDir}/.git/HEAD`])

  console.log('\n=== 实验 4：readOnly 只读模式（查代码专用：bwrap & Landlock 双测） ===')
  console.log('4a) bwrap readOnly:', await runInSandbox('sh', ['-c', [
    'cat app.ts',
    'echo "hack" >> app.ts 2>&1 || true',
    'echo "草稿纸仍可写" > "$TMPDIR/note.txt" && cat "$TMPDIR/note.txt"',
  ].join('\n')], {
    backend: 'bwrap',
    workspaceDir: repoDir,
    readOnly: true,
  }))

  console.log('4b) landlock readOnly:', await runInSandbox('sh', ['-c', [
    'cat app.ts',
    'echo "hack" >> app.ts 2>&1 || true',
    'echo "草稿纸仍可写" > "$TMPDIR/note.txt" && cat "$TMPDIR/note.txt"',
  ].join('\n')], {
    backend: 'landlock',
    workspaceDir: repoDir,
    readOnly: true,
  }))

  console.log('\n=== 实验 5：protectGit 保护（工作区可写，但 .git 单独只读锁死） ===')
  console.log(await runInSandbox('sh', ['-c', [
    'echo "console.log(\'v2\')" > app.ts && echo "1) 修改普通代码成功:" && cat app.ts',
    'echo "2) 试图篡改 .git/HEAD:" && (echo "broken" > .git/HEAD 2>&1 || true)',
    'echo "3) 试图删除 .git 目录:" && (rm -rf .git 2>&1 || true)',
    'echo "4) 试图重命名 .git 目录:" && (mv .git .git.bak 2>&1 || true)',
  ].join('\n')], {
    backend: 'bwrap',
    workspaceDir: repoDir,
    readOnly: false,
    protectGit: true,
  }))
  console.log('退出后检查 app.ts:', readFileSync(`${repoDir}/app.ts`, 'utf-8').trim())
  console.log('退出后检查 .git/HEAD:', readFileSync(`${repoDir}/.git/HEAD`, 'utf-8').trim())
}

main()
