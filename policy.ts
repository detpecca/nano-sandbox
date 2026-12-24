import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readlinkSync,
  realpathSync,
  statSync,
} from 'node:fs'
import { availableParallelism } from 'node:os'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import type { NetworkProxyConfig } from './proxy.ts'

export type AccessMode = 'read' | 'write'
export type NetworkPolicy = boolean | NetworkProxyConfig

export interface PolicyInput {
  workspaceDir?: string
  readOnly?: boolean
  protectGit?: boolean
  /**
   * 启用 Linux 原生 OverlayFS 写时复制（Copy-on-Write）工作区（默认 false）：
   * 所有修改落到独立透明差异层（upper），原项目（lower）纹丝不动；
   * 支持 diff() 审查变更、rollback() 一键还原、commit() 确认落盘。
   */
  overlay?: boolean
  /**
   * 网络策略（默认 false 完全断网）：
   * - false：彻底断网（--unshare-net）
   * - true：放开直连网络（--share-net，不推荐用于不可信代码）
   * - NetworkProxyConfig：彻底断直连网 + Unix Socket 穿墙 + 宿主机白名单审查 & Token 注入代理
   */
  network?: NetworkPolicy
  tmpfsSizeBytes?: number
  timeoutMs?: number
  /** stdout / stderr 各自的最大保留字节数（默认 64KB，防撑爆内存和 LLM 上下文） */
  maxOutputBytes?: number
  /** 限制沙箱最多可用的 CPU 核心数（默认 1 核，通过 taskset 亲和性绑定） */
  maxCpuCores?: number
  /** 限制内存上限（默认 512MB：Cgroups v2 下限制整组物理内存 MemoryMax；rlimit 降级下通过 prlimit --data 限制堆与私有可写匿名内存） */
  memoryLimitBytes?: number
  /** 限制单文件最大写入字节数（默认 32MB，通过 prlimit --fsize 防止写爆磁盘） */
  maxFileSizeBytes?: number
  /** 限制进程内 readFileBuffer 单次可读取的最大文件字节数（默认 16MB，防止大文件 OOM 与 RPC 撑爆） */
  maxReadFileBytes?: number
  /** 限制沙箱内最大进程/线程总数（默认 64，Cgroups v2 下通过 TasksMax 防 Fork 炸弹） */
  maxProcesses?: number
  /**
   * 启用 Seccomp-BPF 高危系统调用黑名单过滤（默认 true）：
   * 拦截 ptrace / bpf / io_uring / mount / unshare / keyctl 等高危调用；
   * 在 Landlock 降级且 network: false 时，额外按参数拦截 socket(AF_INET/AF_INET6) 实现内核级断网。
   */
  seccomp?: boolean
  extraEnv?: Record<string, string>
}

export interface SandboxPolicy {
  readonly workspaceDir: string
  /** 工作区底层文件系统是否大小写不敏感（如 WSL 的 /mnt/<drive> NTFS DrvFS） */
  readonly isCaseInsensitive: boolean
  readonly readOnly: boolean
  readonly protectGit: boolean
  readonly overlay: boolean
  readonly network: NetworkPolicy
  readonly tmpfsSizeBytes: number
  readonly timeoutMs: number
  readonly maxOutputBytes: number
  readonly maxCpuCores: number
  readonly memoryLimitBytes: number
  readonly maxFileSizeBytes: number
  readonly maxReadFileBytes: number
  readonly maxProcesses: number
  readonly seccomp: boolean
  readonly extraEnv?: Readonly<Record<string, string>>
  /**
   * 进程内工具（readFile / writeFile / editFile）统一调用的路径守卫。
   * 返回校验通过后的真实物理路径；越界或违背策略时直接抛错。
   */
  assertPathAccess(targetPath: string, mode: AccessMode): string
  /**
   * 计算位于工作区内的路径相对 workspaceDir 的安全相对路径（兼容大小写不敏感挂载盘，
   * 避免 /mnt/d/MyRepo vs /mnt/d/myrepo/a.ts 被 path.relative 误算为 ../myrepo/a.ts）
   */
  relativeToWorkspace(safeAbsPath: string): string
}

const FORBIDDEN_SYSTEM_PREFIXES = [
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

/** 判断 target 是否等于 base 或位于 base 目录内部（支持大小写不敏感文件系统） */
export function isPathInside(target: string, base: string, caseInsensitive = false): boolean {
  const rel = caseInsensitive
    ? relative(base.toLowerCase(), target.toLowerCase())
    : relative(base, target)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

/** 大小写不敏感判断相对路径是否触及 .git 目录（拦截 .git / .GIT / .Git 等 NTFS/DrvFS 绕过） */
export function isGitRelativePath(relPath: string): boolean {
  const segments = relPath.split(/[\\/]+/).filter(Boolean)
  return segments.some((seg) => seg.toLowerCase() === '.git')
}

/** 翻转字符串中英文字母大小写 */
function flipAsciiCase(s: string): string {
  return s.replace(/[a-zA-Z]/g, (c) =>
    c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase(),
  )
}

/**
 * 纯只读探测目录是否位于大小写不敏感文件系统（如 WSL /mnt/d NTFS 或 macOS APFS）：
 * 1) 仅在同一挂载设备 (stat.dev 相同) 内查找含英文字母的目录段翻转探测，绝不跨挂载点翻转 /mnt/<drive> 盘符；
 * 2) 若当前目录名均为中文/数字，则探测其子条目中首个含英文字母的名称；
 * 3) 若均无英文字母（如空的 /mnt/d/我的项目），回落到 WSL DrvFS 前缀判断。
 */
export function detectCaseInsensitiveDir(dirPath: string): boolean {
  try {
    const origStat = statSync(dirPath)
    const parts = dirPath.split('/')

    // 1) 同挂载设备内自底向上寻找含字母段
    for (let i = parts.length - 1; i >= 1; i--) {
      const parentPath = parts.slice(0, i).join('/') || '/'
      let parentStat
      try {
        parentStat = statSync(parentPath)
      } catch {
        break
      }
      // 一旦跨越挂载点（如从 /mnt/d 进入 ext4 的 /mnt），立刻停止向上！
      if (parentStat.dev !== origStat.dev) {
        break
      }
      const seg = parts[i]
      if (/[a-zA-Z]/.test(seg)) {
        const testParts = [...parts]
        testParts[i] = flipAsciiCase(seg)
        const testPath = testParts.join('/')
        try {
          const flippedStat = statSync(testPath)
          return flippedStat.dev === origStat.dev && flippedStat.ino === origStat.ino
        } catch {
          return false
        }
      }
    }

    // 2) 目录自身路径均为中文/数字时，尝试用目录内首个含英文字母的子条目探测
    try {
      for (const entry of readdirSync(dirPath)) {
        if (!/[a-zA-Z]/.test(entry)) continue
        const origChild = join(dirPath, entry)
        const flippedChild = join(dirPath, flipAsciiCase(entry))
        const c1 = lstatSync(origChild)
        try {
          const c2 = lstatSync(flippedChild)
          return c1.dev === c2.dev && c1.ino === c2.ino
        } catch {
          return false
        }
      }
    } catch {
      // 忽略目录不可读
    }
  } catch {
    // 回落到 WSL DrvFS 前缀判断
  }
  return /^\/mnt\/[a-z](?:\/|$)/.test(dirPath)
}

/** 工作区路径真实化 + 防软链接越界到系统/敏感目录 */
function prepareSafeWorkspace(inputDir: string): string {
  const resolved = resolve(inputDir)
  if (!existsSync(resolved)) {
    mkdirSync(resolved, { recursive: true })
  }

  const realPath = realpathSync(resolved)
  if (!statSync(realPath).isDirectory()) {
    throw new Error(`工作区必须是目录: ${realPath}`)
  }

  if (
    realPath === '/' ||
    FORBIDDEN_SYSTEM_PREFIXES.some((p) => isPathInside(realPath, p))
  ) {
    throw new Error(`安全拦截：禁止将系统敏感路径作为工作区挂载 (${inputDir} -> ${realPath})`)
  }

  const home = process.env.HOME && existsSync(process.env.HOME)
    ? realpathSync(process.env.HOME)
    : null
  if (home) {
    const sensitiveHomeDirs = ['.ssh', '.aws', '.gnupg', '.kube'].map((d) => join(home, d))
    if (
      realPath === home ||
      sensitiveHomeDirs.some((d) => isPathInside(realPath, d))
    ) {
      throw new Error(`安全拦截：禁止将用户敏感目录作为工作区挂载 (${inputDir} -> ${realPath})`)
    }
  }

  return realPath
}

/**
 * 解析任意目标路径（包括尚不存在的新文件、以及悬空软链接）最终会落到的真实物理路径。
 * 原理：自底向上找最近存在的路径节点；若遇到软链接（哪怕目标还不存在），也顺着链接继续解析。
 */
function resolveTargetRealPath(absPath: string, depth = 0): string {
  if (depth > 16) {
    throw new Error(`安全拦截：软链接嵌套过深，疑似循环链接 (${absPath})`)
  }

  // 1. 路径本身（或软链接目标）真实存在，直接交给内核 realpath 解析
  if (existsSync(absPath)) {
    return realpathSync(absPath)
  }

  // 2. 处理“悬空软链接”攻击：链接本身存在，但指向一个尚不存在的外部文件（如 /home/user/Desktop/pwn.txt）
  try {
    const st = lstatSync(absPath)
    if (st.isSymbolicLink()) {
      const linkTarget = readlinkSync(absPath)
      const nextPath = resolve(dirname(absPath), linkTarget)
      return resolveTargetRealPath(nextPath, depth + 1)
    }
  } catch {
    // 路径确实不存在，继续向上找最近已存在的祖先目录
  }

  // 3. 向上回溯找到最近存在的祖先目录，真实化后再拼回尚未创建的子路径
  const parent = dirname(absPath)
  if (parent === absPath) {
    return absPath
  }
  const realParent = resolveTargetRealPath(parent, depth)
  const leaf = absPath.slice(parent === '/' ? 1 : parent.length + 1)
  return join(realParent, leaf)
}

/**
 * 创建单一事实来源（Single Source of Truth）策略对象。
 * 无论是 bash 沙箱（bwrap / Landlock）还是进程内文件工具（readFile / writeFile / editFile），
 * 全部共享这份策略，杜绝“bash 拦住了但 writeFile 穿了”的策略割裂漏洞。
 */
export function createPolicy(input: PolicyInput = {}): SandboxPolicy {
  const workspaceDir = prepareSafeWorkspace(input.workspaceDir ?? './workspace')
  const isCaseInsensitive = detectCaseInsensitiveDir(workspaceDir)
  const readOnly = input.readOnly ?? false
  const protectGit = input.protectGit ?? true
  const overlay = input.overlay ?? false
  const network: NetworkPolicy =
    typeof input.network === 'object' && input.network !== null
      ? Object.freeze({
          allowedHosts: Object.freeze([...(input.network.allowedHosts ?? [])]),
          injectHeaders: input.network.injectHeaders
            ? Object.freeze(
                Object.fromEntries(
                  Object.entries(input.network.injectHeaders).map(([host, hdrs]) => [
                    host,
                    Object.freeze({ ...hdrs }),
                  ]),
                ),
              )
            : undefined,
          gateways: input.network.gateways
            ? Object.freeze(
                Object.fromEntries(
                  Object.entries(input.network.gateways).map(([virtualHost, route]) => [
                    virtualHost,
                    Object.freeze({
                      upstream: route.upstream,
                      injectHeaders: route.injectHeaders
                        ? Object.freeze({ ...route.injectHeaders })
                        : undefined,
                      allowedMethods: route.allowedMethods
                        ? Object.freeze([...route.allowedMethods])
                        : undefined,
                      insecureSkipVerify: route.insecureSkipVerify ?? false,
                    }),
                  ]),
                ),
              )
            : undefined,
          allowLoopback: input.network.allowLoopback ?? false,
        })
      : (input.network ?? false)
  const tmpfsSizeBytes = input.tmpfsSizeBytes ?? 64 * 1024 * 1024
  const timeoutMs = input.timeoutMs ?? 3000
  const maxOutputBytes = Math.max(256, input.maxOutputBytes ?? 64 * 1024)
  const hostCpus = Math.max(1, availableParallelism())
  const maxCpuCores = Math.min(hostCpus, Math.max(1, Math.floor(input.maxCpuCores ?? 1)))
  const memoryLimitBytes = Math.max(16 * 1024 * 1024, input.memoryLimitBytes ?? 512 * 1024 * 1024)
  const maxFileSizeBytes = Math.max(1024 * 1024, input.maxFileSizeBytes ?? 32 * 1024 * 1024)
  const maxReadFileBytes = Math.max(4096, input.maxReadFileBytes ?? 16 * 1024 * 1024)
  const maxProcesses = Math.max(8, Math.floor(input.maxProcesses ?? 64))
  const seccomp = input.seccomp ?? true
  const extraEnv = input.extraEnv ? Object.freeze({ ...input.extraEnv }) : undefined

  const gitDir = join(workspaceDir, '.git')

  function assertPathAccess(targetPath: string, mode: AccessMode): string {
    // 相对路径一律基于 workspaceDir 解析，而不是基于宿主机 process.cwd()
    const absPath = isAbsolute(targetPath)
      ? resolve(targetPath)
      : resolve(workspaceDir, targetPath)

    const realTarget = resolveTargetRealPath(absPath)

    // 铁律 1：禁止越出工作区（同时拦截 ../ 穿越、目录软链逃逸、悬空文件软链逃逸；兼容大小写不敏感挂载盘）
    if (!isPathInside(realTarget, workspaceDir, isCaseInsensitive)) {
      throw new Error(
        `安全拦截 [${mode}]：路径越出工作区 (${targetPath} -> ${realTarget})`,
      )
    }

    // 铁律 2：只读模式下禁止一切写操作
    if (mode === 'write' && readOnly) {
      throw new Error(`安全拦截 [write]：当前沙箱处于 readOnly 只读模式 (${targetPath})`)
    }

    // 铁律 3：开启 protectGit 时禁止写入或篡改 .git（含 .GIT / .Git 等大小写变形，彻底封堵 WSL DrvFS 绕过）
    const relToWorkspace = isCaseInsensitive
      ? relative(workspaceDir.toLowerCase(), realTarget.toLowerCase())
      : relative(workspaceDir, realTarget)
    if (mode === 'write' && protectGit && (isPathInside(realTarget, gitDir, true) || isGitRelativePath(relToWorkspace))) {
      throw new Error(`安全拦截 [write]：.git 目录受只读保护，禁止修改 (${targetPath})`)
    }

    return realTarget
  }

  function relativeToWorkspace(safeAbsPath: string): string {
    if (!isCaseInsensitive) {
      return relative(workspaceDir, safeAbsPath)
    }
    const cleanBase = workspaceDir.endsWith('/') && workspaceDir !== '/'
      ? workspaceDir.slice(0, -1)
      : workspaceDir
    const baseLower = cleanBase.toLowerCase()
    const targetLower = safeAbsPath.toLowerCase()
    if (targetLower === baseLower) return ''
    if (targetLower.startsWith(`${baseLower}/`)) {
      return safeAbsPath.slice(cleanBase.length + 1)
    }
    return relative(workspaceDir, safeAbsPath)
  }

  return Object.freeze({
    workspaceDir,
    isCaseInsensitive,
    readOnly,
    protectGit,
    overlay,
    network,
    tmpfsSizeBytes,
    timeoutMs,
    maxOutputBytes,
    maxCpuCores,
    memoryLimitBytes,
    maxFileSizeBytes,
    maxReadFileBytes,
    maxProcesses,
    seccomp,
    extraEnv,
    assertPathAccess,
    relativeToWorkspace,
  })
}
