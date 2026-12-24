import { spawnSync } from 'node:child_process'
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, posix } from 'node:path'
import { isGitRelativePath } from './policy.ts'

export interface OverlayDiff {
  added: string[]
  modified: string[]
  deleted: string[]
}

export interface OverlayOptions {
  /** 是否在进程内读写与 commit() 落盘阶段强制执行 .git 写保护（默认 true） */
  protectGit?: boolean
}

export interface OverlayWorkspace {
  readonly lowerDir: string
  readonly upperDir: string
  readonly workDir: string
  diff(): OverlayDiff
  rollback(): void
  commit(): OverlayDiff
  dispose(): void
  readOverlayFile(relPath: string): string
  readOverlayBuffer(relPath: string, maxBytes?: number): Buffer
  accessOverlay(relPath: string, mode?: 'read' | 'write'): void
  mkdirOverlay(relPath: string): void
  writeOverlayFile(relPath: string, content: string): void
  editOverlayFile(relPath: string, oldText: string, newText: string): void
}

/**
 * 判断 upper 中的节点是否为 Linux OverlayFS Whiteout（删除墓碑）：
 * 规范定义：主设备号 0、次设备号 0 的字符设备（st.isCharacterDevice() && st.rdev === 0）。
 */
function isWhiteout(filePath: string): boolean {
  try {
    const st = lstatSync(filePath)
    return st.isCharacterDevice() && st.rdev === 0
  } catch {
    return false
  }
}

/** 检查 upperDir 中的目录是否带有 Linux OverlayFS opaque 扩展属性（遮蔽同名 lower 目录）；运行异常时 Fail-Closed 抛错 */
function isOpaqueDir(absDir: string): boolean {
  if (process.platform !== 'linux') return false
  try {
    if (!lstatSync(absDir).isDirectory()) return false
  } catch {
    return false
  }
  const res = spawnSync(
    'python3',
    [
      '-c',
      'import os,sys\np=sys.argv[1]\nfor k in ("user.overlay.opaque","trusted.overlay.opaque"):\n try:\n  if os.getxattr(p,k)==b"y": sys.exit(0)\n except OSError:\n  pass\nsys.exit(1)',
      absDir,
    ],
    { encoding: 'utf-8' },
  )
  if (res.error) {
    throw new Error(`OverlayFS opaque xattr 探测失败（Fail-Closed）: ${res.error.message}`)
  }
  if (res.status === 0) return true
  if (res.status === 1) return false
  throw new Error(`OverlayFS opaque xattr 探测异常退出 (code=${res.status}): ${res.stderr?.trim() || 'unknown'}`)
}

/** 一次性扫描 upperDir 下全部带有 opaque 扩展属性的目录相对路径（避免 diff 时逐目录重复 spawn，异常时 Fail-Closed） */
function scanOpaqueDirs(upperDir: string): Set<string> {
  const result = new Set<string>()
  if (process.platform !== 'linux') return result
  const res = spawnSync(
    'python3',
    [
      '-c',
      `import os,sys
root=sys.argv[1]
for cur,dirs,_ in os.walk(root):
 rel=os.path.relpath(cur,root)
 if rel==".": continue
 for k in ("user.overlay.opaque","trusted.overlay.opaque"):
  try:
   if os.getxattr(cur,k)==b"y":
    print(rel.replace(os.sep,"/"))
    break
  except OSError:
   pass`,
      upperDir,
    ],
    { encoding: 'utf-8' },
  )
  if (res.error || res.status !== 0) {
    throw new Error(
      `OverlayFS opaque 目录扫描失败（Fail-Closed）: ${res.error?.message || res.stderr?.trim() || `exit=${res.status}`}`,
    )
  }
  if (res.stdout) {
    for (const line of res.stdout.split('\n')) {
      const trimmed = line.trim()
      if (trimmed) result.add(trimmed)
    }
  }
  return result
}

/** 给新建的 upper 目录打上 user.overlay.opaque="y" 属性，防止揭掉 whiteout 后 lower 旧文件复活（异常时 Fail-Closed） */
function markOpaqueDir(absDir: string): void {
  if (process.platform !== 'linux') return
  const res = spawnSync(
    'python3',
    [
      '-c',
      'import os,sys\nos.setxattr(sys.argv[1],"user.overlay.opaque",b"y")',
      absDir,
    ],
    { encoding: 'utf-8' },
  )
  if (res.error || res.status !== 0) {
    throw new Error(
      `OverlayFS 设置 user.overlay.opaque 失败（Fail-Closed）: ${res.error?.message || res.stderr?.trim() || `exit=${res.status}`}`,
    )
  }
}

/**
 * 安全非阻塞读取普通文件（防 FIFO 命名管道挂死主线程 + O_NOFOLLOW 防软链 TOCTOU + 读前限额防 OOM）
 */
export function readRegularFileSafe(absPath: string, maxBytes?: number): Buffer {
  const fd = openSync(
    absPath,
    fsConstants.O_RDONLY | fsConstants.O_NONBLOCK | fsConstants.O_NOFOLLOW,
  )
  try {
    const st = fstatSync(fd)
    if (st.isDirectory()) {
      const err = new Error(`EISDIR: illegal operation on a directory, read (${absPath})`) as NodeJS.ErrnoException
      err.code = 'EISDIR'
      throw err
    }
    if (!st.isFile()) {
      const err = new Error(
        `安全拦截 [read]：拒绝读取非普通文件（如命名管道 FIFO / 设备 / Socket）(${absPath})`,
      ) as NodeJS.ErrnoException
      err.code = 'EINVAL'
      throw err
    }
    if (maxBytes !== undefined && st.size > maxBytes) {
      const err = new Error(
        `安全拦截 [read]：文件大小 (${st.size} bytes) 超过上限 maxReadFileBytes (${maxBytes} bytes)，拒绝整文件读入内存 (${absPath})`,
      ) as NodeJS.ErrnoException
      err.code = 'EFBIG'
      throw err
    }
    return readFileSync(fd)
  } finally {
    closeSync(fd)
  }
}

/**
 * 安全非阻塞写入普通文件（防 FIFO 阻塞 + O_NOFOLLOW 绝不跟随软链接覆写宿主机任意文件）
 */
export function writeRegularFileSafe(absPath: string, content: string | Buffer): void {
  try {
    const st = lstatSync(absPath)
    if (st.isSymbolicLink()) {
      throw new Error(`安全拦截 [write]：目标路径为符号链接，禁止直接跟随覆写 (${absPath})`)
    }
    if (st.isDirectory()) {
      const err = new Error(`EISDIR: illegal operation on a directory, write (${absPath})`) as NodeJS.ErrnoException
      err.code = 'EISDIR'
      throw err
    }
    if (!st.isFile()) {
      const err = new Error(
        `安全拦截 [write]：拒绝写入非普通文件（如命名管道 FIFO / 设备 / Socket）(${absPath})`,
      ) as NodeJS.ErrnoException
      err.code = 'EINVAL'
      throw err
    }
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    if (e.code !== 'ENOENT') throw err
  }

  const fd = openSync(
    absPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK,
    0o666,
  )
  try {
    const st = fstatSync(fd)
    if (!st.isFile()) {
      const err = new Error(`安全拦截 [write]：拒绝写入非普通文件 (${absPath})`) as NodeJS.ErrnoException
      err.code = 'EINVAL'
      throw err
    }
    if (typeof content === 'string') {
      writeFileSync(fd, content, 'utf-8')
    } else {
      writeFileSync(fd, content)
    }
  } finally {
    closeSync(fd)
  }
}

/** 规范化相对路径为 POSIX 格式并禁止逃逸（Linux 下保留文件名中合法的反斜杠字符） */
function normalizeSafeRelPath(relPath: string): string {
  const input = process.platform === 'win32' ? relPath.replace(/\\/g, '/') : relPath
  const normalized = posix.normalize(input)
  if (normalized === '.' || normalized === '') return ''
  if (normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) {
    throw new Error(`安全拦截 [overlay]：相对路径越出工作区 (${relPath})`)
  }
  return normalized
}

function resolvePosixSymlinkCandidate(
  currentParentRel: string,
  rawTarget: string,
  lowerDir: string,
  mode: string,
  originalTarget: string,
): string {
  let candidateRel: string

  if (rawTarget.startsWith('/')) {
    // 先对绝对路径执行 posix.normalize 彻底折叠所有 `..`
    const normAbs = posix.normalize(rawTarget)
    const normLower = posix.normalize(lowerDir).replace(/\/+$/, '')

    if (normAbs === '/workspace') {
      candidateRel = ''
    } else if (normAbs.startsWith('/workspace/')) {
      candidateRel = normAbs.slice('/workspace/'.length)
    } else if (normAbs === normLower) {
      candidateRel = ''
    } else if (normAbs.startsWith(`${normLower}/`)) {
      candidateRel = normAbs.slice(normLower.length + 1)
    } else {
      throw new Error(
        `安全拦截 [${mode}]：检测到指向工作区外的绝对软链接 (${currentParentRel || '.'} -> ${originalTarget})`,
      )
    }
  } else {
    candidateRel = currentParentRel ? `${currentParentRel}/${rawTarget}` : rawTarget
  }

  const normalized = posix.normalize(candidateRel)
  if (normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')) {
    throw new Error(
      `安全拦截 [${mode}]：检测到越出工作区边界的软链接 (${currentParentRel || '.'} -> ${originalTarget})`,
    )
  }
  return normalized === '.' ? '' : normalized
}

/**
 * 将 OverlayFS 内的软链目标解析为工作区内安全的规范化相对路径：
 * 1) 主校验严格按 Linux VFS 语义（仅 `/` 为分隔符，`\` 为普通文件名字符），防止 `'a\\b\\c\\d/../../secret'` 伪装多层目录绕过；
 * 2) 若含 `\`，额外按 Windows 分隔符语义复核一次，防止落盘至 WSL NTFS 后在宿主侧越界或指向 .git。
 */
function resolveSymlinkTargetInsideWorkspace(
  currentParentRel: string,
  linkTarget: string,
  lowerDir: string,
  mode: string,
  protectGit: boolean,
): string {
  const posixResolved = resolvePosixSymlinkCandidate(
    currentParentRel,
    linkTarget,
    lowerDir,
    mode,
    linkTarget,
  )

  if (linkTarget.includes('\\')) {
    const winResolved = resolvePosixSymlinkCandidate(
      currentParentRel.replace(/\\/g, '/'),
      linkTarget.replace(/\\/g, '/'),
      lowerDir.replace(/\\/g, '/'),
      mode,
      linkTarget,
    )
    if (mode !== 'read' && protectGit && isGitRelativePath(winResolved)) {
      throw new Error(
        `安全拦截 [${mode}]：禁止指向受保护 .git 的反斜杠符号链接 (${currentParentRel || '.'} -> ${linkTarget})`,
      )
    }
  }

  return posixResolved
}

/**
 * 安全强制删除目录：
 * OverlayFS 会在 work/work 下创建权限 000 的内核工作目录，普通 rmSync 会报 EACCES，
 * 需要先递归把目录权限恢复为 0o700 再删除。
 */
function forceRemoveDir(dirPath: string): void {
  if (!existsSync(dirPath)) return

  const fixPerms = (current: string) => {
    let st
    try {
      st = lstatSync(current)
    } catch {
      return
    }
    if (st.isDirectory()) {
      try {
        chmodSync(current, 0o700)
      } catch {
        // 尽力修复权限
      }
      for (const name of readdirSync(current)) {
        fixPerms(join(current, name))
      }
    }
  }

  fixPerms(dirPath)
  rmSync(dirPath, { recursive: true, force: true })
}

/** 递归收集目录下所有相对文件路径（不包含目录本身），用于计算 opaque 目录遮蔽删除的文件 */
function collectRelativeFiles(baseDir: string, relPrefix: string, out: string[]): void {
  const cur = relPrefix ? join(baseDir, relPrefix) : baseDir
  let entries: string[]
  try {
    entries = readdirSync(cur)
  } catch {
    return
  }
  for (const name of entries) {
    const rel = relPrefix ? `${relPrefix}/${name}` : name
    let st
    try {
      st = lstatSync(join(baseDir, rel))
    } catch {
      continue
    }
    if (st.isDirectory()) {
      collectRelativeFiles(baseDir, rel, out)
    } else {
      out.push(rel)
    }
  }
}

/**
 * 创建基于 Linux 原生 OverlayFS（写时复制）的交易式工作区：
 * - lowerDir : 真实项目（只读底层，零拷贝，绝不被直接修改）
 * - upperDir : 透明描图纸（所有新增/修改/删除 whiteout 都落在这里）
 * - workDir  : Linux OverlayFS 内部原子操作工作目录（必须与 upper 同文件系统）
 */
export function createOverlayWorkspace(
  lowerDir: string,
  options: OverlayOptions = {},
): OverlayWorkspace {
  // Fail-Closed 启动探针：Linux 下 OverlayFS opaque 属性读写强依赖 python3，不可用时立刻明确报错
  if (process.platform === 'linux') {
    const pyCheck = spawnSync('python3', ['-c', 'import os'], { stdio: 'ignore' })
    if (pyCheck.error || pyCheck.status !== 0) {
      throw new Error('OverlayFS 初始化失败（Fail-Closed）：缺少 python3 以安全读写 user.overlay.opaque 扩展属性')
    }
  }

  const protectGit = options.protectGit ?? true
  const rootDir = mkdtempSync('/tmp/nano-overlay-')
  const upperDir = join(rootDir, 'upper')
  const workDir = join(rootDir, 'work')
  mkdirSync(upperDir, { recursive: true })
  mkdirSync(workDir, { recursive: true })

  let disposed = false

  function ensureActive(): void {
    if (disposed) {
      throw new Error('OverlayFS 工作区已销毁（dispose），请重新创建沙箱')
    }
  }

  function resetLayers(): void {
    forceRemoveDir(upperDir)
    forceRemoveDir(workDir)
    mkdirSync(upperDir, { recursive: true })
    mkdirSync(workDir, { recursive: true })
  }

  /**
   * 在 Overlay 合并视图（upper 优先 + opaque 截断 + lower 兜底）中逐段解析并校验路径：
   * 1) 拦截 upperDir 与 lowerDir 中一切指向工作区外的软链接（彻底堵死 CoW 即时击穿与越界读写）；
   * 2) 严格遵循 whiteout 与 opaque 目录遮蔽语义；
   * 3) 若中间路径是普通文件而非目录，精确抛 ENOTDIR；
   * 4) 写入时二次校验最终虚拟路径是否落入受保护的 .git 目录（含大小写变形）。
   */
  function resolveVirtualPath(
    rawRelPath: string,
    mode: 'read' | 'write',
  ): {
    finalRel: string
    source: 'upper' | 'lower' | 'missing'
    deletedByWhiteout: boolean
    blockedByOpaque: boolean
    physicalPath?: string
  } {
    let currentRel = normalizeSafeRelPath(rawRelPath)
    let symlinkDepth = 0

    while (true) {
      if (symlinkDepth > 16) {
        throw new Error(`安全拦截 [${mode}]：OverlayFS 软链接嵌套过深，疑似循环链接 (${rawRelPath})`)
      }

      const segments = currentRel ? currentRel.split('/').filter(Boolean) : []
      let restarted = false
      let blockedByOpaque = false
      let deletedByWhiteout = false
      let accRel = ''

      for (let i = 0; i < segments.length; i++) {
        const seg = segments[i]
        const parentRel = accRel
        accRel = parentRel ? `${parentRel}/${seg}` : seg
        const isLast = i === segments.length - 1
        const uPath = join(upperDir, accRel)
        const lPath = join(lowerDir, accRel)

        let uStat: ReturnType<typeof lstatSync> | undefined
        try {
          uStat = lstatSync(uPath)
        } catch (err) {
          const e = err as NodeJS.ErrnoException
          if (e.code !== 'ENOENT') throw err
        }

        // 分支 1：该节点在 upperDir 中存在
        if (uStat) {
          if (uStat.isCharacterDevice() && uStat.rdev === 0) {
            deletedByWhiteout = true
            blockedByOpaque = true
            // 已被 whiteout 删除，后续子路径均视为不存在
            break
          }

          if (uStat.isSymbolicLink()) {
            const target = readlinkSync(uPath)
            const resolvedTarget = resolveSymlinkTargetInsideWorkspace(parentRel, target, lowerDir, mode, protectGit)
            const rest = segments.slice(i + 1).join('/')
            currentRel = normalizeSafeRelPath(
              rest ? (resolvedTarget ? `${resolvedTarget}/${rest}` : rest) : resolvedTarget,
            )
            symlinkDepth++
            restarted = true
            break
          }

          if (uStat.isDirectory()) {
            // 仅当 lowerDir 同位置也存在目录且尚未被上层 opaque 截断时，才检查 opaque xattr（省去 95%+ 无意义 spawn）
            if (!blockedByOpaque) {
              try {
                if (lstatSync(lPath).isDirectory() && isOpaqueDir(uPath)) {
                  blockedByOpaque = true
                }
              } catch {
                // lower 无同名目录，opaque 无影响
              }
            }
            if (isLast) {
              if (mode === 'write' && protectGit && isGitRelativePath(accRel)) {
                throw new Error(`安全拦截 [write]：.git 目录受只读保护，禁止修改 (${rawRelPath})`)
              }
              return { finalRel: accRel, source: 'upper', deletedByWhiteout: false, blockedByOpaque, physicalPath: uPath }
            }
            continue
          }

          // upper 中的非目录（普通文件 / FIFO 等）
          if (!isLast) {
            const err = new Error(`ENOTDIR: not a directory (${rawRelPath})`) as NodeJS.ErrnoException
            err.code = 'ENOTDIR'
            throw err
          }
          if (mode === 'write' && protectGit && isGitRelativePath(accRel)) {
            throw new Error(`安全拦截 [write]：.git 目录受只读保护，禁止修改 (${rawRelPath})`)
          }
          return { finalRel: accRel, source: 'upper', deletedByWhiteout: false, blockedByOpaque, physicalPath: uPath }
        }

        // 分支 2：upperDir 无此节点；若未被 opaque/whiteout 遮蔽，则透视检查 lowerDir
        if (!blockedByOpaque) {
          let lStat: ReturnType<typeof lstatSync> | undefined
          try {
            lStat = lstatSync(lPath)
          } catch (err) {
            const e = err as NodeJS.ErrnoException
            if (e.code !== 'ENOENT') throw err
          }

          if (lStat) {
            if (lStat.isSymbolicLink()) {
              const target = readlinkSync(lPath)
              const resolvedTarget = resolveSymlinkTargetInsideWorkspace(parentRel, target, lowerDir, mode, protectGit)
              const rest = segments.slice(i + 1).join('/')
              currentRel = normalizeSafeRelPath(
                rest ? (resolvedTarget ? `${resolvedTarget}/${rest}` : rest) : resolvedTarget,
              )
              symlinkDepth++
              restarted = true
              break
            }

            if (lStat.isDirectory()) {
              if (isLast) {
                if (mode === 'write' && protectGit && isGitRelativePath(accRel)) {
                  throw new Error(`安全拦截 [write]：.git 目录受只读保护，禁止修改 (${rawRelPath})`)
                }
                return { finalRel: accRel, source: 'lower', deletedByWhiteout: false, blockedByOpaque: false, physicalPath: lPath }
              }
              continue
            }

            if (!isLast) {
              const err = new Error(`ENOTDIR: not a directory (${rawRelPath})`) as NodeJS.ErrnoException
              err.code = 'ENOTDIR'
              throw err
            }
            if (mode === 'write' && protectGit && isGitRelativePath(accRel)) {
              throw new Error(`安全拦截 [write]：.git 目录受只读保护，禁止修改 (${rawRelPath})`)
            }
            return { finalRel: accRel, source: 'lower', deletedByWhiteout: false, blockedByOpaque: false, physicalPath: lPath }
          }
        }
      }

      if (restarted) continue

      if (mode === 'write' && protectGit && isGitRelativePath(currentRel)) {
        throw new Error(`安全拦截 [write]：.git 目录受只读保护，禁止修改 (${rawRelPath})`)
      }

      if (segments.length === 0) {
        return { finalRel: '', source: 'upper', deletedByWhiteout: false, blockedByOpaque: false, physicalPath: upperDir }
      }

      return {
        finalRel: currentRel,
        source: 'missing',
        deletedByWhiteout,
        blockedByOpaque,
      }
    }
  }

  /**
   * 准备在 upperDir 中写入 relPath 的祖先目录：
   * 若路上遇到 whiteout 墓碑，揭掉墓碑重建目录，并在 lowerDir 存在同名目录时打上 opaque 属性
   * 防止 lower 旧文件“复活”！
   */
  function ensureUpperParentDirs(relDir: string): void {
    const segments = relDir.split('/').filter(Boolean)
    let accRel = ''
    for (const seg of segments) {
      accRel = accRel ? `${accRel}/${seg}` : seg
      const uAcc = join(upperDir, accRel)
      const lAcc = join(lowerDir, accRel)
      if (isWhiteout(uAcc)) {
        unlinkSync(uAcc)
        mkdirSync(uAcc)
        // 关键修复 (#11)：原目录曾被删，重建时若 lower 存在同名目录，必须标记 opaque 遮蔽旧文件
        try {
          if (lstatSync(lAcc).isDirectory()) {
            markOpaqueDir(uAcc)
          }
        } catch {
          // lower 无同名目录，无需 opaque
        }
      } else if (!existsSync(uAcc)) {
        mkdirSync(uAcc)
      }
    }
  }

  function diffInternal(): {
    changes: OverlayDiff
    opaqueDirs: Set<string>
    deletedDirs: string[]
    addedDirs: string[]
  } {
    ensureActive()
    const opaqueDirs = scanOpaqueDirs(upperDir)
    const addedSet = new Set<string>()
    const modifiedSet = new Set<string>()
    const deletedSet = new Set<string>()
    const deletedDirSet = new Set<string>()
    const addedDirSet = new Set<string>()
    const upperPresentFiles = new Set<string>()

    const walkUpper = (relPrefix: string, insideOpaque: boolean) => {
      const currentUpper = relPrefix ? join(upperDir, relPrefix) : upperDir
      let entries: string[]
      try {
        entries = readdirSync(currentUpper)
      } catch {
        return
      }

      for (const name of entries) {
        const rel = relPrefix ? `${relPrefix}/${name}` : name
        const uPath = join(upperDir, rel)
        const lPath = join(lowerDir, rel)

        let uSt
        try {
          uSt = lstatSync(uPath)
        } catch {
          continue
        }

        if (uSt.isCharacterDevice() && uSt.rdev === 0) {
          let lSt
          try {
            lSt = lstatSync(lPath)
          } catch {
            lSt = undefined
          }
          if (lSt) {
            if (lSt.isDirectory()) {
              // 记录被整个删除的目录本身，确保 commit() 彻底移除整个目录树而不残留空壳！
              deletedDirSet.add(rel)
              const lowerFiles: string[] = []
              collectRelativeFiles(lowerDir, rel, lowerFiles)
              if (lowerFiles.length === 0) {
                deletedSet.add(rel)
              } else {
                for (const lf of lowerFiles) deletedSet.add(lf)
              }
            } else {
              deletedSet.add(rel)
            }
          }
          continue
        }

        if (uSt.isDirectory()) {
          let lIsDir = false
          try {
            lIsDir = lstatSync(lPath).isDirectory()
          } catch {
            lIsDir = false
          }
          if (!lIsDir || insideOpaque) {
            addedDirSet.add(rel)
          }
          const dirOpaque = insideOpaque || opaqueDirs.has(rel)
          walkUpper(rel, dirOpaque)
          continue
        }

        upperPresentFiles.add(rel)
        let lSt: ReturnType<typeof lstatSync> | undefined
        try {
          lSt = lstatSync(lPath)
        } catch {
          lSt = undefined
        }

        if (lSt && lSt.isDirectory()) {
          // lowerDir 原为目录，沙箱内被删并替换为同名文件/软链：如实上报原目录下全部被删子文件！
          deletedDirSet.add(rel)
          const lowerFiles: string[] = []
          collectRelativeFiles(lowerDir, rel, lowerFiles)
          for (const lf of lowerFiles) {
            if (!upperPresentFiles.has(lf)) {
              deletedSet.add(lf)
            }
          }
          addedSet.add(rel)
        } else if (lSt) {
          modifiedSet.add(rel)
        } else {
          addedSet.add(rel)
        }
      }
    }

    walkUpper('', false)

    // 处理 opaque 目录遮蔽掉的 lowerDir 旧文件（未在 upper 重建者全部计为 deleted）
    for (const opDir of opaqueDirs) {
      const lDir = join(lowerDir, opDir)
      try {
        if (!lstatSync(lDir).isDirectory()) continue
      } catch {
        continue
      }
      const lowerFiles: string[] = []
      collectRelativeFiles(lowerDir, opDir, lowerFiles)
      for (const lf of lowerFiles) {
        if (!upperPresentFiles.has(lf)) {
          deletedSet.add(lf)
        }
      }
    }

    const added = [...addedSet].sort()
    const modified = [...modifiedSet].sort()
    const deleted = [...deletedSet].sort()
    const deletedDirs = [...deletedDirSet].sort()
    const addedDirs = [...addedDirSet].sort()
    return { changes: { added, modified, deleted }, opaqueDirs, deletedDirs, addedDirs }
  }

  function diff(): OverlayDiff {
    return diffInternal().changes
  }

  function rollback(): void {
    ensureActive()
    resetLayers()
  }

  /** 确保 lowerDir 中指向 relPath 的所有祖先目录均不是软链接（防恶意仓库预埋目录软链把 commit 写到宿主机外） */
  function assertLowerAncestorsNotSymlinks(relPath: string): void {
    const segments = relPath.split('/').filter(Boolean)
    let acc = lowerDir
    for (let i = 0; i < segments.length - 1; i++) {
      acc = join(acc, segments[i])
      try {
        const st = lstatSync(acc)
        if (st.isSymbolicLink()) {
          throw new Error(
            `安全拦截 [commit]：原项目祖先路径存在符号链接 (${segments.slice(0, i + 1).join('/')})，拒绝跟随写入宿主机`,
          )
        }
        if (!st.isDirectory()) {
          // 祖先位置原本是文件（例如原本是文件，沙箱内删了改建成目录），commit 前会先移除该冲突文件
          return
        }
      } catch (err) {
        const e = err as NodeJS.ErrnoException
        if (e.code === 'ENOENT') return
        throw err
      }
    }
  }

  function commit(): OverlayDiff {
    ensureActive()
    const { changes, opaqueDirs, deletedDirs, addedDirs } = diffInternal()
    const allChanged = [...changes.added, ...changes.modified, ...changes.deleted]

    // ===== 阶段 1：全量事务前安全审查（全部通过才动手修改宿主机 lowerDir）=====
    if (protectGit) {
      for (const rel of [...allChanged, ...opaqueDirs, ...deletedDirs, ...addedDirs]) {
        if (isGitRelativePath(rel)) {
          throw new Error(
            `安全拦截 [commit]：.git 目录受只读保护，拒绝提交对 "${rel}" 的改动`,
          )
        }
      }
    }

    // 记录校验后的软链落盘目标（将沙箱内 /workspace/... 绝对软链自动转写为工作区内等价相对软链！）
    const safeSymlinkTargets = new Map<string, string>()

    for (const rel of [...changes.added, ...changes.modified]) {
      const src = join(upperDir, rel)
      const st = lstatSync(src)
      if (st.isSymbolicLink()) {
        const target = readlinkSync(src)
        const parentRel = posix.dirname(rel) === '.' ? '' : posix.dirname(rel)
        // 禁止将指向工作区外的软链接提交进宿主机原项目
        const resolvedRel = resolveSymlinkTargetInsideWorkspace(parentRel, target, lowerDir, 'commit', protectGit)
        if (protectGit && isGitRelativePath(resolvedRel)) {
          throw new Error(`安全拦截 [commit]：禁止提交指向受保护 .git 的符号链接 (${rel} -> ${target})`)
        }
        // 统一按校验通过后的 resolvedRel 计算等价相对软链落盘，彻底杜绝校验值与落盘值语义不一致
        const relLink = posix.relative(parentRel || '.', resolvedRel || '.') || '.'
        safeSymlinkTargets.set(rel, relLink)
      } else if (!st.isFile()) {
        throw new Error(`安全拦截 [commit]：拒绝提交非普通文件 (${rel})`)
      }
      assertLowerAncestorsNotSymlinks(rel)
    }

    for (const rel of [...changes.deleted, ...deletedDirs, ...addedDirs]) {
      assertLowerAncestorsNotSymlinks(rel)
    }

    // ===== 阶段 2：安全落盘至 lowerDir =====
    // 2.1 先处理删除项（包含被 whiteout 删除的整棵目录树 deletedDirs 及 opaque 遮蔽的旧文件）
    const allDeletes = [...new Set([...changes.deleted, ...deletedDirs])].sort((a, b) => b.length - a.length)
    for (const rel of allDeletes) {
      const dst = join(lowerDir, rel)
      rmSync(dst, { recursive: true, force: true })
    }

    // 若整个 opaque 目录在 upper 下被彻底重建，清理 lower 中遗留的空子目录
    for (const opDir of [...opaqueDirs].sort((a, b) => b.length - a.length)) {
      const lDir = join(lowerDir, opDir)
      try {
        if (lstatSync(lDir).isDirectory()) {
          const pruneEmpty = (relSub: string) => {
            const lSub = join(lowerDir, relSub)
            let entries: string[]
            try {
              entries = readdirSync(lSub)
            } catch {
              return
            }
            for (const name of entries) {
              const childRel = `${relSub}/${name}`
              const lChild = join(lowerDir, childRel)
              try {
                if (lstatSync(lChild).isDirectory()) {
                  pruneEmpty(childRel)
                  if (!existsSync(join(upperDir, childRel)) && readdirSync(lChild).length === 0) {
                    rmSync(lChild, { recursive: true, force: true })
                  }
                }
              } catch {
                // 忽略
              }
            }
          }
          pruneEmpty(opDir)
        }
      } catch {
        // 忽略
      }
    }

    // 2.2 同步沙箱内新建的目录（含空目录，以及原文件被删除改建成同名目录的类型替换）
    for (const dirRel of addedDirs) {
      const dst = join(lowerDir, dirRel)
      try {
        const dstStat = lstatSync(dst)
        if (!dstStat.isDirectory()) {
          rmSync(dst, { recursive: true, force: true })
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      }
      mkdirSync(dst, { recursive: true })
      try {
        const uDirMode = lstatSync(join(upperDir, dirRel)).mode & 0o7777
        if (uDirMode) chmodSync(dst, uDirMode)
      } catch {
        // 忽略不支持 chmod 的文件系统（如 DrvFS）
      }
    }

    // 2.3 同步新增与修改项（严禁跟随 lowerDir 既有软链！先删除冲突文件/软链/目录，再用 O_NOFOLLOW 写入并同步权限位）
    for (const rel of [...changes.added, ...changes.modified]) {
      const src = join(upperDir, rel)
      const dst = join(lowerDir, rel)

      // 若 lower 中某个祖先路径原本是普通文件/软链（沙箱内 rm 文件后新建同名目录），先移除该冲突祖先
      const segs = rel.split('/').filter(Boolean)
      let acc = lowerDir
      for (let i = 0; i < segs.length - 1; i++) {
        acc = join(acc, segs[i])
        try {
          const st = lstatSync(acc)
          if (!st.isDirectory()) {
            rmSync(acc, { recursive: true, force: true })
            mkdirSync(acc)
          }
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
            mkdirSync(acc)
          } else {
            throw err
          }
        }
      }

      // 关键修复 (#2)：若 dst 本身已是软链接或目录（类型冲突），必须先 unlink/rm 掉 dst 本身，绝不跟随软链覆写宿主机！
      try {
        const dstStat = lstatSync(dst)
        if (dstStat.isSymbolicLink() || dstStat.isDirectory() || !dstStat.isFile()) {
          rmSync(dst, { recursive: true, force: true })
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      }

      const srcStat = lstatSync(src)
      if (srcStat.isSymbolicLink()) {
        rmSync(dst, { force: true })
        symlinkSync(safeSymlinkTargets.get(rel) ?? readlinkSync(src), dst)
      } else {
        const data = readRegularFileSafe(src)
        writeRegularFileSafe(dst, data)
        // 保留沙箱内文件的可执行权限位（如 chmod 755 脚本）
        try {
          const modeBits = srcStat.mode & 0o7777
          if (modeBits) chmodSync(dst, modeBits)
        } catch {
          // 忽略 DrvFS 等不支持 chmod 的挂载盘
        }
      }
    }

    // 3. 提交后清空透明描图纸，准备下一轮实验
    resetLayers()
    return changes
  }

  function dispose(): void {
    if (disposed) return
    disposed = true
    forceRemoveDir(rootDir)
  }

  function readOverlayBuffer(relPath: string, maxBytes?: number): Buffer {
    ensureActive()
    const resolved = resolveVirtualPath(relPath, 'read')
    if (resolved.source === 'missing' || !resolved.physicalPath) {
      const err = new Error(
        resolved.deletedByWhiteout
          ? `ENOENT: 文件已在 OverlayFS 沙箱中被删除 (${relPath})`
          : `ENOENT: 文件不存在 (${relPath})`,
      ) as NodeJS.ErrnoException
      err.code = 'ENOENT'
      throw err
    }
    return readRegularFileSafe(resolved.physicalPath, maxBytes)
  }

  function readOverlayFile(relPath: string): string {
    return readOverlayBuffer(relPath).toString('utf-8')
  }

  function accessOverlay(relPath: string, mode: 'read' | 'write' = 'read'): void {
    ensureActive()
    const resolved = resolveVirtualPath(relPath, mode)
    if (resolved.source === 'missing' || !resolved.physicalPath) {
      const err = new Error(
        resolved.deletedByWhiteout
          ? `ENOENT: 文件已在 OverlayFS 沙箱中被删除 (${relPath})`
          : `ENOENT: 文件不存在 (${relPath})`,
      ) as NodeJS.ErrnoException
      err.code = 'ENOENT'
      throw err
    }
    accessSync(resolved.physicalPath, fsConstants.R_OK)
  }

  function mkdirOverlay(relPath: string): void {
    ensureActive()
    const resolved = resolveVirtualPath(relPath, 'write')
    if (!resolved.finalRel) return
    ensureUpperParentDirs(resolved.finalRel)
  }

  function writeOverlayFile(relPath: string, content: string): void {
    ensureActive()
    const resolved = resolveVirtualPath(relPath, 'write')
    if (!resolved.finalRel) {
      throw new Error('安全拦截 [write]：禁止将文件写入工作区根目录本身')
    }
    // 继承 lowerDir/upperDir 原文件的权限位（避免 editFile 首次 copy-up 抹除既有可执行脚本的 +x 权限）
    let inheritedMode: number | undefined
    if (resolved.source !== 'missing' && resolved.physicalPath) {
      try {
        const prevStat = lstatSync(resolved.physicalPath)
        if (prevStat.isFile()) {
          inheritedMode = prevStat.mode & 0o7777
        }
      } catch {
        // 忽略
      }
    }
    const parentRel = posix.dirname(resolved.finalRel)
    if (parentRel && parentRel !== '.') {
      ensureUpperParentDirs(parentRel)
    }
    const uPath = join(upperDir, resolved.finalRel)
    if (isWhiteout(uPath)) {
      unlinkSync(uPath)
    }
    writeRegularFileSafe(uPath, content)
    if (inheritedMode !== undefined) {
      try {
        chmodSync(uPath, inheritedMode)
      } catch {
        // 忽略不支持 chmod 的文件系统
      }
    }
  }

  function editOverlayFile(relPath: string, oldText: string, newText: string): void {
    const current = readOverlayFile(relPath)
    if (!current.includes(oldText)) {
      throw new Error(`editFile 失败：在 ${relPath} 中找不到要替换的文本`)
    }
    // 使用函数替换，避免 newText 中的 $$ / $& / $` / $' 被 String.replace 篡改
    writeOverlayFile(relPath, current.replace(oldText, () => newText))
  }

  return {
    lowerDir,
    upperDir,
    workDir,
    diff,
    rollback,
    commit,
    dispose,
    readOverlayFile,
    readOverlayBuffer,
    accessOverlay,
    mkdirOverlay,
    writeOverlayFile,
    editOverlayFile,
  }
}
