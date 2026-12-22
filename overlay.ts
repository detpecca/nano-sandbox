import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'

export interface OverlayDiff {
  added: string[]
  modified: string[]
  deleted: string[]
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
  accessOverlay(relPath: string): void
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

/**
 * 创建基于 Linux 原生 OverlayFS（写时复制）的交易式工作区：
 * - lowerDir : 真实项目（只读底层，零拷贝，绝不被直接修改）
 * - upperDir : 透明描图纸（所有新增/修改/删除 whiteout 都落在这里）
 * - workDir  : Linux OverlayFS 内部原子操作工作目录（必须与 upper 同文件系统）
 */
export function createOverlayWorkspace(lowerDir: string): OverlayWorkspace {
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

  /** 检查 relPath 自身或其任意祖先目录是否已在 upper 中被贴上 whiteout 墓碑 */
  function isDeletedInUpper(relPath: string): boolean {
    const segments = relPath.split('/').filter(Boolean)
    let acc = upperDir
    for (const seg of segments) {
      acc = join(acc, seg)
      if (isWhiteout(acc)) return true
    }
    return false
  }

  function diff(): OverlayDiff {
    ensureActive()
    const added: string[] = []
    const modified: string[] = []
    const deleted: string[] = []

    const walk = (relPrefix: string) => {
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

        let st
        try {
          st = lstatSync(uPath)
        } catch {
          continue
        }

        if (st.isCharacterDevice() && st.rdev === 0) {
          if (existsSync(lPath)) {
            deleted.push(rel)
          }
          continue
        }

        if (st.isDirectory()) {
          walk(rel)
          continue
        }

        if (existsSync(lPath)) {
          modified.push(rel)
        } else {
          added.push(rel)
        }
      }
    }

    walk('')
    added.sort()
    modified.sort()
    deleted.sort()
    return { added, modified, deleted }
  }

  function rollback(): void {
    ensureActive()
    resetLayers()
  }

  function commit(): OverlayDiff {
    ensureActive()
    const changes = diff()

    // 1. 同步新增与修改的文件（包括普通文件与软链接）回原项目 lowerDir
    for (const rel of [...changes.added, ...changes.modified]) {
      const src = join(upperDir, rel)
      const dst = join(lowerDir, rel)
      mkdirSync(dirname(dst), { recursive: true })
      const st = lstatSync(src)
      if (st.isSymbolicLink()) {
        rmSync(dst, { force: true })
        symlinkSync(readlinkSync(src), dst)
      } else {
        copyFileSync(src, dst)
      }
    }

    // 2. 将沙箱中标记删除的文件从原项目 lowerDir 中移除
    for (const rel of changes.deleted) {
      const dst = join(lowerDir, rel)
      rmSync(dst, { recursive: true, force: true })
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
    if (isDeletedInUpper(relPath)) {
      const err = new Error(`ENOENT: 文件已在 OverlayFS 沙箱中被删除 (${relPath})`) as NodeJS.ErrnoException
      err.code = 'ENOENT'
      throw err
    }
    const uPath = join(upperDir, relPath)
    const target = existsSync(uPath) ? uPath : join(lowerDir, relPath)
    if (maxBytes !== undefined) {
      const size = statSync(target).size
      if (size > maxBytes) {
        const err = new Error(
          `安全拦截 [read]：文件大小 (${size} bytes) 超过上限 maxReadFileBytes (${maxBytes} bytes)，拒绝整文件读入内存 (${relPath})`,
        ) as NodeJS.ErrnoException
        err.code = 'EFBIG'
        throw err
      }
    }
    return readFileSync(target)
  }

  function readOverlayFile(relPath: string): string {
    return readOverlayBuffer(relPath).toString('utf-8')
  }

  function accessOverlay(relPath: string): void {
    ensureActive()
    if (isDeletedInUpper(relPath)) {
      const err = new Error(`ENOENT: 文件已在 OverlayFS 沙箱中被删除 (${relPath})`) as NodeJS.ErrnoException
      err.code = 'ENOENT'
      throw err
    }
    const uPath = join(upperDir, relPath)
    try {
      accessSync(uPath, fsConstants.R_OK)
      return
    } catch (err) {
      const e = err as NodeJS.ErrnoException
      // 保留 ENOTDIR / EACCES 等非 ENOENT 错误，仅在 upper 不存在时继续回落查 lower
      if (e.code !== 'ENOENT') throw e
    }
    accessSync(join(lowerDir, relPath), fsConstants.R_OK)
  }

  function mkdirOverlay(relPath: string): void {
    ensureActive()
    const segments = relPath.split('/').filter(Boolean)
    let acc = upperDir
    for (const seg of segments) {
      acc = join(acc, seg)
      if (isWhiteout(acc)) {
        unlinkSync(acc)
      }
    }
    mkdirSync(join(upperDir, relPath), { recursive: true })
  }

  function writeOverlayFile(relPath: string, content: string): void {
    ensureActive()
    const uPath = join(upperDir, relPath)
    // 如果祖先路径或自身之前被贴过 whiteout 墓碑（删了后重建），先揭掉墓碑
    const segments = relPath.split('/').filter(Boolean)
    let acc = upperDir
    for (const seg of segments) {
      acc = join(acc, seg)
      if (isWhiteout(acc)) {
        unlinkSync(acc)
      }
    }
    mkdirSync(dirname(uPath), { recursive: true })
    writeFileSync(uPath, content, 'utf-8')
  }

  function editOverlayFile(relPath: string, oldText: string, newText: string): void {
    const current = readOverlayFile(relPath)
    if (!current.includes(oldText)) {
      throw new Error(`editFile 失败：在 ${relPath} 中找不到要替换的文本`)
    }
    writeOverlayFile(relPath, current.replace(oldText, newText))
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
