import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// Linux cBPF 指令操作码
const BPF_LD_W_ABS = 0x20  // 从 struct seccomp_data 偏移量 k 读取 32 位无符号整数到累加器 A
const BPF_JMP_JEQ_K = 0x15 // 若 A == k 则跳过 jt 条指令，否则跳过 jf 条
const BPF_RET_K = 0x06     // 返回 Seccomp 决策值 k

// struct seccomp_data 字段偏移（小端序）
const OFFSET_NR = 0      // 系统调用号 (uint32)
const OFFSET_ARCH = 4    // CPU 架构标识 (uint32)
const OFFSET_ARG0 = 16   // 第 1 个系统调用参数低 32 位 (如 socket() 的 domain)

const AUDIT_ARCH_X86_64 = 0xc000003e

// Seccomp 返回动作
const SECCOMP_RET_KILL_PROCESS = 0x80000000 // 非法架构直接秒杀（防 32 位 int 0x80 绕过）
const SECCOMP_RET_ERRNO_EPERM = 0x00050001  // 拒绝并返回 errno=1 (EPERM: Operation not permitted)
const SECCOMP_RET_ALLOW = 0x7fff0000        // 放行

const SYS_SOCKET_X86_64 = 41
const AF_INET = 2
const AF_INET6 = 10

export interface BlockedSyscall {
  nr: number
  name: string
  reason: string
}

/**
 * Linux x86_64 高危系统调用黑名单（Docker 默认 Seccomp 策略精华版）：
 * 既不误伤 sh / python / node / git / curl 等正常开发工具，
 * 又大幅砍掉历史上引发内核 0-day 逃逸与跨进程窃密的高危入口。
 */
export const BLOCKED_SYSCALLS_X86_64: readonly BlockedSyscall[] = [
  // 1. 跨进程调试与内存读写（防 Landlock 模式下窃取同用户其他进程内存）
  { nr: 101, name: 'ptrace', reason: '禁止附加调试其他进程' },
  { nr: 310, name: 'process_vm_readv', reason: '禁止跨进程读取内存' },
  { nr: 311, name: 'process_vm_writev', reason: '禁止跨进程写入内存' },

  // 2. 历年 Linux 内核 0-day 提权最大重灾区
  { nr: 321, name: 'bpf', reason: '禁止加载 eBPF 内核程序' },
  { nr: 425, name: 'io_uring_setup', reason: '禁止高危异步 I/O 接口 io_uring' },
  { nr: 323, name: 'userfaultfd', reason: '禁止常用于内核堆喷竞争利用的 userfaultfd' },
  { nr: 248, name: 'add_key', reason: '禁止内核 keyring 操作' },
  { nr: 249, name: 'request_key', reason: '禁止内核 keyring 操作' },
  { nr: 250, name: 'keyctl', reason: '禁止内核 keyring 提权面' },

  // 3. 命名空间套娃与挂载篡改（防止沙箱内再开 UserNS 扩大内核攻击面）
  { nr: 165, name: 'mount', reason: '禁止挂载文件系统' },
  { nr: 166, name: 'umount2', reason: '禁止卸载文件系统' },
  { nr: 155, name: 'pivot_root', reason: '禁止切换根文件系统' },
  { nr: 272, name: 'unshare', reason: '禁止沙箱内套娃创建新 Namespace' },
  { nr: 308, name: 'setns', reason: '禁止切换 Namespace' },
  { nr: 304, name: 'open_by_handle_at', reason: '禁止经典容器逃逸调用 open_by_handle_at' },

  // 4. 内核模块、热重启与底层硬件特权
  { nr: 175, name: 'init_module', reason: '禁止加载内核模块' },
  { nr: 313, name: 'finit_module', reason: '禁止加载内核模块' },
  { nr: 176, name: 'delete_module', reason: '禁止卸载内核模块' },
  { nr: 246, name: 'kexec_load', reason: '禁止热替换内核' },
  { nr: 320, name: 'kexec_file_load', reason: '禁止热替换内核' },
  { nr: 169, name: 'reboot', reason: '禁止重启系统' },
  { nr: 154, name: 'modify_ldt', reason: '禁止修改局部描述符表' },
  { nr: 172, name: 'iopl', reason: '禁止直接访问硬件 I/O 端口' },
  { nr: 173, name: 'ioperm', reason: '禁止直接访问硬件 I/O 端口' },
]

export interface SeccompBuildOptions {
  /**
   * 是否按参数拦截 IPv4/IPv6 网络套接字（socket(AF_INET/AF_INET6) -> EPERM），
   * 同时放行 AF_UNIX 本地套接字。用于 Landlock 降级模式在无 Network Namespace 时实现内核级断网。
   */
  blockInetSockets?: boolean
}

type BpfInsn = [code: number, jt: number, jf: number, k: number]

export function isSeccompSupportedArch(): boolean {
  return process.platform === 'linux' && process.arch === 'x64'
}

/**
 * 纯手工编译 Linux 内核原生 cBPF 字节码（零外部依赖）：
 * 每条指令为 8 字节小端序 struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
 */
export function buildSeccompBpf(options: SeccompBuildOptions = {}): Buffer {
  if (!isSeccompSupportedArch()) {
    throw new Error(`当前架构不支持内置 x86_64 Seccomp 策略 (${process.platform}/${process.arch})`)
  }

  const blockInetSockets = options.blockInetSockets ?? false
  const insns: BpfInsn[] = []

  // 1. 架构校验：防止攻击者用 32 位兼容系统调用（int 0x80）绕过 x86_64 调用号黑名单
  insns.push([BPF_LD_W_ABS, 0, 0, OFFSET_ARCH])
  insns.push([BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCH_X86_64])
  insns.push([BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS])

  // 2. 加载当前系统调用号 nr
  insns.push([BPF_LD_W_ABS, 0, 0, OFFSET_NR])

  // 3. 逐条比对高危黑名单；命中统一跳到最后一条 SECCOMP_RET_ERRNO_EPERM
  //    黑名单之后尾部结构：
  //    - 普通模式（2 条）：[ALLOW, EPERM] -> 尾部在 EPERM 之前有 1 条指令
  //    - 封网模式（6 条）：[JEQ socket, LD arg0, JEQ AF_INET, JEQ AF_INET6, ALLOW, EPERM] -> EPERM 之前有 5 条指令
  const tailBeforeDeny = blockInetSockets ? 5 : 1
  const totalDeny = BLOCKED_SYSCALLS_X86_64.length

  for (let i = 0; i < totalDeny; i++) {
    const remaining = totalDeny - 1 - i
    const jumpToDeny = remaining + tailBeforeDeny
    insns.push([BPF_JMP_JEQ_K, jumpToDeny, 0, BLOCKED_SYSCALLS_X86_64[i].nr])
  }

  // 4. 可选参数级过滤：拦截 socket(AF_INET / AF_INET6)，放行 AF_UNIX
  if (blockInetSockets) {
    insns.push([BPF_JMP_JEQ_K, 0, 3, SYS_SOCKET_X86_64]) // 非 socket() 直接跳 3 条到 ALLOW
    insns.push([BPF_LD_W_ABS, 0, 0, OFFSET_ARG0])        // 读取 domain 参数
    insns.push([BPF_JMP_JEQ_K, 2, 0, AF_INET])           // AF_INET -> 跳 2 条到 EPERM
    insns.push([BPF_JMP_JEQ_K, 1, 0, AF_INET6])          // AF_INET6 -> 跳 1 条到 EPERM
  }

  // 5. 默认放行 / 命中黑名单返回 EPERM
  insns.push([BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW])
  insns.push([BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO_EPERM])

  const buf = Buffer.alloc(insns.length * 8)
  for (let i = 0; i < insns.length; i++) {
    const [code, jt, jf, k] = insns[i]
    const offset = i * 8
    buf.writeUInt16LE(code, offset)
    buf.writeUInt8(jt, offset + 2)
    buf.writeUInt8(jf, offset + 3)
    buf.writeUInt32LE(k >>> 0, offset + 4)
  }

  return buf
}

export function writeTempSeccompFile(options: SeccompBuildOptions = {}): {
  filePath: string
  cleanup: () => void
} {
  const dir = mkdtempSync('/tmp/nano-seccomp-')
  const filePath = join(dir, 'filter.bpf')
  writeFileSync(filePath, buildSeccompBpf(options))
  return {
    filePath,
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  }
}
