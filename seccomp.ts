import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

// Linux cBPF 指令操作码
const BPF_LD_W_ABS = 0x20   // 从 struct seccomp_data 偏移量 k 读取 32 位无符号整数到累加器 A
const BPF_JMP_JEQ_K = 0x15  // 若 A == k 则跳 jt，否则跳 jf
const BPF_JMP_JGE_K = 0x35  // 若 A >= k (无符号) 则跳 jt，否则跳 jf
const BPF_JMP_JSET_K = 0x45 // 若 (A & k) != 0 则跳 jt，否则跳 jf
const BPF_RET_K = 0x06      // 返回 Seccomp 决策值 k

// struct seccomp_data 字段偏移（小端序）
const OFFSET_NR = 0      // 系统调用号 (uint32)
const OFFSET_ARCH = 4    // CPU 架构标识 (uint32)
const OFFSET_ARG0 = 16   // 第 1 个系统调用参数低 32 位（如 clone 的 flags 或 socket 的 domain）

const AUDIT_ARCH_X86_64 = 0xc000003e
const X32_SYSCALL_BIT = 0x40000000 // x32 ABI 标志位：arch 仍为 AUDIT_ARCH_X86_64，必须显式拦截！

// Seccomp 返回动作
const SECCOMP_RET_KILL_PROCESS = 0x80000000 // 非法架构或 x32 ABI 直接秒杀
const SECCOMP_RET_ERRNO_EPERM = 0x00050001  // 拒绝并返回 errno=1 (EPERM)
const SECCOMP_RET_ERRNO_ENOSYS = 0x00050026 // 返回 errno=38 (ENOSYS)，引导 glibc 从 clone3 优雅降级至 clone
const SECCOMP_RET_ALLOW = 0x7fff0000        // 放行

const SYS_SOCKET_X86_64 = 41
const SYS_CLONE_X86_64 = 56
const SYS_SETPGID_X86_64 = 109
const SYS_SETSID_X86_64 = 112
const SYS_CLONE3_X86_64 = 435

const AF_UNIX = 1
const AF_INET = 2
const AF_INET6 = 10
const AF_NETLINK = 16
const AF_PACKET = 17
const AF_VSOCK = 40

// Linux 全部 8 种 Namespace 创建标志位掩码（CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET|NEWTIME）
const CLONE_NEW_NS_MASK = 0x7e020080

export interface BlockedSyscall {
  nr: number
  name: string
  reason: string
}

/**
 * Linux x86_64 高危系统调用黑名单（Docker 默认 Seccomp 策略精华版）：
 * 既不误伤 sh / python / node / git / curl 等正常开发工具，
 * 又大幅砍掉历史上引发内核 0-day 逃逸、新旧挂载 API 与跨进程窃密的高危入口。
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

  // 3. 命名空间套娃与新旧挂载 API 篡改（防止沙箱内再开 UserNS 或新挂载 API 扩大内核攻击面）
  { nr: 165, name: 'mount', reason: '禁止挂载文件系统' },
  { nr: 166, name: 'umount2', reason: '禁止卸载文件系统' },
  { nr: 155, name: 'pivot_root', reason: '禁止切换根文件系统' },
  { nr: 272, name: 'unshare', reason: '禁止沙箱内套娃创建新 Namespace' },
  { nr: 308, name: 'setns', reason: '禁止切换 Namespace' },
  { nr: 304, name: 'open_by_handle_at', reason: '禁止经典容器逃逸调用 open_by_handle_at' },
  { nr: 428, name: 'open_tree', reason: '禁止 Linux 5.2+ 新挂载 API open_tree' },
  { nr: 429, name: 'move_mount', reason: '禁止 Linux 5.2+ 新挂载 API move_mount' },
  { nr: 430, name: 'fsopen', reason: '禁止 Linux 5.2+ 新挂载 API fsopen' },
  { nr: 431, name: 'fsconfig', reason: '禁止 Linux 5.2+ 新挂载 API fsconfig' },
  { nr: 432, name: 'fsmount', reason: '禁止 Linux 5.2+ 新挂载 API fsmount' },
  { nr: 433, name: 'fspick', reason: '禁止 Linux 5.2+ 新挂载 API fspick' },
  { nr: 442, name: 'mount_setattr', reason: '禁止修改挂载属性 mount_setattr' },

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
   * 是否按参数拦截 IPv4/IPv6 网络套接字（socket(AF_INET/AF_INET6) -> EPERM）。
   * 用于 Landlock 降级模式在无 Network Namespace 时实现内核级断网。
   */
  blockInetSockets?: boolean
  /**
   * 是否按参数拦截 socket(AF_UNIX) -> EPERM（不拦截进程内 socketpair）：
   * 用于 Landlock + network: false 纯断网模式，彻底封堵直连宿主机 /run/user/<uid>/bus (systemd D-Bus)
   * 或 /var/run/docker.sock / SSH Agent 的逃逸通道！
   */
  blockUnixSockets?: boolean
  /**
   * 是否拦截 setsid(112) 与 setpgid(109) -> EPERM：
   * 用于既无 PID Namespace 又无 Cgroups v2 的降级模式（landlock + rlimit），
   * 防止后台孙进程脱离进程组逃逸 killProcessGroup 造成孤儿进程泄漏。
   */
  blockProcessGroupEscape?: boolean
}

type LabelTarget = 'allow' | 'eperm' | 'enosys' | 'kill' | 'after_clone' | 'after_socket'

interface SymbolicInsn {
  code: number
  jt: number | LabelTarget
  jf: number | LabelTarget
  k: number
}

export function isSeccompSupportedArch(): boolean {
  return process.platform === 'linux' && process.arch === 'x64'
}

/**
 * 纯手工编译 Linux 内核原生 cBPF 字节码（零外部依赖）：
 * 每条指令为 8 字节小端序 struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
 *
 * 防护链路：
 * 1) 校验 AUDIT_ARCH_X86_64（防 32 位 int 0x80 绕过）
 * 2) 校验 nr < 0x40000000（防 x32 ABI 高位绕过，x32 下 arch 同样为 AUDIT_ARCH_X86_64！）
 * 3) clone3 -> ENOSYS（引导 glibc 自动退回到 clone，再由下方参数位掩码拦截命名空间创建）
 * 4) clone(flags) -> 若含 CLONE_NEW* 命名空间位，返回 EPERM（不影响普通 fork / pthread）
 * 5) 高危系统调用黑名单（含全部新挂载 API）-> EPERM
 * 6) 可选 socket(AF_INET/AF_INET6) -> EPERM（Landlock 无 Network Namespace 时实现内核级断网）
 */
export function buildSeccompBpf(options: SeccompBuildOptions = {}): Buffer {
  if (!isSeccompSupportedArch()) {
    throw new Error(`当前架构不支持内置 x86_64 Seccomp 策略 (${process.platform}/${process.arch})`)
  }

  const blockInetSockets = options.blockInetSockets ?? false
  const blockUnixSockets = options.blockUnixSockets ?? false
  const blockProcessGroupEscape = options.blockProcessGroupEscape ?? false
  const program: SymbolicInsn[] = []
  const labels = new Map<LabelTarget, number>()

  // 1. 架构校验：非 x86_64 直接 KILL
  program.push({ code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFFSET_ARCH })
  program.push({ code: BPF_JMP_JEQ_K, jt: 0, jf: 'kill', k: AUDIT_ARCH_X86_64 })

  // 2. 加载系统调用号 nr，拦截 x32 ABI（nr >= 0x40000000）直接 KILL
  program.push({ code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFFSET_NR })
  program.push({ code: BPF_JMP_JGE_K, jt: 'kill', jf: 0, k: X32_SYSCALL_BIT })

  // 3. clone3 返回 ENOSYS，强制退回 clone 接受下方的命名空间标志位审查
  program.push({ code: BPF_JMP_JEQ_K, jt: 'enosys', jf: 0, k: SYS_CLONE3_X86_64 })

  // 4. clone(flags, ...) 参数位掩码过滤：仅拦截创建新 Namespace，正常线程与子进程放行
  program.push({ code: BPF_JMP_JEQ_K, jt: 0, jf: 'after_clone', k: SYS_CLONE_X86_64 })
  program.push({ code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFFSET_ARG0 })
  program.push({ code: BPF_JMP_JSET_K, jt: 'eperm', jf: 'allow', k: CLONE_NEW_NS_MASK })
  labels.set('after_clone', program.length)

  // 5. 逐条比对高危黑名单（此时累加器 A 仍是 nr）
  for (const sc of BLOCKED_SYSCALLS_X86_64) {
    program.push({ code: BPF_JMP_JEQ_K, jt: 'eperm', jf: 0, k: sc.nr })
  }

  // 5.5 无 PID Namespace 且无 Cgroups v2 时封禁 setsid/setpgid，防止孤儿进程脱离进程组
  if (blockProcessGroupEscape) {
    program.push({ code: BPF_JMP_JEQ_K, jt: 'eperm', jf: 0, k: SYS_SETSID_X86_64 })
    program.push({ code: BPF_JMP_JEQ_K, jt: 'eperm', jf: 0, k: SYS_SETPGID_X86_64 })
  }

  // 6. socket(domain, ...) 协议族参数过滤：
  //    - 始终拦截高危逃逸协议族 AF_PACKET (L2 原始包) / AF_VSOCK (虚拟机宿主机通道)
  //    - 仅在无 Network Namespace 的断网模式 (blockInetSockets) 下拦截 AF_INET / AF_INET6 / AF_NETLINK，
  //      保证 bwrap 独立 netns 下 Node.js os.networkInterfaces() / getifaddrs() 正常工作
  const blockedDomains: number[] = [AF_PACKET, AF_VSOCK]
  if (blockInetSockets) {
    blockedDomains.push(AF_INET, AF_INET6, AF_NETLINK)
  }
  if (blockUnixSockets) {
    blockedDomains.push(AF_UNIX)
  }
  program.push({ code: BPF_JMP_JEQ_K, jt: 0, jf: 'after_socket', k: SYS_SOCKET_X86_64 })
  program.push({ code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFFSET_ARG0 })
  for (let i = 0; i < blockedDomains.length; i++) {
    const isLast = i === blockedDomains.length - 1
    program.push({
      code: BPF_JMP_JEQ_K,
      jt: 'eperm',
      jf: isLast ? 'allow' : 0,
      k: blockedDomains[i],
    })
  }
  labels.set('after_socket', program.length)

  // 7. 固定返回出口
  labels.set('allow', program.length)
  program.push({ code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW })

  labels.set('eperm', program.length)
  program.push({ code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM })

  labels.set('enosys', program.length)
  program.push({ code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_ENOSYS })

  labels.set('kill', program.length)
  program.push({ code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS })

  const resolveOffset = (currentIdx: number, target: number | LabelTarget): number => {
    if (typeof target === 'number') return target
    const dest = labels.get(target)
    if (dest === undefined) {
      throw new Error(`内部错误：未定义的 BPF 标签 ${target}`)
    }
    const delta = dest - (currentIdx + 1)
    if (delta < 0 || delta > 255) {
      throw new Error(`内部错误：BPF 跳转偏移超出 8 位范围 (${target}: ${delta})`)
    }
    return delta
  }

  const buf = Buffer.alloc(program.length * 8)
  for (let i = 0; i < program.length; i++) {
    const insn = program[i]
    const offset = i * 8
    buf.writeUInt16LE(insn.code, offset)
    buf.writeUInt8(resolveOffset(i, insn.jt), offset + 2)
    buf.writeUInt8(resolveOffset(i, insn.jf), offset + 3)
    buf.writeUInt32LE(insn.k >>> 0, offset + 4)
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
