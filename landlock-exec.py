#!/usr/bin/env python3
"""
极简 Linux Landlock 加锁启动器（无需 User Namespace，无需 root）
用法:
  python3 landlock-exec.py --probe
  python3 landlock-exec.py --ro /usr --rw /workspace --chdir /workspace -- sh -c "..."

核心原理（Linux 5.13+ 内核原生 LSM）：
  1. landlock_create_ruleset : 创建空规则集，声明要拦截的所有文件操作
  2. landlock_add_rule       : 逐条把 --ro / --rw 目录加入白名单
  3. prctl(NO_NEW_PRIVS)     : 承诺永不提权（内核硬性要求）
  4. landlock_restrict_self  : 把手铐永久扣在当前进程上（所有子进程继承，不可解开）
  5. execvp                  : 原地替换成目标命令，Python 自身消失，手铐留下
"""

import ctypes
import os
import struct
import sys

# Linux x86_64 / aarch64 通用 Landlock 系统调用号（444 / 445 / 446 跨架构统一）
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446

LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1
PR_SET_SECCOMP = 22
PR_SET_NO_NEW_PRIVS = 38
SECCOMP_MODE_FILTER = 2

# Landlock 文件系统访问权限位掩码（ABI v1 ~ v3）
FS_EXECUTE     = 1 << 0
FS_WRITE_FILE  = 1 << 1
FS_READ_FILE   = 1 << 2
FS_READ_DIR    = 1 << 3
FS_REMOVE_DIR  = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_CHAR   = 1 << 6
FS_MAKE_DIR    = 1 << 7
FS_MAKE_REG    = 1 << 8
FS_MAKE_SOCK   = 1 << 9
FS_MAKE_FIFO   = 1 << 10
FS_MAKE_BLOCK  = 1 << 11
FS_MAKE_SYM    = 1 << 12
FS_REFER       = 1 << 13  # ABI v2 (Linux 5.19+)
FS_TRUNCATE    = 1 << 14  # ABI v3 (Linux 6.2+)

# Landlock 网络访问权限位掩码（ABI v4, Linux 6.7+）
NET_BIND_TCP    = 1 << 0
NET_CONNECT_TCP = 1 << 1

# Landlock 跨进程作用域隔离掩码（ABI v6, Linux 6.12+）
# 彻底阻断向沙箱外宿主机父进程发信号（kill ppid）以及连接宿主机抽象 Unix Socket！
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
SCOPE_SIGNAL               = 1 << 1

FS_ALL_V1 = (1 << 13) - 1
FS_DIR_RO = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
FS_FILE_RO = FS_EXECUTE | FS_READ_FILE

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long


class SockFprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.c_void_p),
    ]


def apply_seccomp_bpf(bpf_bytes: bytes) -> None:
    """加载由 seccomp.ts 生成的 cBPF 字节码到当前进程内核过滤器（调用前须已设置 NO_NEW_PRIVS）"""
    if len(bpf_bytes) == 0 or len(bpf_bytes) % 8 != 0:
        raise OSError(22, f"无效的 Seccomp BPF 字节码长度: {len(bpf_bytes)}")
    buf = ctypes.create_string_buffer(bpf_bytes, len(bpf_bytes))
    fprog = SockFprog(len=len(bpf_bytes) // 8, filter=ctypes.addressof(buf))
    ret = libc.prctl(
        ctypes.c_int(PR_SET_SECCOMP),
        ctypes.c_ulong(SECCOMP_MODE_FILTER),
        ctypes.byref(fprog),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    if ret != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_SECCOMP) 失败: {os.strerror(err)}")


def probe_landlock_abi() -> int:
    """探测内核支持的 Landlock ABI 版本，不支持时返回 -1"""
    abi = libc.syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        None,
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    return int(abi)


def apply_landlock(ro_paths: list[str], rw_paths: list[str], block_tcp: bool = False) -> None:
    abi = probe_landlock_abi()
    if abi < 1:
        err = ctypes.get_errno()
        raise OSError(err, f"内核不支持 Landlock: {os.strerror(err)}")

    # 根据内核 ABI 版本决定管控哪些权限位与作用域隔离
    handled_fs = FS_ALL_V1
    if abi >= 2:
        handled_fs |= FS_REFER
    if abi >= 3:
        handled_fs |= FS_TRUNCATE

    handled_net = (NET_BIND_TCP | NET_CONNECT_TCP) if (block_tcp and abi >= 4) else 0
    scoped = (SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL) if abi >= 6 else 0

    # 1. 创建规则集:
    #    - ABI v1-v3: struct { __u64 handled_access_fs; } (8 字节)
    #    - ABI v4-v5: struct { __u64 handled_access_fs; __u64 handled_access_net; } (16 字节)
    #    - ABI v6+  : struct { __u64 handled_access_fs; __u64 handled_access_net; __u64 scoped; } (24 字节)
    if abi >= 6:
        packed_attr = struct.pack("<QQQ", handled_fs, handled_net, scoped)
    elif abi >= 4 and handled_net:
        packed_attr = struct.pack("<QQ", handled_fs, handled_net)
    else:
        packed_attr = struct.pack("<Q", handled_fs)

    ruleset_attr = ctypes.create_string_buffer(packed_attr, len(packed_attr))
    ruleset_fd = libc.syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        ruleset_attr,
        ctypes.c_size_t(len(ruleset_attr)),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock_create_ruleset 失败: {os.strerror(err)}")

    def add_path_rule(path: str, writable: bool) -> None:
        if not os.path.exists(path):
            return
        is_dir = os.path.isdir(path)
        if writable:
            if is_dir:
                # 禁止在可写目录内创建命名管道 FIFO / 字符设备 / 块设备，防止阻塞宿主机文件工具与设备滥用
                access = handled_fs & ~(FS_MAKE_FIFO | FS_MAKE_CHAR | FS_MAKE_BLOCK)
            else:
                access = FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE
                if abi >= 3:
                    access |= FS_TRUNCATE
        else:
            access = FS_DIR_RO if is_dir else FS_FILE_RO

        # 用 O_PATH 打开路径句柄，只用于指代位置，不实际读写内容
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            # struct landlock_path_beneath_attr { __u64 allowed_access; __s32 parent_fd; } (packed, 12 字节)
            path_attr = ctypes.create_string_buffer(struct.pack("<Qi", access, fd), 12)
            ret = libc.syscall(
                SYS_LANDLOCK_ADD_RULE,
                ctypes.c_int(ruleset_fd),
                ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                path_attr,
                ctypes.c_uint32(0),
            )
            if ret < 0:
                err = ctypes.get_errno()
                raise OSError(err, f"landlock_add_rule({path}) 失败: {os.strerror(err)}")
        finally:
            os.close(fd)

    try:
        # 2. 逐条写入白名单规则
        for p in ro_paths:
            add_path_rule(p, writable=False)
        for p in rw_paths:
            add_path_rule(p, writable=True)

        # 3. 承诺永不提权（内核规定：非特权进程启用 Landlock 前必须设置）
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(NO_NEW_PRIVS) 失败: {os.strerror(err)}")

        # 4. 扣死手铐！从此以后，本进程和所有子进程永远受限于上述白名单
        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"landlock_restrict_self 失败: {os.strerror(err)}")
    finally:
        os.close(ruleset_fd)


def main() -> None:
    args = sys.argv[1:]
    if args == ["--probe"]:
        abi = probe_landlock_abi()
        if abi >= 1:
            print(f"landlock-abi-v{abi}")
            sys.exit(0)
        sys.exit(1)

    ro_paths: list[str] = []
    rw_paths: list[str] = []
    chdir: str | None = None
    seccomp_bpf_path: str | None = None
    block_tcp = False
    cmd: list[str] = []

    i = 0
    while i < len(args):
        if args[i] == "--ro" and i + 1 < len(args):
            ro_paths.append(args[i + 1])
            i += 2
        elif args[i] == "--rw" and i + 1 < len(args):
            rw_paths.append(args[i + 1])
            i += 2
        elif args[i] == "--chdir" and i + 1 < len(args):
            chdir = args[i + 1]
            i += 2
        elif args[i] == "--seccomp-bpf" and i + 1 < len(args):
            seccomp_bpf_path = args[i + 1]
            i += 2
        elif args[i] == "--no-net":
            block_tcp = True
            i += 1
        elif args[i] == "--":
            cmd = args[i + 1 :]
            break
        else:
            print(f"未知参数: {args[i]}", file=sys.stderr)
            sys.exit(2)

    if not cmd:
        print("缺少要执行的命令（请在 -- 后提供）", file=sys.stderr)
        sys.exit(2)

    # 先把 BPF 字节码读入内存，再扣上 Landlock 文件锁（避免读文件被自己的 Landlock 拦住）
    seccomp_bytes: bytes | None = None
    if seccomp_bpf_path:
        try:
            with open(seccomp_bpf_path, "rb") as f:
                seccomp_bytes = f.read()
        except OSError as exc:
            print(f"[landlock-runner] 读取 Seccomp BPF 失败: {exc}", file=sys.stderr)
            sys.exit(125)

    try:
        apply_landlock(ro_paths, rw_paths, block_tcp=block_tcp)
        if chdir:
            os.chdir(chdir)
        if seccomp_bytes is not None:
            apply_seccomp_bpf(seccomp_bytes)
    except OSError as exc:
        print(f"[landlock-runner] 沙箱初始化失败: {exc}", file=sys.stderr)
        sys.exit(125)

    # 清除仅用于外层 systemd-run 的通信环境变量，避免泄露宿主机运行时路径
    os.environ.pop("XDG_RUNTIME_DIR", None)

    # 5. 原地变身成目标命令，手铐由内核强制继承
    try:
        os.execvp(cmd[0], cmd)
    except FileNotFoundError:
        print(f"execvp {cmd[0]}: No such file or directory", file=sys.stderr)
        sys.exit(127)
    except PermissionError:
        print(f"execvp {cmd[0]}: Permission denied", file=sys.stderr)
        sys.exit(126)


if __name__ == "__main__":
    main()
