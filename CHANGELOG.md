# Changelog

All notable changes to `nano-sandbox` will be documented in this file.

## [1.5.3] - 2026-12-24

### Docs
- 新增双语文档体系：主 `README.md` 升级为面向全球用户的英文快速上手指南，同时保留完整中文说明书 `README.zh-CN.md`，并在两份页面顶部提供 GitHub/npm 均可用的语言切换导航。
- 修正 `policy.ts` 中过时的 `RLIMIT_AS` 注释为实际生效的 `RLIMIT_DATA`。

## [1.5.2] - 2026-12-22

### Security & Fixes (Round-3 Red-Team Regression Closure — 5 Issues Resolved)
- **封堵反斜杠目录名软链逃逸 (#1 High)**：`overlay.ts` 的 `resolveSymlinkTargetInsideWorkspace()` 主校验严格遵循 Linux VFS 语义（仅 `/` 为目录分隔符，`\` 为普通文件名字符），并在含 `\` 时额外复核 Windows 语义防落盘 NTFS 越界；`commit()` 统一写入规范化相对路径，彻底消除校验值与落盘值语义漂移；`normalizeSafeRelPath()` 仅在 `win32` 下转换反斜杠。
- **修复 `AF_NETLINK` 误伤 `bwrap` 下 Node.js `os.networkInterfaces()` (#2)**：`seccomp.ts` 全局拦截 `[AF_PACKET, AF_VSOCK]`，将 `AF_NETLINK` 移入 `blockInetSockets`（仅无 Network Namespace 的 `landlock` 断网模式拦截），恢复 `bwrap` 下 Vite/Vitest/Jest/Next.js/Go 的网卡枚举能力。
- **修复并发 `exec()` 下的 `.git` 临时占位竞争与启动探针副作用 (#3)**：`sandbox.ts` 优先检查 `ephemeralGitPlaceholders` 引用计数，杜绝并发 `exec` 将临时占位误判为真实 `.git` 导致 `sandbox_failed`；优雅处理外部 `EEXIST` 与宿主机只读目录 `EACCES/EROFS`；`runStartupProbe` 传入 `isProbe = true` 避免初始化时在宿主机惊动监听器。
- **修复 OverlayFS 目录改文件 `diff()` 漏报与 `editFile()` 抹除 `+x` 权限 (#4)**：`diffInternal()` 检测 `lowerDir` 原为目录被替换为同名文件时，将原目录下全部子文件如实计入 `deleted`；`writeOverlayFile()` 继承原文件 `mode` 权限位，确保 `editFile()` 修改既有 `0755` 脚本并 `commit()` 后可执行位不丢失。
- **解耦并自适应 Landlock 测试用例 (#5)**：`security.test.ts` 通过 `landlock-exec.py --probe` 预检内核 Landlock LSM 支持度并优雅跳过不支持环境，同时将 `proxy-bridge.py` `SIGKILL` 测试拆为独立用例；三轮全量测试扩充至 **11 套件 / 18 项对抗测试**，Windows 与 Linux 双端全绿通过。

## [1.5.1] - 2026-12-22

### Security (Round-2 Red-Team Regression Fixes — 7 Issues Resolved)
- **封堵 OverlayFS `/workspace/a/../../..` 绝对软链逃逸 (#1 Critical)**：`overlay.ts` 的 `resolveSymlinkTargetInsideWorkspace()` 在截取 `/workspace/` 或 `lowerDir/` 前先执行 `posix.normalize()` 折叠所有 `..`；且 `commit()` 落盘沙箱内合法 `/workspace/...` 绝对软链时自动转写为工作区内等价相对软链。
- **Landlock 补齐 `AF_UNIX`/高危协议族与 ABI v6 作用域隔离 (#2 High)**：
  - `seccomp.ts` 默认拦截 `AF_NETLINK`/`AF_PACKET`/`AF_VSOCK`，并在 `landlock + network: false` 断网模式下额外拦截 `socket(AF_UNIX)`（堵死直连宿主机 `/run/user/<uid>/bus` D-Bus 与 `docker.sock` 逃逸，不影响进程内 `socketpair`）；
  - `landlock-exec.py` 在 Linux 6.12+ (Landlock ABI v6+) 自动启用 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`（内核态阻断向宿主机父进程发信号与连抽象套接字），并在 ABI v4+ 断网模式叠加 `--no-net` TCP 规则。
- **彻底焊死非 Overlay 无 `.git` 场景与 WSL DrvFS `.GIT` 大小写绕过 (#3 High)**：
  - `sandbox.ts` 在大小写不敏感挂载盘（WSL DrvFS）上对 `.git` 全部 $2^3 = 8$ 种大小写变体一并只读挂载，彻底消除 VFS dentry 绕过；
  - 非 Overlay 且工作区初始无 `.git` 时，挂载临时只读空目录占死 `/workspace/.git` 并在退出后由引用计数自动 `rmdir` 清理零残留，彻底堵死偷建 `.git/hooks` 与 `ln -s` 自锁。
- **修复 WSL 纯中文/数字目录大小写误判与 Overlay 相对路径 (#4 High)**：`policy.ts` 的 `detectCaseInsensitiveDir()` 仅在同一 `stat.dev` 挂载设备内探测、并支持目录子项探测与 `/mnt/<drive>` 兜底；新增 `policy.relativeToWorkspace()` 供 `sandbox.ts` 向 `overlay.ts` 安全传参。

### Fixed
- **修复 `rlimit` + `landlock` 下未重定向 stdio 的 `setsid` 后台进程拖死快速命令与孤儿泄漏 (#5)**：`sandbox.ts` 监听 `child.on('exit')` 并在 150ms 缓冲后回收占用管道的后台进程；同时在 `landlock + rlimit` 模式下由 Seccomp 封禁 `setsid`/`setpgid` 彻底阻止脱离进程组。
- **修复 OverlayFS `commit()` 权限位、空目录树清理、xattr Fail-Closed 与低版本 bwrap 测试兼容 (#6)**：`commit()` 保留文件可执行位（`chmodSync`）、删除非空目录时彻底移除整棵目录树不留空壳、同步新建空目录；`opaque` xattr 探测改为按需调用 + 异常 Fail-Closed；`security.test.ts` 动态探测 `bwrap --overlay-src` 能力并用 `after()` 杜绝残留临时目录。
- **修复 `proxy-bridge.py` 吞掉 `SIGKILL` 信号 (#7)**：单独包裹 `signal.signal(sig, SIG_DFL)` 防止 `EINVAL` 跳过后续 `os.kill(os.getpid(), sig)`。
- `security.test.ts` 扩充至 **11 个套件 / 17 项对抗回归测试**，Windows (WSL RPC + Pi 1.11.0) 与 Linux 双端全绿通过。

## [1.5.0] - 2026-12-22

### Security (Critical & High Audit Fixes — 18 Issues Resolved)
- **OverlayFS 进程内读写与 `commit()` 全面防软链逃逸 (#1, #2, #11)**：
  - `overlay.ts` 新增逐段虚拟合并路径解析器，彻底拦截 `upperDir` 与 `lowerDir` 中任何指向工作区外的软链接与指向 `.git` 的写入；
  - `commit()` 增加事务前全量审查（强制 `protectGit` 拦截 `.git` 任何改动、禁止提交越界软链、校验 `lowerDir` 祖先目录无软链）；写入前先移除 `lowerDir` 同名既有软链/类型冲突目录再以 `O_NOFOLLOW` 安全写入；
  - 完整支持 Linux OverlayFS `opaque` 目录扩展属性（`user.overlay.opaque`/`trusted.overlay.opaque`），解决删建同名目录后旧文件残留或复活问题。
- **Node 外部运行时最小权限挂载 (#3)**：`detectExternalNodeMount()` 对 `~/bin/node`、`~/.local/bin/node`、`/bin/node` 等宽泛公共/用户根目录不再整目录挂载，自动降级为仅只读挂载单个 `node` 二进制文件。
- **代理防崩与 IPv6 全形态防 SSRF (#4, #5, #16)**：
  - `proxy.ts` 为 HTTPS `CONNECT` 补齐 `try/catch`、入口级 `clientSocket.on('error')` 与端口范围 `1..65535` 强校验（杜绝单条畸形 CONNECT 击崩宿主/RPC 进程）；
  - 重写 `isBlockedIp()` 为完整 128-bit IPv6 解析器，封堵十六进制 IPv4-mapped (`::ffff:7f00:1`/`::ffff:a9fe:a9fe`)、非压缩回环 (`0:0:0:0:0:0:0:1`)、IPv4-compatible (`::169.254.169.254`)、NAT64 (`64:ff9b::/96`) 与 6to4 绕过；
  - `proxy-bridge.py` 同时清空 `no_proxy` 并正确向自身重发子进程终止信号（避免返回 `247` 畸形退出码）。
- **`.git` 软链越界挂载与大小写绕过防护 (#6, #12)**：`buildBwrapInvocation` 改用 `lstatSync` 拒绝 `.git` 符号链接越界挂载；`policy.ts` 对大小写不敏感挂载盘（WSL DrvFS/NTFS）拦截 `.GIT`/`.Git` 等任意大小写变形。
- **防 FIFO 阻塞主线程 (#7)**：`sandbox.ts` 与 `overlay.ts` 读写均采用 `O_NONBLOCK | O_NOFOLLOW` + `fstatSync().isFile()` 校验，瞬间拒绝命名管道与特殊设备；`landlock-exec.py` 禁止在可写目录内创建 FIFO/字符/块设备。
- **Seccomp-BPF 封堵 `clone`/`clone3`、新挂载 API 与 x32 ABI 绕过 (#8)**：`seccomp.ts` 新增 `nr >= 0x40000000` (x32 ABI) 直接 `KILL`、`clone3 -> ENOSYS`（引导 glibc 降级至 `clone`）、`clone(flags)` 拦截全部 8 种 `CLONE_NEW*` 命名空间创建位，并封禁 `open_tree`/`move_mount`/`fsopen`/`fsconfig`/`fsmount`/`fspick`/`mount_setattr`。

### Reliability & Compatibility
- **`setsid` 逃逸进程清理与防永久挂起 (#9)**：Cgroups v2 为每次 `exec` 分配唯一 `--unit` scope，超时/中断时用 `systemctl --user kill --kill-whom=all -s SIGKILL` 整组灭杀（含 `setsid` 孙进程），并增加流回收兜底定时器防止 `exec()` 永久挂起。
- **`rlimit` 降级兼容 Node/V8 与动态 CPU 核探测 (#10)**：改用 `prlimit --data`（Linux 4.7+ 精准约束可写私有匿名内存而不误杀 V8 虚拟地址预留）；动态读取 `/proc/self/status` 的 `Cpus_allowed_list` 修复非 0 核容器 `taskset -c 0` 失败。
- **Landlock 联网白名单补齐 (#13)**：放行 `/dev/zero`、`/dev/urandom`、`/dev/random`，并在联网/代理模式下补齐 `/etc/ssl`、`/etc/resolv.conf` 及其软链目标。
- **边界 Bug 与资源泄漏全清理 (#12, #14, #15, #17, #18)**：
  - `windowsPathToWsl` 支持 `\\wsl.localhost\...`、`\\wsl$\...`、`\\?\D:\...` 并保留合法首尾空格；
  - `editFile` / `editOverlayFile` 使用函数替换避免 `$$`/`$&` 被篡改；
  - `exec()` 关闭 `stdin` (`'ignore'`) 防止等待 EOF 的命令卡死超时；
  - 输出收集器改用 `.trimEnd()` 保留 `git status --porcelain` 首列空格；
  - 修复 `startSandboxProxy` 异常路径句柄泄漏、RPC 背压 `drain` 死锁，并以实时字节上限流式解码器取代 `node:readline` 防无换行大流 OOM；
  - `pi-extension.ts` 改为事务化更新 `currentOptions`（失败不污染状态）、全局配置解析失败严守 Fail-Closed、固定工作区基准路径并在 `tool_call` 中拒绝 FIFO。
- `security.test.ts` 扩充至 **10 个套件 / 15 项自动化红队对抗回归测试**，Windows (WSL RPC + Pi 1.11.0) 与 Linux 双端全绿通过。

## [1.4.2] - 2026-12-21

### Fixed
- **完整适配 Pi 1.11.0 路径与工具定义规范**：
  - `overlay.ts` 的 `accessOverlay()` 改用原生 `accessSync()`，严格区分 `ENOENT`（路径不存在 / whiteout 删除）与 `ENOTDIR` / `EACCES`（将普通文件当作目录或无权限），完全满足 Pi 1.11.0 `read`/`edit` 候选拼写回退要求；
  - `pi-extension.ts` 移除 `grep`/`find`/`ls` 路径守卫中已废弃的前导 `@` 剥离逻辑（保留 `@types/...` 等合法路径与 Pi 1.11.0 严格一致）；
  - `pi.registerTool()` 改为展开透传内置基类定义（`...baseRead/Write/Edit/Bash`），自动继承 Pi 1.11.0 的 `prepareArguments`、`renderShell`、`outputSchema`、`constrainedSampling` 等新特性。
- `security.test.ts` 新增 Pi 1.11.0 兼容性回归测试（覆盖普通与 Overlay 双模式 `ENOENT`/`ENOTDIR`、`@types` 路径与 `edit` 字段透传）。

### Docs
- `README.md` 将首选安装方式升级为 `pi install npm:@detpecca/nano-sandbox`，并规范 `package.json` 的 `repository.url`。

## [1.4.1] - 2026-12-21

### Fixed
- **修复本地直连模式 (`createLocalClient`) `close()` 遗留活跃命令的问题**：在 `wsl-client.ts` 的 `createLocalClient()` 中对称实现活跃 `AbortController` 与 `Promise` 追踪，`close()` 时主动中止所有运行中命令、等待进程组清理后再 `dispose()`。
- **精确对齐 `failed` 态提示与实际阻断边界**：将 `pi-extension.ts` 中 `failed` 态的状态栏、错误消息与系统提示统一修正为“所有内置工具与 !命令已阻断（MCP 与其他第三方扩展工具不在保护范围内）”，避免过度安全预期。
- **增强 `security.test.ts` 的 `close()` 主动中止时效断言**，并在 Windows（WSL RPC）与 Linux（本地直连）两条路径双跑验收通过。

## [1.4.0] - 2026-12-21

### Security
- **Seccomp 架构降级 Fail-Closed**：非 x86_64 架构请求 `seccomp: true` 时不再静默跳过，默认直接 Fail-Closed 抛错；`Landlock + network: false` 断网强依赖 Seccomp 时严禁无 Seccomp 启动；新增 `seccompRequested` / `seccompApplied` 精确如实上报，绝不虚报状态。
- **未接管内置工具兜底拦截 (`tool_call`)**：激活态下直接禁用宿主机 `powershell`，对 `grep` / `find` / `ls` 强制做穿透软链的工作区路径守卫（Overlay 模式下引导改走沙箱 `bash`）；`failed` 态下阻断全部内置工具。

### Reliability
- **RPC 生命周期锁、事务化重配置与优雅停机**：执行中拒绝并发 `reconfigure`；`init`/`reconfigure` 改为事务化（新实例创建并通过探针后才销毁旧实例）；`rl.on('close')` 与 `close()` 优雅等待活跃任务 `abort` 与清理完成后再退出；`pi-extension.ts` 新增 `generation` 代际锁防止晚到 `starting` Promise 写回僵尸连接。
- **大文件防 OOM 与 RPC 背压限流**：新增 `maxReadFileBytes`（默认 16MB，`stat` 前置拦截返回 `EFBIG`）、32MB 单帧上限、`drain` 背压控制与流式 `onData` 总量熔断。

### Added
- 新增零依赖对抗回归测试套件 `security.test.ts`（`npm test` / `node --test security.test.ts`）。
- 补齐正式 MIT `LICENSE` 文件，统一 Node.js 版本要求（≥ 22.19）并在 README 中明确“工具级隔离 vs 整进程隔离”边界。

## [1.3.2] - 2026-12-21

### Security
- **禁止加载不可信项目仓库配置**：`config.ts` 仅读取用户全局 `~/.pi/agent/nano-sandbox.json`，彻底移除 `<project>/.pi/nano-sandbox.json` 自动加载，杜绝恶意仓库通过伪造 `gateways` + `${env:VAR}` 窃取宿主机凭据或关闭 `seccomp`/`protectGit`。
- **修复 `/sandbox-on` 失败时的 Fail-Open 漏洞**：`pi-extension.ts` 升级为严格 3 态状态机（`active` / `paused` / `failed`）；当启动或 `/sandbox-on` 恢复失败时进入 `failed` 状态（红灯 `🛑 nano-sandbox [FAILED - tools blocked]`），硬阻断所有内置工具与 `!命令`，绝不静默回退到宿主机裸奔。

## [1.3.1] - 2026-12-21

### Changed
- 将查看沙箱状态的斜杠命令由 `/sandbox` 重命名为更具体的 `/sandbox-status`，与其他 `/sandbox-*` 命令保持一致。

## [1.3.0] - 2026-12-21

### Added
- **沙箱一键暂停/恢复开关 (`/sandbox-off` / `/sandbox-on`)**、**动态网络白名单命令 (`/sandbox-net`)**、**`.git` 只读保护热开关 (`/sandbox-git`)**、**全局配置文件加载器 (`config.ts` + `/sandbox-init-config`)** 及 **外部 Node 运行时自动只读挂载 (`/opt/node`)**。

## [1.2.0] - 2026-12-20

### Added
- **Pi Package 打包规范**与 **Pi Coding Agent 两栖扩展 (`pi-extension.ts` + `wsl-client.ts` + `rpc-server.ts`)**。

## [1.1.0] - 2026-12-20

### Added
- **HTTPS 协议升级网关 (`network.gateways`)** 与 `buildGatewayPreset()` 主流服务预设。

## [1.0.0] - 2026-12-20

### Added
- **零依赖 Seccomp-BPF 系统调用黑名单 (`seccomp.ts`)**。

## [0.9.0] - 2026-12-20

### Added
- **无特权 OverlayFS 写时复制工作区 (`overlay.ts`)**。
