# nano-sandbox

一个面向学习与 AI Agent 执行层的**极简 Linux 沙箱**（零第三方依赖，Node.js 22+ 原生直接运行 TypeScript）。

它不是为了替代 Docker，而是用最透明、最精简的代码，把现代 AI Agent Sandbox（如 Claude Code / bubblewrap / Landlock 架构）的核心安全原语一层一层亲手搭起来。

---

## 核心设计理念

1. **纵深防御（Defense in Depth）**：路径校验、环境变量清洗、进程组强杀、Linux 内核隔离层层叠加，任一层受限时仍有兜底。
2. **真实配置探针 + Fail-Closed（故障关闭）**：初始化时使用真实挂载策略试跑 `/usr/bin/true`，依次探测 `bwrap`（Namespaces）→ `Landlock`（无 UserNS 降级）；若无可用内核隔离后端，默认直接拒绝启动，绝不静默裸奔（除非显式设置 `allowUnsafePlain: true`）。
3. **单一事实来源（Single Source of Truth）**：命令行执行工具（`exec`）与进程内文件工具（`readFile` / `writeFile` / `editFile`）共享同一份 `SandboxPolicy`，杜绝“bash 拦住了但 writeFile 穿了”的策略割裂漏洞。
4. **语义化错误分级**：通过 `RunnerFailureRule` 与 `child.on('error')` 严格区分“业务命令报错 (`command_failed`)”与“沙箱基础设施故障 (`sandbox_failed`)”，并防止 `ENOENT` 等 `spawn` 异常击穿 Agent 主进程。

---

## 当前已实现的安全防线

- **工作区路径真实化 & 防越界**：通过 `fs.realpathSync()` 穿透软链接，拦截将系统核心目录（`/`、`/etc`、`/usr` 等）或用户敏感目录（`$HOME`、`~/.ssh`、`~/.aws` 等）挂载为工作区。
- **悬空软链接防护**：进程内文件工具通过 `lstatSync` + `readlinkSync` 递归解析目标路径，同时拦截 `../` 穿越、目录软链逃逸与悬空文件软链逃逸。
- **环境变量最小白名单**：剥离父进程内存中的敏感凭据（如 `*_API_KEY`、`*_TOKEN`），仅向子进程注入最小干净运行环境。
- **超时 + 进程组强杀**：子进程独立成组（`detached: true`），超时先发 `SIGTERM` 给整个进程组（`-pid`），500ms 宽限期后升级 `SIGKILL`。
- **工作区 `readOnly` 与 `.git` 保护**：
  - `readOnly: true`：查代码/只读审计专用，工作区完全只读，临时草稿目录依然可写。
  - `protectGit: true`（默认开启）：工作区可写时，`bwrap` 通过嵌套 `--ro-bind` 将 `.git` 锁死（修改报 `EROFS`，删除/重命名挂载点报 `EBUSY`），进程内 `writeFile` / `editFile` 同步拦截。
- **三级内核隔离、启动探针与 Fail-Closed**：
  - **初始化探针**：`createSandbox()` 启动时即用真实挂载配置执行一次 `/usr/bin/true`，提前暴露 User Namespace 被禁、挂载受限或文件系统不兼容问题。
  - **Tier 1 (`bwrap`)**：独立 Mount / PID / Network / User / IPC / UTS Namespace + `/usr` 只读地基 + 限额内存盘 `tmpfs` 挂载 `/tmp`（用完即焚）+ `--die-with-parent`（连 `setsid` 进程外逃也由内核彻底连根拔起）。
  - **Tier 2 (`Landlock`)**：Linux 5.13+ 原生 LSM，无需 root 和 User Namespace，原地给进程及所有子进程永久扣上文件白名单手铐；自动创建本次专属临时草稿目录并在退出后清理。
  - **Tier 3 (`plain`, 默认禁用)**：遵循 Fail-Closed 原则，仅在显式配置 `allowUnsafePlain: true` 时才允许降级到无文件系统隔离模式。
- **输出上限截断（防日志炸弹）**：`stdout` / `stderr` 使用有界字节收集器（默认各 64KB，`maxOutputBytes`），超出部分直接丢弃不占主进程内存，返回 `stdoutTruncated` / `stderrTruncated` 并在末尾附加明确截断提示，保护宿主机内存与大模型上下文窗口。
- **硬件资源配额（无需 root：优先 Cgroups v2，自动降级 rlimit）**：
  - **Tier 1 配额 (`cgroup-v2`)**：通过用户级 `systemd-run --user --scope` 在普通用户权限下动态创建独立 Cgroups v2 包间，对**整棵进程树总和**做硬封顶（外层 `XDG_RUNTIME_DIR` 在进入沙箱前自动擦除，零泄露）：
    - `memoryLimitBytes`（默认 512MB）→ `MemoryMax` + `MemorySwapMax=0`（拦截多进程内存叠加炸弹）
    - `maxProcesses`（默认 64）→ `TasksMax`（精准限制单沙箱进程/线程总数，彻底免疫 Fork 炸弹且不影响宿主机）
    - `maxCpuCores`（默认 1 核）→ `CPUQuota` + `taskset` 绑定 CPU 核数
    - `maxFileSizeBytes`（默认 32MB）→ 叠加 `prlimit --fsize` 限制单文件最大写入体积（超出触发 `SIGXFSZ`）
  - **Tier 2 配额 (`rlimit`)**：在无 `systemd` 的容器或极简环境中自动降级为 `taskset` + `prlimit`（`--as` / `--cpu` / `--fsize`）。
- **受控网络：断网 Namespace + Unix Socket 穿墙审查代理 + 零凭据 Token 注入**：
  - `network: false`（默认）：完全断网（`--unshare-net`）。
  - `network: { allowedHosts, injectHeaders }`（推荐）：
    - 沙箱保持 `--unshare-all` **彻底断直连网**（连 `curl --noproxy '*'` 绕过代理也无法直连外网或宿主机端口，也不挂载 `/etc/resolv.conf` 防 DNS 隧道外泄）；
    - 宿主机启动零依赖审查代理（`proxy.ts`），监听临时 **Unix Domain Socket** 并将其作为唯一出口挂载进沙箱；沙箱内通过极简桥接脚本（`proxy-bridge.py`）将 `HTTP_PROXY` / `HTTPS_PROXY` 转发至该 socket；
    - **域名白名单 + 防 SSRF**：支持精确域名与 `*.domain` 子域通配，由宿主机统一解析 DNS 并拦截内网（`10/8`、`172.16/12`、`192.168/16`）、回环与云元数据（`169.254.169.254`）IP，支持 HTTP 转发与 HTTPS `CONNECT` 隧道；
    - **零凭据 Token 注入（Secretless Sandbox）与 HTTPS 协议升级网关（`gateways`）**：
      - 沙箱向本地虚拟域名（如 `http://github.sandbox.local/...`）发明文请求（仅走本机 Unix Socket，绝不触碰公网网卡），宿主机代理查路由表、校验 `allowedMethods`（如只放行 `GET` 拦截 `DELETE`）、覆盖注入真 Token 后，升级为标准 **`https://` TLS 加密连接**发往真实上游；
      - 路由表遵循最小权限原则默认留空，按需配置；同时内置 `GATEWAY_PRESETS` / `buildGatewayPreset()` 主流服务预设（DeepSeek / OpenAI / Anthropic / GitHub）方便一行启用。
- **OverlayFS 写时复制工作区（`overlay: true`，无需 root）**：
  - 基于 Linux 5.11+ 非特权 OverlayFS 与 `bwrap --overlay-src / --overlay`，将原项目作为只读底层（`lower`）、改动全部写入透明差异层（`upper`），零文件拷贝毫秒级启动；
  - `exec` 通道与进程内 `readFile` / `writeFile` / `editFile` 共享同一张透明差异层（识别 `0,0` Whiteout 删除墓碑，同时继续受 `.git` 只读锁保护）；
  - 提供交易式工作区操作：`diff()` 审查所有 `added`/`modified`/`deleted`、`rollback()` 一键撕掉差异层瞬间还原、`commit()` 审核满意后确认落盘、`dispose()` 清理临时层（自动处理 `work/work` `000` 权限目录）；
  - 遵循 **Fail-Closed**：开启 `overlay: true` 时若当前环境不支持 `bwrap` OverlayFS，直接拒绝启动，绝不悄悄退化为直接修改原项目。
- **Seccomp-BPF 系统调用黑名单过滤（`seccomp: true`，默认开启，零依赖）**：
  - `seccomp.ts` 纯手工编译 Linux x86_64 原生 cBPF 字节码：同时校验 `AUDIT_ARCH_X86_64`（防 32 位 `int 0x80`）与 `nr < 0x40000000`（防 x32 ABI 高位绕过），同时赋能 `bwrap --seccomp 3` 与 `landlock-exec.py`；
  - 封禁 31 个高危逃逸与新旧挂载系统调用（`ptrace`、`process_vm_readv/writev`、`bpf`、`io_uring_setup`、`userfaultfd`、`mount`、`unshare`、`setns`、`open_tree`/`move_mount`/`fsopen`/`fsconfig`/`fsmount`/`fspick`/`mount_setattr`、`keyctl`、`open_by_handle_at`、`init_module`、`kexec_load`、`reboot` 等）；全局拦截 `AF_PACKET`/`AF_VSOCK`（`bwrap` 独立 netns 内放行 `AF_NETLINK` 以兼容 Node `os.networkInterfaces()` / Vite / Vitest）；将 `clone3` 返回 `ENOSYS` 引导 glibc 回退至 `clone`，并对 `clone(flags)` 做参数位掩码过滤拦截全部 8 种 `CLONE_NEW*` 命名空间创建（绝不误伤正常线程与 `sh`/`python`/`node`/`git`/`curl`）；
  - **严格架构 Fail-Closed 与如实上报**：非 x86_64 架构请求 `seccomp: true` 时默认直接 Fail-Closed 抛错而非静默跳过；分开上报 `seccompRequested` 与 `seccompApplied` 绝不虚报状态；
  - **Landlock 降级补强**：在无 Network Namespace / 无 PID Namespace 的 `Landlock` 模式下，Linux 6.12+ (ABI v6+) 自动启用 `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL` 阻断跨沙箱信号与抽象套接字；`network: false` 时追加参数级 BPF 规则拦截 `socket(AF_INET / AF_INET6 / AF_NETLINK / AF_UNIX)`（堵死直连宿主机 D-Bus / `docker.sock`）并叠加 Landlock TCP 断网规则；`rlimit` 降级时额外拦截 `setsid`/`setpgid` 防孤儿进程逃逸。
- **Pi Coding Agent 扩展集成（`pi-extension.ts` + `wsl-client.ts` + `rpc-server.ts`）**：
  - **两栖运行**：Linux / WSL 原生运行 Pi 时零延迟直连 `sandbox.ts`；**Windows 原生运行 Pi 时自动通过 1 个长驻 WSL 2 JSON-RPC 守护进程（NDJSON over stdio）驱动 Linux 内核沙箱**，享受“Hyper-V 轻量虚拟机 + `bwrap`/Cgroups v2/Seccomp/OverlayFS”双重隔离；
  - 无缝接管 Pi 内置 `bash` / `read` / `write` / `edit` 工具与 `!命令`（保留原生 TUI 语法高亮、彩色 Diff 与图片预览，支持实时流式 `onData` 与按 `Esc` 跨虚拟机秒杀进程组）；并通过 `tool_call` 统一兜底拦截宿主机 `powershell` 与越界的 `grep`/`find`/`ls`；
  - 具备 RPC 事务化重配置、活跃任务并发锁、优雅停机清理、代际锁（`generation`）、单文件读上限（`maxReadFileBytes` 默认 16MB）、32MB 单帧限制、`drain` 背压与流式总量熔断；
  - 底部状态栏实时显示护甲状态，内置 11 个斜杠命令控制面板（含 `/sandbox-off` 暂停、`/sandbox-net` 实时网络白名单、`/sandbox-git` 解锁、`/sandbox-init-config` 配置模板与 Overlay 防呆确认）；
  - 自动读取受信任的用户全局配置 `~/.pi/agent/nano-sandbox.json`（严格禁止自动加载不可信项目仓库内配置，防止恶意仓库伪造 `gateways` 窃取宿主机环境变量或关闭安全原语；支持 `${env:VAR_NAME}` 安全引用宿主机环境变量，真密钥不落盘、不进沙箱），并自动只读挂载外部 Node 工具链到 `/opt/node`；
  - 扩展层采用严格 3 态安全状态机（`active` / `paused` / `failed`）：启动或 `/sandbox-on` 恢复失败时进入 `failed` 状态并阻断所有内置工具与 `!命令`（真正 Fail-Closed；并明确提示 MCP / 第三方扩展工具不在保护范围内），仅在用户显式确认 `/sandbox-off` 时才允许退回宿主机运行。
- **沙箱故障识别与进程防崩溃**：
  - `ExecResult.status` 明确区分 `ok` / `command_failed` / `timeout` / `sandbox_failed`，通过 `RunnerFailureRule` 精准区分 `bwrap:` / `[landlock-runner]` 自身启动故障与业务命令报错（`bwrap: execvp` 找不到业务命令不会误判为沙箱故障）。
  - 完整监听 `child.on('error')` 并加防重入回收锁，确保 `spawn ENOENT/EACCES` 时优雅返回结果并释放定时器与临时目录，绝不崩掉主进程。

---

## 架构总览

```text
                ┌──────────────────────────────┐
                │   SandboxPolicy (policy.ts)  │  ← 单一事实来源
                │  - workspaceDir (真实物理路径) │
                │  - readOnly / protectGit     │
                │  - overlay (写时复制 CoW)     │
                │  - network / seccomp         │
                │  - timeoutMs / maxOutputBytes│
                │  - CPU / 内存 / 进程数硬配额   │
                │  - assertPathAccess()        │
                └──────────────┬───────────────┘
                               │
         ┌─────────────────────┴─────────────────────┐
         ▼                                           ▼
  通道 1：命令沙箱 exec()                     通道 2：进程内文件工具
  (sandbox.ts)                               readFile / writeFile / editFile
   ├─ 初始化真实配置探针 (Fail-Closed)          └─ 每次读写先过 assertPathAccess()
   ├─ 环境清洗 + 有界输出截断 + error 兜底         ├─ 穿透软链 & 悬空软链
   ├─ 硬件配额: Cgroups v2 优先 → rlimit 降级     ├─ 校验工作区边界 / readOnly / .git
   ├─ 系统调用锁: seccomp.ts (cBPF 高危黑名单)    └─ overlay 模式共用同一差异层 upper
   ├─ 审查代理: --unshare-net + UDS 穿墙                 │
   │   └─ proxy.ts (白名单 + 防 SSRF + 注入 Token)        │
   ├─ 交易式工作区: overlay.ts (diff/rollback/commit) ◄──┘
   ├─ RunnerFailureRule 区分沙箱故障/业务失败
   ├─ Tier 1: bwrap (Namespaces + OverlayFS + tmpfs)
   ├─ Tier 2: landlock-exec.py (无 UserNS + Seccomp 断网)
   └─ Tier 3: plain (仅 allowUnsafePlain 启用)
```

---

## 目录结构

```text
nano-sandbox/
├── policy.ts          # 单一事实来源：SandboxPolicy 与路径安全守卫
├── sandbox.ts         # 核心沙箱工厂 createSandbox()（探测降级 + exec + 文件工具）
├── seccomp.ts         # 零依赖 Linux x86_64 Seccomp-BPF 黑名单字节码编译器
├── overlay.ts         # 无特权 OverlayFS 写时复制工作区（diff / rollback / commit）
├── proxy.ts           # 宿主机审查、HTTPS 协议升级网关与零凭据 Token 注入代理
├── proxy-bridge.py    # 沙箱内零依赖 TCP -> Unix Socket 转发桥
├── landlock-exec.py   # 零依赖 Linux Landlock + Seccomp 加锁启动器（Python ctypes）
├── rpc-server.ts      # 长驻 NDJSON over stdio 沙箱服务端（供 Windows 跨 WSL 2 调用）
├── wsl-client.ts      # 两栖统一客户端（Windows 自动桥接 WSL 2，Linux 本地直连）
├── config.ts          # 用户全局配置加载器（仅读 ~/.pi/agent/nano-sandbox.json + ${env:VAR} 解析，防仓库配置投毒）
├── pi-extension.ts    # Pi Coding Agent 扩展入口（接管 4 大工具 + !命令 + 斜杠控制面板）
├── package.json       # Pi Package 清单（声明 pi.extensions，支持 pi install 一键安装）
├── CHANGELOG.md       # Pi 扩展更新日志
├── LICENSE            # MIT 开源许可证
├── security.test.ts   # 零依赖自动化对抗与安全回归测试套件（node:test）
├── demo.ts            # 全套越狱与安全一致性验证实验（11 大安全实验）
├── .github/workflows/publish.yml # GitHub Actions OIDC Trusted Publishing 自动发版流水线
├── .gitignore
└── README.md
```

---

## 快速开始

### 运行环境要求
- Linux 或 Windows WSL 2（内核 ≥ 5.13 支持 Landlock）
- Node.js ≥ 22.19（原生支持直接执行 `.ts` 文件与 `node:test`，无需安装依赖或编译）
- 可选：`bubblewrap` (`bwrap`) 用于 Tier 1 隔离，`python3` 用于 Tier 2 Landlock 与代理桥接

### 运行对抗测试与安全实验
```bash
# 运行自动化对抗与回归测试套件（Windows 与 Linux 均可直接运行）
node --test security.test.ts

# 运行全部 11 大越狱演示实验（Linux / WSL）
node demo.ts
```

在 Windows 上可通过 WSL 直接运行：
```bash
wsl -d Ubuntu -- bash -lc "cd /mnt/d/StopTheWorld/nano-sandbox && node demo.ts"
```

### 作为 Pi Coding Agent 扩展使用（Windows 与 Linux 通吃！）

**方式 1：一键从 npm 安装（推荐）**
```bash
# 永久安装（自动写入 ~/.pi/agent/settings.json）
pi install npm:@detpecca/nano-sandbox

# 锁定稳定版本安装
pi install npm:@detpecca/nano-sandbox@1.5.2

# 或者仅临时试用一次（不写入配置）
pi -e npm:@detpecca/nano-sandbox
```

**方式 2：从 GitHub 仓库或本地源码加载**
```bash
# 从 GitHub 安装
pi install git:github.com/detpecca/nano-sandbox

# 或本地源码直接加载
pi -e D:/StopTheWorld/nano-sandbox/pi-extension.ts
```
*(WSL 默认发行版为 `Ubuntu`，可通过环境变量 `NANO_SANDBOX_WSL_DISTRO` 指定；已安装的包可通过 `pi list` / `pi update --extensions` / `pi remove` 统一管理。)*

加载后默认启用：**直接写工作区 + `.git` 只读锁死 + 彻底断网 + Cgroups v2 配额 + Seccomp-BPF**，并在 Pi 内提供完整的斜杠控制面板：
- `/sandbox-status`：查看当前隔离后端、硬件配额、网络白名单与配置文件状态
- `/sandbox-off` / `/sandbox-on`：一键临时暂停 / 重新开启沙箱（暂停前弹窗确认防呆，方便临时执行 `git push` 等宿主机操作）
- `/sandbox-net [subcommand]`：实时管理沙箱审查代理网络
  - `/sandbox-net preset dev`：一键放行常用开发网站（GitHub + PyPI + npm）
  - `/sandbox-net preset github` / `python` / `npm`：按需放行单一生态
  - `/sandbox-net allow <host1> [host2...]`：临时追加自定义白名单域名
  - `/sandbox-net off`：立刻恢复彻底断网
- `/sandbox-git`：一键解锁/重锁 `.git` 只读保护（`.git🔒` ↔ `.git🔓`）
- `/sandbox-ro`：一键切换工作区只读模式（查代码/审计专用）
- `/sandbox-overlay`：一键开关 OverlayFS 透明描图纸模式（存在未提交改动时自动弹窗防呆）
- `/sandbox-diff`：查看透明纸上未落盘的 `added` / `modified` / `deleted` 清单
- `/sandbox-rollback`：弹窗确认后一键撕掉透明纸，瞬间还原工作区
- `/sandbox-commit`：弹窗确认后将透明纸改动落盘回原项目
- `/sandbox-init-config`：一键在 `~/.pi/agent/nano-sandbox.json` 生成配置模板（支持 `"Authorization": "Bearer ${env:GITHUB_TOKEN}"` 安全引用宿主机环境变量，真密钥绝不写入配置文件也不进入沙箱）

---

## 代码使用示例

```ts
import { buildGatewayPreset, createSandbox } from './sandbox.ts'

// 创建一个带 OverlayFS 写时复制、.git 保护、Cgroups v2 配额与受控审查/协议升级网关的沙箱
const sandbox = createSandbox({
  workspaceDir: '/tmp/my-project',
  readOnly: false,
  protectGit: true,
  overlay: true, // 所有改动落入透明差异层，支持 diff() / rollback() / commit()
  network: {
    allowedHosts: ['pypi.org', '*.pythonhosted.org'],
    // 本地 HTTPS 协议升级网关：沙箱访问 http://deepseek.sandbox.local 或 http://github.sandbox.local，
    // 宿主机动态注入真 Token 后自动以标准 https:// TLS 发出（真密钥绝不进入沙箱）
    gateways: {
      ...buildGatewayPreset('deepseek', process.env.DEEPSEEK_API_KEY ?? ''),
      ...buildGatewayPreset('github', process.env.GITHUB_TOKEN ?? '', {
        allowedMethods: ['GET'], // 只读放行，拦截 POST/DELETE
      }),
    },
  },
  // 若启用 Seccomp-BPF 高危系统调用过滤（默认 true）
  seccomp: true,
  timeoutMs: 3000,
  maxOutputBytes: 64 * 1024,          // stdout/stderr 各最多保留 64KB
  maxCpuCores: 1,                     // 最多使用 1 个 CPU 核心
  memoryLimitBytes: 512 * 1024 * 1024,// 整棵进程树总物理内存上限 512MB（Cgroups v2）
  maxProcesses: 64,                   // 整棵进程树最大进程/线程数（防 Fork 炸弹）
  maxFileSizeBytes: 32 * 1024 * 1024, // 单文件写入上限 32MB
})

try {
  // 通道 1：受控执行命令（status 明确区分 ok / command_failed / timeout / sandbox_failed）
  const res = await sandbox.exec('sh', ['-c', 'ls -la'])
  console.log(res.status, res.backend, res.stdout)

  // 通道 2：与 exec 共享同一份策略和同一张 Overlay 透明差异层的进程内文件工具
  sandbox.writeFile('hello.txt', 'hello nano-sandbox\n')
  sandbox.editFile('hello.txt', 'hello', 'hi')

  // 审查改动：不满意一键 rollback()，满意再 commit() 落盘
  console.log(sandbox.diff())
  sandbox.rollback() // 或 sandbox.commit()
} finally {
  sandbox.dispose()
}
```

---

## 已知边界与安全定位说明

1. **工具级隔离（Pi Extension） vs 整进程完全隔离（Docker / VM）**：
   - 作为 Pi 扩展运行时，`nano-sandbox` 隔离的是模型发起的 **内置工具调用**（`bash` / `read` / `write` / `edit` / `!命令`，并兜底阻断 `powershell` 与越界的 `grep`/`find`/`ls`）；
   - **Pi 主进程自身以及其他用户自行加载的第三方扩展/MCP 仍运行在宿主机权限下**。如果需要把整个 Pi 进程（含所有第三方扩展）完全关进硬边界，请将整个 Pi 放进 Docker 容器、Docker Sandboxes 或轻量虚拟机中运行。
2. **Landlock 与可写目录下的 `.git` 保护**：
   Linux Landlock 是纯白名单叠加模型（只支持权限并集，不支持在已放行的可写父目录下对子目录做 `deny` 减法）。因此：
   - `bwrap` 模式下，`exec` 与 `writeFile`/`editFile` 均可 100% 锁死 `.git`；
   - 降级到 `Landlock` 时，进程内 `writeFile`/`editFile` 仍会拦截 `.git` 写入，但 `exec` 子进程在可写模式下无法单独撤销 `.git` 写权限（若只需查代码，开启 `readOnly: true` 即可在 `Landlock` 下连同 `.git` 全部锁死）。
3. **WSL 2 跨盘挂载 (`/mnt/*`) 与 Landlock**：
   Landlock 规则绑定在 Linux 内核的 `struct inode` 对象上。WSL 2 访问 Windows 盘的 `/mnt/c`、`/mnt/d` 走 `9p/drvfs` 文件系统，inode 缓存行为与原生 Linux 文件系统不同，建议在 Landlock 模式下使用原生 Linux 路径（如 `/tmp/...` 或 `/home/...`）。
4. **配额后端 `cgroup-v2` vs `rlimit` 差异**：
   - 在开启 `systemd` 的 Linux / WSL 2 上，自动启用无特权 **Cgroups v2**（`systemd-run --user --scope`），可对**整棵进程树总物理内存**与**最大进程数（防 Fork 炸弹）**精准封顶；
   - 在无 `systemd` 的容器环境中自动降级为 `rlimit`（`taskset + prlimit`），此时内存上限按单进程虚拟内存（`RLIMIT_AS`）计算，且无法安全限制单沙箱进程总数（因 `RLIMIT_NPROC` 按宿主机整个用户统计）。
5. **正向代理 vs HTTPS 协议升级网关**：
   - 正向 HTTPS `CONNECT` 隧道端到端加密，仅审查目标域名/IP 而不修改密文 Header；
   - 若需向真实 `https://` 上游注入真 Token 或做 HTTP 方法级拦截（如仅允许 `GET`），请使用 `network.gateways`（或 `buildGatewayPreset()`），让沙箱通过本机 Unix Socket 访问 `http://<virtualHost>`，由宿主机注入真凭据并升级为标准 TLS `https://` 发出。
   - 在降级到 `Landlock` 模式时，因缺少独立 Network Namespace，代理无法阻止恶意进程主动忽略 `HTTP_PROXY` 直连外网（强网络隔离需配合 `bwrap`；在 `network: false` 纯断网模式下则已通过 Seccomp 参数过滤拦截 `AF_INET`/`AF_INET6`）。

---

## 演进记录

- **v1.5.2**（当前）：三轮红队回归 5 项精细收口——① `overlay.ts` 按 Linux VFS 语义校验反斜杠软链并复核 Windows 语义、`commit()` 统一输出规范化相对软链；② `seccomp.ts` 仅在无 netns 断网模式拦 `AF_NETLINK`，恢复 `bwrap` 下 Node `os.networkInterfaces()` / Vite / Vitest 兼容性；③ 修复并发 `exec()` 临时 `.git` 占位竞争、`EEXIST`/`EACCES` 兜底与探针零污染；④ 修复 Overlay 目录改文件 `diff()` 漏报子文件删除与 `editFile()` 继承既有脚本 `+x` 权限位；⑤ `security.test.ts` 动态探测 Landlock 支持度并拆分独立 `SIGKILL` 测试用例（11 套件 / 18 项测试双端全绿）。
- **v1.5.1**：二轮红队回归 7 项深度闭环——① `resolveSymlinkTargetInsideWorkspace` 先做 `posix.normalize` 彻底封堵 `/workspace/a/../../..` 绝对软链逃逸，且 `commit()` 将合法 `/workspace` 绝对软链转为相对软链；② Landlock 启用 ABI v6 `scoped`（禁跨沙箱信号与抽象 UDS）+ 断网拦 `AF_UNIX`/`AF_NETLINK`/`AF_PACKET`/`AF_VSOCK`；③ WSL DrvFS 8 变体 `.git` 全量只读挂载与初始无 `.git` 临时只读占位防偷建/自锁；④ 同设备 `detectCaseInsensitiveDir` 与 `policy.relativeToWorkspace`；⑤ `child.on('exit')` 回收残留管道 + `landlock+rlimit` 拦 `setsid`/`setpgid`；⑥ OverlayFS `commit()` 保留可执行位、彻底删空目录树、同步新建空目录、xattr Fail-Closed 与低版本 `bwrap` 测试自适应；⑦ 修复 `proxy-bridge.py` 吞掉 `SIGKILL` 信号。
- **v1.5.0**：红队深度审计 18 项全面加固——① OverlayFS 虚拟路径逐段软链校验、`commit()` 事务审查（禁跟随 `lowerDir` 软链/禁绕过 `.git`）与 `opaque` 目录扩展属性完整支持；② `detectExternalNodeMount` 收紧绝不挂载 `$HOME`/`~/.local`/`/`；③ 代理 `CONNECT` 异常/端口/错误监听防崩与 128-bit IPv6 SSRF 封堵；④ Seccomp 新增 x32 ABI 拦截、`clone`/`clone3` 命名空间参数过滤与新挂载 API 黑名单；⑤ `O_NONBLOCK | O_NOFOLLOW` 防 FIFO 阻塞、`.git` 软链与大小写绕过拦截、Cgroups unit 整组清理防 `setsid` 挂起、`rlimit --data` 兼容 Node/V8 与动态 CPU 核探测、流式字节上限 RPC 解码器、全局配置解析失败 Fail-Closed 及 10 套件红队对抗回归测试。
- **v1.4.2**：完整适配 Pi 1.11.0——`overlay.ts` 的 `accessOverlay()` 改用 `accessSync()` 精确区分 `ENOENT` 与 `ENOTDIR`/`EACCES`；`pi-extension.ts` 保留 `@` 前缀路径原样校验并展开透传内置工具新字段（`prepareArguments`/`renderShell`/`outputSchema`/`constrainedSampling`）；新增 Pi 1.11.0 兼容性回归测试并将首选安装方式升级为 `pi install npm:@detpecca/nano-sandbox`。
- **v1.4.1**：修复 Linux 本地直连模式 `createLocalClient().close()` 未主动中止活跃命令的问题，强化关闭时效断言（Windows RPC 与 Linux 直连双路径验证），并将 `failed` 态阻断文案精确对齐为“所有内置工具与 `!命令` 已阻断（MCP/第三方扩展不在保护范围内）”。
- **v1.4.0**：全面稳健性与对抗加固——① Seccomp 非 x86_64 严格 Fail-Closed 并区分 `seccompRequested`/`seccompApplied`；② 通过 `tool_call` 封堵未接管的 `powershell` 与越界 `grep`/`find`/`ls`；③ RPC 生命周期锁、事务化重配置、优雅停机与代际锁；④ 大文件读取上限（`maxReadFileBytes`）、单帧上限、`drain` 背压与流式总量熔断；⑤ 新增 `security.test.ts` 对抗测试套件、正式 MIT `LICENSE` 与安全边界说明。
- **v1.3.2**：安全加固（感谢安全审计反馈）——① 彻底移除不可信项目级 `<project>/.pi/nano-sandbox.json` 自动加载，仅信任用户全局配置，杜绝恶意仓库配置投毒外泄宿主机凭据；② 将扩展开关升级为严格 3 态安全状态机（`active` / `paused` / `failed`），修复启动或 `/sandbox-on` 失败时退回宿主机裸奔的 Fail-Open 漏洞。
- **v1.3.1**：将查看沙箱状态的斜杠命令从 `/sandbox` 重命名为更直观的 `/sandbox-status`。
- **v1.3**：新增 `/sandbox-off` & `/sandbox-on` 一键暂停/恢复、`/sandbox-net` 动态白名单与 `dev`/`github`/`python`/`npm` 预设、`/sandbox-git` 保护开关、配置文件系统（`config.ts` + `/sandbox-init-config` + `${env:VAR}` 零明文凭据引用）以及外部 Node 运行时自动只读挂载（`/opt/node`）。
- **v1.2**：正式封装为 Pi Coding Agent 两栖扩展（`pi-extension.ts` + `wsl-client.ts` + `rpc-server.ts`），补齐流式 `onData`、`AbortSignal` 中断强杀与原始 `Buffer` 读写；Windows 宿主机 Pi 自动通过长驻 WSL 2 守护进程驱动 Linux 内核沙箱，接管 `bash`/`read`/`write`/`edit` 与 `!命令`，内置状态栏与斜杠命令控制面板。
- **v1.1**：新增 HTTPS 协议升级网关（`network.gateways`，明文经本机 Unix Socket 进入宿主机，注入真 Token 并升级为标准 HTTPS TLS 发出，支持 `allowedMethods` 方法级审查与 `buildGatewayPreset()` 主流服务按需预设）。
- **v1.0**：新增零依赖 Seccomp-BPF 高危系统调用黑名单编译器（`seccomp.ts`），同时覆盖 `bwrap --seccomp` 与 `Landlock` 后端，并在 Landlock + `network: false` 下通过参数级过滤拦截 `AF_INET`/`AF_INET6` 实现内核级断网，集齐 Linux 沙箱四大核心内核原语（Namespaces + Landlock + Cgroups v2 + Seccomp）。
- **v0.9**：新增无特权 Linux OverlayFS 写时复制工作区（`overlay.ts`，支持 `diff()` / `rollback()` 一键还原 / `commit()` 确认落盘 / `dispose()`，与进程内文件工具共享同一差异层且严格 Fail-Closed）。
- **v0.8**：新增受控网络代理模式（`proxy.ts` + `proxy-bridge.py`），实现 `--unshare-net` 彻底断直连网 + Unix Domain Socket 穿墙 + 域名白名单 + 防 SSRF + 零凭据 Token 动态注入。
- **v0.7**：新增无特权 Cgroups v2 整组配额（`systemd-run --user --scope`，支持 `MemoryMax` + `MemorySwapMax=0` 拦截多进程内存叠加炸弹、`TasksMax` 防 Fork 炸弹、`CPUQuota`），无 `systemd` 环境自动降级 `rlimit`。
- **v0.6**：新增有界输出截断（`maxOutputBytes` + `stdoutTruncated`/`stderrTruncated`）与无特权硬件资源配额（`taskset` 限 CPU 核数 + `prlimit` 限内存/CPU 时间/单文件写入上限）。
- **v0.5**：新增真实配置启动探针与默认 Fail-Closed 保护（`allowUnsafePlain` 显式授权才允许 `plain`）、`RunnerFailureRule` 区分沙箱故障与业务失败（`ExecStatus`），修复 `child.on('error')` 缺失导致的进程崩溃风险。
- **v0.4**：抽出 `SandboxPolicy` 作为单一事实来源，统一管控 `exec` 与进程内 `readFile` / `writeFile` / `editFile`（含悬空软链防护），拆分 `policy.ts` / `sandbox.ts` / `demo.ts`。
- **v0.3**：新增 `readOnly` 只读模式、`.git` 嵌套只读挂载保护、工作区 `realpathSync` 防软链越界校验，以及 `bwrap` → `Landlock` → `plain` 三级自动探测降级。
- **v0.2**：引入 `bubblewrap` (`bwrap`) 实现 Mount / PID / Network Namespace 隔离与限额 `tmpfs` 草稿纸。
- **v0.1**：最小可执行原型，实现环境变量白名单清洗与 POSIX 进程组超时强杀。
