# nano-sandbox

一个面向学习与 AI Agent 执行层的**极简 Linux 沙箱**（零第三方依赖，Node.js 22+ 原生直接运行 TypeScript）。

它不是为了替代 Docker，而是用最透明、最精简的代码，把现代 AI Agent Sandbox（如 Claude Code / bubblewrap / Landlock 架构）的核心安全原语一层一层亲手搭起来。

---

## 核心设计理念

1. **纵深防御（Defense in Depth）**：路径校验、环境变量清洗、进程组强杀、Linux 内核隔离层层叠加，任一层受限时仍有兜底。
2. **能力探测 + 自动降级**：优先使用隔离最彻底的 `bwrap`（Namespaces）；在禁用非特权 User Namespace 的 Docker / 云服务器环境中，自动降级为内核原生 `Landlock` 文件锁。
3. **单一事实来源（Single Source of Truth）**：命令行执行工具（`exec`）与进程内文件工具（`readFile` / `writeFile` / `editFile`）共享同一份 `SandboxPolicy`，杜绝“bash 拦住了但 writeFile 穿了”的策略割裂漏洞。

---

## 当前已实现的安全防线

- **工作区路径真实化 & 防越界**：通过 `fs.realpathSync()` 穿透软链接，拦截将系统核心目录（`/`、`/etc`、`/usr` 等）或用户敏感目录（`$HOME`、`~/.ssh`、`~/.aws` 等）挂载为工作区。
- **悬空软链接防护**：进程内文件工具通过 `lstatSync` + `readlinkSync` 递归解析目标路径，同时拦截 `../` 穿越、目录软链逃逸与悬空文件软链逃逸。
- **环境变量最小白名单**：剥离父进程内存中的敏感凭据（如 `*_API_KEY`、`*_TOKEN`），仅向子进程注入最小干净运行环境。
- **超时 + 进程组强杀**：子进程独立成组（`detached: true`），超时先发 `SIGTERM` 给整个进程组（`-pid`），500ms 宽限期后升级 `SIGKILL`。
- **工作区 `readOnly` 与 `.git` 保护**：
  - `readOnly: true`：查代码/只读审计专用，工作区完全只读，临时草稿目录依然可写。
  - `protectGit: true`（默认开启）：工作区可写时，`bwrap` 通过嵌套 `--ro-bind` 将 `.git` 锁死（修改报 `EROFS`，删除/重命名挂载点报 `EBUSY`），进程内 `writeFile` / `editFile` 同步拦截。
- **三级内核隔离与自动降级**：
  - **Tier 1 (`bwrap`)**：独立 Mount / PID / Network / User / IPC / UTS Namespace + `/usr` 只读地基 + 限额内存盘 `tmpfs` 挂载 `/tmp`（用完即焚）+ `--die-with-parent`（连 `setsid` 进程外逃也由内核彻底连根拔起）。
  - **Tier 2 (`Landlock`)**：Linux 5.13+ 原生 LSM，无需 root 和 User Namespace，原地给进程及所有子进程永久扣上文件白名单手铐；自动创建本次专属临时草稿目录并在退出后清理。
  - **Tier 3 (`plain`)**：当两者均不可用时作为最底线兜底，保留环境清洗与超时进程组强杀并发出警告。

---

## 架构总览

```text
                ┌──────────────────────────────┐
                │   SandboxPolicy (policy.ts)  │  ← 单一事实来源
                │  - workspaceDir (真实物理路径) │
                │  - readOnly / protectGit     │
                │  - network / timeoutMs       │
                │  - assertPathAccess()        │
                └──────────────┬───────────────┘
                               │
         ┌─────────────────────┴─────────────────────┐
         ▼                                           ▼
  通道 1：命令沙箱 exec()                     通道 2：进程内文件工具
  (sandbox.ts)                               readFile / writeFile / editFile
   ├─ 环境清洗 + 进程组超时强杀                └─ 每次读写先过 assertPathAccess()
   ├─ Tier 1: bwrap (Namespaces + tmpfs)         ├─ 穿透软链 & 悬空软链
   ├─ Tier 2: landlock-exec.py (无 UserNS)       ├─ 校验工作区边界
   └─ Tier 3: plain (最底线兜底)                  └─ 校验 readOnly & .git 保护
```

---

## 目录结构

```text
nano-sandbox/
├── policy.ts          # 单一事实来源：SandboxPolicy 与路径安全守卫
├── sandbox.ts         # 核心沙箱工厂 createSandbox()（探测降级 + exec + 文件工具）
├── landlock-exec.py   # 零依赖 Linux Landlock 系统调用加锁启动器（Python ctypes）
├── demo.ts            # 全套越狱与安全一致性验证实验
├── .gitignore
└── README.md
```

---

## 快速开始

### 运行环境要求
- Linux 或 Windows WSL 2（内核 ≥ 5.13 支持 Landlock）
- Node.js ≥ 22.6（原生支持直接执行 `.ts` 文件，无需安装依赖或编译）
- 可选：`bubblewrap` (`bwrap`) 用于 Tier 1 隔离，`python3` 用于 Tier 2 Landlock 降级

### 运行安全实验
```bash
node demo.ts
```

在 Windows 上可通过 WSL 直接运行：
```bash
wsl -d Ubuntu -- bash -lc "cd /mnt/d/StopTheWorld/nano-sandbox && node demo.ts"
```

---

## 代码使用示例

```ts
import { createSandbox } from './sandbox.ts'

// 创建一个可写工作区、保护 .git、默认断网的沙箱（自动探测最优后端）
const sandbox = createSandbox({
  workspaceDir: '/tmp/my-project',
  readOnly: false,
  protectGit: true,
  network: false,
  timeoutMs: 3000,
})

// 通道 1：受控执行命令
const res = await sandbox.exec('sh', ['-c', 'ls -la'])
console.log(res.backend, res.stdout)

// 通道 2：与 exec 共享同一份策略的进程内文件工具
sandbox.writeFile('hello.txt', 'hello nano-sandbox\n')
console.log(sandbox.readFile('hello.txt'))
sandbox.editFile('hello.txt', 'hello', 'hi')
```

---

## 已知边界与内核特性说明

1. **Landlock 与可写目录下的 `.git` 保护**：
   Linux Landlock 是纯白名单叠加模型（只支持权限并集，不支持在已放行的可写父目录下对子目录做 `deny` 减法）。因此：
   - `bwrap` 模式下，`exec` 与 `writeFile`/`editFile` 均可 100% 锁死 `.git`；
   - 降级到 `Landlock` 时，进程内 `writeFile`/`editFile` 仍会拦截 `.git` 写入，但 `exec` 子进程在可写模式下无法单独撤销 `.git` 写权限（若只需查代码，开启 `readOnly: true` 即可在 `Landlock` 下连同 `.git` 全部锁死）。
2. **WSL 2 跨盘挂载 (`/mnt/*`) 与 Landlock**：
   Landlock 规则绑定在 Linux 内核的 `struct inode` 对象上。WSL 2 访问 Windows 盘的 `/mnt/c`、`/mnt/d` 走 `9p/drvfs` 文件系统，inode 缓存行为与原生 Linux 文件系统不同，建议在 Landlock 模式下使用原生 Linux 路径（如 `/tmp/...` 或 `/home/...`）。

---

## 演进记录

- **v0.4**（当前）：抽出 `SandboxPolicy` 作为单一事实来源，统一管控 `exec` 与进程内 `readFile` / `writeFile` / `editFile`（含悬空软链防护），拆分 `policy.ts` / `sandbox.ts` / `demo.ts`。
- **v0.3**：新增 `readOnly` 只读模式、`.git` 嵌套只读挂载保护、工作区 `realpathSync` 防软链越界校验，以及 `bwrap` → `Landlock` → `plain` 三级自动探测降级。
- **v0.2**：引入 `bubblewrap` (`bwrap`) 实现 Mount / PID / Network Namespace 隔离与限额 `tmpfs` 草稿纸。
- **v0.1**：最小可执行原型，实现环境变量白名单清洗与 POSIX 进程组超时强杀。
