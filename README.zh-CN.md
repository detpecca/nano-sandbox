# nano-sandbox

[English](https://github.com/detpecca/nano-sandbox/blob/main/README.md) | **简体中文**

`nano-sandbox` 是一个专为 **AI 编程助手（Pi Coding Agent）** 和 **AI Agent 开发者** 打造的零依赖轻量级安全沙箱。无需安装笨重的 Docker Desktop，就能给 AI 加上一道 Linux 内核级防护罩：**让 AI 只能在当前项目文件夹里干活，看不到你的私人文件、拿不走你的密钥、改不坏你的 Git 历史，也拖不垮你的电脑。**

---

## 一、 核心功能一览（它能帮你做什么？）

| 功能模块 | 对你的实际作用 | 默认状态 |
| :--- | :--- | :--- |
| **工作区目录隔离** | AI 只能读写当前打开的项目目录；你的桌面、其他盘符、`~/.ssh` 私钥、浏览器数据对 AI 完全隐身 | **默认开启** |
| **`.git` 历史防篡改** | 自动将 `.git` 锁为只读（`🔒`），防止 AI 误删分支历史或偷偷写入恶意 Git Hook 脚本 | **默认开启** |
| **网络开关与域名白名单** | 默认断网防代码外泄；需要装包时可一键按生态（GitHub / PyPI / npm）或指定域名临时放行 | **默认断网** |
| **零泄露代填 API Key** | 沙箱里不存任何真实密钥；请求经过宿主机网关时自动代填 Token 并升级为 HTTPS，还可限制只许 `GET` 不许删库 | 按需配置 |
| **“透明描图纸”后悔药模式** | 开启 OverlayFS 后，AI 的所有删改都画在“透明纸”上，原项目纹丝不动；测完可查看改动清单，一键确认落盘或一秒回滚 | `/sandbox-overlay` 开启 |
| **防卡死算力配额** | 自动限制单次命令超时、CPU 核数、内存上限与最大进程数，防止 AI 写出死循环或内存炸弹把电脑卡死 | **默认开启** |
| **Windows / Linux 两栖运行** | Linux / WSL 原生零延迟运行；**Windows 原生终端**无需搬迁项目，自动通过后台 WSL 2 虚拟机隔离执行 | 自动识别 |

---

## 二、 3 分钟快速上手（Pi Coding Agent 用户）

### 1. 环境准备

- **所有系统**：已安装 **Node.js ≥ 22.19** 与 **Pi Coding Agent**。
- **Linux 用户**：建议安装 `bubblewrap`（`sudo apt install bubblewrap`）和 `python3`。
  - 如需使用“透明描图纸（OverlayFS）”模式，`bubblewrap` 版本需 **≥ 0.10.0**。
- **Windows 用户**：需启用 **WSL 2**（默认连接名为 `Ubuntu` 的发行版），并在 WSL 2 内安装好 **Node.js ≥ 22.19**、`bubblewrap` 与 `python3`。
  - 如果你的 WSL 发行版不叫 `Ubuntu`（例如叫 `Ubuntu-24.04` 或 `Debian`），在 Windows 环境变量中设置 `NANO_SANDBOX_WSL_DISTRO=你的发行版名称` 即可。

### 2. 一键安装

在终端执行以下命令即可永久启用：

```bash
pi install npm:@detpecca/nano-sandbox
```

> [!TIP]
> 如果你只想在当前这一次会话里临时体验、不想写入全局配置，可以运行：
> `pi -e npm:@detpecca/nano-sandbox`

### 3. 确认保护已生效

进入任意项目目录启动 `pi`，查看底部状态栏：

- 看到 `🛡 nano-sandbox [bwrap | cgroup-v2 | RW | offline .git🔒]`（Windows 下会显示 `wsl→bwrap`）：**保护已就绪**！
- 看到 `⚠ nano-sandbox [PAUSED - direct host]`：当前已手动暂停隔离，输入 `/sandbox-on` 可恢复。
- 看到 `🛑 nano-sandbox [FAILED - built-ins blocked]`：环境缺依赖导致沙箱启动失败。**为了安全，扩展已自动锁死内置工具拒绝裸奔**，输入 `/sandbox-status` 查看具体原因，修复后敲 `/sandbox-on` 即可。

---

## 三、 四大常见工作流（怎么用最顺手？）

### 场景 1：审阅陌生开源项目，绝对不允许修改任何文件
刚克隆了一个来路不明的仓库，只想让 AI 帮你读代码、跑只读分析：
1. 在 Pi 对话框输入：`/sandbox-ro`
2. 状态栏变为 `RO`（只读模式），此时无论是文件工具还是 `bash` 命令都无法写入或删除任何项目文件。
3. 审阅完毕想恢复修改能力时，再敲一次 `/sandbox-ro` 即可切回 `RW`。

### 场景 2：让 AI 安装依赖（`npm install` / `pip install`）或拉取公开资源
沙箱默认断网（`offline`）。当任务需要联网下载依赖时：
1. **一键放行主流开发源**（GitHub + PyPI + npm）：
   ```text
   /sandbox-net preset dev
   ```
   *(也可以只放行单一生态：`/sandbox-net preset npm`、`/sandbox-net preset python` 或 `/sandbox-net preset github`)*
2. **或者临时放行指定网站**：
   ```text
   /sandbox-net allow api.example.com *.cdn.example.com
   ```
3. **装完包后立刻关网**：
   ```text
   /sandbox-net off
   ```

### 场景 3：让 AI 大胆重构代码，改砸了一秒撤回（透明描图纸模式）
想让 AI 大刀阔斧改几十个文件并跑测试，又怕它把工作区改得一团糟：

```mermaid
flowchart LR
    A["/sandbox-overlay 开启透明纸"] --> B["AI 随意增删改代码 & 跑测试"]
    B --> C["/sandbox-diff 查看变更清单"]
    C -->|满意| D["/sandbox-commit 同步落盘到原项目"]
    C -->|不满意| E["/sandbox-rollback 一秒撕掉重来"]
```

1. 输入 `/sandbox-overlay` 开启（状态栏变为 `CoW`）。此时原项目文件在底层分毫不改，AI 的一切操作都在隔离差异层上进行。
2. 随时输入 `/sandbox-diff` 查看新增（`+`）、修改（`~`）和删除（`-`）了哪些文件。
3. 测试通过后输入 `/sandbox-commit` 确认落盘；如果不满意，输入 `/sandbox-rollback` 瞬间还原。

### 场景 4：让 AI 帮忙 `git commit`，或者需要 `git push`
- **只需本地 `git add` / `git commit`**：
  默认 `.git` 是只读上锁的（`.git🔒`）。输入 `/sandbox-git` 临时解锁为 `.git🔓`，让 AI 完成提交后，**再敲一次 `/sandbox-git` 重新锁上**。
- **需要调用你宿主机的 SSH 私钥或凭据助手执行 `git push`**：
  沙箱看不到你的 `~/.ssh` 私钥。输入 `/sandbox-off` 并确认弹窗，临时切回宿主机执行推送，完成后输入 `/sandbox-on` 重新开启护甲。

---

## 四、 斜杠命令速查表

| 命令 | 用途说明 |
| :--- | :--- |
| `/sandbox-status` | 查看当前隔离后端、CPU/内存配额、网络白名单和配置文件状态 |
| `/sandbox-on` | 重新开启已暂停或修复后的沙箱 |
| `/sandbox-off` | 弹窗确认后临时暂停沙箱，退回宿主机直接运行 |
| `/sandbox-ro` | 一键切换工作区「只读 (`RO`) ↔ 可写 (`RW`)」 |
| `/sandbox-git` | 一键切换 `.git` 目录「只读锁死 (`🔒`) ↔ 允许写入 (`🔓`)」 |
| `/sandbox-net` | 无参数查看当前网络状态；支持 `off`、`clear`、`preset <dev\|github\|python\|npm>`、`allow <域名...>` |
| `/sandbox-overlay` | 一键开关 OverlayFS 透明描图纸模式（有未提交改动切换时会自动弹窗提醒） |
| `/sandbox-diff` | 查看透明纸上尚未落盘的新增 / 修改 / 删除文件列表 |
| `/sandbox-commit` | 弹窗确认后，将透明纸上的改动正式写入宿主机项目 |
| `/sandbox-rollback` | 弹窗确认后，丢弃透明纸上的所有改动，瞬间还原工作区 |
| `/sandbox-init-config` | 在 `~/.pi/agent/nano-sandbox.json` 一键生成全局配置模板 |

---

## 五、 进阶配置：自定义默认策略与“免泄露代填 API Key”

如果你不想每次启动都手动敲 `/sandbox-net`，或者希望沙箱内的程序能安全调用需要 Token 的接口（如 GitHub API、OpenAI / DeepSeek API），可以使用全局配置文件。

### 1. 生成配置文件
在 Pi 中执行：
```text
/sandbox-init-config
```
它会生成 `~/.pi/agent/nano-sandbox.json`（修改该文件后，在 Pi 里输入 `/reload` 即可生效）。

> [!IMPORTANT]
> 出于安全防护，`nano-sandbox` **只读取你个人主目录下的 `~/.pi/agent/nano-sandbox.json`**，绝不会读取项目仓库内部的配置文件，防止恶意开源仓库夹带私货偷走你的环境变量。

### 2. 配置示例与代填密钥用法

```json
{
  "readOnly": false,
  "protectGit": true,
  "overlay": false,
  "timeoutMs": 30000,
  "maxCpuCores": 2,
  "memoryLimitBytes": 1073741824,
  "maxProcesses": 128,
  "networkPresets": ["github", "npm"],
  "allowedHosts": ["docs.python.org"],
  "gateways": {
    "github.sandbox.local": {
      "upstream": "https://api.github.com",
      "injectHeaders": {
        "Authorization": "Bearer ${env:GITHUB_TOKEN}"
      },
      "allowedMethods": ["GET"]
    },
    "deepseek.sandbox.local": {
      "upstream": "https://api.deepseek.com",
      "injectHeaders": {
        "Authorization": "Bearer ${env:DEEPSEEK_API_KEY}"
      }
    }
  }
}
```

**怎么在沙箱里使用上面的 `gateways`？**
1. 在你宿主机的系统环境变量里设置好 `GITHUB_TOKEN` 或 `DEEPSEEK_API_KEY`（如果没设对应环境变量，该网关会自动跳过）。
2. 在沙箱里面，让代码直接请求虚拟地址 `http://github.sandbox.local/repos/owner/repo`（无需携带真实 Token）。
3. 宿主机代理收到请求后，会先检查方法（上面限制了只允许 `GET`，如果 AI 尝试发 `DELETE` 删库会直接被 `405` 拦截），然后自动贴上真 `GITHUB_TOKEN` 并加密升级为 `https://api.github.com/...` 发出——**全过程沙箱内既拿不到真密钥，也没法用密钥干越权操作**。

---

## 六、 开发者指南：在 Node.js / TypeScript 代码中直接调用

如果你自己在开发 AI Agent、代码评测器或自动化流水线，可以把 `nano-sandbox` 当作零依赖库直接调用（需 Node.js ≥ 22.19）。

### 1. 跨平台统一客户端（Windows 自动走 WSL 2，Linux 本地直连）

```ts
import { createSandboxClient } from './wsl-client.ts'

const client = await createSandboxClient({
  workspaceDir: './my-workspace',
  overlay: true,           // 开启透明描图纸（Linux bwrap >= 0.10）
  protectGit: true,
  timeoutMs: 10_000,
  memoryLimitBytes: 512 * 1024 * 1024,
})

try {
  // 1. 隔离执行外部命令（支持 onData 实时流式输出与 AbortSignal 中断）
  const res = await client.exec('sh', ['-c', 'echo "hello sandbox" > note.txt && cat note.txt'], {
    onData: (chunk) => process.stdout.write(chunk),
  })
  console.log('执行状态:', res.status, '退出码:', res.exitCode)

  // 2. 受同一套安全策略与 Overlay 隔离层约束的文件读写
  const content = (await client.readFileBuffer('note.txt')).toString('utf-8')
  console.log('读取内容:', content)

  // 3. 审查变更并决定回滚还是落盘
  console.log('待提交变更:', await client.diff())
  await client.commit() // 若不满意则调用 await client.rollback()
} finally {
  // 4. 销毁客户端并清理后台子进程与临时层
  await client.close()
}
```

### 2. 纯 Linux 本地同步/异步混合接口
若你的服务只部署在 Linux 上，也可以直接从 `./sandbox.ts` 引入 `createSandbox()` 与 `buildGatewayPreset()`，获得零跨进程开销的同步文件方法（`sandbox.readFile` / `writeFile` / `editFile` / `diff` / `rollback` / `commit`）与异步 `sandbox.exec()`。

### 3. 运行安全测试与演练
```bash
# 运行自动化红队对抗与回归测试套件（Windows 与 Linux 均可直接运行）
node --test security.test.ts

# 运行全部 11 大越狱演练实验（Linux / WSL）
node demo.ts
```

---

## 七、 使用边界与常见问题（FAQ）

> [!WARNING]
> **安全边界须知**：在 Pi 中作为扩展运行时，`nano-sandbox` 保护的是 Pi 的**内置工具**（`bash`、`read`、`write`、`edit`、`powershell`、`grep`、`find`、`ls`）以及你手动输入的 `!命令`。**你额外安装的第三方 MCP Server 或其他第三方 Pi 扩展依然直接运行在宿主机权限下**，不在本沙箱拦截范围内。

**Q1：为什么我不能把整个用户主目录（`~`）或者 `/etc` 当成工作区打开？**
为了防止误把整台电脑暴露给 AI，`nano-sandbox` 内置了敏感路径黑名单：系统目录（`/`、`/etc`、`/usr` 等）、用户主目录本身（`~`）以及 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.kube` 均禁止直接作为工作区挂载。请在具体的项目子文件夹下启动。

**Q2：开启 `/sandbox-overlay` 时提示 `Unknown option --overlay-src` 或探针未通过？**
- 原因 1：系统的 `bubblewrap` 版本低于 `0.10.0`（例如 Ubuntu 24.04 默认 `apt` 源自带 `0.9.0`）。升级到 `bubblewrap >= 0.10.0` 即可使用透明描图纸模式；普通直写保护模式（`overlay: false`）在 `0.9.0` 下完全可用。
- 原因 2：如果你本身已经在一个 Docker 容器里运行，且容器的 `/tmp` 位于 `overlayfs` 文件系统上，Linux 内核不支持在 `overlayfs` 上再套娃挂载 `overlayfs`。

**Q3：为什么在沙箱里 `ping` 不通外网，即使我已经开了 `/sandbox-net preset dev`？**
受控网络模式是通过本机安全代理转发 **HTTP / HTTPS** 流量（供 `curl`、`npm`、`pip`、`git https`、SDK 请求使用），底层网卡本身依然处于断网隔离空间，因此 `ping`（ICMP）和任意非 HTTP 原始端口直连依然会被阻断，这属于正常的安全预期。

**Q4：状态栏显示后端是 `landlock` 而不是 `bwrap`，有什么区别？**
当你的系统禁用了非特权 User Namespace（部分加固版 Linux 发行版默认限制）导致 `bwrap` 无法启动时，`nano-sandbox` 会自动降级到 Linux 内核原生 `Landlock + Seccomp`。此时依然享有工作区边界隔离与纯断网保护，但有两项限制：
1. 不支持 `/sandbox-overlay` 透明描图纸模式；
2. 可写模式下，`bash` 命令无法单独把项目内的 `.git` 子目录降为只读（只读模式 `/sandbox-ro` 下则全部锁死），且开启代理白名单时无法阻止恶意二进制绕过代理环境变量直连外网。建议优先安装并启用 `bwrap` 获得完整隔离能力。

---

## 开源协议

[MIT](./LICENSE)
