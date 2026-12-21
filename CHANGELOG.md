# Changelog

All notable changes to `nano-sandbox` will be documented in this file.

## [1.3.2] - 2026-04-20

### Security
- **禁止加载不可信项目仓库配置**：`config.ts` 仅读取用户全局 `~/.pi/agent/nano-sandbox.json`，彻底移除 `<project>/.pi/nano-sandbox.json` 自动加载，杜绝恶意仓库通过伪造 `gateways` + `${env:VAR}` 窃取宿主机凭据或关闭 `seccomp`/`protectGit`。
- **修复 `/sandbox-on` 失败时的 Fail-Open 漏洞**：`pi-extension.ts` 升级为严格 3 态状态机（`active` / `paused` / `failed`）；当启动或 `/sandbox-on` 恢复失败时进入 `failed` 状态（红灯 `🛑 nano-sandbox [FAILED - tools blocked]`），硬阻断所有内置工具与 `!命令`，绝不静默回退到宿主机裸奔。

## [1.3.1] - 2026-04-20

### Changed
- 将查看沙箱状态的斜杠命令由 `/sandbox` 重命名为更具体的 `/sandbox-status`，与其他 `/sandbox-*` 命令保持一致。

## [1.3.0] - 2026-04-20

### Added
- **沙箱一键暂停/恢复开关 (`/sandbox-off` / `/sandbox-on`)**：弹窗确认后可临时切回宿主机直跑（方便需要 `git push` 等宿主机操作时使用），底部状态栏同步亮起 `⚠ nano-sandbox [PAUSED - direct host]`，随时 `/sandbox-on` 一键穿回盔甲。
- **动态网络白名单命令 (`/sandbox-net`)**：内置 `dev` / `github` / `python` / `npm` 常用白名单预设，支持 `/sandbox-net preset dev`、`/sandbox-net allow <hosts...>`、`/sandbox-net off` 实时开合网络小窗。
- **`.git` 只读保护热开关 (`/sandbox-git`)**：一键在 `.git🔒` 与 `.git🔓` 间切换。
- **宿主机配置文件支持 (`config.ts` + `/sandbox-init-config`)**：自动加载 `~/.pi/agent/nano-sandbox.json` 与 `<project>/.pi/nano-sandbox.json`，支持 `${env:VAR_NAME}` 动态引用宿主机环境变量（真密钥不落盘、不进沙箱）。
- **外部 Node 运行时自动只读挂载**：当宿主机 Node 安装在 `/usr` 外（如 `~/.local/node`、`nvm`）时，自动只读挂载到 `/opt/node` 并加入沙箱 `PATH`，不暴露 `$HOME` 其他目录。

## [1.2.0] - 2026-04-20

### Added
- **Pi Package 打包规范**：新增 `package.json`（`pi.extensions` + `pi-package` 关键词）与 `CHANGELOG.md`，支持通过 `pi install git:github.com/detpecca/nano-sandbox` 一键安装与自动更新展示。
- **Pi Coding Agent 两栖扩展 (`pi-extension.ts`)**：接管 Pi 内置 `bash`、`read`、`write`、`edit` 与 `!命令`，保留原生 TUI 语法高亮与彩色 Diff。
- **Windows ⇄ WSL 2 长驻 JSON-RPC 桥 (`rpc-server.ts` + `wsl-client.ts`)**：Windows 宿主机 Pi 自动通过长驻 WSL 2 守护进程驱动 Linux 内核沙箱，支持实时流式输出 `onData` 与按 `Esc` 跨虚拟机秒杀进程组。
- **Pi 斜杠命令控制面板**：内置 `/sandbox`、`/sandbox-ro`、`/sandbox-overlay`、`/sandbox-diff`、`/sandbox-rollback`、`/sandbox-commit`（带未提交 Overlay 改动防呆确认）。

## [1.1.0] - 2026-04-20

### Added
- **HTTPS 协议升级网关 (`network.gateways`)**：支持沙箱通过本机 Unix Socket 向虚拟域名发明文 HTTP，宿主机代理注入真 Token 后升级标准 HTTPS TLS 发往公网，支持 `allowedMethods` 方法级审查与 `buildGatewayPreset()` 主流服务按需预设。

## [1.0.0] - 2026-04-20

### Added
- **零依赖 Seccomp-BPF 系统调用黑名单 (`seccomp.ts`)**：纯 TypeScript 编译 Linux x86_64 cBPF 字节码，默认封禁 24 个高危调用并覆盖 `bwrap --seccomp` 与 `Landlock`；在 Landlock 断网模式下按参数封禁 `AF_INET`/`AF_INET6`。

## [0.9.0] - 2026-04-20

### Added
- **无特权 OverlayFS 写时复制工作区 (`overlay.ts`)**：支持 `diff()`、`rollback()` 一键还原、`commit()` 落盘与 `dispose()`，与进程内文件工具共享同一差异层且严格 Fail-Closed。
