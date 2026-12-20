# Changelog

All notable changes to `nano-sandbox` will be documented in this file.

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
