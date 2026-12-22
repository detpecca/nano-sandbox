# Changelog

All notable changes to `nano-sandbox` will be documented in this file.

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
