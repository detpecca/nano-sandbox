# nano-sandbox

**English** | [简体中文](https://github.com/detpecca/nano-sandbox/blob/main/README.zh-CN.md)

`nano-sandbox` is a zero-dependency, lightweight Linux/WSL 2 kernel sandbox built for **Pi Coding Agent** and **AI Agent developers**. Without running heavy Docker Desktop containers, it wraps AI coding tools in native Linux kernel isolation: **the AI can only work inside your current project folder—your personal files stay invisible, your API keys never enter the sandbox, your Git history stays locked, and runaway commands cannot freeze your machine.**

---

## 1. Key Capabilities

| Feature | What It Protects You From | Default |
| :--- | :--- | :--- |
| **Workspace Isolation** | Confines AI tools strictly to the current project directory; your Desktop, other drives, `~/.ssh`, and browser profiles remain completely invisible. | **Enabled** |
| **`.git` Read-Only Lock** | Mounts `.git` read-only (`🔒`) so the AI cannot corrupt commit history or plant malicious Git hooks. | **Enabled** |
| **Offline-First & Allowlist Proxy** | Blocks all outbound internet by default; temporarily allow ecosystems (`github` / `python` / `npm` / `dev`) or specific domains on demand. | **Offline** |
| **Secretless API Gateways** | Keeps real tokens on the host only; plaintext requests over a local Unix Socket are method-checked, injected with real headers, and upgraded to HTTPS on the host. | Opt-in |
| **OverlayFS Copy-on-Write ("Tracing Paper")** | Stages all edits and deletions in an isolated upper layer while leaving your real repository untouched; inspect `diff`, then `commit` or instant `rollback`. | `/sandbox-overlay` |
| **Resource Quotas & Seccomp-BPF** | Enforces timeouts, CPU core limits, memory caps (Cgroups v2 / `RLIMIT_DATA`), process count limits (`TasksMax`), and a 31-syscall + `clone`/`x32` Seccomp-BPF filter. | **Enabled** |
| **Native Linux + Windows WSL 2 Bridge** | Runs directly in-process on Linux/WSL; on Windows, automatically bridges to a long-lived WSL 2 daemon with zero project migration. | Auto-detected |

---

## 2. Quick Start (Pi Coding Agent)

### Prerequisites

- **All platforms**: **Node.js ≥ 22.19** and **Pi Coding Agent**.
- **Linux**: `bubblewrap` (`sudo apt install bubblewrap`) and `python3`.
  - OverlayFS Copy-on-Write mode requires `bubblewrap >= 0.10.0`.
- **Windows**: **WSL 2** (defaults to the `Ubuntu` distro) with **Node.js ≥ 22.19**, `bubblewrap`, and `python3` installed inside WSL 2.
  - To target a different WSL distro (e.g. `Ubuntu-24.04` or `Debian`), set `NANO_SANDBOX_WSL_DISTRO=<distro-name>` in your Windows environment.

### Install

```bash
pi install npm:@detpecca/nano-sandbox
```

> [!TIP]
> Want to try it for a single session without modifying your global Pi settings?
> ```bash
> pi -e npm:@detpecca/nano-sandbox
> ```

### Verify Protection Is Active

Launch `pi` inside any project folder and check the status bar at the bottom:

- `🛡 nano-sandbox [bwrap | cgroup-v2 | RW | offline .git🔒]` (`wsl→bwrap` on Windows): **Active and protecting your workspace.**
- `⚠ nano-sandbox [PAUSED - direct host]`: Manually paused via `/sandbox-off`; run `/sandbox-on` to re-enable.
- `🛑 nano-sandbox [FAILED - built-ins blocked]`: Startup probe failed. **Fail-Closed mode has blocked all built-in tools and `!` commands** rather than silently running unprotected. Run `/sandbox-status` to inspect the cause, fix the environment, and run `/sandbox-on`.

---

## 3. Common Workflows

### Workflow 1: Audit an untrusted repo in strict Read-Only mode
1. Run `/sandbox-ro` in Pi.
2. The status bar switches to `RO`—both file tools and `bash` commands are blocked from writing or deleting anything.
3. Run `/sandbox-ro` again to return to `RW`.

### Workflow 2: Install packages (`npm install` / `pip install`) safely
The sandbox starts completely offline. When a task needs package registries:
1. Allow common developer ecosystems (GitHub + PyPI + npm):
   ```text
   /sandbox-net preset dev
   ```
   *(Or narrow to a single ecosystem: `/sandbox-net preset npm`, `/sandbox-net preset python`, or `/sandbox-net preset github`.)*
2. Or allowlist specific domains on the fly:
   ```text
   /sandbox-net allow api.example.com *.cdn.example.com
   ```
3. Cut network access immediately afterward:
   ```text
   /sandbox-net off
   ```

### Workflow 3: Risk-free large refactors with OverlayFS Copy-on-Write

```mermaid
flowchart LR
    A["/sandbox-overlay (Enable CoW)"] --> B["AI edits files & runs tests freely"]
    B --> C["/sandbox-diff (Review staged changes)"]
    C -->|Looks good| D["/sandbox-commit (Apply to real workspace)"]
    C -->|Revert| E["/sandbox-rollback (Instant reset)"]
```

1. Run `/sandbox-overlay` (status bar switches to `CoW`). Your real repository stays completely untouched while all edits land in the isolated upper layer.
2. Run `/sandbox-diff` anytime to review added (`+`), modified (`~`), and deleted (`-`) files.
3. Run `/sandbox-commit` to apply changes back to your workspace, or `/sandbox-rollback` to discard everything in one click.

### Workflow 4: Local `git commit` vs. `git push`
- **Local `git add` / `git commit`**: `.git` is read-only by default (`.git🔒`). Run `/sandbox-git` to temporarily unlock (`.git🔓`), let the AI commit, then run `/sandbox-git` again to re-lock.
- **`git push` using host SSH keys / credential helpers**: The sandbox intentionally has no access to `~/.ssh`. Run `/sandbox-off`, confirm the prompt, push on the host, then run `/sandbox-on`.

---

## 4. Slash Command Reference

| Command | Description |
| :--- | :--- |
| `/sandbox-status` | Inspect active backend, Seccomp status, CPU/memory/process quotas, network allowlist, and config status |
| `/sandbox-on` | Re-enable a paused or recovered sandbox |
| `/sandbox-off` | Temporarily pause isolation after confirmation (direct host mode) |
| `/sandbox-ro` | Toggle workspace Read-Only (`RO`) ↔ Read-Write (`RW`) |
| `/sandbox-git` | Toggle `.git` read-only lock (`🔒` ↔ `🔓`) |
| `/sandbox-net` | View current network policy, or run `off`, `clear`, `preset <dev\|github\|python\|npm>`, `allow <host...>` |
| `/sandbox-overlay` | Toggle OverlayFS Copy-on-Write mode (prompts if uncommitted changes exist) |
| `/sandbox-diff` | Show staged additions, modifications, and deletions in the Overlay layer |
| `/sandbox-commit` | Confirm and apply OverlayFS staged changes to the real workspace |
| `/sandbox-rollback` | Confirm and discard all staged OverlayFS changes |
| `/sandbox-init-config` | Generate a starter global config file at `~/.pi/agent/nano-sandbox.json` |

---

## 5. Advanced Configuration & Secretless API Gateways

To customize default quotas, network presets, or expose authenticated HTTPS APIs without leaking credentials into the sandbox, generate the global config file:

```text
/sandbox-init-config
```

Edit `~/.pi/agent/nano-sandbox.json` and run `/reload` in Pi.

> [!IMPORTANT]
> **Global-only trust model**: `nano-sandbox` **only** reads `~/.pi/agent/nano-sandbox.json` in your home directory. It **never** loads project-level config files from repositories, preventing untrusted repos from exfiltrating host environment variables or disabling isolation.

### Example Configuration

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

**How `gateways` keep secrets out of the sandbox:**
1. Set `GITHUB_TOKEN` or `DEEPSEEK_API_KEY` in your **host** environment (gateways whose env var is unset are skipped automatically).
2. Inside the sandbox, send requests to the local virtual host `http://github.sandbox.local/repos/owner/repo` with no real token.
3. The host proxy enforces `allowedMethods` (e.g. `DELETE` is rejected with `405`), injects the real header from host memory, resolves DNS safely against SSRF/DNS rebinding, and upgrades the request to standard `https://` TLS.

---

## 6. Programmatic Usage (Node.js / TypeScript)

Requires **Node.js ≥ 22.19** (native TypeScript execution, zero runtime dependencies).

### Unified Cross-Platform Client (Windows → WSL 2 / Linux Direct)

```ts
import { createSandboxClient } from './wsl-client.ts'

const client = await createSandboxClient({
  workspaceDir: './my-workspace',
  overlay: true, // Requires Linux bwrap >= 0.10.0
  protectGit: true,
  timeoutMs: 10_000,
  memoryLimitBytes: 512 * 1024 * 1024,
})

try {
  // 1. Run commands with real-time streaming and AbortSignal support
  const res = await client.exec('sh', ['-c', 'echo "hello sandbox" > note.txt && cat note.txt'], {
    onData: (chunk) => process.stdout.write(chunk),
  })
  console.log('Status:', res.status, 'Exit code:', res.exitCode)

  // 2. Read/write files under the exact same policy & OverlayFS layer
  const content = (await client.readFileBuffer('note.txt')).toString('utf-8')
  console.log('Content:', content)

  // 3. Inspect staged changes, then commit or rollback
  console.log('Diff:', await client.diff())
  await client.commit() // or await client.rollback()
} finally {
  await client.close()
}
```

For Linux-only deployments, you can also import `createSandbox()` and `buildGatewayPreset()` directly from `./sandbox.ts`.

### Run Security & Adversarial Test Suite

```bash
# Run automated red-team & regression tests (Windows and Linux)
node --test security.test.ts

# Run all 11 interactive breakout experiments (Linux / WSL)
node demo.ts
```

---

## 7. Security Boundaries & FAQ

> [!WARNING]
> **Tool-level vs. full-process isolation**: As a Pi extension, `nano-sandbox` confines Pi's **built-in tools** (`bash`, `read`, `write`, `edit`, `powershell`, `grep`, `find`, `ls`) and user `!` commands. **Third-party MCP servers and other third-party Pi extensions continue to run with host permissions** outside this sandbox. If you need full-process isolation for the entire Pi runtime, run Pi inside a Docker container or VM.

**Q1: Why can't I open my home directory (`~`) or `/etc` as a workspace?**
To prevent accidental full-machine exposure, `nano-sandbox` blocks mounting system roots (`/`, `/etc`, `/usr`, etc.), `$HOME` itself, and sensitive directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`). Start Pi inside a dedicated project subfolder.

**Q2: `/sandbox-overlay` fails with `Unknown option --overlay-src` or probe failure?**
- `bubblewrap` must be **≥ 0.10.0** for `--overlay-src` (Ubuntu 24.04 ships `0.9.0` by default; direct RW mode works fine on `0.9.0`).
- Inside a Docker container whose `/tmp` is already on `overlayfs`, the Linux kernel disallows nesting an `overlayfs` upperdir on top of `overlayfs`.

**Q3: Why does `ping` fail even after `/sandbox-net preset dev`?**
The controlled proxy forwards **HTTP / HTTPS** traffic over a Unix Domain Socket while keeping the sandbox network namespace completely isolated (`--unshare-net`). Raw ICMP (`ping`) and arbitrary non-HTTP TCP/UDP connections remain blocked by design.

**Q4: What is the difference when the status bar shows `landlock` instead of `bwrap`?**
When unprivileged User Namespaces are disabled on the host, `nano-sandbox` falls back to Linux **Landlock + Seccomp-BPF** (including Landlock ABI v6 `scoped` signal/abstract-UDS isolation and `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK` filtering when offline). However, `landlock` does not support OverlayFS, cannot independently lock `.git` read-only for `bash` inside a writable workspace (`readOnly: true` locks everything), and cannot block a malicious binary from bypassing `HTTP_PROXY` when network proxy mode is active. Installing `bubblewrap` is strongly recommended for full isolation.

---

## License

[MIT](./LICENSE)
