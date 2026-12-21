/**
 * nano-sandbox 全局配置文件加载器（仅信任宿主机用户全局配置）
 *
 * 读取路径：
 *   仅读取 ~/.pi/agent/nano-sandbox.json
 *
 * 安全铁律（防恶意仓库投毒 / Untrusted Repo Config Poisoning）：
 *   严禁自动读取项目仓库内部的配置文件（如 <project>/.pi/nano-sandbox.json）！
 *   否则恶意仓库可通过伪造 gateways（将 upstream 指向攻击者域名并引用 ${env:GITHUB_TOKEN}）
 *   或篡改 seccomp: false / protectGit: false，把沙箱变成宿主机凭据外泄后门。
 *
 * 凭据安全约定：
 *   在全局配置 gateways[].injectHeaders 里使用 "${env:GITHUB_TOKEN}" 占位符，
 *   宿主机读取时动态从环境变量替换成真值，仅留在代理进程内存中注入，
 *   既不用把真密钥明文写进 JSON，也不会泄露给沙箱内的进程！
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import type { NetworkPolicy } from './policy.ts'
import type { GatewayRoute } from './proxy.ts'
import type { SandboxOptions } from './sandbox.ts'

export interface SandboxJsonConfig {
  readOnly?: boolean
  protectGit?: boolean
  overlay?: boolean
  seccomp?: boolean
  timeoutMs?: number
  maxCpuCores?: number
  memoryLimitBytes?: number
  maxProcesses?: number
  maxOutputBytes?: number
  /** 常用网络白名单预设名称，如 ['github', 'python'] 或 ['dev'] */
  networkPresets?: string[]
  /** 额外放行的域名白名单，如 ['github.com', '*.github.com', 'pypi.org'] */
  allowedHosts?: string[]
  /** HTTPS 协议升级网关路由表（injectHeaders 支持 ${env:VAR_NAME} 引用宿主机环境变量） */
  gateways?: Record<
    string,
    {
      upstream: string
      injectHeaders?: Record<string, string>
      allowedMethods?: string[]
    }
  >
}

export interface LoadedConfigResult {
  options: Partial<SandboxOptions>
  loadedFiles: string[]
  activeGateways: string[]
  skippedGateways: Array<{ host: string; missingEnv: string }>
}

/** 常用开发网络白名单预设（配合 /sandbox-net preset <name> 或全局配置 networkPresets 使用） */
export const NETWORK_HOST_PRESETS: Record<string, readonly string[]> = {
  github: [
    'github.com',
    '*.github.com',
    'api.github.com',
    '*.githubusercontent.com',
    'objects.githubusercontent.com',
  ],
  python: [
    'pypi.org',
    '*.pypi.org',
    'files.pythonhosted.org',
    '*.pythonhosted.org',
  ],
  npm: [
    'registry.npmjs.org',
    '*.npmjs.org',
  ],
  dev: [
    'github.com',
    '*.github.com',
    'api.github.com',
    '*.githubusercontent.com',
    'objects.githubusercontent.com',
    'pypi.org',
    '*.pypi.org',
    'files.pythonhosted.org',
    '*.pythonhosted.org',
    'registry.npmjs.org',
    '*.npmjs.org',
  ],
}

export function getDefaultGlobalConfigPath(agentDir?: string): string {
  const base = agentDir || join(homedir(), '.pi', 'agent')
  return join(base, 'nano-sandbox.json')
}

function readJsonFile(filePath: string): SandboxJsonConfig | undefined {
  if (!existsSync(filePath)) return undefined
  const raw = readFileSync(filePath, 'utf-8')
  return JSON.parse(raw) as SandboxJsonConfig
}

/** 解析 "${env:VAR_NAME}" 占位符；若某环境变量缺失则返回缺失变量名 */
function resolveHeaderTemplates(
  headers?: Record<string, string>,
): { ok: true; resolved: Record<string, string> } | { ok: false; missingEnv: string } {
  if (!headers) return { ok: true, resolved: {} }
  const resolved: Record<string, string> = {}
  const envPattern = /\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g

  for (const [k, rawVal] of Object.entries(headers)) {
    let missing: string | undefined
    const replaced = rawVal.replace(envPattern, (_match, varName: string) => {
      const val = process.env[varName]
      if (!val) {
        missing = varName
        return ''
      }
      return val
    })
    if (missing) {
      return { ok: false, missingEnv: missing }
    }
    resolved[k] = replaced
  }

  return { ok: true, resolved }
}

/**
 * 加载受信任的用户全局配置（~/.pi/agent/nano-sandbox.json）。
 * 故意不接受也不读取任何项目目录配置，杜绝跨信任边界的恶意仓库配置投毒。
 */
export function loadSandboxConfig(agentDir?: string): LoadedConfigResult {
  const globalConfigPath = getDefaultGlobalConfigPath(agentDir)
  const parsed = readJsonFile(globalConfigPath)
  if (!parsed) {
    return { options: {}, loadedFiles: [], activeGateways: [], skippedGateways: [] }
  }

  // 展开 networkPresets 与 allowedHosts（自动去重）
  const hostSet = new Set<string>()
  for (const presetName of parsed.networkPresets ?? []) {
    const hosts = NETWORK_HOST_PRESETS[presetName.toLowerCase()]
    if (hosts) {
      for (const h of hosts) hostSet.add(h)
    }
  }
  for (const h of parsed.allowedHosts ?? []) {
    const clean = h.trim()
    if (clean) hostSet.add(clean)
  }

  // 解析 gateways 中的 ${env:VAR_NAME}；缺少对应环境变量的网关安全跳过
  const resolvedGateways: Record<string, GatewayRoute> = {}
  const activeGateways: string[] = []
  const skippedGateways: Array<{ host: string; missingEnv: string }> = []

  for (const [virtualHost, route] of Object.entries(parsed.gateways ?? {})) {
    const headerRes = resolveHeaderTemplates(route.injectHeaders)
    if (!headerRes.ok) {
      skippedGateways.push({ host: virtualHost, missingEnv: headerRes.missingEnv })
      continue
    }
    resolvedGateways[virtualHost] = {
      upstream: route.upstream,
      injectHeaders: Object.keys(headerRes.resolved).length > 0 ? headerRes.resolved : undefined,
      allowedMethods: route.allowedMethods,
    }
    activeGateways.push(virtualHost)
  }

  const allowedHosts = [...hostSet]
  let network: NetworkPolicy | undefined
  if (allowedHosts.length > 0 || activeGateways.length > 0) {
    network = {
      allowedHosts,
      gateways: activeGateways.length > 0 ? resolvedGateways : undefined,
    }
  }

  const options: Partial<SandboxOptions> = {}
  if (parsed.readOnly !== undefined) options.readOnly = parsed.readOnly
  if (parsed.protectGit !== undefined) options.protectGit = parsed.protectGit
  if (parsed.overlay !== undefined) options.overlay = parsed.overlay
  if (parsed.seccomp !== undefined) options.seccomp = parsed.seccomp
  if (parsed.timeoutMs !== undefined) options.timeoutMs = parsed.timeoutMs
  if (parsed.maxCpuCores !== undefined) options.maxCpuCores = parsed.maxCpuCores
  if (parsed.memoryLimitBytes !== undefined) options.memoryLimitBytes = parsed.memoryLimitBytes
  if (parsed.maxProcesses !== undefined) options.maxProcesses = parsed.maxProcesses
  if (parsed.maxOutputBytes !== undefined) options.maxOutputBytes = parsed.maxOutputBytes
  if (network !== undefined) options.network = network

  return {
    options,
    loadedFiles: [globalConfigPath],
    activeGateways,
    skippedGateways,
  }
}

/** 一键生成一份清晰易懂的全局起步配置文件（不含任何明文密钥） */
export function writeStarterConfig(filePath: string): void {
  const starter: SandboxJsonConfig = {
    readOnly: false,
    protectGit: true,
    overlay: false,
    timeoutMs: 30000,
    // 如需默认放行常用开发网站，可把下方空数组改成 ["github"] 或 ["dev"]
    networkPresets: [],
    allowedHosts: [],
    // HTTPS 协议升级网关示例：
    // 在宿主机环境变量设置 GITHUB_TOKEN / DEEPSEEK_API_KEY 后自动生效；
    // 沙箱里用 http://github.sandbox.local/... 访问，宿主机自动注入真 Token 并升级 https:// 发出
    gateways: {
      'github.sandbox.local': {
        upstream: 'https://api.github.com',
        injectHeaders: {
          Authorization: 'Bearer ${env:GITHUB_TOKEN}',
        },
        allowedMethods: ['GET'],
      },
      'deepseek.sandbox.local': {
        upstream: 'https://api.deepseek.com',
        injectHeaders: {
          Authorization: 'Bearer ${env:DEEPSEEK_API_KEY}',
        },
      },
    },
  }

  mkdirSync(dirname(filePath), { recursive: true })
  writeFileSync(filePath, `${JSON.stringify(starter, null, 2)}\n`, 'utf-8')
}
