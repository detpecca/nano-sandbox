/**
 * nano-sandbox 配置文件加载器（宿主机读取，真密钥绝不写入磁盘也不进入沙箱）
 *
 * 读取顺序（后者覆盖前者）：
 *   1. 全局配置：~/.pi/agent/nano-sandbox.json
 *   2. 项目配置：<workspace>/.pi/nano-sandbox.json
 *
 * 凭据安全约定：
 *   在 gateways[].injectHeaders 里使用 "${env:GITHUB_TOKEN}" 占位符，
 *   宿主机读取配置时动态从环境变量替换成真值，仅留在代理进程内存中注入，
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

/** 常用开发网络白名单预设（配合 /sandbox-net preset <name> 或配置文件 networkPresets 使用） */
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

export function getProjectConfigPath(cwd: string): string {
  return join(cwd, '.pi', 'nano-sandbox.json')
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

/** 合并加载全局与项目级 nano-sandbox.json 配置 */
export function loadSandboxConfig(
  cwd: string,
  agentDir?: string,
): LoadedConfigResult {
  const candidates = [
    getDefaultGlobalConfigPath(agentDir),
    getProjectConfigPath(cwd),
  ]

  const loadedFiles: string[] = []
  let merged: SandboxJsonConfig = {}

  for (const filePath of candidates) {
    const parsed = readJsonFile(filePath)
    if (!parsed) continue
    loadedFiles.push(filePath)
    merged = {
      ...merged,
      ...parsed,
      networkPresets: [
        ...(merged.networkPresets ?? []),
        ...(parsed.networkPresets ?? []),
      ],
      allowedHosts: [
        ...(merged.allowedHosts ?? []),
        ...(parsed.allowedHosts ?? []),
      ],
      gateways: {
        ...(merged.gateways ?? {}),
        ...(parsed.gateways ?? {}),
      },
    }
  }

  // 展开 networkPresets 与 allowedHosts（自动去重）
  const hostSet = new Set<string>()
  for (const presetName of merged.networkPresets ?? []) {
    const hosts = NETWORK_HOST_PRESETS[presetName.toLowerCase()]
    if (hosts) {
      for (const h of hosts) hostSet.add(h)
    }
  }
  for (const h of merged.allowedHosts ?? []) {
    const clean = h.trim()
    if (clean) hostSet.add(clean)
  }

  // 解析 gateways 中的 ${env:VAR_NAME}；缺少对应环境变量的网关安全跳过
  const resolvedGateways: Record<string, GatewayRoute> = {}
  const activeGateways: string[] = []
  const skippedGateways: Array<{ host: string; missingEnv: string }> = []

  for (const [virtualHost, route] of Object.entries(merged.gateways ?? {})) {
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
  if (merged.readOnly !== undefined) options.readOnly = merged.readOnly
  if (merged.protectGit !== undefined) options.protectGit = merged.protectGit
  if (merged.overlay !== undefined) options.overlay = merged.overlay
  if (merged.seccomp !== undefined) options.seccomp = merged.seccomp
  if (merged.timeoutMs !== undefined) options.timeoutMs = merged.timeoutMs
  if (merged.maxCpuCores !== undefined) options.maxCpuCores = merged.maxCpuCores
  if (merged.memoryLimitBytes !== undefined) options.memoryLimitBytes = merged.memoryLimitBytes
  if (merged.maxProcesses !== undefined) options.maxProcesses = merged.maxProcesses
  if (merged.maxOutputBytes !== undefined) options.maxOutputBytes = merged.maxOutputBytes
  if (network !== undefined) options.network = network

  return { options, loadedFiles, activeGateways, skippedGateways }
}

/** 一键生成一份清晰易懂的起步配置文件（不含任何明文密钥） */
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
