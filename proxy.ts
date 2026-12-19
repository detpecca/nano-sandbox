import { lookup } from 'node:dns/promises'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect as netConnect, isIP } from 'node:net'
import type { Socket } from 'node:net'
import { join } from 'node:path'

export interface GatewayRoute {
  /** 真实上游根地址（通常为 https://，如 'https://api.deepseek.com'） */
  upstream: string
  /** 宿主机在协议升级转发时动态注入的真实请求头（如 Authorization），永不进入沙箱 */
  injectHeaders?: Readonly<Record<string, string>>
  /** 可选 HTTP 方法白名单（如 ['GET', 'HEAD']），阻止沙箱通过网关发起写/删操作 */
  allowedMethods?: readonly string[]
  /** 仅用于本地自签证书测试跳过上游 TLS 证书校验（默认 false，生产环境请保持 false） */
  insecureSkipVerify?: boolean
}

export interface NetworkProxyConfig {
  /** 允许直接通过正向代理访问的域名白名单（支持精确匹配或 '*.domain' 通配） */
  allowedHosts?: readonly string[]
  /** 普通 HTTP 正向代理的按域名头注入表（仅适用于明文 http:// 目标） */
  injectHeaders?: Readonly<Record<string, Readonly<Record<string, string>>>>
  /**
   * 本地协议升级网关路由表（推荐用于真实 HTTPS API 的零凭据 Token 注入）：
   * 沙箱向 http://<虚拟域名>/... 发明文请求（仅走本机 Unix Socket），
   * 宿主机查表验证方法并注入真 Token 后，升级为标准 HTTPS TLS 请求发往真实公网上游。
   */
  gateways?: Readonly<Record<string, GatewayRoute>>
  /** 仅用于本地离线测试放行宿主机回环地址（默认 false，严格防 SSRF） */
  allowLoopback?: boolean
}

export interface RunningProxy {
  readonly socketPath: string
  close(): Promise<void>
}

/**
 * 常见主流服务预设（默认均不自动启用！调用方按需选用并显式传入自己的凭据，遵守最小权限原则）
 */
export const GATEWAY_PRESETS = {
  deepseek: {
    localHost: 'deepseek.sandbox.local',
    upstream: 'https://api.deepseek.com',
    authHeader: (token: string) => ({ Authorization: `Bearer ${token}` }),
  },
  openai: {
    localHost: 'openai.sandbox.local',
    upstream: 'https://api.openai.com',
    authHeader: (token: string) => ({ Authorization: `Bearer ${token}` }),
  },
  anthropic: {
    localHost: 'anthropic.sandbox.local',
    upstream: 'https://api.anthropic.com',
    authHeader: (token: string) => ({ 'x-api-key': token }),
  },
  github: {
    localHost: 'github.sandbox.local',
    upstream: 'https://api.github.com',
    authHeader: (token: string) => ({ Authorization: `Bearer ${token}` }),
  },
} as const

export type GatewayPresetName = keyof typeof GATEWAY_PRESETS

/** 按需生成单条主流服务的网关路由配置，方便直接展开进 network.gateways */
export function buildGatewayPreset(
  name: GatewayPresetName,
  token: string,
  options?: { allowedMethods?: readonly string[] },
): Record<string, GatewayRoute> {
  const preset = GATEWAY_PRESETS[name]
  return {
    [preset.localHost]: {
      upstream: preset.upstream,
      injectHeaders: preset.authHeader(token),
      allowedMethods: options?.allowedMethods,
    },
  }
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/^\[|\]$/g, '')
}

function hostMatchesPattern(hostname: string, pattern: string): boolean {
  const h = normalizeHost(hostname)
  const p = normalizeHost(pattern)
  if (p.startsWith('*.')) {
    const suffix = p.slice(1) // '.example.com'
    return h.endsWith(suffix) && h.length > suffix.length
  }
  return h === p
}

function isHostAllowed(hostname: string, allowedHosts: readonly string[]): boolean {
  return allowedHosts.some((pattern) => hostMatchesPattern(hostname, pattern))
}

function findInjectedHeaders(
  hostname: string,
  injectMap?: Readonly<Record<string, Readonly<Record<string, string>>>>,
): Record<string, string> {
  if (!injectMap) return {}
  const merged: Record<string, string> = {}
  for (const [pattern, headers] of Object.entries(injectMap)) {
    if (hostMatchesPattern(hostname, pattern)) {
      Object.assign(merged, headers)
    }
  }
  return merged
}

/** 拦截私网 / 回环 / 云元数据 IP（防 SSRF） */
function isBlockedIp(ip: string, allowLoopback: boolean): boolean {
  const normalized = ip.toLowerCase().replace(/^::ffff:/, '')

  if (normalized === '::1') {
    return !allowLoopback
  }
  if (
    normalized.startsWith('fe80:') ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    normalized === '::'
  ) {
    return true
  }

  const parts = normalized.split('.').map(Number)
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false
  }

  const [a, b] = parts
  if (a === 127) return !allowLoopback // 127.0.0.0/8 回环
  if (a === 0) return true             // 0.0.0.0/8
  if (a === 10) return true            // 10.0.0.0/8 内网
  if (a === 169 && b === 254) return true // 169.254.0.0/16 云元数据服务 (AWS/GCP/Azure)
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 内网
  if (a === 192 && b === 168) return true          // 192.168.0.0/16 内网
  if (a === 100 && b >= 64 && b <= 127) return true // CGNAT 内网
  return false
}

/** 由宿主机解析 DNS 并校验真实 IP（防 SSRF & DNS Rebinding） */
async function resolveSafeUpstreamIp(
  hostname: string,
  allowLoopback: boolean,
): Promise<{ ok: true; ip: string } | { ok: false; reason: string }> {
  const host = normalizeHost(hostname)
  if (!host) {
    return { ok: false, reason: '缺少目标主机名' }
  }

  if (isIP(host)) {
    if (isBlockedIp(host, allowLoopback)) {
      return { ok: false, reason: `Blocked by nano-sandbox proxy (SSRF): forbidden IP ${host}` }
    }
    return { ok: true, ip: host }
  }

  try {
    const records = await lookup(host, { all: true })
    if (records.length === 0) {
      return { ok: false, reason: `DNS 解析无结果: ${host}` }
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address, allowLoopback)) {
        return {
          ok: false,
          reason: `Blocked by nano-sandbox proxy (SSRF): "${host}" resolved to forbidden IP ${rec.address}`,
        }
      }
    }
    return { ok: true, ip: records[0].address }
  } catch (err) {
    return { ok: false, reason: `DNS 解析失败 (${host}): ${(err as Error).message}` }
  }
}

/** 正向代理校验：先审域名白名单，再做防 SSRF IP 解析 */
async function validateForwardTarget(
  hostname: string,
  config: NetworkProxyConfig,
): Promise<{ ok: true; ip: string } | { ok: false; reason: string }> {
  const host = normalizeHost(hostname)
  const allowedHosts = config.allowedHosts ?? []
  if (!isHostAllowed(host, allowedHosts)) {
    return {
      ok: false,
      reason: `Blocked by nano-sandbox proxy: host "${host}" is not in allowedHosts`,
    }
  }
  return resolveSafeUpstreamIp(host, config.allowLoopback ?? false)
}

function joinUpstreamPath(basePath: string, reqPath: string, reqSearch: string): string {
  const cleanBase = basePath.endsWith('/') ? basePath.slice(0, -1) : basePath
  const cleanReq = reqPath.startsWith('/') ? reqPath : `/${reqPath}`
  return `${cleanBase}${cleanReq}${reqSearch}`
}

/**
 * 启动宿主机审查与 Token 注入代理，监听在临时 Unix Domain Socket 上。
 * 同时支持：
 * 1) 本地协议升级网关 (gateways)：沙箱发明文 http://*.sandbox.local -> 宿主机注入真 Token 升级 https:// 发公网
 * 2) 正向 HTTP 代理 (allowedHosts + injectHeaders)
 * 3) 正向 HTTPS CONNECT 隧道 (allowedHosts + 防 SSRF)
 */
export function startSandboxProxy(config: NetworkProxyConfig): Promise<RunningProxy> {
  const sockDir = mkdtempSync('/tmp/nano-proxy-')
  const socketPath = join(sockDir, 'proxy.sock')

  const normalizedGateways = new Map<string, GatewayRoute>()
  if (config.gateways) {
    for (const [virtualHost, route] of Object.entries(config.gateways)) {
      normalizedGateways.set(normalizeHost(virtualHost), route)
    }
  }

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const targetUrl = new URL(req.url ?? '')
      if (targetUrl.protocol !== 'http:') {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('Only http:// proxy requests or HTTPS CONNECT tunnels are supported')
        return
      }

      const reqHost = normalizeHost(targetUrl.hostname)
      const gatewayRoute = normalizedGateways.get(reqHost)

      // 分支 A：命中本地协议升级网关（明文入、注入真 Token、HTTPS TLS 出）
      if (gatewayRoute) {
        const method = (req.method ?? 'GET').toUpperCase()
        if (
          gatewayRoute.allowedMethods &&
          gatewayRoute.allowedMethods.length > 0 &&
          !gatewayRoute.allowedMethods.map((m) => m.toUpperCase()).includes(method)
        ) {
          res.writeHead(405, { 'content-type': 'text/plain; charset=utf-8' })
          res.end(
            `Blocked by nano-sandbox gateway: method ${method} is not allowed for "${reqHost}" (allowed: ${gatewayRoute.allowedMethods.join(', ')})`,
          )
          return
        }

        const upstreamUrl = new URL(gatewayRoute.upstream)
        const ipCheck = await resolveSafeUpstreamIp(
          upstreamUrl.hostname,
          config.allowLoopback ?? false,
        )
        if (!ipCheck.ok) {
          res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' })
          res.end(ipCheck.reason)
          return
        }

        const forwardHeaders: Record<string, string | string[] | undefined> = { ...req.headers }
        delete forwardHeaders['proxy-connection']
        delete forwardHeaders['proxy-authorization']
        // 移除沙箱里可能携带的假占位符鉴权头，再注入宿主机真凭据
        forwardHeaders.host = upstreamUrl.host
        if (gatewayRoute.injectHeaders) {
          for (const [k, v] of Object.entries(gatewayRoute.injectHeaders)) {
            forwardHeaders[k.toLowerCase()] = v
          }
        }

        const path = joinUpstreamPath(upstreamUrl.pathname, targetUrl.pathname, targetUrl.search)
        const isHttps = upstreamUrl.protocol === 'https:'
        const port = upstreamUrl.port ? Number(upstreamUrl.port) : (isHttps ? 443 : 80)

        const upstreamReq = isHttps
          ? httpsRequest(
              {
                host: ipCheck.ip,
                port,
                method,
                path,
                headers: forwardHeaders,
                // 关键：使用校验后的 IP 直连防 DNS Rebinding；若上游是域名则透传作为 TLS SNI（RFC 6066 禁止给 IP 设 SNI）
                servername: isIP(upstreamUrl.hostname) ? undefined : upstreamUrl.hostname,
                rejectUnauthorized: !gatewayRoute.insecureSkipVerify,
              },
              (upstreamRes) => {
                res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers)
                upstreamRes.pipe(res)
              },
            )
          : httpRequest(
              {
                host: ipCheck.ip,
                port,
                method,
                path,
                headers: forwardHeaders,
              },
              (upstreamRes) => {
                res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers)
                upstreamRes.pipe(res)
              },
            )

        upstreamReq.on('error', (err) => {
          if (!res.headersSent) {
            res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
          }
          res.end(`Upstream gateway error: ${err.message}`)
        })

        req.pipe(upstreamReq)
        return
      }

      // 分支 B：普通 HTTP 正向代理（审查 allowedHosts + 防 SSRF）
      const check = await validateForwardTarget(targetUrl.hostname, config)
      if (!check.ok) {
        res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' })
        res.end(check.reason)
        return
      }

      const forwardHeaders: Record<string, string | string[] | undefined> = { ...req.headers }
      delete forwardHeaders['proxy-connection']
      delete forwardHeaders['proxy-authorization']
      forwardHeaders.host = targetUrl.host

      const injected = findInjectedHeaders(targetUrl.hostname, config.injectHeaders)
      for (const [k, v] of Object.entries(injected)) {
        forwardHeaders[k.toLowerCase()] = v
      }

      const upstreamReq = httpRequest(
        {
          host: check.ip,
          port: targetUrl.port ? Number(targetUrl.port) : 80,
          method: req.method,
          path: `${targetUrl.pathname}${targetUrl.search}`,
          headers: forwardHeaders,
        },
        (upstreamRes) => {
          res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers)
          upstreamRes.pipe(res)
        },
      )

      upstreamReq.on('error', (err) => {
        if (!res.headersSent) {
          res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
        }
        res.end(`Upstream proxy error: ${err.message}`)
      })

      req.pipe(upstreamReq)
    } catch (err) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' })
      res.end(`Bad proxy request: ${(err as Error).message}`)
    }
  })

  // 分支 C：HTTPS CONNECT 隧道（仅审查目标域名与解析后的 IP，不解密 TLS 内容）
  server.on('connect', async (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    const rawTarget = req.url ?? ''
    const lastColon = rawTarget.lastIndexOf(':')
    const hostname = lastColon > 0 ? rawTarget.slice(0, lastColon) : rawTarget
    const port = lastColon > 0 ? Number(rawTarget.slice(lastColon + 1)) : 443

    const check = await validateForwardTarget(hostname, config)
    if (!check.ok) {
      clientSocket.write(
        `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${check.reason}\n`,
      )
      clientSocket.destroy()
      return
    }

    const upstreamSocket = netConnect(port, check.ip, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstreamSocket.write(head)
      upstreamSocket.pipe(clientSocket)
      clientSocket.pipe(upstreamSocket)
    })

    upstreamSocket.on('error', () => clientSocket.destroy())
    clientSocket.on('error', () => upstreamSocket.destroy())
  })

  return new Promise((resolvePromise, rejectPromise) => {
    server.once('error', (err) => {
      rmSync(sockDir, { recursive: true, force: true })
      rejectPromise(err)
    })

    server.listen(socketPath, () => {
      resolvePromise({
        socketPath,
        close: () =>
          new Promise<void>((done) => {
            server.close(() => {
              rmSync(sockDir, { recursive: true, force: true })
              done()
            })
            server.closeAllConnections?.()
          }),
      })
    })
  })
}
