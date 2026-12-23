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

function isBlockedIpv4Octets(
  a: number,
  b: number,
  c: number,
  d: number,
  allowLoopback: boolean,
): boolean {
  if ([a, b, c, d].some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true // Fail-Closed
  }
  if (a === 127) return !allowLoopback               // 127.0.0.0/8 回环
  if (a === 0) return true                           // 0.0.0.0/8
  if (a === 10) return true                          // 10.0.0.0/8 内网
  if (a === 169 && b === 254) return true            // 169.254.0.0/16 云元数据 (AWS/GCP/Azure)
  if (a === 172 && b >= 16 && b <= 31) return true   // 172.16.0.0/12 内网
  if (a === 192 && b === 168) return true            // 192.168.0.0/16 内网
  if (a === 100 && b >= 64 && b <= 127) return true  // 100.64.0.0/10 CGNAT 内网
  if (a >= 224) return true                          // 组播与保留段 (224.0.0.0/4+)
  return false
}

/** 将任意合法 IPv6 字符串（含压缩 ::、全展开 0:0:...、内嵌十进制 IPv4）解析为 8 组 16 位整数 */
function parseIpv6ToGroups(rawIp: string): number[] | null {
  const ip = rawIp.split('%')[0].toLowerCase()
  const halves = ip.split('::')
  if (halves.length > 2) return null

  const parsePart = (part: string): number[] | null => {
    if (!part) return []
    const out: number[] = []
    const tokens = part.split(':')
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]
      if (tok.includes('.')) {
        // 内嵌 IPv4 仅允许出现在末尾
        if (i !== tokens.length - 1) return null
        const octets = tok.split('.').map((s) => (/^\d+$/.test(s) ? Number(s) : Number.NaN))
        if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
          return null
        }
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null
        out.push(Number.parseInt(tok, 16))
      }
    }
    return out
  }

  const left = parsePart(halves[0])
  if (!left) return null
  if (halves.length === 1) {
    return left.length === 8 ? left : null
  }
  const right = parsePart(halves[1])
  if (!right) return null
  const missing = 8 - left.length - right.length
  if (missing < 1) return null
  return [...left, ...new Array<number>(missing).fill(0), ...right]
}

/**
 * 拦截私网 / 回环 / 云元数据 IP（防 SSRF）：
 * 完整支持 128-bit IPv6 解析，杜绝十六进制 IPv4-mapped (::ffff:7f00:1 / ::ffff:a9fe:a9fe)、
 * 非压缩回环 (0:0:0:0:0:0:0:1)、IPv4-compatible (::127.0.0.1) 与 NAT64/6to4 绕过！
 */
export function isBlockedIp(ip: string, allowLoopback: boolean): boolean {
  const cleaned = normalizeHost(ip).split('%')[0]
  const ipVer = isIP(cleaned)

  if (ipVer === 4) {
    const parts = cleaned.split('.').map(Number)
    if (parts.length !== 4) return true
    return isBlockedIpv4Octets(parts[0], parts[1], parts[2], parts[3], allowLoopback)
  }

  if (ipVer === 6) {
    const g = parseIpv6ToGroups(cleaned)
    if (!g) return true // 解析异常 Fail-Closed

    // :: (未指定地址 0:0:0:0:0:0:0:0)
    if (g.every((v) => v === 0)) return true

    // ::1 (IPv6 回环，含非压缩 0:0:0:0:0:0:0:1)
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
      return !allowLoopback
    }

    const checkEmbeddedIpv4 = (hi: number, lo: number) =>
      isBlockedIpv4Octets((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff, allowLoopback)

    // ::ffff:0:0/96 (IPv4-mapped，覆盖 ::ffff:127.0.0.1、::ffff:7f00:1、::ffff:a9fe:a9fe 等全部写法)
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      return checkEmbeddedIpv4(g[6], g[7])
    }

    // ::ffff:0:0:0/96 (IPv4-translated)
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      return checkEmbeddedIpv4(g[6], g[7])
    }

    // ::/96 (旧式 IPv4-compatible，如 ::127.0.0.1 / ::169.254.169.254)
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      return checkEmbeddedIpv4(g[6], g[7])
    }

    // 64:ff9b::/96 (NAT64 well-known prefix)
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      return checkEmbeddedIpv4(g[6], g[7])
    }

    // 2002::/16 (6to4 内嵌 IPv4)
    if (g[0] === 0x2002) {
      return checkEmbeddedIpv4(g[1], g[2])
    }

    // fe80::/10 (Link-local) & fec0::/10 (Site-local) & fc00::/7 (ULA) & ff00::/8 (Multicast)
    if ((g[0] & 0xffc0) === 0xfe80) return true
    if ((g[0] & 0xffc0) === 0xfec0) return true
    if ((g[0] & 0xfe00) === 0xfc00) return true
    if ((g[0] & 0xff00) === 0xff00) return true

    return false
  }

  // 非法 IP 字面量 Fail-Closed
  return true
}

/** 解析 HTTPS CONNECT 目标（兼容 [ipv6]:port 与 host:port），严格校验合法端口 1..65535 */
export function parseConnectTarget(rawTarget: string): { hostname: string; port: number } | null {
  const trimmed = rawTarget.trim()
  if (!trimmed) return null

  let hostname: string
  let portStr: string | undefined

  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']')
    if (closeIdx <= 1) return null
    hostname = trimmed.slice(1, closeIdx)
    const rest = trimmed.slice(closeIdx + 1)
    if (rest) {
      if (!rest.startsWith(':')) return null
      portStr = rest.slice(1)
    }
  } else {
    const firstColon = trimmed.indexOf(':')
    const lastColon = trimmed.lastIndexOf(':')
    if (firstColon !== lastColon) {
      // 未加方括号的裸 IPv6 地址视为畸形 CONNECT authority
      return null
    }
    if (lastColon > 0) {
      hostname = trimmed.slice(0, lastColon)
      portStr = trimmed.slice(lastColon + 1)
    } else {
      hostname = trimmed
    }
  }

  if (!hostname) return null
  if (portStr === undefined) return { hostname, port: 443 }
  if (!/^\d+$/.test(portStr)) return null
  const port = Number(portStr)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null
  return { hostname, port }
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

      const targetPort = targetUrl.port ? Number(targetUrl.port) : 80
      if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' })
        res.end(`Invalid target port: ${targetUrl.port}`)
        return
      }

      const upstreamReq = httpRequest(
        {
          host: check.ip,
          port: targetPort,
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
  server.on('connect', (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    let upstreamSocket: Socket | undefined
    // 关键：入口立即监听 clientSocket error，防止异步 DNS 解析期间对端 RST 导致宿主进程未捕获异常崩溃！
    clientSocket.on('error', () => {
      upstreamSocket?.destroy()
    })

    void (async () => {
      try {
        const parsed = parseConnectTarget(req.url ?? '')
        if (!parsed) {
          if (!clientSocket.destroyed) {
            clientSocket.write(
              'HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nInvalid CONNECT target or port\n',
            )
            clientSocket.destroy()
          }
          return
        }

        const check = await validateForwardTarget(parsed.hostname, config)
        if (clientSocket.destroyed) return
        if (!check.ok) {
          clientSocket.write(
            `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${check.reason}\n`,
          )
          clientSocket.destroy()
          return
        }

        upstreamSocket = netConnect(parsed.port, check.ip, () => {
          if (clientSocket.destroyed) {
            upstreamSocket?.destroy()
            return
          }
          clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
          if (head.length > 0) upstreamSocket!.write(head)
          upstreamSocket!.pipe(clientSocket)
          clientSocket.pipe(upstreamSocket!)
        })

        upstreamSocket.on('error', () => {
          if (!clientSocket.destroyed) clientSocket.destroy()
        })
      } catch (err) {
        upstreamSocket?.destroy()
        if (!clientSocket.destroyed) {
          try {
            clientSocket.write(
              `HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nProxy CONNECT error: ${(err as Error).message}\n`,
            )
          } catch {
            // 忽略写入失败
          }
          clientSocket.destroy()
        }
      }
    })()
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
