import { lookup } from 'node:dns/promises'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { connect as netConnect, isIP } from 'node:net'
import type { Socket } from 'node:net'
import { join } from 'node:path'

export interface NetworkProxyConfig {
  /** 允许访问的域名白名单（支持精确匹配如 'pypi.org' 或子域通配 '*.pypi.org'） */
  allowedHosts: readonly string[]
  /**
   * 零凭据 Token 注入表：按域名（或 *.domain）在宿主机转发 HTTP 请求时动态注入请求头，
   * 真密钥永远只留在宿主机内存，不进入沙箱。
   * 例：{ 'api.example.com': { Authorization: 'Bearer sk-real-secret' } }
   */
  injectHeaders?: Readonly<Record<string, Readonly<Record<string, string>>>>
  /** 仅用于本地离线测试放行宿主机回环地址（默认 false，严格防 SSRF） */
  allowLoopback?: boolean
}

export interface RunningProxy {
  readonly socketPath: string
  close(): Promise<void>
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
  if (normalized.startsWith('fe80:') || normalized.startsWith('fc') || normalized.startsWith('fd') || normalized === '::') {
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

/** 先审核白名单，再由宿主机解析 DNS 并校验真实 IP（防 SSRF & DNS Rebinding） */
async function validateAndResolveTarget(
  hostname: string,
  config: NetworkProxyConfig,
): Promise<{ ok: true; ip: string } | { ok: false; reason: string }> {
  const host = normalizeHost(hostname)
  if (!host) {
    return { ok: false, reason: '缺少目标主机名' }
  }

  if (!isHostAllowed(host, config.allowedHosts)) {
    return {
      ok: false,
      reason: `Blocked by nano-sandbox proxy: host "${host}" is not in allowedHosts`,
    }
  }

  const allowLoopback = config.allowLoopback ?? false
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

/**
 * 启动宿主机审查与 Token 注入代理，监听在临时 Unix Domain Socket 上。
 * 通过把该 socket 挂载进断网沙箱，实现“禁止一切直连外网 + 仅允许经审核出口通信”。
 */
export function startSandboxProxy(config: NetworkProxyConfig): Promise<RunningProxy> {
  const sockDir = mkdtempSync('/tmp/nano-proxy-')
  const socketPath = join(sockDir, 'proxy.sock')

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const targetUrl = new URL(req.url ?? '')
      if (targetUrl.protocol !== 'http:') {
        res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('Only http:// proxy requests or HTTPS CONNECT tunnels are supported')
        return
      }

      const check = await validateAndResolveTarget(targetUrl.hostname, config)
      if (!check.ok) {
        res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' })
        res.end(check.reason)
        return
      }

      const forwardHeaders: Record<string, string | string[] | undefined> = { ...req.headers }
      delete forwardHeaders['proxy-connection']
      delete forwardHeaders['proxy-authorization']
      forwardHeaders.host = targetUrl.host

      // 零凭据沙箱核心：仅当目标通过白名单审核后，由宿主机在转发瞬间动态注入真 Token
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

  // HTTPS CONNECT 隧道：仅审查目标域名与解析后的 IP，不解密 TLS 内容
  server.on('connect', async (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    const rawTarget = req.url ?? ''
    const lastColon = rawTarget.lastIndexOf(':')
    const hostname = lastColon > 0 ? rawTarget.slice(0, lastColon) : rawTarget
    const port = lastColon > 0 ? Number(rawTarget.slice(lastColon + 1)) : 443

    const check = await validateAndResolveTarget(hostname, config)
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
            // 立即断开可能残留的 keep-alive 连接，避免等待超时
            server.closeAllConnections?.()
          }),
      })
    })
  })
}
