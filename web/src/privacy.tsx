import { createContext, useContext, useMemo, type ReactNode } from 'react'

/** 实例 ID：保留前 3 位与后 3 位，中间以 ****** 打码 */
export function maskInstanceId(value?: string | null): string {
  const s = (value ?? '').trim()
  if (!s) return ''
  if (s.length <= 6) return '*'.repeat(s.length)
  return `${s.slice(0, 3)}******${s.slice(-3)}`
}

/** IP：保留第一个 . 前和最后一个 . 后，中间各位 1:1 用 * 打码 */
export function maskIp(value?: string | null): string {
  const s = (value ?? '').trim()
  if (!s) return ''
  if (s.includes('.')) {
    const parts = s.split('.')
    if (parts.length >= 3) {
      const mid = parts.slice(1, -1).map((seg) => '*'.repeat(seg.length))
      return [parts[0], ...mid, parts[parts.length - 1]].join('.')
    }
    if (parts.length === 2) {
      return `${parts[0]}.${'*'.repeat(parts[1].length)}`
    }
  }
  if (s.includes(':')) {
    const parts = s.split(':')
    if (parts.length >= 3) {
      const mid = parts.slice(1, -1).map((seg) => '*'.repeat(Math.max(1, seg.length)))
      return [parts[0], ...mid, parts[parts.length - 1]].join(':')
    }
  }
  return '*'.repeat(s.length)
}

function maskSingleDomain(raw: string): string {
  const s = raw.trim()
  if (!s) return ''
  const parts = s.split('.')
  if (parts.length >= 3) {
    const mid = parts.slice(1, -1).map((seg) => '*'.repeat(seg.length))
    return [parts[0], ...mid, parts[parts.length - 1]].join('.')
  }
  if (parts.length === 2) {
    const head = parts[0]
    const maskedHead = head.length > 1 ? `${head[0]}${'*'.repeat(head.length - 1)}` : '*'
    return `${maskedHead}.${parts[1]}`
  }
  return '*'.repeat(s.length)
}

/** 域名：保留第一个 . 前和最后一个 . 后，中间各位 1:1 用 * 打码（支持多域名以 、/, 分隔） */
export function maskDomain(value?: string | null): string {
  const s = (value ?? '').trim()
  if (!s) return ''
  if (/[、,]/.test(s)) {
    return s
      .split(/([、,]\s*)/)
      .map((part, idx) => (idx % 2 === 1 ? part : maskSingleDomain(part)))
      .join('')
  }
  return maskSingleDomain(s)
}

/** 脱敏代理地址（如 socks5h://***@1.2.3.4:1080）：保留协议、凭据占位和端口，只对主机 IP/域名打码 */
export function maskProxy(value?: string | null): string {
  const s = (value ?? '').trim()
  if (!s) return ''
  const match = s.match(/^([a-z0-9+.-]+:\/\/)?([^/@]+@)?(\[[^\]]+\]|[^:/]+)(:\d+)?$/i)
  if (!match) return '*'.repeat(Math.min(s.length, 16))
  const [, scheme = '', auth = '', rawHost, port = ''] = match
  const ipv6 = rawHost.startsWith('[') && rawHost.endsWith(']')
  const host = ipv6 ? rawHost.slice(1, -1) : rawHost
  const maskedHost = /^\d+(?:\.\d+)+$/.test(host) || host.includes(':')
    ? maskIp(host)
    : maskDomain(host)
  return `${scheme}${auth}${ipv6 ? `[${maskedHost}]` : maskedHost}${port}`
}

const PrivacyContext = createContext<boolean>(false)

export function PrivacyProvider({ masked, children }: { masked: boolean; children: ReactNode }) {
  return <PrivacyContext.Provider value={masked}>{children}</PrivacyContext.Provider>
}

export function useMask() {
  const masked = useContext(PrivacyContext)
  return useMemo(
    () => ({
      masked,
      id: (v?: string | null) => (masked ? maskInstanceId(v) : (v ?? '')),
      ip: (v?: string | null) => (masked ? maskIp(v) : (v ?? '')),
      domain: (v?: string | null) => (masked ? maskDomain(v) : (v ?? '')),
      proxy: (v?: string | null) => (masked ? maskProxy(v) : (v ?? '')),
    }),
    [masked],
  )
}
