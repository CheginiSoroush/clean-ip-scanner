/**
 * private-ranges — the engine's "am I being pointed at internal infrastructure?"
 * guard (2nd security audit round).
 *
 * When the scan engine is network-exposed (non-loopback bind, or a reverse
 * proxy in front — see SCAN_EXPOSED in mini-services/scan-service), every
 * user-supplied target (scan CIDRs, probe IPs, hunt/scan/warp custom ranges,
 * webhook URLs) must be checked against this module so the tool can never be
 * abused as an internal-network scanner or an SSRF pivot.
 *
 * Blocked spaces (RFC1918, CGNAT, loopback, link-local — which carries the
 * cloud metadata endpoints 169.254.169.254 / fd00:ec2::254 / fe80::ec2::254 —
 * ULA, multicast, reserved, v4-mapped v6, doc nets):
 * the "local home use" escape hatch is the explicit env flag
 * SCAN_ALLOW_PRIVATE_TARGETS=1, documented in the README.
 *
 * Pure TypeScript (node:net + node:dns only) so both the Next.js app and the
 * Bun engine can import it.
 */

import { isIPv4, isIPv6 } from 'node:net'
import dns from 'node:dns/promises'

// ------------------------------------------------------------------ IP math

function ipv4ToBig(ip: string): bigint {
  const [a, b, c, d] = ip.split('.').map(Number)
  return (BigInt(a) << 24n) | (BigInt(b) << 16n) | (BigInt(c) << 8n) | BigInt(d)
}

/** compact full IPv6 parser (handles ::, embedded v4 tail, uppercase) — null on malformed input */
export function ipv6ToBig(ip: string): bigint | null {
  const dc = ip.split('::')
  if (dc.length > 2) return null
  const expand = (side: string): number[] | null => {
    if (!side) return []
    const segs = side.split(':')
    const out: number[] = []
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!
      if (s.includes('.')) {
        if (i !== segs.length - 1 || !isIPv4(s)) return null
        const v4 = ipv4ToBig(s)
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn))
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(s)) return null
        out.push(parseInt(s, 16))
      }
    }
    return out
  }
  const head = expand(dc[0]!)
  const tail = dc.length === 2 ? expand(dc[1]!) : []
  if (head === null || tail === null) return null
  const missing = 8 - head.length - tail.length
  if (dc.length === 2 ? missing < 0 : missing !== 0) return null
  const groups = [...head, ...(dc.length === 2 ? Array(missing).fill(0) : []), ...tail]
  let v = 0n
  for (const g of groups) v = (v << 16n) | BigInt(g)
  return v
}

// ------------------------------------------------------- blocked space lists

const V4_BLOCKED: readonly [bigint, bigint][] = (
  [
    ['0.0.0.0', '0.255.255.255'], // 0.0.0.0/8 — "this network"
    ['10.0.0.0', '10.255.255.255'], // RFC1918 private
    ['100.64.0.0', '100.127.255.255'], // RFC6598 CGNAT (ISP-internal)
    ['127.0.0.0', '127.255.255.255'], // loopback
    ['169.254.0.0', '169.254.255.255'], // link-local + cloud metadata (169.254.169.254)
    ['172.16.0.0', '172.31.255.255'], // RFC1918 private
    ['192.0.0.0', '192.0.0.255'], // IETF protocol assignments
    ['192.168.0.0', '192.168.255.255'], // RFC1918 private
    ['198.18.0.0', '198.19.255.255'], // benchmarking
    ['224.0.0.0', '239.255.255.255'], // multicast
    ['240.0.0.0', '255.255.255.255'], // reserved + broadcast
  ] as const
).map(([a, b]) => [ipv4ToBig(a), ipv4ToBig(b)] as [bigint, bigint])

const V6_BLOCKED: readonly [bigint, bigint][] = (
  [
    ['::', '::'], // unspecified
    ['::1', '::1'], // loopback
    ['::ffff:0:0', '::ffff:ffff:ffff'], // v4-mapped (also unwrapped per-IP below)
    ['fc00::', 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'], // ULA fc00::/7 (metadata fd00:ec2::254)
    ['fe80::', 'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff'], // link-local (metadata fe80::ec2::254)
    ['ff00::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'], // multicast
    ['2001:db8::', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff'], // documentation
  ] as const
).map(([a, b]) => [ipv6ToBig(a)!, ipv6ToBig(b)!] as [bigint, bigint])

function bigInRange(v: bigint, ranges: readonly [bigint, bigint][]): boolean {
  for (const [lo, hi] of ranges) if (v >= lo && v <= hi) return true
  return false
}

/** single-IP check — family-aware, unwraps v4-mapped v6 (::ffff:1.2.3.4) */
export function ipIsPrivate(ip: string): boolean {
  const trimmed = ip.trim().replace(/^\[|\]$/g, '')
  if (!trimmed) return false
  if (isIPv4(trimmed)) return bigInRange(ipv4ToBig(trimmed), V4_BLOCKED)
  if (isIPv6(trimmed)) {
    const v = ipv6ToBig(trimmed)
    if (v === null) return false
    // v4-mapped: judge the embedded v4 address, not the wrapper
    const m = trimmed.toLowerCase().match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
    if (m) return ipIsPrivate(m[1]!)
    return bigInRange(v, V6_BLOCKED)
  }
  return false // not an IP literal — not this module's problem
}

// ------------------------------------------------------------ CIDR checking

export interface PrivateRangeCheck {
  start: bigint
  end: bigint
  isV4: boolean
}

/**
 * True when an inclusive [start, end] address range intersects blocked space.
 * Partial overlap rejects the WHOLE range (fail-closed: 0.0.0.0/0 or a range
 * straddling 172.15/172.16 never leaks through).
 */
export function rangeTouchesPrivate(check: PrivateRangeCheck): boolean {
  const ranges = check.isV4 ? V4_BLOCKED : V6_BLOCKED
  for (const [lo, hi] of ranges) {
    if (check.start <= hi && lo <= check.end) return true
  }
  // a v6 range may embed a v4-mapped block — unwrap conservatively
  if (!check.isV4) {
    const mappedLo = ipv6ToBig('::ffff:0:0')!
    const mappedHi = ipv6ToBig('::ffff:ffff:ffff')!
    if (check.start <= mappedHi && mappedLo <= check.end) return true
  }
  return false
}

/**
 * True when a CIDR string ("a.b.c.d/nn", v4 or v6, single IPs allowed) touches
 * blocked space. Invalid input returns FALSE on purpose — validation is the
 * caller's existing job (parseCIDR/skip accounting), this only answers "should
 * the security policy drop this line?".
 */
export function cidrStringTouchesPrivate(cidr: string): boolean {
  const line = cidr.trim()
  if (!line || line.startsWith('#')) return false
  const slash = line.indexOf('/')
  const base = slash >= 0 ? line.slice(0, slash) : line
  const prefix = slash >= 0 ? parseInt(line.slice(slash + 1), 10) : -1
  const isV4 = isIPv4(base)
  const isV6 = isIPv6(base)
  if (!isV4 && !isV6) return false
  const totalBits = isV4 ? 32 : 128
  const p = prefix < 0 ? totalBits : prefix
  if (p < 0 || p > totalBits) return false
  const ipBig = isV4 ? ipv4ToBig(base) : ipv6ToBig(base)
  if (ipBig === null) return false
  const hostBits = BigInt(totalBits - p)
  const size = 1n << hostBits
  return rangeTouchesPrivate({ start: ipBig, end: ipBig + size - 1n, isV4 })
}

// --------------------------------------------------------- webhook URL guard

export interface UrlTargetCheck {
  ok: boolean
  reason?: string
}

/** hostname of a URL when (and only when) it is a bare IP literal — '' otherwise */
export function urlHostnameLiteral(url: string): string {
  try {
    const host = new URL(url).hostname.replace(/^\[|\]$/g, '')
    return isIPv4(host) || isIPv6(host) ? host : ''
  } catch {
    return ''
  }
}

/**
 * SSRF guard for user-supplied webhook/notify URLs (engine network-exposed
 * mode). Accepts http/https only; IP literals are checked synchronously;
 * hostnames are resolved and rejected when ANY address lands in blocked
 * space.
 *
 * NOTE: this resolves-then-checks — a hostile server that re-resolves to a
 * private address between the check and the fetch (DNS rebinding) is NOT
 * fully mitigated; connection pinning is out of scope for this audit round.
 * The check still kills every static/literal targeting of internal services,
 * which is the abuse pattern that matters here.
 */
export async function httpUrlTargetsPrivate(url: string): Promise<UrlTargetCheck> {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return { ok: false, reason: 'invalid url' }
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, reason: `scheme "${u.protocol}" not allowed` }
  }
  const host = u.hostname.replace(/^\[|\]$/g, '')
  if (!host) return { ok: false, reason: 'empty host' }
  const literal = isIPv4(host) || isIPv6(host) ? host : ''
  if (literal) {
    return ipIsPrivate(literal)
      ? { ok: false, reason: `private address (${literal})` }
      : { ok: true }
  }
  try {
    const [a4, a6] = await Promise.all([
      dns.resolve4(host).catch(() => [] as string[]),
      dns.resolve6(host).catch(() => [] as string[]),
    ])
    for (const addr of [...a4, ...a6]) {
      if (ipIsPrivate(addr)) return { ok: false, reason: `${host} resolves to private address (${addr})` }
    }
  } catch {
    // resolver failure — let the fetch itself fail naturally (NXDOMAIN etc.)
  }
  return { ok: true }
}
