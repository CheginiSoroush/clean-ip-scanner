/**
 * rate-limit — tiny fixed-window in-memory limiter (2nd security audit round).
 *
 * Shared by the Next.js app routes (per-client-IP buckets) and the scan
 * engine (per-socket buckets for scan/hunt/warp/probe events + a global
 * outgoing-webhook bucket). Deliberately dependency-free and process-local:
 * this guards a single-user self-hosted tool against careless clients and
 * scripted abuse — not a multi-tenant fleet (no Redis, no cross-process
 * coordination).
 *
 * Window semantics: the first hit opens a window of `windowMs`; the counter
 * resets when it expires. `retryAfterMs` tells the caller how long to back off.
 */

export interface RateLimitResult {
  ok: boolean
  /** ms until the current window resets (0 when allowed) */
  retryAfterMs: number
}

const PRUNE_INTERVAL_MS = 60_000
const MAX_KEYS = 10_000

export class RateLimiter {
  private hits = new Map<string, { n: number; resetAt: number }>()
  private pruneAt = 0

  /** count one hit against `key` and report whether it fits the budget */
  allow(key: string, limit: number, windowMs: number): RateLimitResult {
    const now = Date.now()
    if (now > this.pruneAt) {
      this.pruneAt = now + PRUNE_INTERVAL_MS
      if (this.hits.size > MAX_KEYS) {
        for (const [k, v] of this.hits) if (now > v.resetAt) this.hits.delete(k)
      }
    }
    const cur = this.hits.get(key)
    if (!cur || now > cur.resetAt) {
      this.hits.set(key, { n: 1, resetAt: now + windowMs })
      return { ok: true, retryAfterMs: 0 }
    }
    if (cur.n >= limit) {
      return { ok: false, retryAfterMs: cur.resetAt - now }
    }
    cur.n++
    return { ok: true, retryAfterMs: 0 }
  }

  /** peek without consuming a hit (for headers/UI) */
  peek(key: string): { n: number; resetAt: number } | undefined {
    return this.hits.get(key)
  }
}
