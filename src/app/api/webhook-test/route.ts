import { NextRequest, NextResponse } from 'next/server'
import { lockGuard } from '@/lib/lock'
import { RateLimiter } from '@/lib/rate-limit'

export const dynamic = 'force-dynamic'

/**
 * POST /api/webhook-test — demo receiver for the auto-scan completion webhook.
 * Useful to validate the engine's "Send test" button and notifications
 * without an external service. Logs the payload on the server.
 *
 * SECURITY (2nd audit round): per-client-IP rate limit (10 req/min) so the
 * receiver cannot be flooded (it does real work — JSON parse + stdout log).
 */
const limiter = new RateLimiter()

export async function POST(request: NextRequest) {
  const denied = await lockGuard()
  if (denied) return denied

  const ip = request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local'
  const rl = limiter.allow(`webhook-test:${ip}`, 10, 60_000)
  if (!rl.ok) {
    const retryAfter = Math.max(1, Math.ceil(rl.retryAfterMs / 1000))
    return NextResponse.json({ error: 'rate_limited', retryAfter }, { status: 429, headers: { 'retry-after': String(retryAfter) } })
  }

  let body: unknown = null
  try {
    body = await request.json()
  } catch {
    body = null
  }
  console.log('[webhook-test] received payload:', JSON.stringify(body)?.slice(0, 500))
  return NextResponse.json({ ok: true, receivedAt: new Date().toISOString() })
}
