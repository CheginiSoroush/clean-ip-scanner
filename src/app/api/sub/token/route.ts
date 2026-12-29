import { NextRequest, NextResponse } from 'next/server'
import { randomBytes } from 'node:crypto'
import { lockGuard } from '@/lib/lock'
import { db } from '@/lib/db'

export const dynamic = 'force-dynamic'

/**
 * Subscription token management — the auth behind /api/sub.
 *
 * GET  → { token, url } — returns the existing sub.token Setting row,
 *        CREATING one (32 random bytes, hex) on first call so existing installs
 *        migrate with a single dashboard visit. Behind lockGuard.
 * POST → regenerates the token (invalidates old subscription links; V2rayNG
 *        clients must re-import the new URL). Behind lockGuard.
 *
 * The token is a shared secret deliberately NOT masked here: the dashboard
 * needs to copy the full tokenized URL for the user. It only ever grants read
 * access to configs the user explicitly saved for the subscription.
 */

const KEY = 'sub.token'

function newToken(): string {
  return randomBytes(32).toString('hex')
}

async function getOrCreateToken(): Promise<string> {
  const existing = await db.setting.findUnique({ where: { key: KEY } })
  if (existing?.value) return existing.value
  const token = newToken()
  await db.setting.upsert({
    where: { key: KEY },
    update: { value: token },
    create: { key: KEY, value: token },
  })
  return token
}

function tokenResponse(req: NextRequest, token: string): NextResponse {
  const url = `${req.nextUrl.origin}/api/sub?token=${token}`
  return NextResponse.json({ token, url })
}

// GET /api/sub/token — current (or freshly created) subscription token + URL
export async function GET(req: NextRequest) {
  const denied = await lockGuard()
  if (denied) return denied

  try {
    const token = await getOrCreateToken()
    return tokenResponse(req, token)
  } catch (e) {
    return NextResponse.json({ error: 'failed_to_get_token', detail: String(e) }, { status: 500 })
  }
}

// POST /api/sub/token — rotate the subscription token (old links stop working)
export async function POST(req: NextRequest) {
  const denied = await lockGuard()
  if (denied) return denied

  try {
    const token = newToken()
    await db.setting.upsert({
      where: { key: KEY },
      update: { value: token },
      create: { key: KEY, value: token },
    })
    return tokenResponse(req, token)
  } catch (e) {
    return NextResponse.json({ error: 'failed_to_rotate_token', detail: String(e) }, { status: 500 })
  }
}
