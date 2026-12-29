import { NextRequest, NextResponse } from 'next/server'
import { timingSafeEqual } from 'node:crypto'
import { db } from '@/lib/db'
import { getLockState } from '@/lib/lock'

export const dynamic = 'force-dynamic'

/**
 * GET /api/sub?token=… — the subscription feed for V2rayNG / Hiddify / …
 *
 * All saved configs (oldest first, capped at 500) are newline-joined and
 * served base64-encoded as text/plain, per the de-facto "base64 subscription"
 * convention. Response headers follow the client hints:
 *   profile-title            base64("Clean IP Scanner")
 *   profile-update-interval  6 (hours)
 *   profile-web-page-url     "/" (dashboard root)
 *   cache-control            no-store
 *
 * SECURITY (2nd audit round): this endpoint used to be fully public. It now
 * requires auth, in one of two forms:
 *   ① ?token=<sub.token Setting row> — the shape external subscription clients
 *      (V2rayNG/Hiddify) can present; managed via /api/sub/token (the
 *      dashboard shows/copies the tokenized URL, POST rotates it).
 *   ② a valid `cis-unlock` cookie while the PIN lock is enabled — lets the
 *      (already-authenticated) dashboard preview the link in a browser.
 * Anything else gets a 401 — no token row configured yet is also a 401 until
 * the dashboard generates one.
 */

function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false
  return timingSafeEqual(Buffer.from(a), Buffer.from(b))
}

export async function GET(req: NextRequest) {
  try {
    // token arrives as ?token=… (V2rayNG-style) or Authorization: Bearer …
    // (keeps the secret out of access logs when the client supports headers)
    const header = req.headers.get('authorization') ?? ''
    const presented = req.nextUrl.searchParams.get('token') ?? (header.startsWith('Bearer ') ? header.slice(7).trim() : '')
    const row = await db.setting.findUnique({ where: { key: 'sub.token' } })
    const stored = row?.value ?? ''
    const tokenOk = stored.length > 0 && safeEqualHex(presented, stored)
    if (!tokenOk) {
      // dashboard fallback: the unlock cookie also grants access (lock enabled)
      const lock = await getLockState()
      if (!(lock.enabled && lock.unlocked)) {
        return NextResponse.json(
          { error: 'unauthorized', hint: 'subscription requires ?token= — see /api/sub/token' },
          { status: 401 },
        )
      }
    }

    const rows = await db.savedConfig.findMany({
      orderBy: { createdAt: 'asc' },
      take: 500,
      select: { uri: true },
    })
    const text = rows.map((r) => r.uri).join('\n')
    return new NextResponse(Buffer.from(text, 'utf8').toString('base64'), {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'profile-title': Buffer.from('Clean IP Scanner', 'utf8').toString('base64'),
        'profile-update-interval': '6',
        'profile-web-page-url': '/',
        'cache-control': 'no-store',
      },
    })
  } catch (e) {
    return NextResponse.json({ error: 'failed_to_build_sub', detail: String(e) }, { status: 500 })
  }
}
