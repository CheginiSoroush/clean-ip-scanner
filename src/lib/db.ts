import { Prisma, PrismaClient } from '@prisma/client'

const globalForPrisma = globalThis as unknown as {
  prisma: PrismaClient | undefined
}

/**
 * SECURITY (2nd audit round): query logging is OFF by default.
 *
 * Prisma's stdout `query` printer includes the BOUND PARAMETER VALUES — which
 * would write the Telegram bot token, the Cloudflare API token and the
 * dashboard lock secret (`Setting.lock.secret`) straight into server logs
 * whenever they are saved.
 *
 * Opting in with PRISMA_LOG_QUERY=1 emits queries as EVENTS instead, printed
 * here WITHOUT params — query text + duration only, never values.
 */
const queryEvents = process.env.PRISMA_LOG_QUERY === '1'

const logConfig: Prisma.PrismaClientOptions['log'] = queryEvents
  ? [{ emit: 'event', level: 'query' }, { emit: 'stdout', level: 'warn' }, { emit: 'stdout', level: 'error' }]
  : [{ emit: 'stdout', level: 'warn' }, { emit: 'stdout', level: 'error' }]

export const db =
  globalForPrisma.prisma ??
  new PrismaClient({
    log: logConfig,
  })

if (queryEvents && !globalForPrisma.prisma) {
  // the cast sidesteps Prisma's type-level link between the log config and
  // $on's event union — runtime-wise the event emitter is configured above
  ;(db as unknown as {
    $on(event: 'query', cb: (e: { query: string; duration: number }) => void): void
  }).$on('query', (e) => {
    // NEVER print e.params — they carry secrets
    console.log(`[prisma:query] ${e.query} — ${e.duration}ms`)
  })
}

if (process.env.NODE_ENV !== 'production') globalForPrisma.prisma = db
