const express = require('express');
const { rankStandings } = require('./services/ranking');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const cron = require('node-cron');
const helmet = require('helmet');
const { z } = require('zod');
const db = require('./db');
const { recalcPointsForMatch, syncLigaMxScores, syncChampionsLeagueScores, syncWorldCupScores } = require('./services/updater');
const { predictionStatus, groupPredictionMatches } = require('./services/predictions-dashboard');
const { selectActiveMatchday } = require('./services/matchday-selector');
const { canonicalLigaMxSeasonKey, ligaMxRoundLabel, ligaMxTournamentComplete } = require('./services/liga-mx');
const { ligaMxDiagnostics } = require('./services/sync-diagnostics');
const SqliteSessionStore = require('./services/sqlite-session-store');
const { createReminders, getVapidKeys, validEndpoint } = require('./services/push-reminders');
const { normalizeTeamName, poolFixtureKey, preferPoolFixture } = require('./services/pool-fixture-identity');
const pushReminders = createReminders(db);

const app = express();
const PORT = process.env.PORT || 3090;
const isProd = process.env.NODE_ENV === 'production';
let lastSyncStatus = null;
app.set('trust proxy', 1);
app.disable('x-powered-by');

const sessionSecret = process.env.SESSION_SECRET;
const adminKey = process.env.ADMIN_KEY;
if (isProd && (!sessionSecret || sessionSecret.length < 24)) {
  throw new Error('SESSION_SECRET is required (min 24 chars) in production.');
}
if (isProd && (!adminKey || adminKey.length < 16)) {
  throw new Error('ADMIN_KEY is required (min 16 chars) in production.');
}

const adminAllowlist = new Set(
  String(process.env.ADMIN_ALLOWLIST || '')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
);

const sessionStore = new SqliteSessionStore(db);

function logEvent(eventType, detail = {}, req = null, ok = true) {
  const payload = { ...detail };
  const actorUserId = req?.session?.user?.id || null;
  const ip = req?.ip || req?.socket?.remoteAddress || null;
  const path = req?.path || null;
  const method = req?.method || null;
  db.prepare(`INSERT INTO audit_events (event_type, actor_user_id, ip, path, method, ok, detail) VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(eventType, actorUserId, ip, path, method, ok ? 1 : 0, JSON.stringify(payload));
  console.log(JSON.stringify({ ts: new Date().toISOString(), eventType, requestId: req?.requestId || null, actorUserId, ip, path, method, ok, ...payload }));
}

app.set('view engine', 'ejs');
app.use((req, res, next) => {
  req.requestId = req.get('x-request-id') || crypto.randomUUID();
  res.set('x-request-id', req.requestId);
  next();
});
app.use(express.urlencoded({ extended: true, limit: '64kb' }));
app.use(express.json({ limit: '64kb' }));
app.use(express.static('public', {
  etag: true,
  maxAge: isProd ? '1d' : 0,
  setHeaders(res, filePath) {
    if (filePath.endsWith('/sw.js') || filePath.endsWith('/manifest.webmanifest') || filePath.endsWith('/pwa.js')) {
      res.setHeader('Cache-Control', 'no-cache');
    }
    if (filePath.includes('/img/') || filePath.includes('/vendor/')) {
      res.setHeader('Cache-Control', 'public, max-age=604800, immutable');
    }
  },
}));
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(16).toString('base64');
  res.locals.safeJson = (value) => JSON.stringify(value).replace(/</g, '\\u003c');
  next();
});
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", (req, res) => `'nonce-${res.locals.cspNonce}'`],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  })
);
app.use(
  session({
    store: sessionStore,
    secret: sessionSecret || crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: isProd,
      sameSite: 'lax',
      maxAge: 1000 * 60 * 60 * 24 * 7,
    },
  })
);

app.use((req, res, next) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  res.locals.user = req.session.user || null;
  res.locals.csrfToken = req.session.csrfToken;
  next();
});

function createIpRateLimiter({ scope, windowMs, max, message }) {
  return (req, res, next) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const row = db.prepare('SELECT count, reset_at FROM rate_limits WHERE scope = ? AND subject = ?').get(scope, ip);
    if (!row || now > row.reset_at) {
      db.prepare(`
        INSERT INTO rate_limits (scope, subject, count, reset_at)
        VALUES (?, ?, 1, ?)
        ON CONFLICT(scope, subject) DO UPDATE SET count=1, reset_at=excluded.reset_at
      `).run(scope, ip, now + windowMs);
      return next();
    }

    const nextCount = Number(row.count || 0) + 1;
    db.prepare('UPDATE rate_limits SET count = ? WHERE scope = ? AND subject = ?').run(nextCount, scope, ip);
    if (nextCount > max) return res.status(429).send(message || 'Too many requests');
    return next();
  };
}

const loginLimiter = createIpRateLimiter({ scope: 'login', windowMs: 10 * 60 * 1000, max: 30, message: 'Too many login attempts. Try again soon.' });
const registerLimiter = createIpRateLimiter({ scope: 'register', windowMs: 60 * 60 * 1000, max: 10, message: 'Too many registrations. Try again later.' });
const adminLimiter = createIpRateLimiter({ scope: 'admin', windowMs: 60 * 1000, max: 120, message: 'Too many admin requests.' });

function csrfPostGuard(req, res, next) {
  if (req.method !== 'POST') return next();
  const path = req.path || '';
  // API-key protected admin endpoints are allowed without session CSRF token.
  if (path.startsWith('/admin/sync') || path.startsWith('/admin/matches/')) return next();

  const providedToken = req.body?._csrf || req.get('x-csrf-token');
  const expectedToken = req.session?.csrfToken;
  if (!expectedToken || !providedToken || providedToken !== expectedToken) {
    return res.status(403).send('Blocked by CSRF protection.');
  }
  return next();
}

app.use(csrfPostGuard);

function refreshSessionUser(req) {
  const sessionUser = req.session?.user;
  if (!sessionUser) return null;
  const user = db.prepare('SELECT id, name, username, email, role, session_version FROM users WHERE id = ?').get(sessionUser.id);
  if (!user || Number(sessionUser.sessionVersion) !== Number(user.session_version)) return null;
  req.session.user = {
    id: user.id,
    name: user.name,
    username: user.username,
    email: user.email,
    role: user.role || 'user',
    sessionVersion: Number(user.session_version),
  };
  return req.session.user;
}

function auth(req, res, next) {
  if (!refreshSessionUser(req)) {
    req.session?.destroy(() => {});
    return res.redirect('/login');
  }
  next();
}

function admin(req, res, next) {
  const user = refreshSessionUser(req);
  if (!user) {
    req.session?.destroy(() => {});
    return res.redirect('/login');
  }
  if (user.role !== 'admin') return res.status(403).send('Admin only');
  next();
}

function code() {
  return crypto.randomBytes(3).toString('hex').toUpperCase();
}

const registerSchema = z.object({
  name: z.string().trim().min(1).max(80),
  username: z.string().trim().toLowerCase().regex(/^[a-z0-9_]{3,30}$/),
  email: z.string().trim().email().max(160),
  password: z.string().min(8).max(128),
});
const adminCreateUserSchema = registerSchema.extend({
  role: z.enum(['user', 'admin']).default('user'),
});
const loginSchema = z.object({ username: z.string().trim().min(1), password: z.string().min(1) });
const createPoolSchema = z.object({
  name: z.string().trim().min(1).max(80),
  competition_type: z.enum(['liga_mx', 'champions_league', 'world_cup_2026']).default('liga_mx'),
});
const joinPoolSchema = z.object({ code: z.string().trim().min(4).max(16) });
const predictionSchema = z.object({ pred_home: z.coerce.number().int().min(0).max(30), pred_away: z.coerce.number().int().min(0).max(30) });
const batchPredictionsSchema = z.object({
  predictions: z.array(z.object({
    match_id: z.coerce.number().int().positive(),
    pred_home: z.coerce.number().int().min(0).max(30),
    pred_away: z.coerce.number().int().min(0).max(30),
  })).min(1).max(100),
});
const COMPETITIONS = {
  liga_mx: { key: 'liga_mx', label: 'Liga MX', leagueLabel: 'Liga MX', expectedMatches: 9, roundLabel: 'Jornada' },
  champions_league: { key: 'champions_league', label: 'Champions League', leagueLabel: 'UEFA Champions League', expectedMatches: 4, roundLabel: 'Round' },
  world_cup_2026: {
    key: 'world_cup_2026',
    label: 'FIFA World Cup 2026',
    leagueLabel: 'FIFA World Cup',
    expectedMatches: 72,
    roundLabel: 'Matches',
    startDate: '2026-06-11T00:00:00Z',
    endDate: '2026-07-20T00:00:00Z',
  },
};

function getCompetition(type) {
  return COMPETITIONS[type] || COMPETITIONS.liga_mx;
}

function competitionLabel(type) {
  return getCompetition(type).label;
}

function competitionLogo(type) {
  if (type === 'champions_league') return '/img/champions-league.png';
  if (type === 'world_cup_2026') return '/img/world-cup-2026.png?v=official-20260611';
  return '/img/logo.png';
}

function parseBody(schema, raw) {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) return null;
  return parsed.data;
}

function isAllowedAdminSource(req) {
  if (!adminAllowlist.size) return true;
  const ip = req.ip || req.socket?.remoteAddress || '';
  return adminAllowlist.has(ip);
}

function isAdminKeyValid(headerValue = '') {
  if (!adminKey) return false;
  const expected = adminKey;
  const a = Buffer.from(String(headerValue));
  const b = Buffer.from(String(expected));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function consumePendingInvite(req, res) {
  const inviteCode = String(req.session.pendingInviteCode || '').trim().toUpperCase();
  if (!inviteCode || !req.session.user) return false;

  const pool = db.prepare('SELECT * FROM pools WHERE code = ?').get(inviteCode);
  delete req.session.pendingInviteCode;
  if (!pool) return false;

  db.prepare('INSERT OR IGNORE INTO pool_members (pool_id, user_id) VALUES (?, ?)').run(pool.id, req.session.user.id);
  res.redirect(`/pools/${pool.id}`);
  return true;
}

function establishUserSession(req, user, done) {
  const pendingInviteCode = req.session?.pendingInviteCode;
  req.session.regenerate((error) => {
    if (error) return done(error);
    req.session.user = user;
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    if (pendingInviteCode) req.session.pendingInviteCode = pendingInviteCode;
    return done(null);
  });
}

function formatMonterrey(iso) {
  const dt = new Date(iso);
  if (!Number.isFinite(dt.getTime())) return iso;
  return new Intl.DateTimeFormat('es-MX', {
    timeZone: 'America/Monterrey',
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    hour12: true,
  }).format(dt) + ' MTY';
}

function publicBaseUrl(req) {
  const configured = String(process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (configured) return configured;
  const proto = req.get('x-forwarded-proto') || req.protocol;
  return `${proto}://${req.get('host')}`;
}

function matchHasStarted(match, nowMs = Date.now()) {
  if (!match) return false;
  if (match.status === 'live' || match.status === 'finished') return true;
  const kickoffMs = new Date(match.kickoff_at).getTime();
  return Number.isFinite(kickoffMs) && nowMs >= kickoffMs;
}

function poolStandings(poolId, matchIds = null) {
  // Filter the prediction join, not the member rows, so members without picks
  // remain visible. null means whole pool; [] means an empty selected round.
  const matchFilter = matchIds === null ? '' : matchIds.length
    ? ` AND p.match_id IN (${matchIds.map(() => '?').join(',')})`
    : ' AND 0';
  const rows = db.prepare(`
    SELECT
      u.id,
      u.name,
      COALESCE(SUM(CASE WHEN m.status = 'finished' AND m.home_score IS NOT NULL AND m.away_score IS NOT NULL THEN p.points ELSE 0 END),0) points,
      COUNT(p.id) picks,
      SUM(CASE
        WHEN m.status = 'finished' AND m.home_score IS NOT NULL AND m.away_score IS NOT NULL THEN 1
        ELSE 0
      END) finished_picks,
      SUM(CASE
        WHEN m.status = 'finished'
          AND m.home_score IS NOT NULL
          AND m.away_score IS NOT NULL
          AND (
            (p.pred_home > p.pred_away AND m.home_score > m.away_score)
            OR (p.pred_home < p.pred_away AND m.home_score < m.away_score)
            OR (p.pred_home = p.pred_away AND m.home_score = m.away_score)
          )
        THEN 1
        ELSE 0
      END) correct_picks,
      SUM(CASE
        WHEN m.status = 'finished'
          AND m.home_score IS NOT NULL
          AND m.away_score IS NOT NULL
          AND p.pred_home = m.home_score
          AND p.pred_away = m.away_score
        THEN 1
        ELSE 0
      END) exact_picks
    FROM pool_members pm
    JOIN users u ON u.id = pm.user_id
    LEFT JOIN predictions p ON p.pool_id = pm.pool_id AND p.user_id = pm.user_id${matchFilter}
    LEFT JOIN matches m ON m.id = p.match_id
    WHERE pm.pool_id = ?
    GROUP BY u.id
    ORDER BY points DESC, picks DESC, u.name ASC
  `).all(...(matchIds || []), poolId);

  return rankStandings(rows.map((row) => {
    const finishedPicks = Number(row.finished_picks || 0);
    const correctPicks = Number(row.correct_picks || 0);
    const exactPicks = Number(row.exact_picks || 0);
    return {
      ...row,
      finished_picks: finishedPicks,
      correct_picks: correctPicks,
      exact_picks: exactPicks,
      accuracy_pct: finishedPicks ? Math.round((correctPicks / finishedPicks) * 100) : null,
      exact_pct: finishedPicks ? Math.round((exactPicks / finishedPicks) * 100) : null,
    };
  }));
}


function poolMatchdayWins(pool, matches) {
  const winsByUser = new Map();
  const completedRounds = groupPredictionMatches(matches, pool.competition_type || 'liga_mx')
    .filter((round) => round.matches.length && round.matches.every((match) => match.status === 'finished' && match.home_score !== null && match.away_score !== null));

  for (const round of completedRounds) {
    const matchIds = round.matches.map((match) => Number(match.id)).filter(Number.isInteger);
    if (!matchIds.length) continue;
    const scores = poolStandings(pool.id, matchIds);
    scores.filter((row) => row.leader)
      .forEach((row) => {
        const userId = Number(row.id);
        winsByUser.set(userId, (winsByUser.get(userId) || 0) + 1);
      });
  }

  return winsByUser;
}

function poolMatchdayStandings(pool, matches, nowMs = Date.now()) {
  const rounds = groupPredictionMatches(matches, pool.competition_type || 'liga_mx');
  if (!rounds.length) return null;

  const startedRounds = rounds.filter((round) => round.matches.some((match) => matchHasStarted(match, nowMs)));
  const upcomingRound = rounds.find((round) => round.matches.some((match) => !matchHasStarted(match, nowMs)));
  const selectedRound = upcomingRound || startedRounds[startedRounds.length - 1] || rounds[0];
  const matchIds = selectedRound.matches.map((match) => Number(match.id)).filter(Number.isInteger);
  if (!matchIds.length) return null;

  const roundRows = poolStandings(pool.id, matchIds);
  const overall = poolStandings(pool.id);
  const overallByUser = new Map(overall.map(row => [Number(row.id), row]));
  const excluded = new Set(matchIds);
  const previous = poolStandings(pool.id, matches.filter(m => !excluded.has(Number(m.id))).map(m => Number(m.id)));
  const previousRanks = new Map(previous.map(row => [Number(row.id), row.rank]));
  const rows = roundRows.map(row => ({...row, matchday_points: row.points,
    overall_points: overallByUser.get(Number(row.id))?.points || 0,
    overall_rank: overallByUser.get(Number(row.id))?.rank,
    rank_change: previousRanks.get(Number(row.id)) && overallByUser.get(Number(row.id))?.rank
      ? previousRanks.get(Number(row.id)) - overallByUser.get(Number(row.id)).rank : 0,
  }));
  const finishedMatches = selectedRound.matches.filter((match) => match.status === 'finished' && match.home_score !== null && match.away_score !== null).length;
  const winnerNames = rows.filter(row => row.leader).map(row => row.name);

  return {
    key: selectedRound.key,
    label: selectedRound.label,
    rows,
    finishedMatches,
    totalMatches: selectedRound.matches.length,
    winnerNames,
    complete: finishedMatches === selectedRound.matches.length,
  };
}

const CHART_COLORS = ['#4cc9ff', '#ffe58a', '#2fe2a8', '#ff7aa8', '#b794ff', '#ff9f43', '#7dd3fc', '#f87171'];

function poolPointsProgression(pool, matches, options = {}) {
  const members = db.prepare(`
    SELECT u.id, u.name
    FROM pool_members pm
    JOIN users u ON u.id = pm.user_id
    WHERE pm.pool_id = ?
    ORDER BY u.name ASC
  `).all(pool.id);

  if (!members.length || !matches.length) return { hasData: false, users: [], xTicks: [], yTicks: [] };

  const competition = getCompetition(pool.competition_type || 'liga_mx');
  const matchTimes = matches
    .map((m) => new Date(m.kickoff_at).getTime())
    .filter(Number.isFinite);
  const firstMatchMs = Math.min(...matchTimes);
  const startMs = options.startAtFirstMatch
    ? firstMatchMs
    : competition.startDate
    ? new Date(competition.startDate).getTime()
    : firstMatchMs;
  if (!Number.isFinite(startMs)) return { hasData: false, users: [], xTicks: [], yTicks: [] };

  const finishedMatchIds = matches
    .filter((m) => m.status === 'finished')
    .map((m) => m.id);
  if (!finishedMatchIds.length) return { hasData: false, users: [], xTicks: [], yTicks: [] };

  const matchDayById = new Map(matches.map((m) => {
    const kickoffMs = new Date(m.kickoff_at).getTime();
    const day = Number.isFinite(kickoffMs)
      ? Math.max(0, Math.floor((kickoffMs - startMs) / (24 * 60 * 60 * 1000)))
      : 0;
    return [m.id, day];
  }));

  const predictionRows = db.prepare(`
    SELECT user_id, match_id, points
    FROM predictions
    WHERE pool_id = ?
      AND match_id IN (${finishedMatchIds.map(() => '?').join(',')})
  `).all(pool.id, ...finishedMatchIds);

  const pointsByUserDay = new Map();
  for (const row of predictionRows) {
    const day = matchDayById.get(row.match_id);
    if (!Number.isInteger(day)) continue;
    const key = `${row.user_id}:${day}`;
    pointsByUserDay.set(key, (pointsByUserDay.get(key) || 0) + Number(row.points || 0));
  }

  const days = [...new Set([0, ...finishedMatchIds.map((id) => matchDayById.get(id)).filter(Number.isInteger)])].sort((a, b) => a - b);
  const users = members.map((member) => {
    let total = 0;
    const points = days.map((day) => {
      total += pointsByUserDay.get(`${member.id}:${day}`) || 0;
      return { day, value: total };
    });
    return {
      ...member,
      points,
      total,
    };
  })
    .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name))
    .map((user, index) => ({
      ...user,
      color: CHART_COLORS[index % CHART_COLORS.length],
    }));

  const maxDay = Math.max(1, ...days);
  const maxPoints = Math.max(5, ...users.flatMap((user) => user.points.map((point) => point.value)));
  const xTicks = [...new Set([0, Math.floor(maxDay / 2), maxDay])].sort((a, b) => a - b);
  const yTicks = [...new Set([0, Math.ceil(maxPoints / 2), maxPoints])].sort((a, b) => a - b);

  return { hasData: true, users, xTicks, yTicks, maxDay, maxPoints };
}

function worldCupRoundMatches(matches, roundKey) {
  const round = buildWorldCupRounds(matches).find((candidate) => candidate.key === roundKey);
  return round ? round.matches : [];
}

function hasWorldCupPlaceholderTeam(match) {
  const teamLine = `${match.home_team || ''} ${match.away_team || ''}`;
  return /\b(group|winner|runner-up|2nd place|third place|round of|quarterfinal|semifinal|match)\b/i.test(teamLine);
}

const WORLD_CUP_ROUNDS = [
  { key: 'group_stage', label: 'Fase de grupos', size: 72 },
  { key: 'round_of_32', label: 'Ronda de 32', size: 16 },
  { key: 'round_of_16', label: 'Octavos de final', size: 8 },
  { key: 'quarterfinals', label: 'Cuartos de final', size: 4 },
  { key: 'semifinals', label: 'Semifinales', size: 2 },
  { key: 'finals', label: 'Finales', size: 2 },
];

function buildWorldCupRounds(matches) {
  const ordered = [...(matches || [])].sort((a, b) => {
    const timeDiff = new Date(a.kickoff_at).getTime() - new Date(b.kickoff_at).getTime();
    return timeDiff || Number(a.id) - Number(b.id);
  });

  const rounds = [];
  let cursor = 0;
  for (const def of WORLD_CUP_ROUNDS) {
    const slice = ordered.slice(cursor, cursor + def.size);
    cursor += def.size;
    const decidedMatches = slice.filter((m) => !hasWorldCupPlaceholderTeam(m));
    if (decidedMatches.length) {
      rounds.push({ ...def, matches: decidedMatches });
    }
  }
  return rounds;
}

function matchWinner(match) {
  if (!match || match.status !== 'finished') return null;
  if (match.winner_side === 'home' || match.winner_side === 'away') return match.winner_side;
  const homeScore = Number(match.home_score);
  const awayScore = Number(match.away_score);
  if (!Number.isFinite(homeScore) || !Number.isFinite(awayScore) || homeScore === awayScore) return null;
  return homeScore > awayScore ? 'home' : 'away';
}

function teamInitials(name = '') {
  const compact = String(name || '')
    .replace(/\b(fc|cf|sc|club|de|the)\b/gi, ' ')
    .trim();
  const parts = compact.split(/\s+/).filter(Boolean);
  if (!parts.length) return 'TBD';
  if (parts.length === 1) return parts[0].slice(0, 3).toUpperCase();
  return parts.slice(0, 3).map((part) => part[0]).join('').toUpperCase();
}

const countryFlags = {
  algeria: '🇩🇿',
  argentina: '🇦🇷',
  australia: '🇦🇺',
  austria: '🇦🇹',
  belgium: '🇧🇪',
  bosnia: '🇧🇦',
  'bosnia and herzegovina': '🇧🇦',
  brazil: '🇧🇷',
  canada: '🇨🇦',
  'cape verde': '🇨🇻',
  colombia: '🇨🇴',
  congo: '🇨🇩',
  'dr congo': '🇨🇩',
  croatia: '🇭🇷',
  ecuador: '🇪🇨',
  egypt: '🇪🇬',
  england: '🏴',
  france: '🇫🇷',
  germany: '🇩🇪',
  ghana: '🇬🇭',
  ivory: '🇨🇮',
  "cote d'ivoire": '🇨🇮',
  japan: '🇯🇵',
  mexico: '🇲🇽',
  morocco: '🇲🇦',
  netherlands: '🇳🇱',
  norway: '🇳🇴',
  paraguay: '🇵🇾',
  portugal: '🇵🇹',
  senegal: '🇸🇳',
  south: '🇿🇦',
  'south africa': '🇿🇦',
  spain: '🇪🇸',
  sweden: '🇸🇪',
  switzerland: '🇨🇭',
  usa: '🇺🇸',
  'united states': '🇺🇸',
  uruguay: '🇺🇾',
};

function countryFlag(name = '') {
  const normalized = String(name || '').toLowerCase().replace(/[^a-z\s']/g, ' ').replace(/\s+/g, ' ').trim();
  if (!normalized) return '';
  if (countryFlags[normalized]) return countryFlags[normalized];
  const found = Object.entries(countryFlags)
    .find(([country]) => normalized.includes(country) || country.includes(normalized));
  return found ? found[1] : '';
}

const WORLD_CUP_ROUND_OF_32_VISUAL_ORDER = [
  ['Paraguay', 'Germany'],
  ['Brazil', 'Japan'],
  ['Ivory Coast', 'Norway'],
  ['Mexico', 'Ecuador'],
  ['England', 'Congo DR'],
  ['Argentina', 'Cape Verde'],
  ['Australia', 'Egypt'],
  ['Switzerland', 'Algeria'],
  ['Colombia', 'Ghana'],
  ['Senegal', 'Belgium'],
  ['Bosnia-Herzegovina', 'United States'],
  ['Austria', 'Spain'],
  ['Croatia', 'Portugal'],
  ['Morocco', 'Netherlands'],
  ['Canada', 'South Africa'],
  ['Sweden', 'France'],
];

const WORLD_CUP_TEAM_ALIASES = {
  'bosnia and herzegovina': 'bosnia herzegovina',
  'bosnia herzegovina': 'bosnia herzegovina',
  'congo dr': 'dr congo',
  'cote d ivoire': 'ivory coast',
  'cote divoire': 'ivory coast',
  'dr congo': 'dr congo',
  'turkiye': 'turkey',
  'turkey': 'turkey',
  'united states': 'usa',
  'united states of america': 'usa',
  usa: 'usa',
};

function worldCupTeamKey(name = '') {
  const normalized = normalizeTeamName(name);
  return WORLD_CUP_TEAM_ALIASES[normalized] || normalized;
}

function matchSideForTeam(match, teamName) {
  if (!match) return null;
  const key = worldCupTeamKey(teamName);
  if (worldCupTeamKey(match.home_team) === key) return 'home';
  if (worldCupTeamKey(match.away_team) === key) return 'away';
  return null;
}

function matchHasTeam(match, teamName) {
  return Boolean(matchSideForTeam(match, teamName));
}

function matchWinnerName(match) {
  const winnerSide = matchWinner(match);
  if (winnerSide === 'home') return match.home_team;
  if (winnerSide === 'away') return match.away_team;
  return '';
}

function teamFromMatchSlot(match, teamName, point, winnerSide) {
  const side = matchSideForTeam(match, teamName);
  const actualName = side === 'home' ? match.home_team : side === 'away' ? match.away_team : teamName;
  return {
    id: `${match?.id || `slot-${worldCupTeamKey(teamName)}`}-${side || worldCupTeamKey(teamName)}`,
    side: side || worldCupTeamKey(teamName),
    name: actualName || 'TBD',
    logo: side === 'home' ? match.home_logo : side === 'away' ? match.away_logo : '',
    flag: countryFlag(actualName || teamName),
    initials: teamInitials(actualName || teamName || 'TBD'),
    score: side === 'home' ? match.home_score : side === 'away' ? match.away_score : null,
    status: match?.status || 'scheduled',
    winner: Boolean(side && winnerSide === side),
    eliminated: Boolean(side && winnerSide && winnerSide !== side),
    x: point.x,
    y: point.y,
  };
}

function findWorldCupMatchByTeams(matches, teamA, teamB) {
  const keyA = worldCupTeamKey(teamA);
  const keyB = worldCupTeamKey(teamB);
  return matches.find((match) => {
    const home = worldCupTeamKey(match.home_team);
    const away = worldCupTeamKey(match.away_team);
    return (home === keyA && away === keyB) || (home === keyB && away === keyA);
  }) || null;
}

function orderedWorldCupRoundOf32Matches(matches) {
  const available = [...(matches || [])]
    .filter((match) => !hasWorldCupPlaceholderTeam(match))
    .sort((a, b) => {
      const timeDiff = new Date(a.kickoff_at).getTime() - new Date(b.kickoff_at).getTime();
      return timeDiff || Number(a.id) - Number(b.id);
    });

  return WORLD_CUP_ROUND_OF_32_VISUAL_ORDER.map(([teamA, teamB]) => findWorldCupMatchByTeams(available, teamA, teamB));
}

function buildWorldCupKnockoutCircle(matches) {
  const rounds = buildWorldCupRounds(matches).filter((round) => round.key !== 'group_stage');
  const roundsByKey = new Map(rounds.map((round) => [round.key, round]));
  const firstRound = roundsByKey.get('round_of_32') || rounds[0];
  const visualRoundOf32Matches = orderedWorldCupRoundOf32Matches(matches);
  const hasVisualRound = visualRoundOf32Matches.some(Boolean);
  if (!hasVisualRound && !firstRound?.matches?.length) return null;

  const size = 980;
  const center = size / 2;
  const outerRadius = 414;
  const roundSlots = [
    { key: 'round_of_32', label: 'Ronda de 16', count: 16, radius: 300 },
    { key: 'round_of_16', label: 'Cuartos', count: 8, radius: 218 },
    { key: 'quarterfinals', label: 'Semis', count: 4, radius: 142 },
    { key: 'semifinals', label: 'Final', count: 2, radius: 74 },
    { key: 'finals', label: 'Campeon', count: 1, radius: 0 },
  ];
  const totalOuterSlots = 32;
  const angleStep = 360 / totalOuterSlots;
  const startAngle = -90 - angleStep;
  const toPoint = (angle, radius) => {
    const radians = angle * Math.PI / 180;
    return {
      x: Number((center + Math.cos(radians) * radius).toFixed(2)),
      y: Number((center + Math.sin(radians) * radius).toFixed(2)),
    };
  };
  const slotPoint = (count, index, radius) => {
    if (count === 1) return { x: center, y: center, angle: -90 };
    const step = 360 / count;
    const angle = startAngle + (index * step) + (step / 2);
    return { ...toPoint(angle, radius), angle };
  };

  const outerTeams = [];
  const connectors = [];
  const roundOf32Matches = hasVisualRound
    ? visualRoundOf32Matches
    : firstRound.matches.slice(0, 16);
  for (let matchIndex = 0; matchIndex < 16; matchIndex += 1) {
    const match = roundOf32Matches[matchIndex] || null;
    const visualFixture = WORLD_CUP_ROUND_OF_32_VISUAL_ORDER[matchIndex] || [];
    const homeTeam = visualFixture[0] || match?.home_team || 'TBD';
    const awayTeam = visualFixture[1] || match?.away_team || 'TBD';
    const homeAngle = startAngle + (matchIndex * 2 * angleStep);
    const awayAngle = homeAngle + angleStep;
    const homePoint = toPoint(homeAngle, outerRadius);
    const awayPoint = toPoint(awayAngle, outerRadius);
    const winnerPoint = slotPoint(roundSlots[0].count, matchIndex, roundSlots[0].radius);
    const winnerSide = matchWinner(match);
    const homeVisualSide = matchSideForTeam(match, homeTeam);
    const awayVisualSide = matchSideForTeam(match, awayTeam);

    if (match) {
      connectors.push({
        x1: homePoint.x,
        y1: homePoint.y,
        x2: winnerPoint.x,
        y2: winnerPoint.y,
        active: Boolean(homeVisualSide && winnerSide === homeVisualSide),
      });
      connectors.push({
        x1: awayPoint.x,
        y1: awayPoint.y,
        x2: winnerPoint.x,
        y2: winnerPoint.y,
        active: Boolean(awayVisualSide && winnerSide === awayVisualSide),
      });
    }

    outerTeams.push(teamFromMatchSlot(match, homeTeam, homePoint, winnerSide));
    outerTeams.push(teamFromMatchSlot(match, awayTeam, awayPoint, winnerSide));
  }

  const winnerSlots = [];
  roundSlots.forEach((slotRound, roundIndex) => {
    const sourceMatches = slotRound.key === 'round_of_32'
      ? roundOf32Matches
      : (roundsByKey.get(slotRound.key)?.matches || []);
    for (let index = 0; index < slotRound.count; index += 1) {
      const match = sourceMatches[index] || null;
      const point = slotPoint(slotRound.count, index, slotRound.radius);
      const winnerSide = matchWinner(match);
      const winnerName = winnerSide === 'home' ? match.home_team : winnerSide === 'away' ? match.away_team : '';
      const winnerLogo = winnerSide === 'home' ? match.home_logo : winnerSide === 'away' ? match.away_logo : '';
      winnerSlots.push({
        id: `${slotRound.key}-${index}`,
        layer: roundIndex,
        round: slotRound.label,
        name: winnerName || 'TBD',
        logo: winnerLogo || '',
        initials: teamInitials(winnerName || 'TBD'),
        settled: Boolean(winnerSide),
        x: point.x,
        y: point.y,
      });
    }
  });

  const roundMatchesForSlot = (slotRound) => (
    slotRound.key === 'round_of_32'
      ? roundOf32Matches
      : (roundsByKey.get(slotRound.key)?.matches || [])
  );

  for (let layerIndex = 0; layerIndex < roundSlots.length - 1; layerIndex += 1) {
    const current = roundSlots[layerIndex];
    const next = roundSlots[layerIndex + 1];
    const currentMatches = roundMatchesForSlot(current);
    const nextMatches = roundMatchesForSlot(next);
    for (let index = 0; index < current.count; index += 1) {
      const sourceMatch = currentMatches[index] || null;
      const nextMatch = nextMatches[Math.floor(index / 2)] || null;
      const sourceWinnerName = matchWinnerName(sourceMatch);
      if (!sourceWinnerName || !matchHasTeam(nextMatch, sourceWinnerName)) continue;

      const from = slotPoint(current.count, index, current.radius);
      const to = slotPoint(next.count, Math.floor(index / 2), next.radius);
      connectors.push({
        x1: from.x,
        y1: from.y,
        x2: to.x,
        y2: to.y,
        active: matchWinnerName(nextMatch) === sourceWinnerName,
      });
    }
  }

  return {
    size,
    title: 'World Cup 2026 Knockout Phase',
    subtitle: 'Circle Draw',
    outerTeams,
    winnerSlots,
    connectors,
    rings: [outerRadius, ...roundSlots.map((slot) => slot.radius).filter((radius) => radius > 0)],
  };
}

function getActiveWorldCupRound(matches) {
  const rounds = buildWorldCupRounds(matches);
  if (!rounds.length) return { matches: [], roundNumber: 0, roundLabel: 'Matches' };

  const now = Date.now();
  const activeRound = rounds.find((round) => round.matches.some((m) => {
    const kickoffMs = new Date(m.kickoff_at).getTime();
    return m.status === 'live' || (Number.isFinite(kickoffMs) && kickoffMs >= now);
  }));

  const selected = activeRound || rounds[rounds.length - 1];
  return { matches: selected.matches, roundNumber: selected.matches.length, roundLabel: selected.label };
}

function getUpcomingUniqueScheduledMatches(competitionType = 'liga_mx') {
  const competition = getCompetition(competitionType);
  const windowClause = competition.startDate && competition.endDate
    ? 'AND kickoff_at >= ? AND kickoff_at < ?'
    : "AND kickoff_at >= datetime('now', '-7 days') AND kickoff_at <= datetime('now', '+45 days')";
  const params = competition.startDate && competition.endDate
    ? [competition.leagueLabel, competition.startDate, competition.endDate]
    : [competition.leagueLabel];
  const all = db.prepare(`
    SELECT *
    FROM matches
    WHERE external_id LIKE 'espn:%'
      AND league = ?
      ${windowClause}
    ORDER BY kickoff_at ASC
  `).all(...params);

  if (!all.length) return { matches: [], roundNumber: competitionType === 'liga_mx' ? null : 1, roundLabel: competition.roundLabel };

  if (competitionType === 'world_cup_2026') {
    return getActiveWorldCupRound(all);
  }

  const now = Date.now();

  if (competitionType === 'liga_mx') {
    const selected = selectActiveMatchday(all, { nowMs: now });
    return {
      matches: selected.matches,
      matchday: selected.matchday,
      seasonKey: selected.seasonKey || null,
      roundNumber: selected.matchday,
      roundLabel: competition.roundLabel,
      selectionSource: selected.source,
    };
  }

  const buildRounds = (list) => {
    const out = [];
    let current = [];
    let usedTeams = new Set();

    for (const m of list) {
      const home = String(m.home_team || '').toLowerCase();
      const away = String(m.away_team || '').toLowerCase();
      if (!home || !away) continue;

      const repeats = usedTeams.has(home) || usedTeams.has(away);
      const fullRound = current.length >= competition.expectedMatches;

      if ((repeats || fullRound) && current.length) {
        out.push(current);
        current = [];
        usedTeams = new Set();
      }

      current.push(m);
      usedTeams.add(home);
      usedTeams.add(away);
    }
    if (current.length) out.push(current);
    return out;
  };

  const rounds = buildRounds(all);
  if (!rounds.length) return { matches: [], roundNumber: 1, roundLabel: competition.roundLabel };

  let selected = null;

  const withLive = rounds.find((r) => r.some((m) => {
    if (m.status !== 'live') return false;
    const t = new Date(m.kickoff_at).getTime();
    return Number.isFinite(t) && Math.abs(now - t) <= (8 * 60 * 60 * 1000);
  }));
  if (withLive) selected = withLive;

  if (!selected) {
    const upcomingIndex = rounds.findIndex((r) => r.some((m) => new Date(m.kickoff_at).getTime() >= now));
    if (upcomingIndex >= 0) selected = rounds[upcomingIndex];
  }

  if (!selected) selected = rounds[rounds.length - 1];

  const explicitMatchday = selected
    .map((m) => Number(m.matchday))
    .filter((n) => Number.isInteger(n) && n > 0)
    .sort((a, b) => b - a)[0];

  const roundNumber = explicitMatchday || 1;
  return { matches: selected, roundNumber, roundLabel: competition.roundLabel };
}

function lockPoolMatches(poolId, matches) {
  const insert = db.prepare('INSERT OR IGNORE INTO pool_matches (pool_id, match_id) VALUES (?, ?)');
  for (const m of matches || []) {
    if (!m?.id) continue;
    insert.run(poolId, m.id);
  }
}

function cleanupPoolDuplicateMatches(poolId) {
  const rows = db.prepare(`
    SELECT pm.id AS pool_match_id, pm.match_id, m.*
    FROM pool_matches pm
    JOIN matches m ON m.id = pm.match_id
    WHERE pm.pool_id = ?
    ORDER BY LOWER(TRIM(m.home_team)) ASC, LOWER(TRIM(m.away_team)) ASC, m.kickoff_at ASC, m.id ASC, pm.id ASC
  `).all(poolId);

  const keepByKey = new Map();
  const deletePoolMatchIds = [];

  for (const row of rows) {
    const key = poolFixtureKey(row);

    const existing = keepByKey.get(key);
    if (!existing) {
      keepByKey.set(key, row);
      continue;
    }

    if (preferPoolFixture(existing, row)) {
      deletePoolMatchIds.push(existing.pool_match_id);
      keepByKey.set(key, row);
    } else {
      deletePoolMatchIds.push(row.pool_match_id);
    }
  }

  if (deletePoolMatchIds.length) {
    const tx = db.transaction((ids) => {
      const del = db.prepare('DELETE FROM pool_matches WHERE id = ?');
      for (const id of ids) del.run(id);
    });
    tx(deletePoolMatchIds);
  }
}

function getPoolMatches(poolId) {
  cleanupPoolDuplicateMatches(poolId);
  const rows = db.prepare(`
    SELECT m.*
    FROM pool_matches pm
    JOIN matches m ON m.id = pm.match_id
    WHERE pm.pool_id = ?
    ORDER BY m.kickoff_at ASC, m.id ASC
  `).all(poolId);

  const out = [];
  const seen = new Set();
  for (const row of rows) {
    const key = poolFixtureKey(row);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(row);
  }
  return out;
}

function ligaMxMatchesForSeason(seasonKey) {
  if (!seasonKey) return [];
  return db.prepare(`
    SELECT *
    FROM matches
    WHERE league = 'Liga MX'
      AND external_id LIKE 'espn:%'
      AND season_key = ?
      AND matchday IS NOT NULL
    ORDER BY matchday ASC, kickoff_at ASC, id ASC
  `).all(String(seasonKey));
}

function ensurePoolMatches(pool) {
  return getPoolMatches(pool.id);
}

function backfillLigaMxPoolPredictions(pool) {
  if (!pool?.current_season_key) return 0;

  // Older releases created one pool per jornada. Keep each user's saved picks
  // when those pools are upgraded into a single tournament-wide pool. Existing
  // picks in the destination always win; among legacy duplicates, use the most
  // recently updated one.
  const legacyPredictions = db.prepare(`
    SELECT
      source.user_id,
      source.match_id,
      source.pred_home,
      source.pred_away,
      source.points,
      source.created_at,
      source.updated_at
    FROM predictions source
    JOIN pools source_pool ON source_pool.id = source.pool_id
    JOIN pool_members target_member
      ON target_member.pool_id = ?
      AND target_member.user_id = source.user_id
    JOIN pool_matches target_match
      ON target_match.pool_id = ?
      AND target_match.match_id = source.match_id
    JOIN matches m ON m.id = source.match_id
    WHERE source.pool_id != ?
      AND source_pool.competition_type = 'liga_mx'
      AND m.league = 'Liga MX'
      AND m.season_key = ?
    ORDER BY datetime(source.updated_at) DESC, source.id DESC
  `).all(pool.id, pool.id, pool.id, String(pool.current_season_key));

  const insert = db.prepare(`
    INSERT OR IGNORE INTO predictions (
      pool_id, user_id, match_id, pred_home, pred_away, points, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  let added = 0;
  const copy = db.transaction((rows) => {
    for (const prediction of rows) {
      added += insert.run(
        pool.id,
        prediction.user_id,
        prediction.match_id,
        prediction.pred_home,
        prediction.pred_away,
        prediction.points,
        prediction.created_at,
        prediction.updated_at
      ).changes;
    }
  });
  copy(legacyPredictions);
  return added;
}

function reconcileLigaMxPools() {
  const pools = db.prepare("SELECT * FROM pools WHERE competition_type = 'liga_mx'").all();
  let matchesAdded = 0;
  let matchdaysSet = 0;

  for (const pool of pools) {
    const matches = getPoolMatches(pool.id);
    let currentMatchday = Number(pool.current_matchday);
    let currentSeasonKey = canonicalLigaMxSeasonKey(pool.current_season_key);
    if (currentSeasonKey && currentSeasonKey !== pool.current_season_key) {
      db.prepare('UPDATE pools SET current_season_key = ? WHERE id = ?').run(currentSeasonKey, pool.id);
    }

    if (!currentSeasonKey || !Number.isInteger(currentMatchday) || currentMatchday < 1) {
      const seasons = [...new Set(matches.filter(match => match.season_key)
        .map(match => canonicalLigaMxSeasonKey(match.season_key)))];
      if (!currentSeasonKey && seasons.length === 1) currentSeasonKey = seasons[0];
      const selected = selectActiveMatchday(matches.filter(match => canonicalLigaMxSeasonKey(match.season_key) === currentSeasonKey));
      if (currentSeasonKey && selected.matchday) {
        currentMatchday = selected.matchday;
        db.prepare('UPDATE pools SET current_season_key = ?, current_matchday = ? WHERE id = ?')
          .run(currentSeasonKey, currentMatchday, pool.id);
        matchdaysSet += 1;
      }
    }

    if (!matches.length && !currentSeasonKey) {
      const snapshot = getUpcomingUniqueScheduledMatches('liga_mx');
      const before = db.prepare('SELECT COUNT(*) c FROM pool_matches WHERE pool_id = ?').get(pool.id).c;
      lockPoolMatches(
        pool.id,
        snapshot.seasonKey ? ligaMxMatchesForSeason(snapshot.seasonKey) : snapshot.matches
      );
      const after = db.prepare('SELECT COUNT(*) c FROM pool_matches WHERE pool_id = ?').get(pool.id).c;
      matchesAdded += Number(after) - Number(before);
      if (snapshot.matchday) {
        currentMatchday = snapshot.matchday;
        currentSeasonKey = snapshot.seasonKey;
        db.prepare('UPDATE pools SET current_season_key = ?, current_matchday = ? WHERE id = ?')
          .run(currentSeasonKey, currentMatchday, pool.id);
        matchdaysSet += 1;
      }
    }

    if (currentSeasonKey) {
      const before = db.prepare('SELECT COUNT(*) c FROM pool_matches WHERE pool_id = ?').get(pool.id).c;
      lockPoolMatches(pool.id, ligaMxMatchesForSeason(currentSeasonKey));
      const after = db.prepare('SELECT COUNT(*) c FROM pool_matches WHERE pool_id = ?').get(pool.id).c;
      matchesAdded += Number(after) - Number(before);
    }
  }

  let predictionsAdded = 0;
  for (const pool of db.prepare("SELECT * FROM pools WHERE competition_type = 'liga_mx'").all()) {
    predictionsAdded += backfillLigaMxPoolPredictions(pool);
  }

  return { pools: pools.length, matchesAdded, matchdaysSet, predictionsAdded };
}

function appendActiveWorldCupRoundToPools(poolName = null) {
  const activeRoundMatches = getUpcomingUniqueScheduledMatches('world_cup_2026').matches;
  if (!activeRoundMatches.length) return { pools: 0, matchesAdded: 0, normalizedPools: 0 };

  const pools = poolName
    ? db.prepare('SELECT id, name, competition_type FROM pools WHERE lower(name) = lower(?)').all(poolName)
    : db.prepare(`
      SELECT id, name, competition_type
      FROM pools
      WHERE competition_type = 'world_cup_2026'
         OR lower(name) = 'mundial 2026'
    `).all();

  let matchesAdded = 0;
  let normalizedPools = 0;
  for (const pool of pools) {
    if (pool.competition_type !== 'world_cup_2026' && String(pool.name || '').toLowerCase() === 'mundial 2026') {
      db.prepare("UPDATE pools SET competition_type = 'world_cup_2026' WHERE id = ?").run(pool.id);
      normalizedPools += 1;
    }
    const before = db.prepare('SELECT COUNT(*) c FROM pool_matches WHERE pool_id = ?').get(pool.id).c;
    lockPoolMatches(pool.id, activeRoundMatches);
    const after = db.prepare('SELECT COUNT(*) c FROM pool_matches WHERE pool_id = ?').get(pool.id).c;
    matchesAdded += Math.max(0, Number(after) - Number(before));
  }

  return { pools: pools.length, matchesAdded, normalizedPools };
}

function shouldRunFrequentSyncNow(now = Date.now()) {
  const live = db.prepare(`
    SELECT COUNT(*) c
    FROM matches
    WHERE external_id LIKE 'espn:%' AND status = 'live'
  `).get().c;
  if (live > 0) return true;

  const upcoming = db.prepare(`
    SELECT league, kickoff_at
    FROM matches
    WHERE external_id LIKE 'espn:%'
      AND status = 'scheduled'
      AND home_score IS NULL
      AND away_score IS NULL
  `).all();

  // Keep polling well after the expected final whistle. A rolling deploy can
  // briefly inherit the previous instance's distributed sync lock; the wider
  // window guarantees the replacement retries instead of staying stale until
  // the next six-hour schedule refresh.
  const gameWindowMs = 6 * 60 * 60 * 1000;
  const worldCupRefreshWindowMs = 48 * 60 * 60 * 1000;

  return upcoming.some((m) => {
    const kickoff = new Date(m.kickoff_at).getTime();
    return Number.isFinite(kickoff) && (
      (now >= kickoff - 15 * 60 * 1000 && now <= (kickoff + gameWindowMs))
      || (m.league === 'FIFA World Cup' && kickoff >= now && kickoff <= (now + worldCupRefreshWindowMs))
    );
  });
}

app.get('/', (req, res) => (req.session.user ? res.redirect('/dashboard') : res.redirect('/login')));

app.get('/health', (_req, res) => {
  try {
    db.prepare('SELECT 1').get();
    res.set('Cache-Control', 'no-store');
    return res.json({
      ok: true,
      version: process.env.RENDER_GIT_COMMIT || process.env.GIT_COMMIT || 'development',
      uptimeSeconds: Math.floor(process.uptime()),
      sync: lastSyncStatus,
      ligaMx: ligaMxDiagnostics(db),
    });
  } catch {
    return res.status(503).json({ ok: false });
  }
});

app.get('/ready', (_req, res) => {
  try {
    db.prepare('SELECT 1').get();
    return res.status(204).end();
  } catch {
    return res.status(503).end();
  }
});

app.get('/register', (_req, res) => res.render('register', { error: null }));
app.post('/register', registerLimiter, async (req, res) => {
  const input = parseBody(registerSchema, req.body);
  if (!input) return res.render('register', { error: 'Invalid fields. Check username/email/password format.' });
  try {
    const hash = await bcrypt.hash(input.password, 10);
    const created = db.transaction(() => {
      const role = db.prepare('SELECT COUNT(*) c FROM users').get().c === 0 ? 'admin' : 'user';
      const info = db.prepare('INSERT INTO users (name, username, email, password_hash, role) VALUES (?, ?, ?, ?, ?)')
        .run(input.name, input.username, input.email.toLowerCase(), hash, role);
      return { id: info.lastInsertRowid, role };
    })();
    const sessionUser = {
      id: created.id,
      name: input.name,
      username: input.username,
      email: input.email.toLowerCase(),
      role: created.role,
      sessionVersion: 1,
    };
    establishUserSession(req, sessionUser, (error) => {
      if (error) return res.status(500).send('Could not create session.');
      logEvent('auth.register.success', { username: input.username }, req, true);
      if (consumePendingInvite(req, res)) return;
      return res.redirect('/dashboard');
    });
  } catch {
    logEvent('auth.register.failed', { username: input.username }, req, false);
    res.render('register', { error: 'Username or email already in use.' });
  }
});

app.get('/login', (_req, res) => res.render('login', { error: null }));
app.post('/login', loginLimiter, async (req, res) => {
  const input = parseBody(loginSchema, req.body);
  if (!input) return res.render('login', { error: 'Invalid credentials.' });
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(input.username.toLowerCase());
  if (!user || !await bcrypt.compare(input.password, user.password_hash)) {
    logEvent('auth.login.failed', { username: input.username.toLowerCase() }, req, false);
    return res.render('login', { error: 'Invalid credentials.' });
  }
  const sessionUser = {
    id: user.id,
    name: user.name,
    username: user.username,
    email: user.email,
    role: user.role || 'user',
    sessionVersion: Number(user.session_version || 1),
  };
  establishUserSession(req, sessionUser, (error) => {
    if (error) return res.status(500).send('Could not create session.');
    logEvent('auth.login.success', { username: user.username }, req, true);
    if (consumePendingInvite(req, res)) return;
    return res.redirect('/dashboard');
  });
});

app.post('/logout', auth, (req, res) => req.session.destroy(() => res.redirect('/login')));

app.use(require('./services/profile')(db, auth, () => getVapidKeys(db).public_key));

app.post('/account/push/:action', auth, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const fail = (status, error) => res.status(status).json({ ok: false, error });
  try {
    if (!req.is('application/json') || !validEndpoint(req.body?.endpoint)) return fail(400, 'Suscripción no válida o proveedor no compatible.');
    const { endpoint } = req.body;
    const userId = req.session.user.id;
    switch (req.params.action) {
      case 'status': return res.json({ ok: true, enabled: pushReminders.enabled(userId, endpoint) });
      case 'subscribe': {
        const status = pushReminders.subscribe(userId, req.body);
        if (status === 200) return res.json({ ok: true });
        return fail(status, status === 409 ? 'Esta suscripción no se puede vincular a tu cuenta. Desactívala en la cuenta anterior primero.'
          : status === 429 ? 'Alcanzaste el límite de dispositivos.' : 'Suscripción no válida.');
      }
      case 'disable':
        pushReminders.disable(userId, endpoint);
        return res.json({ ok: true });
      case 'test': {
        const { status } = await pushReminders.test(userId, endpoint);
        if (status === 200) return res.json({ ok: true, delivery: 'provider_accepted' });
        if (status === 429) return fail(status, 'Espera un minuto antes de enviar otra prueba.');
        if (status === 404 || status === 410) return fail(status, 'La suscripción ya no está activa. Vuelve a activar los recordatorios.');
        return fail(status, 'El proveedor no aceptó la prueba. Intenta más tarde.');
      }
      default: return fail(404, 'Acción no disponible.');
    }
  } catch {
    console.error(JSON.stringify({ eventType: 'push.request.failed', requestId: req.requestId }));
    return fail(500, 'No se pudo completar la acción.');
  }
});

app.get('/account/password', auth, (req, res) => {
  res.render('change-password', { error: null, ok: false });
});

app.post('/account/password', auth, async (req, res) => {
  const current = String(req.body.current_password || '');
  const nextPw = String(req.body.new_password || '');
  const confirm = String(req.body.confirm_password || '');

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user.id);
  if (!user || !await bcrypt.compare(current, user.password_hash)) {
    return res.status(400).render('change-password', { error: 'Current password is incorrect.', ok: false });
  }
  if (nextPw.length < 8) {
    return res.status(400).render('change-password', { error: 'New password must be at least 8 characters.', ok: false });
  }
  if (nextPw !== confirm) {
    return res.status(400).render('change-password', { error: 'New passwords do not match.', ok: false });
  }

  const hash = await bcrypt.hash(nextPw, 10);
  db.prepare('UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?').run(hash, user.id);
  req.session.user.sessionVersion = Number(user.session_version || 1) + 1;
  return res.render('change-password', { error: null, ok: true });
});

app.get('/dashboard', auth, (req, res) => {
  const nowMs = Date.now();
  const poolsRaw = db.prepare(`
    SELECT p.*, (SELECT COUNT(*) FROM pool_members pm WHERE pm.pool_id = p.id) members
    FROM pools p
    JOIN pool_members pm ON pm.pool_id = p.id
    WHERE pm.user_id = ?
    ORDER BY p.created_at DESC
  `).all(req.session.user.id);

  const pools = poolsRaw.map((p) => {
    const poolMatches = getPoolMatches(p.id);
    const matchStats = db.prepare(`
      SELECT COUNT(*) AS total,
             SUM(CASE WHEN m.status = 'finished' THEN 1 ELSE 0 END) AS finished
      FROM pool_matches pm
      JOIN matches m ON m.id = pm.match_id
      WHERE pm.pool_id = ?
    `).get(p.id);

    const totalMatches = Number(matchStats?.total || 0);
    const finishedMatches = Number(matchStats?.finished || 0);
    const poolFinished = p.competition_type === 'liga_mx'
      ? ligaMxTournamentComplete(poolMatches) : totalMatches > 0 && finishedMatches === totalMatches;
    const standings = poolStandings(p.id);
    const matchdayWins = poolMatchdayWins(p, poolMatches);
    const myRankIndex = standings.findIndex((row) => Number(row.id) === Number(req.session.user.id));
    const predictionByMatch = new Set(db.prepare(`
      SELECT match_id
      FROM predictions
      WHERE pool_id = ? AND user_id = ?
    `).all(p.id, req.session.user.id).map((row) => Number(row.match_id)));
    const editableMatches = poolMatches.filter((match) => {
      const kickoffMs = new Date(match.kickoff_at).getTime();
      return match.status !== 'finished'
        && Number.isFinite(kickoffMs)
        && nowMs < kickoffMs - (15 * 60 * 1000);
    });
    const activeMatchday = selectActiveMatchday(poolMatches, { nowMs });
    const activeMatchIds = new Set(activeMatchday.matches.map((match) => Number(match.id)));
    const activeEditableMatches = editableMatches.filter((match) => activeMatchIds.has(Number(match.id)));
    const incompleteMatches = activeEditableMatches.filter((match) => !predictionByMatch.has(Number(match.id)));
    const nextLockMs = activeEditableMatches.length
      ? Math.min(...activeEditableMatches.map((match) => new Date(match.kickoff_at).getTime() - (15 * 60 * 1000)))
      : null;
    const rounds = groupPredictionMatches(poolMatches, p.competition_type || 'liga_mx');
    const activeRound = rounds.find((round) => round.matches.some((match) => editableMatches.some((editable) => editable.id === match.id)))
      || rounds[rounds.length - 1]
      || null;

    return {
      ...p,
      pool_finished: poolFinished,
      winner_name: poolFinished ? standings.filter(row => row.leader).map(row => row.name).join(', ') : null,
      my_rank: myRankIndex >= 0 ? standings[myRankIndex].rank : null,
      my_points: myRankIndex >= 0 ? Number(standings[myRankIndex].points || 0) : 0,
      my_matchday_wins: matchdayWins.get(Number(req.session.user.id)) || 0,
      incomplete_count: incompleteMatches.length,
      editable_count: editableMatches.length,
      next_lock_local: nextLockMs ? formatMonterrey(new Date(nextLockMs).toISOString()) : null,
      // Liga MX pools span the complete tournament. The active matchday is
      // still used to choose which predictions to edit, but it must not make
      // the pool look like a separate one-round competition on the dashboard.
      active_round_label: p.competition_type === 'liga_mx'
        ? 'Torneo completo'
        : activeRound?.label || null,
    };
  });

  const pointsDashboard = db.prepare(`
    SELECT u.id, u.name, COALESCE(SUM(pr.points), 0) AS points
    FROM pool_members mine
    JOIN pool_members pm ON pm.pool_id = mine.pool_id
    JOIN users u ON u.id = pm.user_id
    LEFT JOIN predictions pr ON pr.pool_id = pm.pool_id AND pr.user_id = pm.user_id
    WHERE mine.user_id = ?
    GROUP BY u.id, u.name
    ORDER BY points DESC, u.name ASC
  `).all(req.session.user.id);

  const ligaMxView = getUpcomingUniqueScheduledMatches('liga_mx');
  const championsView = getUpcomingUniqueScheduledMatches('champions_league');
  const worldCupView = getUpcomingUniqueScheduledMatches('world_cup_2026');
  const nextMatches = ligaMxView.matches.map((m) => ({
    ...m,
    kickoff_local: formatMonterrey(m.kickoff_at),
  }));
  const championsMatches = championsView.matches.map((m) => ({
    ...m,
    kickoff_local: formatMonterrey(m.kickoff_at),
  }));
  const worldCupMatches = worldCupView.matches.map((m) => ({
    ...m,
    kickoff_local: formatMonterrey(m.kickoff_at),
  }));
  res.render('dashboard', {
    pools,
    pointsDashboard,
    nextMatches,
    jornadaNumber: ligaMxView.roundNumber,
    jornadaLabel: ligaMxView.roundNumber ? ligaMxRoundLabel(ligaMxView.roundNumber) : null,
    championsMatches,
    championsRoundNumber: championsView.roundNumber,
    worldCupMatches,
    worldCupMatchCount: worldCupView.roundNumber,
    isAdmin: req.session.user.role === 'admin',
    competitionLabel,
    competitionLogo,
  });
});

app.use('/admin', adminLimiter);

app.get('/admin/users', admin, (req, res) => {
  const users = db.prepare(`
    SELECT u.id, u.name, u.username, u.email, u.role, u.created_at,
           (SELECT COUNT(*) FROM pool_members pm WHERE pm.user_id = u.id) pool_count
    FROM users u
    ORDER BY u.created_at DESC
  `).all();

  const memberships = db.prepare(`
    SELECT pm.user_id, pm.pool_id, p.name AS pool_name, p.code AS pool_code
    FROM pool_members pm
    JOIN pools p ON p.id = pm.pool_id
    ORDER BY p.created_at DESC
  `).all();

  const pools = db.prepare(`
    SELECT p.id, p.name, p.code, p.competition_type, p.created_at,
           owner.name AS owner_name,
           (SELECT COUNT(*) FROM pool_members pm WHERE pm.pool_id = p.id) AS members
    FROM pools p
    LEFT JOIN users owner ON owner.id = p.owner_id
    ORDER BY p.created_at DESC
  `).all();

  const poolsByUser = new Map();
  memberships.forEach((m) => {
    if (!poolsByUser.has(m.user_id)) poolsByUser.set(m.user_id, []);
    poolsByUser.get(m.user_id).push(m);
  });

  const errorMessages = {
    invalid: 'Invalid fields. Username must be 3-30 lowercase letters, numbers, or underscores. Password must be at least 8 characters.',
    duplicate: 'Username or email already in use.',
  };

  res.render('admin-users', {
    users,
    me: req.session.user,
    poolsByUser,
    pools,
    createdUser: typeof req.query.created === 'string' ? req.query.created : null,
    error: errorMessages[req.query.error] || null,
  });
});

app.post('/admin/users/create', admin, async (req, res) => {
  const input = parseBody(adminCreateUserSchema, req.body);
  if (!input) return res.redirect('/admin/users?error=invalid');

  try {
    const hash = await bcrypt.hash(input.password, 10);
    const info = db.prepare('INSERT INTO users (name, username, email, password_hash, role) VALUES (?, ?, ?, ?, ?)')
      .run(input.name, input.username, input.email.toLowerCase(), hash, input.role);
    logEvent('admin.user.create', { targetUserId: info.lastInsertRowid, username: input.username, role: input.role }, req, true);
    res.redirect(`/admin/users?created=${encodeURIComponent(input.username)}`);
  } catch {
    logEvent('admin.user.create.failed', { username: input.username, role: input.role }, req, false);
    res.redirect('/admin/users?error=duplicate');
  }
});

app.post('/admin/users/:id/role', admin, (req, res) => {
  const id = Number(req.params.id);
  const role = req.body.role === 'admin' ? 'admin' : 'user';
  if (!Number.isInteger(id)) return res.redirect('/admin/users');
  const target = db.prepare('SELECT id, role FROM users WHERE id = ?').get(id);
  if (!target) return res.redirect('/admin/users');
  if (role === 'user' && target.role === 'admin') {
    const adminCount = db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin'").get().c;
    if (id === req.session.user.id || adminCount <= 1) return res.status(409).send('Cannot remove the last or current administrator.');
  }
  db.prepare('UPDATE users SET role = ?, session_version = session_version + 1 WHERE id = ?').run(role, id);
  logEvent('admin.user.role', { targetUserId: id, role }, req, true);
  res.redirect('/admin/users');
});

app.post('/admin/users/:id/delete', admin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id === req.session.user.id) return res.redirect('/admin/users');

  const tx = db.transaction(() => {
    const ownedPoolIds = db.prepare('SELECT id FROM pools WHERE owner_id = ?').all(id).map((row) => row.id);
    for (const poolId of ownedPoolIds) {
      db.prepare('DELETE FROM predictions WHERE pool_id = ?').run(poolId);
      db.prepare('DELETE FROM pool_matches WHERE pool_id = ?').run(poolId);
      db.prepare('DELETE FROM pool_members WHERE pool_id = ?').run(poolId);
      db.prepare('DELETE FROM pools WHERE id = ?').run(poolId);
    }

    db.prepare('DELETE FROM predictions WHERE user_id = ?').run(id);
    db.prepare('DELETE FROM pool_members WHERE user_id = ?').run(id);
    db.prepare('DELETE FROM users WHERE id = ?').run(id);
  });
  tx();
  logEvent('admin.user.delete', { targetUserId: id }, req, true);
  res.redirect('/admin/users');
});

app.post('/admin/users/:id/reset-password', admin, async (req, res) => {
  const id = Number(req.params.id);
  const newPassword = String(req.body.new_password || '');
  if (!Number.isInteger(id) || newPassword.length < 8) return res.redirect('/admin/users');
  const hash = await bcrypt.hash(newPassword, 10);
  db.prepare('UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?').run(hash, id);
  logEvent('admin.user.reset_password', { targetUserId: id }, req, true);
  res.redirect('/admin/users');
});

app.post('/admin/pools/:poolId/users/:userId/remove', admin, (req, res) => {
  const poolId = Number(req.params.poolId);
  const userId = Number(req.params.userId);
  if (!Number.isInteger(poolId) || !Number.isInteger(userId)) return res.redirect('/admin/users');

  db.prepare('DELETE FROM predictions WHERE pool_id = ? AND user_id = ?').run(poolId, userId);
  db.prepare('DELETE FROM pool_members WHERE pool_id = ? AND user_id = ?').run(poolId, userId);
  logEvent('admin.pool.remove_member', { poolId, userId }, req, true);
  res.redirect('/admin/users');
});

app.post('/admin/pools/:poolId/delete', admin, (req, res) => {
  const poolId = Number(req.params.poolId);
  if (!Number.isInteger(poolId)) return res.redirect('/admin/users');

  const tx = db.transaction(() => {
    db.prepare('DELETE FROM predictions WHERE pool_id = ?').run(poolId);
    db.prepare('DELETE FROM pool_matches WHERE pool_id = ?').run(poolId);
    db.prepare('DELETE FROM pool_members WHERE pool_id = ?').run(poolId);
    db.prepare('DELETE FROM pools WHERE id = ?').run(poolId);
  });
  tx();
  logEvent('admin.pool.delete', { poolId }, req, true);
  res.redirect('/admin/users');
});

app.post('/pools/create', auth, (req, res) => {
  const input = parseBody(createPoolSchema, req.body);
  if (!input) return res.redirect('/dashboard');
  const poolCode = code();
  const competitionType = input.competition_type || 'liga_mx';
  const snapshot = getUpcomingUniqueScheduledMatches(competitionType);

  const tx = db.transaction(() => {
    const info = db.prepare(`
      INSERT INTO pools (name, code, owner_id, competition_type, current_matchday, current_season_key)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      input.name,
      poolCode,
      req.session.user.id,
      competitionType,
      competitionType === 'liga_mx' ? snapshot.matchday : null,
      competitionType === 'liga_mx' ? snapshot.seasonKey : null
    );
    db.prepare('INSERT INTO pool_members (pool_id, user_id) VALUES (?, ?)').run(info.lastInsertRowid, req.session.user.id);
    const poolMatches = competitionType === 'liga_mx' && snapshot.seasonKey
      ? ligaMxMatchesForSeason(snapshot.seasonKey)
      : snapshot.matches;
    lockPoolMatches(info.lastInsertRowid, poolMatches);
  });
  tx();
  logEvent('pool.create', { poolName: input.name, poolCode, competitionType }, req, true);
  res.redirect('/dashboard');
});

app.post('/pools/join', auth, (req, res) => {
  const input = parseBody(joinPoolSchema, req.body);
  if (!input) return res.redirect('/dashboard');
  const pool = db.prepare('SELECT * FROM pools WHERE code = ?').get(input.code.trim().toUpperCase());
  if (!pool) return res.redirect('/dashboard');
  db.prepare('INSERT OR IGNORE INTO pool_members (pool_id, user_id) VALUES (?, ?)').run(pool.id, req.session.user.id);
  logEvent('pool.join', { poolId: pool.id, poolCode: pool.code }, req, true);
  res.redirect(`/pools/${pool.id}`);
});

app.get(['/invite/:code', '/join/:code'], (req, res) => {
  const inviteCode = String(req.params.code || '').trim().toUpperCase();
  const pool = db.prepare('SELECT * FROM pools WHERE code = ?').get(inviteCode);
  if (!pool) return res.status(404).send('Invite link not valid.');

  if (!req.session.user) {
    req.session.pendingInviteCode = inviteCode;
    const baseUrl = publicBaseUrl(req);
    const inviteUrl = `${baseUrl}/invite/${inviteCode}`;
    const logoPath = competitionLogo(pool.competition_type);
    const ogImage = `${baseUrl}${logoPath}`;
    return res.render('invite-public', { pool, inviteUrl, ogImage, logoPath });
  }

  const baseUrl = publicBaseUrl(req);
  const inviteUrl = `${baseUrl}/invite/${inviteCode}`;
  const logoPath = competitionLogo(pool.competition_type);
  const ogImage = `${baseUrl}${logoPath}`;
  return res.render('invite-public', { pool, inviteUrl, ogImage, logoPath });
});

app.post(['/invite/:code', '/join/:code'], auth, (req, res) => {
  const inviteCode = String(req.params.code || '').trim().toUpperCase();
  const pool = db.prepare('SELECT * FROM pools WHERE code = ?').get(inviteCode);
  if (!pool) return res.status(404).send('Invite link not valid.');
  db.prepare('INSERT OR IGNORE INTO pool_members (pool_id, user_id) VALUES (?, ?)').run(pool.id, req.session.user.id);
  logEvent('pool.join_invite', { poolId: pool.id, poolCode: pool.code }, req, true);
  return res.redirect(`/pools/${pool.id}`);
});

app.get('/pools/:id', auth, (req, res) => {
  const pool = db.prepare('SELECT * FROM pools WHERE id = ?').get(req.params.id);
  if (!pool) return res.status(404).send('Pool not found');

  const isMember = db.prepare('SELECT 1 FROM pool_members WHERE pool_id = ? AND user_id = ?').get(pool.id, req.session.user.id);
  if (!isMember) return res.status(403).send('Join this pool first.');

  const matches = ensurePoolMatches(pool);

  const nowMs = Date.now();
  const poolFinished = pool.competition_type === 'liga_mx'
    ? ligaMxTournamentComplete(matches) : matches.length > 0 && matches.every((m) => m.status === 'finished');
  const canViewOthersPicks = matches.some((m) => matchHasStarted(m, nowMs));
  const editableMatches = matches.filter((m) => !matchHasStarted(m, nowMs));
  const predictionRounds = groupPredictionMatches(editableMatches, pool.competition_type || 'liga_mx');
  const requestedRound = String(req.query.round || '');
  const selectedPredictionRound = predictionRounds.find((round) => round.key === requestedRound)
    || predictionRounds.find((round) => round.matches.some((match) => {
      const lockMs = new Date(match.kickoff_at).getTime() - (15 * 60 * 1000);
      return Number.isFinite(lockMs) && nowMs < lockMs;
    }))
    || predictionRounds[0]
    || { key: '', label: '', matches: [] };
  const visibleMatches = selectedPredictionRound.matches.map((m) => ({
    ...m,
    kickoff_local: formatMonterrey(m.kickoff_at),
  }));
  const preds = db.prepare('SELECT * FROM predictions WHERE pool_id = ? AND user_id = ?').all(pool.id, req.session.user.id);
  const predByMatch = new Map(preds.map((p) => [p.match_id, p]));
  const standings = poolStandings(pool.id);
  const matchdayWins = poolMatchdayWins(pool, matches);
  standings.forEach((row) => {
    row.matchday_wins = matchdayWins.get(Number(row.id)) || 0;
  });
  const matchdayStandings = poolMatchdayStandings(pool, matches, nowMs);
  const pointsProgression = poolPointsProgression(pool, matches);
  const roundOf32Matches = pool.competition_type === 'world_cup_2026'
    ? worldCupRoundMatches(matches, 'round_of_32')
    : [];
  const roundOf32PointsProgression = roundOf32Matches.length
    ? poolPointsProgression(pool, roundOf32Matches, { startAtFirstMatch: true })
    : null;
  const knockoutCircle = pool.competition_type === 'world_cup_2026'
    ? buildWorldCupKnockoutCircle(matches)
    : null;
  const inviteLink = `${publicBaseUrl(req)}/invite/${pool.code}`;

  res.render('pool', {
    pool,
    matches: visibleMatches,
    predictionRounds,
    selectedPredictionRound,
    predByMatch,
    standings,
    matchdayStandings,
    pointsProgression,
    roundOf32PointsProgression,
    knockoutCircle,
    poolFinished,
    canViewOthersPicks,
    nowMs,
    inviteLink,
    competitionLogo,
  });
});

app.get('/pools/:id/pronosticos', auth, (req, res) => {
  const pool = db.prepare('SELECT * FROM pools WHERE id = ?').get(req.params.id);
  if (!pool) return res.status(404).send('Pool not found');

  const viewerMember = db.prepare('SELECT 1 FROM pool_members WHERE pool_id = ? AND user_id = ?').get(pool.id, req.session.user.id);
  if (!viewerMember) return res.status(403).send('Join this pool first.');

  const matches = ensurePoolMatches(pool);

  const nowMs = Date.now();
  if (!matches.some((match) => matchHasStarted(match, nowMs))) {
    return res.redirect(`/pools/${pool.id}`);
  }

  const rounds = groupPredictionMatches(matches, pool.competition_type || 'liga_mx');
  const requestedRound = String(req.query.round || '');
  const activeMatchday = selectActiveMatchday(matches, { nowMs });
  const activeMatchIds = new Set(activeMatchday.matches.map((match) => Number(match.id)));
  const activeRound = rounds.find((round) => (
    round.matches.some((match) => activeMatchIds.has(Number(match.id)))
  ));
  const selectedRound = rounds.find((round) => round.key === requestedRound) || activeRound || rounds[0] || {
    key: '1',
    label: 'Jornada 1',
    matches: [],
  };
  const selectedMatchIds = selectedRound.matches.map((match) => match.id);

  const standings = poolStandings(pool.id, selectedMatchIds);
  const predictions = selectedMatchIds.length
    ? db.prepare(`
      SELECT *
      FROM predictions
      WHERE pool_id = ?
        AND match_id IN (${selectedMatchIds.map(() => '?').join(',')})
    `).all(pool.id, ...selectedMatchIds)
    : [];
  const predictionByUserMatch = new Map(
    predictions.map((prediction) => [`${prediction.user_id}:${prediction.match_id}`, prediction])
  );
  const rows = standings
    .map((member) => ({
      ...member,
      predictions: selectedRound.matches.map((match) => {
        const revealPrediction = matchHasStarted(match, nowMs);
        const prediction = predictionByUserMatch.get(`${member.id}:${match.id}`) || null;
        return {
          prediction: revealPrediction ? prediction : null,
          hidden: !revealPrediction,
          status: predictionStatus(prediction, match),
        };
      }),
    }));

  const roundMatches = selectedRound.matches.map((match) => ({
    ...match,
    kickoff_local: formatMonterrey(match.kickoff_at),
  }));

  res.render('predictions-dashboard', {
    pool,
    rounds,
    selectedRound,
    matches: roundMatches,
    rows,
    roundComplete: roundMatches.length > 0 && roundMatches.every(m => m.status === 'finished' && m.home_score !== null && m.away_score !== null),
    competitionLogo,
  });
});

app.get('/pools/:id/knockout', auth, (req, res) => {
  const pool = db.prepare('SELECT * FROM pools WHERE id = ?').get(req.params.id);
  if (!pool) return res.status(404).send('Pool not found');

  const isMember = db.prepare('SELECT 1 FROM pool_members WHERE pool_id = ? AND user_id = ?').get(pool.id, req.session.user.id);
  if (!isMember) return res.status(403).send('Join this pool first.');
  if ((pool.competition_type || 'liga_mx') !== 'world_cup_2026') return res.redirect(`/pools/${pool.id}`);

  const matches = ensurePoolMatches(pool);
  const knockoutCircle = buildWorldCupKnockoutCircle(matches);
  if (!knockoutCircle) return res.redirect(`/pools/${pool.id}`);

  res.render('knockout', { pool, knockoutCircle, competitionLogo });
});

app.get('/pools/:id/users/:userId/picks', auth, (req, res) => {
  const pool = db.prepare('SELECT * FROM pools WHERE id = ?').get(req.params.id);
  if (!pool) return res.status(404).send('Pool not found');

  const viewerMember = db.prepare('SELECT 1 FROM pool_members WHERE pool_id = ? AND user_id = ?').get(pool.id, req.session.user.id);
  if (!viewerMember) return res.status(403).send('Join this pool first.');

  const targetUserId = Number(req.params.userId);
  if (!Number.isInteger(targetUserId)) return res.status(400).send('Invalid user');

  const targetMember = db.prepare('SELECT u.id, u.name FROM pool_members pm JOIN users u ON u.id = pm.user_id WHERE pm.pool_id = ? AND pm.user_id = ?').get(pool.id, targetUserId);
  if (!targetMember) return res.status(404).send('User is not in this pool.');

  const matches = ensurePoolMatches(pool);

  const nowMs = Date.now();
  if (targetUserId !== req.session.user.id && !matches.some((match) => matchHasStarted(match, nowMs))) {
    return res.redirect(`/pools/${pool.id}`);
  }

  const picks = db.prepare('SELECT * FROM predictions WHERE pool_id = ? AND user_id = ?').all(pool.id, targetUserId);
  const pickByMatch = new Map(picks.map((p) => [p.match_id, p]));

  const rows = matches
    .filter((m) => targetUserId === req.session.user.id || matchHasStarted(m, nowMs))
    .map((m) => ({
      ...m,
      kickoff_local: formatMonterrey(m.kickoff_at),
      pick: pickByMatch.get(m.id) || null,
    }));

  res.render('pool-user-picks', { pool, targetMember, rows, competitionLogo });
});

app.post('/pools/:id/predictions/:matchId', auth, (req, res) => {
  const poolId = Number(req.params.id);
  const matchId = Number(req.params.matchId);
  const input = parseBody(predictionSchema, req.body);
  if (!input) {
    return res.status(400).json({ ok: false, error: 'Invalid score.' });
  }
  const predHome = input.pred_home;
  const predAway = input.pred_away;

  const member = db.prepare('SELECT 1 FROM pool_members WHERE pool_id = ? AND user_id = ?').get(poolId, req.session.user.id);
  const poolMatch = db.prepare('SELECT 1 FROM pool_matches WHERE pool_id = ? AND match_id = ?').get(poolId, matchId);
  const match = db.prepare('SELECT * FROM matches WHERE id = ?').get(matchId);
  if (!member || !poolMatch || !match) return res.status(403).json({ ok: false, error: 'Match is not part of this pool.' });

  const kickoffMs = new Date(match.kickoff_at).getTime();
  const lockMs = kickoffMs - (15 * 60 * 1000);
  if (!Number.isFinite(kickoffMs) || Date.now() >= lockMs) {
    return res.status(403).json({ ok: false, error: 'Predictions are locked 15 minutes before kickoff.' });
  }

  db.prepare(`
    INSERT INTO predictions (pool_id, user_id, match_id, pred_home, pred_away)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(pool_id, user_id, match_id)
    DO UPDATE SET pred_home = excluded.pred_home, pred_away = excluded.pred_away, updated_at = CURRENT_TIMESTAMP
  `).run(poolId, req.session.user.id, matchId, predHome, predAway);

  if (match.status === 'finished') recalcPointsForMatch(matchId);

  res.json({ ok: true });
});

app.post('/pools/:id/predictions', auth, (req, res) => {
  const poolId = Number(req.params.id);
  const input = parseBody(batchPredictionsSchema, req.body);
  if (!Number.isInteger(poolId) || !input) {
    return res.status(400).json({ ok: false, error: 'Invalid predictions.' });
  }

  const member = db.prepare('SELECT 1 FROM pool_members WHERE pool_id = ? AND user_id = ?').get(poolId, req.session.user.id);
  if (!member) return res.status(403).json({ ok: false, error: 'Join this pool first.' });

  const uniqueIds = new Set(input.predictions.map((prediction) => prediction.match_id));
  if (uniqueIds.size !== input.predictions.length) {
    return res.status(400).json({ ok: false, error: 'Duplicate matches are not allowed.' });
  }

  const matchStmt = db.prepare(`
    SELECT m.*
    FROM pool_matches pm
    JOIN matches m ON m.id = pm.match_id
    WHERE pm.pool_id = ? AND m.id = ?
  `);
  const rows = input.predictions.map((prediction) => ({
    prediction,
    match: matchStmt.get(poolId, prediction.match_id),
  }));
  const invalid = rows.find(({ match }) => {
    if (!match) return true;
    const kickoffMs = new Date(match.kickoff_at).getTime();
    return match.status === 'finished'
      || !Number.isFinite(kickoffMs)
      || Date.now() >= kickoffMs - (15 * 60 * 1000);
  });
  if (invalid) {
    return res.status(403).json({ ok: false, error: 'Uno o más partidos ya cerraron. Actualiza la página y vuelve a intentarlo.' });
  }

  const upsert = db.prepare(`
    INSERT INTO predictions (pool_id, user_id, match_id, pred_home, pred_away)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(pool_id, user_id, match_id)
    DO UPDATE SET pred_home = excluded.pred_home, pred_away = excluded.pred_away, updated_at = CURRENT_TIMESTAMP
  `);
  db.transaction(() => {
    for (const { prediction } of rows) {
      upsert.run(poolId, req.session.user.id, prediction.match_id, prediction.pred_home, prediction.pred_away);
    }
  })();

  logEvent('predictions.batch_save', { poolId, count: rows.length }, req, true);
  return res.json({ ok: true, saved: rows.length });
});

// admin endpoint for manual final score entry
app.post('/admin/matches/:id/final', (req, res) => {
  if (!isAllowedAdminSource(req) || !isAdminKeyValid(req.headers['x-admin-key'])) {
    logEvent('admin.final_score.denied', { matchId: Number(req.params.id) }, req, false);
    return res.status(401).json({ ok: false });
  }
  const home = Number(req.body.home_score);
  const away = Number(req.body.away_score);
  if (!Number.isInteger(home) || !Number.isInteger(away) || home < 0 || away < 0) {
    return res.status(400).json({ ok: false, error: 'Invalid score.' });
  }
  const homePenalty = req.body.home_penalty_score === undefined || req.body.home_penalty_score === ''
    ? null
    : Number(req.body.home_penalty_score);
  const awayPenalty = req.body.away_penalty_score === undefined || req.body.away_penalty_score === ''
    ? null
    : Number(req.body.away_penalty_score);
  if (
    (homePenalty !== null && (!Number.isInteger(homePenalty) || homePenalty < 0))
    || (awayPenalty !== null && (!Number.isInteger(awayPenalty) || awayPenalty < 0))
  ) {
    return res.status(400).json({ ok: false, error: 'Invalid penalty score.' });
  }

  const requestedWinner = req.body.winner_side === 'home' || req.body.winner_side === 'away' ? req.body.winner_side : null;
  const winnerSide = home > away ? 'home' : away > home ? 'away' : requestedWinner;
  db.prepare(`
    UPDATE matches
    SET home_score = ?, away_score = ?, home_penalty_score = ?, away_penalty_score = ?, winner_side = ?, status = 'finished'
    WHERE id = ?
  `).run(home, away, homePenalty, awayPenalty, winnerSide, req.params.id);
  recalcPointsForMatch(Number(req.params.id));
  logEvent('admin.final_score.ok', { matchId: Number(req.params.id), home, away, homePenalty, awayPenalty, winnerSide }, req, true);
  res.json({ ok: true });
});

let syncInProgress = false;
const syncLockOwner = `${process.pid}:${crypto.randomUUID()}`;

function acquireSyncLock(ttlMs = 10 * 60 * 1000) {
  const now = Date.now();
  const result = db.prepare(`
    INSERT INTO job_locks (name, owner, locked_until)
    VALUES ('score-sync', ?, ?)
    ON CONFLICT(name) DO UPDATE SET
      owner = excluded.owner,
      locked_until = excluded.locked_until
    WHERE job_locks.locked_until < ?
  `).run(syncLockOwner, now + ttlMs, now);
  return result.changes === 1;
}

function releaseSyncLock() {
  db.prepare("DELETE FROM job_locks WHERE name = 'score-sync' AND owner = ?").run(syncLockOwner);
}

async function runFullSync(trigger = 'manual', overrides = {}) {
  if (syncInProgress) return { ok: false, skipped: true, reason: 'sync_in_progress' };
  if (!acquireSyncLock()) return { ok: false, skipped: true, reason: 'distributed_sync_in_progress' };
  syncInProgress = true;
  try {
    const jobs = [
      ['ligaMx', overrides.ligaMx || syncLigaMxScores],
      ['champions', overrides.champions || syncChampionsLeagueScores],
      ['worldCup', overrides.worldCup || syncWorldCupScores],
    ];
    const settled = await Promise.allSettled(jobs.map(([, run]) => run()));
    const result = { ok: true, trigger, errors: [] };

    settled.forEach((outcome, index) => {
      const key = jobs[index][0];
      if (outcome.status === 'fulfilled') result[key] = outcome.value;
      else {
        result.ok = false;
        result.errors.push({ competition: key, error: outcome.reason?.message || String(outcome.reason) });
      }
    });

    if (result.ligaMx) result.ligaMxPools = reconcileLigaMxPools();
    if (result.worldCup) result.worldCupPools = appendActiveWorldCupRoundToPools();
    return result;
  } finally {
    syncInProgress = false;
    releaseSyncLock();
  }
}

app.post('/admin/sync', async (req, res) => {
  if (!isAllowedAdminSource(req) || !isAdminKeyValid(req.headers['x-admin-key'])) {
    logEvent('admin.sync.denied', {}, req, false);
    return res.status(401).json({ ok: false });
  }
  try {
    const result = await runFullSync('admin');
    if (result.skipped) return res.status(409).json(result);
    logEvent(result.ok ? 'admin.sync.ok' : 'admin.sync.partial', {
      ligaMxUpdated: result.ligaMx?.updated || 0,
      championsUpdated: result.champions?.updated || 0,
      worldCupUpdated: result.worldCup?.updated || 0,
      ligaMxPools: result.ligaMxPools,
      worldCupPools: result.worldCupPools,
    }, req, true);
    return res.status(result.ok ? 200 : (result.errors.length === 3 ? 502 : 207)).json(result);
  } catch (e) {
    logEvent('admin.sync.failed', { error: e.message }, req, false);
    return res.status(500).json({ ok: false, error: e.message });
  }
});

async function runLoggedSync(trigger) {
  try {
    const result = await runFullSync(trigger);
    if (result.skipped) {
      lastSyncStatus = {
        completedAt: new Date().toISOString(),
        trigger,
        ok: false,
        skipped: true,
        reason: result.reason,
      };
      return result;
    }
    lastSyncStatus = {
      completedAt: new Date().toISOString(),
      trigger,
      ok: result.ok,
      skipped: false,
      ligaMx: result.ligaMx ? {
        total: result.ligaMx.total,
        updated: result.ligaMx.updated,
        finished: result.ligaMx.finished,
      } : null,
      errors: result.errors.map(({ competition, error }) => ({
        competition,
        error: String(error || 'unknown_error').slice(0, 240),
      })),
      ligaMxPools: result.ligaMxPools || null,
    };
    logEvent(`sync.${trigger}.${result.ok ? 'ok' : 'partial'}`, {
      ligaMxUpdated: result.ligaMx?.updated || 0,
      championsUpdated: result.champions?.updated || 0,
      worldCupUpdated: result.worldCup?.updated || 0,
      ligaMxPools: result.ligaMxPools,
      worldCupPools: result.worldCupPools,
    }, null, true);
    return result;
  } catch (error) {
    lastSyncStatus = {
      completedAt: new Date().toISOString(),
      trigger,
      ok: false,
      skipped: false,
      error: 'sync_failed',
    };
    logEvent(`sync.${trigger}.failed`, { error: error.message }, null, false);
    return null;
  }
}

function startBackgroundJobs() {
  cron.schedule('* * * * *', async () => {
    try {
      const result = await pushReminders.run();
      if (result.accepted || result.expired || result.failed || result.retrying) console.log(JSON.stringify({ eventType: 'push.reminders', ...result }));
    } catch {
      console.error(JSON.stringify({ eventType: 'push.reminders.failed' }));
    }
  });
  cron.schedule('* * * * *', async () => {
    if (shouldRunFrequentSyncNow()) await runLoggedSync('live');
  });

  // Discover published semifinal/final fixtures even between phases, when no
  // known game exists to activate the minute-by-minute live poll.
  cron.schedule('*/15 * * * *', () => runLoggedSync('scheduled'));

  cron.schedule('*/15 * * * *', () => {
    const now = Date.now();
    db.prepare('DELETE FROM rate_limits WHERE reset_at < ?').run(now - 5 * 60 * 1000);
    db.prepare('DELETE FROM sessions_store WHERE expires_at < ?').run(now);
    db.prepare("DELETE FROM audit_events WHERE created_at < datetime('now', '-90 days')").run();
  });

  return runLoggedSync('startup');
}

app.use((req, res) => {
  if (req.accepts('json') && !req.accepts('html')) {
    return res.status(404).json({ ok: false, error: 'Not found.', requestId: req.requestId });
  }
  return res.status(404).send('Not found.');
});

app.use((error, req, res, _next) => {
  const pushRequest = /^\/account\/push(?:\/|$)/i.test(req.path);
  console.error(JSON.stringify({
    ts: new Date().toISOString(),
    eventType: 'request.error',
    requestId: req.requestId,
    method: req.method,
    path: pushRequest ? '/account/push' : req.path,
    error: pushRequest ? 'push_request_error' : (error?.message || String(error)),
  }));
  if (res.headersSent) return;
  const status = error?.status === 400 || error?.type === 'entity.parse.failed' ? 400 : 500;
  if (req.accepts('json') && !req.accepts('html')) {
    return res.status(status).json({
      ok: false,
      error: status === 400 ? 'Invalid request.' : 'Internal server error.',
      requestId: req.requestId,
    });
  }
  return res.status(status).send(status === 400 ? 'Invalid request.' : 'Internal server error.');
});

let server;
if (require.main === module) {
  startBackgroundJobs();
  server = app.listen(PORT, () => console.log(`LaKiniela running on http://localhost:${PORT}`));
  server.requestTimeout = 30_000;
  server.headersTimeout = 31_000;
  server.keepAliveTimeout = 5_000;

  const shutdown = (signal) => {
    console.log(JSON.stringify({ ts: new Date().toISOString(), eventType: 'server.shutdown', signal }));
    server.close(() => {
      db.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
}

module.exports = { app, runFullSync, reconcileLigaMxPools, shouldRunFrequentSyncNow, startBackgroundJobs };
