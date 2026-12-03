const { createHash, randomUUID, ECDH } = require('node:crypto');
const https = require('node:https');
const webPush = require('web-push');
const { groupPredictionMatches } = require('./predictions-dashboard');
const { poolFixtureKey, preferPoolFixture } = require('./pool-fixture-identity');

const MINUTE = 60_000;
const LEAD = 60 * MINUTE;
const PICK_LOCK = 15 * MINUTE;
const REQUEST_TIMEOUT = 6500;
const JOB_BUDGET = 45_000;
const MAX_ATTEMPTS = 3;
const TOKEN = '[A-Za-z0-9_~.:-]+';
const PROVIDERS = new Map([
  ['fcm.googleapis.com', new RegExp(`^/(?:fcm/send|wp)/${TOKEN}$`)],
  ['updates.push.services.mozilla.com', new RegExp(`^/wpush/v[12]/${TOKEN}$`)],
]);

function validEndpoint(endpoint) {
  if (typeof endpoint !== 'string' || endpoint.length > 2048) return false;
  // Validate the original string (URL parsing would normalize ports and path segments).
  const parts = /^https:\/\/([a-z0-9.-]+)(\/[A-Za-z0-9_~./:-]+)$/.exec(endpoint);
  if (!parts || parts[0] !== endpoint || /(?:^|\/)\.{1,2}(?:\/|$)/.test(parts[2])) return false;
  const [, host, pathname] = parts;
  if (/^[a-z0-9-]+\.push\.apple\.com$/.test(host)) return new RegExp(`^/${TOKEN}$`).test(pathname);
  return PROVIDERS.get(host)?.test(pathname) === true;
}

function decodeKey(value, bytes) {
  if (typeof value !== 'string' || value.length !== Math.ceil(bytes * 8 / 6) || !/^[\w-]+$/.test(value)) return null;
  const key = Buffer.from(value, 'base64url');
  return key.length === bytes && key.toString('base64url') === value ? key : null;
}

function validSubscription(input, now) {
  if (!input || !validEndpoint(input.endpoint)) return false;
  if (input.expirationTime != null && (!Number.isSafeInteger(input.expirationTime) || input.expirationTime <= now)) return false;
  const key = decodeKey(input.keys?.p256dh, 65);
  if (!key || key[0] !== 4 || !decodeKey(input.keys?.auth, 16)) return false;
  try { ECDH.convertKey(key, 'prime256v1'); return true; } catch { return false; }
}

function getVapidKeys(db) {
  const read = db.prepare('SELECT public_key, private_key FROM push_vapid WHERE id = 1');
  const existing = read.get();
  if (existing) return existing;
  const keys = webPush.generateVAPIDKeys();
  db.prepare('INSERT OR IGNORE INTO push_vapid (id, public_key, private_key) VALUES (1, ?, ?)').run(keys.publicKey, keys.privateKey);
  return read.get();
}

function providerSender(db) {
  return async (row, payload, options) => {
    // Recheck at the network boundary; do not trust historical database contents.
    if (!validEndpoint(row.endpoint)) return { statusCode: 400 };
    const { public_key: publicKey, private_key: privateKey } = getVapidKeys(db);
    const details = webPush.generateRequestDetails({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, JSON.stringify(payload), {
      ...options, vapidDetails: { subject: 'https://lakiniela.onrender.com', publicKey, privateKey },
    });
    // Native HTTPS does not follow redirects. Use an absolute deadline covering DNS,
    // TLS and response headers, rather than a socket inactivity timeout.
    return new Promise((resolve, reject) => {
      const req = https.request(details.endpoint, { method: details.method, headers: details.headers, agent: false, signal: AbortSignal.timeout(REQUEST_TIMEOUT) }, res => {
        resolve({ statusCode: res.statusCode, retryAfter: res.headers['retry-after'] });
        // Providers need only send headers; do not buffer or log the response body.
        res.destroy();
      });
      req.once('error', reject);
      req.end(details.body);
    });
  };
}

function createReminders(db, { send = providerSender(db), now = Date.now } = {}) {
  const find = db.prepare('SELECT * FROM push_subscriptions WHERE user_id = ? AND endpoint = ? AND (expires_at IS NULL OR expires_at > ?)');
  const remove = db.prepare('DELETE FROM push_subscriptions WHERE id = ?');
  const prune = db.prepare('DELETE FROM push_subscriptions WHERE expires_at <= ?');
  const subscribe = db.transaction((userId, input) => {
    const time = now();
    if (!validSubscription(input, time)) return 400;
    prune.run(time);
    const old = db.prepare('SELECT * FROM push_subscriptions WHERE endpoint = ?').get(input.endpoint);
    if (old) return (old.user_id === userId && old.auth === input.keys.auth && old.p256dh === input.keys.p256dh) ? 200 : 409;
    if (db.prepare('SELECT COUNT(*) n FROM push_subscriptions WHERE user_id = ?').get(userId).n >= 10) return 429;
    db.prepare('INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth, expires_at) VALUES (?, ?, ?, ?, ?)')
      .run(userId, input.endpoint, input.keys.p256dh, input.keys.auth, input.expirationTime ?? null);
    return 200;
  });
  async function deliver(row, payload, options) {
    let result;
    try { result = await send(row, payload, options); } catch { return { retry: true }; }
    const status = result?.statusCode;
    if (status === 404 || status === 410) {
      remove.run(row.id);
      return { expired: true };
    }
    return { accepted: status >= 200 && status < 300, retry: status === 429 || status >= 500, retryAfter: result?.retryAfter };
  }

  const claimTest = db.transaction((row, time) => {
    // Also rate-limit across devices (including newly registered devices).
    const result = db.prepare(`INSERT INTO rate_limits(scope, subject, count, reset_at) VALUES ('push-test', ?, 1, ?)
      ON CONFLICT(scope, subject) DO UPDATE SET count = 1, reset_at = excluded.reset_at WHERE rate_limits.reset_at <= ?`)
      .run(String(row.user_id), time + MINUTE, time);
    return Boolean(result.changes);
  });
  async function test(userId, endpoint) {
    const time = now();
    const row = find.get(userId, endpoint, time);
    if (!row) return { status: 404 };
    if (!claimTest.immediate(row, time)) return { status: 429 };
    const result = await deliver(row, { title: 'Notificación de prueba', body: 'Los recordatorios de LaKiniela están activos en este dispositivo.', url: '/dashboard' }, { TTL: 60, urgency: 'high' });
    return { status: result.accepted ? 200 : result.expired ? 410 : 502 };
  }

  const relevant = db.prepare(`
    SELECT DISTINCT ps.id, ps.user_id FROM push_subscriptions ps
    JOIN pool_members member ON member.user_id = ps.user_id
    JOIN pool_matches pm ON pm.pool_id = member.pool_id
    JOIN matches m ON m.id = pm.match_id
    LEFT JOIN predictions pr ON pr.user_id = ps.user_id AND pr.pool_id = member.pool_id AND pr.match_id = m.id
    WHERE m.status = 'scheduled' AND pr.id IS NULL
      AND julianday(m.kickoff_at) BETWEEN julianday(?) AND julianday(?)
    ORDER BY ps.id
  `);
  const pools = db.prepare(`SELECT p.id, p.competition_type FROM pools p JOIN pool_members pm ON pm.pool_id = p.id WHERE pm.user_id = ? AND EXISTS (
    SELECT 1 FROM pool_matches pm2 JOIN matches m ON m.id = pm2.match_id
    LEFT JOIN predictions pr ON pr.pool_id = p.id AND pr.user_id = pm.user_id AND pr.match_id = m.id
    WHERE pm2.pool_id = p.id AND m.status = 'scheduled' AND pr.id IS NULL AND julianday(m.kickoff_at) > julianday(?)
  ) ORDER BY p.id`);
  const roundMatches = db.prepare(`SELECT m.*, pr.id AS prediction_id FROM pool_matches pm
    JOIN matches m ON m.id = pm.match_id LEFT JOIN predictions pr ON pr.user_id = ? AND pr.pool_id = pm.pool_id AND pr.match_id = m.id
    WHERE pm.pool_id = ? ORDER BY LOWER(TRIM(m.home_team)), LOWER(TRIM(m.away_team)), m.kickoff_at, m.id`);
  const deliveryState = db.prepare('SELECT attempts, next_at, done FROM push_deliveries WHERE subscription_id = ? AND round_key = ?');
  const saveState = db.prepare(`INSERT INTO push_deliveries (subscription_id, round_key, attempts, next_at, done, updated_at) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(subscription_id, round_key) DO UPDATE SET attempts = excluded.attempts, next_at = excluded.next_at, done = excluded.done, updated_at = excluded.updated_at`);
  const getActive = db.prepare('SELECT * FROM push_subscriptions WHERE id = ? AND (expires_at IS NULL OR expires_at > ?)');
  const lock = db.prepare(`INSERT INTO job_locks (name, owner, locked_until) VALUES ('push-reminders', ?, ?)
    ON CONFLICT(name) DO UPDATE SET owner = excluded.owner, locked_until = excluded.locked_until WHERE job_locks.locked_until <= ?`);
  const unlock = db.prepare("DELETE FROM job_locks WHERE name = 'push-reminders' AND owner = ?");
  const pruneDeliveries = db.prepare('DELETE FROM push_deliveries WHERE updated_at < ?');
  const bounds = time => [new Date(time + PICK_LOCK).toISOString(), new Date(time + LEAD).toISOString()];
  function candidates(userId, time) {
    const reminders = new Map();
    for (const pool of pools.all(userId, new Date(time + PICK_LOCK).toISOString())) {
      const comp = pool.competition_type || 'liga_mx';
      const fixtures = new Map();
      for (const row of roundMatches.all(userId, pool.id)) {
        const key = poolFixtureKey(row);
        const current = fixtures.get(key);
        if (!current) fixtures.set(key, row);
        else fixtures.set(key, { ...(preferPoolFixture(current, row) ? row : current), prediction_id: current.prediction_id ?? row.prediction_id });
      }
      const matches = [...fixtures.values()];
      // The page groups only not-yet-started fixtures. Keep that URL key separate
      // from the stable reminder key calculated over the full fixture history.
      const links = new Map();
      for (const round of groupPredictionMatches(matches.filter(m => !['live', 'finished'].includes(m.status) && Date.parse(m.kickoff_at) > time), comp)) {
        for (const match of round.matches) links.set(match.id, round.key);
      }
      for (const round of groupPredictionMatches(matches, comp)) {
        for (const match of round.matches) {
          if (match.status !== 'scheduled' || match.prediction_id !== null) continue;
          const kickoff = Date.parse(match.kickoff_at);
          if (!Number.isFinite(kickoff) || kickoff <= time + PICK_LOCK) continue;
          const season = match.season_key || match.season || new Date(kickoff).getUTCFullYear();
          const roundKey = comp === 'liga_mx' ? round.key.split(':').at(-1) : round.key;
          const key = JSON.stringify([comp, season, roundKey]);
          if (!reminders.has(key)) reminders.set(key, { kickoff, pools: new Map() });
          const reminder = reminders.get(key);
          reminder.kickoff = Math.min(reminder.kickoff, kickoff);
          if (!reminder.pools.has(pool.id)) {
            const link = links.get(match.id);
            reminder.pools.set(pool.id, link ? `/pools/${pool.id}?round=${encodeURIComponent(link)}#predicciones` : '/dashboard');
          }
        }
      }
    }
    return new Map([...reminders].filter(([, reminder]) => reminder.kickoff <= time + LEAD));
  }

  let running = false;
  async function run() {
    const owner = randomUUID(), start = now();
    if (running || !lock.run(owner, start + 2 * MINUTE, start).changes) return { skipped: true };
    running = true;
    const deadline = Date.now() + JOB_BUDGET;
    const stats = { accepted: 0, expired: 0, failed: 0, retrying: 0 };
    try {
      prune.run(start);
      pruneDeliveries.run(start - 366 * 24 * 60 * MINUTE);
      const rows = relevant.all(...bounds(start));
      let index = 0;
      async function worker() {
        while (index < rows.length && Date.now() < deadline) {
          const { id, user_id: userId } = rows[index++];
          const keys = [...candidates(userId, now()).keys()];
          for (const key of keys) {
            if (Date.now() >= deadline) return;
            const time = now();
            const state = deliveryState.get(id, key);
            if (state && (state.done || state.next_at > time || state.attempts >= MAX_ATTEMPTS)) continue;
            const row = getActive.get(id, time);
            if (!row) break;
            // Previous network awaits may have let predictions or membership change.
            const reminder = candidates(userId, time).get(key);
            if (!reminder) continue;
            const { kickoff, pools: targets } = reminder;
            const lockAt = kickoff - PICK_LOCK;
            const TTL = Math.floor((lockAt - time - REQUEST_TIMEOUT) / 1000);
            if (TTL < 1) continue;
            const attempts = (state?.attempts || 0) + 1;
            const next = time + attempts * 2 * MINUTE;
            saveState.run(id, key, attempts, next, 0, time);
            const topic = createHash('sha256').update(key).digest('base64url').slice(0, 32);
            const result = await deliver(row, {
              title: 'Te faltan pronósticos', body: 'Completa tus marcadores antes de que se cierren.',
              url: targets.size === 1 ? targets.values().next().value : '/dashboard', tag: `pronosticos-${topic}`,
            }, { TTL, topic, urgency: 'high' });
            const seconds = /^\d+$/.test(result.retryAfter ?? '') ? Number(result.retryAfter) : NaN;
            const retryAfter = Number.isFinite(seconds) ? now() + seconds * 1000 : Date.parse(result.retryAfter);
            const retryAt = Math.max(next, retryAfter || 0);
            const retrying = result.retry && attempts < MAX_ATTEMPTS && retryAt < lockAt;
            if (getActive.get(id, now())) saveState.run(id, key, attempts, retryAt, retrying ? 0 : 1, now());
            stats[result.accepted ? 'accepted' : result.expired ? 'expired' : retrying ? 'retrying' : 'failed']++;
          }
        }
      }
      // Keep the lease until every worker finishes, including on a database error.
      const results = await Promise.allSettled(Array.from({ length: 4 }, worker));
      if (results.some(result => result.status === 'rejected')) throw new Error('Push reminder job failed');
      return stats;
    } finally {
      running = false;
      unlock.run(owner);
    }
  }
  return { subscribe: (userId, input) => subscribe.immediate(userId, input), enabled: (userId, endpoint) => Boolean(find.get(userId, endpoint, now())),
    disable: (userId, endpoint) => db.prepare('DELETE FROM push_subscriptions WHERE user_id = ? AND endpoint = ?').run(userId, endpoint), test, run };
}

module.exports = { createReminders, getVapidKeys, validEndpoint };
