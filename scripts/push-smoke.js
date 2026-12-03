const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lakiniela-push-'));
process.env.DB_PATH = path.join(dir, 'test.db');
process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'push-test-session-secret-1234';
const db = require('../db');
const { app } = require('../server');

(async () => {
  const server = app.listen(0, '127.0.0.1');
  try {
    await once(server, 'listening');
    const base = `http://127.0.0.1:${server.address().port}`;
    const get = async (path, cookie) => fetch(base + path, { redirect: 'manual', headers: { Accept: 'application/json', ...(cookie && { Cookie: cookie }) } });
    const login = async (name) => {
      let res = await get('/register');
      let cookie = res.headers.get('set-cookie').split(';')[0];
      const token = (await res.text()).match(/name=['"]_csrf['"] value=['"]([^'"]+)/)[1];
      res = await fetch(base + '/register', { method: 'POST', redirect: 'manual', headers: { Cookie: cookie }, body: new URLSearchParams({ _csrf: token, name, username: name, email: `${name}@example.test`, password: 'password-123' }) });
      assert.equal(res.status, 302);
      cookie = res.headers.get('set-cookie').split(';')[0];
      const response = await get('/account/profile', cookie);
      const html = await response.text();
      const csrf = html.match(/name=['"]_csrf['"] value=['"]([^'"]+)/)[1];
      return { html, post: (route, body, useCsrf = true) => fetch(base + '/account/push/' + route, { method: 'POST', redirect: 'manual', headers: { Cookie: cookie, Accept: 'application/json', 'Content-Type': 'application/json', ...(useCsrf && { 'X-CSRF-Token': csrf }) }, body: JSON.stringify(body) }) };
    };
    const person = await login('pushperson');
    assert.match(person.html, /data-push-key=['"][\w-]{87}['"]/);
    const { createReminders, getVapidKeys } = require('../services/push-reminders');
    const keys = getVapidKeys(db);
    const otherConnection = require('better-sqlite3')(process.env.DB_PATH);
    try { assert.deepEqual(keys, getVapidKeys(otherConnection)); } finally { otherConnection.close(); }
    assert.ok(person.html.includes(keys.public_key));
    assert.ok(!person.html.includes(keys.private_key));
    const sub = host => ({ endpoint: `https://${host}`, expirationTime: null, keys: { p256dh: crypto.createECDH('prime256v1').generateKeys().toString('base64url'), auth: crypto.randomBytes(16).toString('base64url') } });
    const alice = sub('fcm.googleapis.com/fcm/send/example-token');
    assert.equal((await person.post('subscribe', alice, false)).status, 403);
    assert.equal((await fetch(base + '/account/push/status', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(alice) })).status, 403);
    for (const bad of ['fcm.googleapis.com:443/fcm/send/x','a.push.apple.com.evil.test/Q','u@fcm.googleapis.com/fcm/send/x','127.0.0.1:1234/x','fcm.googleapis.com/fcm/send/x?redirect=1','fcm.googleapis.com/fcm/send/../abc','fcm.googleapis.com/fcm/send/%2f','fcm.googleapis.com/other/x']) {
      assert.equal((await person.post('subscribe', sub(bad))).status, 400, bad);
    }
    assert.equal((await person.post('subscribe', { ...alice, keys: { ...alice.keys, auth:'xyz' } })).status, 400);
    assert.equal((await person.post('test', { endpoint: alice.endpoint })).status, 404);
    assert.deepEqual(await (await person.post('status', { endpoint: alice.endpoint })).json(), { ok: true, enabled: false });
    assert.equal((await person.post('subscribe', alice)).status, 200);
    assert.equal((await person.post('subscribe', alice)).status, 200);
    assert.deepEqual(await (await person.post('status', { endpoint: alice.endpoint })).json(), { ok: true, enabled: true });
    const other = await login('pushother');
    assert.equal((await other.post('subscribe', alice)).status, 409);
    assert.equal((await other.post('test', { endpoint: alice.endpoint })).status, 404);
    assert.equal((await other.post('disable', { endpoint: alice.endpoint })).status, 200);
    assert.deepEqual(await (await person.post('status', { endpoint: alice.endpoint })).json(), { ok: true, enabled: true });
    assert.equal((await person.post('disable', { endpoint: alice.endpoint })).status, 200);
    assert.deepEqual(await (await person.post('status', { endpoint: alice.endpoint })).json(), { ok: true, enabled: false });
    assert.equal((await person.post('subscribe', alice)).status, 200);
    const apple = sub('web.push.apple.com/QWERTY');
    const firefox = sub('updates.push.services.mozilla.com/wpush/v2/example-token');
    assert.equal((await person.post('subscribe', apple)).status, 200);
    assert.equal((await other.post('subscribe', firefox)).status, 200);

    const clock = Date.now();
    const user = db.prepare("SELECT id FROM users WHERE username='pushperson'").pluck().get();
    const otherUser = db.prepare("SELECT id FROM users WHERE username='pushother'").pluck().get();
    const pool = (code) => Number(db.prepare("INSERT INTO pools(name,code,owner_id) VALUES('Fixture',?,?)").run(code,user).lastInsertRowid);
    const a = pool('PUSH01'), b = pool('PUSH02');
    const match = (offset, round, status = 'scheduled') => Number(db.prepare("INSERT INTO matches(home_team,away_team,kickoff_at,season_key,matchday,status) VALUES(?,'Opponent',?,'2026:torneo-apertura',?,?)").run(`Fixture ${round}`, new Date(clock + offset * 60000).toISOString(),round,status).lastInsertRowid);
    const first = match(40,18), late = match(80,18), locked = match(10,19), distant = match(80,20), live = match(40,21,'live');
    const duplicate = Number(db.prepare(`INSERT INTO matches(home_team,away_team,kickoff_at,season_key,matchday,status)
      SELECT upper(home_team), away_team, kickoff_at, season_key, matchday, status FROM matches WHERE id = ?`).run(first).lastInsertRowid);
    for (const pid of [a,b]) {
      for (const uid of [user,otherUser]) db.prepare('INSERT INTO pool_members(pool_id,user_id) VALUES(?,?)').run(pid,uid);
      for (const m of [first,duplicate,late,locked,distant,live]) db.prepare('INSERT INTO pool_matches(pool_id,match_id) VALUES(?,?)').run(pid,m);
      for (const m of [first,late]) db.prepare('INSERT INTO predictions(pool_id,user_id,match_id,pred_home,pred_away) VALUES(?,?,?,0,0)').run(pid,otherUser,m);
    }
    const sent = [];
    let reminderTime = clock;
    const service = createReminders(db, { now: () => reminderTime, send: async (row, payload, options) => {
      sent.push({ endpoint: row.endpoint, payload, options });
      return { statusCode: row.endpoint === apple.endpoint ? 410 : 201 };
    } });
    const job = service.run();
    assert.equal((await service.run()).skipped, true);
    await job;
    assert.equal(sent.length, 2);
    assert.ok(sent.every(item => item.payload.url === '/dashboard' && item.options.TTL > 0 && item.options.TTL <= 25 * 60));
    assert.equal(sent[0].options.topic, sent[1].options.topic);
    await service.run();
    assert.equal(sent.length, 2);
    assert.deepEqual(await (await person.post('status', { endpoint: apple.endpoint })).json(), { ok: true, enabled: false });

    // A finished first match must not reset the round's reminder when the
    // later match becomes due. Isolate that round from the other fixtures.
    db.prepare("UPDATE matches SET status='finished' WHERE id IN (?,?)").run(first, duplicate);
    db.prepare("UPDATE matches SET status='postponed' WHERE id=?").run(distant);
    reminderTime += 45 * 60_000;
    assert.equal((await service.run()).accepted, 0);
    assert.equal(sent.length, 2, 'Later matches must not send a second reminder for this round');

    // Retry after a provider throttle without resending any successful round.
    // The lock is shared even by an independent service/database connection.
    let tick = clock;
    const retryRound = match(59, 22), filledBeforeRetryRound = match(59, 23);
    for (const m of [retryRound, filledBeforeRetryRound]) db.prepare('INSERT INTO pool_matches(pool_id,match_id) VALUES(?,?)').run(a,m);
    const retryCalls = [];
    const retrySender = async (_row, payload, options) => {
      retryCalls.push({ payload, options });
      return { statusCode: tick === clock ? 429 : 201, retryAfter: '180' };
    };
    const retryService = createReminders(db, { now: () => tick, send: retrySender });
    const parallelConnection = require('better-sqlite3')(process.env.DB_PATH);
    parallelConnection.pragma('foreign_keys = ON');
    try {
      const secondInstance = createReminders(parallelConnection, { now: () => tick, send: retrySender });
      const inflight = retryService.run();
      assert.equal((await secondInstance.run()).skipped, true);
      assert.equal((await inflight).retrying, 4); // Both subscribed accounts lack both picks.
      tick += 2 * 60_000;
      await secondInstance.run();
      assert.equal(retryCalls.length, 4, 'Retry-After must beat the default backoff');
      db.prepare('INSERT INTO predictions(pool_id,user_id,match_id,pred_home,pred_away) VALUES(?,?,?,0,0)').run(a,user,filledBeforeRetryRound);
      tick += 60_001;
      assert.equal((await secondInstance.run()).accepted, 3);
      assert.equal(retryCalls.filter(call => call.payload.url === `/pools/${a}?round=23#predicciones`).length, 3, 'Saved picks are rechecked at retry');
      await retryService.run();
      assert.equal(retryCalls.length, 7);
    } finally { parallelConnection.close(); }
    console.log('Push HTTP + isolated scheduler PASS (provider simulated).');
  } finally {
    await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive:true, force:true });
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
