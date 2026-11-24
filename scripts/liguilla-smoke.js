// Captured public ESPN events (2026-11-24); no invented production fixtures.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lakiniela-liguilla-'));
process.env.DB_PATH = path.join(tempDir, 'test.db');
process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'liguilla-test-session-secret-at-least-24';
const axios = require('axios');
const raw = require('./fixtures/espn-apertura-2026-quarters.json');
const db = require('../db');
const updater = require('../services/updater');
const { inferMissingMatchdays } = require('../services/matchday-selector');
const { groupPredictionMatches } = require('../services/predictions-dashboard');
const { app, reconcileLigaMxPools, runFullSync, shouldRunFrequentSyncNow, startBackgroundJobs } = require('../server');
const request = require('supertest');
const { ligaMxTournamentComplete } = require('../services/liga-mx');

async function main() {
  const get = axios.get;
  axios.get = async () => ({ data: { events: raw } });
  let fixtures;
  try {
    fixtures = await updater.fetchEspnCompetitionRange(updater.COMPETITIONS.LIGA_MX, '20260101-20261231');
  } finally { axios.get = get; }
  assert.equal(fixtures.length, 8);
  assert.ok(fixtures.every(m => m.seasonKey === '2026:torneo-apertura'), 'Liguilla must share the existing Apertura pool season key');
  assert.deepEqual(fixtures.map(m => m.matchday), [18,18,18,18,19,19,19,19], 'Quarterfinals must use ESPN legs, not event-id order');
  assert.deepEqual(inferMissingMatchdays(fixtures).map(m => m.matchday), fixtures.map(m => m.matchday));
  const regular = [
    { externalId: 'espn:100', kickoffAt: '2026-07-01T20:00Z', home: 'A', away: 'B', seasonKey: '2026:torneo-apertura', matchday: null },
    { externalId: 'espn:101', kickoffAt: '2026-07-08T20:00Z', home: 'A', away: 'C', seasonKey: '2026:torneo-apertura', matchday: null },
    { externalId: 'espn:102', kickoffAt: '2026-01-01T20:00Z', home: 'A', away: 'B', seasonKey: '2025:torneo-clausura', matchday: null },
  ];
  assert.deepEqual(inferMissingMatchdays([...regular, ...fixtures]).slice(0,3).map(m => m.matchday), [1,2,1], 'Explicit liguilla rounds must not suppress regular-season inference or mix tournaments');
  // Existing IDs and picks survive the season correction and repeated imports.
  db.prepare("INSERT INTO users (id,name,email,password_hash) VALUES (1,'Test','test@example.test','not-a-real-hash')").run();
  db.prepare("INSERT INTO pools (id,name,code,owner_id,competition_type,current_season_key,current_matchday) VALUES (1,'Apertura 2026','APERT',1,'liga_mx','2026:torneo-apertura',17), (2,'Old Clausura','OLD',1,'liga_mx','2025:torneo-clausura',17), (3,'Legacy playoff pool','LEGACY',1,'liga_mx','2026:apertura---quarterfinals',1)").run();
  db.prepare('INSERT INTO pool_members (pool_id,user_id) VALUES (1,1)').run();
  const saved = updater.upsertMatch({ ...fixtures[0], seasonKey: '2026:apertura---quarterfinals', matchday: 1 });
  db.prepare('INSERT INTO pool_matches (pool_id,match_id) VALUES (1,?),(3,?)').run(saved.id,saved.id);
  db.prepare('INSERT INTO predictions (pool_id,user_id,match_id,pred_home,pred_away,points) VALUES (1,1,?,2,1,0)').run(saved.id);
  for (const fixture of fixtures) updater.upsertMatch(fixture);
  reconcileLigaMxPools();
  const links = poolId => db.prepare('SELECT COUNT(*) n FROM pool_matches WHERE pool_id = ?').get(poolId).n;
  assert.equal(links(1), 8);
  assert.equal(links(2), 0, 'An empty older pool must not roll into Apertura');
  assert.equal(links(3), 8, 'Legacy playoff-only pools must canonicalize to their tournament');
  assert.equal(db.prepare('SELECT match_id FROM predictions WHERE pool_id=1').get().match_id, saved.id);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM users').get().n, 1);
  assert.deepEqual(groupPredictionMatches(db.prepare('SELECT * FROM matches WHERE season_key=?').all('2026:torneo-apertura'), 'liga_mx').map(r => r.label), ['Cuartos de final · Ida','Cuartos de final · Vuelta']);
  const health = await request(app).get('/health').expect(200);
  assert.equal(health.body.ligaMx?.seasonKey, '2026:torneo-apertura');
  const quarters = health.body.ligaMx.phases.find(p => p.phase === 'quarterfinals');
  assert.equal(quarters.total, 8);
  assert.equal(quarters.poolsFullyAttached, 2);
  assert.equal(quarters.minAttached, 8);
  assert.equal(quarters.maxAttached, 8);
  assert.equal(reconcileLigaMxPools().matchesAdded, 0, 'Reconciliation must be idempotent');
  db.prepare("INSERT INTO pools(id,name,code,owner_id,competition_type) VALUES(4,'Unkeyed legacy tournament','UNKEY',1,'liga_mx')").run();
  db.prepare('INSERT INTO pool_matches(pool_id,match_id) VALUES(4,?),(4,?)').run(saved.id, db.prepare('SELECT id FROM matches WHERE external_id=?').get(fixtures[4].externalId).id);
  reconcileLigaMxPools();
  assert.equal(links(4),8,'Legacy pools with multiple linked rounds must recover a single tournament identity');
  // Contract variations for future ESPN publications, not real future fixtures.
  for (const [slug, expected] of [['apertura---semifinals',[20,21]], ['apertura---finals',[22,23]], ['clausura---finals',[22,23]]]) {
    const events = [raw[0], raw[4]].map((event,index) => ({ ...event, season: { ...event.season, slug }, competitions: [{ ...event.competitions[0], series: { title: slug }, week: { number: 1 }, leg: { value: index+1 } }] }));
    axios.get = async () => ({ data: { events } });
    try {
      const future = await updater.fetchEspnCompetitionRange(updater.COMPETITIONS.LIGA_MX, '20260101-20261231');
      assert.deepEqual(future.map(m => m.matchday), expected);
      assert.ok(future.every(m => m.seasonKey === `2026:torneo-${slug.startsWith('clausura')?'clausura':'apertura'}`));
    } finally { axios.get = get; }
  }
  const withoutLeg = raw.map(event => ({ ...event, competitions: [{ ...event.competitions[0], leg: undefined, notes: [] }] }));
  axios.get = async () => ({ data: { events: withoutLeg } });
  try {
    assert.deepEqual((await updater.fetchEspnCompetitionRange(updater.COMPETITIONS.LIGA_MX, '20260101-20261231')).map(m => m.matchday), [18,18,18,18,19,19,19,19], 'When leg metadata disappears, paired home/away fixtures recover the leg chronologically');
  } finally { axios.get = get; }
  assert.equal(inferMissingMatchdays([{ ...fixtures[0], matchday: null }])[0].matchday, null, 'Unknown isolated playoff legs must not be relabeled Jornada 1');
  assert.equal(groupPredictionMatches([
    {id:1001,matchday:18,season_key:'2025:torneo-clausura',kickoff_at:'2026-05-01T00:00Z'},
    {id:1002,matchday:18,season_key:'2026:torneo-apertura',kickoff_at:'2026-11-26T00:00Z'},
  ], 'liga_mx').length, 2, 'Round grouping must isolate tournament seasons');
  assert.equal(shouldRunFrequentSyncNow(new Date(raw[0].date).getTime() - 10*60*1000), true, 'Live polling must begin before kickoff, not only after it');
  const cron = require('node-cron');
  const schedule = cron.schedule;
  const jobs = [];
  cron.schedule = (expression, run) => { jobs.push({ expression, run }); };
  let published = [...raw];
  axios.get = async url => ({ data: { events: url.includes('/mex.1/') ? published : [] } });
  try {
    await startBackgroundJobs();
    assert.equal(jobs.filter(job => job.expression === '*/15 * * * *').length, 2, 'Discover new phases every 15 minutes even with no known upcoming match (plus housekeeping)');
    const discovery = jobs.find(job => job.expression === '*/15 * * * *');
    for (const [phase, indexes, day, expectedLinks] of [['semifinals',[0,1,4,5],2,12],['finals',[0,4],10,14]]) {
      published = published.concat(indexes.map((index,i) => {
        const source = raw[index];
        return { ...source, id: `contract-${phase}-${i}`, date: `2026-12-${String(day+i).padStart(2,'0')}T01:00Z`, season: { ...source.season, slug: `apertura---${phase}` }, competitions: [{ ...source.competitions[0], series: { title: `Apertura - ${phase}` } }] };
      }));
      const result = await discovery.run();
      assert.equal(result.ok, true);
      assert.equal(links(1), expectedLinks);
      assert.equal(links(3), expectedLinks);
      assert.equal(links(2), 0);
    }
    assert.deepEqual(groupPredictionMatches(db.prepare("SELECT * FROM matches WHERE season_key='2026:torneo-apertura'").all(), 'liga_mx').map(r => r.label), ['Cuartos de final · Ida','Cuartos de final · Vuelta','Semifinales · Ida','Semifinales · Vuelta','Final · Ida','Final · Vuelta']);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM predictions').get().n, 1);
    const tournamentMatches = () => db.prepare("SELECT * FROM matches WHERE season_key='2026:torneo-apertura'").all();
    assert.equal(ligaMxTournamentComplete(tournamentMatches()),false);
    const final = db.prepare('SELECT id,kickoff_at FROM matches WHERE external_id=?').get('espn:contract-finals-1');
    db.prepare('INSERT INTO predictions(pool_id,user_id,match_id,pred_home,pred_away) VALUES(1,1,?,2,1)').run(final.id);
    assert.equal(shouldRunFrequentSyncNow(new Date(final.kickoff_at).getTime()-10*60*1000),true);
    published = published.map(event => ({...event,competitions:event.competitions.map(comp=>({...comp,status:{type:{completed:true,state:'post'}},competitors:comp.competitors.map(team=>({...team,score:team.homeAway==='home'?'2':'1'}))}))}));
    await discovery.run();
    assert.equal(db.prepare('SELECT points FROM predictions WHERE match_id=?').get(final.id).points,5,'The final score must score saved final picks');
    assert.equal(db.prepare('SELECT points FROM predictions WHERE match_id=?').get(saved.id).points,5,'Existing quarterfinal picks must survive through the final');
    assert.equal(ligaMxTournamentComplete(tournamentMatches()),true);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM users').get().n,1);
    const completedHealth = (await request(app).get('/health').expect(200)).body.ligaMx;
    assert.equal(completedHealth.phases.find(phase=>phase.phase==='finals').finished,2);
    assert.equal(completedHealth.phases.find(phase=>phase.phase==='finals').poolsFullyAttached,3);
  } finally { axios.get = get; cron.schedule = schedule; }
  console.log('Liguilla normalization regression passed.');
}
main().finally(() => { db.close(); fs.rmSync(tempDir, { recursive: true, force: true }); }).catch(error => { console.error(error); process.exitCode = 1; });
