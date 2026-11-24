// Live ESPN integration check; ALL writes are to a disposable isolated database.
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('node:assert/strict');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lakiniela-live-'));
process.env.DB_PATH = path.join(dir,'test.db');
process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'live-integration-test-secret-123456';
const db = require('../db');
const { app, runFullSync } = require('../server');
const request = require('supertest');
(async () => {
  try {
    db.prepare("INSERT INTO users(id,name,email,password_hash) VALUES(1,'Isolated test','isolated@example.test','not-a-real-hash')").run();
    db.prepare("INSERT INTO pools(id,name,code,owner_id,competition_type,current_season_key,current_matchday) VALUES(1,'Apertura 2026','LIVE',1,'liga_mx','2026:torneo-apertura',17)").run();
    const result = await runFullSync('live-integration', {champions:async()=>({skipped:true}),worldCup:async()=>({skipped:true})});
    assert.equal(result.ok,true);
    const response = await request(app).get('/health').expect(200);
    const diagnostics = response.body.ligaMx;
    const quarters = diagnostics.phases.find(phase=>phase.phase==='quarterfinals');
    assert.equal(diagnostics.seasonKey,'2026:torneo-apertura');
    assert.equal(quarters.total,8);
    assert.equal(quarters.minAttached,8);
    assert.equal(quarters.poolsFullyAttached,1);
    const rounds = db.prepare("SELECT matchday,COUNT(*) total FROM matches WHERE season_key='2026:torneo-apertura' GROUP BY matchday ORDER BY matchday").all();
    assert.ok(rounds.filter(round=>round.matchday<=17).every(round=>round.total===9));
    assert.equal(rounds.filter(round=>round.matchday<=17).length,17);
    console.log(JSON.stringify({source:'LIVE ESPN, isolated DB (not production)',sync:result.ligaMx,reconcile:result.ligaMxPools,diagnostics},null,2));
  } finally { db.close();fs.rmSync(dir,{recursive:true,force:true}); }
})().catch(error=>{console.error(error);process.exitCode=1;});
