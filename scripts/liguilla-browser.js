// Isolated mobile regression using captured ESPN fixtures, never production DB.
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('node:assert/strict');
const { chromium } = require('@playwright/test');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lakiniela-liguilla-ui-'));
process.env.DB_PATH = path.join(dir, 'test.db');
process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'liguilla-browser-regression-secret-123456';
const db = require('../db');
const { app, reconcileLigaMxPools } = require('../server');
const updater = require('../services/updater');
const axios = require('axios');
(async () => {
  let server, browser;
  try {
    // Shift only the isolated test dates so this captured-feed regression remains
    // runnable after November 2026. Teams, IDs, phase and legs remain captured.
    const source = require('./fixtures/espn-apertura-2026-quarters.json');
    const delta = Date.now() + 86400000 - new Date(source[0].date).getTime();
    const raw = source.map(e => ({ ...e, date: new Date(new Date(e.date).getTime() + delta).toISOString() }));
    const get = axios.get;
    axios.get = async () => ({data:{events:raw}});
    try {
      const from = raw[0].date.slice(0,10).replace(/-/g,'');
      const to = raw[raw.length-1].date.slice(0,10).replace(/-/g,'');
      for (const fixture of await updater.fetchEspnCompetitionRange(updater.COMPETITIONS.LIGA_MX, `${from}-${to}`)) updater.upsertMatch(fixture);
    } finally { axios.get = get; }
    server = app.listen(0, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    browser = await chromium.launch({headless:true, ...(fs.existsSync('/usr/bin/chromium') ? {executablePath:'/usr/bin/chromium'} : {}), args:['--no-sandbox']});
    const page = await browser.newPage({viewport:{width:390,height:844}});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const base = `http://127.0.0.1:${server.address().port}`;
    await page.goto(base+'/register');
    await page.locator('[name=name]').fill('Liguilla Test');
    await page.locator('[name=username]').fill('liguillatester');
    await page.locator('[name=email]').fill('liguilla@example.test');
    await page.locator('[name=password]').fill('test-password-1234');
    await page.locator('button[type=submit],form button').first().click();
    await page.waitForURL('**/dashboard');
    const userId = db.prepare("SELECT id FROM users WHERE username='liguillatester'").get().id;
    const poolId = Number(db.prepare("INSERT INTO pools(name,code,owner_id,competition_type,current_matchday,current_season_key) VALUES('Apertura 2026','LIGUI',?,'liga_mx',17,'2026:torneo-apertura')").run(userId).lastInsertRowid);
    db.prepare('INSERT INTO pool_members(pool_id,user_id) VALUES(?,?)').run(poolId,userId);
    reconcileLigaMxPools();
    const seen = new Set();
    for (const [round,label] of [[18,'Cuartos de final · Ida'],[19,'Cuartos de final · Vuelta']]) {
      await page.goto(`${base}/pools/${poolId}?round=${round}`);
      assert.equal(await page.locator('.round-tabs .is-active').innerText(), label);
      const rows = page.locator('.prediction');
      assert.equal(await rows.count(),4);
      for (const id of await rows.evaluateAll(elements => elements.map(el => el.dataset.match))) seen.add(id);
      await rows.first().locator('.ph').fill('2');
      await rows.first().locator('.pa').fill('1');
      await page.locator('#save-all').click();
      await page.getByText('Pronósticos guardados ✓',{exact:true}).waitFor();
      await page.reload();
      assert.equal(await rows.first().locator('.ph').inputValue(),'2');
      assert.equal(await rows.first().locator('.pa').inputValue(),'1');
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth+1));
      if(process.env.UI_SCREENSHOTS){fs.mkdirSync(process.env.UI_SCREENSHOTS,{recursive:true});await page.screenshot({path:path.join(process.env.UI_SCREENSHOTS,`liguilla-mobile-${round}.png`),fullPage:true});}
    }
    assert.equal(seen.size,8);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM predictions').get().n,2);
    await page.goto(base+'/dashboard');
    assert.ok((await page.locator('body').innerText()).includes('Cuartos de final · Ida'), 'Dashboard must name the phase, not Jornada 18');
    db.prepare("UPDATE matches SET status='finished',home_score=2,away_score=1 WHERE season_key='2026:torneo-apertura'").run();
    db.prepare('UPDATE predictions SET points=5').run();
    await page.reload();
    assert.equal(await page.locator('.pool-winner').count(),0,'Finishing quarterfinals must not award the tournament before the final is published');
    assert.deepEqual(errors,[]);
    console.log('Mobile liguilla PASS: eight real ESPN fixtures, 4+4 phase/leg tabs, save/reload both legs, no overflow or JS errors.');
  } finally {
    if(browser) await browser.close();
    if(server) await new Promise(resolve => server.close(resolve));
    db.close(); fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(error => {console.error(error);process.exitCode=1;});
