const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const { createECDH, randomBytes } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const { chromium, devices, expect } = require('@playwright/test');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lakiniela-push-ui-'));
process.env.DB_PATH = path.join(dir, 'test.db');
process.env.NODE_ENV = 'test';
process.env.SESSION_SECRET = 'push-browser-secret-12345678';
const db = require('../db');
const { app } = require('../server');

(async () => {
  const server = app.listen(0, '127.0.0.1');
  const nativeRequest = https.request;
  const outgoing = [];
  let providerStatus = 201;
  https.request = (url, options, response) => {
    // Never send a push externally. Capture the library's actual encrypted request.
    const req = new EventEmitter();
    req.end = body => {
      outgoing.push({ url, options, body });
      queueMicrotask(() => response({ statusCode: providerStatus, headers: { location: 'http://127.0.0.1:9/' }, destroy() {} }));
    };
    return req;
  };
  let browser;
  try {
    await once(server, 'listening');
    const origin = `http://127.0.0.1:${server.address().port}`;
    browser = await chromium.launch({ executablePath: fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined, args: ['--no-sandbox'] });
    for (const [platform, device, endpoint] of [
      ['android', 'Pixel 7', 'https://fcm.googleapis.com/wp/isolated-test'],
      ['ios', 'iPhone 13', 'https://web.push.apple.com/isolated-test'],
    ]) {
      const keys = { p256dh: createECDH('prime256v1').generateKeys().toString('base64url'), auth: randomBytes(16).toString('base64url') };
      const { defaultBrowserType, ...options } = devices[device];
      const context = await browser.newContext({ ...options, viewport: { width:360, height:800 } });
      await context.grantPermissions(['notifications'], { origin });
      await context.addInitScript(({ platform, endpoint, keys }) => {
        window.attempts = [];
        if (platform === 'ios') Object.defineProperty(navigator, 'standalone', { get: () => sessionStorage.standalone === 'true' });
        const details = { endpoint, keys, expirationTime: null };
        const sub = { ...details, toJSON: () => details, unsubscribe: async () => { delete localStorage.pushFixture; return true; } };
        PushManager.prototype.getSubscription = async () => localStorage.pushFixture ? sub : null;
        PushManager.prototype.subscribe = async function ({ userVisibleOnly, applicationServerKey }) {
          window.attempts.push([navigator.userActivation.isActive, userVisibleOnly, applicationServerKey.byteLength]);
          localStorage.pushFixture = 'on';
          return sub;
        };
      }, { platform, endpoint, keys });
      const page = await context.newPage();
      page.setDefaultTimeout(4500);
      const errors = [];
      page.on('pageerror', error => errors.push(error.message));
      await page.goto(origin + '/register');
      const name = `push_${platform}`;
      for (const [field, value] of Object.entries({ name, username:name, email:`${name}@example.test`, password:'test-password-123' })) await page.locator(`[name=${field}]`).fill(value);
      await page.locator('form button').first().click();
      await page.waitForURL('**/dashboard');
      await page.getByRole('link', { name: 'Configurar recordatorios de pronósticos' }).click();
      const enable = page.getByRole('button', { name: 'Activar recordatorios' });
      const test = page.getByRole('button', { name: 'Enviar prueba' });
      const disable = page.getByRole('button', { name: 'Desactivar', exact:true });
      const status = page.locator('[data-push-status]');
      if (platform === 'ios') {
        await expect(status).toContainText('pantalla de inicio', { timeout: 4500 });
        await expect(enable).toBeDisabled();
        await page.evaluate(() => { sessionStorage.standalone = 'true'; });
        await page.reload();
      }
      await expect(enable).toBeEnabled({ timeout: 4500 });
      assert.deepEqual(await page.evaluate(() => window.attempts), []);
      assert.equal(db.prepare('SELECT COUNT(*) n FROM push_subscriptions').get().n, 0);
      await enable.click();
      await expect(status).toHaveText('Recordatorios activos en este dispositivo.');
      assert.deepEqual(await page.evaluate(() => window.attempts), [[true, true, 65]]);
      await page.reload();
      await expect(disable).toBeVisible();
      assert.deepEqual(await page.evaluate(() => window.attempts), [], 'Reload must not call subscribe');
      const before = outgoing.length;
      providerStatus = platform === 'android' ? 302 : 201;
      await test.click();
      await expect(status).toContainText(platform === 'android' ? 'no aceptó' : 'Proveedor aceptó', { timeout:4500 });
      assert.equal(outgoing.length, before + 1, '3xx must not cause another request');
      const wire = outgoing.at(-1);
      assert.equal(wire.url, endpoint);
      assert.equal(wire.options.method, 'POST');
      assert.match(wire.options.headers.Authorization, /^vapid t=.+, k=/);
      assert.equal(wire.options.headers['Content-Encoding'], 'aes128gcm');
      assert.equal(wire.options.headers.TTL, 60);
      assert.equal(wire.body.length, wire.options.headers['Content-Length']);
      assert.equal(wire.body.includes(Buffer.from('Notificación de prueba')), false);
      await test.click();
      await expect(status).toContainText('Espera un minuto');
      assert.equal(outgoing.length, before + 1);
      if (platform === 'android') {
        const cdp = await context.newCDPSession(page);
        const versions = [];
        cdp.on('ServiceWorker.workerRegistrationUpdated', e => versions.push(...e.registrations));
        await cdp.send('ServiceWorker.enable');
        await expect.poll(() => versions.find(r => r.scopeURL === origin + '/')?.registrationId).toBeTruthy();
        const registrationId = versions.find(r => r.scopeURL === origin + '/').registrationId;
        const inject = data => cdp.send('ServiceWorker.deliverPushMessage', { origin, registrationId, data });
        const notifications = () => page.evaluate(async () => (await (await navigator.serviceWorker.ready).getNotifications()).map(n => ({ title:n.title, url:n.data?.url })));
        await inject(JSON.stringify({ title:'Recordatorio de fixture', body:'Partido pendiente', url:'/pools/3?round=18#predicciones', tag:'fixture' }));
        await expect.poll(notifications).toContainEqual({ title:'Recordatorio de fixture', url:'/pools/3?round=18#predicciones' });
        await inject(JSON.stringify({ title:'Destino seguro', url:'//evil.example/x' }));
        await expect.poll(notifications).toContainEqual({ title:'Destino seguro', url:'/dashboard' });
        const worker = context.serviceWorkers().find(serviceWorker => serviceWorker.url() === origin + '/sw.js');
        const clicked = await worker.evaluate(async () => {
          const destinations = [];
          const open = self.clients.openWindow;
          self.clients.openWindow = async url => { destinations.push(url); };
          try {
            const event = new Event('notificationclick');
            event.notification = (await self.registration.getNotifications()).find(n => n.tag === 'fixture');
            event.waitUntil = promise => { event.work = promise; };
            self.dispatchEvent(event);
            await event.work;
            return destinations;
          } finally { self.clients.openWindow = open; }
        });
        assert.deepEqual(clicked, [`${origin}/pools/3?round=18#predicciones`]);
        await cdp.detach();
      }
      await disable.click();
      await expect(status).toHaveText('Recordatorios desactivados en este dispositivo.');
      await page.reload();
      await expect(enable).toBeEnabled();
      assert.equal(db.prepare('SELECT COUNT(*) n FROM push_subscriptions').get().n, 0);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      assert.deepEqual(errors, []);
      await context.close();
    }
    console.log('Push browser PASS: Android/iOS emulation, explicit activation, HTML/HTTP/SQLite, VAPID/encryption, Chromium push event and notification, opt-out. Provider transport and browser subscription simulated.');
  } finally {
    https.request = nativeRequest;
    if (browser) await browser.close();
    await new Promise(resolve => server.close(resolve));
    db.close();
    fs.rmSync(dir, { recursive:true, force:true });
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
