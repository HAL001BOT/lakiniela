const CACHE_NAME = 'lakiniela-offline-v1';
const OFFLINE_URL = '/offline.html';

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll([OFFLINE_URL, '/icons/icon-192.png'])));
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(Promise.all([
    caches.keys().then((keys) => Promise.all(keys
      .filter((key) => key.startsWith('lakiniela-offline-') && key !== CACHE_NAME)
      .map((key) => caches.delete(key)))),
    self.clients.claim(),
  ]));
});

self.addEventListener('fetch', (event) => {
  if (event.request.mode !== 'navigate' || event.request.method !== 'GET') return;
  event.respondWith(fetch(event.request).catch(async () => {
    const cached = await caches.match(OFFLINE_URL);
    return cached || Response.error();
  }));
});

function pushTarget(path) {
  return typeof path === 'string' && /^\/pools\/[1-9]\d*\?round=[\w%-]+#predicciones$/.test(path) && !/\s/.test(path)
    ? path : '/dashboard';
}

self.addEventListener('push', (event) => {
  let data;
  try { data = event.data?.json(); } catch { /* Show a safe notification. */ }
  event.waitUntil(self.registration.showNotification(
    typeof data?.title === 'string' ? data.title : 'LaKiniela', {
      body: typeof data?.body === 'string' ? data.body : 'Abre LaKiniela para ver tus pronósticos.',
      icon: '/icons/icon-192.png',
      ...(typeof data?.tag === 'string' && { tag: data.tag }),
      data: { url: pushTarget(data?.url) },
    },
  ));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = new URL(pushTarget(event.notification.data?.url), self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const existing = windows.find(client => client.url === target);
    if (existing) return existing.focus();
    return self.clients.openWindow(target);
  })());
});
