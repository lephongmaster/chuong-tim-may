/* Giữ cả app trong máy: mất mạng hay trang gốc nghỉ thì nút vẫn mở được. */
const V = 'ctm-5', F = ['./', 'index.html', 'app.css', 'app.js', 'jsqr.js', 'icon-180.png', 'f/l.woff2', 'f/v.woff2', 'f/e.woff2'];
self.addEventListener('install', e => e.waitUntil(caches.open(V).then(c => c.addAll(F.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x.startsWith('ctm-') && x !== V).map(x => caches.delete(x)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(r => r || fetch(e.request)));
});
