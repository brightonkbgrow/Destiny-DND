/* Destiny DND v2.2.2 diagnostic repair: no fetch interception.
   Temporarily disables offline navigation to isolate ERR_FAILED. */
'use strict';
self.addEventListener('install', event => { event.waitUntil(self.skipWaiting()); });
self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter(k => k.startsWith('destiny-dnd-appshell-')).map(k => caches.delete(k)));
    await self.clients.claim();
  })());
});
// Intentionally no fetch listener. All navigation and assets use the browser network path.
