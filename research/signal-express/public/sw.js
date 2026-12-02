self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const targetChatId = event.notification.data?.chatId || '';

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clients => {
      for (const client of clients) {
        if ('focus' in client) {
          client.focus();
          client.postMessage({ type: 'OPEN_CHAT', chatId: targetChatId });
          return;
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow('/#' + encodeURIComponent(targetChatId));
      }
    })
  );
});