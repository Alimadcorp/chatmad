self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('push', event => {
  let data = { title: 'Signal?', body: 'New message', chatId: '' };
  if (event.data) {
    try {
      data = { ...data, ...event.data.json() };
    } catch {
      data.body = event.data.text();
    }
  }

  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      tag: 'sig-' + (data.chatId || 'inbox'),
      renotify: true,
      data: { chatId: data.chatId || '' }
    })
  );
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const targetChatId = event.notification.data?.chatId || '';

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clients => {
      for (const client of clients) {
        if ('focus' in client) {
          client.focus();
          if (targetChatId) {
            client.postMessage({ type: 'OPEN_CHAT', chatId: targetChatId });
          }
          return;
        }
      }
      if (self.clients.openWindow) {
        const dest = targetChatId ? '/#' + encodeURIComponent(targetChatId) : '/';
        return self.clients.openWindow(dest);
      }
    })
  );
});