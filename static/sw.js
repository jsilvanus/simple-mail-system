// Service worker: shows the minimal push notice and opens the mailbox list on click.
// The push payload carries no sender or subject; keep it that way.

self.addEventListener('push', (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }
  event.waitUntil(
    self.registration.showNotification(data.title || 'Postify', {
      body: data.body || 'New mail',
      tag: 'postify-new-mail',
      data: { url: self.registration.scope },
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(self.clients.openWindow(event.notification.data?.url || self.registration.scope));
});
