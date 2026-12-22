// Opt-in web push. Runs only after a click on "Turn on notifications".
(() => {
  const btn = document.getElementById('push-enable');
  const status = document.getElementById('push-status');
  if (!btn || !('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return;
  btn.hidden = false;
  navigator.serviceWorker.register('/sw.js');

  const keyBytes = (s) => {
    const b64 = (s + '='.repeat((4 - (s.length % 4)) % 4)).replace(/-/g, '+').replace(/_/g, '/');
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  };

  btn.addEventListener('click', async () => {
    try {
      if ((await Notification.requestPermission()) !== 'granted') {
        status.textContent = 'Notifications were not allowed.';
        return;
      }
      const keyRes = await fetch('/push/key', { credentials: 'same-origin' });
      const { publicKey } = await keyRes.json();
      if (!publicKey) {
        status.textContent = 'Notifications are not available here.';
        return;
      }
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(publicKey) });
      const res = await fetch('/push/subscribe', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(sub.toJSON()),
      });
      if (res.ok) {
        status.textContent = 'Notifications are on.';
        btn.hidden = true;
      } else {
        status.textContent = 'Could not turn on notifications.';
      }
    } catch {
      status.textContent = 'Could not turn on notifications.';
    }
  });
})();
