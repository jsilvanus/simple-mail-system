// Opt-in web push. Runs only after a click on "Turn on notifications".
(() => {
  const btn = document.getElementById('push-enable');
  const status = document.getElementById('push-status');
  if (!btn || !('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return;
  btn.hidden = false;
  const base = document.querySelector('meta[name="postify-base"]')?.content ?? '';
  navigator.serviceWorker.register(`${base}/sw.js`, { scope: `${base}/` });

  const keyBytes = (s) => {
    const b64 = (s + '='.repeat((4 - (s.length % 4)) % 4)).replace(/-/g, '+').replace(/_/g, '/');
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  };

  btn.addEventListener('click', async () => {
    try {
      if ((await Notification.requestPermission()) !== 'granted') {
        status.textContent = btn.dataset.denied;
        return;
      }
      const keyRes = await fetch(`${base}/push/key`, { credentials: 'same-origin' });
      const { publicKey } = await keyRes.json();
      if (!publicKey) {
        status.textContent = btn.dataset.unavailable;
        return;
      }
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(publicKey) });
      const res = await fetch(`${base}/push/subscribe`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(sub.toJSON()),
      });
      if (res.ok) {
        status.textContent = btn.dataset.done;
        btn.hidden = true;
      } else {
        status.textContent = btn.dataset.failed;
      }
    } catch {
      status.textContent = btn.dataset.failed;
    }
  });
})();
