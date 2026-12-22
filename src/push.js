// Web push for new mail. Payload is deliberately minimal: a title and "New mail in <mailbox>".
// No sender, no subject, no message text. Push services run by browser makers relay the
// payload, so it stays out of there. Subscriptions that the push service reports as gone
// (404/410) are removed.

import webpush from 'web-push';
import { DEFAULT_LANG, t } from './i18n.js';

export const PUSH_TTL_SECONDS = 3600;

/**
 * @param {{ store: any, vapid: null | { publicKey: string, privateKey: string, subject: string }, sender?: any }} deps
 */
export function createNotifier({ store, vapid, sender = webpush }) {
  if (!vapid) {
    return { enabled: false, async newMail() {} };
  }
  sender.setVapidDetails(vapid.subject, vapid.publicKey, vapid.privateKey);
  return {
    enabled: true,
    async newMail(mailbox, audit = () => {}, tenant = 'default') {
      const subs = await store.subscriptionsFor(mailbox, tenant);
      const payload = JSON.stringify({ title: t(DEFAULT_LANG, 'pushTitle'), body: t(DEFAULT_LANG, 'pushBody', mailbox) });
      await Promise.all(
        subs.map(async (s) => {
          try {
            await sender.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, payload, { TTL: PUSH_TTL_SECONDS });
          } catch (err) {
            const code = err?.statusCode;
            if (code === 404 || code === 410) await store.deleteSubscription(s.endpoint, null);
            audit({ at: new Date().toISOString(), event: 'push_failed', status: code ?? null });
          }
        }),
      );
    },
  };
}
