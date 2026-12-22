// Message store interface and an in-memory implementation.
// A Postgres store with the same methods replaces this in deployment. The contract:
// - insert is idempotent per (mailbox, providerId), so a Brevo resend or a second route
//   for the same mail does not duplicate a copy in the same mailbox;
// - quarantined is written with the message, in the same insert;
// - reads never return quarantined messages, or messages outside the given mailboxes;
// - retention purges every message older than retentionDays.

export class MemoryStore {
  constructor() {
    /** @type {Map<string, any>} */
    this.messages = new Map();
    /** @type {Map<string, string>} "mailbox\nproviderId" -> message id */
    this.index = new Map();
    /** @type {Map<string, object>} endpoint -> subscription */
    this.subs = new Map();
  }

  /** @param {{ endpoint: string, p256dh: string, auth: string, userSub: string, mailboxes: string[] }} s */
  async saveSubscription(s) {
    this.subs.set(s.endpoint, { ...s });
  }

  /** Removes one subscription. With userSub given, only that person's own subscription. */
  async deleteSubscription(endpoint, userSub = null) {
    const s = this.subs.get(endpoint);
    if (s && (userSub === null || s.userSub === userSub)) this.subs.delete(endpoint);
  }

  /** @returns {Promise<object[]>} subscriptions of people who may read this mailbox */
  async subscriptionsFor(mailbox) {
    return [...this.subs.values()].filter((s) => s.mailboxes.includes(mailbox));
  }

  /**
   * @param {any} msg  normalized message, with `mailbox`, `providerId`, `quarantined`
   * @returns {'stored'|'duplicate'}
   */
  insert(msg) {
    const key = `${msg.mailbox}\n${msg.providerId}`;
    if (this.index.has(key)) return 'duplicate';
    this.messages.set(msg.id, { ...msg });
    this.index.set(key, msg.id);
    return 'stored';
  }

  /**
   * @param {{ mailboxes: string[], mailbox?: string, since?: string, limit: number }} q
   */
  list({ mailboxes, mailbox, since, limit }) {
    const allowed = new Set(mailboxes);
    const sinceMs = since ? Date.parse(since) : null;
    return [...this.messages.values()]
      .filter((m) => allowed.has(m.mailbox) && (!mailbox || m.mailbox === mailbox))
      .filter((m) => !m.quarantined)
      .filter((m) => sinceMs === null || Date.parse(m.receivedAt) >= sinceMs)
      .sort((a, b) => (a.receivedAt < b.receivedAt ? 1 : -1))
      .slice(0, limit);
  }

  /** Case-insensitive substring search over subject, plain text and markdown. */
  search({ query, mailboxes, mailbox, since, limit }) {
    const q = query.toLowerCase();
    return this.list({ mailboxes, mailbox, since, limit: Infinity })
      .filter((m) => `${m.subject}\n${m.text || m.markdown}`.toLowerCase().includes(q))
      .slice(0, limit);
  }

  /** @returns {any|null} */
  get(id, mailboxes) {
    const m = this.messages.get(id);
    if (!m || m.quarantined || !mailboxes.includes(m.mailbox)) return null;
    return m;
  }

  /**
   * Retention: drop every message received more than `retentionDays` ago.
   * @returns {number} removed count
   */
  purgeExpired(retentionDays, now = new Date()) {
    const cutoff = now.getTime() - retentionDays * 24 * 60 * 60 * 1000;
    let removed = 0;
    for (const [id, m] of this.messages) {
      if (Date.parse(m.receivedAt) < cutoff) {
        this.messages.delete(id);
        this.index.delete(`${m.mailbox}\n${m.providerId}`);
        removed += 1;
      }
    }
    return removed;
  }
}
