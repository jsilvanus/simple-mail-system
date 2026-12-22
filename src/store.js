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
    /** @type {Map<string, {owner: string, releasedAt: string|null}>} slug -> reservation (never deleted) */
    this.slugs = new Map();
    /** @type {Map<string, {muted: boolean, blocked: boolean}>} "slug\nchannel" -> flags */
    this.channels = new Map();
  }

  // --- addresses ---------------------------------------------------------------

  /** @returns {Promise<string|null>} owner account of an active slug, or null */
  async slugOwner(slug) {
    const e = this.slugs.get(slug);
    return e && !e.releasedAt ? e.owner : null;
  }

  /** @returns {Promise<string[]>} active slugs of one account */
  async slugsOwnedBy(sub) {
    return [...this.slugs].filter(([, e]) => e.owner === sub && !e.releasedAt).map(([slug]) => slug);
  }

  /**
   * One active slug per account, first come first served. A slug is never given to anyone
   * else again, even after release.
   * @returns {Promise<'ok'|'taken'|'has-slug'>}
   */
  async reserveSlug(slug, sub) {
    if (this.slugs.has(slug)) return 'taken';
    if ((await this.slugsOwnedBy(sub)).length > 0) return 'has-slug';
    this.slugs.set(slug, { owner: sub, releasedAt: null });
    return 'ok';
  }

  /** @returns {Promise<boolean>} true when the slug was active and owned by `sub` */
  async releaseSlug(slug, sub) {
    const e = this.slugs.get(slug);
    if (!e || e.owner !== sub || e.releasedAt) return false;
    e.releasedAt = new Date().toISOString();
    return true;
  }

  /**
   * Admits mail to a channel. A new channel appears on its first message, up to `max` per slug.
   * @returns {Promise<{status: 'ok'|'blocked'|'full', muted: boolean}>}
   */
  async admitChannel(slug, channel, { max }) {
    const key = `${slug}\n${channel}`;
    const f = this.channels.get(key);
    if (f) return { status: f.blocked ? 'blocked' : 'ok', muted: f.muted };
    const count = [...this.channels.keys()].filter((k) => k.startsWith(`${slug}\n`)).length;
    if (count >= max) return { status: 'full', muted: false };
    this.channels.set(key, { muted: false, blocked: false });
    return { status: 'ok', muted: false };
  }

  /** @returns {Promise<{channel: string, muted: boolean, blocked: boolean}[]>} */
  async channelsFor(slug) {
    return [...this.channels]
      .filter(([k]) => k.startsWith(`${slug}\n`))
      .map(([k, f]) => ({ channel: k.slice(slug.length + 1), muted: f.muted, blocked: f.blocked }));
  }

  /** @returns {Promise<boolean>} false when the channel does not exist yet */
  async setChannelFlags(slug, channel, flags) {
    const f = this.channels.get(`${slug}\n${channel}`);
    if (!f) return false;
    Object.assign(f, flags);
    return true;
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
    this.messages.set(msg.id, { ...msg, channel: msg.channel ?? null });
    this.index.set(key, msg.id);
    return 'stored';
  }

  /**
   * channel: undefined = any; '' = inbox only (no channel); a name = that channel only.
   * @param {{ mailboxes: string[], mailbox?: string, channel?: string, since?: string, limit: number }} q
   */
  list({ mailboxes, mailbox, channel, since, limit }) {
    const allowed = new Set(mailboxes);
    const sinceMs = since ? Date.parse(since) : null;
    return [...this.messages.values()]
      .filter((m) => allowed.has(m.mailbox) && (!mailbox || m.mailbox === mailbox))
      .filter((m) => channel === undefined || (channel === '' ? m.channel === null : m.channel === channel))
      .filter((m) => !m.quarantined)
      .filter((m) => sinceMs === null || Date.parse(m.receivedAt) >= sinceMs)
      .sort((a, b) => (a.receivedAt < b.receivedAt ? 1 : -1))
      .slice(0, limit);
  }

  /** Case-insensitive substring search over subject, plain text and markdown. */
  search({ query, mailboxes, mailbox, channel, since, limit }) {
    const q = query.toLowerCase();
    return this.list({ mailboxes, mailbox, channel, since, limit: Infinity })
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
