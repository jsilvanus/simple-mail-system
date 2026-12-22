// Message store interface and an in-memory implementation.
// A Postgres store with the same methods replaces this in deployment. The contract:
// - every record belongs to one tenant; a read never returns another tenant's data.
//   The tenant is the default 'default' when a call does not name one (the single-domain setup);
// - insert is idempotent per (tenant, mailbox, providerId);
// - quarantined is written with the message, in the same insert;
// - reads never return quarantined messages, or messages outside the given mailboxes;
// - retention purges every message older than the tenant's retention.

export const DEFAULT_TENANT = 'default';

export class MemoryStore {
  constructor() {
    /** @type {Map<string, any>} message id -> message */
    this.messages = new Map();
    /** @type {Map<string, string>} "tenant\nmailbox\nproviderId" -> message id */
    this.index = new Map();
    /** @type {Map<string, object>} endpoint -> subscription */
    this.subs = new Map();
    /** @type {Map<string, {owner: string, releasedAt: string|null}>} "tenant\nslug" -> reservation (never deleted) */
    this.slugs = new Map();
    /** @type {Map<string, {muted: boolean, blocked: boolean}>} "tenant\nslug\nchannel" -> flags */
    this.channels = new Map();
    /** @type {Map<string, object>} tenant id -> tenant */
    this.tenants = new Map();
    /** @type {Map<string, object>} "tenant\nslug" -> app */
    this.apps = new Map();
    /** @type {Map<string, object>} key id -> app key (hash only) */
    this.appKeys = new Map();
    /** @type {Map<string, object>} identity provider client id -> link to one app */
    this.appClients = new Map();
  }

  // --- tenants -----------------------------------------------------------------

  /** @param {{ id: string, domain: string, spamThreshold: number, retentionDays: number }} t */
  async upsertTenant(t) {
    this.tenants.set(t.id, { ...t });
  }

  async tenantList() {
    return [...this.tenants.values()];
  }

  // --- push --------------------------------------------------------------------

  /** @param {{ endpoint: string, p256dh: string, auth: string, userSub: string, mailboxes: string[], tenant?: string }} s */
  async saveSubscription(s) {
    this.subs.set(s.endpoint, { ...s, tenant: s.tenant ?? DEFAULT_TENANT });
  }

  /** Removes one subscription. With userSub given, only that person's own subscription. */
  async deleteSubscription(endpoint, userSub = null) {
    const s = this.subs.get(endpoint);
    if (s && (userSub === null || s.userSub === userSub)) this.subs.delete(endpoint);
  }

  /** @returns {Promise<object[]>} subscriptions of people who may read this mailbox in this tenant */
  async subscriptionsFor(mailbox, tenant = DEFAULT_TENANT) {
    return [...this.subs.values()].filter((s) => s.tenant === tenant && s.mailboxes.includes(mailbox));
  }

  // --- addresses ---------------------------------------------------------------

  /** @returns {Promise<string|null>} owner account of an active slug in the tenant, or null */
  async slugOwner(slug, tenant = DEFAULT_TENANT) {
    const e = this.slugs.get(`${tenant}\n${slug}`);
    return e && !e.releasedAt ? e.owner : null;
  }

  /** @returns {Promise<string[]>} active slugs of one account in the tenant */
  async slugsOwnedBy(sub, tenant = DEFAULT_TENANT) {
    return [...this.slugs]
      .filter(([k, e]) => k.startsWith(`${tenant}\n`) && e.owner === sub && !e.releasedAt)
      .map(([k]) => k.slice(tenant.length + 1));
  }

  /**
   * One active slug per account and tenant, first come first served. A slug is never given to
   * anyone else again in its tenant, even after release.
   * @returns {Promise<'ok'|'taken'|'has-slug'>}
   */
  async reserveSlug(slug, sub, tenant = DEFAULT_TENANT) {
    if (this.slugs.has(`${tenant}\n${slug}`) || this.apps.has(`${tenant}\n${slug}`)) return 'taken';
    if ((await this.slugsOwnedBy(sub, tenant)).length > 0) return 'has-slug';
    this.slugs.set(`${tenant}\n${slug}`, { owner: sub, releasedAt: null });
    return 'ok';
  }

  /** @returns {Promise<boolean>} true when the slug was active and owned by `sub` */
  async releaseSlug(slug, sub, tenant = DEFAULT_TENANT) {
    const e = this.slugs.get(`${tenant}\n${slug}`);
    if (!e || e.owner !== sub || e.releasedAt) return false;
    e.releasedAt = new Date().toISOString();
    return true;
  }

  /**
   * Admits mail to a channel. A new channel appears on its first message, up to `max` per slug.
   * @returns {Promise<{status: 'ok'|'blocked'|'full', muted: boolean}>}
   */
  async admitChannel(slug, channel, { max, tenant = DEFAULT_TENANT }) {
    const key = `${tenant}\n${slug}\n${channel}`;
    const f = this.channels.get(key);
    if (f) return { status: f.blocked ? 'blocked' : 'ok', muted: f.muted };
    const prefix = `${tenant}\n${slug}\n`;
    const count = [...this.channels.keys()].filter((k) => k.startsWith(prefix)).length;
    if (count >= max) return { status: 'full', muted: false };
    this.channels.set(key, { muted: false, blocked: false });
    return { status: 'ok', muted: false };
  }

  /** @returns {Promise<{channel: string, muted: boolean, blocked: boolean}[]>} */
  async channelsFor(slug, tenant = DEFAULT_TENANT) {
    const prefix = `${tenant}\n${slug}\n`;
    return [...this.channels]
      .filter(([k]) => k.startsWith(prefix))
      .map(([k, f]) => ({ channel: k.slice(prefix.length), muted: f.muted, blocked: f.blocked }));
  }

  /** @returns {Promise<boolean>} false when the channel does not exist yet */
  async setChannelFlags(slug, channel, flags, tenant = DEFAULT_TENANT) {
    const f = this.channels.get(`${tenant}\n${slug}\n${channel}`);
    if (!f) return false;
    Object.assign(f, flags);
    return true;
  }

  // --- messages ----------------------------------------------------------------

  /**
   * @param {any} msg  normalized message, with `mailbox`, `providerId`, `quarantined`, optional `tenant`, `channel`
   * @returns {'stored'|'duplicate'}
   */
  insert(msg) {
    const tenant = msg.tenant ?? DEFAULT_TENANT;
    const key = `${tenant}\n${msg.mailbox}\n${msg.providerId}`;
    if (this.index.has(key)) return 'duplicate';
    this.messages.set(msg.id, { ...msg, tenant, channel: msg.channel ?? null });
    this.index.set(key, msg.id);
    return 'stored';
  }

  /**
   * channel: undefined = any; '' = inbox only (no channel); a name = that channel only.
   * @param {{ mailboxes: string[], mailbox?: string, channel?: string, since?: string, limit: number, tenant?: string }} q
   */
  list({ mailboxes, mailbox, channel, since, limit, tenant = DEFAULT_TENANT }) {
    const allowed = new Set(mailboxes);
    const sinceMs = since ? Date.parse(since) : null;
    return [...this.messages.values()]
      .filter((m) => m.tenant === tenant && allowed.has(m.mailbox) && (!mailbox || m.mailbox === mailbox))
      .filter((m) => channel === undefined || (channel === '' ? m.channel === null : m.channel === channel))
      .filter((m) => !m.quarantined)
      .filter((m) => sinceMs === null || Date.parse(m.receivedAt) >= sinceMs)
      .sort((a, b) => (a.receivedAt < b.receivedAt ? 1 : -1))
      .slice(0, limit);
  }

  /** Case-insensitive substring search over subject, plain text and markdown. */
  search({ query, mailboxes, mailbox, channel, since, limit, tenant = DEFAULT_TENANT }) {
    const q = query.toLowerCase();
    return this.list({ mailboxes, mailbox, channel, since, limit: Infinity, tenant })
      .filter((m) => `${m.subject}\n${m.text || m.markdown}`.toLowerCase().includes(q))
      .slice(0, limit);
  }

  /** @returns {any|null} */
  get(id, mailboxes, tenant = DEFAULT_TENANT) {
    const m = this.messages.get(id);
    if (!m || m.tenant !== tenant || m.quarantined || !mailboxes.includes(m.mailbox)) return null;
    return m;
  }

  // --- apps --------------------------------------------------------------------

  /** An app takes a slug no person has (active or released) and no other app has. */
  async appAdd(tenant, slug, { name, forwardUrl, forwardSecretEnc }) {
    const k = `${tenant}\n${slug}`;
    if (this.slugs.has(k) || this.apps.has(k)) return 'taken';
    this.apps.set(k, { tenant, slug, name, forwardUrl, forwardSecretEnc, createdAt: new Date().toISOString() });
    return 'ok';
  }

  async appGet(slug, tenant = DEFAULT_TENANT) {
    return this.apps.get(`${tenant}\n${slug}`) ?? null;
  }

  async appList(tenant = DEFAULT_TENANT) {
    return [...this.apps.values()].filter((a) => a.tenant === tenant);
  }

  async appSetForward(tenant, slug, forwardUrl, forwardSecretEnc) {
    const a = this.apps.get(`${tenant}\n${slug}`);
    if (!a) return false;
    Object.assign(a, { forwardUrl, forwardSecretEnc });
    return true;
  }

  async appKeyAdd(tenant, slug, { id, hash, label }) {
    if (!this.apps.has(`${tenant}\n${slug}`)) return false;
    this.appKeys.set(id, { id, tenant, slug, hash, label, createdAt: new Date().toISOString(), revokedAt: null });
    return true;
  }

  async appKeysFor(tenant, slug) {
    return [...this.appKeys.values()]
      .filter((k) => k.tenant === tenant && k.slug === slug)
      .map(({ id, label, createdAt, revokedAt }) => ({ id, label, createdAt, revokedAt }));
  }

  async appKeyRevoke(tenant, slug, id) {
    const k = this.appKeys.get(id);
    if (!k || k.tenant !== tenant || k.slug !== slug || k.revokedAt) return false;
    k.revokedAt = new Date().toISOString();
    return true;
  }

  /** @returns {Promise<{tenant: string, slug: string, id: string}|null>} an active key of an existing app */
  async appKeyFind(hash) {
    for (const k of this.appKeys.values()) {
      if (k.hash === hash && !k.revokedAt && this.apps.has(`${k.tenant}\n${k.slug}`)) return { tenant: k.tenant, slug: k.slug, id: k.id };
    }
    return null;
  }

  // --- app clients (access tokens from an identity provider) -------------------

  /** A client id belongs to one app in one tenant. Linking again, to any app, is 'taken'. */
  async appClientLink(tenant, slug, clientId) {
    if (!this.apps.has(`${tenant}\n${slug}`)) return 'not-found';
    if (this.appClients.has(clientId)) return 'taken';
    this.appClients.set(clientId, { clientId, tenant, slug, createdAt: new Date().toISOString() });
    return 'ok';
  }

  async appClientUnlink(tenant, slug, clientId) {
    const c = this.appClients.get(clientId);
    if (!c || c.tenant !== tenant || c.slug !== slug) return false;
    this.appClients.delete(clientId);
    return true;
  }

  async appClientsFor(tenant, slug) {
    return [...this.appClients.values()]
      .filter((c) => c.tenant === tenant && c.slug === slug)
      .map(({ clientId, createdAt }) => ({ clientId, createdAt }));
  }

  /** @returns {Promise<{tenant: string, slug: string}|null>} the app of a linked client, if the app exists */
  async appClientFind(clientId) {
    const c = this.appClients.get(clientId);
    if (!c || !this.apps.has(`${c.tenant}\n${c.slug}`)) return null;
    return { tenant: c.tenant, slug: c.slug };
  }

  // --- attachment copies -------------------------------------------------------

  /** Sets fields of one attachment of one message, in the message's tenant only. */
  async setAttachment(id, tenant, index, patch) {
    const m = this.messages.get(id);
    if (!m || m.tenant !== tenant || !m.attachments[index]) return;
    m.attachments[index] = { ...m.attachments[index], ...patch };
  }

  /** @returns {Promise<number>} bytes of attachment copies stored for the tenant */
  async storedBytes(tenant) {
    let n = 0;
    for (const m of this.messages.values()) {
      if (m.tenant !== tenant) continue;
      for (const a of m.attachments) if (a.state === 'stored') n += a.storedBytes || 0;
    }
    return n;
  }

  /** @returns {Promise<string[]>} object keys of messages that retention is about to remove */
  async expiredAttachmentKeys(retentionDays, now = new Date(), tenant = null) {
    const cutoff = now.getTime() - retentionDays * 24 * 60 * 60 * 1000;
    const keys = [];
    for (const m of this.messages.values()) {
      if ((tenant !== null && m.tenant !== tenant) || Date.parse(m.receivedAt) >= cutoff) continue;
      for (const a of m.attachments) if (a.key) keys.push(a.key);
    }
    return keys;
  }

  /**
   * Retention: drop every message received more than `retentionDays` ago.
   * @param {number} retentionDays
   * @param {Date} [now]
   * @param {string|null} [tenant] only this tenant; null = all tenants
   * @returns {number} removed count
   */
  purgeExpired(retentionDays, now = new Date(), tenant = null) {
    const cutoff = now.getTime() - retentionDays * 24 * 60 * 60 * 1000;
    let removed = 0;
    for (const [id, m] of this.messages) {
      if (tenant !== null && m.tenant !== tenant) continue;
      if (Date.parse(m.receivedAt) < cutoff) {
        this.messages.delete(id);
        this.index.delete(`${m.tenant}\n${m.mailbox}\n${m.providerId}`);
        removed += 1;
      }
    }
    return removed;
  }
}
