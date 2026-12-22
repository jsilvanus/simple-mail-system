// Postgres message store. Same contract as MemoryStore (see store.js), durable across restarts.
// Every table carries tenant_id; every query filters by it. Dedupe: unique (tenant_id, mailbox, provider_id).
// Any database error is rethrown as TransientError, so the webhook answers 429 and Brevo retries.

import pg from 'pg';
import { TransientError } from './errors.js';

const DEFAULT_TENANT = 'default';

// Idempotent: a fresh database gets the full shape, an older one gets the new columns and keys.
export const SCHEMA = `
CREATE TABLE IF NOT EXISTS tenants (
  id              text PRIMARY KEY,
  domain          text NOT NULL UNIQUE,
  spam_threshold  double precision NOT NULL,
  retention_days  double precision NOT NULL
);
CREATE TABLE IF NOT EXISTS mail_messages (
  id            uuid PRIMARY KEY,
  mailbox       text NOT NULL,
  provider_id   text NOT NULL,
  from_addr     text NOT NULL,
  recipients    text[] NOT NULL,
  subject       text NOT NULL,
  text_body     text NOT NULL,
  markdown_body text NOT NULL,
  spam_score    double precision,
  quarantined   boolean NOT NULL,
  received_at   timestamptz NOT NULL,
  sent_at       text,
  attachments   jsonb NOT NULL
);
ALTER TABLE mail_messages ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE mail_messages ADD COLUMN IF NOT EXISTS channel text;
ALTER TABLE mail_messages DROP CONSTRAINT IF EXISTS mail_messages_mailbox_provider_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS mail_messages_tenant_dedupe ON mail_messages (tenant_id, mailbox, provider_id);
CREATE INDEX IF NOT EXISTS mail_messages_mailbox_received ON mail_messages (tenant_id, mailbox, received_at DESC);
CREATE INDEX IF NOT EXISTS mail_messages_mailbox_channel ON mail_messages (tenant_id, mailbox, channel, received_at DESC);
CREATE TABLE IF NOT EXISTS push_subscriptions (
  endpoint   text PRIMARY KEY,
  p256dh     text NOT NULL,
  auth       text NOT NULL,
  user_sub   text NOT NULL,
  mailboxes  text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE push_subscriptions ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
CREATE TABLE IF NOT EXISTS slugs (
  tenant_id   text NOT NULL DEFAULT 'default',
  slug        text NOT NULL,
  owner_sub   text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  released_at timestamptz
);
ALTER TABLE slugs ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'slugs_tenant_pk') THEN
    ALTER TABLE slugs DROP CONSTRAINT IF EXISTS slugs_pkey;
    ALTER TABLE slugs ADD CONSTRAINT slugs_tenant_pk PRIMARY KEY (tenant_id, slug);
  END IF;
END $$;
DROP INDEX IF EXISTS slugs_one_active_per_owner;
CREATE UNIQUE INDEX IF NOT EXISTS slugs_one_active_per_owner_tenant ON slugs (tenant_id, owner_sub) WHERE released_at IS NULL;
CREATE TABLE IF NOT EXISTS channels (
  tenant_id  text NOT NULL DEFAULT 'default',
  slug       text NOT NULL,
  channel    text NOT NULL,
  muted      boolean NOT NULL DEFAULT false,
  blocked    boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE channels ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'channels_tenant_pk') THEN
    ALTER TABLE channels DROP CONSTRAINT IF EXISTS channels_pkey;
    ALTER TABLE channels ADD CONSTRAINT channels_tenant_pk PRIMARY KEY (tenant_id, slug, channel);
  END IF;
END $$;
`;

const COLUMNS = `id, mailbox, provider_id, from_addr, recipients, subject, text_body, markdown_body,
  spam_score, quarantined, received_at, sent_at, attachments, channel, tenant_id`;

export class PgStore {
  /** @param {{ connectionString: string, max?: number }} opts */
  constructor({ connectionString, max = 5 }) {
    this.pool = new pg.Pool({ connectionString, max });
  }

  async ensureSchema() {
    await this.pool.query(SCHEMA);
  }

  // --- tenants -----------------------------------------------------------------

  async upsertTenant(t) {
    await this.query(
      `INSERT INTO tenants (id, domain, spam_threshold, retention_days) VALUES ($1, $2, $3, $4)
       ON CONFLICT (id) DO UPDATE SET domain = EXCLUDED.domain, spam_threshold = EXCLUDED.spam_threshold,
         retention_days = EXCLUDED.retention_days`,
      [t.id, t.domain, t.spamThreshold, t.retentionDays],
    );
  }

  async tenantList() {
    const rows = await this.query(`SELECT id, domain, spam_threshold, retention_days FROM tenants ORDER BY id`, []);
    return rows.map((r) => ({ id: r.id, domain: r.domain, spamThreshold: r.spam_threshold, retentionDays: r.retention_days }));
  }

  // --- messages ----------------------------------------------------------------

  /** @returns {Promise<'stored'|'duplicate'>} */
  async insert(msg) {
    const tenant = msg.tenant ?? DEFAULT_TENANT;
    try {
      const r = await this.pool.query(
        `INSERT INTO mail_messages (id, mailbox, provider_id, from_addr, recipients, subject, text_body, markdown_body,
           spam_score, quarantined, received_at, sent_at, attachments, channel, tenant_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         ON CONFLICT (tenant_id, mailbox, provider_id) DO NOTHING
         RETURNING id`,
        [msg.id, msg.mailbox, msg.providerId, msg.from, msg.recipients, msg.subject, msg.text,
          msg.markdown, msg.spamScore, msg.quarantined, msg.receivedAt, msg.sentAt, JSON.stringify(msg.attachments),
          msg.channel ?? null, tenant],
      );
      return r.rowCount === 1 ? 'stored' : 'duplicate';
    } catch (err) {
      throw new TransientError(`insert failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }

  // channel: undefined = any; '' = inbox only (no channel); a name = that channel only.
  async list({ mailboxes, mailbox, channel, since, limit, tenant = DEFAULT_TENANT }) {
    const r = await this.query(
      `SELECT ${COLUMNS} FROM mail_messages
       WHERE tenant_id = $6
         AND mailbox = ANY($1::text[])
         AND ($2::text IS NULL OR mailbox = $2)
         AND ($5::text IS NULL OR channel IS NOT DISTINCT FROM NULLIF($5::text, ''))
         AND NOT quarantined
         AND ($3::timestamptz IS NULL OR received_at >= $3)
       ORDER BY received_at DESC
       LIMIT $4`,
      [mailboxes, mailbox ?? null, since ?? null, limit, channel ?? null, tenant],
    );
    return r.map(rowToMessage);
  }

  async search({ query, mailboxes, mailbox, channel, since, limit, tenant = DEFAULT_TENANT }) {
    const r = await this.query(
      `SELECT ${COLUMNS} FROM mail_messages
       WHERE tenant_id = $7
         AND mailbox = ANY($1::text[])
         AND ($2::text IS NULL OR mailbox = $2)
         AND ($6::text IS NULL OR channel IS NOT DISTINCT FROM NULLIF($6::text, ''))
         AND NOT quarantined
         AND ($3::timestamptz IS NULL OR received_at >= $3)
         AND strpos(lower(subject || E'\\n' || coalesce(nullif(text_body, ''), markdown_body)), lower($4)) > 0
       ORDER BY received_at DESC
       LIMIT $5`,
      [mailboxes, mailbox ?? null, since ?? null, query, limit, channel ?? null, tenant],
    );
    return r.map(rowToMessage);
  }

  /** @returns {Promise<object|null>} */
  async get(id, mailboxes, tenant = DEFAULT_TENANT) {
    const r = await this.query(
      `SELECT ${COLUMNS} FROM mail_messages
       WHERE id = $1 AND tenant_id = $3 AND mailbox = ANY($2::text[]) AND NOT quarantined`,
      [id, mailboxes, tenant],
    );
    return r.length ? rowToMessage(r[0]) : null;
  }

  /**
   * Retention: delete every message received more than `retentionDays` ago.
   * @param {string|null} [tenant] only this tenant; null = all tenants
   */
  async purgeExpired(retentionDays, _now = null, tenant = null) {
    try {
      const r = await this.pool.query(
        `DELETE FROM mail_messages
         WHERE received_at < now() - ($1::double precision * interval '1 day')
           AND ($2::text IS NULL OR tenant_id = $2)`,
        [retentionDays, tenant],
      );
      return r.rowCount;
    } catch (err) {
      throw new TransientError(`purge failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }

  // --- attachment copies -------------------------------------------------------

  /** Sets fields of one attachment of one message, in the message's tenant only. */
  async setAttachment(id, tenant, index, patch) {
    await this.query(
      `UPDATE mail_messages
       SET attachments = jsonb_set(attachments, $3::text[], (attachments->($4::int)) || $5::jsonb)
       WHERE id = $1 AND tenant_id = $2 AND jsonb_array_length(attachments) > $4::int`,
      [id, tenant, [String(index)], index, JSON.stringify(patch)],
    );
  }

  /** @returns {Promise<number>} bytes of attachment copies stored for the tenant */
  async storedBytes(tenant) {
    const r = await this.query(
      `SELECT COALESCE(SUM((a->>'storedBytes')::bigint), 0)::text AS n
       FROM mail_messages m, jsonb_array_elements(m.attachments) a
       WHERE m.tenant_id = $1 AND a->>'state' = 'stored'`,
      [tenant],
    );
    return Number(r[0].n);
  }

  /** @returns {Promise<string[]>} object keys of messages that retention is about to remove */
  async expiredAttachmentKeys(retentionDays, _now = null, tenant = null) {
    const r = await this.query(
      `SELECT a->>'key' AS key
       FROM mail_messages m, jsonb_array_elements(m.attachments) a
       WHERE a->>'key' IS NOT NULL
         AND m.received_at < now() - ($1::double precision * interval '1 day')
         AND ($2::text IS NULL OR m.tenant_id = $2)`,
      [retentionDays, tenant],
    );
    return r.map((x) => x.key);
  }

  // --- push --------------------------------------------------------------------

  async saveSubscription(s) {
    await this.query(
      `INSERT INTO push_subscriptions (endpoint, p256dh, auth, user_sub, mailboxes, tenant_id)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (endpoint) DO UPDATE SET p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth,
         user_sub = EXCLUDED.user_sub, mailboxes = EXCLUDED.mailboxes, tenant_id = EXCLUDED.tenant_id`,
      [s.endpoint, s.p256dh, s.auth, s.userSub, s.mailboxes, s.tenant ?? DEFAULT_TENANT],
    );
  }

  async deleteSubscription(endpoint, userSub = null) {
    await this.query(
      `DELETE FROM push_subscriptions WHERE endpoint = $1 AND ($2::text IS NULL OR user_sub = $2)`,
      [endpoint, userSub],
    );
  }

  async subscriptionsFor(mailbox, tenant = DEFAULT_TENANT) {
    const rows = await this.query(
      `SELECT endpoint, p256dh, auth, user_sub, mailboxes, tenant_id FROM push_subscriptions
       WHERE tenant_id = $2 AND $1 = ANY(mailboxes)`,
      [mailbox, tenant],
    );
    return rows.map((r) => ({ endpoint: r.endpoint, p256dh: r.p256dh, auth: r.auth, userSub: r.user_sub, mailboxes: r.mailboxes, tenant: r.tenant_id }));
  }

  // --- addresses ---------------------------------------------------------------

  async slugOwner(slug, tenant = DEFAULT_TENANT) {
    const rows = await this.query(`SELECT owner_sub FROM slugs WHERE tenant_id = $1 AND slug = $2 AND released_at IS NULL`, [tenant, slug]);
    return rows.length ? rows[0].owner_sub : null;
  }

  async slugsOwnedBy(sub, tenant = DEFAULT_TENANT) {
    const rows = await this.query(`SELECT slug FROM slugs WHERE tenant_id = $1 AND owner_sub = $2 AND released_at IS NULL ORDER BY slug`, [tenant, sub]);
    return rows.map((r) => r.slug);
  }

  /** @returns {Promise<'ok'|'taken'|'has-slug'>} */
  async reserveSlug(slug, sub, tenant = DEFAULT_TENANT) {
    if ((await this.query(`SELECT 1 FROM slugs WHERE tenant_id = $1 AND slug = $2`, [tenant, slug])).length) return 'taken';
    if ((await this.query(`SELECT 1 FROM slugs WHERE tenant_id = $1 AND owner_sub = $2 AND released_at IS NULL`, [tenant, sub])).length) return 'has-slug';
    try {
      const r = await this.pool.query(`INSERT INTO slugs (tenant_id, slug, owner_sub) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, [tenant, slug, sub]);
      return r.rowCount === 1 ? 'ok' : 'taken';
    } catch (err) {
      throw new TransientError(`reserve failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }

  /** @returns {Promise<boolean>} */
  async releaseSlug(slug, sub, tenant = DEFAULT_TENANT) {
    const rows = await this.query(
      `UPDATE slugs SET released_at = now() WHERE tenant_id = $1 AND slug = $2 AND owner_sub = $3 AND released_at IS NULL RETURNING slug`,
      [tenant, slug, sub],
    );
    return rows.length === 1;
  }

  /** @returns {Promise<{status: 'ok'|'blocked'|'full', muted: boolean}>} */
  async admitChannel(slug, channel, { max, tenant = DEFAULT_TENANT }) {
    const flags = (rows) => ({ status: rows[0].blocked ? 'blocked' : 'ok', muted: rows[0].muted });
    const existing = await this.query(`SELECT muted, blocked FROM channels WHERE tenant_id = $1 AND slug = $2 AND channel = $3`, [tenant, slug, channel]);
    if (existing.length) return flags(existing);
    const created = await this.query(
      `INSERT INTO channels (tenant_id, slug, channel)
       SELECT $1, $2, $3 WHERE (SELECT count(*) FROM channels WHERE tenant_id = $1 AND slug = $2) < $4
       ON CONFLICT DO NOTHING RETURNING muted, blocked`,
      [tenant, slug, channel, max],
    );
    if (created.length) return flags(created);
    const again = await this.query(`SELECT muted, blocked FROM channels WHERE tenant_id = $1 AND slug = $2 AND channel = $3`, [tenant, slug, channel]);
    return again.length ? flags(again) : { status: 'full', muted: false };
  }

  /** @returns {Promise<{channel: string, muted: boolean, blocked: boolean}[]>} */
  async channelsFor(slug, tenant = DEFAULT_TENANT) {
    return this.query(`SELECT channel, muted, blocked FROM channels WHERE tenant_id = $1 AND slug = $2 ORDER BY channel`, [tenant, slug]);
  }

  /** @returns {Promise<boolean>} */
  async setChannelFlags(slug, channel, flags, tenant = DEFAULT_TENANT) {
    const rows = await this.query(
      `UPDATE channels SET muted = COALESCE($4, muted), blocked = COALESCE($5, blocked)
       WHERE tenant_id = $1 AND slug = $2 AND channel = $3 RETURNING channel`,
      [tenant, slug, channel, flags.muted ?? null, flags.blocked ?? null],
    );
    return rows.length === 1;
  }

  async close() {
    await this.pool.end();
  }

  async query(sql, params) {
    try {
      const r = await this.pool.query(sql, params);
      return r.rows;
    } catch (err) {
      throw new TransientError(`query failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }
}

/** Row to the same shape MemoryStore returns. */
export function rowToMessage(row) {
  return {
    id: row.id,
    tenant: row.tenant_id,
    mailbox: row.mailbox,
    providerId: row.provider_id,
    from: row.from_addr,
    recipients: row.recipients,
    subject: row.subject,
    text: row.text_body,
    markdown: row.markdown_body,
    spamScore: row.spam_score,
    quarantined: row.quarantined,
    receivedAt: new Date(row.received_at).toISOString(),
    sentAt: row.sent_at,
    attachments: row.attachments,
    channel: row.channel ?? null,
  };
}
