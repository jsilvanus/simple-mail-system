// Postgres message store. Same contract as MemoryStore (see store.js), durable across restarts.
// Dedupe: unique (mailbox, provider_id), so a Brevo resend is a no-op.
// Any database error is rethrown as TransientError, so the webhook answers 429 and Brevo retries.

import pg from 'pg';
import { TransientError } from './errors.js';

export const SCHEMA = `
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
  attachments   jsonb NOT NULL,
  UNIQUE (mailbox, provider_id)
);
CREATE INDEX IF NOT EXISTS mail_messages_mailbox_received ON mail_messages (mailbox, received_at DESC);
ALTER TABLE mail_messages ADD COLUMN IF NOT EXISTS channel text;
CREATE INDEX IF NOT EXISTS mail_messages_mailbox_channel ON mail_messages (mailbox, channel, received_at DESC);
CREATE TABLE IF NOT EXISTS slugs (
  slug        text PRIMARY KEY,
  owner_sub   text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  released_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS slugs_one_active_per_owner ON slugs (owner_sub) WHERE released_at IS NULL;
CREATE TABLE IF NOT EXISTS channels (
  slug       text NOT NULL,
  channel    text NOT NULL,
  muted      boolean NOT NULL DEFAULT false,
  blocked    boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (slug, channel)
);
CREATE TABLE IF NOT EXISTS push_subscriptions (
  endpoint   text PRIMARY KEY,
  p256dh     text NOT NULL,
  auth       text NOT NULL,
  user_sub   text NOT NULL,
  mailboxes  text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
`;

const COLUMNS = `id, mailbox, provider_id, from_addr, recipients, subject, text_body, markdown_body,
  spam_score, quarantined, received_at, sent_at, attachments, channel`;

export class PgStore {
  /** @param {{ connectionString: string, max?: number }} opts */
  constructor({ connectionString, max = 5 }) {
    this.pool = new pg.Pool({ connectionString, max });
  }

  async ensureSchema() {
    await this.pool.query(SCHEMA);
  }

  /** @returns {Promise<'stored'|'duplicate'>} */
  async insert(msg) {
    try {
      const r = await this.pool.query(
        `INSERT INTO mail_messages (${COLUMNS})
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (mailbox, provider_id) DO NOTHING
         RETURNING id`,
        [msg.id, msg.mailbox, msg.providerId, msg.from, msg.recipients, msg.subject, msg.text,
          msg.markdown, msg.spamScore, msg.quarantined, msg.receivedAt, msg.sentAt, JSON.stringify(msg.attachments),
          msg.channel ?? null],
      );
      return r.rowCount === 1 ? 'stored' : 'duplicate';
    } catch (err) {
      throw new TransientError(`insert failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }

  async list({ mailboxes, mailbox, channel, since, limit }) {
    const r = await this.query(
      `SELECT ${COLUMNS} FROM mail_messages
       WHERE mailbox = ANY($1::text[])
         AND ($2::text IS NULL OR mailbox = $2)
         AND ($5::text IS NULL OR channel IS NOT DISTINCT FROM NULLIF($5::text, ''))
         AND NOT quarantined
         AND ($3::timestamptz IS NULL OR received_at >= $3)
       ORDER BY received_at DESC
       LIMIT $4`,
      [mailboxes, mailbox ?? null, since ?? null, limit, channel ?? null],
    );
    return r.map(rowToMessage);
  }

  async search({ query, mailboxes, mailbox, channel, since, limit }) {
    const r = await this.query(
      `SELECT ${COLUMNS} FROM mail_messages
       WHERE mailbox = ANY($1::text[])
         AND ($2::text IS NULL OR mailbox = $2)
         AND ($6::text IS NULL OR channel IS NOT DISTINCT FROM NULLIF($6::text, ''))
         AND NOT quarantined
         AND ($3::timestamptz IS NULL OR received_at >= $3)
         AND strpos(lower(subject || E'\\n' || coalesce(nullif(text_body, ''), markdown_body)), lower($4)) > 0
       ORDER BY received_at DESC
       LIMIT $5`,
      [mailboxes, mailbox ?? null, since ?? null, query, limit, channel ?? null],
    );
    return r.map(rowToMessage);
  }

  /** @returns {Promise<object|null>} */
  async get(id, mailboxes) {
    const r = await this.query(
      `SELECT ${COLUMNS} FROM mail_messages
       WHERE id = $1 AND mailbox = ANY($2::text[]) AND NOT quarantined`,
      [id, mailboxes],
    );
    return r.length ? rowToMessage(r[0]) : null;
  }

  /** Retention: delete every message received more than `retentionDays` ago. */
  async purgeExpired(retentionDays) {
    try {
      const r = await this.pool.query(
        `DELETE FROM mail_messages
         WHERE received_at < now() - ($1::double precision * interval '1 day')`,
        [retentionDays],
      );
      return r.rowCount;
    } catch (err) {
      throw new TransientError(`purge failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }

  async saveSubscription(s) {
    await this.query(
      `INSERT INTO push_subscriptions (endpoint, p256dh, auth, user_sub, mailboxes)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (endpoint) DO UPDATE SET p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth,
         user_sub = EXCLUDED.user_sub, mailboxes = EXCLUDED.mailboxes`,
      [s.endpoint, s.p256dh, s.auth, s.userSub, s.mailboxes],
    );
  }

  async deleteSubscription(endpoint, userSub = null) {
    await this.query(
      `DELETE FROM push_subscriptions WHERE endpoint = $1 AND ($2::text IS NULL OR user_sub = $2)`,
      [endpoint, userSub],
    );
  }

  async subscriptionsFor(mailbox) {
    const rows = await this.query(
      `SELECT endpoint, p256dh, auth, user_sub, mailboxes FROM push_subscriptions WHERE $1 = ANY(mailboxes)`,
      [mailbox],
    );
    return rows.map((r) => ({ endpoint: r.endpoint, p256dh: r.p256dh, auth: r.auth, userSub: r.user_sub, mailboxes: r.mailboxes }));
  }

  // --- addresses ---------------------------------------------------------------

  async slugOwner(slug) {
    const rows = await this.query(`SELECT owner_sub FROM slugs WHERE slug = $1 AND released_at IS NULL`, [slug]);
    return rows.length ? rows[0].owner_sub : null;
  }

  async slugsOwnedBy(sub) {
    const rows = await this.query(`SELECT slug FROM slugs WHERE owner_sub = $1 AND released_at IS NULL ORDER BY slug`, [sub]);
    return rows.map((r) => r.slug);
  }

  /** @returns {Promise<'ok'|'taken'|'has-slug'>} */
  async reserveSlug(slug, sub) {
    if ((await this.query(`SELECT 1 FROM slugs WHERE slug = $1`, [slug])).length) return 'taken';
    if ((await this.query(`SELECT 1 FROM slugs WHERE owner_sub = $1 AND released_at IS NULL`, [sub])).length) return 'has-slug';
    try {
      const r = await this.pool.query(`INSERT INTO slugs (slug, owner_sub) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [slug, sub]);
      return r.rowCount === 1 ? 'ok' : 'taken';
    } catch (err) {
      throw new TransientError(`reserve failed: ${err?.code ?? err?.name ?? 'error'}`);
    }
  }

  /** @returns {Promise<boolean>} */
  async releaseSlug(slug, sub) {
    const rows = await this.query(
      `UPDATE slugs SET released_at = now() WHERE slug = $1 AND owner_sub = $2 AND released_at IS NULL RETURNING slug`,
      [slug, sub],
    );
    return rows.length === 1;
  }

  /** @returns {Promise<{status: 'ok'|'blocked'|'full', muted: boolean}>} */
  async admitChannel(slug, channel, { max }) {
    const flags = (rows) => ({ status: rows[0].blocked ? 'blocked' : 'ok', muted: rows[0].muted });
    const existing = await this.query(`SELECT muted, blocked FROM channels WHERE slug = $1 AND channel = $2`, [slug, channel]);
    if (existing.length) return flags(existing);
    const created = await this.query(
      `INSERT INTO channels (slug, channel)
       SELECT $1, $2 WHERE (SELECT count(*) FROM channels WHERE slug = $1) < $3
       ON CONFLICT DO NOTHING RETURNING muted, blocked`,
      [slug, channel, max],
    );
    if (created.length) return flags(created);
    const again = await this.query(`SELECT muted, blocked FROM channels WHERE slug = $1 AND channel = $2`, [slug, channel]);
    return again.length ? flags(again) : { status: 'full', muted: false };
  }

  /** @returns {Promise<{channel: string, muted: boolean, blocked: boolean}[]>} */
  async channelsFor(slug) {
    const rows = await this.query(`SELECT channel, muted, blocked FROM channels WHERE slug = $1 ORDER BY channel`, [slug]);
    return rows;
  }

  /** @returns {Promise<boolean>} */
  async setChannelFlags(slug, channel, flags) {
    const rows = await this.query(
      `UPDATE channels SET muted = COALESCE($3, muted), blocked = COALESCE($4, blocked)
       WHERE slug = $1 AND channel = $2 RETURNING channel`,
      [slug, channel, flags.muted ?? null, flags.blocked ?? null],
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
