// Message store interface and an in-memory implementation.
// A Postgres implementation with the same methods replaces this in deployment; the
// behaviour (idempotent insert on id, mailbox filter, retention purge) is the contract.

export class TransientError extends Error {
  constructor(message) {
    super(message);
    this.transient = true;
  }
}

export class MemoryStore {
  constructor() {
    /** @type {Map<string, any>} */
    this.messages = new Map();
  }

  /**
   * Idempotent on msg.id. Brevo can resend the same message after a timeout.
   * @param {any} msg  normalized message with `mailbox` and `spamScore`
   * @returns {'stored'|'duplicate'}
   */
  insert(msg) {
    if (this.messages.has(msg.id)) return 'duplicate';
    this.messages.set(msg.id, { ...msg, quarantined: false });
    return 'stored';
  }

  /** Quarantine is set by the caller when spam score is over the threshold. */
  setQuarantined(id, value) {
    const m = this.messages.get(id);
    if (m) m.quarantined = value;
  }

  /**
   * Readable messages for the given mailboxes only. Quarantined messages are hidden.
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

  /** Case-insensitive substring search over subject and text. */
  search({ query, mailboxes, mailbox, since, limit }) {
    const q = query.toLowerCase();
    return this.list({ mailboxes, mailbox, since, limit: Infinity })
      .filter((m) => `${m.subject}\n${m.text}`.toLowerCase().includes(q))
      .slice(0, limit);
  }

  /** @returns {any|null} only if the message's mailbox is in `mailboxes` and not quarantined */
  get(id, mailboxes) {
    const m = this.messages.get(id);
    if (!m || m.quarantined || !mailboxes.includes(m.mailbox)) return null;
    return m;
  }

  /**
   * Retention: drop messages older than their mailbox's retention window.
   * @param {Record<string, number>} retentionDaysByMailbox
   * @param {Date} now
   * @returns {number} removed count
   */
  purgeExpired(retentionDaysByMailbox, now = new Date()) {
    let removed = 0;
    for (const [id, m] of this.messages) {
      const days = retentionDaysByMailbox[m.mailbox];
      if (days === undefined) continue;
      const cutoff = now.getTime() - days * 24 * 60 * 60 * 1000;
      if (Date.parse(m.receivedAt) < cutoff) {
        this.messages.delete(id);
        removed += 1;
      }
    }
    return removed;
  }
}
