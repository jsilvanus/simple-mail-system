// Maps recipient addresses to delivery targets.
//  - Shared mailboxes: MAIL_ROUTES, exact local part on the configured domain (unchanged).
//  - Personal addresses: <slug>[+<channel>]@<domain>. The slug must be reserved and active
//    (see store.slugOwner). Anything else is not stored.

export const DEFAULT_RESERVED = [
  'abuse', 'admin', 'help', 'hello', 'hostmaster', 'info', 'mailer-daemon', 'no-reply', 'noreply',
  'postmaster', 'root', 'security', 'support', 'webmaster', 'www',
];
export const MAX_SLUG = 32;
const NAME = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
export const CHANNEL_MAX = 32;

/** @returns {boolean} a channel name: lower-case letters, digits and dashes, 1-32 chars */
export const validChannel = (c) => typeof c === 'string' && c.length <= CHANNEL_MAX && NAME.test(c);

/**
 * Splits a recipient on the configured domain into its local part, slug and channel.
 * @returns {{ local: string, slug: string, channel: string|null } | null}
 */
export function splitRecipient(address, domain) {
  const at = address.lastIndexOf('@');
  if (at < 1 || address.slice(at + 1) !== domain) return null;
  const local = address.slice(0, at);
  const plus = local.indexOf('+');
  const slug = plus === -1 ? local : local.slice(0, plus);
  const channel = plus === -1 ? null : local.slice(plus + 1);
  if (!NAME.test(slug) || slug.length > MAX_SLUG) return null;
  if (channel !== null && !validChannel(channel)) return null;
  return { local, slug, channel };
}

/**
 * Why a slug cannot be reserved, or null when it can. Shared mailbox names and reserved
 * words are never personal addresses.
 * @returns {'invalid'|'reserved'|null}
 */
export function slugProblem(slug, cfg) {
  const min = cfg.slugMinLength ?? 3;
  if (!NAME.test(slug) || slug.length < min || slug.length > MAX_SLUG) return 'invalid';
  const shared = new Set([
    ...cfg.routes.flatMap((r) => [r.local, r.mailbox]),
    ...Object.values(cfg.webGroupMailboxes ?? {}).flat(),
  ]);
  const reserved = new Set([...DEFAULT_RESERVED, ...(cfg.reservedNames ?? [])]);
  if (shared.has(slug) || reserved.has(slug)) return 'reserved';
  return null;
}

/**
 * @param {string[]} recipients lower-case addresses
 * @param {{ domain: string, routes: any[] }} cfg
 * @param {{ slugOwner: (slug: string) => Promise<string|null> }} store
 * @returns {Promise<{ shared: string[], personal: Map<string, {channel: string|null}[]> }>}
 */
export async function resolveTargets(recipients, cfg, store) {
  const shared = new Set();
  const personal = new Map();
  for (const addr of recipients) {
    const parts = splitRecipient(addr, cfg.domain);
    if (!parts) continue;
    const route = cfg.routes.find((r) => r.local === parts.local);
    if (route) {
      shared.add(route.mailbox);
      continue;
    }
    if (!personal.has(parts.slug)) personal.set(parts.slug, []);
    personal.get(parts.slug).push({ channel: parts.channel });
  }
  for (const slug of [...personal.keys()]) {
    if (!(await store.slugOwner(slug))) personal.delete(slug);
  }
  return { shared: [...shared], personal };
}

/**
 * @param {string} address  lower-case recipient address
 * @param {{ domain: string, routes: { local: string, mailbox: string }[] }} cfg
 * @returns {string|null}
 */
export function resolveMailbox(address, cfg) {
  const at = address.lastIndexOf('@');
  if (at < 1) return null;
  const local = address.slice(0, at);
  const domain = address.slice(at + 1);
  if (domain !== cfg.domain) return null;
  const route = cfg.routes.find((r) => r.local === local);
  return route ? route.mailbox : null;
}

/**
 * @param {string[]} recipients
 * @param {{ domain: string, routes: any[] }} cfg
 * @returns {string[]} distinct mailboxes
 */
export function resolveMailboxes(recipients, cfg) {
  return [...new Set(recipients.map((a) => resolveMailbox(a, cfg)).filter(Boolean))];
}
