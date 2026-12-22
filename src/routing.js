// Maps recipient addresses on the configured domain to mailboxes. A message is stored
// once per distinct mailbox it routes to. Unknown recipients are ignored.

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
