// Maps a recipient address on the configured domain to a mailbox.
// Unknown recipients are dropped (the caller answers 2xx; see brevo.js).

/**
 * @param {string} address  lower-case recipient address
 * @param {{ domain: string, routes: { local: string, mailbox: string }[] }} cfg
 * @returns {string|null} mailbox name, or null when no route matches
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
