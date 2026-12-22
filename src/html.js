// HTML helpers. Every value from mail or identity claims goes through esc().
// Pages set a strict Content-Security-Policy: no inline script, no remote anything.

import { t, LANGS } from './i18n.js';

export function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

export const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

/**
 * @param {{ title: string, body: string, lang: string, user?: boolean, push?: boolean }} p
 */
export function page({ title, body, lang, user = false, push = false, base = '' }) {
  const langLinks = LANGS.filter((l) => l !== lang)
    .map((l) => `<a href="${esc(base)}/lang/${l}">${l === 'fi' ? 'Suomi' : 'English'}</a>`)
    .join(' ');
  const logout = user ? `<form method="post" action="${esc(base)}/logout"><button type="submit">${esc(t(lang, 'signOut'))}</button></form>` : '';
  const nav = `<nav><a href="${esc(base)}/">${esc(t(lang, 'appName'))}</a><span class="right">${langLinks}${logout}</span></nav>`;
  return `<!doctype html>
<html lang="${esc(lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${esc(title)} · ${esc(t(lang, 'appName'))}</title>
<meta name="postify-base" content="${esc(base)}">
<link rel="stylesheet" href="${esc(base)}/static/app.css">
</head>
<body>
${nav}
<main>
${body}
</main>
${push ? `<script src="${esc(base)}/static/push.js" defer></script>` : ''}
</body>
</html>
`;
}
