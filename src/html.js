// HTML helpers. Every value from mail or identity claims goes through esc().
// Pages set a strict Content-Security-Policy: no inline script, no remote anything.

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
 * @param {{ title: string, body: string, user?: boolean, push?: boolean }} p
 */
export function page({ title, body, user = false, push = false }) {
  const nav = user
    ? `<nav><a href="/">Postify</a><form method="post" action="/logout"><button type="submit">Log out</button></form></nav>`
    : `<nav><a href="/">Postify</a></nav>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${esc(title)} · Postify</title>
<link rel="stylesheet" href="/static/app.css">
</head>
<body>
${nav}
<main>
${body}
</main>
${push ? '<script src="/static/push.js" defer></script>' : ''}
</body>
</html>
`;
}
