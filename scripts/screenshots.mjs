// Renders the Postify pages with a seeded store and a signed test session, then writes
// PNG screenshots. Uses the Playwright Chromium already on the machine. Not part of npm test.
// Usage: node scripts/screenshots.mjs <output-dir>

import { createRequire } from 'node:module';
import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import { createApp } from '../src/app.js';
import { MemoryStore } from '../src/store.js';
import { signValue } from '../src/session.js';
import { prepareOidc } from '../src/web.js';
import { createNotifier } from '../src/push.js';
import { startFakeOidc } from '../test/helpers/fake-oidc.js';

const require = createRequire(import.meta.url);
const { chromium } = require(join(process.env.NPM_GLOBAL ?? '/usr/lib/node_modules', 'playwright'));

const outDir = process.argv[2];
if (!outDir) throw new Error('usage: node scripts/screenshots.mjs <output-dir>');
await mkdir(outDir, { recursive: true });

const SECRET = 'screenshot-secret-'.padEnd(40, 'x');
const oidc = await startFakeOidc();
const store = new MemoryStore();
const cfg = {
  domain: 'posti.example.org',
  routes: [{ local: 'example-lists', mailbox: 'example-lists' }, { local: 'news', mailbox: 'news' }],
  spamThreshold: 5, brevoWebhookToken: 'x', mcpTokens: [], web: true, publicUrl: 'http://localhost',
  oidcIssuer: oidc.issuer, oidcClientId: oidc.clientId, oidcClientSecret: oidc.clientSecret,
  oidcGroupsClaim: 'groups', sessionSecret: SECRET,
  webGroupMailboxes: { 'parish-a': ['example-lists', 'news'] },
  vapid: { publicKey: 'BPlaceholderPublicKeyForScreenshotsOnly', privateKey: 'x', subject: 'mailto:ops@example.org' },
  vapidPublicKey: 'BPlaceholderPublicKeyForScreenshotsOnly', vapidPrivateKey: 'x',
};

const now = Date.now();
const at = (h) => new Date(now - h * 3600_000).toISOString();
const seed = [
  { subject: 'Lukijapalvelun vuorot tammikuulle', from: 'anna.esimerkki@example.org', text: 'Hei,\n\nTammikuun vuorolista on julkaistu. Tarkista oma vuorosi ja ilmoita mahdollisista muutoksista ennen 5.1.\n\nKiitos!', h: 2 },
  { subject: 'Kiitos osallistumisesta', from: 'pekka.esimerkki@example.org', text: 'Kiitos viime sunnuntain avusta. Tervetuloa seuraavaan kokoukseen.', h: 30 },
  { subject: '<img src=x onerror=alert(1)> Testi', from: 'testi@example.org', text: '<script>alert("ei suoriteta")</script>\nTämä viesti sisältää HTML-tekstiä, joka näkyy tekstinä.', h: 50 },
];
seed.forEach((s, i) => store.insert({ id: `00000000-0000-4000-8000-00000000000${i + 1}`, providerId: `p${i}`, mailbox: 'example-lists', from: s.from, recipients: ['example-lists@posti.example.org'], subject: s.subject, text: s.text, markdown: '', spamScore: 1, quarantined: false, receivedAt: at(s.h), sentAt: null, attachments: [{ name: 'vuorot.pdf', contentType: 'application/pdf', size: 1234, downloadToken: 'T' }] }));
store.insert({ id: '00000000-0000-4000-8000-000000000010', providerId: 'n1', mailbox: 'news', from: 'uutiset@example.org', recipients: ['news@posti.example.org'], subject: 'Kevään uutiskirje', text: 'Tervetuloa lukemaan.', markdown: '', spamScore: 0, quarantined: false, receivedAt: at(5), sentAt: null, attachments: [] });

const web = await prepareOidc(cfg);
const notifier = createNotifier({ store, vapid: cfg.vapid, sender: { setVapidDetails() {}, async sendNotification() {} } });
const app = createApp({ cfg, store, web, audit() {}, notifier });
await new Promise((r) => app.listen(0, '127.0.0.1', r));
const port = app.address().port;
cfg.publicUrl = `http://localhost:${port}`;
const base = `http://127.0.0.1:${port}`;
const sessionCookie = (sub, mailboxes, canReserve) => `postify_session=${signValue({ sub, mailboxes, canReserve }, SECRET, 3600)}`;
// A person with a reserved address and channels, and a person who may reserve one.
await store.reserveSlug('ilmoitukset', 'channel-owner');
await store.admitChannel('ilmoitukset', 'kuulutukset', { max: 50 });
await store.admitChannel('ilmoitukset', 'vuorot', { max: 50 });
await store.setChannelFlags('ilmoitukset', 'vuorot', { muted: true });
[['Kuulutus: sunnuntain jumalanpalvelus', 'kuulutukset', 1], ['Kirkkokahvit lauantaina', 'kuulutukset', 4], ['Tammikuun vuorot julkaistu', 'vuorot', 3], ['Yleinen tiedote', null, 6]].forEach(([subject, channel, h], i) =>
  store.insert({ id: `00000000-0000-4000-8000-00000000002${i}`, providerId: `c${i}`, mailbox: 'ilmoitukset', channel, from: 'seurakunta@example.org', recipients: ['ilmoitukset@posti.example.org'], subject, text: 'Lyhyt tiedote.', markdown: '', spamScore: 0, quarantined: false, receivedAt: at(h), sentAt: null, attachments: [] }));
const cookie = sessionCookie('screenshot-user', ['example-lists', 'news'], true);
const channelCookie = sessionCookie('channel-owner', [], true);
const reserveCookie = sessionCookie('new-person', [], true);

const browser = await chromium.launch({ args: ['--no-sandbox'] });
const shots = [
  { name: 'login', path: '/', auth: false, vw: 1280, vh: 720 },
  { name: 'mailboxes-desktop', path: '/', auth: true, vw: 1280, vh: 720 },
  { name: 'messages-desktop', path: '/mailbox/example-lists', auth: true, vw: 1280, vh: 720 },
  { name: 'message-escaped-desktop', path: `/message/00000000-0000-4000-8000-000000000003`, auth: true, vw: 1280, vh: 800 },
  { name: 'mailboxes-phone', path: '/', auth: true, vw: 390, vh: 844 },
  { name: 'messages-phone', path: '/mailbox/example-lists', auth: true, vw: 390, vh: 844 },
  { name: 'reserve-address-desktop', path: '/', auth: true, who: reserveCookie, vw: 1280, vh: 720 },
  { name: 'channels-desktop', path: '/mailbox/ilmoitukset?channel=kuulutukset', auth: true, who: channelCookie, vw: 1280, vh: 800 },
];
const results = [];
for (const s of shots) {
  const context = await browser.newContext({ viewport: { width: s.vw, height: s.vh }, deviceScaleFactor: 2, serviceWorkers: 'block' });
  if (s.auth) await context.addCookies([{ name: 'postify_session', value: (s.who ?? cookie).split('=')[1], url: base }]);
  const page = await context.newPage();
  const blocked = [];
  page.on('console', (m) => { if (m.type() === 'error') blocked.push(m.text()); });
  page.on('request', (r) => { if (!r.url().startsWith(base)) blocked.push(`external request: ${r.url()}`); });
  const alerts = [];
  page.on('dialog', async (d) => { alerts.push(d.message()); await d.dismiss(); });
  await page.goto(base + s.path, { waitUntil: 'load' });
  const file = join(outDir, `${s.name}.png`);
  await page.screenshot({ path: file, fullPage: true });
  results.push({ name: s.name, external: blocked.filter((b) => b.startsWith('external')).length, consoleErrors: blocked.filter((b) => !b.startsWith('external')).length, alerts: alerts.length });
  await context.close();
}
await browser.close();
app.close();
await oidc.close();
console.log(JSON.stringify(results, null, 2));
