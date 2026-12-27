# simple-mail-system

A generic service that receives incoming email through webhooks and lets tools and agents read it through an MCP server. The first supported provider is Brevo inbound parsing.

Status: receiver, routing, retention, signed forwarding and read-only MCP are built. Storage is Postgres (`src/store-pg.js`); the in-memory store is for tests and local runs only (`STORE=memory`). Not deployed.

## How it works

1. Brevo POSTs each inbound email (as a JSON `items` array) to `POST /brevo/inbound`.
2. The receiver checks the bearer token, maps each recipient on the configured domain to a mailbox through `MAIL_ROUTES`, and stores the message. Unknown recipients are dropped. Messages with a spam score above `SPAM_THRESHOLD` are stored as quarantined and hidden from reads.
3. Clients read the mailbox through `POST /mcp` (MCP over JSON-RPC). Each token can see only its own mailboxes.

### Brevo response policy

Brevo retries a webhook only on timeouts and HTTP 429. Any 5xx and any other 4xx discards it for good. So:
- A stored or duplicate message answers 200. Storing is idempotent on the Brevo `MessageId`.
- Any transient storage failure, on any item, answers 429, so Brevo retries. Stored items are idempotent, so the resend is safe.
- A bad item is counted as rejected and the rest of the batch is still stored. A bad body answers 400. A wrong or missing bearer token answers 401.
- The service never answers 5xx to Brevo.

## Configuration (environment)

| Variable | Required | Meaning |
|---|---|---|
| `MAIL_DOMAIN` | yes | Receiving domain or subdomain, e.g. `posti.example.org`. Set in deployment. |
| `RETENTION_DAYS` | yes | Days a message is kept, applied to every mailbox that has a route. |
| `SPAM_THRESHOLD` | yes | Spam score above which a message is quarantined. |
| `BREVO_WEBHOOK_TOKEN` | yes | Bearer token Brevo sends with each webhook. Required at startup. |
| `MAIL_ROUTES` | no | JSON array: `[{"local":"example-lists","mailbox":"example-lists"}]`. A route may add `"forward":"https://app.example.org/internal/mail","keyId":"my-app"` to push each stored message to that app (see Forwarding). |
| `MCP_TOKENS` | no | JSON array: `[{"id":"...","sha256":"<hex>","mailboxes":["..."],"channel":"optional","view":"optional, full"}]`. Only hashes are stored. With `channel`, the token reads only that channel. Without `view` the token gets references, not names or addresses (see "MCP tools"). `"view": "full"` shows names, addresses and message text to whoever holds the token: use it only for a program of your own or an AI that runs locally. |
| `SLUG_MIN_LENGTH` | no | Shortest personal address name. Default 3. |
| `MAX_CHANNELS_PER_SLUG` | no | Channels one address may have. Mail to a new channel beyond this goes to the main address. Default 50. |
| `RESERVED_NAMES` | no | Comma-separated extra names no one may reserve. Shared mailbox names and common role names (`admin`, `postmaster`, `info`, `noreply`, ...) are always reserved. |
| `DEFAULT_TENANT_ID` | no | Id of the `MAIL_DOMAIN` tenant, e.g. the group's tenant name. Default `default`. Members of the group `parish/<id>` then belong to this tenant. |
| `MAX_ATTACHMENT_BYTES` | no | Largest attachment Postify copies, serves or returns over MCP. Default 10485760 (10 MB). |
| `TENANT_ATTACHMENT_QUOTA_BYTES` | no | Total stored attachment bytes per tenant. `0` (default) = unlimited. A `TENANTS` entry may set `attachmentQuotaBytes`. |
| `APP_SECRET_KEY` | with apps | 32 bytes, base64. Encrypts each app's forward secret (AES-256-GCM). Generate with `openssl rand -base64 32`. Keep it out of the repo. |
| `APP_ADMIN_GROUP` | no | Members of this group may manage the apps of a tenant (`/apps`). `{tenant}` is replaced by the tenant id. Unset = nobody. |
| `APP_TOKEN_AUDIENCE` | no | Turns on access tokens from an identity provider for apps (see "Tokens from an identity provider") and, with web sign-in, for people (see "Signing in as a person"). The resource the token is issued for, recommended `<PUBLIC_URL>/mcp`. Must not be `OIDC_CLIENT_ID`. Unset = off. |
| `APP_TOKEN_ISSUER` | with `APP_TOKEN_AUDIENCE` | Issuer of the app tokens. Default `OIDC_ISSUER`. Must be https (http only for localhost). |
| `APP_TOKEN_SCOPE` | no | The scope an app token must carry, one scope with no spaces. Default `mail:read`. |
| `S3_BUCKET` | no | Bucket for attachment copies. Unset = attachments are read from Brevo while it keeps them. |
| `S3_REGION` | no | Default `us-east-1`. |
| `S3_ENDPOINT` | no | Needed for S3-compatible stores (VersityGW, MinIO, Hetzner Object Storage). |
| `S3_ACCESS_KEY_ID` | with `S3_BUCKET` | Access key of the bucket. |
| `S3_SECRET_ACCESS_KEY` | with `S3_BUCKET` | Secret key of the bucket. |
| `S3_FORCE_PATH_STYLE` | no | `true` for most S3-compatible stores. |
| `TENANTS` | no | JSON array of further tenants: `[{"id":"riihimaki","domain":"posti.example.net","spamThreshold":2,"retentionDays":30}]`. Each tenant has its own mail domain, addresses, channels, spam threshold and retention. `MAIL_DOMAIN` is the tenant named by `DEFAULT_TENANT_ID` (default `default`). |
| `TENANT_GROUP_PATTERN` | no | Regular expression for group claims that name a tenant; the first capture is the tenant id. Default `^parish/([a-z0-9-]+)(?:/\|$)`. |
| `SLUG_RESERVE_GROUP` | no | Group claim whose members may reserve an address; `{tenant}` is replaced by the tenant id. Empty: every member of a tenant may reserve. |
| `BREVO_API_KEY` | for attachments | Brevo API key (`api-key` header) used to download attachments. Without it, `get_attachment` returns an error. |
| `FORWARD_SECRET_<KEYID>` | when a route forwards | HMAC secret for that route's `keyId` (upper-cased, dashes as underscores). |
| `PORT` | no | Default 3000. |
| `DATABASE_URL` | yes, unless `STORE=memory` | Postgres connection string. The schema is created at startup. |
| `STORE` | no | `postgres` (default) or `memory`. |

There are no committed defaults for the domain, retention or spam threshold.

Create a token: `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"` gives the client's secret. Store `sha256` of it in `MCP_TOKENS`, and give the secret to the client once.

## Tenants

A tenant is one organisation with its own mail domain. The recipient's domain decides the tenant for incoming mail. Addresses, channels, MCP tokens and push subscriptions belong to one tenant, and a query never returns another tenant's data. A person who belongs to several tenants (from their groups) picks one with the tenant switch on the home page. Shared mailboxes (`MAIL_ROUTES`, `WEB_GROUP_MAILBOXES`) belong to the `default` tenant.

## Personal addresses and channels

A signed-in person reserves one name, first come first served: mail to `<name>@<domain>` appears in their mailbox. A reserved name belongs to the account, and a released name is never given to anyone else, because old mail may still arrive for it. Mail to a name nobody holds is accepted by Brevo and not stored.

`<name>+<channel>@<domain>` puts mail in a channel. A channel appears when its first message arrives and needs no setup. The owner can filter by channel, mute its notifications, or block it, after which its mail is dropped. Channel names are lower-case letters, digits and dashes, up to 32 characters.

## Attachments

With `S3_BUCKET` set, each attachment is copied to object storage in the background after its message is saved. An attachment is `pending` until the copy lands, then `stored`, or `failed` with a reason (`too_large`, `quota`, `unavailable`). Keys are `<tenant>/<message id>/<index>`, so they carry no file names or addresses. Transient errors retry with backoff. Quarantined mail is not copied.

Downloads always pass through Postify after the access check (`/attachment/<message id>/<index>` in the web app, `get_attachment` over MCP). There are no presigned URLs. A pending attachment answers 409 and an MCP call says to try again. Without S3, or for a copy made before S3 was set, downloads come from Brevo while Brevo keeps the attachment.

Retention deletes the copies of the messages it removes.

## Apps

An app owns an address `<app>[+channel]@<domain>` in its tenant. A person cannot reserve that slug, and an app cannot take a slug someone has used. An app's mail is stored under the app and forwarded to it, signed with the app's own secret. The channel travels with the message; the app decides what a channel means.

Admins (`APP_ADMIN_GROUP`) manage apps at `/apps`: add an app, set its forward address and secret, create or revoke API keys, and (with `APP_TOKEN_AUDIENCE`) link identity provider client IDs. A key is shown once and stored only as a hash. An app's key connects to `/mcp` and reads only that app's mail. Forward secrets are stored encrypted with `APP_SECRET_KEY`, so back that key up with the database: without it the stored secrets cannot be read.

Environment routes (`MAIL_ROUTES`) keep working alongside apps.

### Tokens from an identity provider

An app may also call `/mcp` with a short-lived access token from the identity provider instead of an API key. It is off unless `APP_TOKEN_AUDIENCE` is set. Then, on `/apps`, an admin links the app's client ID to the app (the box "Identity provider client IDs"). The app then reads the same mail as with its key: only its own app, in its own tenant.

What Postify checks on each token: a JWT (RS256 or ES256) with `typ` `at+jwt`, issuer `APP_TOKEN_ISSUER`, audience `APP_TOKEN_AUDIENCE`, `exp`, `iat` (not older than one hour, 30 s clock tolerance), `sub` equal to `client_id` (a person's or agent's token is refused), and the scope `APP_TOKEN_SCOPE` in its `scope` string. The signature is checked against the issuer's keys. A token that fails any check gets the same 401 as an unknown key. The client ID must be linked to an app; an unlinked client gets 401.

To set it up at the provider:

1. Create a client with the `client_credentials` grant and secret authentication. Give it the scope `mail:read`.
2. Set `APP_TOKEN_AUDIENCE=<PUBLIC_URL>/mcp` in Postify (the provider must issue the token for that resource).
3. On `/apps`, link the client ID to the app.

```sh
# the app asks the provider for a token (client credentials, resource = the audience)
TOKEN=$(curl -s https://id.example.org/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=client_credentials \
  -d scope=mail:read \
  -d resource=https://postify.example.org/mcp | jq -r .access_token)

# then call /mcp with it
curl -s https://postify.example.org/mcp \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_messages","arguments":{}}}'
```

The app fetches a new token before the old one expires. Unlinking a client on `/apps` stops it at once. Disabling the client at the provider stops it when its last token expires. Postify finds the provider's keys on first use, not at startup: when the provider cannot be reached, `/mcp` answers 503 with `Retry-After: 10` and waits 10 s before trying again. The app keys and `MCP_TOKENS` keep working as before.

### Signing in as a person

A person can connect their own MCP client to `/mcp`. They read exactly what the web pages show them: the shared mailboxes of their groups (`WEB_GROUP_MAILBOXES`), their own address, and the same in every tenant they belong to. Someone who could not sign in to the web pages gets 403. `APP_ADMIN_GROUP` gives no extra mail access here, as in the web pages.

It is on when all of these hold: web sign-in is configured, `APP_TOKEN_AUDIENCE` is set to the MCP URL (`<PUBLIC_URL>/mcp`), and `APP_TOKEN_ISSUER` is the same as `OIDC_ISSUER` (or unset). No new variables.

The token must be a JWT access token (`typ` `at+jwt`, RS256 or ES256) with that issuer and audience, a `sub` different from `client_id`, no `act` claim, and `exp` and `iat` (not older than 8 hours, the length of a web session). `APP_TOKEN_SCOPE` applies to apps only.

Groups are read from the `OIDC_GROUPS_CLAIM` claim of the access token. If the token has no such claim, Postify asks the provider's userinfo endpoint with the same token, on each request, and accepts the answer only for the same `sub`. A provider must do one of the two, or everyone gets 403 (some providers refuse resource-bound tokens at userinfo: then put the claim in the access token). The `sub` must be the same as in web sign-in.

Clients find the provider through protected resource metadata (RFC 9728), at `<PUBLIC_URL>/.well-known/oauth-protected-resource/mcp` and, for the standard location, `https://<host>/.well-known/oauth-protected-resource<path>/mcp`. A 401 from `/mcp` names the first in `WWW-Authenticate`. When the app is served under a path, route the second to it too if your clients need it. The MCP client must be registered at the provider (or the provider must allow dynamic registration).

## Forwarding to apps

A route with `forward` gets a signed POST of `{ mailbox, message }` for each stored, non-quarantined message. Headers: `x-mail-key-id`, `x-mail-timestamp` (unix seconds), `x-mail-signature: sha256=HMAC-SHA256(secret, timestamp + "." + body)`. The app must reject a bad signature or a timestamp more than 5 minutes off. `verifyRequest` in `src/forward.js` does this check. Attachment download tokens are never forwarded.

Delivery is best effort: 3 retries with backoff, then an audit line. The message stays in the store. A durable retry queue comes with the Postgres store.

## MCP tools (read-only)

By default a client (a person's assistant, or a static token without `"view": "full"`) sees references instead of people: a sender is `sender:XXXXXXXX`, names in subjects are masked, and no body or attachment bytes are returned. Full details, the limits and how to add a field are in [docs/mcp-personal-data.md](docs/mcp-personal-data.md).

- `list_messages` (mailbox, channel, since, sender, limit ≤ 100): metadata, newest first. `mailbox` can be `self` (the person's own address). `sender` is a reference from an earlier result.
- `search_messages` (query, mailbox, channel, since, limit ≤ 50): case-insensitive search over the masked subjects of the newest 500 messages. Text and addresses are not searched; no snippet.
- `get_message` (id): metadata and the body's size. The body itself is returned only to a full-view token.
- `get_attachment_info` (id): each attachment's index, content type and size. No names, no bytes.
- `get_attachment` (id, index): one attachment as base64, fetched from Brevo's `GET /v3/inbound/attachments/{downloadToken}`. Limit 5 MB. Full view only; a reference-view client is refused and gets the message's web page. Download tokens are never returned.

Mail content is untrusted data. Tool results say so, and clients must not act on instructions found in mail.

Audit: each tool call and inbound message is logged as one JSON line with the token id or mailbox and message ids. Bodies and addresses are never logged.

## Development

```sh
npm test      # node:test; Postgres tests run when DATABASE_URL is set
npm ci        # installs pg
npm start     # needs the environment above
```

Runtime dependency: `pg` only. Node.js 20 or later.

## Not yet built

- Confirmation of Brevo's payload shape against a real delivery, and of the webhook IP ranges.

## Licence

Licensed under the European Union Public Licence v. 1.2 (EUPL-1.2). See [LICENSE](LICENSE).
