# Personal data in the MCP tools

Postify's MCP server (`/mcp`) can show an AI assistant the mail a person may read. By default it
shows the AI references instead of people: a sender is `sender:XXXXXXXX`, not an address, and names
in subjects are masked. Message bodies and attachment bytes are not given to the AI at all.

This page says what the AI sees, how references are made, what is still visible, and how to add a
field without leaking it. The code is in `src/mcp-privacy.js` (masking, references, field lists)
and `src/mcp.js` (the tools).

## Two views

Every MCP token has a view.

| Token | View | Who |
| --- | --- | --- |
| A person signed in with their own access token (`/mcp` sign-in) | reference | the person's AI assistant |
| An entry in `MCP_TOKENS` without `"view"` | reference | the default for any static token |
| An entry in `MCP_TOKENS` with `"view": "full"` | full | a program of your own, or an AI that runs locally |
| An app's API key (`pa_...`) | full | the app, which already gets the same mail by webhook |
| An app's linked client (identity provider token) | full | the app, which already gets the same mail by webhook |

**Warning.** The `full` view shows names, email addresses and message text to whatever holds the
token. Use it only for a program of your own, or an AI that runs on your own machine. At startup,
Postify writes one warning line that names the token ids with the `full` view (ids only).

## What a reference-view client sees

Message metadata has these fields and no others:

| Field | Meaning |
| --- | --- |
| `id` | The message id (a UUID). |
| `mailbox` | `self` for the person's own address, otherwise the shared mailbox name. |
| `channel` | The channel name, or `null` for the inbox. |
| `sender` | `sender:XXXXXXXX`, or `null` when the message has no sender. |
| `subject` | The subject with contact details masked and sender or recipient names masked. |
| `receivedAt` | When the message arrived. |
| `attachments` | How many attachments there are (a count, not names). |
| `url` | The message page in the web app, when the web app is on. |
| `tenant` | Only when the person belongs to several organisations. |

Tools:

- `list_messages`: metadata, newest first. Optional `sender` (a reference) lists one sender's
  messages among the newest 500.
- `search_messages`: searches the masked subjects of the newest 500 messages. It does not search
  message text, addresses or attachment names, and returns no snippet.
- `get_message`: the metadata above, plus `bodyHidden: true` and `bodyBytes`. No body.
- `get_attachment_info`: each attachment's index, content type and size. No names, no bytes.
- `get_attachment`: refused with an error that names the message page in the web app, where the
  person can download the file. No bytes are read.

Results are marked as untrusted data, as before.

## References

A reference is `sender:` followed by 8 Crockford base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`).
It is the first 40 bits of `HMAC-SHA-256(key, JSON.stringify([tenant, viewer, sender]))`, where
`key = HMAC-SHA-256(server secret, "postify mcp person reference v1")`.

- The sender is normalised first: trimmed, Unicode NFC, lower case, spaces collapsed.
- The **viewer** is the signed-in person (their subject), or `token:<id>` for a static token.
- The **tenant** is the organisation. The same sender in another organisation has another reference.
- Nothing is stored. The same viewer, tenant and sender always give the same reference, and
  another viewer or tenant gives a different one.
- The server secret is `SESSION_SECRET` when web sign-in is on. Without web sign-in, Postify uses a
  random key created at startup, so references change on every restart.

The web app shows the signed-in person's reference for each sender (the mailbox table and the
message page, labelled "Tunniste tekoälyavustajassa" / "Reference in the AI assistant"), so the
person knows whom their assistant means. It shows them only when person sign-in to `/mcp` is on.
Pasting a reference into the mailbox search box lists that sender's messages among the newest 500.

## Masking

- **Contact details in free text** are masked: email addresses become `[email hidden]`, phone
  numbers `[phone hidden]`, Finnish personal identity codes `[id hidden]`. UUIDs, ISO dates,
  `d.m.yyyy` dates and opening-hour ranges such as `08.00-16.00` are kept.
- **Names in subjects.** A word of the subject is masked as `[name hidden]` when it is a name part
  of the sender's or a recipient's address. Name parts are the parts of the local part, split on
  `.`, `_`, `+`, `-` and digits, of three or more letters. Generic parts such as `info`, `office`,
  `noreply`, `posti` and `toimisto` are never names, and neither are the names of shared mailboxes.
  Letters fold: `ä` and `å` match `a`, `ö` matches `o`. For a part of four or more letters, a Finnish
  ending of up to four letters also matches (`Matti` and `Mattiin` for `matti.virtanen@`).

## Known limits

- **A name that is not in the addresses is shown.** `Matti Virtasen loma` from `matti.virtanen@`
  becomes `[name hidden] Virtasen loma`: the stem changes (`Virtanen` to `Virtasen`), so the rule
  does not match it. Any name in a subject that is not a part of the sender's or a recipient's
  address is shown as written.
- **Other masking misses.** A name in the message text is never returned in the reference view, but
  a name in a subject that is not in the addresses is. A word that is a name part and also an
  ordinary word (for example a recipient called `lists`) is masked too: over-masking, by design.
- **Subject search is on the masked subject.** A name can only be found by the parts that are shown.
- **Sender references are not names.** An AI that sees the same reference twice knows it is the
  same sender, and can count how often each sender writes.
- **Mailbox names are shown** when they are shared mailbox names (for example `office`). Only the
  person's own address is shown as `self`.
- **Channel names** are shown as written. Do not name a channel after a person.
- **Tenant names** are shown only when the person belongs to more than one organisation.
- **Several organisations.** Message pages show only the organisation selected in the web app, so
  the `url` of a message in another organisation opens there only after the person switches.
- **No resources.** The server offers tools only. If resources are added, they must use the same
  field lists.
- **Full view** shows everything and is not masked. See the warning above.

## Adding a field

1. Decide whether an AI should see it. If not, leave it out.
2. Add it to the allowlist in `refsMessage` or `refsAttachment` (`src/mcp-privacy.js`), never by
   spreading a stored message into a result.
3. If it is free text written by staff, pass it through `maskContacts` (and `cleanSubject` for a
   subject). A new free-text field needs the same treatment.
4. Add it to the seeded test in `test/mcp-personal-data.test.js` (the test fails if a seeded string
   reaches a reference-view response) and to the tool descriptions in `src/mcp.js`.
5. Update this page.

Errors: only messages that Postify writes on purpose are returned. Any other failure becomes
`Internal error` with no details, and is not logged with personal data.
