# simple-mail-system

A generic service that receives incoming email through webhooks. The first supported provider is Brevo inbound parsing. The service also includes an MCP server that lets tools and agents check the received mail.

## Scope

- Receive inbound email via provider webhooks (Brevo inbound parsing first).
- Store received messages for later inspection.
- Expose an MCP server for checking the received mail.

Status: early setup. The implementation is being developed.

## Licence

Licensed under the European Union Public Licence v. 1.2 (EUPL-1.2). See [LICENSE](LICENSE).
