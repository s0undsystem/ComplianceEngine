# Public certificates

Public halves only. The private key for each lives in `~/.config/ce/` on the
operator's machine and in the workflow's secrets, never here - a private key in
a repository is a leak with a commit history.

| File | Used by | Expires | Private key |
|---|---|---|---|
| `salesforce-connected-app.crt` | Salesforce Connected App, JWT bearer flow (`docs/connectors/salesforce.md`) | see `openssl x509 -noout -enddate` | `~/.config/ce/salesforce.key` |

Self-signed on purpose. Salesforce uses the certificate only to verify our
signature on the login assertion; it does not care who issued it, and a
CA-signed certificate would buy nothing. Renewal is regenerate, re-upload to
the Connected App, and replace the file here - nothing on the integration user
or permission set changes.

## No certificate ships with this repository

Generate your own pair and commit only the public half:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 730 \
  -subj "/CN=Compliance Engine/O=<YOUR ORG>" \
  -keyout ~/.config/ce/salesforce.key \
  -out certs/salesforce-connected-app.crt
```
