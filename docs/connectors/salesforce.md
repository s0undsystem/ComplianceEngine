# Salesforce

Twenty-nine mentions across Requirements 4, 7 and 8 in the 2025 assessment, and
not one machine-readable artifact among them. Every Salesforce item was a Word
document - `4.2.1.b.docx`, `7.2.1.docx`, `8.2.4 System Settings.docx` - written
by the Salesforce team to describe a setting the API can simply return.

That makes it the weakest *case* on the board and one of the better *targets*:
the replacement isn't "turn a screenshot into JSON", it is "stop asking a team
to write prose about configuration".

## What was evidenced, and what answers it

| 2025 artifact | Procedure | The assessor's ask | API replacement |
|---|---|---|---|
| `4.2.1.d.docx`, `4.2.1.b.docx` | 4.1.1.d, 4.2.1.b | strong cryptography, only trusted certificates accepted | Health Check settings: Require HTTPS, TLS version; `LoginHistory.TlsProtocol` / `CipherSuite` per session |
| `4.2.1.c.docx` | 4.2.1.c | "a short packet capture demonstrating ~3 transactions encrypted in transit" | `LoginHistory` - every session's TLS protocol and cipher. Not three transactions: all of them |
| `4.2.1.1.b.docx` | 4.2.1.1.b | key/certificate inventory | Salesforce-managed My Domain certificate, plus Certificate and Key Management if any uploaded certificates exist |
| `7.2.1.docx`, `7.2.2b.docx` | 7.2.1, 7.2.2 | access control model; access by job function, least privilege | `Profile`, `PermissionSet`, `PermissionSetAssignment`, `UserRole`; object and field permissions on the objects holding account data |
| `7.2.3.docx`, `7.2.3.b.docx` | 7.2.3, 7.2.3.b | user IDs and privileges, with documented approval | `User` joined to assignments; approval itself is ServiceNow, not Salesforce |
| `7.3.*.docx` | 7.3.1, 7.3.2, 7.3.3 | access control system restricts by need to know, default deny | Profile and permission-set object permissions; org-wide defaults on sharing |
| `8.2.1.docx` + 2 screenshots | 8.2.1 | unique user IDs | `User` (Username, IsActive, ProfileId, LastLoginDate) |
| `8.2.4.docx`, `8.2.4 System Settings.docx` | 8.2.4 | authorizations across the account lifecycle | `SetupAuditTrail` - who created, changed or deactivated which user, when |
| `8.2.5.docx` | 8.2.5 | access removed on termination | `User.IsActive` + `SetupAuditTrail` deactivation events |
| - | 8.2.8 | idle timeout 15 minutes or less | Health Check session settings: Timeout value |
| - | 8.3.x, 8.4.x | password policy, MFA | Health Check: password policies; "Require MFA for all direct UI logins" |

Two procedures were marked out of scope for Salesforce in 2025 and stay so:
7.2.5.x (no application accounts reach account data) and 8.2.2 (not in
scope). 8.2.7 is a written policy under any vendor.

The 8.2.8, 8.3.x and 8.4.x rows are new: nobody filed Salesforce evidence for
them last year because nobody had the settings in a queryable form. Health
Check returns them for free once the connection exists.

## What the API gives that the documents could not

`SecurityHealthCheckRisks` returns every security setting with the org's
value beside Salesforce's recommended value - session timeout, password
length and history, HTTPS enforcement, MFA requirement, clickjack protection -
as rows, dated. That is a configuration standard *and* its current state in one
call, which is what 2.2 and 8.x keep asking for.

`LoginHistory` records the TLS protocol and cipher suite of every session.
4.2.1.c asked for a packet capture showing about three encrypted transactions;
this shows every one, for the period, with the weak ones countable.

## Authentication: a Connected App, our certificate

Server-to-server auth is a Connected App using the **JWT bearer flow**: we hold
a certificate's private key and sign a short assertion; Salesforce trusts the
public certificate uploaded to the app and issues a token for the integration
user. No secret changes hands and nothing long-lived sits in a `.env` - the
same shape as the GitHub App. Salesforce also supports client credentials on an
integration user; that works, but it is a stored secret, and this project has
managed to avoid those everywhere else.

## Least privilege, using Salesforce's own pattern

Salesforce publishes exactly this design for integrations:

- **Licence:** Salesforce Integration - the API-only licence, free in
  Enterprise and above. The user cannot log in to the UI at all.
- **Profile:** Minimum Access - API Only Integrations, the profile Salesforce
  ships for the purpose.
- **Permission set** granting only:
  - `View Setup and Configuration` - Health Check, SetupAuditTrail, profiles
    and permission sets
  - `Monitor Login History` - LoginHistory; this is the dedicated permission
    Salesforce introduced so login history no longer required Manage Users
  - `View All Users` - the full user list rather than only visible users
  - `API Enabled` - already on the profile

No Modify All Data, no Manage Users, no object write, no Metadata API write.
Every call is a read.

## The ticket

**Short description:** Read-only Salesforce integration user and Connected App
for automated PCI evidence collection

**Description:**

GRC is automating PCI DSS evidence collection so teams stop hand-producing
evidence at audit time. For Salesforce, last year that was fourteen Word
documents describing settings and access - session security, TLS, user
privileges, account lifecycle - across Requirements 4, 7 and 8. Every one of
those settings is readable from the API, so with a read-only integration we
collect them ourselves, quarterly, and stop asking your team to write them up.

**Request:**

1. An integration user on the **Salesforce Integration** licence (API-only, no
   UI login) with the **Minimum Access - API Only Integrations** profile,
   named `svc-ce-readonly`.
2. A permission set assigned to that user granting only: View Setup and
   Configuration, Monitor Login History, View All Users.
3. A **Connected App** for the integration using the JWT bearer flow: I will
   supply the public certificate; the app is pre-authorized for the permission
   set above, OAuth scope `api` only. Send me the consumer key and the login
   URL for the org.

**What it reads:** Security Health Check settings and score, LoginHistory
(protocol and cipher per session), User, Profile, PermissionSet and
assignments, SetupAuditTrail. It reads configuration and metadata about
access; it never reads account, donor or payment records, and it cannot
change anything.

**What you get out of it:** no more audit-time write-ups for Salesforce.
Evidence is collected on a schedule, hashed and stored with the rest of the
PCI evidence.


## Connected App settings the JWT bearer flow needs

The collector signs a three-minute assertion (`iss` = consumer key, `sub` =
integration username, `aud` = `https://login.salesforce.com`, or
`https://test.salesforce.com` for a sandbox) and posts it to the org's token
endpoint. Salesforce accepts it only when the Connected App is set up as:

- **Enable OAuth Settings**, with **Use digital signatures** and the
  certificate from `certs/salesforce-connected-app.crt` uploaded.
- OAuth scopes: **Manage user data via APIs (api)** and **Perform requests at
  any time (refresh_token, offline_access)**. The second is required by the
  JWT flow even though no refresh token is ever used.
- Under Manage, **Permitted Users: Admin approved users are pre-authorized**,
  and the integration user's profile (or a permission set the user holds)
  listed on the app.

The sandbox test on 14 Oct 2026 signed and reached the token endpoint, and
was refused with `invalid_request: refresh_token scope is required and the
connected app should be installed and preauthorized`: the signature and
user were accepted, the two points above were not yet set.

Collectors: `salesforce-security-settings`, `salesforce-access-model`,
`salesforce-sessions`, `salesforce-setup-audit` in
`graph/collectors/salesforce.yaml`. Login history from a sandbox holds
sandbox logins only, so the 4.2.1.c evidence is a production run.
