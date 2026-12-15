# Care Auth

Single sign-on for [CARE](https://github.com/ohcnetwork/care) **3.1** through **any OpenID Connect provider**: Keycloak, Microsoft Entra ID, Okta, Google Workspace, authentik, Zitadel, Pocket ID, ADFS 2016+ and others. Users stay managed centrally at the provider. CARE issues its own tokens, so the rest of CARE, the apps and other plugs are unaffected.

The matching frontend plug is [`care_auth_fe`](https://github.com/jesbinjoseph/care_auth_fe). It needs no care_fe code change and no care_fe build setting. It works alongside [`care_passkeys`](https://github.com/jesbinjoseph/care_passkeys), and both buttons show on the login page.

## How it works

```
CARE login page ──"Sign in with Company SSO"──▶ POST /api/care_auth/sso/start/
   ◀── authorization URL (state, nonce, PKCE S256; kept in Redis for 5 min)
Browser ──▶ provider sign-in (the provider's own MFA applies)
Provider ──▶ GET /api/care_auth/sso/callback/?code&state
   backend: code → tokens (client secret + PKCE), ID token validated
            (signature, iss, aud, azp, exp, iat, nonce, at_hash; allowed algorithms only)
            identity → CARE user, one-time ticket (60 s)
   ──▶ https://<frontend>/login#sso_ticket=…     (fragment: never sent to a server)
CARE login page ──▶ POST /api/care_auth/sso/exchange/ {ticket} ──▶ CARE {access, refresh}
```

**Finding the CARE user:**
- The first sign-in links the provider identity to the **one existing** CARE account whose `email` (or `username`) equals the configured claim.
- When linking on email, the provider must mark it verified (`email_verified`).
- No accounts are created, and an ambiguous match is refused.
- Later sign-ins match by the provider's stable `(iss, sub)` only, so an email change or reuse at the provider can't move an account.

## Configuration

`ADDITIONAL_PLUGS` entry:

```json
{"name": "care_auth",
 "package_name": "git+https://github.com/jesbinjoseph/care_auth.git",
 "version": "@main",
 "configs": {
   "SSO_FRONTEND_URL": "https://care.example.org",
   "SSO_PROVIDERS": [
     {"slug": "corp",
      "name": "Company SSO",
      "issuer": "https://login.example.org/realms/staff",
      "client_id": "care",
      "client_secret_env": "CARE_SSO_CORP_SECRET"}
   ]}}
```

Put the client secret in the environment variable named by `client_secret_env`, not in `ADDITIONAL_PLUGS`.

| Setting | Default | Meaning |
|---|---|---|
| `SSO_PROVIDERS` | `[]` | Providers; keys below |
| `SSO_FRONTEND_URL` | required with providers | CARE frontend origin; the browser returns to `<this>/login` |
| `SSO_CALLBACK_URL` | `<API host>/api/care_auth/sso/callback/` | Callback registered at each provider. Set it explicitly behind proxies that don't pass the original scheme and host |
| `SSO_STATE_TTL_SECONDS` | `300` | How long a started sign-in stays valid |
| `SSO_TICKET_TTL_SECONDS` | `60` | How long the one-time ticket stays valid |
| `SSO_HTTP_TIMEOUT_SECONDS` | `10` | Timeout for calls to the provider |
| `SSO_METADATA_CACHE_SECONDS` | `3600` | Cache for discovery and signing keys. An unknown key ID triggers one refresh, so key rotation works |
| `SSO_LOGIN_RATE_LIMIT` | `"30/10m"` | Per-IP rate for the public endpoints |

**Provider keys:**

| Key | Default | Meaning |
|---|---|---|
| `slug` | required | Short ID, e.g. `corp` |
| `name` | required | Button label: "Sign in with `name`" |
| `issuer` | required | Exact issuer; discovery is read from `<issuer>/.well-known/openid-configuration` |
| `client_id` | required | |
| `client_secret_env` | `""` | Env var holding the client secret. Leave empty for a public client (PKCE only) |
| `token_auth_method` | `client_secret_basic`, or `none` without a secret | Or `client_secret_post` |
| `scopes` | `["openid", "email", "profile"]` | Must include `openid` |
| `link_claim` / `link_field` | `"email"` / `"email"` | Claim used to find the CARE account on first sign-in, and the CARE field (`email` or `username`) it must equal. E.g. `preferred_username` / `username` |
| `require_email_verified` | `true` | Only link on an email the provider marks verified |
| `satisfies_mfa` | `true` | The provider's sign-in counts as MFA for CARE users with TOTP. If `false`, they also do CARE's TOTP step |
| `allowed_algorithms` | `["RS256", "PS256", "ES256"]` | Accepted ID token algorithms. Asymmetric only; `none` and HMAC are always refused |

`manage.py check` reports `care_auth.E101`–`E105` for invalid providers, a missing or non-https frontend or callback URL, and missing secrets. It makes no network calls, so a provider outage can't stop CARE from starting.

### At the provider

Create an OpenID Connect client with:
- **Redirect URI:** `https://<care-api-host>/api/care_auth/sso/callback/` (or `SSO_CALLBACK_URL`);
- **Grant:** authorization code, with PKCE (S256) allowed or required;
- **Scopes:** `openid email profile`, and make sure the token carries the claim you link on, with `email_verified` when linking on email;
- **Client type:** confidential (secret) is recommended; public (PKCE only) works too.

Nothing else is provider-specific.

### Example: Pocket ID

Tested end to end with Pocket ID v3.1.0. The user signs in at Pocket ID with a passkey, so CARE users get passkey sign-in without a separate passkey plug.

- Create the client through Pocket ID's admin API, or in **Administration → OIDC Clients**:
  - callback URL as above;
  - **PKCE on**, **public client off**;
  - optionally **group-restricted** to a group such as `care-users`, so only its members can use CARE.
- Provider entry: `{"slug": "pocket-id", "name": "Pocket ID", "issuer": "https://id.example.org", "client_id": "care", "client_secret_env": "CARE_SSO_POCKET_ID_SECRET"}`. The issuer is `APP_URL`, with no trailing slash.
- Pocket ID sends `email_verified` from each user's **Email verified** flag. Admin-created users start unverified, so mark the email verified, or they get `email_not_verified`.
- A non-member of a restricted client sees Pocket ID's own "You're not allowed to access this service" and is never sent back to CARE signed in.
- If a Pocket ID user is deleted and recreated, it gets a new `sub`, and CARE refuses it with `account_already_linked`. Remove the old identity in Django admin (**Care auth → SSO identities**) first.

## Account lifecycle

- **Disabling a user in CARE** (`is_active = false`) blocks SSO sign-in and makes CARE reject their existing tokens immediately. Deleted users can't sign in with SSO either.
- **Disabling a user only at the provider** blocks their next CARE sign-in, but **not a CARE session that is already open**: CARE refresh tokens rotate, so an open session continues until the user signs out or is disabled in CARE.
- Users can unlink an identity on their profile, and admins can remove one in Django admin under **Care auth → SSO identities**. The next sign-in links it again if it still matches.
- Password and passkey sign-in keep working for accounts that have them; this plug doesn't change core's login endpoints.

## API

Under `/api/care_auth/`. Errors use CARE's `{ "errors": [{ "msg": … }] }` shape; rate limits return 429; a busy per-user auth lock returns 423.

| Request | Auth | Body | Response |
|---|---|---|---|
| `GET sso/providers/` | public | – | `[{slug, name}]` |
| `POST sso/start/` | public | `{provider, redirect?}` | `{authorization_url}` |
| `GET sso/callback/` | public (provider redirect) | – | 302 to `<frontend>/login#sso_ticket=…` or `#sso_error=<code>` |
| `POST sso/exchange/` | public | `{ticket}` | `{access, refresh}` or `{temp_token}` |
| `GET identities/` | JWT | – | the user's linked identities |
| `DELETE identities/{id}/` | JWT | – | 204 |

The `sso_error` codes are `expired`, `cancelled`, `provider_error`, `provider_misconfigured`, `provider_unavailable`, `token_exchange_failed`, `invalid_id_token`, `no_account`, `email_not_verified`, `account_already_linked`, `busy` and `too_many_attempts`. Details are only logged.

## Local development

```bash
pip install -e /path/to/care_auth      # into care's venv
# plug_config is imported before .env is read, so export this in the shell:
export ADDITIONAL_PLUGS='[{"name":"care_auth","package_name":"/path/to/care_auth","version":"","configs":{"SSO_FRONTEND_URL":"http://localhost:4000","SSO_PROVIDERS":[]}}]'
python manage.py migrate
python manage.py test care_auth --keepdb
ruff check --fix . && ruff format .
```

The tests run against an in-process fake provider (`care_auth/tests/fake_provider.py`). It signs real RS256 ID tokens and checks the PKCE verifier and client authentication, so validation runs end to end with no mocks of the plug itself.

`authlib` and `requests` already ship with care, so this plug adds no dependencies.
