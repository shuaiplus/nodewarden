<p align="center">
  <img src="./NodeWarden.svg" alt="NodeWarden Logo" />
</p>

<p align="center">
  Bitwarden-compatible server running on Cloudflare Workers
</p>

<p align="center">
  <a href="https://workers.cloudflare.com/"><img src="https://img.shields.io/badge/Powered%20by-Cloudflare-F38020?logo=cloudflare&logoColor=white" alt="Powered by Cloudflare" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-LGPL--3.0-2ea44f" alt="License: LGPL-3.0" /></a>
  <a href="https://github.com/shuaiplus/NodeWarden/releases/latest"><img src="https://img.shields.io/github/v/release/shuaiplus/NodeWarden?display_name=tag" alt="Latest Release" /></a>

</p>

<p align="center">
  <a href="https://t.me/NodeWarden_News">Telegram Channel</a> |
  <a href="https://t.me/NodeWarden_Official">Telegram Group</a>
</p>

<p align="center">
  <a href="./README_ZH.md">中文</a> |
  <a href="./CONTRIBUTING.md">Contributing</a> |
  <a href="https://nodewarden.app">Official wiki</a>
</p>

> **Disclaimer**  
> This project is for learning and discussion purposes only. Please back up your vault regularly.  
> This project is not affiliated with Bitwarden. Please do not report NodeWarden issues to the official Bitwarden team.

---

## Feature comparison with the official Bitwarden server

| Feature | Bitwarden Free | NodeWarden | Notes |
|---|---|---|---|
| Web vault | ✅ | ✅ | **Original Web Vault UI** |
| TOTP | ❌ | ✅ | Includes `steam://` support |
| **PWA / offline** | ❌ | ✅ | **Installable, offline** |
| **Passkey login** | ✅ | ✅ | **passwordless auth** |
| API keys | ✅ | ✅ | CLI keys; create and rotate |
| Login 2FA | ✅ | ✅ | TOTP, YubiKey, Passkey |
| 2FA recovery codes | ✅ | ✅ | One-time 2FA disable codes |
| Real-time push sync | ✅ | ✅ | All device sync |
| Attachments / Send | ✅ | ✅ | Cloudflare R2 or KV |
| Import / export | ✅ | ✅ | Bitwarden JSON / CSV / **ZIP** |
| **Cloud backup center** | ❌ | ✅ | **Scheduled WebDAV / S3 incrementals** |
| Device management | ✅ | ✅ | **Remove devices; trust controls** |
| Login requests | ✅ | ✅ | **Cross-device login approval/unlock** |
| **Multi-user** | ✅ | ✅ | Invite-code registration |
| Domain rules | ✅ | ✅ | Equivalent domains, global exclusions |
| Fill-assist | ✅ | ✅ | `POST /fill-assist`|
| Organizations / collections / roles | ✅ | ❌ | Not implemented |
| SSO / SCIM / directory | ✅ | ❌ | Not implemented |

---

## Tested clients

- ✅ Windows desktop
- ✅ Mobile app
- ✅ Browser extension
- ✅ Linux desktop
- ⚠️ macOS desktop not fully verified yet

---

## Visual quick deploy

1. Fork the NodeWarden repository to your GitHub account
2. Open [Cloudflare Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages/create)
3. Choose **Continue with GitHub** and select your fork
4. Set **build command** to `npm run build` and **deploy command** to `npm run deploy`
   - For KV mode, change the deploy command to `npm run deploy:kv`
5. After deployment finishes, open the generated Workers URL

- The default Workers hostname may be unreachable on some networks. To use a custom domain, add it in [Workers settings](https://dash.cloudflare.com/?to=/:account/workers/services/view/nodewarden/production/settings).

- If the site reports a missing `JWT_SECRET`, add it as a **Secret** in Workers settings. In production use a random string of at least 32 characters; do not use temporary or example values.

- To hide the Web Vault, add a text variable named `HIDE_WEB_VAULT` with the value `1` under **Workers settings → Variables and Secrets**. While enabled, server-hosted frontend pages and static assets return `404 Not Found`, while the login, sync, attachment, icon, notification, and other server endpoints used by Bitwarden clients remain available; an already installed or cached PWA can continue using its local frontend. Delete the variable (or change it to anything other than `1`) to restore the server-hosted Web Vault.

- In this flow you hand code to Cloudflare to build and deploy. `wrangler.toml` or `wrangler.kv.toml` in the repo defines binding names; the Worker initializes the D1 schema on first request—no manual SQL upload.


> [!TIP] 
> Default R2 vs optional KV:
>   | Storage | Card required | Max single attachment / Send file | Free tier |
>   |---|---|---|---|
>   | R2 | Yes | 100 MB (soft limit, adjustable) | 10 GB |
>   | KV | No | 25 MiB (Cloudflare limit) | 1 GB |


## FAQ

- **After forking the repository, why can't I see my repository when connecting GitHub to Cloudflare, or why do I get a 404 after selecting it?**  
  This is usually related to how the GitHub fork is identified or how Cloudflare handles repository authorization and synchronization. If the fork keeps a repository name, description, or other information that is very similar to the upstream project, it may be more likely to trigger related restrictions or issues. It is recommended to rename the repository to something different from the upstream project when creating the fork, and change the repository description as well. For example, you can rename it to `2233warden`. If you have already created the fork, you can rename the repository and update its description in the GitHub repository settings, then try connecting it to Cloudflare again.

- **I deleted my deployment and redeployed it. Why does registration require an invite code again?**  
  Deleting the Worker or redeploying it does not automatically delete the persistent data that was already created. The users, invite codes, and related configuration stored in the D1 database and KV namespace are still there, so the newly deployed Worker continues to read the existing data and enforce the invite-code requirement.  
  If you want to start completely from scratch, you need to delete the corresponding **D1 database and KV namespace** as well.

- **I configured `JWT_SECRET`, but the page still says it is missing. Why?**  
  Make sure `JWT_SECRET` is configured under **Workers → Settings → Variables and Secrets**, specifically as a **Runtime variable or Secret**, rather than under **Build variables**.  
  Build-time variables are only available during the build process. They are not available to the Worker at runtime, so the build may succeed while the application still reports that `JWT_SECRET` is missing.

- **Why does `JWT_SECRET` seem to disappear after an upgrade or redeployment?**  
  It is recommended to store `JWT_SECRET` as a **Secret** rather than as a plain-text variable. `JWT_SECRET` is a sensitive runtime credential and should not be committed to the repository.  
  If your deployment process recreates or overwrites the Worker variable configuration, ordinary variables may be affected. Secrets are more appropriate for sensitive configuration that needs to remain available across multiple deployments. If the application still reports that `JWT_SECRET` is missing after a redeployment, check **Variables and Secrets** for the current Worker and make sure the Secret is still configured.

---

## How to update

- Manual: open your fork on GitHub; when the sync banner appears, click **Sync fork** → **Update branch**




## CLI deploy

```powershell
git clone https://github.com/shuaiplus/NodeWarden.git
cd NodeWarden

npm install
npx wrangler login

# Default: R2 mode
npm run deploy

# Optional: KV mode
npm run deploy:kv

# Local development
npm run dev
npm run dev:kv
```

---

## Email delivery (SMTP or Resend)

NodeWarden can send transactional email for account verification, password hints, email two-step login, new-device notices, and Send email verification. All outgoing email uses one of two transports:

- **SMTP** over Cloudflare Workers TCP sockets. Use port **587 (STARTTLS)** or **465 (implicit TLS)**. Cloudflare blocks outbound TCP to port **25**, and Workers cannot connect to localhost or private network addresses, so the SMTP server must be publicly reachable.
- **Resend** over its HTTPS API. This is the easiest option on Workers because it does not depend on outbound SMTP. The sender domain must be verified in Resend.

`MAIL_TRANSPORT` is optional: when it is unset, `RESEND_API_KEY` selects Resend, otherwise `SMTP_HOST` selects SMTP.

### SMTP configuration

```toml
[vars]
APP_URL = "https://vault.example.com"
SMTP_HOST = "smtp.example.com"
SMTP_PORT = "587"
SMTP_SECURITY = "starttls"   # starttls | force_tls | off
SMTP_FROM = "noreply@example.com"
SMTP_FROM_NAME = "NodeWarden"
```

> **Important:** `wrangler deploy` replaces Cloudflare dashboard **variables** with the repository configuration. Store SMTP/mail settings as **Secrets** (or add them to a `[vars]` section) so they survive future deployments. Secrets are preserved.

Store `SMTP_PASSWORD` as a **secret**, not a plain variable:

```bash
npx wrangler secret put SMTP_PASSWORD
```

Optional SMTP settings:

| Variable | Default | Notes |
|---|---|---|
| `SMTP_USERNAME` | unset | Must be set together with `SMTP_PASSWORD` |
| `SMTP_PASSWORD` | unset | Use a Worker secret |
| `SMTP_AUTH_MECHANISM` | auto | Comma-separated `plain,login,xoauth2` |
| `SMTP_TIMEOUT` | `15` | Seconds, 5–25 |
| `SMTP_HELO_NAME` | `nodewarden` | EHLO/HELO name |
| `SMTP_DEBUG` | `0` | Logs protocol lines; credentials are redacted |
| `SMTP_SSL` / `SMTP_EXPLICIT_TLS` | unset | Vaultwarden-compatible aliases for `SMTP_SECURITY` |

`SMTP_ACCEPT_INVALID_CERTS` and `SMTP_ACCEPT_INVALID_HOSTNAMES` are accepted for compatibility but cannot be honored: Cloudflare Workers always validates TLS certificates.

### Resend configuration

```toml
[vars]
APP_URL = "https://vault.example.com"
RESEND_FROM = "NodeWarden <noreply@example.com>"
# RESEND_API_URL = "https://api.resend.com"
# RESEND_REPLY_TO = "support@example.com"
```

```bash
npx wrangler secret put RESEND_API_KEY
```

`RESEND_API_KEY` is the Resend API key. Verify the `RESEND_FROM` domain in the Resend dashboard first; Resend returns `403` for unverified domains. Every send uses an idempotency key and retries `429`/`5xx` responses with backoff. Resend also offers an SMTP endpoint (`smtp.resend.com`, port 465 or 587, username `resend`, password = API key) if you prefer the SMTP transport.

> **No domain?** Resend's free plan still requires a verified domain to deliver to arbitrary recipients. `onboarding@resend.dev` can only deliver to the Resend account owner's address. If you do not own a domain, use SMTP with a provider that verifies a single sender email address, or a Gmail app password.

### Free SMTP options without a domain

These providers let you verify a single sender address (for example, your own Gmail/DuckDuckGo address) instead of owning a domain:

| Provider | Host / port | Username | Password |
|---|---|---|---|
| **Brevo** | `smtp-relay.brevo.com` / `587` (`starttls`) | Brevo account email | SMTP key from Brevo |
| **Mailjet** | `in-v3.mailjet.com` / `587` (`starttls`) | Mailjet API key | Mailjet secret key |
| **SMTP2GO** | `mail.smtp2go.com` / `587` (`starttls`) | SMTP2GO username | SMTP2GO password |
| **Gmail** | `smtp.gmail.com` / `465` (`force_tls`) | full Gmail address | Google App Password |

Example with Brevo (free tier, sender verification, no domain required):

```toml
[vars]
SMTP_HOST = "smtp-relay.brevo.com"
SMTP_PORT = "587"
SMTP_SECURITY = "starttls"
SMTP_FROM = "you@example.com"   # must be the verified sender in Brevo
SMTP_FROM_NAME = "NodeWarden"
SMTP_USERNAME = "you@example.com"
```

```bash
npx wrangler secret put SMTP_PASSWORD   # paste the Brevo SMTP key
```

For Gmail, enable 2-Step Verification, create an **App Password**, and use that as `SMTP_PASSWORD`. Gmail only allows sending from the Gmail address itself (or a verified Gmail alias).

### Email features

| Variable | Default | Behavior |
|---|---|---|
| `SIGNUPS_VERIFY` | `0` | Marks new accounts unverified, sends a verification link, and blocks login until the address is verified. Requires a configured mail transport. |
| `EMAIL_2FA_ENABLED` | enabled when mail is configured | Allows users to enable email two-step login. |
| `PASSWORD_HINTS_ALLOWED` | `1` | Allows password-hint requests. When mail is configured the hint is emailed; otherwise the hint is returned directly. |
| `SHOW_PASSWORD_HINT` | `1` | Set to `0` to stop returning hints directly when mail is not configured. |
| `EMAIL_TOKEN_SIZE` | `6` | Verification code digits, minimum 6. |
| `EMAIL_EXPIRATION_TIME` | `600` | Code lifetime in seconds. |
| `EMAIL_ATTEMPTS_LIMIT` | `3` | Wrong-code attempts before the code is invalidated. |

Administrators can verify the configuration from **Admin → Email settings** by sending a test email. The status panel shows the active transport, sender, SMTP host/port/security, and any configuration warnings.

Email links use `APP_URL` (or `DOMAIN`). If neither is set, request-scoped emails fall back to the request origin, but setting `APP_URL` is strongly recommended for links opened from a different device.

---

## License

LGPL-3.0 License

---

## Credits

- [Bitwarden](https://bitwarden.com/) - Original design and clients
- [Vaultwarden](https://github.com/dani-garcia/vaultwarden) - Server implementation reference
- [Cloudflare Workers](https://workers.cloudflare.com/) - Serverless platform

---

## Contributors

<a href="https://github.com/shuaiplus/nodewarden/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=shuaiplus/nodewarden" alt="NodeWarden contributors" />
</a>

## Star History

<a href="https://www.star-history.com/?repos=shuaiplus%2FNodeWarden&type=timeline&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=shuaiplus/NodeWarden&type=timeline&theme=dark&legend=top-left&sealed_token=ck0AMqR8EFMjJ6tMbnGDHT5QwMpO85IUuN7i8e82zRRNPtjoLsAAFwVzxmSZwaid97wLUwy56EEiVE9M-OY0cf16bQKBrU9GaauFoOFXGq-vMqcOyk0tIc4b3o1ZGfDw9IH8o6NUxC125TJkjKSLn9fxhFUUeNr1f1El0UcAUcjsMPl_LX80qQrlvQqp" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=shuaiplus/NodeWarden&type=timeline&legend=top-left&sealed_token=ck0AMqR8EFMjJ6tMbnGDHT5QwMpO85IUuN7i8e82zRRNPtjoLsAAFwVzxmSZwaid97wLUwy56EEiVE9M-OY0cf16bQKBrU9GaauFoOFXGq-vMqcOyk0tIc4b3o1ZGfDw9IH8o6NUxC125TJkjKSLn9fxhFUUeNr1f1El0UcAUcjsMPl_LX80qQrlvQqp" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=shuaiplus/NodeWarden&type=timeline&legend=top-left&sealed_token=ck0AMqR8EFMjJ6tMbnGDHT5QwMpO85IUuN7i8e82zRRNPtjoLsAAFwVzxmSZwaid97wLUwy56EEiVE9M-OY0cf16bQKBrU9GaauFoOFXGq-vMqcOyk0tIc4b3o1ZGfDw9IH8o6NUxC125TJkjKSLn9fxhFUUeNr1f1El0UcAUcjsMPl_LX80qQrlvQqp" />
 </picture>
</a>
