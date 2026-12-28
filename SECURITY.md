# Security Policy

## Supported Versions

Only the latest version of Limristem Web is currently supported.

| Version | Supported          |
| ------- | ------------------ |
| 0.0.1   | :white_check_mark: (current stable) |
| nightly | :white_check_mark: (latest build)   |

## Reporting a Vulnerability

We take security seriously. If you discover a vulnerability, please report it via GitHub Issues or contact the maintainer directly.

### Process

1. **Do not** disclose the vulnerability publicly until it has been addressed.
2. Provide detailed steps to reproduce the issue.
3. We will review the report and aim to provide a fix or workaround as soon as possible.

## Security Features

Limristem Web includes several built-in security features:

* **Authentication**: Admin passwords hashed with Werkzeug (scrypt/pbkdf2); optional TOTP 2FA
* **Multi-admin RBAC**: roles `superadmin`, `operator`, `readonly` with permission checks on every endpoint
* **Immutable audit log**: append-only DB + file mirror with SHA-256 hash chaining
* **Rate limiting**: sliding window on login / POST (in-process; optional Redis via `LIMRISTEM_REDIS_URL`)
* **fail2ban**: automatically installed and enabled during setup with 4 managed base jails (`sshd`, `limristem-web`, `limristem-web-api`, `limristem-nginx-probe`); manage rules, thresholds, IP bans/unbans, and `ignoreip` whitelist from **System → Security** (reference configs in `deploy/fail2ban/`)
* **UFW firewall**: installed at panel setup; manage allow/deny rules for IPv4/IPv6 (+CIDR) via web UI, REST API (`/api/v1/firewall/*` + Bearer tokens), and CLI (`flask firewall`)
* **Login hardening**: IP banning after repeated failures; 2FA codes rate-limited with the same counter; password never echoed into the 2FA HTML form
* **CSRF protection**: Flask-WTF on all state-changing requests
* **Session cookies**: `HttpOnly`, `Secure`, `SameSite=Lax`, 8-hour lifetime
* **Security headers**: CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, COOP/CORP, HSTS on HTTPS
* **SFTP isolation**: users chrooted to their home directories
* **PHP isolation**: dedicated FPM pools, `open_basedir`, disabled dangerous functions
* **Input validation**: domains, usernames (with reserved-name blocklist), PHP versions, DB identifiers, webhook URLs (SSRF-aware)
* **Task runner**: background tasks only accept argv lists (no raw shell strings); scheduler disabled in worker tasks
* **Secrets on disk**: `config.json`, SQLite DB, MySQL credentials and private keys stored mode `600` where applicable
* **Uploads**: restricted image extensions (no SVG), header magic-byte verification, path-safe serving with sandboxed CSP (`default-src 'none'; sandbox`)
* **Panel & host config hardening**: raw Nginx config editing restricted to `superadmin` (`settings.write`) with directive/path validation; hosted vhosts deny dotfiles (`.git`, `.env`, `.ht*`) except `/.well-known`; manual TLS uploads verified as matching PEM keypairs via OpenSSL before replacing live certs
* **Safe backups**: source/destination path blocklists prevent reading `/etc`/`/root`/`instance/` or writing system dirs; S3/SFTP endpoints SSRF-filtered; SFTP keys restricted to allowed key roots; MySQL dumps staged in private `0700`/`0600` directories
* **Multi-tenant & Reseller isolation**: `user`, `reseller`, `master_reseller`, and `alpha_reseller` accounts are isolated to their own subtree; MySQL databases and DB users are tracked in ownership tables (`TenantDatabase`, `TenantDatabaseUser`) with `<username>_` prefix enforcement and strict DB-scoped privileges (never `GRANT OPTION`, `FILE`, `SUPER`, or cross-tenant grants); tenant Nginx editing (when `can_edit_nginx` is granted) enforces a strict sandbox validator blocking includes, cross-tenant sockets/roots, SSL key paths, domain hijacking, and SSRF `proxy_pass`
* **Verified GitHub Releases updates**: GitHub-only `stable` (24h + jitter) / `nightly` (12h + jitter) channels via direct CDN URLs (no `api.github.com` rate limit), `ETag` conditional caching, hop-by-hop HTTPS allowlist redirect checks, mandatory SHA-256 verification (`compare_digest`), and tar inspection blocking symlinks/hardlinks/devices/traversal into private staging directories

## Production checklist

* Run only behind the provided Nginx reverse proxy (Gunicorn must stay on `127.0.0.1`)
* Keep `SESSION_COOKIE_SECURE=True` (default) and terminate TLS at Nginx / Let's Encrypt
* Enable admin TOTP after first login
* Create operator/readonly accounts instead of sharing the superadmin password
* Install fail2ban from **System → Security** (or copy `deploy/fail2ban/*`)
* Review **System → Firewall** (UFW); avoid disabling without an out-of-band path
* Create API tokens under **System → API Tokens** for automation (Bearer auth)
* Optional shared rate-limit store: `export LIMRISTEM_REDIS_URL=redis://127.0.0.1:6379/0`
* Restrict panel access by firewall / VPN when possible
* Do not expose port `4317` publicly
* Keep MariaDB `bind-address = 127.0.0.1` (installer default)
* Review backup destinations and retention regularly
* Periodically open **Audit Log** and confirm the hash chain reports OK

## Disclaimer

This software is provided "as is", without warranty of any kind. Use it at your own risk.
