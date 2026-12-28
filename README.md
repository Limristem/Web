# Limristem Web

[![Release](https://img.shields.io/badge/Stable-v0.0.1-6366f1.svg?style=for-the-badge)](https://github.com/Limristem/Web/releases)
[![Python](https://img.shields.io/badge/Python-3.11+-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1-green.svg?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Debian](https://img.shields.io/badge/Debian-13%2B-red.svg?style=for-the-badge&logo=debian&logoColor=white)](https://www.debian.org/)
[![License](https://img.shields.io/badge/License-CC%20BY--NC%204.0-lightgrey.svg?style=for-the-badge)](LICENSE)

**Limristem Web** è un pannello di controllo server leggero, sicuro e ad alte prestazioni progettato per **Debian 13+** (Trixie e versioni successive). Permette di gestire virtual host Nginx, versioni PHP-FPM, utenti SFTP isolati, database MariaDB/MySQL, backup, firewall UFW, protezione Fail2Ban e monitoraggio in un'unica interfaccia web moderna.

---

## Funzionalità Principali

* **Virtual Host Nginx & SSL**
  * Creazione rapida di virtual host con directory strutturate (`/home/{utente}/www/{dominio}/public`) e blocco automatico dei dotfile (`.git`, `.env`, `.ht*`).
  * Gestione SSL integrata: **Let's Encrypt** con un click, certificati **Auto-Firmati / CA interna** o caricamento **Manuale** con verifica crittografica della coppia certificato/chiave PEM.
  * Controllo quote disco, traffico mensile, velocità massima e connessioni concorrenti per host.
* **Gestione PHP Multi-Versione**
  * Installazione di più versioni PHP tramite repository Sury e gestione estensioni con un click.
  * Pool **PHP-FPM dedicati e isolati** per singolo virtual host (`open_basedir`, limiti memoria e timeout configurabili).
* **Utenti SFTP Isolati**
  * Creazione e gestione utenti SFTP con **Chroot Jail** sulle rispettive directory home e quote disco/risorse.
* **Database & Utenti MariaDB/MySQL**
  * Installazione guidata o connessione a istanza MariaDB locale (`127.0.0.1`).
  * Gestione completa CRUD di **database**, **utenti** e **privilegi** con conferma via modal AJAX e protezione CSRF.
* **Sicurezza & Fail2Ban**
  * Installazione automatica di **Fail2Ban** e delle **4 regole di protezione di base** su ogni nuova istanza:
    1. `sshd` — protezione brute-force OpenSSH.
    2. `limristem-web` — tentativi di login e 2FA falliti sul pannello.
    3. `limristem-web-api` — abusi e token Bearer non validi sulla REST API.
    4. `limristem-nginx-probe` — scanner ed exploit probe comuni (`/.env`, `/.git`, `wp-login.php`, `phpmyadmin`, ecc.).
  * Dalla pagina **System → Security**: attivazione/disattivazione di ogni regola, modifica soglie (`maxretry`, `findtime`, `bantime`), **Ban/Unban IP** (Fail2Ban e Panel DB con protezione anti-autobannamento) e gestione **Whitelist (`ignoreip`)**.
* **Firewall (UFW)**
  * Installato e configurato automaticamente dall'installer (porte base: `22`, `80`, `443`, `4316`, `8016`).
  * Gestione regole `allow` / `deny` / `reject` per **IPv4 e IPv6** (singolo IP o CIDR) da **Web UI**, **REST API** (`/api/v1/firewall/*`) e **CLI** (`flask firewall`).
* **Multi-Admin RBAC, 2FA & Audit Log**
  * Ruoli `superadmin`, `operator` e `readonly` applicati su tutti gli endpoint.
  * Autenticazione a due fattori **TOTP (2FA)** lato server per ogni amministratore.
  * **Audit Log immutabile** (append-only) con catena di hash **SHA-256** verificabile dall'interfaccia.
* **Backup Automatizzati & Monitoraggio**
  * Backup pianificati (giornalieri/settimanali) verso storage **Locale**, **SFTP** o **AWS S3**, con backup **MySQL** (`all`, `single`, `list`) e retention configurabile.
  * Dashboard in tempo reale (CPU, RAM, Disco, Servizi) con notifiche **SMTP** e **Webhook**.
* **Multi-Tenant & Gerarchia Reseller (User / Reseller / Master / Alpha)**
  * Accesso opzionale al pannello web per utenti finali (`user`) con dashboard risorse, 2FA TOTP, gestione dei propri virtual host, editor Nginx opzionale con sandbox anti-manomissione e database MySQL isolati (`<utente>_*`, zero visibilità o permessi su risorse altrui).
  * Gerarchia completa a 4 livelli: **Reseller** (crea `user`), **Master Reseller** (crea `user` e `reseller`), **Alpha Reseller** (crea `user`, `reseller`, `master_reseller` e `alpha_reseller`).
  * Gestione pool risorse rigorosa (spazio disco, numero host, database, utenti DB, traffico, sub-account, limiti per singolo host): la somma allocata non può superare il limite del genitore a meno che non sia abilitata esplicitamente l'opzione **Over-Reselling**.
* **Installer Automatico Software / CMS (Nuovi Host ed Host Esistenti)**
  * Installazione automatica con 1 click per **WordPress**, **Joomla! 5**, **Matomo**, **phpMyAdmin**, **Adminer**, **Grav CMS**, **DokuWiki** e **HTML5 Starter** — disponibile a livello utente, reseller e staff/admin sia in creazione nuovo host che su host esistenti.
  * Filtro automatico delle piattaforme compatibili con la versione PHP dell'host e lo stato MySQL; supporto **MySQL locale** (auto-creazione o DB proprio esistente) e **MySQL esterno** con **verifica live della connessione** obbligatoria prima di procedere.
* **Aggiornamenti Verificati da GitHub Releases (Stable / Nightly)**
  * Selezione del canale da **System → Settings** (`stable` su `github.com/Limristem/Web/releases/latest` verificato ogni **24h**, `nightly` su tag `nightly` verificato ogni **12h**, con jitter casuale e cache `ETag` per evitare rate-limit su grandi flotte).
  * Download esclusivamente via HTTPS (allowlist GitHub CDN, redirect validati hop-by-hop), verifica obbligatoria **SHA-256** ed estrazione sicura in staging isolato.

---

## Installazione

### Installazione Rapida (Debian 13+ pulito, come `root`)

```bash
wget -qO- https://info.limristem.eu/get/web.sh | sudo bash
```

### Installazione da sorgente GitHub

```bash
git clone https://github.com/Limristem/Web.git limristem-web
cd limristem-web
chmod +x install.sh
sudo ./install.sh
```

### Opzioni installer non interattive

```bash
sudo ./install.sh -h panel.example.com [-p /percorso-proxy] [-s [mysql_root_pass]] [-U | -o]
```

* `-h <hostname>`: imposta l'hostname del server.
* `-p [path]`: espone il pannello anche tramite proxy Nginx su 80/443.
* `-s`: installa e mette in sicurezza MariaDB (`-s <password>` collega un'istanza locale esistente).
* `-U`: aggiorna un'installazione esistente preservando dati e configurazioni.
* `-o`: sovrascrive con backup della vecchia installazione.

Al termine della prima installazione l'installer genera automaticamente **Username e Password Admin** univoci e abilita **UFW** + **Fail2Ban** con le 4 regole di base.

---

## CLI e REST API

### Gestione Firewall via CLI

```bash
cd /opt/limristem-web && source venv/bin/activate
export FLASK_APP=app:create_app

flask firewall status
flask firewall allow --port 8080 --proto tcp --from 203.0.113.10
flask firewall deny  --port 22   --proto tcp --from 198.51.100.0/24
flask firewall allow --port 443  --proto tcp --from 2001:db8::/32
flask firewall list
flask firewall delete <id>
```

### Recupero / Reset Admin via CLI

```bash
cd /opt/limristem-web && source venv/bin/activate
export FLASK_APP=app:create_app
flask show-admin --reveal
```

### Firewall REST API (Bearer Token da *System → API Tokens*)

```bash
curl -sS -H "Authorization: Bearer lrw_..." https://HOST:4316/api/v1/firewall/status
curl -sS -X POST -H "Authorization: Bearer lrw_..." -H "Content-Type: application/json" \
  -d '{"action":"allow","protocol":"tcp","port":"8080","source":"203.0.113.10"}' \
  https://HOST:4316/api/v1/firewall/rules
```

---

## Stack Tecnologico

* **Backend**: Python 3, Flask 3.1, Gunicorn (`gthread`), SQLAlchemy + SQLite (WAL)
* **Web Server**: Nginx (Reverse Proxy + Virtual Host manager)
* **Sicurezza**: UFW, Fail2Ban, Flask-WTF (CSRF), PyOTP (2FA), AuditLog SHA-256
* **Task & Scheduling**: APScheduler
* **Frontend**: Bootstrap 5, Jinja2

---

## Sicurezza

Consulta [SECURITY.md](SECURITY.md) per l'architettura di sicurezza, la checklist di produzione e le modalità di segnalazione vulnerabilità.

---

## Licenza

Distribuito sotto licenza **Creative Commons Attribution-NonCommercial 4.0 International (CC BY-NC 4.0)**.
Consulta il testo integrale in [LICENSE](LICENSE).

---

*Realizzato da [Limristem](https://github.com/Limristem).*
