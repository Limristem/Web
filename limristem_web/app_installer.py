"""Automatic web software / CMS installer with PHP & MySQL compatibility checks and safe extraction."""

from __future__ import annotations

import grp
import ipaddress
import os
import pwd
import re
import secrets
import shutil
import tarfile
import tempfile
import zipfile
from urllib.parse import urljoin, urlparse

import pymysql
import requests

try:
    from .validation import is_valid_db_identifier, is_valid_hostname, is_valid_subpath, is_safe_public_host
except ImportError:
    from validation import is_valid_db_identifier, is_valid_hostname, is_valid_subpath, is_safe_public_host


DOWNLOAD_TIMEOUT = 30
MAX_APP_ARCHIVE_BYTES = 150 * 1024 * 1024  # 150 MiB
MAX_REDIRECTS = 6

APP_ALLOWED_DOWNLOAD_HOSTS = frozenset({
    "wordpress.org",
    "downloads.wordpress.org",
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "builds.matomo.org",
    "www.phpmyadmin.net",
    "files.phpmyadmin.net",
    "www.adminer.org",
    "download.dokuwiki.org",
})

PLATFORMS = [
    {
        "id": "wordpress",
        "name": "WordPress",
        "category": "CMS",
        "description": "Most popular open-source CMS and blogging platform. Auto-configures wp-config.php.",
        "icon": "fab fa-wordpress",
        "requires_php": True,
        "min_php": "7.4",
        "max_php": None,
        "requires_mysql": True,
        "nginx_template": "wordpress",
        "download_type": "tar.gz",
        "download_url": "https://wordpress.org/latest.tar.gz",
        "strip_top_dir": True,
    },
    {
        "id": "joomla",
        "name": "Joomla! 5",
        "category": "CMS",
        "description": "Flexible open-source content management system for portals and business websites.",
        "icon": "fab fa-joomla",
        "requires_php": True,
        "min_php": "8.1",
        "max_php": None,
        "requires_mysql": True,
        "nginx_template": "default",
        "download_type": "github_release_zip",
        "github_repo": "joomla/joomla-cms",
        "asset_pattern": r"Full_Package\.zip$",
        "strip_top_dir": False,
    },
    {
        "id": "matomo",
        "name": "Matomo Analytics",
        "category": "Analytics",
        "description": "Privacy-focused self-hosted web analytics alternative to Google Analytics.",
        "icon": "fas fa-chart-line",
        "requires_php": True,
        "min_php": "8.1",
        "max_php": None,
        "requires_mysql": True,
        "nginx_template": "default",
        "download_type": "zip",
        "download_url": "https://builds.matomo.org/matomo.zip",
        "strip_top_dir": True,
    },
    {
        "id": "phpmyadmin",
        "name": "phpMyAdmin",
        "category": "Database Tool",
        "description": "Web administration interface for MySQL/MariaDB. Auto-configures config.inc.php.",
        "icon": "fas fa-database",
        "requires_php": True,
        "min_php": "8.1",
        "max_php": None,
        "requires_mysql": True,
        "nginx_template": "default",
        "download_type": "tar.gz",
        "download_url": "https://www.phpmyadmin.net/downloads/phpMyAdmin-latest-all-languages.tar.gz",
        "strip_top_dir": True,
    },
    {
        "id": "adminer",
        "name": "Adminer",
        "category": "Database Tool",
        "description": "Ultra-lightweight single-file web manager for MySQL/MariaDB and external DB servers.",
        "icon": "fas fa-table",
        "requires_php": True,
        "min_php": "7.4",
        "max_php": None,
        "requires_mysql": False,
        "nginx_template": "default",
        "download_type": "single_php",
        "download_url": "https://www.adminer.org/latest.php",
        "strip_top_dir": False,
    },
    {
        "id": "grav",
        "name": "Grav CMS",
        "category": "Flat-File CMS",
        "description": "Fast modern flat-file CMS — no database required.",
        "icon": "fas fa-feather-alt",
        "requires_php": True,
        "min_php": "8.1",
        "max_php": None,
        "requires_mysql": False,
        "nginx_template": "default",
        "download_type": "github_release_zip",
        "github_repo": "getgrav/grav",
        "asset_pattern": r"^grav-admin-v.*\.zip$",
        "strip_top_dir": True,
    },
    {
        "id": "dokuwiki",
        "name": "DokuWiki",
        "category": "Wiki / Docs",
        "description": "Clean documentation wiki stored in plain text files — no database required.",
        "icon": "fas fa-book",
        "requires_php": True,
        "min_php": "7.4",
        "max_php": None,
        "requires_mysql": False,
        "nginx_template": "default",
        "download_type": "tar.gz",
        "download_url": "https://download.dokuwiki.org/src/dokuwiki/dokuwiki-stable.tgz",
        "strip_top_dir": True,
    },
    {
        "id": "static-html",
        "name": "HTML5 Starter Landing",
        "category": "Static",
        "description": "Clean responsive HTML5 starter page (works on both HTML and PHP hosts, no DB required).",
        "icon": "fab fa-html5",
        "requires_php": False,
        "min_php": None,
        "max_php": None,
        "requires_mysql": False,
        "nginx_template": "default",
        "download_type": "builtin_static",
        "strip_top_dir": False,
    },
]

PLATFORMS_BY_ID = {p["id"]: p for p in PLATFORMS}


def _parse_ver_tuple(v: str | None) -> tuple[int, ...]:
    if not v:
        return (0, 0)
    parts = re.findall(r"\d+", str(v))
    return tuple(int(x) for x in parts[:3]) if parts else (0, 0)


def check_platform_compatibility(platform: dict, php_version: str | None, host_type: str = "php", local_mysql_active: bool = False) -> dict:
    """Evaluate whether a platform can be installed on a host with (host_type, php_version, local_mysql_active)."""
    ht = (host_type or "php").strip().lower()
    php_v = (php_version or "").strip()
    compatible = True
    reason = None

    if platform["requires_php"]:
        if ht != "php":
            compatible = False
            reason = "Requires a PHP host (current host type is Static HTML)."
        elif not php_v or php_v.lower() in ("none", "html", "static"):
            compatible = False
            reason = "Requires a valid PHP version."
        else:
            host_t = _parse_ver_tuple(php_v)
            if platform.get("min_php") and host_t < _parse_ver_tuple(platform["min_php"]):
                compatible = False
                reason = f"Requires PHP >= {platform['min_php']} (host uses PHP {php_v})."
            elif platform.get("max_php") and host_t > _parse_ver_tuple(platform["max_php"]):
                compatible = False
                reason = f"Requires PHP <= {platform['max_php']} (host uses PHP {php_v})."

    if platform["requires_mysql"]:
        mysql_modes = ["local_create", "local_existing", "external"] if local_mysql_active else ["external"]
        mysql_note = (
            "Local MySQL active (auto-create, existing DB, or external MySQL supported)."
            if local_mysql_active
            else "Local MySQL is not active — configure and verify an External MySQL server to install."
        )
    else:
        mysql_modes = ["none"]
        mysql_note = "No database required."

    return {
        "id": platform["id"],
        "name": platform["name"],
        "category": platform["category"],
        "description": platform["description"],
        "icon": platform["icon"],
        "requires_php": platform["requires_php"],
        "min_php": platform.get("min_php"),
        "requires_mysql": platform["requires_mysql"],
        "nginx_template": platform.get("nginx_template", "default"),
        "compatible": compatible,
        "reason": reason,
        "mysql_modes": mysql_modes,
        "mysql_note": mysql_note,
    }


def get_compatible_platforms(php_version: str | None, host_type: str = "php", local_mysql_active: bool = False) -> list[dict]:
    return [
        check_platform_compatibility(p, php_version=php_version, host_type=host_type, local_mysql_active=local_mysql_active)
        for p in PLATFORMS
    ]


def _validate_mysql_host(db_host: str, allow_local: bool = True) -> tuple[bool, str | None]:
    host = (db_host or "").strip()
    if not host:
        return False, "MySQL host is required."
    if host.lower() in ("localhost", "127.0.0.1", "::1"):
        if not allow_local:
            return False, "Loopback host is not allowed for external MySQL mode."
        return True, None
    if not allow_local:
        # Strict public-only check (resolves DNS and blocks loopback, RFC1918 private,
        # link-local/metadata, reserved, multicast, and IPv4-mapped IPv6 SSRF targets)
        if not is_safe_public_host(host):
            return False, f"Disallowed or non-public external MySQL host: {host}"
        return True, None
    if not is_valid_hostname(host):
        return False, f"Invalid MySQL host: {host}"
    return True, None


def test_mysql_connection(
    host: str,
    port: int,
    database: str,
    user: str,
    password: str,
    allow_local: bool = True,
) -> tuple[bool, str]:
    """Perform a real PyMySQL connection & database access test before allowing installation."""
    ok_h, err_h = _validate_mysql_host(host, allow_local=allow_local)
    if not ok_h:
        return False, err_h or "Invalid MySQL host"
    try:
        port_i = int(port or 3306)
        if not (1 <= port_i <= 65535):
            return False, "MySQL port must be between 1 and 65535."
    except (TypeError, ValueError):
        return False, "Invalid MySQL port."

    db_name = (database or "").strip()
    db_user = (user or "").strip()
    if not db_name or not is_valid_db_identifier(db_name):
        return False, "Invalid MySQL database name."
    if not db_user or len(db_user) > 80:
        return False, "Invalid MySQL username."

    conn = None
    try:
        conn = pymysql.connect(
            host=host.strip(),
            port=port_i,
            user=db_user,
            password=password or "",
            database=db_name,
            connect_timeout=8,
            read_timeout=8,
            write_timeout=8,
            charset="utf8mb4",
        )
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION(), DATABASE()")
            row = cur.fetchone()
            srv_ver = row[0] if row else "MySQL"
            cur_db = row[1] if row and len(row) > 1 else db_name
        return True, f"Connection verified: {srv_ver} (database '{cur_db}')"
    except pymysql.MySQLError as exc:
        code = exc.args[0] if exc.args else "?"
        detail = exc.args[1] if len(exc.args) > 1 else str(exc)
        return False, f"MySQL connection failed (code {code}): {detail}"
    except Exception as exc:
        return False, f"MySQL connection error: {exc}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _validate_download_url(url: str) -> tuple[bool, str | None]:
    if not url or not isinstance(url, str):
        return False, "Missing download URL"
    p = urlparse(url.strip())
    if p.scheme != "https" or not p.hostname:
        return False, f"Refusing non-HTTPS download URL: {url}"
    if p.username or p.password:
        return False, "Refusing URL with embedded credentials"
    if p.hostname.lower() not in APP_ALLOWED_DOWNLOAD_HOSTS:
        return False, f"Download host not in allowlist: {p.hostname}"
    return True, None


def _download_https_safe(url: str, max_bytes: int = MAX_APP_ARCHIVE_BYTES) -> tuple[bytes | None, str | None]:
    """Download an official software package over HTTPS, validating every redirect hop against the allowlist."""
    current = url
    headers = {"User-Agent": "Limristem-Web-AppInstaller/0.0.1"}
    for _ in range(MAX_REDIRECTS + 1):
        ok, err = _validate_download_url(current)
        if not ok:
            return None, err
        try:
            resp = requests.get(current, timeout=DOWNLOAD_TIMEOUT, allow_redirects=False, stream=True, headers=headers)
        except requests.RequestException as exc:
            return None, f"Download error: {exc}"

        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location")
            resp.close()
            if not loc:
                return None, "Redirect missing Location header"
            current = urljoin(current, loc)
            continue

        try:
            if resp.status_code != 200:
                return None, f"Download failed with HTTP {resp.status_code}"
            chunks = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None, "Downloaded package exceeds maximum allowed size"
                chunks.append(chunk)
            return b"".join(chunks), None
        finally:
            resp.close()

    return None, "Too many redirects while downloading software package"


def _resolve_github_release_asset(repo: str, asset_pattern: str) -> tuple[str | None, str | None]:
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    raw, err = _download_https_safe(api_url, max_bytes=2 * 1024 * 1024)
    if err or not raw:
        return None, err or "Failed to query GitHub release metadata"
    import json
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return None, f"Invalid GitHub release JSON: {exc}"
    rx = re.compile(asset_pattern)
    for asset in data.get("assets") or []:
        name = asset.get("name") or ""
        dl = asset.get("browser_download_url") or ""
        if rx.search(name) and dl:
            return dl, None
    return None, f"No matching release archive found in {repo}"


def _safe_extract_tar(archive_path: str, dest_dir: str) -> tuple[bool, str | None]:
    real_dest = os.path.realpath(dest_dir)
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        if not members:
            return False, "Archive is empty"
        for m in members:
            name = m.name
            if not name or name.startswith("/") or name.startswith("\\") or ".." in name.replace("\\", "/").split("/"):
                return False, f"Unsafe path in archive: {name}"
            if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                return False, f"Disallowed link/device entry in archive: {name}"
            target = os.path.realpath(os.path.join(real_dest, name))
            if target != real_dest and not target.startswith(real_dest + os.sep):
                return False, f"Archive member escapes target directory: {name}"
        for m in members:
            target = os.path.join(real_dest, m.name)
            if m.isdir():
                os.makedirs(target, mode=0o755, exist_ok=True)
            elif m.isfile():
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                src = tf.extractfile(m)
                if src is not None:
                    with src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    os.chmod(target, 0o644)
    return True, None


def _safe_extract_zip(archive_path: str, dest_dir: str) -> tuple[bool, str | None]:
    real_dest = os.path.realpath(dest_dir)
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if not infos:
            return False, "ZIP archive is empty"
        for info in infos:
            name = info.filename
            if not name or name.startswith("/") or name.startswith("\\") or ".." in name.replace("\\", "/").split("/"):
                return False, f"Unsafe path in ZIP archive: {name}"
            # Reject POSIX symlink mode (0120000)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                return False, f"Disallowed symlink in ZIP archive: {name}"
            target = os.path.realpath(os.path.join(real_dest, name))
            if target != real_dest and not target.startswith(real_dest + os.sep):
                return False, f"ZIP member escapes target directory: {name}"
        for info in infos:
            target = os.path.join(real_dest, info.filename)
            if info.is_dir():
                os.makedirs(target, mode=0o755, exist_ok=True)
            else:
                os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(target, 0o644)
    return True, None


def _php_sq(val: str) -> str:
    """Safely escape a value for embedding inside PHP single quotes."""
    return str(val or "").replace("\\", "\\\\").replace("'", "\\'")


def _generate_wp_config(db_name: str, db_user: str, db_password: str, db_host: str, db_port: int = 3306, table_prefix: str = "wp_") -> str:
    host_expr = f"{db_host}:{int(db_port)}" if int(db_port or 3306) != 3306 else db_host
    if not re.fullmatch(r"[A-Za-z0-9_]{1,20}", table_prefix or "wp_"):
        table_prefix = "wp_"
    salts = [
        "AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
        "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT",
    ]
    salt_lines = "\n".join(
        f"define( '{k}', '{_php_sq(secrets.token_urlsafe(48))}' );" for k in salts
    )
    return f"""<?php
/**
 * WordPress configuration auto-generated by Limristem Web.
 */
define( 'DB_NAME', '{_php_sq(db_name)}' );
define( 'DB_USER', '{_php_sq(db_user)}' );
define( 'DB_PASSWORD', '{_php_sq(db_password)}' );
define( 'DB_HOST', '{_php_sq(host_expr)}' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

{salt_lines}

$table_prefix = '{_php_sq(table_prefix)}';
define( 'WP_DEBUG', false );

if ( ! defined( 'ABSPATH' ) ) {{
    define( 'ABSPATH', __DIR__ . '/' );
}}
require_once ABSPATH . 'wp-settings.php';
"""


def _generate_phpmyadmin_config(db_host: str, db_port: int = 3306) -> str:
    secret = secrets.token_hex(16)  # 32 ASCII chars required by phpMyAdmin
    return f"""<?php
declare(strict_types=1);
$cfg['blowfish_secret'] = '{secret}';
$i = 1;
$cfg['Servers'][$i]['auth_type'] = 'cookie';
$cfg['Servers'][$i]['host'] = '{_php_sq(db_host)}';
$cfg['Servers'][$i]['port'] = '{int(db_port or 3306)}';
$cfg['Servers'][$i]['compress'] = false;
$cfg['Servers'][$i]['AllowNoPassword'] = false;
"""


def _generate_static_starter(domain: str) -> str:
    safe_dom = re.sub(r"[^A-Za-z0-9.-]", "", domain or "Your Site")
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_dom}</title>
  <style>
    body {{ margin:0; font-family: system-ui, -apple-system, sans-serif; background:#0f172a; color:#e2e8f0; display:flex; min-height:100vh; align-items:center; justify-content:center; }}
    .card {{ background:#1e293b; border:1px solid #334155; border-radius:16px; padding:40px 48px; max-width:560px; text-align:center; box-shadow:0 20px 40px rgba(0,0,0,.35); }}
    h1 {{ margin:0 0 12px; font-size:1.85rem; color:#fff; }}
    p {{ margin:0; color:#94a3b8; line-height:1.6; }}
    .badge {{ display:inline-block; margin-top:20px; padding:6px 14px; border-radius:999px; background:#4f46e5; color:#fff; font-size:.8rem; font-weight:600; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{safe_dom}</h1>
    <p>Your website is online and ready to customize. Upload your files to this host's public folder to get started.</p>
    <span class="badge">Powered by Limristem Web</span>
  </div>
</body>
</html>
"""


def _write_file_nofollow(path: str, data: bytes, mode: int = 0o644):
    """Write a file without following symlinks (prevents root symlink-overwrite attacks)."""
    if os.path.islink(path):
        raise ValueError(f"Refusing to write over symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, mode)


def _assert_path_chain_has_no_symlinks(base_real: str, rel_subpath: str) -> tuple[bool, str | None]:
    """Ensure no component along base_real/rel_subpath is a symlink."""
    cur = base_real
    if os.path.islink(cur):
        return False, "Host document root cannot be a symlink"
    for part in [p for p in (rel_subpath or "").strip("/").split("/") if p]:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return False, f"Target path component is a symlink: {part}"
    return True, None


def _safe_copy_tree_nofollow(src_root: str, dst_root: str, base_real: str):
    """Copy extracted files into dst_root, refusing to traverse or overwrite any symlink."""
    for root, dirs, files in os.walk(src_root):
        rel = os.path.relpath(root, src_root)
        cur_dst = dst_root if rel == "." else os.path.join(dst_root, rel)
        if os.path.islink(cur_dst):
            raise ValueError(f"Refusing to deploy into symlinked directory: {cur_dst}")
        real_dst = os.path.realpath(cur_dst)
        if real_dst != base_real and not real_dst.startswith(base_real + os.sep):
            raise ValueError(f"Target directory escapes document root: {cur_dst}")
        os.makedirs(cur_dst, mode=0o755, exist_ok=True)
        for fn in files:
            s_fp = os.path.join(root, fn)
            d_fp = os.path.join(cur_dst, fn)
            if os.path.islink(s_fp) or os.path.islink(d_fp):
                raise ValueError(f"Refusing to overwrite or copy symlink: {d_fp}")
            with open(s_fp, "rb") as sfh:
                _write_file_nofollow(d_fp, sfh.read(), mode=0o644)


def _apply_host_ownership(target_dir: str, owner_username: str, base_real: str | None = None, restricted_files: tuple[str, ...] = ("wp-config.php", "config.inc.php")):
    try:
        uid = pwd.getpwnam(owner_username).pw_uid
    except KeyError:
        uid = -1
    try:
        gid = grp.getgrnam("www-data").gr_gid
    except KeyError:
        gid = -1

    boundary = os.path.realpath(base_real or target_dir)

    for root, dirs, files in os.walk(target_dir, followlinks=False):
        if os.path.islink(root):
            continue
        real_root = os.path.realpath(root)
        if real_root != boundary and not real_root.startswith(boundary + os.sep):
            continue
        # Prune any symlinked subdirectories from traversal
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        if uid >= 0 or gid >= 0:
            try:
                os.lchown(root, uid, gid)
            except OSError:
                pass
        try:
            os.chmod(root, 0o755)
        except OSError:
            pass
        for fn in files:
            fp = os.path.join(root, fn)
            # NEVER follow symlinks as root (prevents arbitrary file chown/chmod escalation)
            if os.path.islink(fp):
                continue
            real_fp = os.path.realpath(fp)
            if not real_fp.startswith(boundary + os.sep):
                continue
            if uid >= 0 or gid >= 0:
                try:
                    os.lchown(fp, uid, gid)
                except OSError:
                    pass
            try:
                os.chmod(fp, 0o640 if fn in restricted_files else 0o644)
            except OSError:
                pass


def install_platform_into_host(
    platform_id: str,
    domain: str,
    owner_username: str,
    host_public_dir: str,
    subpath: str = "/",
    overwrite: bool = False,
    db_config: dict | None = None,
    log_fn=print,
) -> tuple[bool, str]:
    """
    Install a platform cleanly into host_public_dir[/subpath].
    Re-validates target directory containment and MySQL connectivity before writing any files.
    """
    spec = PLATFORMS_BY_ID.get(platform_id)
    if not spec:
        return False, f"Unknown platform: {platform_id}"

    if not is_valid_subpath(subpath):
        return False, f"Invalid target subpath: {subpath}"

    # Resolve & verify containment inside host_public_dir (rejecting symlinks)
    if os.path.islink(host_public_dir):
        return False, "Host document root cannot be a symlink"
    base_real = os.path.realpath(host_public_dir)
    if not os.path.isdir(base_real):
        return False, f"Host document root does not exist: {host_public_dir}"

    clean_sub = (subpath or "/").strip().strip("/")
    ok_chain, err_chain = _assert_path_chain_has_no_symlinks(base_real, clean_sub)
    if not ok_chain:
        return False, err_chain or "Symlink detected in target path"
    target_dir = os.path.realpath(os.path.join(base_real, clean_sub)) if clean_sub else base_real
    if target_dir != base_real and not target_dir.startswith(base_real + os.sep):
        return False, "Target installation path escapes host document root"

    # Re-verify MySQL connection server-side before modifying files
    if spec["requires_mysql"]:
        if not db_config:
            return False, f"{spec['name']} requires a verified MySQL database configuration."
        log_fn(f"Verifying MySQL connection ({db_config.get('host')}:{db_config.get('port', 3306)} / {db_config.get('database')})...")
        ok_db, msg_db = test_mysql_connection(
            host=db_config.get("host", "127.0.0.1"),
            port=db_config.get("port", 3306),
            database=db_config.get("database", ""),
            user=db_config.get("user", ""),
            password=db_config.get("password", ""),
            allow_local=bool(db_config.get("allow_local", True)),
        )
        if not ok_db:
            return False, msg_db
        log_fn(f"OK: {msg_db}")

    os.makedirs(target_dir, mode=0o755, exist_ok=True)
    # Remove default Limristem welcome placeholder if present, or clean directory if overwrite requested
    if overwrite:
        for entry in os.listdir(target_dir):
            if entry == ".well-known":
                continue
            ep = os.path.join(target_dir, entry)
            if os.path.isdir(ep) and not os.path.islink(ep):
                shutil.rmtree(ep)
            else:
                os.unlink(ep)
    else:
        existing_entries = [e for e in os.listdir(target_dir) if e not in (".well-known", ".htaccess")]
        # Allow overwriting single default placeholder index.html / index.php automatically
        if len(existing_entries) > 2:
            return False, "Target directory is not empty. Enable 'Overwrite existing files' or choose a subdirectory (e.g. /blog)."

    staging = tempfile.mkdtemp(prefix="lim_app_install_")
    os.chmod(staging, 0o700)
    try:
        dl_type = spec["download_type"]
        extract_root = os.path.join(staging, "files")
        os.makedirs(extract_root, mode=0o755)

        if dl_type == "builtin_static":
            log_fn(f"Generating {spec['name']} for {domain}...")
            with open(os.path.join(extract_root, "index.html"), "w", encoding="utf-8") as fh:
                fh.write(_generate_static_starter(domain))
        elif dl_type == "single_php":
            log_fn(f"Downloading {spec['name']} from {spec['download_url']}...")
            raw, err = _download_https_safe(spec["download_url"])
            if err or not raw:
                return False, err or "Download failed"
            with open(os.path.join(extract_root, "index.php"), "wb") as fh:
                fh.write(raw)
        else:
            dl_url = spec.get("download_url")
            if dl_type == "github_release_zip":
                log_fn(f"Resolving latest official release for {spec['name']} ({spec['github_repo']})...")
                dl_url, err = _resolve_github_release_asset(spec["github_repo"], spec["asset_pattern"])
                if err or not dl_url:
                    return False, err or "Failed to locate release archive"
            log_fn(f"Downloading {spec['name']} from {dl_url}...")
            raw, err = _download_https_safe(dl_url)
            if err or not raw:
                return False, err or "Download failed"

            ext = ".zip" if "zip" in dl_type else ".tar.gz"
            arch_path = os.path.join(staging, f"package{ext}")
            with open(arch_path, "wb") as fh:
                fh.write(raw)
            os.chmod(arch_path, 0o600)

            log_fn("Validating and extracting archive safely...")
            ok_ex, err_ex = _safe_extract_zip(arch_path, extract_root) if ext == ".zip" else _safe_extract_tar(arch_path, extract_root)
            if not ok_ex:
                return False, err_ex or "Archive extraction failed"

            if spec.get("strip_top_dir"):
                top_items = os.listdir(extract_root)
                if len(top_items) == 1 and os.path.isdir(os.path.join(extract_root, top_items[0])):
                    extract_root = os.path.join(extract_root, top_items[0])

        # Copy extracted files into target_dir safely without following symlinks
        log_fn(f"Deploying files to {target_dir}...")
        _safe_copy_tree_nofollow(extract_root, target_dir, base_real)

        # Platform-specific auto-configuration (written with O_NOFOLLOW + 0640)
        if platform_id == "wordpress" and db_config:
            wp_cfg = _generate_wp_config(
                db_name=db_config["database"],
                db_user=db_config["user"],
                db_password=db_config["password"],
                db_host=db_config.get("host", "127.0.0.1"),
                db_port=db_config.get("port", 3306),
                table_prefix=db_config.get("table_prefix", "wp_"),
            )
            _write_file_nofollow(os.path.join(target_dir, "wp-config.php"), wp_cfg.encode("utf-8"), mode=0o640)
            log_fn("Generated wp-config.php with cryptographic salts and database credentials.")
        elif platform_id == "phpmyadmin" and db_config:
            pma_cfg = _generate_phpmyadmin_config(
                db_host=db_config.get("host", "127.0.0.1"),
                db_port=db_config.get("port", 3306),
            )
            _write_file_nofollow(os.path.join(target_dir, "config.inc.php"), pma_cfg.encode("utf-8"), mode=0o640)
            log_fn("Generated config.inc.php with random blowfish_secret.")

        # Harden ownership and permissions (symlink-safe, strictly bounded to base_real)
        _apply_host_ownership(target_dir, owner_username, base_real=base_real)
        log_fn(f"Ownership and permissions applied ({owner_username}:www-data).")
        return True, f"{spec['name']} installed successfully in {target_dir}."
    except Exception as exc:
        return False, f"Installation error: {exc}"
    finally:
        shutil.rmtree(staging, ignore_errors=True)
