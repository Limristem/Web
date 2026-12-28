"""fail2ban integration: auth event log, managed base jails, toggle, ban/unban, and whitelist helpers."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
import threading
from datetime import datetime

_lock = threading.Lock()

AUTH_LOG_CANDIDATES = [
    "/var/log/limristem-web/auth.log",
    "/opt/limristem-web/instance/logs/auth.log",
]

JAIL_CONFIG_PATH = "/etc/fail2ban/jail.d/limristem-web.conf"
FILTER_DIR = "/etc/fail2ban/filter.d"
JAIL_NAME = "limristem-web"
FILTER_NAME = "limristem-web"

DEFAULT_IGNOREIPS = ("127.0.0.1/8", "::1")

FILTER_LIMRISTEM_WEB = """\
# fail2ban filter for Limristem Web control panel auth
[Definition]
failregex = ^\\s*LimristemWeb AUTH_FAIL ip=<HOST>(?:\\s|$).*$
            ^\\s*LimristemWeb AUTH_BAN ip=<HOST>(?:\\s|$).*$
ignoreregex =
"""

FILTER_LIMRISTEM_API = """\
# fail2ban filter for Limristem Web REST API auth & abuse
[Definition]
failregex = ^\\s*LimristemWeb API_AUTH_FAIL ip=<HOST>(?:\\s|$).*$
            ^\\s*LimristemWeb API_RATE_LIMIT ip=<HOST>(?:\\s|$).*$
ignoreregex =
"""

FILTER_LIMRISTEM_NGINX_PROBE = """\
# fail2ban filter for common web exploit/secret probes on Nginx
[Definition]
failregex = ^<HOST> - \\S+ \\[[^\\]]*\\] "(?:GET|POST|HEAD) (?:/\\.env(?:\\.\\w+)?|/\\.git/(?:config|HEAD)|/wp-login\\.php|/xmlrpc\\.php|/boaform/|/phpmyadmin|/vendor/phpunit/|/cgi-bin/)[^"]*" (?:400|403|404|405|444)\\b
ignoreregex =
datepattern = ^[^\\[]*\\[({DATE})
              {^LN-BEG}
"""

# Ordered catalogue of base jails installed by default on every Limristem Web instance
MANAGED_JAILS = [
    {
        "id": "sshd",
        "label": "SSH Protection",
        "description": "Blocks brute-force login attempts on OpenSSH (port 22).",
        "ports": "ssh",
        "filter": "sshd",
        "filter_content": None,  # Built-in Debian fail2ban sshd filter
        "backend": "systemd",
        "logpath": None,
        "default_enabled": True,
        "maxretry": 5,
        "findtime": 600,
        "bantime": 3600,
    },
    {
        "id": "limristem-web",
        "label": "Limristem Web Panel",
        "description": "Blocks repeated failed panel logins & 2FA brute-force attempts.",
        "ports": "http,https,4316",
        "filter": "limristem-web",
        "filter_content": FILTER_LIMRISTEM_WEB,
        "backend": "auto",
        "logpath": "AUTH_LOG",
        "default_enabled": True,
        "maxretry": 5,
        "findtime": 600,
        "bantime": 3600,
    },
    {
        "id": "limristem-web-api",
        "label": "Limristem Web API",
        "description": "Blocks invalid Bearer API token brute-force and REST API abuse.",
        "ports": "http,https,4316",
        "filter": "limristem-web-api",
        "filter_content": FILTER_LIMRISTEM_API,
        "backend": "auto",
        "logpath": "AUTH_LOG",
        "default_enabled": True,
        "maxretry": 10,
        "findtime": 300,
        "bantime": 3600,
    },
    {
        "id": "limristem-nginx-probe",
        "label": "Nginx Scanner & Exploit Shield",
        "description": "Blocks automated probes for /.env, /.git, wp-login, boaform, phpmyadmin.",
        "ports": "http,https,4316",
        "filter": "limristem-nginx-probe",
        "filter_content": FILTER_LIMRISTEM_NGINX_PROBE,
        "backend": "auto",
        "logpath": "/var/log/nginx/access.log",
        "default_enabled": True,
        "maxretry": 10,
        "findtime": 300,
        "bantime": 3600,
    },
]

MANAGED_JAILS_BY_ID = {j["id"]: j for j in MANAGED_JAILS}
_JAIL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _f2b_bin():
    return shutil.which("fail2ban-client") or "/usr/bin/fail2ban-client"


def is_fail2ban_installed() -> bool:
    return os.path.isdir("/etc/fail2ban") and os.path.isfile(_f2b_bin())


def _run_f2b(args, timeout=15):
    try:
        res = subprocess.run(
            [_f2b_bin()] + list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return res.returncode == 0, (res.stdout or "").strip(), (res.stderr or "").strip()
    except FileNotFoundError:
        return False, "", "fail2ban-client not found"
    except subprocess.TimeoutExpired:
        return False, "", "fail2ban-client timed out"
    except Exception as exc:
        return False, "", str(exc)


def _write_atomic(path, content, mode=0o644):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".tmp_", text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def resolve_auth_log(instance_path=None):
    for path in AUTH_LOG_CANDIDATES:
        parent = os.path.dirname(path)
        try:
            if path.startswith("/var/log"):
                os.makedirs(parent, mode=0o755, exist_ok=True)
                return path
            if os.path.isdir(parent) or os.path.isdir(os.path.dirname(parent)):
                os.makedirs(parent, exist_ok=True)
                return path
        except OSError:
            continue
    if instance_path:
        path = os.path.join(instance_path, "logs", "auth.log")
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            return path
        except OSError:
            pass
    path = os.path.join(os.path.dirname(__file__), "instance", "logs", "auth.log")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return path


def write_auth_event(event, ip, username=None, extra=None, instance_path=None):
    """
    Append a fail2ban-friendly line.
    event: AUTH_FAIL | AUTH_OK | AUTH_BAN | AUTH_LOGOUT | API_AUTH_FAIL | API_RATE_LIMIT
    """
    try:
        path = resolve_auth_log(instance_path)
        ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        user = (username or "-").replace(" ", "_")[:80]
        extra_s = (extra or "").replace("\n", " ")[:200]
        line = f"{ts} LimristemWeb {event} ip={ip} user={user} {extra_s}".rstrip()
        with _lock:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            try:
                os.chmod(path, 0o640)
            except OSError:
                pass
    except Exception as exc:
        print(f"[fail2ban_helper] write failed: {exc}")


LEGACY_SSHD_JAIL_PATH = "/etc/fail2ban/jail.d/sshd.local"


def _parse_single_jail_file(path):
    """Parse one INI-like jail file into (ignoreips_list, overrides_dict)."""
    found_ignoreips = []
    overrides = {}
    if not os.path.isfile(path):
        return found_ignoreips, overrides
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError:
        return found_ignoreips, overrides

    current_section = None
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        m_sec = re.fullmatch(r"\[([A-Za-z0-9._-]+)\]", line)
        if m_sec:
            current_section = m_sec.group(1)
            continue
        if "=" not in line or not current_section:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip()
        if current_section == "DEFAULT" and key == "ignoreip":
            found_ignoreips.extend(val.split())
        elif current_section in MANAGED_JAILS_BY_ID:
            sec = overrides.setdefault(current_section, {})
            if key == "enabled":
                sec["enabled"] = val.lower() in ("true", "yes", "1", "on")
            elif key in ("maxretry", "findtime", "bantime"):
                try:
                    sec[key] = int(val)
                except ValueError:
                    pass
    return found_ignoreips, overrides


def _parse_managed_config(path=None):
    """
    Parse managed jail config into (ignoreips, jail_overrides).
    When reading the default JAIL_CONFIG_PATH, also merges legacy sshd.local
    so existing ignoreip entries (e.g. admin IP) and [sshd] settings are never lost.
    """
    if path is None:
        path = JAIL_CONFIG_PATH
    merged_ignoreips = list(DEFAULT_IGNOREIPS)
    overrides = {}

    sources = []
    if path == JAIL_CONFIG_PATH and os.path.isfile(LEGACY_SSHD_JAIL_PATH):
        sources.append(LEGACY_SSHD_JAIL_PATH)
    if os.path.isfile(path):
        sources.append(path)

    for src in sources:
        src_ign, src_ov = _parse_single_jail_file(src)
        if src_ign:
            merged_ignoreips.extend(src_ign)
        for jid, vals in src_ov.items():
            overrides.setdefault(jid, {}).update(vals)

    return _normalize_ignoreips(merged_ignoreips), overrides


def _cleanup_legacy_sshd():
    if os.path.isfile(LEGACY_SSHD_JAIL_PATH):
        try:
            os.unlink(LEGACY_SSHD_JAIL_PATH)
        except OSError:
            pass


def _ip_in_ignoreips(ip_str, ignoreips):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in ignoreips or []:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _normalize_ignoreips(items):
    result = list(DEFAULT_IGNOREIPS)
    seen = set(result)
    for item in items or []:
        token = str(item or "").strip()
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
            if "/" in token:
                norm = "127.0.0.1/8" if str(net) == "127.0.0.0/8" else str(net)
            else:
                norm = str(ipaddress.ip_address(token))
        except ValueError:
            continue
        if norm not in seen:
            seen.add(norm)
            result.append(norm)
    return result


def _validate_ban_target_ip(ip_str):
    """Validate an IPv4/IPv6 address suitable for banning (reject loopback/unspecified/multicast)."""
    ip_str = (ip_str or "").strip()
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None, "Invalid IPv4 or IPv6 address"
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return None, f"Refusing to ban reserved/loopback IP: {addr}"
    return str(addr), None


def detect_best_banaction():
    """Pick a working Fail2Ban banaction based on binaries actually installed on the host."""
    if shutil.which("nft") or os.path.isfile("/usr/sbin/nft"):
        return "nftables", "nftables[type=allports]"
    if shutil.which("iptables") or os.path.isfile("/usr/sbin/iptables"):
        return "iptables-multiport", "iptables-allports"
    if shutil.which("ufw") or os.path.isfile("/usr/sbin/ufw"):
        return "ufw", "ufw"
    return "iptables-multiport", "iptables-allports"


def _render_managed_jail_config(auth_log_path, ignoreips, overrides):
    ignore_str = " ".join(_normalize_ignoreips(ignoreips))
    banaction, banaction_allports = detect_best_banaction()
    blocks = [
        "# Limristem Web managed fail2ban configuration (auto-generated)",
        "# Base protection rules: SSH, Limristem Web Panel, REST API, Nginx Probes",
        "",
        "[DEFAULT]",
        f"ignoreip = {ignore_str}",
        f"banaction = {banaction}",
        f"banaction_allports = {banaction_allports}",
        "",
    ]
    for spec in MANAGED_JAILS:
        jid = spec["id"]
        ov = overrides.get(jid, {})
        enabled = ov.get("enabled", spec["default_enabled"])
        maxretry = int(ov.get("maxretry", spec["maxretry"]))
        findtime = int(ov.get("findtime", spec["findtime"]))
        bantime = int(ov.get("bantime", spec["bantime"]))

        logpath = spec["logpath"]
        if logpath == "AUTH_LOG":
            logpath = auth_log_path

        # If a file-based logpath doesn't exist (e.g. nginx not installed yet), create parent or skip enabling fail crash
        blocks.append(f"[{jid}]")
        blocks.append(f"enabled  = {'true' if enabled else 'false'}")
        blocks.append(f"port     = {spec['ports']}")
        blocks.append(f"filter   = {spec['filter']}")
        if logpath:
            blocks.append(f"logpath  = {logpath}")
        blocks.append(f"maxretry = {maxretry}")
        blocks.append(f"findtime = {findtime}")
        blocks.append(f"bantime  = {bantime}")
        blocks.append(f"backend  = {spec['backend']}")
        blocks.append("")
    return "\n".join(blocks)


def _reload_fail2ban():
    ok, out, err = _run_f2b(["reload"], timeout=20)
    if ok:
        return True, out or "reloaded"
    res2 = subprocess.run(
        ["systemctl", "restart", "fail2ban"],
        capture_output=True,
        text=True,
        timeout=25,
    )
    if res2.returncode == 0:
        return True, "restarted"
    return False, (err or res2.stderr or res2.stdout or "reload failed").strip()


def _ensure_log_file(path, mode=0o640):
    if not path:
        return
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not os.path.exists(path):
        open(path, "a", encoding="utf-8").close()
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _prepare_nginx_override(overrides):
    """Ensure nginx log file exists if nginx is installed; otherwise disable nginx probe jail safely."""
    if os.path.exists("/var/log/nginx/access.log"):
        return
    if os.path.isdir("/var/log/nginx"):
        _ensure_log_file("/var/log/nginx/access.log", mode=0o640)
    else:
        overrides.setdefault("limristem-nginx-probe", {})["enabled"] = False


def install_base_jails(auth_log_path=None, extra_ignoreips=None, preserve_existing=True):
    """
    Install/sync all 4 base Limristem Web fail2ban filters and jails.
    Preserves existing per-jail enabled/threshold settings and ignoreip entries by default.
    Returns (success: bool, message: str).
    """
    if not os.path.isdir("/etc/fail2ban"):
        return False, "fail2ban is not installed (/etc/fail2ban missing). Install with: apt-get install -y fail2ban"

    log_path = auth_log_path or resolve_auth_log()
    try:
        _ensure_log_file(log_path, mode=0o640)
    except OSError as exc:
        return False, f"Cannot prepare log files: {exc}"

    ignoreips, overrides = _parse_managed_config() if preserve_existing else (list(DEFAULT_IGNOREIPS), {})
    if extra_ignoreips:
        ignoreips = _normalize_ignoreips(list(ignoreips) + list(extra_ignoreips))

    try:
        _prepare_nginx_override(overrides)
    except OSError as exc:
        return False, f"Cannot prepare nginx log file: {exc}"

    try:
        # Write all custom filters
        for spec in MANAGED_JAILS:
            if spec["filter_content"]:
                fpath = os.path.join(FILTER_DIR, f"{spec['filter']}.conf")
                _write_atomic(fpath, spec["filter_content"], mode=0o644)

        # Clean up legacy sshd.local if present so [sshd] isn't duplicated across files
        _cleanup_legacy_sshd()

        cfg_content = _render_managed_jail_config(log_path, ignoreips, overrides)
        _write_atomic(JAIL_CONFIG_PATH, cfg_content, mode=0o644)

        # Ensure service enabled & reloaded
        subprocess.run(["systemctl", "enable", "fail2ban"], capture_output=True, text=True, timeout=10)
        ok_r, msg_r = _reload_fail2ban()
        if not ok_r:
            return False, f"Config written to {JAIL_CONFIG_PATH}, but fail2ban reload failed: {msg_r}"
        return True, f"Base fail2ban jails installed & {msg_r} ({len(MANAGED_JAILS)} rules configured)."
    except PermissionError:
        return False, "Permission denied writing to /etc/fail2ban (panel must run as root)"
    except Exception as exc:
        return False, str(exc)


def set_jail_enabled(jail_id: str, enabled: bool):
    if jail_id not in MANAGED_JAILS_BY_ID:
        return False, f"Unknown managed jail: {jail_id}"
    if not is_fail2ban_installed():
        return False, "fail2ban is not installed"
    log_path = resolve_auth_log()
    try:
        _ensure_log_file(log_path, mode=0o640)
        if jail_id == "limristem-nginx-probe" and enabled:
            _ensure_log_file("/var/log/nginx/access.log", mode=0o640)
        # Ensure custom filters exist first
        for spec in MANAGED_JAILS:
            if spec["filter_content"]:
                fpath = os.path.join(FILTER_DIR, f"{spec['filter']}.conf")
                if not os.path.exists(fpath):
                    _write_atomic(fpath, spec["filter_content"], mode=0o644)

        ignoreips, overrides = _parse_managed_config()
        overrides.setdefault(jail_id, {})["enabled"] = bool(enabled)
        if jail_id != "limristem-nginx-probe":
            _prepare_nginx_override(overrides)
        cfg_content = _render_managed_jail_config(log_path, ignoreips, overrides)
        _cleanup_legacy_sshd()
        _write_atomic(JAIL_CONFIG_PATH, cfg_content, mode=0o644)

        ok_r, msg_r = _reload_fail2ban()
        if not ok_r:
            return False, f"Saved, but fail2ban reload failed: {msg_r}"
        state_lbl = "enabled" if enabled else "disabled"
        return True, f"Jail '{jail_id}' {state_lbl}."
    except Exception as exc:
        return False, str(exc)


def update_jail_params(jail_id: str, maxretry: int, findtime: int, bantime: int):
    if jail_id not in MANAGED_JAILS_BY_ID:
        return False, f"Unknown managed jail: {jail_id}"
    if not is_fail2ban_installed():
        return False, "fail2ban is not installed"
    try:
        maxretry = int(maxretry)
        findtime = int(findtime)
        bantime = int(bantime)
    except (TypeError, ValueError):
        return False, "Numeric values required for maxretry, findtime, and bantime"
    if not (1 <= maxretry <= 100):
        return False, "maxretry must be between 1 and 100"
    if not (60 <= findtime <= 86400):
        return False, "findtime must be between 60 and 86400 seconds"
    if not (60 <= bantime <= 2592000):
        return False, "bantime must be between 60 and 2592000 seconds"

    try:
        log_path = resolve_auth_log()
        _ensure_log_file(log_path, mode=0o640)
        ignoreips, overrides = _parse_managed_config()
        ov = overrides.setdefault(jail_id, {})
        ov["maxretry"] = maxretry
        ov["findtime"] = findtime
        ov["bantime"] = bantime
        _prepare_nginx_override(overrides)
        cfg_content = _render_managed_jail_config(log_path, ignoreips, overrides)
        _cleanup_legacy_sshd()
        _write_atomic(JAIL_CONFIG_PATH, cfg_content, mode=0o644)
        ok_r, msg_r = _reload_fail2ban()
        if not ok_r:
            return False, f"Saved, but fail2ban reload failed: {msg_r}"
        return True, f"Updated policy for '{jail_id}' (maxretry={maxretry}, findtime={findtime}s, bantime={bantime}s)."
    except Exception as exc:
        return False, str(exc)


def get_ignoreips():
    ignoreips, _ = _parse_managed_config()
    return ignoreips


def set_ignoreips(raw_items):
    if not is_fail2ban_installed():
        return False, "fail2ban is not installed"
    tokens = []
    if isinstance(raw_items, str):
        tokens = re.split(r"[\s,;]+", raw_items.strip())
    else:
        tokens = list(raw_items or [])

    invalid = []
    valid = []
    for t in tokens:
        t = str(t or "").strip()
        if not t:
            continue
        try:
            ipaddress.ip_network(t, strict=False)
            valid.append(t)
        except ValueError:
            invalid.append(t)
    if invalid:
        return False, f"Invalid IP/CIDR entry: {', '.join(invalid[:5])}"

    try:
        log_path = resolve_auth_log()
        _ensure_log_file(log_path, mode=0o640)
        _, overrides = _parse_managed_config()
        _prepare_nginx_override(overrides)
        normalized = _normalize_ignoreips(valid)
        cfg_content = _render_managed_jail_config(log_path, normalized, overrides)
        _cleanup_legacy_sshd()
        _write_atomic(JAIL_CONFIG_PATH, cfg_content, mode=0o644)
        ok_r, msg_r = _reload_fail2ban()
        if not ok_r:
            return False, f"Whitelist saved, but fail2ban reload failed: {msg_r}"
        return True, f"Whitelist updated ({len(normalized)} entries)."
    except Exception as exc:
        return False, str(exc)


def _active_jail_names():
    ok, out, _ = _run_f2b(["status"], timeout=10)
    if not ok:
        return []
    m = re.search(r"Jail list:\s*(.*)", out)
    if not m:
        return []
    raw = m.group(1).strip()
    if not raw:
        return []
    return [j.strip() for j in raw.split(",") if j.strip() and _JAIL_NAME_RE.fullmatch(j.strip())]


def _parse_jail_status(jail_name):
    ok, out, err = _run_f2b(["status", jail_name], timeout=8)
    if not ok:
        return {
            "active": False,
            "currently_failed": 0,
            "total_failed": 0,
            "currently_banned": 0,
            "total_banned": 0,
            "banned_ips": [],
            "raw": err or out,
        }
    def _num(label):
        m = re.search(rf"{re.escape(label)}:\s*(\d+)", out)
        return int(m.group(1)) if m else 0

    banned_ips = []
    m_ips = re.search(r"Banned IP list:\s*(.*)", out)
    if m_ips and m_ips.group(1).strip():
        banned_ips = [ip.strip() for ip in m_ips.group(1).strip().split() if ip.strip()]

    return {
        "active": True,
        "currently_failed": _num("Currently failed"),
        "total_failed": _num("Total failed"),
        "currently_banned": _num("Currently banned"),
        "total_banned": _num("Total banned"),
        "banned_ips": banned_ips,
        "raw": out,
    }


def ban_ip(ip_str: str, jail_id: str = "all", current_admin_ip: str = None):
    addr, err = _validate_ban_target_ip(ip_str)
    if err:
        return False, err
    if current_admin_ip and addr == (current_admin_ip or "").strip():
        return False, f"Refusing to ban your own current IP ({addr}) to prevent lockout."
    if not is_fail2ban_installed():
        return False, "fail2ban is not installed"

    ignoreips = get_ignoreips()
    if _ip_in_ignoreips(addr, ignoreips):
        return False, f"IP {addr} is in the Trusted Whitelist (ignoreip). Remove it from the whitelist before banning."

    active = _active_jail_names()
    if not active:
        return False, "No active fail2ban jails available. Install or enable a jail first."

    if jail_id == "all":
        targets = active
    else:
        if not _JAIL_NAME_RE.fullmatch(jail_id or ""):
            return False, "Invalid jail name"
        if jail_id not in active:
            return False, f"Jail '{jail_id}' is not currently active."
        targets = [jail_id]

    banned_in = []
    errors = []
    for j in targets:
        ok, out, ferr = _run_f2b(["set", j, "banip", addr], timeout=10)
        if ok:
            banned_in.append(j)
        else:
            errors.append(f"{j}: {ferr or out}")

    if banned_in:
        return True, f"IP {addr} banned in: {', '.join(banned_in)}"
    return False, f"Failed to ban {addr}: {'; '.join(errors)}"


def unban_ip(ip_str: str, jail_id: str = "all"):
    ip_str = (ip_str or "").strip()
    try:
        addr = str(ipaddress.ip_address(ip_str))
    except ValueError:
        return False, "Invalid IPv4 or IPv6 address"
    if not is_fail2ban_installed():
        return False, "fail2ban is not installed"

    if jail_id == "all" or not jail_id:
        ok, out, ferr = _run_f2b(["unban", addr], timeout=10)
        if ok:
            return True, f"IP {addr} unbanned from all fail2ban jails."
        return False, ferr or out or f"Failed to unban {addr}"

    if not _JAIL_NAME_RE.fullmatch(jail_id):
        return False, "Invalid jail name"
    ok, out, ferr = _run_f2b(["set", jail_id, "unbanip", addr], timeout=10)
    if ok:
        return True, f"IP {addr} unbanned from '{jail_id}'."
    return False, ferr or out or f"Failed to unban {addr} from '{jail_id}'"


def _format_duration(seconds) -> str:
    """Format duration in seconds into compact human text (e.g. '1h 30m', '7d', 'permanent')."""
    try:
        secs = int(seconds)
    except (TypeError, ValueError):
        return "—"
    if secs < 0:
        return "permanent"
    if secs == 0:
        return "0s"
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, sec = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if sec and not days and not hours:
        parts.append(f"{sec}s")
    return " ".join(parts[:2]) or f"{secs}s"


def _compute_ban_timing(timeofban, bantime, now_ts=None, active_ban=False):
    """Build consistent ban timing fields from Unix epoch start and duration seconds."""
    if now_ts is None:
        now_ts = int(datetime.now().timestamp())
    try:
        start_ts = int(timeofban or 0)
    except (TypeError, ValueError):
        start_ts = 0
    try:
        dur_s = int(bantime) if bantime is not None else 0
    except (TypeError, ValueError):
        dur_s = 0

    ban_start = datetime.fromtimestamp(start_ts).strftime("%Y-%m-%d %H:%M:%S") if start_ts > 0 else "—"
    if dur_s < 0:
        return {
            "ban_start": ban_start,
            "ban_duration_s": -1,
            "ban_duration_label": "permanent",
            "ban_expires": "permanent",
            "ban_permanent": True,
            "ban_expired": False,
        }
    if start_ts > 0 and dur_s > 0:
        exp_ts = start_ts + dur_s
        return {
            "ban_start": ban_start,
            "ban_duration_s": dur_s,
            "ban_duration_label": _format_duration(dur_s),
            "ban_expires": datetime.fromtimestamp(exp_ts).strftime("%Y-%m-%d %H:%M:%S"),
            "ban_permanent": False,
            "ban_expired": (exp_ts <= now_ts),
        }
    return {
        "ban_start": ban_start,
        "ban_duration_s": dur_s if dur_s > 0 else None,
        "ban_duration_label": (_format_duration(dur_s) if dur_s > 0 else "—"),
        "ban_expires": "—",
        "ban_permanent": False,
        "ban_expired": (not active_ban and start_ts > 0),
    }


def _load_all_sqlite_ban_map(db_path: str = "/var/lib/fail2ban/fail2ban.sqlite3"):
    """Load latest ban record per (jail, ip) from Fail2Ban SQLite DB (read-only)."""
    import sqlite3
    mapping = {}
    if not os.path.isfile(db_path):
        return mapping
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3)
        try:
            for tbl in ("bans", "bips"):
                try:
                    rows = con.execute(
                        f"SELECT jail, ip, timeofban, bantime, bancount FROM {tbl} ORDER BY timeofban ASC"
                    ).fetchall()
                    for jname, ip_val, ts_val, bt_val, bc_val in rows:
                        if jname and ip_val:
                            mapping[(str(jname).strip(), str(ip_val).strip())] = {
                                "timeofban": int(ts_val or 0),
                                "bantime": int(bt_val) if bt_val is not None else 0,
                                "bancount": int(bc_val or 1),
                                "source": f"sqlite:{tbl}",
                            }
                except sqlite3.Error:
                    continue
        finally:
            con.close()
    except (sqlite3.Error, OSError):
        pass
    return mapping


def get_full_status():
    """Return structured fail2ban status, managed + custom jails, banned IPs, and ignoreips."""
    installed = is_fail2ban_installed()
    ignoreips, overrides = _parse_managed_config()
    config_present = os.path.isfile(JAIL_CONFIG_PATH)

    active_names = _active_jail_names() if installed else []
    service_active = bool(installed and (len(active_names) > 0 or _run_f2b(["ping"], timeout=5)[0]))
    db_ban_map = _load_all_sqlite_ban_map() if installed else {}
    now_ts = int(datetime.now().timestamp())

    jails = []
    banned_entries = []
    seen = set()

    for spec in MANAGED_JAILS:
        jid = spec["id"]
        seen.add(jid)
        ov = overrides.get(jid, {})
        configured_enabled = ov.get("enabled", spec["default_enabled"] if config_present else False)
        cfg_bantime = int(ov.get("bantime", spec["bantime"]))
        live = _parse_jail_status(jid) if jid in active_names else {
            "active": False,
            "currently_failed": 0,
            "total_failed": 0,
            "currently_banned": 0,
            "total_banned": 0,
            "banned_ips": [],
            "raw": "",
        }
        for ip in live["banned_ips"]:
            rec = db_ban_map.get((jid, ip)) or {}
            timing = _compute_ban_timing(
                rec.get("timeofban", 0),
                rec.get("bantime", cfg_bantime),
                now_ts=now_ts,
                active_ban=True,
            )
            banned_entries.append({
                "ip": ip,
                "jail": jid,
                "jail_label": spec["label"],
                "source": "fail2ban",
                "bancount": rec.get("bancount", 1),
                **timing,
            })
        jails.append({
            "id": jid,
            "label": spec["label"],
            "description": spec["description"],
            "ports": spec["ports"],
            "managed": True,
            "configured": config_present,
            "enabled": bool(configured_enabled or live["active"]),
            "active": live["active"],
            "currently_failed": live["currently_failed"],
            "total_failed": live["total_failed"],
            "currently_banned": live["currently_banned"],
            "total_banned": live["total_banned"],
            "banned_ips": live["banned_ips"],
            "maxretry": int(ov.get("maxretry", spec["maxretry"])),
            "findtime": int(ov.get("findtime", spec["findtime"])),
            "bantime": cfg_bantime,
        })

    # Include any extra third-party/custom active jails on the host
    for jid in active_names:
        if jid in seen:
            continue
        live = _parse_jail_status(jid)
        for ip in live["banned_ips"]:
            rec = db_ban_map.get((jid, ip)) or {}
            timing = _compute_ban_timing(
                rec.get("timeofban", 0),
                rec.get("bantime", 0),
                now_ts=now_ts,
                active_ban=True,
            )
            banned_entries.append({
                "ip": ip,
                "jail": jid,
                "jail_label": jid,
                "source": "fail2ban",
                "bancount": rec.get("bancount", 1),
                **timing,
            })
        jails.append({
            "id": jid,
            "label": jid,
            "description": "Custom fail2ban jail configured on this server.",
            "ports": "custom",
            "managed": False,
            "configured": True,
            "enabled": True,
            "active": live["active"],
            "currently_failed": live["currently_failed"],
            "total_failed": live["total_failed"],
            "currently_banned": live["currently_banned"],
            "total_banned": live["total_banned"],
            "banned_ips": live["banned_ips"],
            "maxretry": None,
            "findtime": None,
            "bantime": None,
        })

    return {
        "fail2ban_installed": installed,
        "service_active": service_active,
        "filter_installed": os.path.exists(os.path.join(FILTER_DIR, f"{FILTER_NAME}.conf")),
        "jail_installed": config_present,
        "auth_log": resolve_auth_log(),
        "jails": jails,
        "active_jails_count": sum(1 for j in jails if j["active"]),
        "total_jails_count": len(jails),
        "banned_entries": banned_entries,
        "total_banned": len(banned_entries),
        "ignoreips": ignoreips,
    }


def _read_tail_lines(path: str, max_bytes: int = 3 * 1024 * 1024):
    """Read up to max_bytes from the tail of a log file cleanly without stalling."""
    if not os.path.isfile(path):
        return []
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            if size > max_bytes:
                handle.seek(size - max_bytes)
                raw = handle.read()
                nl = raw.find(b"\n")
                if nl != -1:
                    raw = raw[nl + 1:]
            else:
                raw = handle.read()
        return raw.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _load_sqlite_ban_history(jail_id: str, db_path: str = "/var/lib/fail2ban/fail2ban.sqlite3"):
    """Read historical/active bans for jail_id from Fail2Ban SQLite DB (read-only)."""
    import sqlite3
    records = []
    if not os.path.isfile(db_path):
        return records
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3)
        try:
            for tbl in ("bips", "bans"):
                try:
                    rows = con.execute(
                        f"SELECT ip, timeofban, bantime, bancount FROM {tbl} WHERE jail = ? ORDER BY timeofban DESC LIMIT 1000",
                        (jail_id,),
                    ).fetchall()
                    for ip_val, ts_val, bantime_val, bancount_val in rows:
                        if ip_val:
                            records.append({
                                "ip": str(ip_val).strip(),
                                "timeofban": int(ts_val or 0),
                                "bantime": int(bantime_val or 0),
                                "bancount": int(bancount_val or 1),
                                "source": f"sqlite:{tbl}",
                            })
                except sqlite3.Error:
                    continue
        finally:
            con.close()
    except (sqlite3.Error, OSError):
        pass
    return records


def get_jail_events(
    jail_id: str,
    event_type: str = "all",
    limit: int = 5000,
    page: int = 1,
    per_page: int = 25,
    search: str = "",
    view: str = "events",
    retention_days: int = 30,
    log_files=None,
    sqlite_path: str = "/var/lib/fail2ban/fail2ban.sqlite3",
):
    """
    Collect detailed report ('Found') and ban ('Ban'/'Restore Ban') events for a jail
    with real server-side pagination and search.
      - event_type == 'failed': ONLY report events ('Found'), INCLUDING IPs that later became banned.
      - event_type == 'banned': ONLY ban events.
      - event_type == 'all': both.
    """
    import math

    if not jail_id or not _JAIL_NAME_RE.fullmatch(jail_id):
        return None
    et = (event_type or "all").strip().lower()
    if et not in {"all", "failed", "banned"}:
        et = "all"
    active_view = (view or "events").strip().lower()
    if active_view not in {"events", "ips"}:
        active_view = "events"

    try:
        per_page = int(per_page)
    except (TypeError, ValueError):
        per_page = 25
    if per_page not in (10, 25, 50, 100):
        per_page = 25
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    q = (search or "").strip().lower()[:80]

    spec = MANAGED_JAILS_BY_ID.get(jail_id)
    label = spec["label"] if spec else jail_id
    installed = is_fail2ban_installed()
    live = _parse_jail_status(jail_id) if installed else {
        "active": False, "currently_failed": 0, "total_failed": 0,
        "currently_banned": 0, "total_banned": 0, "banned_ips": [],
    }
    active_banned_set = set(live.get("banned_ips") or [])
    ever_banned_set = set(active_banned_set)

    db_bans = _load_sqlite_ban_history(jail_id, db_path=sqlite_path)
    db_bans_by_ip = {}
    for rec in db_bans:
        ever_banned_set.add(rec["ip"])
        db_bans_by_ip.setdefault(rec["ip"], []).append(rec)

    _, overrides_cfg = _parse_managed_config()
    cfg_bantime = int(overrides_cfg.get(jail_id, {}).get("bantime", spec["bantime"])) if spec else 0
    now_ts = int(datetime.now().timestamp())
    try:
        ret_days = max(0, int(retention_days if retention_days is not None else 30))
    except (TypeError, ValueError):
        ret_days = 30
    cutoff_ts = (now_ts - ret_days * 86400) if ret_days > 0 else 0
    cutoff_str = datetime.fromtimestamp(cutoff_ts).strftime("%Y-%m-%d %H:%M:%S") if cutoff_ts > 0 else ""

    def _match_db_ban(ip_val, event_ts_str):
        recs = db_bans_by_ip.get(ip_val) or []
        if not recs:
            return None
        if event_ts_str and event_ts_str != "—":
            try:
                ev_epoch = int(datetime.strptime(event_ts_str, "%Y-%m-%d %H:%M:%S").timestamp())
                close = min(recs, key=lambda r: abs(int(r["timeofban"] or 0) - ev_epoch))
                if abs(int(close["timeofban"] or 0) - ev_epoch) <= 120:
                    return close
                return None
            except ValueError:
                pass
        return recs[0]

    if log_files is None:
        log_files = ["/var/log/fail2ban.log.1", "/var/log/fail2ban.log"]

    re_found = re.compile(
        r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d+)?\s+fail2ban\.filter\s+\[\d+\]:\s+\w+\s+\["
        + re.escape(jail_id)
        + r"\]\s+Found\s+(\S+)"
    )
    re_ban = re.compile(
        r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d+)?\s+fail2ban\.actions\s+\[\d+\]:\s+\w+\s+\["
        + re.escape(jail_id)
        + r"\]\s+(Restore Ban|Ban|Unban)\s+(\S+)"
    )
    re_already = re.compile(
        r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,\d+)?\s+fail2ban\.actions\s+\[\d+\]:\s+\w+\s+\["
        + re.escape(jail_id)
        + r"\]\s+(\S+)\s+already banned"
    )

    all_events = []
    ban_seen_keys = set()
    for lp in log_files:
        for line in _read_tail_lines(lp):
            if f"[{jail_id}]" not in line:
                continue
            m = re_found.match(line)
            if m:
                ts, ip = m.group(1), m.group(2).strip()
                all_events.append({"timestamp": ts, "ip": ip, "event": "found"})
                continue
            m = re_ban.match(line)
            if m:
                ts, act, ip = m.group(1), m.group(2), m.group(3).strip()
                if act in ("Ban", "Restore Ban"):
                    ever_banned_set.add(ip)
                    bkey = (ts, ip)
                    if bkey not in ban_seen_keys:
                        ban_seen_keys.add(bkey)
                        all_events.append({"timestamp": ts, "ip": ip, "event": "ban", "restored": (act == "Restore Ban")})
                elif act == "Unban":
                    ever_banned_set.add(ip)
                continue
            m = re_already.match(line)
            if m:
                ip = m.group(2).strip()
                ever_banned_set.add(ip)

    log_ban_ips = {ev["ip"] for ev in all_events if ev["event"] == "ban"}
    for rec in db_bans:
        ip = rec["ip"]
        ts_str = datetime.fromtimestamp(rec["timeofban"]).strftime("%Y-%m-%d %H:%M:%S") if rec["timeofban"] > 0 else "—"
        if (ts_str, ip) not in ban_seen_keys and ip not in log_ban_ips:
            ban_seen_keys.add((ts_str, ip))
            log_ban_ips.add(ip)
            all_events.append({
                "timestamp": ts_str,
                "ip": ip,
                "event": "ban",
                "restored": False,
                "bantime": rec["bantime"],
                "bancount": rec["bancount"],
            })
    for ip in sorted(active_banned_set):
        if ip not in log_ban_ips:
            all_events.append({"timestamp": "—", "ip": ip, "event": "ban", "restored": False})

    # Apply retention cutoff (never hide currently active bans!)
    if cutoff_str:
        all_events = [
            e for e in all_events
            if (e["ip"] in active_banned_set) or e["timestamp"] == "—" or e["timestamp"] >= cutoff_str
        ]

    for ev in all_events:
        is_active_ban = ev["ip"] in active_banned_set
        is_ever_ban = ev["ip"] in ever_banned_set
        ev["active_ban"] = is_active_ban
        ev["status"] = "banned" if is_ever_ban else "reported"
        if ev["event"] == "ban":
            rec = _match_db_ban(ev["ip"], ev["timestamp"])
            start_ts = rec["timeofban"] if (rec and rec.get("timeofban")) else (
                int(datetime.strptime(ev["timestamp"], "%Y-%m-%d %H:%M:%S").timestamp())
                if ev["timestamp"] != "—" else 0
            )
            bt_val = rec["bantime"] if (rec and rec.get("bantime") is not None) else ev.get("bantime", cfg_bantime)
            ev.update(_compute_ban_timing(start_ts, bt_val, now_ts=now_ts, active_ban=is_active_ban))
        else:
            ev.update({
                "ban_start": "—", "ban_duration_s": None, "ban_duration_label": "—",
                "ban_expires": "—", "ban_permanent": False, "ban_expired": False,
            })

    summary_map = {}
    for ev in all_events:
        ip = ev["ip"]
        s = summary_map.setdefault(ip, {
            "ip": ip,
            "failed_count": 0,
            "ban_count": 0,
            "first_seen": ev["timestamp"],
            "last_seen": ev["timestamp"],
            "active_ban": ev["active_ban"],
            "status": ev["status"],
            "ban_start": "—",
            "ban_duration_s": None,
            "ban_duration_label": "—",
            "ban_expires": "—",
            "ban_permanent": False,
            "ban_expired": False,
        })
        if ev["event"] == "found":
            s["failed_count"] += 1
        elif ev["event"] == "ban":
            s["ban_count"] += 1
            if s["ban_expires"] == "—" or ev["timestamp"] >= s["ban_start"]:
                for tk in ("ban_start", "ban_duration_s", "ban_duration_label", "ban_expires", "ban_permanent", "ban_expired"):
                    s[tk] = ev[tk]
        if ev["timestamp"] != "—":
            if s["first_seen"] == "—" or ev["timestamp"] < s["first_seen"]:
                s["first_seen"] = ev["timestamp"]
            if s["last_seen"] == "—" or ev["timestamp"] > s["last_seen"]:
                s["last_seen"] = ev["timestamp"]

    # Fill timing for historically banned IPs in summary that had no parsed ban log row
    for ip, s in summary_map.items():
        if s["status"] == "banned" and s["ban_duration_label"] == "—":
            rec = _match_db_ban(ip, "")
            if rec:
                s.update(_compute_ban_timing(rec["timeofban"], rec["bantime"], now_ts=now_ts, active_ban=s["active_ban"]))
            elif cfg_bantime:
                s.update(_compute_ban_timing(0, cfg_bantime, now_ts=now_ts, active_ban=s["active_ban"]))

    all_events.sort(key=lambda e: (e["timestamp"] != "—", e["timestamp"]), reverse=True)

    total_found_count = sum(1 for e in all_events if e["event"] == "found")
    total_ban_events_count = sum(1 for e in all_events if e["event"] == "ban")

    if et == "failed":
        filtered_events = [e for e in all_events if e["event"] == "found"]
        filtered_summary = [s for s in summary_map.values() if s["failed_count"] > 0]
    elif et == "banned":
        filtered_events = [e for e in all_events if e["event"] == "ban"]
        filtered_summary = [s for s in summary_map.values() if s["ban_count"] > 0 or s["status"] == "banned"]
    else:
        filtered_events = all_events
        filtered_summary = list(summary_map.values())

    if q:
        filtered_events = [
            e for e in filtered_events
            if q in e["ip"].lower() or q in e["status"].lower() or q in e["event"].lower() or q in e["timestamp"].lower()
        ]
        filtered_summary = [
            s for s in filtered_summary
            if q in s["ip"].lower() or q in s["status"].lower()
        ]

    filtered_summary.sort(key=lambda s: (s["active_ban"], s["status"] == "banned", s["last_seen"]), reverse=True)

    # Cap total stored items safely, then slice the requested page
    filtered_events = filtered_events[:limit]
    ev_total = len(filtered_events)
    ev_pages = max(1, math.ceil(ev_total / per_page)) if ev_total else 1
    ev_page = min(page, ev_pages) if active_view == "events" else 1
    ev_start = (ev_page - 1) * per_page

    ip_total = len(filtered_summary)
    ip_pages = max(1, math.ceil(ip_total / per_page)) if ip_total else 1
    ip_page = min(page, ip_pages) if active_view == "ips" else 1
    ip_start = (ip_page - 1) * per_page

    return {
        "jail_id": jail_id,
        "jail_label": label,
        "jail_ports": spec["ports"] if spec else "custom",
        "event_type": et,
        "view": active_view,
        "search": (search or "").strip(),
        "retention_days": ret_days,
        "live": live,
        "events": filtered_events[ev_start:ev_start + per_page],
        "events_total": ev_total,
        "ip_summary": filtered_summary[ip_start:ip_start + per_page],
        "ips_total": ip_total,
        "pagination": {
            "events": {"page": ev_page, "per_page": per_page, "total": ev_total, "pages": ev_pages},
            "ips": {"page": ip_page, "per_page": per_page, "total": ip_total, "pages": ip_pages},
        },
        "stats": {
            "total_found": total_found_count,
            "total_bans": total_ban_events_count,
            "active_bans": len(active_banned_set),
            "unique_ips": ip_total,
        },
        "ignoreips": get_ignoreips(),
    }


def get_event_detail(
    jail_id: str,
    ip_str: str,
    timestamp: str = "",
    event_kind: str = "found",
    retention_days: int = 30,
    log_files=None,
    sqlite_path: str = "/var/lib/fail2ban/fail2ban.sqlite3",
    auth_log_path: str = None,
    nginx_log_path: str = "/var/log/nginx/access.log",
):
    """Fetch detailed forensic info for a single report or ban event (lazy-loaded into modal)."""
    from datetime import timedelta

    if not jail_id or not _JAIL_NAME_RE.fullmatch(jail_id):
        return None, "Invalid jail ID."
    try:
        ip_norm = str(ipaddress.ip_address((ip_str or "").strip()))
    except ValueError:
        return None, "Invalid IP address."

    ev_kind = (event_kind or "found").strip().lower()
    if ev_kind not in {"found", "ban"}:
        ev_kind = "found"

    ts_dt = None
    ts_clean = (timestamp or "").strip()
    if ts_clean and ts_clean != "—":
        try:
            ts_dt = datetime.strptime(ts_clean, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ts_clean = ""

    spec = MANAGED_JAILS_BY_ID.get(jail_id)
    ignoreips, overrides = _parse_managed_config()
    ov = overrides.get(jail_id, {})
    policy = {
        "maxretry": int(ov.get("maxretry", spec["maxretry"])) if spec else None,
        "findtime": int(ov.get("findtime", spec["findtime"])) if spec else None,
        "bantime": int(ov.get("bantime", spec["bantime"])) if spec else None,
        "filter": spec["filter"] if spec else jail_id,
        "backend": spec["backend"] if spec else "unknown",
        "logpath": (resolve_auth_log() if (spec and spec["logpath"] == "AUTH_LOG") else (spec["logpath"] if spec else None)),
    }

    installed = is_fail2ban_installed()
    live = _parse_jail_status(jail_id) if installed else {"active": False, "banned_ips": []}
    active_ban = ip_norm in set(live.get("banned_ips") or [])
    whitelisted = _ip_in_ignoreips(ip_norm, ignoreips)

    db_bans = [r for r in _load_sqlite_ban_history(jail_id, db_path=sqlite_path) if r["ip"] == ip_norm]
    if log_files is None:
        log_files = ["/var/log/fail2ban.log.1", "/var/log/fail2ban.log"]

    try:
        ret_days = max(0, int(retention_days if retention_days is not None else 30))
    except (TypeError, ValueError):
        ret_days = 30
    cutoff_ts = (int(datetime.now().timestamp()) - ret_days * 86400) if ret_days > 0 else 0
    cutoff_str = datetime.fromtimestamp(cutoff_ts).strftime("%Y-%m-%d %H:%M:%S") if cutoff_ts > 0 else ""

    if cutoff_ts and not active_ban:
        db_bans = [r for r in db_bans if int(r.get("timeofban") or 0) >= cutoff_ts]

    f2b_lines = []
    found_count = 0
    ban_count = 0
    ever_banned = bool(active_ban or db_bans)
    first_seen = None
    last_seen = None
    re_ts = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
    for lp in log_files:
        for line in _read_tail_lines(lp):
            if f"[{jail_id}]" not in line or ip_norm not in line:
                continue
            # Ensure exact IP token match (avoid 1.2.3.4 matching 1.2.3.40)
            if not re.search(rf"(?<![0-9a-fA-F:.]){re.escape(ip_norm)}(?![0-9a-fA-F:.])", line):
                continue
            mt = re_ts.match(line)
            if mt:
                ts_val = mt.group(1)
                if cutoff_str and not active_ban and ts_val < cutoff_str:
                    continue
                if not first_seen or ts_val < first_seen:
                    first_seen = ts_val
                if not last_seen or ts_val > last_seen:
                    last_seen = ts_val
            if " Found " in line:
                found_count += 1
            if " Ban " in line or " Restore Ban " in line:
                ban_count += 1
                ever_banned = True
            if " already banned" in line or " Unban " in line:
                ever_banned = True
            f2b_lines.append(line)

    f2b_lines = f2b_lines[-20:]
    status = "banned" if ever_banned else "reported"

    # Fetch correlated service log lines safely (argv only, bounded window)
    service_lines = []
    source_name = "fail2ban"
    if jail_id == "sshd" and ts_dt is not None:
        source_name = "systemd-journal (ssh)"
        since_s = (ts_dt - timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
        until_s = (ts_dt + timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
        jctl = shutil.which("journalctl") or "/usr/bin/journalctl"
        if os.path.isfile(jctl):
            try:
                res = subprocess.run(
                    [jctl, "-u", "ssh", "-u", "sshd", "--since", since_s, "--until", until_s, "--no-pager", "-n", "120"],
                    capture_output=True, text=True, timeout=5,
                )
                if res.returncode == 0 and res.stdout:
                    ip_re = re.compile(rf"(?<![0-9a-fA-F:.]){re.escape(ip_norm)}(?![0-9a-fA-F:.])")
                    service_lines = [ln for ln in res.stdout.splitlines() if ip_re.search(ln)][-15:]
            except (subprocess.TimeoutExpired, OSError):
                pass
    elif jail_id in ("limristem-web", "limristem-web-api"):
        source_name = "limristem-web auth.log"
        ap = auth_log_path or resolve_auth_log()
        ip_re = re.compile(rf"(?<![0-9a-fA-F:.]){re.escape(ip_norm)}(?![0-9a-fA-F:.])")
        service_lines = [ln for ln in _read_tail_lines(ap, max_bytes=1024 * 1024) if ip_re.search(ln)][-15:]
    elif jail_id == "limristem-nginx-probe":
        source_name = "nginx access.log"
        ip_re = re.compile(rf"(?<![0-9a-fA-F:.]){re.escape(ip_norm)}(?![0-9a-fA-F:.])")
        service_lines = [ln for ln in _read_tail_lines(nginx_log_path, max_bytes=2 * 1024 * 1024) if ip_re.search(ln)][-15:]

    now_ts = int(datetime.now().timestamp())
    cfg_bantime = policy["bantime"] or 0
    ban_history = []
    for r in db_bans[:10]:
        bt = _compute_ban_timing(r["timeofban"], r["bantime"], now_ts=now_ts, active_ban=(active_ban and r is db_bans[0]))
        ban_history.append({
            "timeofban": bt["ban_start"],
            "bantime": r["bantime"],
            "bancount": r["bancount"],
            "source": r["source"],
            **bt,
        })

    if ban_history:
        latest_bt = {k: ban_history[0][k] for k in ("ban_start", "ban_duration_s", "ban_duration_label", "ban_expires", "ban_permanent", "ban_expired")}
    elif active_ban or status == "banned":
        start_guess = int(ts_dt.timestamp()) if (ts_dt is not None and ev_kind == "ban") else 0
        latest_bt = _compute_ban_timing(start_guess, cfg_bantime, now_ts=now_ts, active_ban=active_ban)
    else:
        latest_bt = None

    if active_ban:
        outcome_code = "active_ban"
    elif status == "banned":
        outcome_code = "past_ban"
    elif whitelisted:
        outcome_code = "whitelisted"
    else:
        outcome_code = "reported_only"

    return {
        "jail_id": jail_id,
        "jail_label": spec["label"] if spec else jail_id,
        "jail_description": spec["description"] if spec else "",
        "jail_ports": spec["ports"] if spec else "custom",
        "ip": ip_norm,
        "timestamp": ts_clean or "—",
        "event": ev_kind,
        "status": status,
        "active_ban": active_ban,
        "whitelisted": whitelisted,
        "outcome_code": outcome_code,
        "ban_timing": latest_bt,
        "policy": policy,
        "stats": {
            "found_count": found_count,
            "ban_count": max(ban_count, len(db_bans)),
            "first_seen": first_seen or "—",
            "last_seen": last_seen or "—",
        },
        "ban_history": ban_history,
        "f2b_lines": f2b_lines,
        "service_source": source_name,
        "service_lines": service_lines,
    }, None
