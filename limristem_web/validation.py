import ipaddress
import re
import socket
from urllib.parse import urlparse


DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
SYSTEM_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
DB_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
DB_COLLATION_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
DB_HOST_WILDCARD_RE = re.compile(r"^[A-Za-z0-9._:%/\-]{1,255}$")
PHP_SIZE_RE = re.compile(r"^-?\d+[KMGkmg]?$")
PHP_VERSION_RE = re.compile(r"^\d+\.\d+$")
PHP_PM_OPTIONS = {"ondemand", "dynamic", "static"}
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")

# System / service accounts that must never be managed as panel SFTP users.
RESERVED_SYSTEM_USERNAMES = frozenset({
    "root", "bin", "daemon", "sys", "sync", "games", "man", "lp", "mail",
    "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
    "nobody", "systemd-network", "systemd-resolve", "systemd-timesync",
    "messagebus", "sshd", "nginx", "apache", "httpd", "mysql", "mariadb",
    "postgres", "redis", "postfix", "dovecot", "ftp", "sftp", "named",
    "bind", "dhcpd", "polkitd", "uuidd", "tcpdump", "landscape", "ubuntu",
    "debian", "admin", "administrator", "limristem", "limristem-web",
    "limristem_web", "operator", "test", "guest", "user",
})


def is_valid_domain_name(value):
    if not value:
        return False
    value = value.strip().lower()
    if len(value) > 253 or value.startswith(".") or value.endswith("."):
        return False
    labels = value.split(".")
    if len(labels) < 2:
        return False
    return all(DOMAIN_LABEL_RE.match(label) for label in labels)


def normalize_domain_name(value):
    if not value:
        return None
    value = value.strip().lower().rstrip(".")
    return value if is_valid_domain_name(value) else None


def is_valid_hostname(value):
    if not value:
        return False
    value = value.strip().rstrip(".")
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if len(value) > 253:
        return False
    return all(DOMAIN_LABEL_RE.match(label) for label in value.split("."))


def is_valid_origin_host(value):
    if not value:
        return False
    host = value
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return False
        host = value[1:end]
        rest = value[end + 1:]
        if rest and not re.fullmatch(r":\d{1,5}", rest):
            return False
    elif ":" in value:
        host, port = value.rsplit(":", 1)
        if not port.isdigit():
            return False
    return is_valid_hostname(host)


def is_valid_system_username(value):
    if not value:
        return False
    value = value.strip()
    if not SYSTEM_USERNAME_RE.fullmatch(value):
        return False
    if value in RESERVED_SYSTEM_USERNAMES:
        return False
    if value.startswith("systemd-") or value.endswith("-system"):
        return False
    return True


def is_valid_db_identifier(value):
    return bool(value and DB_IDENTIFIER_RE.fullmatch(value.strip()))


def is_valid_db_collation(value):
    return bool(value and DB_COLLATION_RE.fullmatch(value.strip()))


def is_valid_db_host(value):
    if not value:
        return False
    value = value.strip()
    if value in {"localhost", "%"}:
        return True
    if len(value) > 255 or not DB_HOST_WILDCARD_RE.fullmatch(value):
        return False
    if "/" in value:
        parts = value.split("/", 1)
        try:
            ipaddress.ip_address(parts[0])
            ipaddress.ip_address(parts[1])
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if value.startswith(".") or value.endswith(".") or ".." in value:
        return False
    labels = value.split(".")
    for label in labels:
        if label == "%":
            continue
        if not label or not re.fullmatch(r"[A-Za-z0-9%](?:[A-Za-z0-9%-]{0,61}[A-Za-z0-9%])?", label):
            return False
    return True


def is_valid_php_version(value):
    return bool(value and PHP_VERSION_RE.fullmatch(str(value).strip()))


def is_valid_email(value):
    if not value:
        return False
    value = value.strip()
    if len(value) > 254:
        return False
    return bool(EMAIL_RE.fullmatch(value))


def is_strong_password(value, min_length=10):
    """Require length + at least one letter and one digit for panel/system passwords."""
    if not value or len(value) < min_length:
        return False
    if len(value) > 128:
        return False
    has_letter = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    # Reject passwords made only of whitespace-adjacent control chars
    if not value.isprintable() or value != value.strip():
        return False
    return has_letter and has_digit


def _is_blocked_ip(ip):
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:10.0.0.1)
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def is_safe_public_host(host):
    """Strict public-only host check: validates hostname/IP, resolves DNS, and rejects any non-public IP."""
    if not is_valid_hostname(host):
        return False
    host = host.strip().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        return not _is_blocked_ip(ip)
    except ValueError:
        pass
    return not _hostname_resolves_to_blocked(host)


def _hostname_resolves_to_blocked(host):
    """Resolve host and reject if any address is non-public (SSRF protection)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        # Unresolvable hosts are not safe for outbound server-side requests.
        return True
    if not infos:
        return True
    for info in infos:
        addr = info[4][0]
        try:
            if _is_blocked_ip(ipaddress.ip_address(addr)):
                return True
        except ValueError:
            return True
    return False


def is_safe_external_url(value, allow_relative=False, block_internal=False):
    if not value:
        return False
    value = value.strip()
    if allow_relative and value.startswith("/") and not value.startswith("//"):
        # Relative path only — reject protocol-relative and backslash tricks.
        if "\\" in value or "://" in value:
            return False
        return True
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    # Reject credentials in URL (user:pass@host)
    if parsed.username or parsed.password:
        return False
    host = parsed.hostname
    if not host:
        return False
    if block_internal:
        try:
            ip = ipaddress.ip_address(host)
            if _is_blocked_ip(ip):
                return False
        except ValueError:
            # Hostname: resolve to detect DNS rebinding / internal targets
            if _hostname_resolves_to_blocked(host):
                return False
    return True


def is_valid_php_size(value):
    return bool(value and PHP_SIZE_RE.fullmatch(str(value).strip()))


def is_valid_php_pm(value):
    return value in PHP_PM_OPTIONS


# ---- Firewall validation ----
PORT_SINGLE_RE = re.compile(r"^([1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])$")
PORT_RANGE_RE = re.compile(
    r"^([1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])"
    r":([1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])$"
)
FW_ACTIONS = frozenset({"allow", "deny", "reject", "limit"})
FW_PROTOCOLS = frozenset({"tcp", "udp", "any"})
FW_DIRECTIONS = frozenset({"in", "out"})
FW_IP_FAMILIES = frozenset({"ipv4", "ipv6"})
FW_POLICIES = frozenset({"allow", "deny", "reject"})
FW_LOGGING_LEVELS = frozenset({"off", "low", "medium", "high", "full"})


def is_valid_port_spec(value, allow_empty=True):
    """Validate a port, port range (a:b), or empty (any)."""
    if value is None or str(value).strip() == "":
        return allow_empty
    value = str(value).strip()
    if PORT_SINGLE_RE.fullmatch(value):
        return True
    m = PORT_RANGE_RE.fullmatch(value)
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    return 1 <= a <= b <= 65535


def is_valid_ip_or_cidr(value, allow_any=True):
    """Validate IPv4/IPv6 address or CIDR, or 'any'."""
    if not value:
        return False
    value = value.strip()
    if allow_any and value.lower() == "any":
        return True
    try:
        # ip_network handles both host addresses (/32 or /128 implicit) and CIDR
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_ip_or_cidr(value):
    if not value:
        return None
    value = value.strip()
    if value.lower() == "any":
        return "any"
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return str(net)
        addr = ipaddress.ip_address(value)
        return str(addr)
    except ValueError:
        return None


def is_valid_fw_action(value):
    return (value or "").strip().lower() in FW_ACTIONS


def is_valid_fw_protocol(value):
    return (value or "").strip().lower() in FW_PROTOCOLS


def is_valid_fw_direction(value):
    return (value or "").strip().lower() in FW_DIRECTIONS


def is_valid_fw_ip_family(value):
    return (value or "").strip().lower() in FW_IP_FAMILIES


def is_valid_fw_policy(value):
    return (value or "").strip().lower() in FW_POLICIES


def is_valid_fw_logging(value):
    return (value or "").strip().lower() in FW_LOGGING_LEVELS


def describe_ip_or_cidr_error(value):
    """Return a specific, user-friendly error message for an invalid IPv4/IPv6/CIDR string."""
    s = (value or "").strip()
    if not s:
        return "Enter an IPv4/IPv6 address, CIDR range, or 'any'."
    if "," in s or any(ch.isspace() for ch in s):
        return "Enter a single IP address or CIDR (or 'any'), without spaces or commas."
    if "[" in s or "]" in s:
        return "Remove brackets — enter only the IPv6 address or CIDR (e.g. 2001:db8::/32)."
    if s.count("/") > 1:
        return "Too many '/' characters — use a single CIDR prefix (e.g. 203.0.113.0/24)."
    if "/" in s:
        host, prefix = s.split("/", 1)
        if not host:
            return "Missing IP address before '/<mask>'."
        if not prefix.isdigit():
            return "CIDR mask after '/' must be a number (IPv4: 0-32, IPv6: 0-128)."
        p_int = int(prefix)
        if ":" in host:
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                return "Invalid IPv6 address before '/' (e.g. 2001:db8::/32)."
            if not (0 <= p_int <= 128):
                return f"Invalid IPv6 mask '/{p_int}' — must be between /0 and /128."
        else:
            try:
                ipaddress.IPv4Address(host)
            except ValueError:
                return "Invalid IPv4 address before '/' (e.g. 203.0.113.0/24)."
            if not (0 <= p_int <= 32):
                return f"Invalid IPv4 mask '/{p_int}' — must be between /0 and /32."
    if s.count(":") == 1 and "." in s:
        return "Remove ':port' from the IP field — enter the port in the Port field."
    if ":" in s:
        if s.count("::") > 1:
            return "IPv6 addresses can contain '::' only once."
        return "Invalid IPv6 address (expected 8 hex groups, e.g. 2001:db8::1 or 2001:db8::/32)."
    if "." in s:
        parts = s.split(".")
        if len(parts) != 4:
            return "IPv4 requires exactly 4 octets (e.g. 203.0.113.10)."
        for part in parts:
            if not part.isdigit():
                return "IPv4 octets must be numbers from 0 to 255."
            if len(part) > 1 and part.startswith("0"):
                return f"Remove leading zeros from IPv4 octet '{part}'."
            if int(part) > 255:
                return f"IPv4 octet '{part}' exceeds 255."
    return "Invalid IPv4/IPv6 address or CIDR (use 'any', 203.0.113.10, 203.0.113.0/24, or 2001:db8::/32)."


def is_safe_cert_path(path, allowed_roots):
    """Ensure a certificate path is a real file under one of the allowed roots."""
    if not path or not isinstance(path, str):
        return False
    try:
        real = os_path_realpath(path)
    except (OSError, ValueError):
        return False
    if not os_path_isfile(real):
        return False
    for root in allowed_roots:
        try:
            root_real = os_path_realpath(root)
        except (OSError, ValueError):
            continue
        if real == root_real or real.startswith(root_real.rstrip("/") + "/"):
            return True
    return False


_BLOCKED_BACKUP_SOURCE_ROOTS = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/sbin",
    "/usr/sbin",
    "/opt/limristem-web/instance",
)

_BLOCKED_BACKUP_DEST_ROOTS = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/opt/limristem-web",
)

_ALLOWED_SFTP_KEY_ROOTS = (
    "/root/.ssh",
    "/opt/limristem-web/instance",
)

_IMAGE_MAGIC_SIGNATURES = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"),
    "ico": (b"\x00\x00\x01\x00", b"\x00\x00\x02\x00"),
}

_TOTP_BASE32_RE = re.compile(r"^[A-Z2-7]{16,64}=*$")


def _path_within_any(real_path, roots):
    for root in roots:
        r = os_path_realpath(root).rstrip("/")
        if real_path == r or real_path.startswith(r + "/"):
            return True
    return False


def is_safe_backup_source_path(path):
    """Ensure backup source is an existing absolute path outside sensitive system/credential trees."""
    import os
    if not path or not isinstance(path, str) or not os.path.isabs(path):
        return False
    if any(ord(ch) < 32 for ch in path):
        return False
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return False
    if real == "/" or not os.path.exists(real):
        return False
    if _path_within_any(real, _BLOCKED_BACKUP_SOURCE_ROOTS):
        return False
    return True


def is_safe_backup_local_dest(path):
    """Ensure local backup destination is an absolute path outside system/panel executable trees."""
    import os
    if not path or not isinstance(path, str) or not os.path.isabs(path):
        return False
    if any(ord(ch) < 32 for ch in path):
        return False
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return False
    if real == "/":
        return False
    if _path_within_any(real, _BLOCKED_BACKUP_DEST_ROOTS):
        return False
    return True


def is_safe_sftp_key_path(path):
    """Allow SSH private keys only inside controlled key directories."""
    if not path:
        return True
    if not isinstance(path, str) or any(ord(ch) < 32 for ch in path):
        return False
    return is_safe_cert_path(path, _ALLOWED_SFTP_KEY_ROOTS)


def is_safe_remote_host(host):
    """Validate an outbound host (SFTP/etc.) and block loopback/link-local/metadata SSRF targets."""
    if not is_valid_hostname(host):
        return False
    host = host.strip().rstrip(".")
    def _is_remote_blocked(ip_obj):
        if getattr(ip_obj, "ipv4_mapped", None) is not None:
            ip_obj = ip_obj.ipv4_mapped
        return bool(ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast)
    try:
        ip = ipaddress.ip_address(host)
        if _is_remote_blocked(ip):
            return False
        return True
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
            if _is_remote_blocked(ip):
                return False
        except ValueError:
            return False
    return True


def is_safe_nginx_raw_config(content):
    """Reject dangerous directives (arbitrary file include/alias/root to sensitive paths, embedded script modules)."""
    if not content or not isinstance(content, str):
        return False, "Configuration content is empty"
    if "\x00" in content:
        return False, "Configuration contains null bytes"
    forbidden_modules = re.compile(
        r"(?i)(?:^|[\n;{])\s*(?:access_by_lua|content_by_lua|init_by_lua|header_filter_by_lua|body_filter_by_lua|lua_code_cache|perl_set|perl_modules|load_module)\w*\b"
    )
    if forbidden_modules.search(content):
        return False, "Disallowed Nginx scripting/module directive"
    sensitive_prefixes = (
        "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/sudoers",
        "/root", "/proc", "/sys", "/opt/limristem-web/instance",
    )
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*(?:root|alias|client_body_temp_path|fastcgi_temp_path|proxy_temp_path|scgi_temp_path|uwsgi_temp_path)\s+([^;\s}]+)", content):
        target = m.group(1).strip("'\"")
        if ".." in target or any(target == p or target.startswith(p + "/") for p in sensitive_prefixes):
            return False, f"Disallowed path directive target: {target}"
    allowed_include_prefixes = (
        "snippets/",
        "/etc/nginx/snippets/",
        "fastcgi_params",
        "/etc/nginx/fastcgi_params",
        "mime.types",
        "/etc/nginx/mime.types",
        "/opt/limristem-web/instance/panel_proxy_location.conf",
    )
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*include\s+([^;\s}]+)\s*;", content):
        inc = m.group(1).strip("'\"")
        if ".." in inc or not any(inc == p or inc.startswith(p) for p in allowed_include_prefixes):
            return False, f"Disallowed include directive target: {inc}"
    return True, None


def is_valid_image_bytes(ext, data):
    """Verify uploaded image file header magic bytes match the claimed extension."""
    if not ext or not data or not isinstance(data, (bytes, bytearray)):
        return False
    ext = ext.lower().lstrip(".")
    if ext == "webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    sigs = _IMAGE_MAGIC_SIGNATURES.get(ext)
    if not sigs:
        return False
    return any(data.startswith(sig) for sig in sigs)


def is_valid_pem_certificate(content):
    if not content or not isinstance(content, str):
        return False
    stripped = content.strip()
    return "-----BEGIN CERTIFICATE-----" in stripped and "-----END CERTIFICATE-----" in stripped


def is_valid_pem_private_key(content):
    if not content or not isinstance(content, str):
        return False
    stripped = content.strip()
    return (
        re.search(r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----", stripped) is not None
        and re.search(r"-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----", stripped) is not None
    )


def is_valid_totp_secret(secret):
    if not secret or not isinstance(secret, str):
        return False
    return bool(_TOTP_BASE32_RE.fullmatch(secret.strip().upper()))


def normalize_update_channel(channel):
    return "nightly" if (channel or "").strip().lower() == "nightly" else "stable"


def is_valid_subpath(subpath):
    """Validate an optional URL/directory subpath inside a host public root (e.g. '/' or '/blog')."""
    if subpath is None:
        return True
    s = str(subpath).strip()
    if s in ("", "/"):
        return True
    if not s.startswith("/"):
        s = "/" + s
    s = s.rstrip("/")
    if ".." in s.split("/") or "\x00" in s or "\\" in s:
        return False
    return bool(re.fullmatch(r"/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+){0,4}", s))


def is_safe_tenant_nginx_config(content, username, domain, min_limit_rate_kbps=0, max_conn_limit=0):
    """
    Ultra-strict Nginx config validator for non-staff tenants (users & resellers)
    when can_edit_nginx is enabled. Prevents cross-tenant file reads, PHP-FPM sandbox escapes
    (PHP_ADMIN_VALUE / PHP_VALUE), socket hijacking, domain hijacking, arbitrary includes,
    SSL key reads, quota bypasses (limit_rate / limit_conn), and SSRF to local/private services.
    """
    ok, err = is_safe_nginx_raw_config(content)
    if not ok:
        return False, err
    if len(content.encode("utf-8", errors="ignore")) > 65536:
        return False, "Configuration exceeds 64 KiB maximum size"

    # Check balanced braces (ignoring comment lines)
    stripped_lines = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0]
        stripped_lines.append(line)
    clean = "\n".join(stripped_lines)

    depth = 0
    for ch in clean:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False, "Unbalanced braces in Nginx configuration"
    if depth != 0:
        return False, "Unclosed block brace in Nginx configuration"

    # Block global/process/scripting/SSL/temp-path/SSI/DAV/internal-subrequest directives for tenants
    tenant_forbidden = re.compile(
        r"(?i)(?:^|[\n;{])\s*("
        r"load_module|user|pid|daemon|master_process|worker_\w+|env|events|http|mail|stream|upstream|"
        r"ssl_certificate|ssl_certificate_key|ssl_client_certificate|ssl_trusted_certificate|ssl_dhparam|ssl_password_file|"
        r"limit_req_zone|limit_conn_zone|proxy_cache_path|fastcgi_cache_path|"
        r"client_body_temp_path|fastcgi_temp_path|proxy_temp_path|scgi_temp_path|uwsgi_temp_path|client_body_in_file_only|"
        r"ssi|ssi_types|dav_methods|dav_access|create_full_put_path|stub_status|auth_request|mirror|resolver|"
        r"geo|map|split_clients|set_real_ip_from|real_ip_header|open_file_cache|xslt_stylesheet|image_filter|"
        r"js_\w+|perl_\w+|lua_\w+|\w+_by_lua\w*|njs_\w+"
        r")\b"
    )
    m_forb = tenant_forbidden.search(clean)
    if m_forb:
        return False, f"Directive '{m_forb.group(1)}' is not permitted for user/reseller edits"

    # Block PHP-FPM sandbox override via fastcgi_param PHP_ADMIN_VALUE / PHP_VALUE / arbitrary SCRIPT_FILENAME
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*fastcgi_param\s+([^\s;{}]+)\s+([^;{}]+);", clean):
        p_name = m.group(1).strip("'\"").upper()
        p_val = m.group(2).strip().strip("'\"")
        if p_name in ("PHP_ADMIN_VALUE", "PHP_VALUE", "AUTO_PREPEND_FILE", "AUTO_APPEND_FILE", "OPEN_BASEDIR"):
            return False, f"fastcgi_param '{p_name}' is strictly forbidden (PHP sandbox protection)"
        if p_name == "SCRIPT_FILENAME":
            if not (p_val.startswith("$document_root") or p_val.startswith("$realpath_root")):
                return False, "fastcgi_param SCRIPT_FILENAME must stay relative to $document_root or $realpath_root"

    # Strict include allowlist
    allowed_tenant_includes = {
        "snippets/fastcgi-php.conf",
        "/etc/nginx/snippets/fastcgi-php.conf",
        "fastcgi_params",
        "/etc/nginx/fastcgi_params",
        "mime.types",
        "/etc/nginx/mime.types",
    }
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*include\s+([^;{}]+);", clean):
        inc = m.group(1).strip().strip("'\"")
        if inc not in allowed_tenant_includes:
            return False, f"Disallowed include target for tenant: {inc}"

    # Root / alias / auth_basic_user_file MUST stay strictly inside /home/<username>/www/<domain>
    allowed_root = f"/home/{username}/www/{domain}"
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*(root|alias|auth_basic_user_file)\s+([^;{}]+);", clean):
        directive, target = m.group(1), m.group(2).strip().strip("'\"")
        if any(c.isspace() for c in target) or ".." in target or "$" in target or not (
            target == allowed_root or target.startswith(allowed_root + "/")
        ):
            return False, f"Directive '{directive}' must stay inside {allowed_root}"

    # access_log / error_log restricted to off or host's own log paths
    allowed_log_prefix = f"/var/log/nginx/{domain}."
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*(access_log|error_log)\s+([^;\s}]+)", clean):
        directive, target = m.group(1), m.group(2).strip("'\"")
        if target.lower() == "off":
            continue
        if ".." in target or "$" in target or not (
            target.startswith(allowed_log_prefix) or target.startswith(allowed_root + "/")
        ):
            return False, f"Directive '{directive}' path not permitted: {target}"

    # fastcgi_pass MUST only point to this host's own PHP-FPM socket (matches /run/php/phpX.Y-<domain>.sock)
    allowed_sock_re = re.compile(
        rf"^unix:/(?:var/)?run/php/php\d+\.\d+(?:-fpm)?-{re.escape(domain)}\.sock$"
    )
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*fastcgi_pass\s+([^;{}]+);", clean):
        target = m.group(1).strip().strip("'\"")
        if not allowed_sock_re.fullmatch(target):
            return False, f"fastcgi_pass may only target this host's PHP-FPM socket (got: {target})"

    # Block proxy_pass / uwsgi_pass / scgi_pass / grpc_pass / memcached_pass to ANY non-public host/IP (SSRF)
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*(proxy_pass|uwsgi_pass|scgi_pass|grpc_pass|memcached_pass)\s+([^;{}]+);", clean):
        directive, target = m.group(1), m.group(2).strip().strip("'\"")
        low = target.lower()
        if low.startswith("unix:") or "$" in target:
            return False, f"Directive '{directive}' cannot target unix sockets or dynamic variables"
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = (parsed.hostname or "").strip().lower()
        if not host or not is_safe_public_host(host):
            return False, f"Directive '{directive}' cannot target loopback, private, or internal host: {host or target}"

    # listen MUST NOT set default_server or non-web ports
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*listen\s+([^;{}]+);", clean):
        args = m.group(1).strip()
        if re.search(r"\bdefault_server\b", args, re.I):
            return False, "Tenants cannot declare 'default_server' on listen directives"
        first = args.split()[0]
        if first not in ("80", "443", "[::]:80", "[::]:443"):
            return False, f"Tenants may only listen on ports 80 or 443 (got: {first})"

    # server_name MUST only reference this host's domain or its subdomains
    dom_l = domain.lower()
    for m in re.finditer(r"(?i)(?:^|[\n;{])\s*server_name\s+([^;{}]+);", clean):
        tokens = [t.strip("'\"").lower() for t in m.group(1).split() if t.strip()]
        if not tokens:
            return False, "Empty server_name directive"
        for tok in tokens:
            if tok == "_" or tok.startswith("~") or "*" in tok:
                return False, f"Wildcard/regex/catch-all server_name not permitted: {tok}"
            if tok != dom_l and not tok.endswith("." + dom_l):
                return False, f"server_name '{tok}' does not belong to domain '{domain}'"

    # Prevent tenants from stripping or raising enforced uplink (limit_rate) / connection (limit_conn) quotas
    try:
        req_rate = int(min_limit_rate_kbps or 0)
    except (TypeError, ValueError):
        req_rate = 0
    if req_rate > 0:
        rates = re.findall(r"(?i)(?:^|[\n;{])\s*limit_rate\s+(\d+)\s*([kKmM]?)\s*;", clean)
        if not rates:
            return False, f"Config must preserve 'limit_rate <= {req_rate}k;' for this host's uplink limit"
        for num_s, unit in rates:
            num = int(num_s)
            u = unit.lower()
            kbps = num * 1024 if u == "m" else (num if u == "k" else (num / 1024.0))
            if num == 0 or kbps > req_rate:
                return False, f"limit_rate ({num_s}{unit}) exceeds or disables this host's uplink limit ({req_rate}k)"

    try:
        req_conn = int(max_conn_limit or 0)
    except (TypeError, ValueError):
        req_conn = 0
    if req_conn > 0:
        conns = re.findall(r"(?i)(?:^|[\n;{])\s*limit_conn\s+addr\s+(\d+)\s*;", clean)
        if not conns:
            return False, f"Config must preserve 'limit_conn addr <= {req_conn};' for this host's connection limit"
        for num_s in conns:
            num = int(num_s)
            if num <= 0 or num > req_conn:
                return False, f"limit_conn ({num}) exceeds this host's connection limit ({req_conn})"

    return True, None


# Lazy os imports kept local to avoid circular issues and keep module light at top
def os_path_realpath(path):
    import os
    return os.path.realpath(path)


def os_path_isfile(path):
    import os
    return os.path.isfile(path)
