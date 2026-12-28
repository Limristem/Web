import os
import re
import sys
import json
import click
import secrets
import ipaddress
import uuid
from datetime import datetime, timedelta
from flask import Flask, current_app, render_template, request, redirect, url_for, flash, session, send_from_directory, jsonify, g, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from apscheduler.schedulers.background import BackgroundScheduler
from flask_wtf.csrf import CSRFProtect, CSRFError, generate_csrf
from sqlalchemy.exc import IntegrityError

try:
    from .database import db
    from .models import (
        Admin, Settings, Host, SystemUser, BackupJob, LoginAttempt, BannedIP, ManagedBanOverride,
        Alert, CertificateAuthority, AuditLog, TenantDatabase, TenantDatabaseUser, InstalledApp, HostingPackage,
    )
    from . import monitor, php_manager, user_host_manager, backup_manager, ssl_manager, mysql_manager, task_manager, update_manager
    from . import audit, rate_limit, fail2ban_helper, api_auth, firewall_manager, resource_manager, app_installer, migrations
    from .firewall_routes import register_firewall
    from .rbac import (
        ROLE_SUPERADMIN,
        ROLE_OPERATOR,
        ROLE_READONLY,
        ROLE_ALPHA_RESELLER,
        ROLE_MASTER_RESELLER,
        ROLE_RESELLER,
        ROLE_USER,
        STAFF_ROLES,
        TENANT_ROLES,
        TENANT_ROLE_LABELS,
        is_tenant_role,
        normalize_role,
        normalize_tenant_role,
        role_label,
        user_has_permission,
        permission_for_endpoint,
        role_has_permission,
    )
    from .validation import (
        is_safe_external_url,
        is_valid_db_identifier,
        is_valid_domain_name,
        is_valid_hostname,
        is_valid_origin_host,
        is_valid_system_username,
        is_valid_php_pm,
        is_valid_php_size,
        is_valid_php_version,
        is_valid_email,
        is_strong_password,
        is_safe_cert_path,
        is_safe_backup_source_path,
        is_safe_backup_local_dest,
        is_safe_sftp_key_path,
        is_safe_remote_host,
        is_safe_tenant_nginx_config,
        is_valid_subpath,
        is_valid_image_bytes,
        is_valid_pem_certificate,
        is_valid_pem_private_key,
        is_valid_totp_secret,
        normalize_update_channel,
    )
    from .version import VERSION, RELEASE_DATE
except ImportError:
    from database import db
    from models import (
        Admin, Settings, Host, SystemUser, BackupJob, LoginAttempt, BannedIP, ManagedBanOverride,
        Alert, CertificateAuthority, AuditLog, TenantDatabase, TenantDatabaseUser, InstalledApp, HostingPackage,
    )
    import monitor
    import php_manager
    import user_host_manager
    import backup_manager
    import ssl_manager
    import mysql_manager
    import task_manager
    import update_manager
    import audit
    import rate_limit
    import fail2ban_helper
    import api_auth
    import firewall_manager
    import resource_manager
    import app_installer
    import migrations
    from firewall_routes import register_firewall
    from rbac import (
        ROLE_SUPERADMIN,
        ROLE_OPERATOR,
        ROLE_READONLY,
        ROLE_ALPHA_RESELLER,
        ROLE_MASTER_RESELLER,
        ROLE_RESELLER,
        ROLE_USER,
        STAFF_ROLES,
        TENANT_ROLES,
        TENANT_ROLE_LABELS,
        is_tenant_role,
        normalize_role,
        normalize_tenant_role,
        role_label,
        user_has_permission,
        permission_for_endpoint,
        role_has_permission,
    )
    from validation import (
        is_safe_external_url,
        is_valid_db_identifier,
        is_valid_domain_name,
        is_valid_hostname,
        is_valid_origin_host,
        is_valid_system_username,
        is_valid_php_pm,
        is_valid_php_size,
        is_valid_php_version,
        is_valid_email,
        is_strong_password,
        is_safe_cert_path,
        is_safe_backup_source_path,
        is_safe_backup_local_dest,
        is_safe_sftp_key_path,
        is_safe_remote_host,
        is_safe_tenant_nginx_config,
        is_valid_subpath,
        is_valid_image_bytes,
        is_valid_pem_certificate,
        is_valid_pem_private_key,
        is_valid_totp_secret,
        normalize_update_channel,
    )
    from version import VERSION, RELEASE_DATE

PUBLIC_ENDPOINTS = frozenset({
    'login', 'logout', 'static', 'uploaded_file', None,
})


def _is_valid_admin_username(value):
    import re
    return bool(re.fullmatch(r'[A-Za-z0-9._-]{3,32}', value or ''))

# Limristem Web
# Un software di Limristem distribuito in licenza CC BY-NC 4.0

scheduler_instance = None
INSTALL_DIR = '/opt/limristem-web'
ALLOWED_LOG_DIRS = ('/var/log/nginx', '/var/log')
# SVG intentionally excluded: can embed active script content (stored XSS).
ALLOWED_UPLOAD_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico'}
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_MINUTES = 5
BAN_DURATION_MINUTES = 30
SESSION_LIFETIME_HOURS = 8
PENDING_2FA_MINUTES = 5


def _config_path(instance_path):
    return os.path.join(instance_path, 'config.json')


def _load_or_create_secret(instance_path):
    config_path = _config_path(instance_path)
    secret_key = None
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                conf = json.load(f)
            candidate = conf.get('SECRET_KEY')
            if candidate and candidate != 'dev':
                return candidate
        except Exception:
            pass

    secret_key = secrets.token_hex(32)
    os.makedirs(instance_path, exist_ok=True)
    with open(config_path, 'w') as f:
        json.dump({'SECRET_KEY': secret_key}, f)
    try:
        os.chmod(config_path, 0o600)
    except OSError:
        pass
    return secret_key


def _parse_non_negative_int(value, default=0, minimum=0, maximum=None):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if parsed < minimum:
        return default
    if maximum is not None and parsed > maximum:
        return default
    return parsed


def _allowed_upload(filename):
    if not filename or '.' not in filename:
        return False
    ext = filename.rsplit('.', 1)[1].lower()
    return ext in ALLOWED_UPLOAD_EXTENSIONS


def _save_uploaded_asset(file_storage, upload_folder, prefix, max_size_kb=None):
    filename = secure_filename(file_storage.filename or '')
    if not _allowed_upload(filename):
        raise ValueError('Unsupported file type')
    ext = filename.rsplit('.', 1)[1].lower()
    raw_bytes = file_storage.read()
    file_storage.seek(0)
    if not raw_bytes:
        raise ValueError('Uploaded file is empty')
    if max_size_kb is not None and len(raw_bytes) > max_size_kb * 1024:
        raise ValueError(f'The file must be at most {max_size_kb}KB')
    if not is_valid_image_bytes(ext, raw_bytes):
        raise ValueError('File content does not match a valid image signature')
            
    safe_name = f"{prefix}_{int(datetime.now().timestamp())}_{filename}"
    path = os.path.join(upload_folder, safe_name)
    with open(path, 'wb') as out:
        out.write(raw_bytes)
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass
    return safe_name


def _resolve_install_dir(app):
    """Return the actual panel install directory (works both flat under /opt/limristem-web and in package dev tree)."""
    if os.path.isdir(os.path.join(app.root_path, 'instance')):
        return app.root_path
    parent = os.path.dirname(app.root_path)
    if os.path.isdir(os.path.join(parent, 'instance')):
        return parent
    return INSTALL_DIR


def _verify_pem_keypair(cert_pem, key_pem):
    """Validate PEM cert/key syntax and verify public keys match via openssl before touching live panel TLS."""
    if not is_valid_pem_certificate(cert_pem):
        return False, "Invalid PEM certificate format"
    if not is_valid_pem_private_key(key_pem):
        return False, "Invalid PEM private key format"
    import subprocess
    import tempfile
    c_fd, c_path = tempfile.mkstemp(prefix="panel_cert_", suffix=".crt")
    k_fd, k_path = tempfile.mkstemp(prefix="panel_key_", suffix=".key")
    try:
        with os.fdopen(c_fd, "w") as cf:
            cf.write(cert_pem)
        with os.fdopen(k_fd, "w") as kf:
            kf.write(key_pem)
        os.chmod(k_path, 0o600)
        res_c = subprocess.run(["openssl", "x509", "-in", c_path, "-pubkey", "-noout"], capture_output=True, text=True, timeout=10)
        if res_c.returncode != 0 or not res_c.stdout.strip():
            return False, "Certificate failed OpenSSL validation"
        res_k = subprocess.run(["openssl", "pkey", "-in", k_path, "-pubout"], capture_output=True, text=True, timeout=10)
        if res_k.returncode != 0 or not res_k.stdout.strip():
            return False, "Private key failed OpenSSL validation"
        if res_c.stdout.strip() != res_k.stdout.strip():
            return False, "Certificate and private key do not match"
        return True, None
    except Exception as exc:
        return False, f"TLS validation error: {exc}"
    finally:
        for p in (c_path, k_path):
            try:
                os.unlink(p)
            except OSError:
                pass


def _is_allowed_log_path(app, path):
    if not os.path.isabs(path):
        safe_name = secure_filename(path)
        if not safe_name:
            return None
        return os.path.join(app.instance_path, 'logs', safe_name)

    real_path = os.path.realpath(os.path.normpath(path))
    if real_path.startswith(os.path.realpath(os.path.join(app.instance_path, 'logs')) + os.sep):
        return real_path

    allowed = set()
    for host in Host.query.all():
        allowed.add(os.path.realpath(f"/var/log/nginx/{host.domain}.access.log"))
        allowed.add(os.path.realpath(f"/var/log/nginx/{host.domain}.error.log"))

    for ver in php_manager.get_installed_php_versions():
        for candidate in (
            f"/var/log/php{ver}-fpm.log",
            f"/var/log/php{ver}-fpm/error.log",
        ):
            allowed.add(os.path.realpath(candidate))
            
        for host in Host.query.filter_by(php_version=ver).all():
            for candidate in (
                f"/var/log/php{ver}-fpm/{host.domain}.error.log",
                f"/var/log/php{ver}-fpm/{host.domain}-error.log",
            ):
                allowed.add(os.path.realpath(candidate))

    return real_path if real_path in allowed else None


def _trusted_origins_for_request():
    if not request.host or not is_valid_origin_host(request.host):
        return []
    origin = request.host_url.rstrip('/')
    return [origin]


def _get_mysql_backup_config(root_path=None):
    """Load MySQL connection config from the stored config file."""
    paths = []
    if root_path:
        paths.append(os.path.join(root_path, 'instance/mysql_config.json'))
    paths.append('/opt/limristem-web/instance/mysql_config.json')
    for path in paths:
        if os.path.exists(path):
            with open(path) as f:
                return json.load(f)
    return {}


def _validate_mysql_backup_settings(mysql_enabled, mysql_db_mode, mysql_db_name, mysql_db_list):
    """Validate MySQL backup form fields. Returns an error message string or None."""
    if not mysql_enabled:
        return None
    if mysql_db_mode not in ('all', 'single', 'list'):
        return "Invalid MySQL db mode: must be 'all', 'single', or 'list'"
    if mysql_db_mode == 'single' and not mysql_db_name:
        return "MySQL db mode 'single' requires a database name"
    if mysql_db_mode == 'single' and not is_valid_db_identifier(mysql_db_name.strip()):
        return "Invalid MySQL database name"
    if mysql_db_mode == 'list' and not mysql_db_list:
        return "MySQL db mode 'list' requires at least one database name"
    if mysql_db_mode == 'list':
        invalid = [db for db in (name.strip() for name in mysql_db_list.split(',')) if db and not is_valid_db_identifier(db)]
        if invalid:
            return f"Invalid MySQL database name(s): {', '.join(invalid)}"
    return None


def _record_login_failure(ip, username, settings, user=None, reason='password'):
    """Record a failed login (password or TOTP) and ban IP after too many failures."""
    username = (username or '')[:80]
    db.session.add(LoginAttempt(ip_address=ip, username=username, success=False))
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()

    fail2ban_helper.write_auth_event('AUTH_FAIL', ip, username=username, extra=f'reason={reason}')
    audit.log_action(
        'auth.login_failed',
        resource_type='admin',
        resource_id=username,
        details={'reason': reason, 'ip': ip},
        actor=None,
        ip_address=ip,
    )

    try:
        monitor.send_alert(
            settings,
            "Security Alert: Failed Login",
            f"A failed login attempt for user '{username}' was detected from IP: {ip}",
            target_email=user.email if user and user.notify_on_failed_login else None,
        )
    except Exception:
        pass

    recent_failures = LoginAttempt.query.filter(
        LoginAttempt.ip_address == ip,
        LoginAttempt.success == False,  # noqa: E712
        LoginAttempt.timestamp > datetime.now() - timedelta(minutes=LOGIN_WINDOW_MINUTES),
    ).count()
    remaining = max(0, LOGIN_MAX_FAILURES - recent_failures)

    if recent_failures >= LOGIN_MAX_FAILURES:
        banned_until = datetime.now() + timedelta(minutes=BAN_DURATION_MINUTES)
        ban_reason = f'Excessive failed login attempts ({LOGIN_MAX_FAILURES} failures in {LOGIN_WINDOW_MINUTES}m)'
        existing = BannedIP.query.filter_by(ip_address=ip).first()
        if existing:
            existing.banned_until = banned_until
            existing.reason = ban_reason
        else:
            db.session.add(BannedIP(ip_address=ip, banned_until=banned_until, reason=ban_reason))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            existing = BannedIP.query.filter_by(ip_address=ip).first()
            if existing:
                existing.banned_until = banned_until
                existing.reason = ban_reason
                db.session.commit()
        fail2ban_helper.write_auth_event('AUTH_BAN', ip, username=username, extra='panel_ban=1')
        audit.log_action(
            'auth.ip_banned',
            resource_type='ip',
            resource_id=ip,
            details={'minutes': BAN_DURATION_MINUTES, 'username': username},
            ip_address=ip,
        )
        if settings and settings.alert_email:
            monitor.send_alert(
                settings,
                "IP BANNED",
                f"IP {ip} has been banned for {BAN_DURATION_MINUTES} minutes due to excessive failed logins.",
            )
        return remaining, True
    return remaining, False


def _complete_login(user, ip, settings, account_type='admin'):
    """Finalize an authenticated session for either a staff Admin or a tenant SystemUser."""
    is_tenant = (account_type == 'tenant')
    role = normalize_tenant_role(getattr(user, 'panel_role', ROLE_USER)) if is_tenant else normalize_role(getattr(user, 'role', None))

    session.clear()
    session.permanent = True
    session['user_id'] = user.id
    session['account_type'] = 'tenant' if is_tenant else 'admin'
    session['user_role'] = role
    session.pop('pending_2fa_user_id', None)
    session.pop('pending_2fa_account_type', None)
    session.pop('pending_2fa_until', None)

    db.session.add(LoginAttempt(ip_address=ip, username=user.username, success=True))
    try:
        user.last_login_at = datetime.now()
    except Exception:
        pass
    db.session.commit()

    fail2ban_helper.write_auth_event('AUTH_OK', ip, username=user.username)
    audit.log_action(
        'auth.login_success',
        resource_type='system_user' if is_tenant else 'admin',
        resource_id=user.id,
        details={'username': user.username, 'role': role, 'account_type': session['account_type']},
        actor=user,
        ip_address=ip,
    )

    if not is_tenant:
        if settings and settings.alert_email:
            monitor.send_alert(settings, "Successful Login", f"User {user.username} logged in from IP: {ip}")
        if getattr(user, 'notify_on_login', False) and user.email:
            monitor.send_alert(
                settings,
                "Security Alert: Successful Login",
                f"Your account {user.username} was accessed from IP: {ip}",
                target_email=user.email,
            )

    # Async update check on staff login with 6-hour cooldown (avoid hammering GitHub across many logins)
    if not is_tenant and settings and role_has_permission(role, 'updates.write'):
        last_chk = getattr(settings, 'last_update_check', None)
        should_check = (last_chk is None) or ((datetime.now() - last_chk) >= timedelta(hours=6))
        if should_check:
            app_obj = current_app._get_current_object() if 'current_app' in globals() else None
            selected_channel = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
            def _bg_login_update_check(app_ref, chan):
                try:
                    has_update, new_ver, _ = update_manager.check_for_updates(channel=chan)
                    if app_ref is not None:
                        with app_ref.app_context():
                            s = Settings.query.first()
                            if s:
                                s.last_update_check = datetime.now()
                                db.session.commit()
                            if has_update and new_ver and s:
                                msg = f"New version available ({chan}): {new_ver}. Current: {VERSION}"
                                existing_alert = Alert.query.filter(
                                    Alert.subject == "Update Available",
                                    Alert.message.like(f"%{new_ver}%"),
                                ).first()
                                if not existing_alert:
                                    monitor.send_alert(s, "Update Available", msg)
                except Exception:
                    pass
            if app_obj is not None:
                import threading
                threading.Thread(target=_bg_login_update_check, args=(app_obj, selected_channel), daemon=True).start()


def create_app(test_config=None):
    global scheduler_instance
    app = Flask(__name__, instance_relative_config=True)
    # ProxyFix is safe because Gunicorn binds to 127.0.0.1; only local nginx should reach it.
    # Can be disabled with LIMRISTEM_TRUST_PROXY=0 for atypical deployments.
    if os.environ.get('LIMRISTEM_TRUST_PROXY', '1') != '0':
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    
    try:
        os.makedirs(app.instance_path, exist_ok=True)
        os.chmod(app.instance_path, 0o700)
    except OSError:
        pass

    secret_key = _load_or_create_secret(app.instance_path)

    disable_scheduler = (
        bool(test_config and test_config.get('DISABLE_SCHEDULER'))
        or os.environ.get('LIMRISTEM_DISABLE_SCHEDULER') == '1'
    )
            
    app.config.from_mapping(
        SECRET_KEY=secret_key,
        SQLALCHEMY_DATABASE_URI='sqlite:///' + os.path.join(app.instance_path, 'limristem_web.sqlite'),
        WTF_CSRF_SSL_STRICT=False,
        WTF_CSRF_TIME_LIMIT=None,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=SESSION_LIFETIME_HOURS),
        MAX_CONTENT_LENGTH=100 * 1024 * 1024,
        DISABLE_SCHEDULER=disable_scheduler,
    )

    if test_config:
        app.config.from_mapping(test_config)
        
    # Configure Uploads
    UPLOAD_FOLDER = os.path.join(app.instance_path, 'uploads')
    if not os.path.exists(UPLOAD_FOLDER):
        os.makedirs(UPLOAD_FOLDER, mode=0o700)
    app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

    # Initialize CSRF Protection
    csrf = CSRFProtect(app)

    # Return JSON for CSRF errors on JSON/XHR API endpoints
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        is_ajax = (
            request.is_json
            or 'X-CSRFToken' in request.headers
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
            or request.accept_mimetypes.best == 'application/json'
        )
        if is_ajax:
            return jsonify({
                'ok': False,
                'error': f'CSRF validation failed: {e.description}',
                'csrf_error': True,
            }), 400
        # before_request may not have populated g.settings yet
        if not getattr(g, 'settings', None):
            try:
                g.settings = Settings.query.first()
            except Exception:
                g.settings = None
            if not g.settings:
                g.settings = Settings(app_name='Limristem Web', logo_url='', favicon_url='', custom_message='')
        if not getattr(g, 'version', None):
            g.version = VERSION
        if not getattr(g, 'release_date', None):
            g.release_date = RELEASE_DATE
        g.user = None
        g.user_role = None
        g.can = lambda perm: False
        g.unread_alerts = 0
        g.recent_alerts = []
        return render_template('login.html', error=e.description), 400

    from flask_babel import Babel

    def get_locale():
        from flask import g, request
        supported = ('en', 'it', 'fr', 'es', 'de')
        if getattr(g, 'user', None) and getattr(g.user, 'language', None) in supported:
            return g.user.language
        return request.accept_languages.best_match(supported) or 'en'

    babel = Babel(app, locale_selector=get_locale)

    @app.after_request
    def add_security_headers(response):
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
        response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
        response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
        if 'Content-Security-Policy' not in response.headers:
            response.headers['Content-Security-Policy'] = (
                "default-src 'self'; "
                "object-src 'none'; "
                "img-src 'self' data: https:; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
                "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; "
                "connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
            )
        # HSTS only when the request is HTTPS (via proxy or direct TLS)
        if request.is_secure or request.headers.get('X-Forwarded-Proto', '').lower() == 'https':
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        return response

    @app.after_request
    def convert_ajax_redirect_to_json(response):
        """
        Universal AJAX adapter: any mutating POST/PUT/PATCH/DELETE submitted with
        X-Requested-With: XMLHttpRequest that returns a 3xx flash+redirect is automatically
        converted into a clean JSON response (running before add_security_headers via LIFO).
        """
        if (
            request.method in ('POST', 'PUT', 'PATCH', 'DELETE')
            and request.headers.get('X-Requested-With') == 'XMLHttpRequest'
            and response.status_code in (301, 302, 303, 307, 308)
        ):
            location = response.headers.get('Location') or ''
            flashes = session.pop('_flashes', [])
            is_login_redir = (
                location.rstrip('/').endswith('/login')
                or '/login?' in location
            )
            if is_login_redir and request.endpoint != 'logout':
                resp = jsonify({
                    'ok': False,
                    'error': 'Session expired. Please sign in again.',
                    'redirect': location,
                })
                resp.status_code = 401
                return resp

            has_error = any(cat in ('error', 'danger') for cat, _ in flashes)
            first_err = next((msg for cat, msg in flashes if cat in ('error', 'danger')), None)
            first_msg = next((msg for _, msg in flashes), None)
            resp = jsonify({
                'ok': not has_error,
                'message': first_msg,
                'error': first_err,
                'messages': [{'category': cat, 'text': msg} for cat, msg in flashes],
                'redirect': location,
            })
            resp.status_code = 400 if has_error else 200
            return resp
        return response

    # Register custom Jinja2 filter for JSON parsing in templates
    @app.template_filter('from_json')
    def from_json_filter(value):
        try:
            return json.loads(value) if value else {}
        except Exception:
            return {}

    @app.template_filter('format_time')
    def format_time_filter(dt, format='%Y-%m-%d %H:%M'):
        if dt is None:
            return ""
        
        from flask import g
        import pytz
        
        tz_name = getattr(g.user, 'timezone', 'UTC') if getattr(g, 'user', None) else 'UTC'
        try:
            tz = pytz.timezone(tz_name)
        except:
            tz = pytz.UTC

        if dt.tzinfo is None:
            dt = pytz.utc.localize(dt)
            
        return dt.astimezone(tz).strftime(format)

    db.init_app(app)

    with app.app_context():
        # Enable SQLite WAL mode + busy_timeout to eliminate "database is locked" under concurrent threads + scheduler.
        from sqlalchemy import event as sa_event
        if db.engine.dialect.name == 'sqlite':
            @sa_event.listens_for(db.engine, "connect")
            def _set_sqlite_pragma(dbapi_connection, _connection_record):
                try:
                    cur = dbapi_connection.cursor()
                    cur.execute("PRAGMA journal_mode=WAL")
                    cur.execute("PRAGMA synchronous=NORMAL")
                    cur.execute("PRAGMA busy_timeout=5000")
                    cur.close()
                except Exception:
                    pass

        # Suppress Paramiko Cryptography Warnings
        import warnings
        try:
            from cryptography.utils import CryptographyDeprecationWarning
            warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
        except ImportError:
            pass

        # Robust DB Creation
        try:
            db.create_all()
        except Exception as e:
            # If tables exist, ignore (OperationalError)
            if "already exists" not in str(e):
                print(f"DB Create Error (ignored): {e}")

        # Apply versioned schema migrations sequentially from baseline 0.0.1
        try:
            mig_summary = migrations.run_migrations(db, app)
            if mig_summary.get('applied'):
                print(
                    f"Applied {len(mig_summary['applied'])} schema migration(s): "
                    f"{', '.join(mig_summary['applied'])} (backup: {mig_summary.get('backup_path')})"
                )
        except Exception as e:
            print(f"Schema migration failed: {e}")
            raise

        # Ensure default admin exists only if no admin exists
        # Note: Installer script handles setting custom credentials.
        # This block is fail-safe for manual runs.
        try:
            if not Admin.query.first():
                random_pass = secrets.token_hex(16)
                db.session.add(Admin(username='admin', password=generate_password_hash(random_pass)))
                db.session.commit()
                print(f"WARNING: Created default admin 'admin' with a random password. Use 'flask show-admin --reveal' to reset it.")
        except Exception:
            db.session.rollback()
            pass # Race condition or already exists

        # Ensure Primary CA is in the database (resolves upgrade bug where CA is forgotten)
        try:
            ca = CertificateAuthority.query.filter_by(name="Limristem Primary CA").first()
            if not ca:
                primary_ca_crt = os.path.join(app.instance_path, 'primary_ca.crt')
                primary_ca_key = os.path.join(app.instance_path, 'primary_ca.key')
                if os.path.exists(primary_ca_crt) and os.path.exists(primary_ca_key):
                    db.session.add(CertificateAuthority(
                        name="Limristem Primary CA",
                        cert_path=primary_ca_crt,
                        key_path=primary_ca_key,
                        is_panel_root=True
                    ))
                    db.session.commit()
                    print("Restored Limristem Primary CA to database.")
        except Exception as e:
            db.session.rollback()
            print(f"Failed to check/restore Primary CA: {e}")

        # Harden SQLite DB file permissions
        try:
            db_path = os.path.join(app.instance_path, 'limristem_web.sqlite')
            if os.path.exists(db_path):
                os.chmod(db_path, 0o600)
        except OSError:
            pass
            
        settings = Settings.query.first()
        if not settings:
            settings = Settings()
            settings.current_version = VERSION
            db.session.add(settings)
            db.session.commit()
        else:
            if settings.current_version != VERSION:
                old_ver = settings.current_version or "unknown"
                
                # Create one global alert and send emails to admins who want it
                msg = f"Limristem Web has been successfully updated from {old_ver} to {VERSION}."
                admins = Admin.query.all()
                emails_to_notify = [a.email for a in admins if a.notify_update_installed and a.email]
                
                # Always create the DB alert, but only send email if at least one admin wants it
                if emails_to_notify:
                    for email in emails_to_notify:
                        monitor.send_alert(settings, "Update Installed", msg, target_email=email)
                else:
                    # No emails wanted, just create DB alert
                    monitor.send_alert(settings, "Update Installed", msg, disable_email=True)
                
                settings.current_version = VERSION
                db.session.commit()

        # Update Helper
        def run_update_logic(settings):
             chan = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
             has_update, new_version, err = update_manager.check_for_updates(channel=chan)
             if has_update:
                 msg = f"New version available ({chan}): {new_version}. Current: {VERSION}"
                 existing_alert = Alert.query.filter(Alert.subject == "Update Available", Alert.message.like(f"%{new_version}%")).first()
                 if not existing_alert:
                     admins = Admin.query.all()
                     emails_to_notify = [a.email for a in admins if a.notify_update_available and a.email]
                     if emails_to_notify:
                         for email in emails_to_notify:
                             monitor.send_alert(settings, "Update Available", msg, target_email=email)
                     else:
                         monitor.send_alert(settings, "Update Available", msg, disable_email=True)
                 
                 if settings.auto_update:
                     success, u_msg = update_manager.perform_update(channel=chan)
                     if success:
                         # The restart logic will catch the successful install and notify admins
                         pass
                     else:
                         monitor.send_alert(settings, "Update Failed", f"Auto-update failed: {u_msg}")

        # Start Scheduler
        scheduler = BackgroundScheduler()
        def job_check_thresholds():
            with app.app_context():
                settings = Settings.query.first()
                if settings:
                    monitor.check_thresholds_and_alert(settings)
        
        def job_run_backups():
            with app.app_context():
                jobs = BackupJob.query.all()
                for job in jobs:
                    run_needed = False
                    if not job.last_run:
                        run_needed = True
                    else:
                        delta = datetime.now() - job.last_run
                        if job.frequency == 'daily' and delta.days >= 1:
                            run_needed = True
                        elif job.frequency == 'weekly' and delta.days >= 7:
                            run_needed = True
                    
                    if run_needed:
                        success, msg = backup_manager.perform_backup_job(job)
                        if success:
                            job.last_run = datetime.now()
                            db.session.commit()
                            print(f"Backup job {job.name} succeeded")
                        else:
                            print(f"Backup job {job.name} failed: {msg}")
                        if job.mysql_enabled:
                            import shutil as _shutil, tempfile as _tempfile
                            mysql_stage = _tempfile.mkdtemp(prefix="limristem-mysql-backup-")
                            os.chmod(mysql_stage, 0o700)
                            try:
                                try:
                                    mysql_cfg = _get_mysql_backup_config(app.root_path)
                                except Exception as cfg_err:
                                    mysql_cfg = {}
                                    print(f"MySQL backup config load error for job {job.name}: {cfg_err}")
                                m_success, m_msg, m_path = backup_manager.perform_mysql_backup(
                                    mysql_cfg,
                                    db_mode=job.mysql_db_mode or 'all',
                                    db_name=job.mysql_db_name,
                                    db_list=job.mysql_db_list,
                                    backup_dir=mysql_stage,
                                    prefix=f"mysql_job{job.id}",
                                )
                                if m_success:
                                    print(f"MySQL backup for job {job.name} succeeded: {m_msg}")
                                else:
                                    print(f"MySQL backup for job {job.name} failed: {m_msg}")
                            finally:
                                _shutil.rmtree(mysql_stage, ignore_errors=True)

        def job_update_traffic():
            with app.app_context():
                # Check if it's the first of the month to reset stats
                # (Simple logic: if last reset was previous month)
                # For now, simplistic: We just accumulate.
                # In real production, we'd have a 'last_reset' field.
                monitor.update_traffic_stats(db.session, Host)

        def job_check_quotas():
            with app.app_context():
                settings = Settings.query.first()
                if settings:
                    monitor.check_quotas_and_lock(db.session, SystemUser, Host, settings)

        def job_check_updates():
            with app.app_context():
                settings = Settings.query.first()
                if not settings:
                    return
                chan = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
                min_hours = 11 if chan == 'nightly' else 23
                last_chk = getattr(settings, 'last_update_check', None)
                if last_chk and (datetime.now() - last_chk) < timedelta(hours=min_hours):
                    return
                run_update_logic(settings)
                settings.last_update_check = datetime.now()
                db.session.commit()

        def job_enforce_ban_overrides():
            """Apply panel-managed custom expiry/permanent overrides for Fail2Ban without editing Fail2Ban internals."""
            with app.app_context():
                if not fail2ban_helper.is_fail2ban_installed():
                    return
                now_dt = datetime.now()
                overrides = ManagedBanOverride.query.all()
                if not overrides:
                    return
                f2b_st = fail2ban_helper.get_full_status()
                active_by_jail = {j['id']: set(j.get('banned_ips') or []) for j in f2b_st.get('jails') or []}
                changed = False
                for ov in overrides:
                    is_active_in_f2b = ov.ip_address in active_by_jail.get(ov.jail, set())
                    if not ov.is_permanent and ov.expires_at and ov.expires_at <= now_dt:
                        if is_active_in_f2b:
                            fail2ban_helper.unban_ip(ov.ip_address, jail_id=ov.jail)
                        db.session.delete(ov)
                        changed = True
                    elif (ov.is_permanent or (ov.expires_at and ov.expires_at > now_dt)) and not is_active_in_f2b:
                        if ov.jail in active_by_jail:
                            fail2ban_helper.ban_ip(ov.ip_address, jail_id=ov.jail)
                if changed:
                    db.session.commit()

        def job_cleanup_security_logs():
            """Prune old panel LoginAttempt records per Settings.security_log_retention_days (0 = keep all)."""
            with app.app_context():
                try:
                    s = Settings.query.first()
                    ret_days = int(getattr(s, 'security_log_retention_days', 30) if (s and getattr(s, 'security_log_retention_days', None) is not None) else 30)
                    if ret_days > 0:
                        cutoff = datetime.now() - timedelta(days=max(1, ret_days))
                        LoginAttempt.query.filter(LoginAttempt.timestamp < cutoff).delete()
                        db.session.commit()
                except Exception:
                    db.session.rollback()

        if not app.config.get('DISABLE_SCHEDULER'):
            # Avoid stacking duplicate schedulers when create_app is re-entered in-process.
            if scheduler_instance is not None and getattr(scheduler_instance, 'running', False):
                pass
            else:
                scheduler.add_job(job_check_thresholds, 'interval', minutes=5, id='check_thresholds', name='System Health Check', coalesce=True, misfire_grace_time=30, max_instances=1)
                scheduler.add_job(job_run_backups, 'interval', minutes=60, id='run_backups', name='Backup Scheduler', coalesce=True, misfire_grace_time=60, max_instances=1)
                scheduler.add_job(job_update_traffic, 'interval', seconds=10, id='update_traffic', name='Traffic Stats Update', coalesce=True, misfire_grace_time=15, max_instances=1)
                scheduler.add_job(job_check_quotas, 'interval', seconds=60, id='check_quotas', name='Quota Enforcement', coalesce=True, misfire_grace_time=30, max_instances=1)
                scheduler.add_job(job_enforce_ban_overrides, 'interval', seconds=60, id='enforce_ban_overrides', name='Managed Ban Expiry Enforcement', coalesce=True, misfire_grace_time=30, max_instances=1)
                scheduler.add_job(job_cleanup_security_logs, 'interval', hours=6, id='cleanup_security_logs', name='Security Log Retention Cleanup', coalesce=True, misfire_grace_time=300, max_instances=1)
                # Poll every 12h with 30-min randomized jitter (stable skips <23h -> 24h cadence; nightly -> 12h cadence)
                scheduler.add_job(job_check_updates, 'interval', hours=12, jitter=1800, id='check_updates', name='Auto Update Check', coalesce=True, misfire_grace_time=300, max_instances=1)
                scheduler.start()
                scheduler_instance = scheduler

    @app.before_request
    def load_settings_and_check_ban():
        app.config['WTF_CSRF_TRUSTED_ORIGINS'] = _trusted_origins_for_request()

        # Load settings globally for templates
        from flask import g
        try:
            g.settings = Settings.query.first()
        except Exception:
            g.settings = None
            
        if not g.settings:
            # Fallback if DB is empty or failed
            g.settings = Settings(app_name='Limristem Web (Recovery)', logo_url='', favicon_url='', custom_message='')
        app.config['MAX_CONTENT_LENGTH'] = max(
            1,
            _parse_non_negative_int(getattr(g.settings, 'panel_upload_limit_mb', 100), default=100, minimum=1, maximum=1024)
        ) * 1024 * 1024
        
        # Inject Version & Role Context
        g.version = VERSION
        g.release_date = RELEASE_DATE
        g.user_role = None
        g.role_label = ''
        g.is_tenant = False
        g.can = lambda perm: False

        # Load alerts for topbar and user (Admin or Tenant SystemUser, or API bearer)
        g.auth_via_api = False
        if 'user_id' in session:
            acct_type = session.get('account_type', 'admin')
            try:
                if acct_type == 'tenant':
                    tu = SystemUser.query.get(session['user_id'])
                    if tu and getattr(tu, 'panel_access_enabled', False) and not getattr(tu, 'is_suspended', False):
                        g.user = tu
                        g.is_tenant = True
                        g.user_role = normalize_tenant_role(getattr(tu, 'panel_role', ROLE_USER))
                        g.role_label = role_label(g.user_role)
                        session['user_role'] = g.user_role
                        g.can = lambda perm, _u=tu: user_has_permission(_u, perm)
                        g.unread_alerts = 0
                        g.recent_alerts = []
                    else:
                        session.clear()
                        g.user = None
                        g.unread_alerts = 0
                        g.recent_alerts = []
                else:
                    g.user = Admin.query.get(session['user_id'])
                    if g.user and getattr(g.user, 'is_active', True) is not False:
                        g.is_tenant = False
                        g.user_role = normalize_role(getattr(g.user, 'role', None))
                        g.role_label = role_label(g.user_role)
                        session['user_role'] = g.user_role
                        g.can = lambda perm, _u=g.user: user_has_permission(_u, perm)
                        g.unread_alerts = Alert.query.filter_by(is_read=False).count()
                        g.recent_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(5).all()
                    else:
                        session.clear()
                        g.user = None
                        g.unread_alerts = 0
                        g.recent_alerts = []
            except Exception as e:
                print(f"Error loading user: {e}")
                session.clear()
                g.user = None
                g.is_tenant = False
                g.unread_alerts = 0
                g.recent_alerts = []
        else:
            g.user = None
            g.unread_alerts = 0
            g.recent_alerts = []

        ip = request.remote_addr or '0.0.0.0'
        api_auth_fail_logged = False

        # Bearer / X-API-Key for REST API
        if request.path.startswith('/api/') and not g.user:
            raw = api_auth.extract_bearer(request)
            if raw:
                admin, _tok = api_auth.resolve_token(raw)
                if admin:
                    g.user = admin
                    g.user_role = normalize_role(getattr(admin, 'role', None))
                    g.can = lambda perm, _u=admin: user_has_permission(_u, perm)
                    g.auth_via_api = True
                else:
                    fail2ban_helper.write_auth_event(
                        'API_AUTH_FAIL', ip, extra=f'path={request.path} reason=invalid_token'
                    )
                    api_auth_fail_logged = True
        
        if request.endpoint == 'static':
            return

        ban = BannedIP.query.filter_by(ip_address=ip).first()
        if ban:
            now_chk = datetime.now()
            if ban.banned_until > now_chk:
                is_perm = ban.banned_until.year >= 2099
                rem_lbl = 'permanent' if is_perm else fail2ban_helper._format_duration(max(1, int((ban.banned_until - now_chk).total_seconds())))
                reason_txt = (ban.reason or '').strip() or 'Excessive failed login attempts'
                exp_txt = 'permanent' if is_perm else ban.banned_until.strftime('%Y-%m-%d %H:%M:%S')
                if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                    return jsonify({
                        'ok': False,
                        'error': f'Your IP is banned ({reason_txt}).',
                        'banned': True,
                        'reason': reason_txt,
                        'expires_at': exp_txt,
                        'remaining': rem_lbl,
                        'permanent': is_perm,
                    }), 403
                return render_template(
                    'banned.html',
                    ip=ip,
                    reason=reason_txt,
                    expires_at=exp_txt,
                    remaining_label=rem_lbl,
                    is_permanent=is_perm,
                )
            else:
                db.session.delete(ban)
                db.session.commit()

        # --- Rate limiting ---
        if request.endpoint == 'login' and request.method == 'POST':
            allowed, retry_after, _ = rate_limit.hit('login', ip)
            if not allowed:
                err_msg = f'Too many login attempts. Try again in {retry_after}s.'
                if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                    return jsonify({'ok': False, 'error': err_msg, 'retry_after': retry_after}), 429
                return render_template('login.html', error=err_msg), 429
            username_hint = (request.form.get('username') or '').strip().lower()[:80]
            if username_hint:
                allowed_u, retry_u, _ = rate_limit.hit('login_user', username_hint)
                if not allowed_u:
                    err_msg = f'Too many attempts for this account. Try again in {retry_u}s.'
                    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                        return jsonify({'ok': False, 'error': err_msg, 'retry_after': retry_u}), 429
                    return render_template('login.html', error=err_msg), 429
        elif request.method in ('POST', 'PUT', 'PATCH', 'DELETE') and request.endpoint not in PUBLIC_ENDPOINTS:
            bucket = 'api_post' if g.user else 'api_post_anon'
            allowed, retry_after, _ = rate_limit.hit(bucket, ip)
            if not allowed:
                if request.path.startswith('/api/'):
                    fail2ban_helper.write_auth_event(
                        'API_RATE_LIMIT', ip, extra=f'path={request.path} retry_after={retry_after}'
                    )
                if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                    return jsonify({'error': 'Rate limit exceeded', 'retry_after': retry_after}), 429
                flash(f'Too many requests. Please wait {retry_after}s.', 'error')
                return redirect(request.referrer or url_for('dashboard')), 429

        # --- API path RBAC (Bearer or session) ---
        if request.path.startswith('/api/v1/firewall'):
            if not g.user:
                if not api_auth_fail_logged:
                    fail2ban_helper.write_auth_event(
                        'API_AUTH_FAIL', ip, extra=f'path={request.path} reason=missing_token'
                    )
                return jsonify({'error': 'Unauthorized'}), 401
            need = 'firewall.write' if request.method in ('POST', 'PUT', 'PATCH', 'DELETE') else 'firewall.read'
            if not user_has_permission(g.user, need):
                return jsonify({'error': 'Forbidden'}), 403
            return

        # --- RBAC enforcement ---
        endpoint = request.endpoint
        if endpoint not in PUBLIC_ENDPOINTS and endpoint != 'static':
            if not g.user:
                # Leave individual views that already redirect; protect API-ish routes
                if endpoint and permission_for_endpoint(endpoint) is not None:
                    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.path.startswith('/api/'):
                        return jsonify({'error': 'Unauthorized'}), 401
                    # HTML routes still redirect via their own checks; enforce for write endpoints
                    if request.method != 'GET':
                        return redirect(url_for('login'))
            else:
                # Blueprint endpoints: api_firewall.xxx already handled above
                if endpoint and endpoint.startswith('api_firewall.'):
                    return
                perm = permission_for_endpoint(endpoint)
                if perm is not None and not user_has_permission(g.user, perm):
                    audit.log_action(
                        'auth.forbidden',
                        resource_type='endpoint',
                        resource_id=endpoint,
                        details={'permission': perm, 'method': request.method},
                    )
                    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.path.startswith('/api/'):
                        return jsonify({'error': 'Forbidden'}), 403
                    flash('You do not have permission to perform this action.', 'error')
                    return redirect(url_for('dashboard'))

    @app.context_processor
    def inject_global_stats():
        lang = 'en'
        from flask import g
        if getattr(g, 'user', None) and g.user.language:
            lang = g.user.language
        elif request.accept_languages.best_match(['it', 'en', 'fr', 'es', 'de']) == 'it':
            lang = 'it'
        elif request.accept_languages.best_match(['it', 'en', 'fr', 'es', 'de']) == 'fr':
            lang = 'fr'
        elif request.accept_languages.best_match(['it', 'en', 'fr', 'es', 'de']) == 'es':
            lang = 'es'
        elif request.accept_languages.best_match(['it', 'en', 'fr', 'es', 'de']) == 'de':
            lang = 'de'
            
        try:
            stats = monitor.get_system_stats()
            with open('/proc/uptime', 'r') as f:
                uptime_seconds = float(f.readline().split()[0])
                sys_uptime = f"{int(uptime_seconds // 86400)}d {int((uptime_seconds % 86400) // 3600)}h {int((uptime_seconds % 3600) // 60)}m"
        except Exception:
            stats = {}
            sys_uptime = "N/A"
            
        return dict(lang=lang, sys_stats=stats, sys_uptime=sys_uptime)

    @app.route('/')
    def index():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return redirect(url_for('dashboard'))

    @app.route('/login', methods=('GET', 'POST'))
    def login():
        wants_json = _wants_json_response()
        if 'user_id' in session:
            if wants_json:
                return jsonify({'ok': True, 'redirect': url_for('dashboard')}), 200
            return redirect(url_for('dashboard'))

        if request.method == 'POST':
            ip = request.remote_addr or '0.0.0.0'
            settings = Settings.query.first()
            data = _req_payload()
            totp_code = (data.get('totp_code') or '').strip()

            def _login_err(msg, status=401, require_totp=False, remaining=None, banned=False):
                if wants_json:
                    payload = {'ok': False, 'error': msg}
                    if require_totp:
                        payload['require_totp'] = True
                    if remaining is not None:
                        payload['remaining'] = remaining
                    if banned:
                        payload['banned'] = True
                    return jsonify(payload), (403 if banned else status)
                if banned:
                    ban_row = BannedIP.query.filter_by(ip_address=ip).first()
                    now_chk = datetime.now()
                    is_perm = bool(ban_row and ban_row.banned_until.year >= 2099)
                    rem_lbl = ('permanent' if is_perm else fail2ban_helper._format_duration(max(1, int((ban_row.banned_until - now_chk).total_seconds())))) if ban_row else '30m'
                    exp_txt = ('permanent' if is_perm else ban_row.banned_until.strftime('%Y-%m-%d %H:%M:%S')) if ban_row else '—'
                    reason_txt = ((ban_row.reason or '').strip() if ban_row else '') or 'Excessive failed login attempts'
                    return render_template(
                        'banned.html',
                        ip=ip,
                        reason=reason_txt,
                        expires_at=exp_txt,
                        remaining_label=rem_lbl,
                        is_permanent=is_perm,
                    )
                ctx = {'error': msg}
                if require_totp:
                    ctx['require_totp'] = True
                if remaining is not None:
                    ctx['remaining'] = remaining
                return render_template('login.html', **ctx), (status if status == 429 else 200)

            # --- Step 2: complete pending 2FA (password never re-sent to client) ---
            pending_uid = session.get('pending_2fa_user_id')
            pending_atype = session.get('pending_2fa_account_type', 'admin')
            pending_until = session.get('pending_2fa_until')
            if pending_uid and totp_code:
                allowed_2fa, retry_2fa, _ = rate_limit.hit('login_user', f'2fa:{pending_atype}:{pending_uid}')
                if not allowed_2fa:
                    return _login_err(f'Too many 2FA attempts. Try again in {retry_2fa}s.', status=429, require_totp=True)
                try:
                    until_dt = datetime.fromisoformat(pending_until) if pending_until else None
                except ValueError:
                    until_dt = None
                if not until_dt or until_dt < datetime.now():
                    session.pop('pending_2fa_user_id', None)
                    session.pop('pending_2fa_account_type', None)
                    session.pop('pending_2fa_until', None)
                    return _login_err('2FA session expired. Please sign in again.', status=401)

                user = SystemUser.query.get(pending_uid) if pending_atype == 'tenant' else Admin.query.get(pending_uid)
                if not user or not getattr(user, 'totp_enabled', False) or not getattr(user, 'totp_secret', None):
                    session.pop('pending_2fa_user_id', None)
                    session.pop('pending_2fa_account_type', None)
                    session.pop('pending_2fa_until', None)
                    return _login_err('Invalid 2FA session. Please sign in again.', status=401)

                import pyotp
                if not pyotp.TOTP(user.totp_secret).verify(totp_code, valid_window=1):
                    remaining, banned = _record_login_failure(ip, user.username, settings, user=user if pending_atype == 'admin' else None, reason='totp')
                    if banned:
                        session.clear()
                        return _login_err('Your IP has been temporarily banned.', banned=True)
                    return _login_err('Invalid TOTP Code.', status=401, require_totp=True, remaining=remaining)

                _complete_login(user, ip, settings, account_type=pending_atype)
                if wants_json:
                    return jsonify({'ok': True, 'redirect': url_for('dashboard')}), 200
                return redirect(url_for('dashboard'))

            # --- Step 1: username + password (Admin first, then SystemUser with panel_access_enabled) ---
            username = (data.get('username') or '').strip()[:80]
            password = data.get('password', '')
            account_type = 'admin'
            user = Admin.query.filter_by(username=username).first() if username else None
            pw_hash = user.password if user is not None else None

            if user is None and username:
                tu = SystemUser.query.filter_by(username=username).first()
                if tu is not None:
                    account_type = 'tenant'
                    user = tu
                    pw_hash = tu.panel_password_hash

            if user is None or not pw_hash or not check_password_hash(pw_hash, password):
                remaining, banned = _record_login_failure(ip, username, settings, user=user if account_type == 'admin' else None, reason='password')
                if banned:
                    return _login_err('Your IP has been temporarily banned.', banned=True)
                return _login_err('Incorrect username or password.', status=401, remaining=remaining)

            if account_type == 'admin':
                if getattr(user, 'is_active', True) is False:
                    remaining, banned = _record_login_failure(ip, username, settings, user=user, reason='disabled')
                    if banned:
                        return _login_err('Your IP has been temporarily banned.', banned=True)
                    return _login_err('This account is disabled.', status=403, remaining=remaining)
            else:
                if not getattr(user, 'panel_access_enabled', False):
                    remaining, banned = _record_login_failure(ip, username, settings, reason='panel_disabled')
                    if banned:
                        return _login_err('Your IP has been temporarily banned.', banned=True)
                    return _login_err('Web panel access is disabled for this account.', status=403, remaining=remaining)
                if getattr(user, 'is_suspended', False):
                    remaining, banned = _record_login_failure(ip, username, settings, reason='suspended')
                    if banned:
                        return _login_err('Your IP has been temporarily banned.', banned=True)
                    return _login_err('This account is currently suspended.', status=403, remaining=remaining)

            if getattr(user, 'totp_enabled', False):
                session['pending_2fa_user_id'] = user.id
                session['pending_2fa_account_type'] = account_type
                session['pending_2fa_until'] = (
                    datetime.now() + timedelta(minutes=PENDING_2FA_MINUTES)
                ).isoformat()
                if wants_json:
                    return jsonify({'ok': True, 'require_totp': True}), 200
                return render_template('login.html', require_totp=True)

            _complete_login(user, ip, settings, account_type=account_type)
            if wants_json:
                return jsonify({'ok': True, 'redirect': url_for('dashboard')}), 200
            return redirect(url_for('dashboard'))

        # GET: if a pending 2FA exists and is still valid, show the TOTP form
        pending_uid = session.get('pending_2fa_user_id')
        pending_until = session.get('pending_2fa_until')
        if pending_uid and pending_until:
            try:
                if datetime.fromisoformat(pending_until) >= datetime.now():
                    return render_template('login.html', require_totp=True)
            except ValueError:
                pass
            session.pop('pending_2fa_user_id', None)
            session.pop('pending_2fa_account_type', None)
            session.pop('pending_2fa_until', None)
        return render_template('login.html')

    @app.route('/logout', methods=('GET', 'POST'))
    def logout():
        ip = request.remote_addr or '0.0.0.0'
        username = getattr(g.user, 'username', None) if getattr(g, 'user', None) else None
        if username:
            fail2ban_helper.write_auth_event('AUTH_LOGOUT', ip, username=username)
            audit.log_action(
                'auth.logout',
                resource_type='system_user' if getattr(g, 'is_tenant', False) else 'admin',
                details={'username': username},
                ip_address=ip,
            )
        session.clear()
        return redirect(url_for('login'))

    def _current_task_owner_key():
        if getattr(g, 'is_tenant', False) and getattr(g, 'user', None):
            return f"tenant:{g.user.id}"
        return "staff"

    _comm_cache = {'ts': 0.0, 'items': [], 'error': None}
    _COMM_CACHE_TTL = 900.0  # 15 minutes
    _COMM_FEED_URL = (os.environ.get('LIMRISTEM_FEED_URL') or 'https://feed.crisle.eu/other+web').strip()

    def _fetch_official_communications(limit=5, force=False):
        import time as _time
        import requests as _requests
        now = _time.time()
        if not force and _comm_cache['ts'] > 0 and (now - _comm_cache['ts']) < _COMM_CACHE_TTL:
            return _comm_cache['items'][:limit], _comm_cache['error']

        feed_url = _COMM_FEED_URL
        if not is_safe_external_url(feed_url, allow_relative=False, block_internal=False):
            return [], 'Invalid official communications feed URL.'
        if not is_safe_external_url(feed_url, allow_relative=False, block_internal=True):
            err = 'Communications feed is temporarily unreachable.'
            _comm_cache.update({'ts': now - (_COMM_CACHE_TTL - 120.0), 'error': err})
            return _comm_cache['items'][:limit], err

        try:
            resp = _requests.get(
                feed_url,
                timeout=5,
                allow_redirects=False,
                headers={
                    'Accept': 'application/json',
                    'User-Agent': f'Limristem-Web/{VERSION}',
                },
            )
            if resp.status_code in (301, 302, 307, 308):
                redir = (resp.headers.get('Location') or '').strip()
                if redir and is_safe_external_url(redir, allow_relative=False, block_internal=True):
                    resp = _requests.get(
                        redir,
                        timeout=5,
                        allow_redirects=False,
                        headers={
                            'Accept': 'application/json',
                            'User-Agent': f'Limristem-Web/{VERSION}',
                        },
                    )
            if resp.status_code != 200:
                err = f'Feed returned HTTP {resp.status_code}'
                _comm_cache.update({'ts': now, 'error': err})
                return _comm_cache['items'][:limit], err

            raw = resp.json()
            if isinstance(raw, dict):
                raw_items = raw.get('items') or raw.get('news') or raw.get('data') or raw.get('articles') or []
            elif isinstance(raw, list):
                raw_items = raw
            else:
                raw_items = []

            cleaned = []
            for entry in raw_items:
                if not isinstance(entry, dict):
                    continue
                title = str(entry.get('title') or '').strip()[:200]
                if not title:
                    continue
                summary = str(entry.get('summary') or entry.get('description') or entry.get('excerpt') or '').strip()[:280]
                link = str(entry.get('url') or entry.get('link') or '').strip()
                if link and not is_safe_external_url(link, allow_relative=False, block_internal=False):
                    link = ''
                published = str(entry.get('published_at') or entry.get('date') or entry.get('created_at') or '').strip()[:40]
                raw_tags = entry.get('tags') or []
                if isinstance(raw_tags, str):
                    raw_tags = [t.strip() for t in raw_tags.split(',') if t.strip()]
                tags = [str(t).strip()[:32] for t in raw_tags if str(t).strip()][:5]
                cleaned.append({
                    'id': str(entry.get('id') or '')[:64],
                    'title': title,
                    'summary': summary,
                    'url': link,
                    'published_at': published,
                    'tags': tags,
                })

            _comm_cache.update({'ts': now, 'items': cleaned[:20], 'error': None})
            return cleaned[:limit], None
        except Exception as exc:
            err = f'Unable to reach communications feed: {exc}'
            _comm_cache.update({'ts': now - (_COMM_CACHE_TTL - 120.0), 'error': err})
            return _comm_cache['items'][:limit], err

    @app.route('/api/official-communications', methods=['GET'])
    def api_official_communications():
        if 'user_id' not in session:
            return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
        force = request.args.get('refresh') in ('1', 'true')
        items, err = _fetch_official_communications(limit=5, force=force)
        return jsonify({
            'ok': True,
            'source': _COMM_FEED_URL,
            'items': items,
            'error': err if not items else None,
        }), 200

    @app.route('/dashboard')
    def dashboard():
        if 'user_id' not in session: return redirect(url_for('login'))
        if getattr(g, 'is_tenant', False):
            summary = resource_manager.get_account_usage_summary(g.user)
            allowed_uids = resource_manager.get_descendant_user_ids(g.user.id, include_self=True)
            my_hosts = Host.query.filter(Host.user_id.in_(allowed_uids)).order_by(Host.id.desc()).limit(10).all()
            return render_template(
                'dashboard.html',
                stats={},
                alerts=[],
                is_tenant=True,
                account_summary=summary,
                tenant_hosts=my_hosts,
            )
        stats = monitor.get_system_stats()
        recent_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(5).all()
        return render_template('dashboard.html', stats=stats, alerts=recent_alerts, is_tenant=False, account_summary=None, tenant_hosts=[])

    @app.route('/alerts')
    def alerts_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        
        # Mark all as read
        try:
            Alert.query.filter_by(is_read=False).update({'is_read': True})
            db.session.commit()
        except Exception:
            db.session.rollback()
            
        total_alerts = Alert.query.count()
        recent_alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(200).all()
        return render_template('alerts.html', alerts=recent_alerts, total_alerts=total_alerts)

    @app.route('/alerts/clear', methods=['POST'])
    def clear_alerts():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            if wants_json:
                return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
            return redirect(url_for('login'))
        try:
            deleted = Alert.query.delete()
            db.session.commit()
            audit.log_action('alerts.clear', resource_type='alert', details={'deleted': deleted})
            msg = f"Cleared {deleted} alert(s)."
            if wants_json:
                return jsonify({'ok': True, 'message': msg, 'deleted': deleted}), 200
            flash(msg, 'success')
        except Exception as e:
            db.session.rollback()
            if wants_json:
                return jsonify({'ok': False, 'error': str(e)}), 500
            flash(f"Failed to clear alerts: {e}", 'error')
        return redirect(url_for('alerts_page'))

    @app.route('/php', methods=('GET', 'POST'))
    def php_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        if request.method == 'POST':
            # Handle Installation
            pass # TODO: call install logic
        versions = php_manager.get_installed_php_versions()
        return render_template('php.html', versions=versions)

    @app.route('/start_install_php', methods=['POST'])
    def start_install_php():
        if 'user_id' not in session: return {'error': 'Unauthorized'}, 401
        data = request.get_json(silent=True) or {}
        version = data.get('version')
        if not version: return {'error': 'Missing version'}, 400
        
        cmd = php_manager.get_install_php_version_cmd(version)
        if not cmd: return {'error': 'Invalid version format'}, 400
        
        task_id, err = task_manager.start_task(cmd)
        if not task_id: return {'error': err}, 500
        
        return {'task_id': task_id}

    @app.route('/start_install_ext', methods=['POST'])
    def start_install_ext():
        if 'user_id' not in session: return {'error': 'Unauthorized'}, 401
        data = request.get_json(silent=True) or {}
        version = data.get('version')
        ext = data.get('extension')
        
        cmd = php_manager.get_install_php_extension_cmd(version, ext)
        if not cmd: return {'error': 'Invalid input'}, 400
        
        task_id, err = task_manager.start_task(cmd)
        if not task_id: return {'error': err}, 500
        
        return {'task_id': task_id}

    @app.route('/task_log/<task_id>')
    def task_log(task_id):
        if 'user_id' not in session: return {'error': 'Unauthorized'}, 401
        try:
            uuid.UUID(task_id)
        except ValueError:
            return {'error': 'Invalid task id'}, 400
        if getattr(g, 'is_tenant', False):
            owner_key = task_manager.get_task_owner(task_id)
            if owner_key != f"tenant:{g.user.id}":
                return {'error': 'Forbidden'}, 403
        content, finished, exit_code = task_manager.get_task_log(task_id)
        return {
            'content': content,
            'finished': finished,
            'exit_code': exit_code
        }

    # Legacy route kept but redirects? Or just remove if we update UI fully.
    # We update UI to use AJAX.
    @app.route('/install_php', methods=['POST'])
    def install_php():
        return redirect(url_for('php_page'))

    @app.route('/php/<version>/extensions')
    def php_extensions(version):
        if 'user_id' not in session: return redirect(url_for('login'))
        common = php_manager.get_common_extensions()
        return render_template('extensions.html', version=version, common_extensions=common)

    @app.route('/php/<version>/install_ext', methods=['POST'])
    def install_ext(version):
        # Fallback or redirect if JS disabled?
        # Ideally we use the AJAX route
        return redirect(url_for('php_extensions', version=version))

    def _is_truthy(val):
        if isinstance(val, bool):
            return val
        return str(val or '').strip().lower() in ('on', '1', 'true', 'yes')

    def _limits_from_package(pkg):
        return {
            'quota_limit_mb': int(pkg.quota_limit_mb or 0),
            'max_hosts': int(pkg.max_hosts or 0),
            'max_databases': int(pkg.max_databases or 0),
            'max_db_users': int(pkg.max_db_users or 0),
            'max_sub_users': int(pkg.max_sub_users or 0),
            'max_users': int(pkg.max_users or 0),
            'max_resellers': int(pkg.max_resellers or 0),
            'max_master_resellers': int(pkg.max_master_resellers or 0),
            'max_alpha_resellers': int(pkg.max_alpha_resellers or 0),
            'max_traffic_mb': int(pkg.max_traffic_mb or 0),
            'max_host_quota_mb': int(pkg.max_host_quota_mb or 0),
            'max_host_traffic_mb': int(pkg.max_host_traffic_mb or 0),
            'max_host_speed_kbps': int(pkg.max_host_speed_kbps or 0),
            'max_host_connections': int(pkg.max_host_connections or 10),
            'uplink_limit_kbps': int(pkg.uplink_limit_kbps or 0),
            'uplink_overselling': bool(pkg.uplink_overselling),
            'iops_limit': int(pkg.iops_limit or 0),
            'iops_overselling': bool(pkg.iops_overselling),
            'cpu_limit_percent': int(pkg.cpu_limit_percent or 0),
            'cpu_burst_enabled': bool(pkg.cpu_burst_enabled),
            'ram_limit_mb': int(pkg.ram_limit_mb or 0),
            'ram_burst_enabled': bool(pkg.ram_burst_enabled),
            'io_limit_mb_s': int(pkg.io_limit_mb_s or 0),
            'can_edit_nginx': bool(pkg.can_edit_nginx),
            'allow_over_reselling': bool(pkg.allow_over_reselling),
        }

    def _extract_tenant_limits_from_form(form):
        def _lim(field_name, unlim_key, default=0):
            if _is_truthy(form.get(unlim_key)):
                return 0
            return _parse_non_negative_int(form.get(field_name, default), default=default)

        return {
            'quota_limit_mb': _lim('quota_mb', 'quota_mb_unlimited', default=0),
            'max_hosts': _lim('max_hosts', 'max_hosts_unlimited', default=5),
            'max_databases': _lim('max_databases', 'max_databases_unlimited', default=5),
            'max_db_users': _lim('max_db_users', 'max_db_users_unlimited', default=5),
            'max_sub_users': _lim('max_sub_users', 'max_sub_users_unlimited', default=0),
            'max_users': _lim('max_users', 'max_users_unlimited', default=0),
            'max_resellers': _lim('max_resellers', 'max_resellers_unlimited', default=0),
            'max_master_resellers': _lim('max_master_resellers', 'max_master_resellers_unlimited', default=0),
            'max_alpha_resellers': _lim('max_alpha_resellers', 'max_alpha_resellers_unlimited', default=0),
            'max_traffic_mb': _lim('max_traffic_mb', 'max_traffic_mb_unlimited', default=0),
            'max_host_quota_mb': _lim('max_host_quota_mb', 'max_host_quota_mb_unlimited', default=0),
            'max_host_traffic_mb': _lim('max_host_traffic_mb', 'max_host_traffic_mb_unlimited', default=0),
            'max_host_speed_kbps': _lim('max_host_speed_kbps', 'max_host_speed_kbps_unlimited', default=0),
            'max_host_connections': _parse_non_negative_int(form.get('max_host_connections', 10), default=10),
            'uplink_limit_kbps': _lim('uplink_limit_kbps', 'uplink_limit_kbps_unlimited', default=0),
            'uplink_overselling': _is_truthy(form.get('uplink_overselling')),
            'iops_limit': _lim('iops_limit', 'iops_limit_unlimited', default=0),
            'iops_overselling': _is_truthy(form.get('iops_overselling')),
            'cpu_limit_percent': _lim('cpu_limit', 'cpu_limit_unlimited', default=0),
            'cpu_burst_enabled': _is_truthy(form.get('cpu_burst_enabled')),
            'ram_limit_mb': _lim('ram_limit', 'ram_limit_unlimited', default=0),
            'ram_burst_enabled': _is_truthy(form.get('ram_burst_enabled')),
            'io_limit_mb_s': _lim('io_limit', 'io_limit_unlimited', default=0),
            'can_edit_nginx': _is_truthy(form.get('can_edit_nginx')),
            'allow_over_reselling': _is_truthy(form.get('allow_over_reselling')),
        }

    def _zero_inapplicable_tier_limits(panel_role, limits):
        """Zero out tier limits that the selected role is not permitted to create."""
        allowed_sub = set(resource_manager.allowed_child_tiers_for_role(panel_role))
        if panel_role == ROLE_USER:
            limits['max_sub_users'] = 0
            limits['allow_over_reselling'] = False
        for role_key, field_name in resource_manager.TIER_LIMIT_FIELD.items():
            if role_key not in allowed_sub:
                limits[field_name] = 0
        return limits

    @app.route('/users', methods=('GET', 'POST'))
    def users_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        if is_tenant:
            desc_ids = resource_manager.get_descendant_user_ids(g.user.id, include_self=False)
            users = SystemUser.query.filter(SystemUser.id.in_(desc_ids)).order_by(SystemUser.id.desc()).all() if desc_ids else []
            all_ids = desc_ids | {g.user.id}
            hosts = Host.query.filter(Host.user_id.in_(all_ids)).all()
            account_summary = resource_manager.get_account_usage_summary(g.user)
        else:
            users = SystemUser.query.order_by(SystemUser.id.desc()).all()
            hosts = Host.query.all()
            account_summary = None

        parent_lookup = {u.id: u.username for u in SystemUser.query.with_entities(SystemUser.id, SystemUser.username).all()}
        user_summaries = {u.id: resource_manager.get_account_usage_summary(u) for u in users}
        allowed_tiers = resource_manager.allowed_child_tiers_for_role(g.user_role)
        if is_tenant:
            packages = HostingPackage.query.filter_by(owner_user_id=g.user.id).order_by(HostingPackage.name.asc()).all()
        else:
            packages = HostingPackage.query.order_by(HostingPackage.owner_user_id.is_(None).desc(), HostingPackage.name.asc()).all()
        return render_template(
            'users.html',
            users=users,
            hosts=hosts,
            packages=packages,
            package_lookup={p.id: p.name for p in HostingPackage.query.with_entities(HostingPackage.id, HostingPackage.name).all()},
            packages_json=[p.to_dict() for p in packages],
            account_summary=account_summary,
            user_summaries=user_summaries,
            parent_lookup=parent_lookup,
            allowed_tiers=allowed_tiers,
            role_labels=TENANT_ROLE_LABELS,
            burst_max_percent=resource_manager.BURST_MAX_PERCENT,
        )

    def _validate_package_for_actor(panel_role, limits, is_tenant):
        allowed_tiers = resource_manager.allowed_child_tiers_for_role(g.user_role)
        if panel_role not in allowed_tiers:
            return False, f"Your role ({g.user_role}) is not permitted to create packages for '{panel_role}'."
        if is_tenant:
            if limits['can_edit_nginx'] and not getattr(g.user, 'can_edit_nginx', False):
                return False, 'Your account cannot enable Nginx Config Edit on packages.'
            if limits['allow_over_reselling'] and not getattr(g.user, 'allow_over_reselling', False):
                return False, 'Your account cannot enable Over-Reselling on packages.'
            if limits['uplink_overselling'] and not getattr(g.user, 'uplink_overselling', False):
                return False, 'Your account cannot enable Uplink Overselling on packages.'
            if limits['iops_overselling'] and not getattr(g.user, 'iops_overselling', False):
                return False, 'Your account cannot enable IOPS Overselling on packages.'
            if limits['cpu_burst_enabled'] and not getattr(g.user, 'cpu_burst_enabled', False):
                return False, 'Your account cannot enable CPU Burst on packages.'
            if limits['ram_burst_enabled'] and not getattr(g.user, 'ram_burst_enabled', False):
                return False, 'Your account cannot enable RAM Burst on packages.'
            cap_fields = (
                'quota_limit_mb', 'max_traffic_mb', 'max_hosts', 'max_databases', 'max_db_users',
                'max_sub_users', 'max_users', 'max_resellers', 'max_master_resellers', 'max_alpha_resellers',
                'max_host_quota_mb', 'max_host_traffic_mb', 'max_host_speed_kbps', 'max_host_connections',
                'uplink_limit_kbps', 'iops_limit', 'io_limit_mb_s', 'cpu_limit_percent', 'ram_limit_mb',
            )
            for field in cap_fields:
                parent_cap = int(getattr(g.user, field, 0) or 0)
                child_val = int(limits.get(field, 0) or 0)
                if parent_cap > 0 and (child_val == 0 or child_val > parent_cap):
                    return False, f"Package value for '{field}' exceeds your account limit ({parent_cap})."
        return True, None

    @app.route('/packages/create', methods=['POST'])
    def create_package():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))

        def _err(msg, status=400):
            if wants_json:
                return jsonify({'ok': False, 'error': msg}), status
            flash(msg, 'error')
            return redirect(url_for('users_page'))

        is_tenant = getattr(g, 'is_tenant', False)
        data = _req_payload()
        name = (data.get('name') or '').strip()
        description = (data.get('description') or '').strip()[:255]
        panel_role = normalize_tenant_role(data.get('panel_role', ROLE_USER))
        panel_access_enabled = _is_truthy(data.get('panel_access_enabled'))
        if not name or len(name) > 80:
            return _err('Package name is required (max 80 characters).')

        limits = _zero_inapplicable_tier_limits(panel_role, _extract_tenant_limits_from_form(data))
        ok, err_msg = _validate_package_for_actor(panel_role, limits, is_tenant)
        if not ok:
            return _err(err_msg, status=403)

        pkg = HostingPackage(
            name=name,
            description=description,
            owner_user_id=g.user.id if is_tenant else None,
            panel_role=panel_role,
            panel_access_enabled=panel_access_enabled,
            can_edit_nginx=limits['can_edit_nginx'],
            allow_over_reselling=limits['allow_over_reselling'],
            quota_limit_mb=limits['quota_limit_mb'],
            max_traffic_mb=limits['max_traffic_mb'],
            max_hosts=limits['max_hosts'],
            max_databases=limits['max_databases'],
            max_db_users=limits['max_db_users'],
            max_sub_users=limits['max_sub_users'],
            max_users=limits['max_users'],
            max_resellers=limits['max_resellers'],
            max_master_resellers=limits['max_master_resellers'],
            max_alpha_resellers=limits['max_alpha_resellers'],
            max_host_quota_mb=limits['max_host_quota_mb'],
            max_host_traffic_mb=limits['max_host_traffic_mb'],
            max_host_speed_kbps=limits['max_host_speed_kbps'],
            max_host_connections=limits['max_host_connections'],
            uplink_limit_kbps=limits['uplink_limit_kbps'],
            uplink_overselling=limits['uplink_overselling'],
            iops_limit=limits['iops_limit'],
            iops_overselling=limits['iops_overselling'],
            io_limit_mb_s=limits['io_limit_mb_s'],
            cpu_limit_percent=limits['cpu_limit_percent'],
            cpu_burst_enabled=limits['cpu_burst_enabled'],
            ram_limit_mb=limits['ram_limit_mb'],
            ram_burst_enabled=limits['ram_burst_enabled'],
        )
        db.session.add(pkg)
        db.session.commit()
        audit.log_action('package.create', resource_type='package', resource_id=str(pkg.id), details={'name': pkg.name, 'tier': pkg.panel_role})
        msg = f"Package '{pkg.name}' created successfully."
        if wants_json:
            return jsonify({'ok': True, 'message': msg, 'package': pkg.to_dict()}), 200
        flash(msg, 'success')
        return redirect(url_for('users_page'))

    @app.route('/packages/<int:pkg_id>/edit', methods=['POST'])
    def edit_package(pkg_id):
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))

        def _err(msg, status=400):
            if wants_json:
                return jsonify({'ok': False, 'error': msg}), status
            flash(msg, 'error')
            return redirect(url_for('users_page'))

        is_tenant = getattr(g, 'is_tenant', False)
        pkg = HostingPackage.query.get(pkg_id)
        if not pkg or (is_tenant and pkg.owner_user_id != g.user.id):
            return _err('Package not found or access denied.', status=404)

        data = _req_payload()
        name = (data.get('name') or '').strip()
        description = (data.get('description') or '').strip()[:255]
        panel_role = normalize_tenant_role(data.get('panel_role', pkg.panel_role or ROLE_USER))
        panel_access_enabled = _is_truthy(data.get('panel_access_enabled'))
        if not name or len(name) > 80:
            return _err('Package name is required (max 80 characters).')

        limits = _zero_inapplicable_tier_limits(panel_role, _extract_tenant_limits_from_form(data))
        ok, err_msg = _validate_package_for_actor(panel_role, limits, is_tenant)
        if not ok:
            return _err(err_msg, status=403)

        pkg.name = name
        pkg.description = description
        pkg.panel_role = panel_role
        pkg.panel_access_enabled = panel_access_enabled
        pkg.can_edit_nginx = limits['can_edit_nginx']
        pkg.allow_over_reselling = limits['allow_over_reselling']
        pkg.quota_limit_mb = limits['quota_limit_mb']
        pkg.max_traffic_mb = limits['max_traffic_mb']
        pkg.max_hosts = limits['max_hosts']
        pkg.max_databases = limits['max_databases']
        pkg.max_db_users = limits['max_db_users']
        pkg.max_sub_users = limits['max_sub_users']
        pkg.max_users = limits['max_users']
        pkg.max_resellers = limits['max_resellers']
        pkg.max_master_resellers = limits['max_master_resellers']
        pkg.max_alpha_resellers = limits['max_alpha_resellers']
        pkg.max_host_quota_mb = limits['max_host_quota_mb']
        pkg.max_host_traffic_mb = limits['max_host_traffic_mb']
        pkg.max_host_speed_kbps = limits['max_host_speed_kbps']
        pkg.max_host_connections = limits['max_host_connections']
        pkg.uplink_limit_kbps = limits['uplink_limit_kbps']
        pkg.uplink_overselling = limits['uplink_overselling']
        pkg.iops_limit = limits['iops_limit']
        pkg.iops_overselling = limits['iops_overselling']
        pkg.io_limit_mb_s = limits['io_limit_mb_s']
        pkg.cpu_limit_percent = limits['cpu_limit_percent']
        pkg.cpu_burst_enabled = limits['cpu_burst_enabled']
        pkg.ram_limit_mb = limits['ram_limit_mb']
        pkg.ram_burst_enabled = limits['ram_burst_enabled']
        db.session.commit()
        audit.log_action('package.update', resource_type='package', resource_id=str(pkg.id), details={'name': pkg.name, 'tier': pkg.panel_role})
        msg = f"Package '{pkg.name}' updated successfully."
        if wants_json:
            return jsonify({'ok': True, 'message': msg, 'package': pkg.to_dict()}), 200
        flash(msg, 'success')
        return redirect(url_for('users_page'))

    @app.route('/packages/<int:pkg_id>/delete', methods=['POST'])
    def delete_package(pkg_id):
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))

        is_tenant = getattr(g, 'is_tenant', False)
        pkg = HostingPackage.query.get(pkg_id)
        if not pkg or (is_tenant and pkg.owner_user_id != g.user.id):
            msg = 'Package not found or access denied.'
            if wants_json:
                return jsonify({'ok': False, 'error': msg}), 404
            flash(msg, 'error')
            return redirect(url_for('users_page'))

        pname = pkg.name
        # Preserve existing effective limits on assigned accounts, just detach the package link
        SystemUser.query.filter_by(package_id=pkg.id).update({'package_id': None})
        db.session.delete(pkg)
        db.session.commit()
        audit.log_action('package.delete', resource_type='package', resource_id=str(pkg_id), details={'name': pname})
        msg = f"Package '{pname}' deleted."
        if wants_json:
            return jsonify({'ok': True, 'message': msg}), 200
        flash(msg, 'success')
        return redirect(url_for('users_page'))

    @app.route('/users/new', methods=['GET'])
    def new_user_page():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        allowed_tiers = resource_manager.allowed_child_tiers_for_role(g.user_role)
        if not allowed_tiers:
            flash('Your role does not allow creating sub-accounts.', 'error')
            return redirect(url_for('users_page'))
        account_summary = resource_manager.get_account_usage_summary(g.user) if is_tenant else None
        parent_options = (
            SystemUser.query.filter(SystemUser.panel_role != ROLE_USER).order_by(SystemUser.username.asc()).all()
            if not is_tenant else []
        )
        packages = (
            HostingPackage.query.filter_by(owner_user_id=g.user.id).order_by(HostingPackage.name.asc()).all()
            if is_tenant
            else HostingPackage.query.order_by(HostingPackage.owner_user_id.is_(None).desc(), HostingPackage.name.asc()).all()
        )
        return render_template(
            'user_form.html',
            mode='create',
            target_user=None,
            target_summary=None,
            account_summary=account_summary,
            allowed_tiers=allowed_tiers,
            parent_options=parent_options,
            packages=packages,
            packages_json=[p.to_dict() for p in packages],
            role_labels=TENANT_ROLE_LABELS,
            burst_max_percent=resource_manager.BURST_MAX_PERCENT,
        )

    @app.route('/users/<int:user_id>/edit', methods=['GET'])
    def edit_user_page(user_id):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        target_user = SystemUser.query.get(user_id)
        if not target_user or not resource_manager.can_manage_user(g.user, is_tenant, target_user):
            flash('User not found or access denied.', 'error')
            return redirect(url_for('users_page'))
        allowed_tiers = resource_manager.allowed_child_tiers_for_role(g.user_role)
        account_summary = resource_manager.get_account_usage_summary(g.user, exclude_child_id=target_user.id) if is_tenant else None
        target_summary = resource_manager.get_account_usage_summary(target_user)
        desc_ids = resource_manager.get_descendant_user_ids(target_user.id, include_self=True)
        parent_options = (
            SystemUser.query.filter(
                SystemUser.panel_role != ROLE_USER,
                ~SystemUser.id.in_(desc_ids),
            ).order_by(SystemUser.username.asc()).all()
            if not is_tenant else []
        )
        packages = (
            HostingPackage.query.filter_by(owner_user_id=g.user.id).order_by(HostingPackage.name.asc()).all()
            if is_tenant
            else HostingPackage.query.order_by(HostingPackage.owner_user_id.is_(None).desc(), HostingPackage.name.asc()).all()
        )
        return render_template(
            'user_form.html',
            mode='edit',
            target_user=target_user,
            target_summary=target_summary,
            account_summary=account_summary,
            allowed_tiers=allowed_tiers,
            parent_options=parent_options,
            packages=packages,
            packages_json=[p.to_dict() for p in packages],
            role_labels=TENANT_ROLE_LABELS,
            burst_max_percent=resource_manager.BURST_MAX_PERCENT,
        )

    @app.route('/create_user', methods=['POST'])
    def create_user():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))

        def _err(msg, status=400):
            if wants_json:
                return jsonify({'ok': False, 'error': msg}), status
            flash(msg, 'error')
            return redirect(url_for('new_user_page'))

        is_tenant = getattr(g, 'is_tenant', False)
        data = _req_payload()
        username = (data.get('username') or '').strip()
        password = data.get('password') or ''
        panel_password = (data.get('panel_password') or '').strip()
        email = (data.get('email') or '').strip() or None
        resource_mode = (data.get('resource_mode') or 'custom').strip().lower()
        assigned_pkg = None
        if resource_mode == 'package':
            raw_pkg_id = str(data.get('package_id') or '').strip()
            if not raw_pkg_id.isdigit():
                return _err('Please select a valid hosting package or switch to Custom Resources.')
            assigned_pkg = HostingPackage.query.get(int(raw_pkg_id))
            if not assigned_pkg or (is_tenant and assigned_pkg.owner_user_id != g.user.id):
                return _err('Selected hosting package was not found or access denied.', status=404)
            panel_role = normalize_tenant_role(assigned_pkg.panel_role or ROLE_USER)
            panel_access_enabled = bool(assigned_pkg.panel_access_enabled)
            limits = _limits_from_package(assigned_pkg)
        else:
            panel_role = normalize_tenant_role(data.get('panel_role', ROLE_USER))
            panel_access_enabled = _is_truthy(data.get('panel_access_enabled'))
            limits = _extract_tenant_limits_from_form(data)

        if not is_valid_system_username(username):
            return _err('Invalid or reserved username')
        if Admin.query.filter_by(username=username).first():
            return _err('Username is already reserved by a panel administrator.')
        if SystemUser.query.filter_by(username=username).first():
            return _err(f"User '{username}' already exists.")
        if not password:
            return _err('Password is required')
        if not is_strong_password(password, min_length=10):
            return _err('Password must be at least 10 characters and include letters and numbers')
        if panel_password and not is_strong_password(panel_password, min_length=10):
            return _err('Panel password must be at least 10 characters and include letters and numbers')
        if email and not is_valid_email(email):
            return _err('Invalid email address')

        allowed_tiers = resource_manager.allowed_child_tiers_for_role(g.user_role)
        if panel_role not in allowed_tiers:
            return _err(f"Your role ({g.user_role}) is not permitted to create '{panel_role}' accounts.", status=403)

        limits = _zero_inapplicable_tier_limits(panel_role, limits)

        parent_id = None
        if is_tenant:
            ok_alloc, alloc_err = resource_manager.validate_child_allocation(g.user, panel_role, limits)
            if not ok_alloc:
                return _err(alloc_err)
            parent_id = g.user.id
        else:
            raw_pid = str(data.get('parent_id') or '').strip()
            if raw_pid.isdigit():
                p_obj = SystemUser.query.get(int(raw_pid))
                if not p_obj:
                    return _err('Selected parent reseller does not exist.')
                p_allowed = resource_manager.allowed_child_tiers_for_role(getattr(p_obj, 'panel_role', ROLE_USER))
                if panel_role not in p_allowed:
                    return _err(f"Parent account '{p_obj.username}' ({role_label(p_obj.panel_role)}) cannot own a '{role_label(panel_role)}' account.")
                parent_id = p_obj.id

        success, msg = user_host_manager.create_system_user(username, password)
        if success:
            effective_panel_pw = panel_password or password
            new_user = SystemUser(
                username=username,
                home_dir=f"/home/{username}",
                parent_id=parent_id,
                package_id=assigned_pkg.id if assigned_pkg else None,
                panel_role=panel_role,
                panel_access_enabled=panel_access_enabled,
                panel_password_hash=generate_password_hash(effective_panel_pw) if panel_access_enabled else None,
                can_edit_nginx=limits['can_edit_nginx'],
                allow_over_reselling=limits['allow_over_reselling'],
                quota_limit_mb=limits['quota_limit_mb'],
                max_hosts=limits['max_hosts'],
                max_databases=limits['max_databases'],
                max_db_users=limits['max_db_users'],
                max_sub_users=limits['max_sub_users'],
                max_users=limits['max_users'],
                max_resellers=limits['max_resellers'],
                max_master_resellers=limits['max_master_resellers'],
                max_alpha_resellers=limits['max_alpha_resellers'],
                max_traffic_mb=limits['max_traffic_mb'],
                max_host_quota_mb=limits['max_host_quota_mb'],
                max_host_traffic_mb=limits['max_host_traffic_mb'],
                max_host_speed_kbps=limits['max_host_speed_kbps'],
                max_host_connections=limits['max_host_connections'],
                uplink_limit_kbps=limits['uplink_limit_kbps'],
                uplink_overselling=limits['uplink_overselling'],
                iops_limit=limits['iops_limit'],
                iops_overselling=limits['iops_overselling'],
                email=email,
                cpu_limit_percent=limits['cpu_limit_percent'],
                cpu_burst_enabled=limits['cpu_burst_enabled'],
                ram_limit_mb=limits['ram_limit_mb'],
                ram_burst_enabled=limits['ram_burst_enabled'],
                io_limit_mb_s=limits['io_limit_mb_s'],
            )
            db.session.add(new_user)
            db.session.commit()

            count = 0
            if not is_tenant:
                discovered_hosts = user_host_manager.scan_existing_hosts(username)
                for h in discovered_hosts:
                    if not Host.query.filter_by(domain=h['domain']).first():
                        db.session.add(Host(
                            domain=h['domain'],
                            php_version=h['php_version'],
                            root_dir=h['root_dir'],
                            user_id=new_user.id
                        ))
                        count += 1
                db.session.commit()

            audit.log_action(
                'user.create',
                resource_type='system_user',
                resource_id=username,
                details={
                    'panel_role': panel_role,
                    'panel_access_enabled': panel_access_enabled,
                    'package_id': new_user.package_id,
                    'parent_id': parent_id,
                    'quota_mb': limits['quota_limit_mb'],
                    'max_hosts': limits['max_hosts'],
                    'max_databases': limits['max_databases'],
                    'max_users': limits['max_users'],
                    'max_resellers': limits['max_resellers'],
                    'max_master_resellers': limits['max_master_resellers'],
                    'max_alpha_resellers': limits['max_alpha_resellers'],
                    'uplink_limit_kbps': limits['uplink_limit_kbps'],
                    'uplink_overselling': limits['uplink_overselling'],
                    'iops_limit': limits['iops_limit'],
                    'iops_overselling': limits['iops_overselling'],
                    'cpu_limit_percent': limits['cpu_limit_percent'],
                    'cpu_burst_enabled': limits['cpu_burst_enabled'],
                    'ram_limit_mb': limits['ram_limit_mb'],
                    'ram_burst_enabled': limits['ram_burst_enabled'],
                    'can_edit_nginx': limits['can_edit_nginx'],
                    'allow_over_reselling': limits['allow_over_reselling'],
                },
            )
            extra = f" Discovered {count} existing site(s)." if count else ""
            ok_msg = f"Account '{username}' ({role_label(panel_role)}) created successfully.{extra}"
            if wants_json:
                return jsonify({
                    'ok': True,
                    'user_id': new_user.id,
                    'message': ok_msg,
                    'redirect': url_for('users_page'),
                }), 200
            flash(ok_msg, 'success')
            return redirect(url_for('users_page'))
        return _err(f'Error: {msg}', status=500)

    @app.route('/edit_user/<int:user_id>', methods=['POST'])
    def edit_user(user_id):
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))

        def _err(msg, status=400):
            if wants_json:
                return jsonify({'ok': False, 'error': msg}), status
            flash(msg, 'error')
            return redirect(url_for('edit_user_page', user_id=user_id))

        is_tenant = getattr(g, 'is_tenant', False)
        user = SystemUser.query.get(user_id)
        if not user or not resource_manager.can_manage_user(g.user, is_tenant, user):
            return _err('User not found or access denied.', status=403)

        data = _req_payload()
        password = data.get('password') or ''
        panel_password = (data.get('panel_password') or '').strip()
        email = (data.get('email') or '').strip() or None
        resource_mode = (data.get('resource_mode') or 'custom').strip().lower()
        confirm_rescale = _is_truthy(data.get('confirm_rescale'))
        assigned_pkg = None
        if resource_mode == 'package':
            raw_pkg_id = str(data.get('package_id') or '').strip()
            if not raw_pkg_id.isdigit():
                return _err('Please select a valid hosting package or switch to Custom Resources.')
            assigned_pkg = HostingPackage.query.get(int(raw_pkg_id))
            if not assigned_pkg or (is_tenant and assigned_pkg.owner_user_id != g.user.id):
                return _err('Selected hosting package was not found or access denied.', status=404)
            panel_role = normalize_tenant_role(assigned_pkg.panel_role or ROLE_USER)
            panel_access_enabled = bool(assigned_pkg.panel_access_enabled)
            limits = _limits_from_package(assigned_pkg)
        else:
            panel_role = normalize_tenant_role(data.get('panel_role', getattr(user, 'panel_role', ROLE_USER)))
            panel_access_enabled = _is_truthy(data.get('panel_access_enabled'))
            limits = _extract_tenant_limits_from_form(data)

        if password and not is_strong_password(password, min_length=10):
            return _err('Password must be at least 10 characters and include letters and numbers')
        if panel_password and not is_strong_password(panel_password, min_length=10):
            return _err('Panel password must be at least 10 characters and include letters and numbers')
        if email and not is_valid_email(email):
            return _err('Invalid email address')

        allowed_tiers = resource_manager.allowed_child_tiers_for_role(g.user_role)
        if panel_role not in allowed_tiers:
            return _err(f"Your role ({g.user_role}) cannot assign role '{panel_role}'.", status=403)

        # Prevent downgrading a reseller if it already owns children whose tiers require a higher role
        new_child_allowed = set(resource_manager.allowed_child_tiers_for_role(panel_role))
        existing_children = SystemUser.query.filter_by(parent_id=user.id).all()
        for child in existing_children:
            c_role = normalize_tenant_role(getattr(child, 'panel_role', ROLE_USER))
            if c_role not in new_child_allowed:
                return _err(
                    f"Cannot change tier to '{role_label(panel_role)}' while '{user.username}' owns child account "
                    f"'{child.username}' ({role_label(c_role)})."
                )

        # Require a password when enabling web panel login on an account that has no panel password yet
        if panel_access_enabled and not user.panel_password_hash and not panel_password and not password:
            return _err('Set a Web Panel Password (or SFTP password) when enabling Web Panel Login for the first time.')

        limits = _zero_inapplicable_tier_limits(panel_role, limits)

        if is_tenant:
            parent_ref = SystemUser.query.get(user.parent_id) if user.parent_id else g.user
            ok_alloc, alloc_err = resource_manager.validate_child_allocation(
                parent_ref or g.user, panel_role, limits, exclude_child_id=user.id
            )
            if not ok_alloc:
                return _err(alloc_err)
        else:
            raw_pid = str(data.get('parent_id') or '').strip()
            new_parent_id_candidate = user.parent_id
            if 'parent_id' in data:
                if raw_pid == '':
                    new_parent_id_candidate = None
                elif raw_pid.isdigit():
                    new_pid = int(raw_pid)
                    desc_ids = resource_manager.get_descendant_user_ids(user.id, include_self=True)
                    p_obj = SystemUser.query.get(new_pid)
                    if not p_obj or new_pid in desc_ids:
                        return _err('Invalid parent reseller selection (would create a cycle or missing account).')
                    if panel_role not in resource_manager.allowed_child_tiers_for_role(getattr(p_obj, 'panel_role', ROLE_USER)):
                        return _err(f"Parent account '{p_obj.username}' ({role_label(p_obj.panel_role)}) cannot own a '{role_label(panel_role)}' account.")
                    new_parent_id_candidate = new_pid

        # Level A HARD CHECK: actual consumed resources across entire subtree (own hosts + descendants + their hosts)
        usage_errors = resource_manager.validate_actual_usage_fits(user, limits)
        if usage_errors:
            err_msg = ' '.join(usage_errors)
            if wants_json:
                return jsonify({'ok': False, 'error': err_msg, 'usage_errors': usage_errors}), 400
            flash(err_msg, 'error')
            return redirect(url_for('edit_user_page', user_id=user_id))

        # Level B CASCADING RESCALE CHECK: allocated limits exceeding the new cap require confirmation
        rescale_plan = resource_manager.build_cascade_rescale_plan(user, limits)
        if rescale_plan['changes'] and not confirm_rescale:
            warn_msg = (
                f"The new limits fit actual usage, but existing allocated limits exceed them across "
                f"{rescale_plan['affected_users']} sub-account(s) and {rescale_plan['affected_hosts']} host(s) "
                f"({len(rescale_plan['changes'])} adjustment(s)). Confirm to rescale and redistribute automatically."
            )
            if wants_json:
                return jsonify({
                    'ok': False,
                    'needs_rescale_confirmation': True,
                    'error': warn_msg,
                    'message': warn_msg,
                    'changes': rescale_plan['changes'],
                    'affected_users': rescale_plan['affected_users'],
                    'affected_hosts': rescale_plan['affected_hosts'],
                    'total_changes': len(rescale_plan['changes']),
                }), 409
            flash(warn_msg, 'error')
            return redirect(url_for('edit_user_page', user_id=user_id))

        if not is_tenant and 'parent_id' in data:
            user.parent_id = new_parent_id_candidate

        old_uplink = (user.uplink_limit_kbps or 0, bool(user.uplink_overselling))
        old_iops = (user.iops_limit or 0, bool(user.iops_overselling))

        success, msg = user_host_manager.update_system_user(
            user.username, password, email,
            limits['quota_limit_mb'], limits['cpu_limit_percent'], limits['ram_limit_mb'], limits['io_limit_mb_s']
        )
        if success:
            user.email = email
            user.package_id = assigned_pkg.id if assigned_pkg else None
            user.panel_role = panel_role
            user.panel_access_enabled = panel_access_enabled
            if panel_password:
                user.panel_password_hash = generate_password_hash(panel_password)
            elif panel_access_enabled and not user.panel_password_hash and password:
                user.panel_password_hash = generate_password_hash(password)
            user.can_edit_nginx = limits['can_edit_nginx']
            user.allow_over_reselling = limits['allow_over_reselling']
            user.quota_limit_mb = limits['quota_limit_mb']
            user.max_hosts = limits['max_hosts']
            user.max_databases = limits['max_databases']
            user.max_db_users = limits['max_db_users']
            user.max_sub_users = limits['max_sub_users']
            user.max_users = limits['max_users']
            user.max_resellers = limits['max_resellers']
            user.max_master_resellers = limits['max_master_resellers']
            user.max_alpha_resellers = limits['max_alpha_resellers']
            user.max_traffic_mb = limits['max_traffic_mb']
            user.max_host_quota_mb = limits['max_host_quota_mb']
            user.max_host_traffic_mb = limits['max_host_traffic_mb']
            user.max_host_speed_kbps = limits['max_host_speed_kbps']
            user.max_host_connections = limits['max_host_connections']
            user.uplink_limit_kbps = limits['uplink_limit_kbps']
            user.uplink_overselling = limits['uplink_overselling']
            user.iops_limit = limits['iops_limit']
            user.iops_overselling = limits['iops_overselling']
            user.cpu_limit_percent = limits['cpu_limit_percent']
            user.cpu_burst_enabled = limits['cpu_burst_enabled']
            user.ram_limit_mb = limits['ram_limit_mb']
            user.ram_burst_enabled = limits['ram_burst_enabled']
            user.io_limit_mb_s = limits['io_limit_mb_s']
            # Apply confirmed cascading rescale atomically inside the same transaction
            rescaled_u, rescaled_h = 0, 0
            if rescale_plan['changes'] and confirm_rescale:
                rescaled_u, rescaled_h = resource_manager.apply_cascade_rescale_plan(
                    rescale_plan, user_host_manager_mod=None
                )
            db.session.commit()

            # Sync OS/Nginx limits best-effort after the DB transaction is committed
            if rescale_plan['changes'] and confirm_rescale:
                resource_manager.sync_cascade_rescale_plan(rescale_plan, user_host_manager_mod=user_host_manager)

            # Rebalance/clamp user's own hosts if uplink or IOPS policy changed
            new_uplink = (user.uplink_limit_kbps or 0, bool(user.uplink_overselling))
            new_iops = (user.iops_limit or 0, bool(user.iops_overselling))
            if (new_uplink != old_uplink or new_iops != old_iops) and not (rescale_plan['changes'] and confirm_rescale):
                resource_manager.rebalance_divided_resources_for_user(
                    user,
                    user_host_manager_mod=user_host_manager,
                    force_equal_uplink=(new_uplink != old_uplink and (user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling),
                    force_equal_iops=(new_iops != old_iops and (user.iops_limit or 0) > 0 and not user.iops_overselling),
                )
                db.session.commit()

            if rescaled_u or rescaled_h:
                audit.log_action(
                    'user.cascade_rescale',
                    resource_type='system_user',
                    resource_id=user.username,
                    details={
                        'affected_users': rescaled_u,
                        'affected_hosts': rescaled_h,
                        'total_changes': len(rescale_plan['changes']),
                    },
                )

            audit.log_action(
                'user.edit',
                resource_type='system_user',
                resource_id=user.username,
                details={
                    'panel_role': panel_role,
                    'panel_access_enabled': panel_access_enabled,
                    'package_id': user.package_id,
                    'quota_mb': limits['quota_limit_mb'],
                    'uplink_limit_kbps': limits['uplink_limit_kbps'],
                    'uplink_overselling': limits['uplink_overselling'],
                    'iops_limit': limits['iops_limit'],
                    'iops_overselling': limits['iops_overselling'],
                    'cpu_burst_enabled': limits['cpu_burst_enabled'],
                    'ram_burst_enabled': limits['ram_burst_enabled'],
                },
            )
            ok_msg = f"Account '{user.username}' updated successfully."
            if wants_json:
                return jsonify({
                    'ok': True,
                    'user_id': user.id,
                    'message': ok_msg,
                    'redirect': url_for('users_page'),
                }), 200
            flash(ok_msg, 'success')
            return redirect(url_for('users_page'))
        return _err(f'Update failed: {msg}', status=500)

    @app.route('/suspend_user/<int:user_id>', methods=['POST'])
    def suspend_user(user_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        user = SystemUser.query.get(user_id)
        if not user or not resource_manager.can_manage_user(g.user, is_tenant, user):
            flash('User not found or access denied.', 'error')
            return redirect(url_for('users_page'))
        
        action = request.form.get('action')
        
        if action == 'suspend':
            if not user.is_suspended:
                user_host_manager.suspend_system_user(user.username)
                hosts = Host.query.filter_by(user_id=user.id).all()
                for h in hosts:
                    user_host_manager.suspend_host(h.domain, 'account_suspended')
                    h.is_suspended = True
                    h.suspension_reason = 'account_suspended'
                
                user.is_suspended = True
                user.suspension_reason = 'manual'
                db.session.commit()
                audit.log_action('user.suspend', resource_type='system_user', resource_id=user.username)
                flash(f'User {user.username} and all hosts suspended.', 'success')
                
        elif action == 'unsuspend':
            if user.is_suspended:
                user_host_manager.unsuspend_system_user(user.username)
                hosts = Host.query.filter_by(user_id=user.id).all()
                for h in hosts:
                    if h.suspension_reason == 'account_suspended':
                        user_host_manager.unsuspend_host(
                            h.domain, h.php_version, user.home_dir, 
                            h.speed_limit_kbps or 0, h.max_concurrent_connections or 10,
                            host_type=h.host_type or 'php',
                            template=h.template or 'default',
                            max_body_size_mb=h.nginx_max_body_size_mb or 0,
                            client_body_timeout=h.nginx_client_body_timeout or 0,
                            client_header_timeout=h.nginx_client_header_timeout or 0,
                            keepalive_timeout=h.nginx_keepalive_timeout or 0
                        )
                        h.is_suspended = False
                        h.suspension_reason = None
                
                user.is_suspended = False
                user.suspension_reason = None
                db.session.commit()
                audit.log_action('user.unsuspend', resource_type='system_user', resource_id=user.username)
                flash(f'User {user.username} unsuspended.', 'success')
                
        return redirect(url_for('users_page'))

    @app.route('/delete_user/<int:user_id>', methods=['POST'])
    def delete_user(user_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        user = SystemUser.query.get(user_id)
        if not user or not resource_manager.can_manage_user(g.user, is_tenant, user):
            flash('User not found or access denied.', 'error')
            return redirect(url_for('users_page'))

        if SystemUser.query.filter_by(parent_id=user.id).first():
            flash(f"Cannot delete '{user.username}' while they still own sub-accounts. Remove sub-accounts first.", 'error')
            return redirect(url_for('users_page'))

        # 1. Delete all hosts & app metadata
        hosts = Host.query.filter_by(user_id=user.id).all()
        for h in hosts:
            InstalledApp.query.filter_by(host_id=h.id).delete()
            user_host_manager.delete_host_system(h.domain, h.php_version, user.username)
            db.session.delete(h)

        # 2. Clean up owned MySQL DBs / DB users if MySQL is active
        owned_dbs = TenantDatabase.query.filter_by(owner_user_id=user.id).all()
        for td in owned_dbs:
            try:
                mysql_manager.delete_database(td.db_name)
            except Exception:
                pass
            db.session.delete(td)
        owned_dbu = TenantDatabaseUser.query.filter_by(owner_user_id=user.id).all()
        for tdu in owned_dbu:
            try:
                mysql_manager.delete_user(tdu.db_username, host=tdu.db_host)
            except Exception:
                pass
            db.session.delete(tdu)

        # 3. Delete system user
        success, msg = user_host_manager.delete_system_user_complete(user.username, user.home_dir)
        
        if success:
            uname = user.username
            db.session.delete(user)
            db.session.commit()
            audit.log_action('user.delete', resource_type='system_user', resource_id=uname)
            flash(f'User {uname} deleted completely.', 'success')
        else:
            db.session.rollback()
            flash(f'Error deleting user: {msg}', 'error')
            
        return redirect(url_for('users_page'))

    def _is_local_mysql_active():
        conn, _err = mysql_manager.get_connection()
        if conn:
            try:
                conn.close()
            except Exception:
                pass
            return True
        return False

    def _prepare_app_install_db(owner_user, host, platform_id, data):
        """
        Validate & prepare DB credentials for an app installation.
        Returns (ok, db_config_or_None, db_mode, created_info_or_None, error_msg).
        """
        spec = app_installer.PLATFORMS_BY_ID.get(platform_id)
        if not spec:
            return False, None, 'none', None, f"Unknown platform: {platform_id}"
        if not spec['requires_mysql']:
            return True, None, 'none', None, None

        is_tenant = getattr(g, 'is_tenant', False)
        db_mode = (data.get('db_mode') or 'local_create').strip().lower()
        table_prefix = (data.get('table_prefix') or 'wp_').strip()
        local_active = _is_local_mysql_active()

        if db_mode == 'local_create':
            if not local_active:
                return False, None, db_mode, None, "Local MySQL is not active. Select 'External MySQL Server' instead."
            ok_d, err_d = resource_manager.validate_database_creation(owner_user)
            if not ok_d:
                return False, None, db_mode, None, err_d
            ok_u, err_u = resource_manager.validate_db_user_creation(owner_user)
            if not ok_u:
                return False, None, db_mode, None, err_u

            slug = re.sub(r"[^a-z0-9]", "", platform_id.lower())[:6] or "app"
            rand_tag = secrets.token_hex(3)
            prefix = re.sub(r"[^a-zA-Z0-9_]", "_", owner_user.username)[:20]
            new_dbname = f"{prefix}_{slug}_{rand_tag}"
            new_dbuser = f"{prefix}_{slug}_{rand_tag}"[:32]
            new_dbpass = secrets.token_urlsafe(18) + "A1"

            ok_c, msg_c = mysql_manager.create_database(new_dbname)
            if not ok_c:
                return False, None, db_mode, None, f"Could not create MySQL database: {msg_c}"
            ok_cu, msg_cu = mysql_manager.create_user(new_dbuser, new_dbpass, host='localhost')
            if not ok_cu:
                mysql_manager.delete_database(new_dbname)
                return False, None, db_mode, None, f"Could not create MySQL user: {msg_cu}"
            ok_g, msg_g = mysql_manager.grant_privileges(new_dbname, new_dbuser, host='localhost', tenant_safe=True)
            if not ok_g:
                mysql_manager.delete_user(new_dbuser, host='localhost')
                mysql_manager.delete_database(new_dbname)
                return False, None, db_mode, None, f"Could not grant MySQL privileges: {msg_g}"

            db.session.add(TenantDatabase(db_name=new_dbname, owner_user_id=owner_user.id))
            db.session.add(TenantDatabaseUser(db_username=new_dbuser, db_host='localhost', owner_user_id=owner_user.id))
            db.session.commit()

            # Verify live connection with the newly created user before installing
            ok_t, msg_t = app_installer.test_mysql_connection('127.0.0.1', 3306, new_dbname, new_dbuser, new_dbpass, allow_local=True)
            if not ok_t:
                return False, None, db_mode, None, f"Newly created DB connection check failed: {msg_t}"

            cfg = {
                'host': '127.0.0.1',
                'port': 3306,
                'database': new_dbname,
                'user': new_dbuser,
                'password': new_dbpass,
                'table_prefix': table_prefix,
                'allow_local': True,
            }
            created_info = {'database': new_dbname, 'user': new_dbuser}
            return True, cfg, db_mode, created_info, None

        elif db_mode == 'local_existing':
            if not local_active:
                return False, None, db_mode, None, "Local MySQL is not active."
            db_name = (data.get('db_name') or '').strip()
            db_user = (data.get('db_user') or '').strip()
            db_pass = data.get('db_password') or ''
            if '@' in db_user:
                db_user, db_uhost = db_user.rsplit('@', 1)
            else:
                db_uhost = 'localhost'
            if is_tenant:
                if not resource_manager.can_manage_db(g.user, True, db_name):
                    return False, None, db_mode, None, "Access denied: you do not own the selected database."
                if not resource_manager.can_manage_db_user(g.user, True, db_user, db_uhost):
                    return False, None, db_mode, None, "Access denied: you do not own the selected database user."
            ok_t, msg_t = app_installer.test_mysql_connection('127.0.0.1', 3306, db_name, db_user, db_pass, allow_local=True)
            if not ok_t:
                return False, None, db_mode, None, msg_t
            cfg = {
                'host': '127.0.0.1',
                'port': 3306,
                'database': db_name,
                'user': db_user,
                'password': db_pass,
                'table_prefix': table_prefix,
                'allow_local': True,
            }
            return True, cfg, db_mode, None, None

        elif db_mode == 'external':
            db_host = (data.get('db_host') or '').strip()
            db_port = _parse_non_negative_int(data.get('db_port', 3306), default=3306, minimum=1, maximum=65535)
            db_name = (data.get('db_name') or '').strip()
            db_user = (data.get('db_user') or '').strip()
            db_pass = data.get('db_password') or ''
            ok_t, msg_t = app_installer.test_mysql_connection(db_host, db_port, db_name, db_user, db_pass, allow_local=False)
            if not ok_t:
                return False, None, db_mode, None, msg_t
            cfg = {
                'host': db_host,
                'port': db_port,
                'database': db_name,
                'user': db_user,
                'password': db_pass,
                'table_prefix': table_prefix,
                'allow_local': False,
            }
            return True, cfg, db_mode, None, None

        return False, None, db_mode, None, f"Unsupported database mode: {db_mode}"

    def _launch_app_install_task(host, owner_user, platform_id, subpath, overwrite, db_config, db_mode):
        import tempfile as _tf
        payload = {
            'host_id': host.id,
            'platform_id': platform_id,
            'domain': host.domain,
            'owner_username': owner_user.username,
            'host_public_dir': host.root_dir,
            'subpath': subpath or '/',
            'overwrite': bool(overwrite),
            'db_config': db_config,
            'db_mode': db_mode,
            'installed_by': getattr(g.user, 'username', 'unknown'),
        }
        fd, payload_path = _tf.mkstemp(prefix='lim_app_payload_', suffix='.json', dir=task_manager.LOG_DIR)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(payload, fh)
        os.chmod(payload_path, 0o600)

        script_path = os.path.join(app.root_path, 'run_app_install_task.py')
        cmd = [sys.executable, script_path, payload_path]
        task_id, err = task_manager.start_task(cmd, owner_key=_current_task_owner_key())
        if not task_id:
            try:
                os.unlink(payload_path)
            except OSError:
                pass
            return None, err
        return task_id, None

    @app.route('/api/apps/compatible', methods=['GET'])
    def api_apps_compatible():
        if 'user_id' not in session:
            return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
        php_version = (request.args.get('php_version') or '').strip()
        host_type = (request.args.get('host_type') or 'php').strip().lower()
        local_active = _is_local_mysql_active()
        platforms = app_installer.get_compatible_platforms(
            php_version=php_version,
            host_type=host_type,
            local_mysql_active=local_active,
        )
        # Return owned DBs & DB users for local_existing dropdown
        is_tenant = getattr(g, 'is_tenant', False)
        owned_dbs = []
        owned_db_users = []
        if local_active:
            if is_tenant:
                vis_dbs = resource_manager.get_visible_db_names(g.user, True) or set()
                vis_users = resource_manager.get_visible_db_users(g.user, True) or set()
                owned_dbs = sorted(vis_dbs)
                owned_db_users = sorted(f"{u}@{h}" for u, h in vis_users)
            else:
                dbs_l, _ = mysql_manager.list_databases()
                users_l, _ = mysql_manager.list_users()
                owned_dbs = sorted(dbs_l or [])
                owned_db_users = sorted(f"{u['User']}@{u['Host']}" for u in (users_l or []))
        return jsonify({
            'ok': True,
            'local_mysql_active': local_active,
            'platforms': platforms,
            'owned_databases': owned_dbs,
            'owned_db_users': owned_db_users,
        })

    @app.route('/api/apps/test-mysql', methods=['POST'])
    def api_apps_test_mysql():
        if 'user_id' not in session:
            return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
        rl_id = f"{'t' if getattr(g, 'is_tenant', False) else 'a'}:{getattr(g.user, 'id', 0)}:{request.remote_addr or '0.0.0.0'}"
        allowed_rl, retry_rl, _ = rate_limit.hit('mysql_test', rl_id)
        if not allowed_rl:
            return jsonify({'ok': False, 'error': f'Too many MySQL test attempts. Try again in {retry_rl}s.'}), 429
        data = _req_payload()
        is_tenant = getattr(g, 'is_tenant', False)
        db_mode = (data.get('db_mode') or 'external').strip().lower()
        local_active = _is_local_mysql_active()

        if db_mode == 'local_create':
            if not local_active:
                return jsonify({'ok': False, 'error': 'Local MySQL is not active on this server. Use External MySQL instead.'}), 400
            if is_tenant:
                target_uid = data.get('owner_user_id')
                owner = SystemUser.query.get(int(target_uid)) if str(target_uid or '').isdigit() else g.user
                if not owner or owner.id not in resource_manager.get_descendant_user_ids(g.user.id, include_self=True):
                    return jsonify({'ok': False, 'error': 'Invalid target owner.'}), 403
                ok_d, err_d = resource_manager.validate_database_creation(owner)
                if not ok_d:
                    return jsonify({'ok': False, 'error': err_d}), 400
                ok_u, err_u = resource_manager.validate_db_user_creation(owner)
                if not ok_u:
                    return jsonify({'ok': False, 'error': err_u}), 400
            return jsonify({'ok': True, 'message': 'Local MySQL is active and quota is available for automatic database creation.'}), 200

        if db_mode == 'local_existing':
            if not local_active:
                return jsonify({'ok': False, 'error': 'Local MySQL is not active.'}), 400
            db_name = (data.get('db_name') or '').strip()
            db_user = (data.get('db_user') or '').strip()
            db_pass = data.get('db_password') or ''
            if '@' in db_user:
                db_user, db_uhost = db_user.rsplit('@', 1)
            else:
                db_uhost = 'localhost'
            if is_tenant:
                if not resource_manager.can_manage_db(g.user, True, db_name):
                    return jsonify({'ok': False, 'error': 'Access denied: you do not own that database.'}), 403
                if not resource_manager.can_manage_db_user(g.user, True, db_user, db_uhost):
                    return jsonify({'ok': False, 'error': 'Access denied: you do not own that database user.'}), 403
            ok_t, msg_t = app_installer.test_mysql_connection('127.0.0.1', 3306, db_name, db_user, db_pass, allow_local=True)
            return jsonify({'ok': ok_t, 'message': msg_t, 'error': None if ok_t else msg_t}), (200 if ok_t else 400)

        if db_mode == 'external':
            db_host = (data.get('db_host') or '').strip()
            db_port = _parse_non_negative_int(data.get('db_port', 3306), default=3306, minimum=1, maximum=65535)
            db_name = (data.get('db_name') or '').strip()
            db_user = (data.get('db_user') or '').strip()
            db_pass = data.get('db_password') or ''
            ok_t, msg_t = app_installer.test_mysql_connection(db_host, db_port, db_name, db_user, db_pass, allow_local=False)
            return jsonify({'ok': ok_t, 'message': msg_t, 'error': None if ok_t else msg_t}), (200 if ok_t else 400)

        return jsonify({'ok': False, 'error': 'Invalid db_mode'}), 400

    @app.route('/hosts/<int:host_id>/install_app', methods=['POST'])
    def install_host_app(host_id):
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if _wants_json_response() else redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            err = 'Host not found or access denied.'
            return (jsonify({'ok': False, 'error': err}), 403) if _wants_json_response() else redirect(url_for('hosts_page'))

        owner = SystemUser.query.get(host.user_id)
        if not owner:
            err = 'Host owner not found.'
            return (jsonify({'ok': False, 'error': err}), 400) if _wants_json_response() else redirect(url_for('hosts_page'))

        data = _req_payload()
        platform_id = (data.get('platform_id') or '').strip().lower()
        subpath = (data.get('subpath') or '/').strip() or '/'
        overwrite = str(data.get('overwrite') or '').lower() in ('true', '1', 'on', 'yes')

        if not is_valid_subpath(subpath):
            err = 'Invalid target subdirectory path.'
            return (jsonify({'ok': False, 'error': err}), 400) if _wants_json_response() else redirect(url_for('hosts_page'))

        spec = app_installer.PLATFORMS_BY_ID.get(platform_id)
        if not spec:
            err = 'Unknown software platform.'
            return (jsonify({'ok': False, 'error': err}), 400) if _wants_json_response() else redirect(url_for('hosts_page'))

        local_active = _is_local_mysql_active()
        compat = app_installer.check_platform_compatibility(spec, host.php_version, host.host_type, local_active)
        if not compat['compatible']:
            err = compat['reason'] or 'Platform is incompatible with this host.'
            return (jsonify({'ok': False, 'error': err}), 400) if _wants_json_response() else redirect(url_for('hosts_page'))

        ok_db, db_cfg, db_mode, created_info, err_db = _prepare_app_install_db(owner, host, platform_id, data)
        if not ok_db:
            return (jsonify({'ok': False, 'error': err_db}), 400) if _wants_json_response() else redirect(url_for('hosts_page'))

        task_id, err_t = _launch_app_install_task(host, owner, platform_id, subpath, overwrite, db_cfg, db_mode)
        if not task_id:
            return (jsonify({'ok': False, 'error': err_t}), 500) if _wants_json_response() else redirect(url_for('hosts_page'))

        audit.log_action(
            'app.install',
            resource_type='host',
            resource_id=host.domain,
            details={'platform': platform_id, 'subpath': subpath, 'db_mode': db_mode, 'created_db': created_info},
        )
        msg = f"Installing {spec['name']} on {host.domain}..."
        if _wants_json_response():
            return jsonify({'ok': True, 'task_id': task_id, 'message': msg, 'created_db': created_info}), 200
        flash(msg, 'info')
        return redirect(url_for('hosts_page'))

    @app.route('/hosts', methods=('GET', 'POST'))
    def hosts_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        if is_tenant:
            allowed_uids = resource_manager.get_descendant_user_ids(g.user.id, include_self=True)
            users = SystemUser.query.filter(SystemUser.id.in_(allowed_uids)).order_by(SystemUser.username.asc()).all()
            hosts = Host.query.filter(Host.user_id.in_(allowed_uids)).order_by(Host.id.desc()).all()
            account_summary = resource_manager.get_account_usage_summary(g.user)
        else:
            users = SystemUser.query.order_by(SystemUser.username.asc()).all()
            hosts = Host.query.order_by(Host.id.desc()).all()
            account_summary = None

        installed_php_versions = php_manager.get_installed_php_versions()
        # Sync SSL status from nginx config / cert files for each host
        ssl_changed = False
        for host in hosts:
            try:
                expiry_str, ssl_type = ssl_manager.get_domain_ssl_status(host.domain)
                if ssl_type and ssl_type not in ('No SSL', 'Config not found', 'Error checking'):
                    if not host.ssl_enabled or host.ssl_provider != ssl_type:
                        host.ssl_enabled = True
                        host.ssl_provider = ssl_type
                        ssl_changed = True
                        
                    parsed_expiry = None
                    if expiry_str and expiry_str != "Active":
                        try:
                            parsed_expiry = datetime.strptime(expiry_str.strip(), "%b %d %H:%M:%S %Y %Z")
                        except Exception:
                            pass
                            
                    if host.ssl_expiry != parsed_expiry:
                        host.ssl_expiry = parsed_expiry
                        ssl_changed = True
                elif ssl_type in ('No SSL', 'Config not found'):
                    if host.ssl_enabled:
                        host.ssl_enabled = False
                        host.ssl_provider = None
                        host.ssl_expiry = None
                        ssl_changed = True
            except Exception:
                pass
        if ssl_changed:
            try:
                db.session.commit()
            except Exception:
                db.session.rollback()

        host_ids = [h.id for h in hosts]
        installed_apps_map = {}
        if host_ids:
            for rec in InstalledApp.query.filter(InstalledApp.host_id.in_(host_ids)).order_by(InstalledApp.installed_at.desc()).all():
                installed_apps_map.setdefault(rec.host_id, []).append(rec)

        user_lookup = {u.id: u for u in users}
        cas = CertificateAuthority.query.all() if not is_tenant else []
        local_mysql_active = _is_local_mysql_active()
        return render_template(
            'hosts.html',
            users=users,
            hosts=hosts,
            user_lookup=user_lookup,
            php_versions=installed_php_versions,
            cas=cas,
            account_summary=account_summary,
            installed_apps_map=installed_apps_map,
            local_mysql_active=local_mysql_active,
            platforms_catalog=app_installer.PLATFORMS,
        )

    @app.route('/create_host', methods=['POST'])
    def create_host():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))

        is_tenant = getattr(g, 'is_tenant', False)
        data = _req_payload()
        domain = (data.get('domain') or '').strip().lower().rstrip('.')
        raw_user_id = data.get('user_id')
        if is_tenant and not raw_user_id:
            raw_user_id = str(g.user.id)
        php_version = (data.get('php_version') or '').strip()
        host_type = (data.get('host_type') or 'php').strip().lower()
        template = (data.get('template') or 'default').strip().lower()
        if host_type not in ('php', 'html'):
            host_type = 'php'
        if template not in ('default', 'wordpress', 'symfony', 'laravel'):
            template = 'default'

        def _err(msg, status=400):
            if wants_json:
                return jsonify({'ok': False, 'error': msg}), status
            flash(msg, 'error')
            return redirect(url_for('hosts_page'))

        if not domain or not raw_user_id or (host_type == 'php' and not php_version):
            return _err('Missing required fields.')
        if not is_valid_domain_name(domain):
            return _err('Invalid domain name.')
        if Host.query.filter_by(domain=domain).first():
            return _err('Host already managed by Limristem Web.')

        if user_host_manager.check_nginx_host_exists(domain):
            if is_tenant:
                return _err(f"Domain '{domain}' is already configured on this server.")
            details = user_host_manager.get_nginx_host_details(domain)
            if wants_json:
                return jsonify({
                    'ok': False,
                    'import_required': True,
                    'domain': domain,
                    'detected_user': details.get('user'),
                    'php_version': details.get('php_version'),
                    'error': f"Domain '{domain}' already exists in Nginx (detected user: {details.get('user') or 'unknown'}, PHP: {details.get('php_version')}).",
                }), 409
            return render_template(
                'import_host.html',
                domain=domain,
                detected_user=details.get('user'),
                php_version=details.get('php_version'),
            )

        installed_versions = php_manager.get_installed_php_versions()
        if host_type == 'php':
            if php_version not in installed_versions:
                return _err(f'Error: PHP {php_version} is not installed.')
        else:
            php_version = installed_versions[0] if installed_versions else '8.2'

        try:
            user = SystemUser.query.get(int(raw_user_id))
        except (TypeError, ValueError):
            user = None
        if not user:
            return _err('User not found.')
        if is_tenant and user.id not in resource_manager.get_descendant_user_ids(g.user.id, include_self=True):
            return _err('Access denied: you cannot create a host for this user.', status=403)

        speed_limit = _parse_non_negative_int(data.get('speed_limit', 0))
        iops_limit = _parse_non_negative_int(data.get('iops_limit', 0))
        traffic_limit = _parse_non_negative_int(data.get('traffic_limit', 0))
        quota_mb = _parse_non_negative_int(data.get('quota_mb', 0))
        conn_limit = _parse_non_negative_int(data.get('conn_limit', 10), default=10, minimum=1, maximum=10000)
        ng_max_body = _parse_non_negative_int(data.get('ng_max_body', 0), default=0, minimum=0, maximum=1024)
        ng_body_timeout = _parse_non_negative_int(data.get('ng_body_timeout', 0), default=0, minimum=0, maximum=3600)
        ng_header_timeout = _parse_non_negative_int(data.get('ng_header_timeout', 0), default=0, minimum=0, maximum=3600)
        ng_keepalive = _parse_non_negative_int(data.get('ng_keepalive', 0), default=0, minimum=0, maximum=3600)

        # Enforce full multi-tenant resource pool, per-host caps, uplink/IOPS rules, and ancestor limits!
        ok_alloc, alloc_err = resource_manager.validate_host_allocation(
            user, quota_mb, traffic_limit, speed_limit, conn_limit, iops_limit=iops_limit
        )
        if not ok_alloc:
            return _err(alloc_err)

        existing_own_hosts_count = Host.query.filter_by(user_id=user.id).count()
        effective_speed, effective_iops = resource_manager.compute_effective_host_speed_and_iops(
            user, speed_limit, iops_limit, pending_host_count=existing_own_hosts_count + 1
        )

        # Optional software installation validation BEFORE creating host (fail fast!)
        install_platform = (data.get('install_platform') or '').strip().lower()
        if install_platform and install_platform != 'none':
            spec = app_installer.PLATFORMS_BY_ID.get(install_platform)
            if not spec:
                return _err(f'Unknown software platform: {install_platform}')
            local_active = _is_local_mysql_active()
            compat = app_installer.check_platform_compatibility(spec, php_version, host_type, local_active)
            if not compat['compatible']:
                return _err(compat['reason'] or 'Selected software is incompatible with this host.')
            # Pre-check external/existing MySQL connection BEFORE creating host
            if spec['requires_mysql']:
                db_mode_pre = (data.get('db_mode') or 'local_create').strip().lower()
                if db_mode_pre == 'local_create':
                    if not local_active:
                        return _err("Local MySQL is not active. Select External MySQL to install this platform.")
                    ok_d, err_d = resource_manager.validate_database_creation(user)
                    if not ok_d:
                        return _err(err_d)
                    ok_u, err_u = resource_manager.validate_db_user_creation(user)
                    if not ok_u:
                        return _err(err_u)
                elif db_mode_pre == 'local_existing':
                    db_n = (data.get('db_name') or '').strip()
                    db_u = (data.get('db_user') or '').strip()
                    db_p = data.get('db_password') or ''
                    u_part, h_part = db_u.rsplit('@', 1) if '@' in db_u else (db_u, 'localhost')
                    if is_tenant and (
                        not resource_manager.can_manage_db(g.user, True, db_n)
                        or not resource_manager.can_manage_db_user(g.user, True, u_part, h_part)
                    ):
                        return _err('Access denied: you do not own the selected database or DB user.', status=403)
                    ok_t, msg_t = app_installer.test_mysql_connection('127.0.0.1', 3306, db_n, u_part, db_p, allow_local=True)
                    if not ok_t:
                        return _err(msg_t)
                elif db_mode_pre == 'external':
                    ok_t, msg_t = app_installer.test_mysql_connection(
                        (data.get('db_host') or '').strip(),
                        _parse_non_negative_int(data.get('db_port', 3306), default=3306, minimum=1, maximum=65535),
                        (data.get('db_name') or '').strip(),
                        (data.get('db_user') or '').strip(),
                        data.get('db_password') or '',
                        allow_local=False,
                    )
                    if not ok_t:
                        return _err(msg_t)
                else:
                    return _err(f"Unsupported database mode: {db_mode_pre}")
            if spec.get('nginx_template') and template == 'default':
                template = spec['nginx_template']

        if host_type == 'php':
            success_pool, msg_pool = user_host_manager.create_php_pool(domain, php_version, user.username)
            if not success_pool:
                return _err(f'Error creating PHP pool: {msg_pool}', status=500)

        success, msg = user_host_manager.create_nginx_host(
            domain, php_version, user.home_dir,
            speed_limit_kbps=effective_speed, conn_limit=conn_limit,
            host_type=host_type, template=template,
            max_body_size_mb=ng_max_body,
            client_body_timeout=ng_body_timeout,
            client_header_timeout=ng_header_timeout,
            keepalive_timeout=ng_keepalive,
        )
        if not success:
            return _err(f'Error: {msg}', status=500)

        new_host = Host(
            domain=domain,
            php_version=php_version,
            root_dir=f"{user.home_dir}/www/{domain}/public",
            user_id=user.id,
            speed_limit_kbps=int(effective_speed),
            iops_limit=int(effective_iops),
            traffic_limit_mb=int(traffic_limit),
            quota_limit_mb=quota_mb,
            max_concurrent_connections=conn_limit,
            host_type=host_type,
            template=template,
            nginx_max_body_size_mb=ng_max_body,
            nginx_client_body_timeout=ng_body_timeout,
            nginx_client_header_timeout=ng_header_timeout,
            nginx_keepalive_timeout=ng_keepalive,
        )
        db.session.add(new_host)
        db.session.commit()

        # Auto-divide uplink / IOPS evenly across all of user's hosts when overselling is OFF
        if ((user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling and speed_limit == 0) or (
            (user.iops_limit or 0) > 0 and not user.iops_overselling and iops_limit == 0
        ):
            resource_manager.rebalance_divided_resources_for_user(
                user,
                user_host_manager_mod=user_host_manager,
                force_equal_uplink=(speed_limit == 0 and (user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling),
                force_equal_iops=(iops_limit == 0 and (user.iops_limit or 0) > 0 and not user.iops_overselling),
            )
            db.session.commit()
        audit.log_action(
            'host.create',
            resource_type='host',
            resource_id=domain,
            details={'php_version': php_version, 'user_id': user.id, 'host_type': host_type, 'install_platform': install_platform or None},
        )

        # Kick off optional software platform installation right after host creation
        task_id = None
        created_db = None
        if install_platform and install_platform != 'none':
            ok_db, db_cfg, db_mode, created_db, err_db = _prepare_app_install_db(user, new_host, install_platform, data)
            if ok_db:
                task_id, err_t = _launch_app_install_task(new_host, user, install_platform, '/', True, db_cfg, db_mode)
                if not task_id:
                    return _err(f"Host created, but software installer failed to start: {err_t}", status=500)
                audit.log_action(
                    'app.install',
                    resource_type='host',
                    resource_id=domain,
                    details={'platform': install_platform, 'subpath': '/', 'db_mode': db_mode, 'created_db': created_db},
                )
            else:
                return _err(f"Host created, but database setup failed: {err_db}")

        if wants_json:
            return jsonify({
                'ok': True,
                'host_id': new_host.id,
                'domain': domain,
                'task_id': task_id,
                'created_db': created_db,
                'message': f"Host '{domain}' created." + (f" Installing {install_platform}..." if task_id else ""),
            }), 200
        flash('Host created with config' + (f' — installing {install_platform} in background.' if task_id else ''), 'success')
        return redirect(url_for('hosts_page'))

    @app.route('/import_host_confirm', methods=['POST'])
    def import_host_confirm():
        if 'user_id' not in session: return redirect(url_for('login'))
        domain = (request.form.get('domain') or '').strip().lower().rstrip('.')
        detected_user = (request.form.get('detected_user') or '').strip()
        php_version = request.form['php_version']
        if not is_valid_domain_name(domain):
            flash('Invalid domain name.', 'error')
            return redirect(url_for('hosts_page'))
        if not is_valid_system_username(detected_user):
            flash('Cannot import: invalid detected system user.', 'error')
            return redirect(url_for('hosts_page'))
        if not is_valid_php_version(php_version):
            flash('Invalid PHP version.', 'error')
            return redirect(url_for('hosts_page'))
        
        if not detected_user or detected_user == 'None':
            flash('Cannot import: User could not be detected from Nginx config.', 'error')
            return redirect(url_for('hosts_page'))
            
        user = SystemUser.query.filter_by(username=detected_user).first()
        if not user:
            new_user = SystemUser(
                username=detected_user,
                home_dir=f"/home/{detected_user}",
                quota_limit_mb=0
            )
            db.session.add(new_user)
            db.session.commit()
            user = new_user
            flash(f"System User '{detected_user}' imported into Limristem Web.", 'success')
            
        if Host.query.filter_by(domain=domain).first():
            flash('Host already managed.', 'warning')
            return redirect(url_for('hosts_page'))
            
        new_host = Host(
            domain=domain,
            php_version=php_version,
            root_dir=f"{user.home_dir}/www/{domain}/public",
            user_id=user.id,
            speed_limit_kbps=0,
            traffic_limit_mb=0,
            quota_limit_mb=0,
            max_concurrent_connections=10
        )
        db.session.add(new_host)
        db.session.commit()
        flash(f"Host '{domain}' imported successfully.", 'success')
        return redirect(url_for('hosts_page'))

    @app.route('/get_host_config/<int:host_id>')
    def get_host_config(host_id):
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        is_tenant = getattr(g, 'is_tenant', False)
        try:
            host = Host.query.get(host_id)
            if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
                return jsonify({'error': 'Not found or forbidden'}), 403
            if is_tenant and not getattr(g.user, 'can_edit_nginx', False):
                return jsonify({'error': 'Nginx config editing is not enabled for your account'}), 403
            content = user_host_manager.get_nginx_config_content(host.domain)
            return jsonify({'content': content})
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    @app.route('/save_host_config/<int:host_id>', methods=['POST'])
    def save_host_config(host_id):
        if 'user_id' not in session: return {'error': 'Unauthorized'}, 401
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            return {'error': 'Not found or forbidden'}, 403
        if is_tenant and not getattr(g.user, 'can_edit_nginx', False):
            return {'error': 'Nginx config editing is not enabled for your account'}, 403
        
        data = request.get_json(silent=True) or {}
        content = data.get('content')
        if not content: return {'error': 'Empty content'}, 400

        if is_tenant:
            owner = SystemUser.query.get(host.user_id)
            if not owner:
                return {'error': 'Host owner missing'}, 400
            ok_safe, safe_err = is_safe_tenant_nginx_config(
                content,
                owner.username,
                host.domain,
                min_limit_rate_kbps=(host.speed_limit_kbps or 0),
                max_conn_limit=(host.max_concurrent_connections or 0),
            )
            if not ok_safe:
                audit.log_action(
                    'host.nginx_edit_blocked',
                    resource_type='host',
                    resource_id=host.domain,
                    details={'reason': safe_err},
                )
                return {'error': f'Security validation failed: {safe_err}'}, 400

        success, msg = user_host_manager.save_nginx_config_content(host.domain, content)
        if success:
            ssl_manager.invalidate_ssl_cache(host.domain)
            audit.log_action('host.nginx_edit', resource_type='host', resource_id=host.domain, details={'tenant': is_tenant})
            return {'status': 'saved'}
        else:
            return {'error': msg}, 400 if 'Disallowed' in str(msg) else 500

    @app.route('/update_host_settings/<int:host_id>', methods=['POST'])
    def update_host_settings(host_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            flash('Host not found or access denied.', 'error')
            return redirect(url_for('hosts_page'))
            
        new_php = request.form.get('php_version') or host.php_version
        speed = _parse_non_negative_int(request.form.get('speed_limit', 0))
        iops = _parse_non_negative_int(request.form.get('iops_limit', host.iops_limit or 0))
        traffic = _parse_non_negative_int(request.form.get('traffic_limit', 0))
        quota_mb = _parse_non_negative_int(request.form.get('quota_mb', 0))
        conn_limit = _parse_non_negative_int(request.form.get('conn_limit', host.max_concurrent_connections or 10), default=10, minimum=1, maximum=10000)
        host_type = request.form.get('host_type', host.host_type)
        template = request.form.get('template', host.template)
        if host_type not in ('php', 'html'):
            host_type = host.host_type or 'php'
        if template not in ('default', 'wordpress', 'symfony', 'laravel'):
            template = host.template or 'default'
        ng_max_body = _parse_non_negative_int(request.form.get('ng_max_body', 0), default=0, minimum=0, maximum=1024)
        ng_body_timeout = _parse_non_negative_int(request.form.get('ng_body_timeout', 0), default=0, minimum=0, maximum=3600)
        ng_header_timeout = _parse_non_negative_int(request.form.get('ng_header_timeout', 0), default=0, minimum=0, maximum=3600)
        ng_keepalive = _parse_non_negative_int(request.form.get('ng_keepalive', 0), default=0, minimum=0, maximum=3600)
        
        force_check = False
        if quota_mb > (host.quota_limit_mb or 0) or traffic > (host.traffic_limit_mb or 0):
            force_check = True

        installed_versions = php_manager.get_installed_php_versions()
        if host_type == 'php' and new_php not in installed_versions:
             flash(f'Error: PHP {new_php} is not installed.', 'error')
             return redirect(url_for('hosts_page'))
        
        user = SystemUser.query.get(host.user_id)
        if not user:
            flash('Owner user not found.', 'error')
            return redirect(url_for('hosts_page'))

        ok_alloc, alloc_err = resource_manager.validate_host_allocation(
            user, quota_mb, traffic, speed, conn_limit, iops_limit=iops, exclude_host_id=host.id
        )
        if not ok_alloc:
            flash(alloc_err, 'error')
            return redirect(url_for('hosts_page'))

        own_host_count = max(1, Host.query.filter_by(user_id=user.id).count())
        effective_speed, effective_iops = resource_manager.compute_effective_host_speed_and_iops(
            user, speed, iops, pending_host_count=own_host_count
        )

        if host_type == 'php':
            php_pm = request.form.get('php_pm', 'ondemand')
            if not is_valid_php_pm(php_pm):
                php_pm = 'ondemand'
            php_memory_limit = request.form.get('php_memory_limit', '128M')
            if not is_valid_php_size(php_memory_limit):
                php_memory_limit = '128M'
            php_upload_max = request.form.get('php_upload_max_filesize', '10M')
            if not is_valid_php_size(php_upload_max):
                php_upload_max = '10M'
            php_post_max = php_upload_max

            php_settings = {
                'pm': php_pm,
                'max_children': _parse_non_negative_int(request.form.get('php_max_children', 5), default=5, minimum=1, maximum=1024),
                'start_servers': 2,
                'min_spare': 1,
                'max_spare': 3,
                'memory_limit': php_memory_limit,
                'upload_max': php_upload_max,
                'post_max': php_post_max,
                'max_exec': _parse_non_negative_int(request.form.get('php_max_execution_time', 30), default=30, minimum=1, maximum=3600)
            }
            user_host_manager.create_php_pool(host.domain, new_php, user.username, php_settings)
        else:
            if host.host_type == 'php':
                user_host_manager.remove_php_pool(host.domain, host.php_version)
            php_settings = None

        success, msg = user_host_manager.create_nginx_host(
            host.domain, new_php, user.home_dir, 
            speed_limit_kbps=effective_speed, conn_limit=conn_limit,
            host_type=host_type, template=template,
            max_body_size_mb=ng_max_body,
            client_body_timeout=ng_body_timeout,
            client_header_timeout=ng_header_timeout,
            keepalive_timeout=ng_keepalive
        )
        
        if success:
            ssl_manager.invalidate_ssl_cache(host.domain)
            host.php_version = new_php
            host.speed_limit_kbps = effective_speed
            host.iops_limit = effective_iops
            host.traffic_limit_mb = traffic
            host.quota_limit_mb = quota_mb
            host.max_concurrent_connections = conn_limit
            host.host_type = host_type
            host.template = template
            host.nginx_max_body_size_mb = ng_max_body
            host.nginx_client_body_timeout = ng_body_timeout
            host.nginx_client_header_timeout = ng_header_timeout
            host.nginx_keepalive_timeout = ng_keepalive
            
            if php_settings:
                host.php_pm = php_settings['pm']
                host.php_max_children = php_settings['max_children']
                host.php_memory_limit = php_settings['memory_limit']
                host.php_upload_max_filesize = php_settings['upload_max']
                host.php_max_execution_time = php_settings['max_exec']
            
            db.session.commit()
            if ((user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling and speed == 0) or (
                (user.iops_limit or 0) > 0 and not user.iops_overselling and iops == 0
            ):
                resource_manager.rebalance_divided_resources_for_user(
                    user,
                    user_host_manager_mod=user_host_manager,
                    force_equal_uplink=(speed == 0 and (user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling),
                    force_equal_iops=(iops == 0 and (user.iops_limit or 0) > 0 and not user.iops_overselling),
                )
                db.session.commit()
            audit.log_action(
                'host.update',
                resource_type='host',
                resource_id=host.domain,
                details={'php_version': new_php, 'host_type': host_type, 'template': template},
            )
            
            if force_check:
                settings = Settings.query.first()
                monitor.check_quotas_and_lock(db.session, SystemUser, Host, settings)
                
            flash('Host settings updated successfully', 'success')
        else:
            flash(f'Update failed: {msg}', 'error')
            
        return redirect(url_for('hosts_page'))

    @app.route('/toggle_host_status/<int:host_id>', methods=['POST'])
    def toggle_host_status(host_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            flash('Host not found or access denied.', 'error')
            return redirect(url_for('hosts_page'))
        
        action = request.form.get('action')
        user = SystemUser.query.get(host.user_id)
        
        if action == 'suspend':
            if not host.is_suspended:
                user_host_manager.suspend_host(host.domain, 'suspended')
                host.is_suspended = True
                host.suspension_reason = 'manual'
                db.session.commit()
                flash(f'Host {host.domain} suspended.', 'success')
        elif action == 'unsuspend':
            if host.is_suspended:
                if not user:
                    flash('Owner user not found.', 'error')
                    return redirect(url_for('hosts_page'))
                user_host_manager.unsuspend_host(
                    host.domain, 
                    host.php_version, 
                    user.home_dir, 
                    host.speed_limit_kbps or 0, 
                    conn_limit=host.max_concurrent_connections or 10,
                    host_type=host.host_type or 'php',
                    template=host.template or 'default',
                    max_body_size_mb=host.nginx_max_body_size_mb or 0,
                    client_body_timeout=host.nginx_client_body_timeout or 0,
                    client_header_timeout=host.nginx_client_header_timeout or 0,
                    keepalive_timeout=host.nginx_keepalive_timeout or 0
                )
                host.is_suspended = False
                host.suspension_reason = None
                db.session.commit()
                flash(f'Host {host.domain} unsuspended.', 'success')
                
        return redirect(url_for('hosts_page'))

    @app.route('/refresh_host/<int:host_id>', methods=['POST'])
    def refresh_host(host_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            flash('Host not found or access denied.', 'error')
            return redirect(url_for('hosts_page'))
        user = SystemUser.query.get(host.user_id)
        if not user:
            flash('Owner user not found', 'error')
            return redirect(url_for('hosts_page'))
        user_host_manager.unsuspend_host(
            host.domain, 
            host.php_version, 
            user.home_dir, 
            host.speed_limit_kbps or 0, 
            conn_limit=host.max_concurrent_connections or 10,
            host_type=host.host_type or 'php',
            template=host.template or 'default',
            max_body_size_mb=host.nginx_max_body_size_mb or 0,
            client_body_timeout=host.nginx_client_body_timeout or 0,
            client_header_timeout=host.nginx_client_header_timeout or 0,
            keepalive_timeout=host.nginx_keepalive_timeout or 0
        )
        host.is_suspended = False
        host.suspension_reason = None
        db.session.commit()
        ssl_manager.invalidate_ssl_cache(host.domain)
        
        settings = Settings.query.first()
        monitor.check_quotas_and_lock(db.session, SystemUser, Host, settings)
        monitor.update_traffic_stats(db.session, Host)
        
        flash('Host configuration refreshed and limits re-checked.', 'success')
        return redirect(url_for('hosts_page'))

    @app.route('/delete_host/<int:host_id>', methods=['POST'])
    def delete_host(host_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            flash('Host not found or access denied.', 'error')
            return redirect(url_for('hosts_page'))
            
        user = SystemUser.query.get(host.user_id)
        success, msg = user_host_manager.delete_host_system(host.domain, host.php_version, user.username if user else "")
        
        if success:
            domain = host.domain
            ssl_manager.invalidate_ssl_cache(domain)
            InstalledApp.query.filter_by(host_id=host.id).delete()
            db.session.delete(host)
            db.session.commit()
            if user and (
                ((user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling)
                or ((user.iops_limit or 0) > 0 and not user.iops_overselling)
            ):
                resource_manager.rebalance_divided_resources_for_user(
                    user,
                    user_host_manager_mod=user_host_manager,
                    force_equal_uplink=((user.uplink_limit_kbps or 0) > 0 and not user.uplink_overselling),
                    force_equal_iops=((user.iops_limit or 0) > 0 and not user.iops_overselling),
                )
                db.session.commit()
            audit.log_action('host.delete', resource_type='host', resource_id=domain)
            flash('Host deleted successfully', 'success')
        else:
            flash(f'Error deleting host system resources: {msg}', 'error')
            
        return redirect(url_for('hosts_page'))

    @app.route('/update_host_ssl/<int:host_id>', methods=['POST'])
    def update_host_ssl(host_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        host = Host.query.get(host_id)
        if not host or not resource_manager.can_manage_host(g.user, is_tenant, host):
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return {'error': 'Forbidden'}, 403
            flash('Host not found or access denied.', 'error')
            return redirect(url_for('hosts_page'))
            
        ssl_type = request.form.get('ssl_type')
        settings = Settings.query.first()
        admin_email = (getattr(g.user, 'email', None) or (settings.alert_email if settings else None) or 'admin@example.com')
        
        if ssl_type in ['self', 'letsencrypt']:
            script_path = os.path.join(app.root_path, 'run_ssl_task.py')
            arg3 = admin_email
            if ssl_type == 'self':
                ca_id_val = request.form.get('ca_id') if not is_tenant else ''
                if ca_id_val == 'new_ca':
                    ca_name = f"CA_{host.domain.replace('.', '_')}_{secrets.token_hex(4)}"
                    success, crt, key = ssl_manager.generate_ca(ca_name, host.domain)
                    if success:
                        new_ca = CertificateAuthority(name=ca_name, cert_path=crt, key_path=key)
                        db.session.add(new_ca)
                        db.session.commit()
                        arg3 = str(new_ca.id)
                elif ca_id_val and str(ca_id_val).isdigit():
                    arg3 = str(int(ca_id_val))
                else:
                    arg3 = ""

            ssl_manager.invalidate_ssl_cache(host.domain)
            cmd = [sys.executable, script_path, str(host.id), ssl_type, arg3]
            task_id, err = task_manager.start_task(cmd, owner_key=_current_task_owner_key())
            if not task_id: 
                if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                    return {'error': err}, 500
                flash(f'Failed to start SSL task: {err}', 'error')
                return redirect(url_for('hosts_page'))
            
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                return {'task_id': task_id}
            
            flash('SSL configuration started in background.', 'info')
            return redirect(url_for('hosts_page'))
        else:
            if ssl_type == 'manual':
                cert = request.form.get('cert_content')
                key = request.form.get('key_content')
                if cert and key:
                    success, msg = ssl_manager.enable_ssl_manual(host.domain, cert, key)
                else:
                    success, msg = False, "Certificate and Key required"
            else:
                 success, msg = False, "Disable not implemented yet"
                 
            if success:
                host.ssl_enabled = True
                host.ssl_provider = ssl_type
                db.session.commit()
                flash(f'SSL Updated: {msg}', 'success')
            else:
                flash(f'SSL Error: {msg}', 'error')
                
            return redirect(url_for('hosts_page'))

    @app.route('/backups', methods=('GET', 'POST'))
    def backups_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        jobs = BackupJob.query.all()
        return render_template('backups.html', jobs=jobs)

    @app.route('/cron')
    def cron_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        jobs = []
        if scheduler_instance:
            for job in scheduler_instance.get_jobs():
                # Extract interval value and unit from trigger for display/edit
                interval_value = 5
                interval_unit = 'minutes'
                try:
                    t = job.trigger
                    # APScheduler IntervalTrigger stores interval as a timedelta
                    if hasattr(t, 'interval'):
                        td = t.interval
                        total_seconds = int(td.total_seconds())
                        if total_seconds % 604800 == 0:
                            interval_value = total_seconds // 604800
                            interval_unit = 'weeks'
                        elif total_seconds % 86400 == 0:
                            interval_value = total_seconds // 86400
                            interval_unit = 'days'
                        elif total_seconds % 3600 == 0:
                            interval_value = total_seconds // 3600
                            interval_unit = 'hours'
                        elif total_seconds % 60 == 0:
                            interval_value = total_seconds // 60
                            interval_unit = 'minutes'
                        else:
                            interval_value = total_seconds
                            interval_unit = 'seconds'
                except Exception:
                    pass
                jobs.append({
                    'id': job.id,
                    'name': job.name,
                    'next_run_time': job.next_run_time,
                    'trigger': str(job.trigger),
                    'interval_value': interval_value,
                    'interval_unit': interval_unit,
                })
        return render_template('cron.html', jobs=jobs)

    @app.route('/trigger_cron_job', methods=['POST'])
    def trigger_cron_job():
        if 'user_id' not in session: return redirect(url_for('login'))
        job_id = request.form.get('job_id')
        if scheduler_instance and job_id:
            try:
                job = scheduler_instance.get_job(job_id)
                if job:
                    job.modify(next_run_time=datetime.now())
                    flash(f"Job '{job.name}' triggered successfully.", "success")
                else:
                    flash(f"Job not found.", "error")
            except Exception as e:
                flash(f"Error triggering job: {e}", "error")
        return redirect(url_for('cron_page'))

    @app.route('/edit_cron_job', methods=['POST'])
    def edit_cron_job():
        if 'user_id' not in session: return redirect(url_for('login'))
        job_id = request.form.get('job_id')
        new_name = request.form.get('job_name', '').strip()
        try:
            interval_value = int(request.form.get('interval_value', 5))
        except (ValueError, TypeError):
            interval_value = 5
        interval_unit = request.form.get('interval_unit', 'minutes')
        if interval_unit not in ('seconds', 'minutes', 'hours', 'days', 'weeks'):
            interval_unit = 'minutes'
        # Prevent accidental tight loops that DoS the control plane
        min_by_unit = {'seconds': 10, 'minutes': 1, 'hours': 1, 'days': 1, 'weeks': 1}
        if interval_value < min_by_unit.get(interval_unit, 1):
            flash(f'Interval too small for unit {interval_unit}.', 'error')
            return redirect(url_for('cron_page'))
        if interval_value > 10000:
            flash('Interval value too large.', 'error')
            return redirect(url_for('cron_page'))
        if scheduler_instance and job_id:
            try:
                job = scheduler_instance.get_job(job_id)
                if job:
                    if new_name:
                        job.modify(name=new_name)
                    kwargs = {interval_unit: interval_value}
                    job.reschedule(trigger='interval', **kwargs)
                    flash(f"Job '{new_name or job.name}' updated successfully.", "success")
                else:
                    flash("Job not found.", "error")
            except Exception as e:
                flash(f"Error updating job: {e}", "error")
        return redirect(url_for('cron_page'))

    @app.route('/logs')
    def logs_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        # System/console logs from instance logs dir
        log_dir = os.path.join(app.instance_path, 'logs')
        system_logs = []
        if os.path.exists(log_dir):
            system_logs = sorted(
                [f for f in os.listdir(log_dir) if os.path.isfile(os.path.join(log_dir, f))],
                reverse=True
            )
        # Nginx logs per host domain (always list expected paths; read endpoint handles missing files)
        hosts = Host.query.all()
        nginx_logs = {}
        for host in hosts:
            files = [
                {'label': 'access.log', 'path': f"/var/log/nginx/{host.domain}.access.log"},
                {'label': 'error.log',  'path': f"/var/log/nginx/{host.domain}.error.log"},
            ]
            nginx_logs[host.domain] = files
        # PHP-FPM logs: global per-version log + per-host error log
        php_logs = {}
        installed_php = php_manager.get_installed_php_versions()
        for ver in installed_php:
            global_path = f"/var/log/php{ver}-fpm.log"
            host_logs = [
                {
                    'domain': h.domain,
                    'path': f"/var/log/php{ver}-fpm/{h.domain}.error.log"
                }
                for h in hosts if h.php_version == ver
            ]
            php_logs[ver] = {
                'global': global_path,
                'hosts': host_logs,
            }
        return render_template('logs.html',
            system_logs=system_logs,
            nginx_logs=nginx_logs,
            php_logs=php_logs,
        )

    @app.route('/read_log_file')
    def read_log_file():
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        filename = request.args.get('filename')
        if not filename:
            return jsonify({'error': 'Missing filename'}), 400

        if filename == 'system:limristem-web':
            try:
                import subprocess
                result = subprocess.run(['journalctl', '-u', 'limristem-web', '-n', '500', '--no-pager'], capture_output=True, text=True)
                return jsonify({'content': result.stdout})
            except Exception as e:
                return jsonify({'error': f"Failed to fetch journal: {e}"}), 500

        filepath = _is_allowed_log_path(app, filename)
        if not filepath:
            return jsonify({'error': 'Access denied'}), 403

        if not os.path.exists(filepath):
            return jsonify({'error': 'File not found'}), 404

        try:
            with open(filepath, 'rb') as f:
                # Read last 50KB to avoid massive payloads
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(size - 50000, 0))
                content = f.read().decode('utf-8', errors='replace')
                return jsonify({'content': content})
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    @app.route('/create_backup', methods=['POST'])
    def create_backup():
        if 'user_id' not in session: return redirect(url_for('login'))
        name = request.form['name']
        source = request.form['source_path']
        dtype = request.form['dest_type']
        freq = request.form['frequency']
        
        ret_days = _parse_non_negative_int(request.form.get('retention_days', 30), default=30)
        ret_count = _parse_non_negative_int(request.form.get('retention_count', 10), default=10)
        if not is_safe_backup_source_path(source):
            flash('Source path must be an existing absolute path outside restricted system/credential directories.', 'error')
            return redirect(url_for('backups_page'))
        if dtype not in {'local', 'sftp', 's3'}:
            flash('Invalid backup destination type.', 'error')
            return redirect(url_for('backups_page'))
        if freq not in {'daily', 'weekly'}:
            flash('Invalid backup frequency.', 'error')
            return redirect(url_for('backups_page'))
        
        # Build Config
        config = {}
        if dtype == 'local':
            config['path'] = (request.form.get('local_path') or '').strip()
            if not is_safe_backup_local_dest(config['path']):
                flash('Local backup destination must be a safe absolute path outside system directories.', 'error')
                return redirect(url_for('backups_page'))
        elif dtype == 'sftp':
            config['host'] = (request.form.get('sftp_host') or '').strip()
            if not is_safe_remote_host(config['host']):
                flash('Invalid or restricted SFTP host.', 'error')
                return redirect(url_for('backups_page'))
            config['port'] = _parse_non_negative_int(request.form.get('sftp_port', 22), default=22, minimum=1, maximum=65535)
            config['user'] = (request.form.get('sftp_user') or '').strip()
            config['pass'] = request.form.get('sftp_pass')
            sftp_key = (request.form.get('sftp_key') or '').strip()
            if sftp_key and not is_safe_sftp_key_path(sftp_key):
                flash('SFTP private key path must reside under /root/.ssh or /opt/limristem-web/instance.', 'error')
                return redirect(url_for('backups_page'))
            config['key'] = sftp_key
            config['remote_path'] = request.form.get('sftp_path')
        elif dtype == 's3':
            s3_endpoint = (request.form.get('s3_endpoint') or '').strip()
            if s3_endpoint and not is_safe_external_url(s3_endpoint, block_internal=True):
                flash('Invalid or unsafe S3 endpoint URL.', 'error')
                return redirect(url_for('backups_page'))
            config['endpoint'] = s3_endpoint
            config['bucket'] = request.form.get('s3_bucket')
            config['region'] = request.form.get('s3_region')
            config['access_key'] = request.form.get('s3_access_key')
            config['secret_key'] = request.form.get('s3_secret_key')
            
        config_json = json.dumps(config)

        # MySQL Backup settings
        mysql_enabled = request.form.get('mysql_enabled') == '1'
        mysql_db_mode = request.form.get('mysql_db_mode', 'all')
        mysql_db_name = request.form.get('mysql_db_name', '').strip()
        mysql_db_list = request.form.get('mysql_db_list', '').strip()

        mysql_err = _validate_mysql_backup_settings(mysql_enabled, mysql_db_mode, mysql_db_name, mysql_db_list)
        if mysql_err:
            flash(mysql_err, 'error')
            return redirect(url_for('backups_page'))
        
        job = BackupJob(
            name=name, 
            source_path=source, 
            dest_type=dtype, 
            dest_config=config_json, 
            frequency=freq,
            retention_days=ret_days,
            retention_count=ret_count,
            mysql_enabled=mysql_enabled,
            mysql_db_mode=mysql_db_mode,
            mysql_db_name=mysql_db_name or None,
            mysql_db_list=mysql_db_list or None,
        )
        db.session.add(job)
        db.session.commit()
        audit.log_action('backup.create', resource_type='backup_job', resource_id=job.id, details={'name': name, 'dest_type': dtype})
        flash('Backup job saved', 'success')
        return redirect(url_for('backups_page'))

    @app.route('/run_backup/<int:job_id>', methods=['POST'])
    def run_backup(job_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        job = BackupJob.query.get(job_id)
        if job:
            success, msg = backup_manager.perform_backup_job(job)
            mysql_success = True
            if job.mysql_enabled:
                import shutil as _shutil, tempfile as _tempfile
                mysql_stage = _tempfile.mkdtemp(prefix="limristem-mysql-backup-")
                os.chmod(mysql_stage, 0o700)
                try:
                    mysql_cfg = _get_mysql_backup_config(app.root_path)
                    m_success, m_msg, m_path = backup_manager.perform_mysql_backup(
                        mysql_cfg,
                        db_mode=job.mysql_db_mode or 'all',
                        db_name=job.mysql_db_name,
                        db_list=job.mysql_db_list,
                        backup_dir=mysql_stage,
                        prefix=f"mysql_job{job.id}",
                    )
                    mysql_success = m_success
                    if m_success:
                        print(f"MySQL backup for job '{job.name}' succeeded: {m_msg}")
                    else:
                        print(f"MySQL backup for job '{job.name}' failed: {m_msg}")
                finally:
                    _shutil.rmtree(mysql_stage, ignore_errors=True)
            if success and mysql_success:
                job.last_run = datetime.now()
                db.session.commit()
                flash(f"Backup job '{job.name}' executed successfully.", "success")
            elif success and not mysql_success:
                job.last_run = datetime.now()
                db.session.commit()
                flash(f"Backup job '{job.name}' files OK but MySQL backup failed: {m_msg}", "warning")
            else:
                flash(f"Backup job '{job.name}' failed: {msg}", "error")
        else:
            flash("Job not found", "error")
        return redirect(url_for('backups_page'))

    @app.route('/edit_backup/<int:job_id>', methods=['POST'])
    def edit_backup(job_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        job = BackupJob.query.get(job_id)
        if not job:
            flash('Backup job not found', 'error')
            return redirect(url_for('backups_page'))

        job.name = request.form.get('name', job.name)
        new_source = request.form.get('source_path', job.source_path)
        job.frequency = request.form.get('frequency', job.frequency)
        if not is_safe_backup_source_path(new_source):
            flash('Source path must be an existing absolute path outside restricted system/credential directories.', 'error')
            return redirect(url_for('backups_page'))
        job.source_path = new_source
        try:
            job.retention_days = int(request.form.get('retention_days', job.retention_days))
            job.retention_count = int(request.form.get('retention_count', job.retention_count))
        except (ValueError, TypeError):
            pass

        dtype = request.form.get('dest_type', job.dest_type)
        if dtype not in {'local', 'sftp', 's3'}:
            flash('Invalid backup destination type.', 'error')
            return redirect(url_for('backups_page'))
        job.dest_type = dtype
        config = {}
        try:
            existing = json.loads(job.dest_config or '{}')
        except (json.JSONDecodeError, TypeError):
            existing = {}
        if dtype == 'local':
            config['path'] = (request.form.get('local_path', '') or '').strip()
            if not is_safe_backup_local_dest(config['path']):
                flash('Local backup destination must be a safe absolute path outside system directories.', 'error')
                return redirect(url_for('backups_page'))
        elif dtype == 'sftp':
            config['host'] = (request.form.get('sftp_host', '') or '').strip()
            if not is_safe_remote_host(config['host']):
                flash('Invalid or restricted SFTP host.', 'error')
                return redirect(url_for('backups_page'))
            config['port'] = _parse_non_negative_int(request.form.get('sftp_port', '22'), default=22, minimum=1, maximum=65535)
            config['user'] = (request.form.get('sftp_user', '') or '').strip()
            sftp_pass = request.form.get('sftp_pass', '')
            config['pass'] = sftp_pass if sftp_pass else existing.get('pass', '')
            sftp_key = (request.form.get('sftp_key', '') or '').strip()
            if sftp_key and not is_safe_sftp_key_path(sftp_key):
                flash('SFTP private key path must reside under /root/.ssh or /opt/limristem-web/instance.', 'error')
                return redirect(url_for('backups_page'))
            config['key'] = sftp_key
            config['remote_path'] = request.form.get('sftp_path', '')
        elif dtype == 's3':
            s3_endpoint = (request.form.get('s3_endpoint', '') or '').strip()
            if s3_endpoint and not is_safe_external_url(s3_endpoint, block_internal=True):
                flash('Invalid or unsafe S3 endpoint URL.', 'error')
                return redirect(url_for('backups_page'))
            config['endpoint'] = s3_endpoint
            config['bucket'] = request.form.get('s3_bucket', '')
            config['region'] = request.form.get('s3_region', '')
            config['access_key'] = request.form.get('s3_access_key', '')
            s3_secret = request.form.get('s3_secret_key', '')
            config['secret_key'] = s3_secret if s3_secret else existing.get('secret_key', '')
        job.dest_config = json.dumps(config)

        # MySQL Backup settings
        job.mysql_enabled = request.form.get('mysql_enabled') == '1'
        mysql_db_mode = request.form.get('mysql_db_mode', 'all')
        mysql_db_name = request.form.get('mysql_db_name', '').strip()
        mysql_db_list = request.form.get('mysql_db_list', '').strip()

        mysql_err = _validate_mysql_backup_settings(job.mysql_enabled, mysql_db_mode, mysql_db_name, mysql_db_list)
        if mysql_err:
            flash(mysql_err, 'error')
            return redirect(url_for('backups_page'))

        job.mysql_db_mode = mysql_db_mode
        job.mysql_db_name = mysql_db_name or None
        job.mysql_db_list = mysql_db_list or None

        db.session.commit()
        flash('Backup job updated successfully', 'success')
        return redirect(url_for('backups_page'))

    @app.route('/delete_backup/<int:job_id>', methods=['POST'])
    def delete_backup(job_id):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        job = BackupJob.query.get(job_id)
        if not job:
            flash('Backup job not found', 'error')
            return redirect(url_for('backups_page'))
        jid, jname = job.id, job.name
        db.session.delete(job)
        db.session.commit()
        audit.log_action('backup.delete', resource_type='backup_job', resource_id=jid, details={'name': jname})
        flash('Backup job deleted', 'success')
        return redirect(url_for('backups_page'))

    def _resolve_db_target_owner(data):
        """Resolve which SystemUser owns a newly created DB/DB-user."""
        is_tenant = getattr(g, 'is_tenant', False)
        raw_oid = (data.get('owner_user_id') or '').strip()
        if is_tenant:
            if raw_oid.isdigit():
                allowed = resource_manager.get_descendant_user_ids(g.user.id, include_self=True)
                if int(raw_oid) in allowed:
                    return SystemUser.query.get(int(raw_oid)), None
                return None, 'Access denied: invalid owner account.'
            return g.user, None
        else:
            if raw_oid.isdigit():
                return SystemUser.query.get(int(raw_oid)), None
            return None, None

    def _enforce_tenant_prefix(owner_user, raw_name):
        name = (raw_name or '').strip()
        if not owner_user:
            return name
        prefix = f"{owner_user.username}_"
        if not name.startswith(prefix):
            name = prefix + name
        return name

    @app.route('/databases')
    def databases_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        dbs_info, users, collations, err1 = mysql_manager.get_databases_overview()
        
        setup_needed = False
        if err1 and ("config not found" in err1 or "Access denied" in err1 or "Can't connect" in err1):
            setup_needed = True

        account_summary = None
        manageable_owners = []
        db_prefix = ""
        if is_tenant:
            account_summary = resource_manager.get_account_usage_summary(g.user)
            allowed_uids = resource_manager.get_descendant_user_ids(g.user.id, include_self=True)
            manageable_owners = SystemUser.query.filter(SystemUser.id.in_(allowed_uids)).order_by(SystemUser.username.asc()).all()
            db_prefix = f"{g.user.username}_"

            # STRICT TENANT ISOLATION: filter DBs, DB users, and cross-references to owned records only!
            vis_dbs = resource_manager.get_visible_db_names(g.user, True) or set()
            vis_users = resource_manager.get_visible_db_users(g.user, True) or set()
            filtered_dbs = []
            for d in dbs_info:
                if d['name'] in vis_dbs:
                    d_copy = dict(d)
                    d_copy['users'] = [u for u in (d.get('users') or []) if (u['user'], u['host']) in vis_users]
                    filtered_dbs.append(d_copy)
            filtered_users = []
            for u in users:
                if (u['User'], u['Host']) in vis_users:
                    u_copy = dict(u)
                    u_copy['databases'] = [dbn for dbn in (u.get('databases') or []) if dbn in vis_dbs]
                    filtered_users.append(u_copy)
            dbs_info = filtered_dbs
            users = filtered_users
        else:
            manageable_owners = SystemUser.query.order_by(SystemUser.username.asc()).all()

        dbs = [d['name'] for d in dbs_info]
        db_owner_map = {r.db_name: r.owner_user_id for r in TenantDatabase.query.all()}
        owner_names = {u.id: u.username for u in SystemUser.query.with_entities(SystemUser.id, SystemUser.username).all()}
        return render_template(
            'databases.html',
            databases=dbs,
            databases_info=dbs_info,
            db_users=users,
            collations=collations,
            setup_needed=setup_needed,
            setup_error=err1,
            account_summary=account_summary,
            manageable_owners=manageable_owners,
            db_prefix=db_prefix,
            db_owner_map=db_owner_map,
            owner_names=owner_names,
        )

    @app.route('/start_mysql_install', methods=['POST'])
    def start_mysql_install():
        if 'user_id' not in session: return {'error': 'Unauthorized'}, 401
        script_path = os.path.join(app.root_path, 'install_mysql_task.py')
        cmd = [sys.executable, script_path]
        task_id, err = task_manager.start_task(cmd, owner_key=_current_task_owner_key())
        if not task_id: return {'error': err}, 500
        return {'task_id': task_id}

    @app.route('/setup_mysql_install', methods=['POST'])
    def setup_mysql_install():
        return redirect(url_for('databases_page'))

    @app.route('/setup_mysql_config', methods=['POST'])
    def setup_mysql_config():
        if 'user_id' not in session: return redirect(url_for('login'))
        password = request.form.get('root_password')
        if password:
            mysql_manager.configure_mysql_connection(password)
            _, err = mysql_manager.list_databases()
            if not err:
                flash("MySQL Configured Successfully", 'success')
            else:
                flash(f"Configuration saved but connection failed: {err}", 'warning')
        return redirect(url_for('databases_page'))

    @app.route('/api/csrf-token', methods=['GET'])
    def get_csrf_token():
        if 'user_id' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        resp = jsonify({'csrf_token': generate_csrf()})
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    def _wants_json_response():
        return bool(
            request.is_json
            or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
            or request.accept_mimetypes.best == 'application/json'
        )

    def _req_payload():
        if request.is_json:
            return request.get_json(silent=True) or {}
        return request.form

    def _parse_db_user_host():
        data = _req_payload()
        account = (data.get('user_account') or '').strip()
        if '@' in account:
            username, host = account.rsplit('@', 1)
            return username.strip(), (host.strip() or 'localhost')
        username = (data.get('username') or '').strip()
        host = (data.get('host') or 'localhost').strip()
        return username, host

    @app.route('/create_db', methods=['POST'])
    def create_db():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        owner, o_err = _resolve_db_target_owner(request.form)
        if o_err:
            flash(o_err, 'error')
            return redirect(url_for('databases_page'))

        raw_name = (request.form.get('dbname') or '').strip()
        dbname = _enforce_tenant_prefix(owner, raw_name) if (is_tenant and owner) else raw_name
        collation = request.form.get('collation') or None

        if owner:
            ok_q, q_err = resource_manager.validate_database_creation(owner)
            if not ok_q:
                flash(q_err, 'error')
                return redirect(url_for('databases_page'))
        if TenantDatabase.query.filter_by(db_name=dbname).first():
            flash(f"Database '{dbname}' already exists.", 'error')
            return redirect(url_for('databases_page'))

        success, msg = mysql_manager.create_database(dbname, collation=collation)
        if success:
            if owner:
                db.session.add(TenantDatabase(db_name=dbname, owner_user_id=owner.id))
                db.session.commit()
            audit.log_action('db.create', resource_type='database', resource_id=dbname, details={'collation': collation, 'owner_id': owner.id if owner else None})
            flash(msg, 'success')
        else:
            flash(msg, 'error')
        return redirect(url_for('databases_page'))

    @app.route('/edit_db', methods=['POST'])
    def edit_db():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        old_dbname = (request.form.get('old_dbname') or '').strip()
        new_dbname = (request.form.get('new_dbname') or old_dbname).strip()
        collation = request.form.get('collation') or None

        td_row = TenantDatabase.query.filter_by(db_name=old_dbname).first()
        if is_tenant:
            if not resource_manager.can_manage_db(g.user, True, old_dbname):
                flash('Access denied: you do not own this database.', 'error')
                return redirect(url_for('databases_page'))
            owner = SystemUser.query.get(td_row.owner_user_id) if td_row else g.user
            new_dbname = _enforce_tenant_prefix(owner, new_dbname)

        if new_dbname != old_dbname and TenantDatabase.query.filter_by(db_name=new_dbname).first():
            flash(f"Target database '{new_dbname}' already exists.", 'error')
            return redirect(url_for('databases_page'))

        success, msg = mysql_manager.update_database(old_dbname, new_name=new_dbname, collation=collation, tenant_safe=is_tenant)
        if success:
            if td_row and new_dbname != old_dbname:
                td_row.db_name = new_dbname
                db.session.commit()
            audit.log_action(
                'db.edit',
                resource_type='database',
                resource_id=new_dbname,
                details={'old_dbname': old_dbname, 'collation': collation},
            )
            flash(msg, 'success')
        else:
            flash(msg, 'error')
        return redirect(url_for('databases_page'))

    @app.route('/delete_db', methods=['POST'])
    def delete_db():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        data = _req_payload()
        dbname = (data.get('dbname') or '').strip()

        if is_tenant and not resource_manager.can_manage_db(g.user, True, dbname):
            err = 'Access denied: you do not own this database.'
            if wants_json:
                return jsonify({'ok': False, 'error': err}), 403
            flash(err, 'error')
            return redirect(url_for('databases_page'))

        success, msg = mysql_manager.delete_database(dbname)
        if success:
            TenantDatabase.query.filter_by(db_name=dbname).delete()
            db.session.commit()
            audit.log_action('db.delete', resource_type='database', resource_id=dbname)
        if wants_json:
            return (jsonify({'ok': True, 'message': msg, 'dbname': dbname}), 200) if success else (jsonify({'ok': False, 'error': msg}), 400)
        flash(msg, 'success' if success else 'error')
        return redirect(url_for('databases_page'))

    @app.route('/create_db_user', methods=['POST'])
    def create_db_user():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        owner, o_err = _resolve_db_target_owner(request.form)
        if o_err:
            flash(o_err, 'error')
            return redirect(url_for('databases_page'))

        raw_user = (request.form.get('username') or '').strip()
        username = _enforce_tenant_prefix(owner, raw_user) if (is_tenant and owner) else raw_user
        host = (request.form.get('host') or 'localhost').strip()
        if is_tenant and host not in ('localhost', '127.0.0.1'):
            flash("Tenants may only create MySQL users with host 'localhost' or '127.0.0.1'.", 'error')
            return redirect(url_for('databases_page'))
        password = request.form.get('password')
        if not password or not is_strong_password(password, min_length=10):
            flash('DB user password must be at least 10 characters and include letters and numbers', 'error')
            return redirect(url_for('databases_page'))

        if owner:
            ok_q, q_err = resource_manager.validate_db_user_creation(owner)
            if not ok_q:
                flash(q_err, 'error')
                return redirect(url_for('databases_page'))
        if TenantDatabaseUser.query.filter_by(db_username=username, db_host=host).first():
            flash(f"Database user '{username}'@'{host}' already exists.", 'error')
            return redirect(url_for('databases_page'))

        success, msg = mysql_manager.create_user(username, password, host=host)
        if success:
            if owner:
                db.session.add(TenantDatabaseUser(db_username=username, db_host=host, owner_user_id=owner.id))
                db.session.commit()
            audit.log_action('db_user.create', resource_type='db_user', resource_id=f"{username}@{host}", details={'owner_id': owner.id if owner else None})
            flash(msg, 'success')
        else:
            flash(msg, 'error')
        return redirect(url_for('databases_page'))

    @app.route('/edit_db_user', methods=['POST'])
    def edit_db_user():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        old_username = (request.form.get('old_username') or '').strip()
        old_host = (request.form.get('old_host') or 'localhost').strip()
        new_username = (request.form.get('new_username') or old_username).strip()
        new_host = (request.form.get('new_host') or old_host).strip()
        new_password = request.form.get('password') or None

        tdu_row = TenantDatabaseUser.query.filter_by(db_username=old_username, db_host=old_host).first()
        if is_tenant:
            if not resource_manager.can_manage_db_user(g.user, True, old_username, old_host):
                flash('Access denied: you do not own this database user.', 'error')
                return redirect(url_for('databases_page'))
            owner = SystemUser.query.get(tdu_row.owner_user_id) if tdu_row else g.user
            new_username = _enforce_tenant_prefix(owner, new_username)
            if new_host not in ('localhost', '127.0.0.1'):
                flash("Tenants may only assign host 'localhost' or '127.0.0.1'.", 'error')
                return redirect(url_for('databases_page'))

        if (new_username, new_host) != (old_username, old_host):
            if TenantDatabaseUser.query.filter_by(db_username=new_username, db_host=new_host).first():
                flash(f"Database user '{new_username}'@'{new_host}' already exists.", 'error')
                return redirect(url_for('databases_page'))

        if new_password and not is_strong_password(new_password, min_length=10):
            flash('DB user password must be at least 10 characters and include letters and numbers', 'error')
            return redirect(url_for('databases_page'))

        databases = request.form.getlist('databases') if request.form.get('sync_databases') == '1' else None
        if is_tenant and databases is not None:
            for d in databases:
                if not resource_manager.can_manage_db(g.user, True, d):
                    flash(f"Access denied: database '{d}' does not belong to your account.", 'error')
                    return redirect(url_for('databases_page'))

        # For tenant DB sync, update account first then apply strict tenant_safe grants per owned DB
        success, msg = mysql_manager.update_user(
            old_username,
            old_host=old_host,
            new_username=new_username,
            new_host=new_host,
            new_password=new_password,
            databases=None if is_tenant else databases,
        )
        if success:
            if is_tenant and databases is not None:
                vis_dbs = resource_manager.get_visible_db_names(g.user, True) or set()
                desired = set(databases)
                for dbn in vis_dbs:
                    if dbn in desired:
                        mysql_manager.grant_privileges(dbn, new_username, host=new_host, tenant_safe=True)
                    else:
                        mysql_manager.revoke_privileges(dbn, new_username, host=new_host)
            if tdu_row:
                tdu_row.db_username = new_username
                tdu_row.db_host = new_host
                db.session.commit()
            audit.log_action(
                'db_user.edit',
                resource_type='db_user',
                resource_id=f"{new_username}@{new_host}",
                details={
                    'old_account': f"{old_username}@{old_host}",
                    'password_changed': bool(new_password),
                    'databases': databases,
                },
            )
            flash(msg, 'success')
        else:
            flash(msg, 'error')
        return redirect(url_for('databases_page'))

    @app.route('/delete_db_user', methods=['POST'])
    def delete_db_user():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        username, host = _parse_db_user_host()

        if is_tenant and not resource_manager.can_manage_db_user(g.user, True, username, host):
            err = 'Access denied: you do not own this database user.'
            if wants_json:
                return jsonify({'ok': False, 'error': err}), 403
            flash(err, 'error')
            return redirect(url_for('databases_page'))

        success, msg = mysql_manager.delete_user(username, host=host)
        if success:
            TenantDatabaseUser.query.filter_by(db_username=username, db_host=host).delete()
            db.session.commit()
            audit.log_action('db_user.delete', resource_type='db_user', resource_id=f"{username}@{host}")
        if wants_json:
            return (jsonify({'ok': True, 'message': msg, 'username': username, 'host': host}), 200) if success else (jsonify({'ok': False, 'error': msg}), 400)
        flash(msg, 'success' if success else 'error')
        return redirect(url_for('databases_page'))

    @app.route('/grant_db_privileges', methods=['POST'])
    def grant_db_privileges():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        dbname = (request.form.get('dbname') or '').strip()
        username, host = _parse_db_user_host()

        if is_tenant:
            if not resource_manager.can_manage_db(g.user, True, dbname):
                flash('Access denied: you can only grant privileges on your own databases.', 'error')
                return redirect(url_for('databases_page'))
            if not resource_manager.can_manage_db_user(g.user, True, username, host):
                flash('Access denied: you can only manage your own database users.', 'error')
                return redirect(url_for('databases_page'))

        success, msg = mysql_manager.grant_privileges(dbname, username, host=host, tenant_safe=is_tenant)
        if success:
            audit.log_action('db.grant', resource_type='database', resource_id=dbname, details={'account': f"{username}@{host}", 'tenant_safe': is_tenant})
            flash(msg, 'success')
        else:
            flash(msg, 'error')
        return redirect(url_for('databases_page'))

    @app.route('/revoke_db_privileges', methods=['POST'])
    def revoke_db_privileges():
        wants_json = _wants_json_response()
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if wants_json else redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        data = _req_payload()
        dbname = (data.get('dbname') or '').strip()
        username, host = _parse_db_user_host()

        if is_tenant:
            if not resource_manager.can_manage_db(g.user, True, dbname) or not resource_manager.can_manage_db_user(g.user, True, username, host):
                err = 'Access denied: you can only revoke privileges on your own databases and users.'
                if wants_json:
                    return jsonify({'ok': False, 'error': err}), 403
                flash(err, 'error')
                return redirect(url_for('databases_page'))

        success, msg = mysql_manager.revoke_privileges(dbname, username, host=host)
        if success:
            audit.log_action('db.revoke', resource_type='database', resource_id=dbname, details={'account': f"{username}@{host}"})
        if wants_json:
            return (jsonify({'ok': True, 'message': msg, 'dbname': dbname, 'username': username, 'host': host}), 200) if success else (jsonify({'ok': False, 'error': msg}), 400)
        flash(msg, 'success' if success else 'error')
        return redirect(url_for('databases_page'))

    @app.route('/settings', methods=('GET', 'POST'))
    def settings_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        
        if 'available_update' in session:
            if not update_manager.is_newer(session['available_update'], VERSION):
                session.pop('available_update', None)
                
        settings = Settings.query.first()
        chan = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
        cas = CertificateAuthority.query.all()
        return render_template(
            'settings.html',
            settings=settings,
            cas=cas,
            update_check_url=update_manager.get_update_url(chan),
            update_check_url_stable=update_manager.get_update_url('stable'),
            update_check_url_nightly=update_manager.get_update_url('nightly'),
        )

    @app.route('/about')
    def about_page():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        settings = Settings.query.first()
        channel = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
        return render_template(
            'about.html',
            version=VERSION,
            release_date=RELEASE_DATE,
            update_channel=channel,
            license_name='CC BY-NC 4.0',
            website_url='https://limristem.eu/prodotti?id=web',
            repo_url='https://github.com/Limristem/Web',
        )

    @app.route('/profile')
    def profile_page():
        if 'user_id' not in session: return redirect(url_for('login'))
        try:
            import pyotp
            totp_secret = getattr(g.user, 'totp_secret', None)
            if not totp_secret:
                totp_secret = session.get('pending_totp_secret')
                if not totp_secret or not is_valid_totp_secret(totp_secret):
                    totp_secret = pyotp.random_base32()
                    session['pending_totp_secret'] = totp_secret
            
            totp_uri = pyotp.totp.TOTP(totp_secret).provisioning_uri(name=g.user.username, issuer_name="Limristem Web")
            return render_template('profile.html', user=g.user, totp_secret=totp_secret, totp_uri=totp_uri)
        except ImportError:
            flash("PyOTP module is not installed. Please run pip install pyotp", "error")
            return render_template('profile.html', user=g.user, totp_secret=None, totp_uri=None)

    @app.route('/update_profile', methods=['POST'])
    def update_profile():
        if 'user_id' not in session: return redirect(url_for('login'))
        is_tenant = getattr(g, 'is_tenant', False)
        user = SystemUser.query.get(session['user_id']) if is_tenant else Admin.query.get(session['user_id'])
        if not user:
            session.clear()
            return redirect(url_for('login'))
        form_action = request.form.get('form_action')

        def _get_pw_hash(u):
            return u.panel_password_hash if is_tenant else u.password

        def _set_pw_hash(u, h):
            if is_tenant:
                u.panel_password_hash = h
            else:
                u.password = h
        
        if form_action == 'general':
            email_val = (request.form.get('email') or '').strip()
            if email_val and not is_valid_email(email_val):
                flash('Invalid email address', 'error')
                return redirect(url_for('profile_page'))
            user.nickname = (request.form.get('nickname') or '')[:100]
            user.email = email_val or None
            user.timezone = (request.form.get('timezone') or 'UTC')[:50]
            user.language = (request.form.get('language') or 'en')[:10]
            if user.language not in {'en', 'it', 'fr', 'es', 'de'}:
                user.language = 'en'
            if not is_tenant:
                user.notify_on_login = 'notify_on_login' in request.form
                user.notify_on_failed_login = 'notify_on_failed_login' in request.form
                user.notify_update_available = 'notify_update_available' in request.form
                user.notify_update_installed = 'notify_update_installed' in request.form
            flash('General profile updated successfully', 'success')
            
        elif form_action == 'password':
            current_password = request.form.get('current_password') or ''
            new_password = request.form.get('new_password') or ''
            confirm_password = request.form.get('confirm_password') or ''
            pw_hash = _get_pw_hash(user)
            
            if not pw_hash or not check_password_hash(pw_hash, current_password):
                flash('Current password is incorrect', 'error')
            elif new_password != confirm_password:
                flash('New passwords do not match', 'error')
            elif not new_password:
                flash('New password cannot be empty', 'error')
            elif not is_strong_password(new_password, min_length=10 if is_tenant else 12):
                min_len = 10 if is_tenant else 12
                flash(f'New password must be at least {min_len} characters and include letters and numbers', 'error')
            else:
                _set_pw_hash(user, generate_password_hash(new_password))
                db.session.commit()
                uid = user.id
                urole = g.user_role
                atype = 'tenant' if is_tenant else 'admin'
                session.clear()
                session.permanent = True
                session['user_id'] = uid
                session['account_type'] = atype
                session['user_role'] = urole
                audit.log_action('profile.password_change', resource_type='system_user' if is_tenant else 'admin', resource_id=uid, actor=user)
                flash('Password updated successfully', 'success')
                return redirect(url_for('profile_page'))
                
        elif form_action == 'avatar':
            if 'avatar_file' in request.files and not request.form.get('remove_avatar'):
                file = request.files['avatar_file']
                if file and file.filename != '':
                    try:
                        prefix = f"avatar_{'t' if is_tenant else 'a'}_{user.id}"
                        filename = _save_uploaded_asset(file, app.config['UPLOAD_FOLDER'], prefix, max_size_kb=1024)
                        user.avatar_url = url_for('uploaded_file', filename=filename)
                        flash('Avatar updated successfully', 'success')
                    except ValueError as e:
                        flash(str(e), 'error')
            elif request.form.get('remove_avatar'):
                user.avatar_url = None
                flash('Avatar removed successfully', 'success')
                
        # TOTP Settings
        elif request.form.get('totp_action'):
            action = request.form.get('totp_action')
            if action == 'enable':
                pending_secret = session.get('pending_totp_secret')
                submitted_secret = (request.form.get('totp_secret') or '').strip()
                secret = pending_secret if (pending_secret and is_valid_totp_secret(pending_secret)) else None
                code = (request.form.get('totp_code') or '').strip()
                if not secret or (submitted_secret and submitted_secret != secret):
                    flash('Invalid or expired 2FA enrollment session. Please reload and try again.', 'error')
                    return redirect(url_for('profile_page'))
                try:
                    import pyotp
                    if pyotp.TOTP(secret).verify(code, valid_window=1):
                        user.totp_secret = secret
                        user.totp_enabled = True
                        session.pop('pending_totp_secret', None)
                        audit.log_action('profile.totp_enable', resource_type='system_user' if is_tenant else 'admin', resource_id=user.id, actor=user)
                        flash('TOTP enabled successfully', 'success')
                    else:
                        flash('Invalid TOTP code', 'error')
                except ImportError:
                    flash('PyOTP module not installed', 'error')
            elif action == 'disable':
                confirm_pw = request.form.get('current_password') or request.form.get('disable_totp_password') or ''
                pw_hash = _get_pw_hash(user)
                if not confirm_pw or not pw_hash or not check_password_hash(pw_hash, confirm_pw):
                    flash('Current password required to disable 2FA', 'error')
                    return redirect(url_for('profile_page'))
                user.totp_enabled = False
                user.totp_secret = None
                session.pop('pending_totp_secret', None)
                audit.log_action('profile.totp_disable', resource_type='system_user' if is_tenant else 'admin', resource_id=user.id, actor=user)
                flash('TOTP disabled', 'success')

        db.session.commit()
        return redirect(url_for('profile_page'))

    @app.route('/uploads/<filename>')
    def uploaded_file(filename):
        safe_name = secure_filename(filename)
        if not safe_name or safe_name != filename:
            return jsonify({'error': 'Invalid filename'}), 400
        if not _allowed_upload(safe_name):
            return jsonify({'error': 'Invalid file type'}), 400
        full = os.path.join(app.config['UPLOAD_FOLDER'], safe_name)
        if not os.path.realpath(full).startswith(os.path.realpath(app.config['UPLOAD_FOLDER']) + os.sep):
            return jsonify({'error': 'Access denied'}), 403
        # Public assets (logo/avatar) — strict sandboxed CSP prevents active execution
        resp = send_from_directory(
            app.config['UPLOAD_FOLDER'],
            safe_name,
            max_age=3600,
        )
        resp.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        return resp

    @app.route('/update_settings', methods=['POST'])
    def update_settings():
        if 'user_id' not in session: return redirect(url_for('login'))
        settings = Settings.query.first()
        
        # General
        settings.app_name = (request.form.get('app_name', 'Limristem Web') or 'Limristem Web').strip()[:100]
        logo_url = (request.form.get('logo_url') or '').strip()
        favicon_url = (request.form.get('favicon_url') or '').strip()
        if logo_url and not is_safe_external_url(logo_url, allow_relative=True):
            flash('Invalid logo URL.', 'error')
            return redirect(url_for('settings_page'))
        if favicon_url and not is_safe_external_url(favicon_url, allow_relative=True):
            flash('Invalid favicon URL.', 'error')
            return redirect(url_for('settings_page'))
        if request.form.get('remove_logo'):
            settings.logo_url = None
        else:
            settings.logo_url = logo_url or None
            
        if request.form.get('remove_favicon'):
            settings.favicon_url = None
        else:
            settings.favicon_url = favicon_url or None
        settings.custom_message = request.form.get('custom_message')
        
        # New Hostname Handling
        new_hostname = (request.form.get('server_hostname') or '').strip()
        if new_hostname and not is_valid_hostname(new_hostname):
            flash('Invalid system hostname.', 'error')
            return redirect(url_for('settings_page'))
        if new_hostname and new_hostname != settings.server_hostname:
            success, msg = user_host_manager.update_system_hostname(new_hostname)
            if success:
                # Regenerate Panel Config
                user_host_manager.regenerate_panel_nginx_config(
                    new_hostname, 
                    ssl_type=settings.panel_ssl_type or 'self',
                    install_dir=_resolve_install_dir(app)
                )
                settings.server_hostname = new_hostname
                flash(f"Hostname updated to {new_hostname}. Nginx reloaded.", "success")
            else:
                flash(f"Failed to update hostname: {msg}", "error")

        # File Uploads
        if 'logo_file' in request.files and not request.form.get('remove_logo'):
            file = request.files['logo_file']
            if file and file.filename != '':
                try:
                    filename = _save_uploaded_asset(file, app.config['UPLOAD_FOLDER'], 'logo', max_size_kb=512)
                    settings.logo_url = url_for('uploaded_file', filename=filename)
                except ValueError as e:
                    flash(str(e), 'error')
                    return redirect(url_for('settings_page'))
                
        if 'favicon_file' in request.files and not request.form.get('remove_favicon'):
            file = request.files['favicon_file']
            if file and file.filename != '':
                try:
                    filename = _save_uploaded_asset(file, app.config['UPLOAD_FOLDER'], 'favicon', max_size_kb=32)
                    settings.favicon_url = url_for('uploaded_file', filename=filename)
                except ValueError as e:
                    flash(str(e), 'error')
                    return redirect(url_for('settings_page'))
        
        # Control
        smtp_server = (request.form.get('smtp_server') or '').strip()
        if smtp_server and not is_valid_hostname(smtp_server):
            flash('Invalid SMTP server hostname or IP.', 'error')
            return redirect(url_for('settings_page'))
        settings.smtp_server = smtp_server or None
        settings.smtp_port = _parse_non_negative_int(request.form.get('smtp_port'), default=0, minimum=0, maximum=65535) or None
        settings.smtp_user = request.form.get('smtp_user')
        smtp_pass = request.form.get('smtp_pass')
        if smtp_pass:
            settings.smtp_pass = smtp_pass
        settings.alert_email = request.form.get('alert_email')
        webhook_url = (request.form.get('webhook_url') or '').strip()
        if webhook_url and not is_safe_external_url(webhook_url, block_internal=True):
            flash('Invalid webhook URL.', 'error')
            return redirect(url_for('settings_page'))
        settings.webhook_url = webhook_url or None
        webhook_headers = (request.form.get('webhook_headers') or '').strip()
        if webhook_headers:
            try:
                parsed_headers = json.loads(webhook_headers)
                if not isinstance(parsed_headers, dict):
                    raise ValueError()
            except ValueError:
                flash('Webhook headers must be a valid JSON object.', 'error')
                return redirect(url_for('settings_page'))
        settings.webhook_headers = webhook_headers or None
        
        # Panel SSL Logic
        panel_ssl_type = request.form.get('panel_ssl_type')
        if panel_ssl_type and panel_ssl_type != settings.panel_ssl_type:
            settings.panel_ssl_type = panel_ssl_type
            
            # Apply Change
            if panel_ssl_type == 'letsencrypt':
                if settings.server_hostname and settings.alert_email:
                    # Async task preferred but sync for MVP
                    # This might block!
                    success, msg = ssl_manager.enable_panel_letsencrypt(settings.server_hostname, settings.alert_email)
                    if success: flash("Let's Encrypt configured for Panel.", "success")
                    else: flash(f"Let's Encrypt Error: {msg}", "error")
                else:
                    flash("Let's Encrypt requires Hostname and Alert Email to be set first.", "warning")
            elif panel_ssl_type == 'self':
                # Regenerate Self Signed if needed
                ca_id_val = request.form.get('ca_id')
                ca_cert_path = None
                ca_key_path = None
                
                if ca_id_val == 'new_ca':
                    host_part = (settings.server_hostname or 'localhost').replace('.', '_')
                    ca_name = f"CA_{host_part}_{secrets.token_hex(4)}"
                    c_succ, c_crt, c_key = ssl_manager.generate_ca(ca_name, settings.server_hostname or 'localhost')
                    if c_succ:
                        new_ca = CertificateAuthority(name=ca_name, cert_path=c_crt, key_path=c_key)
                        db.session.add(new_ca)
                        db.session.commit()
                        ca_cert_path = c_crt
                        ca_key_path = c_key
                elif ca_id_val and ca_id_val.isdigit():
                    ca = CertificateAuthority.query.get(int(ca_id_val))
                    if ca:
                        ca_cert_path = ca.cert_path
                        ca_key_path = ca.key_path

                install_dir_resolved = _resolve_install_dir(app)
                succ, msg = ssl_manager.generate_panel_selfsigned(
                    settings.server_hostname or 'localhost', 
                    install_dir_resolved,
                    ca_cert_path, ca_key_path
                )
                
                if succ:
                    flash('Self-Signed Certificate regenerated for Panel.', 'success')
                    user_host_manager.regenerate_panel_nginx_config(
                        settings.server_hostname or 'localhost', 
                        ssl_type='self',
                        install_dir=install_dir_resolved
                    )
                else:
                    flash(f'Self-Signed Error: {msg}', 'error')

        # Panel Cert Uploads (Manual)
        if panel_ssl_type == 'manual':
            if 'panel_cert' in request.files and 'panel_key' in request.files:
                cert_file = request.files['panel_cert']
                key_file = request.files['panel_key']
                if cert_file and key_file and cert_file.filename != '' and key_file.filename != '':
                    try:
                        cert_pem = cert_file.read().decode('utf-8', errors='strict')
                        key_pem = key_file.read().decode('utf-8', errors='strict')
                        ok_kp, kp_err = _verify_pem_keypair(cert_pem, key_pem)
                        if not ok_kp:
                            flash(f'Invalid Panel SSL Certificate/Key: {kp_err}', 'error')
                            return redirect(url_for('settings_page'))
                        cert_path = os.path.join(app.instance_path, 'panel.crt')
                        key_path = os.path.join(app.instance_path, 'panel.key')
                        ssl_manager._write_text_file(cert_path, cert_pem, mode=0o644)
                        ssl_manager._write_text_file(key_path, key_pem, mode=0o600)
                        flash('Panel SSL Certificate uploaded.', 'success')
                        # Trigger reload
                        user_host_manager.regenerate_panel_nginx_config(
                            settings.server_hostname or 'localhost', 
                            ssl_type='manual',
                            install_dir=_resolve_install_dir(app)
                        )
                    except Exception as e:
                        flash(f'Failed to update Panel SSL: {e}', 'error')

        # Panel Limits & Config
        panel_limit = _parse_non_negative_int(request.form.get('panel_upload_limit_mb', 100), default=100, minimum=1, maximum=1024)
        panel_timeout = _parse_non_negative_int(request.form.get('panel_timeout_seconds', 300), default=300, minimum=10, maximum=3600)
        
        if panel_limit != settings.panel_upload_limit_mb or panel_timeout != settings.panel_timeout_seconds:
            settings.panel_upload_limit_mb = panel_limit
            settings.panel_timeout_seconds = panel_timeout
            
            # Update System Config
            success, msg = user_host_manager.update_panel_config(panel_limit, panel_timeout)
            if not success:
                flash(f"Warning: Panel config saved but system update failed: {msg}", "warning")
            else:
                flash("Panel configuration updated. Service might restart.", "success")

        # Security logs retention (reports & bans)
        if 'security_log_retention_days' in request.form:
            ret_val = _parse_non_negative_int(
                request.form.get('security_log_retention_days', 30), default=30, minimum=0, maximum=3650
            )
            settings.security_log_retention_days = ret_val

        # Alerts
        settings.cpu_limit = _parse_non_negative_int(request.form.get('cpu_limit', 90), default=90, minimum=1, maximum=100)
        settings.ram_limit = _parse_non_negative_int(request.form.get('ram_limit', 90), default=90, minimum=1, maximum=100)
        settings.disk_limit = _parse_non_negative_int(request.form.get('disk_limit', 90), default=90, minimum=1, maximum=100)
        
        # Instance Updates
        if request.form.get('auto_update') == 'on':
            settings.auto_update = True
        else:
            settings.auto_update = False

        if 'update_channel' in request.form:
            old_channel = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
            new_channel = normalize_update_channel(request.form.get('update_channel'))
            settings.update_channel = new_channel
            if new_channel != old_channel:
                session.pop('available_update', None)

        db.session.commit()
        audit.log_action(
            'settings.update',
            resource_type='settings',
            details={
                'hostname': settings.server_hostname,
                'update_channel': settings.update_channel,
                'security_log_retention_days': settings.security_log_retention_days,
            },
        )
        flash('Settings updated', 'success')
        return redirect(url_for('settings_page'))

    @app.route('/download_ca/<int:ca_id>')
    def download_ca(ca_id):
        if 'user_id' not in session: return redirect(url_for('login'))
        ca = CertificateAuthority.query.get(ca_id)
        allowed_roots = [
            app.instance_path,
            '/etc/nginx/ssl',
            os.path.join(INSTALL_DIR, 'instance'),
        ]
        if not ca or not is_safe_cert_path(ca.cert_path, allowed_roots):
            flash('Certificate Authority not found.', 'error')
            return redirect(url_for('settings_page'))
        
        safe_name = secure_filename(ca.name.replace(' ', '_')) or 'ca'
        return send_file(ca.cert_path, as_attachment=True, download_name=f"{safe_name}.crt")

    @app.route('/check_updates', methods=['POST'])
    def check_updates():
        if 'user_id' not in session: return redirect(url_for('login'))
        settings = Settings.query.first()
        if 'update_channel' in request.form:
            old_chan = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
            new_chan = normalize_update_channel(request.form.get('update_channel'))
            settings.update_channel = new_chan
            if new_chan != old_chan:
                session.pop('available_update', None)
        chan = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
        
        has_update, new_version, err = update_manager.check_for_updates(channel=chan)
        settings.last_update_check = datetime.now()
        db.session.commit()
        
        if err:
            flash(f"Update Check Error ({chan}): {err}", "error")
        elif has_update:
            flash(f"New Version Available ({chan}): {new_version}. Install now available.", "info")
            session['available_update'] = new_version
            
            # Create alert and send email if not already alerted for this version
            msg = f"New version available ({chan}): {new_version}. Current: {VERSION}"
            existing_alert = Alert.query.filter(Alert.subject == "Update Available", Alert.message.like(f"%{new_version}%")).first()
            if not existing_alert:
                admins = Admin.query.all()
                emails_to_notify = [a.email for a in admins if a.notify_update_available and a.email]
                if emails_to_notify:
                    for email in emails_to_notify:
                        monitor.send_alert(settings, "Update Available", msg, target_email=email)
                else:
                    monitor.send_alert(settings, "Update Available", msg, disable_email=True)
        else:
            flash(f"You are using the latest version on the '{chan}' channel.", "success")
            session.pop('available_update', None)
            
        return redirect(url_for('settings_page'))

    @app.route('/start_install_update', methods=['POST'])
    def start_install_update():
        if 'user_id' not in session: return {'error': 'Unauthorized'}, 401
        settings = Settings.query.first()
        chan = normalize_update_channel(getattr(settings, 'update_channel', 'stable'))
        
        # Determine path to helper script
        script_path = os.path.join(app.root_path, 'run_update_task.py')
        
        cmd = [sys.executable, script_path, chan]
        
        task_id, err = task_manager.start_task(cmd)
        if not task_id: return {'error': err}, 500
        audit.log_action('update.install_start', resource_type='system', details={'channel': chan, 'task_id': task_id})
        
        return {'task_id': task_id}


    @app.route('/test_email', methods=['POST'])
    def test_email():
        if 'user_id' not in session: return redirect(url_for('login'))
        
        user = Admin.query.get(session['user_id'])
        settings = Settings.query.first()
        
        target_email = user.email if user and user.email else (settings.alert_email if settings else None)
        
        if not settings or not settings.smtp_server or not target_email:
            flash("SMTP server or Profile/Alert Email is not configured.", "error")
            return redirect(url_for('settings_page'))
            
        try:
            import smtplib
            from email.mime.text import MIMEText
            
            msg = MIMEText("This is a test email from Limristem Web Control Panel.")
            msg['Subject'] = "[Limristem Web Alert] Test Email"
            msg['From'] = settings.smtp_user
            msg['To'] = target_email

            with smtplib.SMTP(settings.smtp_server, settings.smtp_port, timeout=10) as server:
                server.starttls()
                server.login(settings.smtp_user, settings.smtp_pass)
                server.send_message(msg)
                

            flash('Test email sent successfully!', 'success')
        except Exception as e:
            flash(f'Failed to send email. Raw error: {str(e)}', 'error')
        return redirect(url_for('settings_page'))

    @app.route('/test_webhook', methods=['POST'])
    def test_webhook():
        if 'user_id' not in session: return redirect(url_for('login'))
        settings = Settings.query.first()
        webhook_url = (request.form.get('webhook_url') or '').strip()
        if webhook_url and not is_safe_external_url(webhook_url, block_internal=True):
            flash('Invalid webhook URL.', 'error')
            return redirect(url_for('settings_page'))
        webhook_headers = (request.form.get('webhook_headers') or '').strip()
        if webhook_headers:
            try:
                parsed_headers = json.loads(webhook_headers)
                if not isinstance(parsed_headers, dict):
                    raise ValueError()
            except ValueError:
                flash('Webhook headers must be a valid JSON object.', 'error')
                return redirect(url_for('settings_page'))

        settings.webhook_url = webhook_url or None
        settings.webhook_headers = webhook_headers or None
        db.session.commit()
        
        try:
            monitor.send_alert(settings, "Test Webhook", "This is a test webhook from Limristem Web Control Panel.")
            flash('Test webhook sent (check response). Settings Saved.', 'success')
        except Exception as e:
            flash(f'Failed to send webhook: {e}', 'error')
        return redirect(url_for('settings_page'))

    # ------------------------------------------------------------------
    # Multi-admin RBAC, Audit log, fail2ban security
    # ------------------------------------------------------------------

    @app.route('/admins')
    def admins_page():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        admins = Admin.query.order_by(Admin.id.asc()).all()
        return render_template('admins.html', admins=admins, roles=STAFF_ROLES)

    @app.route('/create_admin', methods=['POST'])
    def create_admin():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        allowed, retry_after, _ = rate_limit.hit('sensitive', request.remote_addr or '0.0.0.0')
        if not allowed:
            flash(f'Too many sensitive actions. Wait {retry_after}s.', 'error')
            return redirect(url_for('admins_page'))

        username = (request.form.get('username') or '').strip()[:80]
        password = request.form.get('password') or ''
        role = normalize_role(request.form.get('role'))
        email = (request.form.get('email') or '').strip() or None
        nickname = (request.form.get('nickname') or '').strip()[:100] or None

        if not username or not _is_valid_admin_username(username):
            flash('Invalid admin username (use 3-32 chars: letters, numbers, _.-).', 'error')
            return redirect(url_for('admins_page'))
        if not is_strong_password(password, min_length=12):
            flash('Password must be at least 12 characters and include letters and numbers.', 'error')
            return redirect(url_for('admins_page'))
        if email and not is_valid_email(email):
            flash('Invalid email address.', 'error')
            return redirect(url_for('admins_page'))
        if Admin.query.filter_by(username=username).first():
            flash('Username already exists.', 'error')
            return redirect(url_for('admins_page'))
        # Only superadmin can create other superadmins
        if role == ROLE_SUPERADMIN and normalize_role(getattr(g.user, 'role', None)) != ROLE_SUPERADMIN:
            flash('Only superadmins can create superadmin accounts.', 'error')
            return redirect(url_for('admins_page'))

        new_admin = Admin(
            username=username,
            password=generate_password_hash(password),
            role=role,
            email=email,
            nickname=nickname,
            is_active=True,
            created_by_id=g.user.id if g.user else None,
            created_at=datetime.now(),
        )
        db.session.add(new_admin)
        db.session.commit()
        audit.log_action(
            'admin.create',
            resource_type='admin',
            resource_id=new_admin.id,
            details={'username': username, 'role': role},
        )
        flash(f'Admin "{username}" created with role {role}.', 'success')
        return redirect(url_for('admins_page'))

    @app.route('/edit_admin/<int:admin_id>', methods=['POST'])
    def edit_admin(admin_id):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        target = Admin.query.get(admin_id)
        if not target:
            flash('Admin not found.', 'error')
            return redirect(url_for('admins_page'))

        action = request.form.get('action') or 'update'
        if action == 'update':
            role = normalize_role(request.form.get('role', target.role))
            email = (request.form.get('email') or '').strip() or None
            nickname = (request.form.get('nickname') or '').strip()[:100] or None
            password = request.form.get('password') or ''
            is_active = request.form.get('is_active') == '1'

            # Prevent locking yourself out of the last superadmin
            if target.id == g.user.id and role != ROLE_SUPERADMIN:
                other_sa = Admin.query.filter(
                    Admin.role == ROLE_SUPERADMIN,
                    Admin.id != target.id,
                ).filter((Admin.is_active == True) | (Admin.is_active.is_(None))).count()  # noqa: E712
                if other_sa == 0:
                    flash('Cannot demote the last active superadmin.', 'error')
                    return redirect(url_for('admins_page'))
            if target.id == g.user.id and not is_active:
                flash('Cannot deactivate your own account.', 'error')
                return redirect(url_for('admins_page'))
            if role == ROLE_SUPERADMIN and normalize_role(getattr(g.user, 'role', None)) != ROLE_SUPERADMIN:
                flash('Only superadmins can assign the superadmin role.', 'error')
                return redirect(url_for('admins_page'))
            if email and not is_valid_email(email):
                flash('Invalid email address.', 'error')
                return redirect(url_for('admins_page'))
            if password and not is_strong_password(password, min_length=12):
                flash('Password must be at least 12 characters and include letters and numbers.', 'error')
                return redirect(url_for('admins_page'))

            old_role = target.role
            target.role = role
            target.email = email
            target.nickname = nickname
            target.is_active = is_active
            if password:
                target.password = generate_password_hash(password)
            db.session.commit()
            audit.log_action(
                'admin.update',
                resource_type='admin',
                resource_id=target.id,
                details={
                    'username': target.username,
                    'old_role': old_role,
                    'new_role': role,
                    'is_active': is_active,
                    'password_changed': bool(password),
                },
            )
            flash(f'Admin "{target.username}" updated.', 'success')
        return redirect(url_for('admins_page'))

    @app.route('/delete_admin/<int:admin_id>', methods=['POST'])
    def delete_admin(admin_id):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        target = Admin.query.get(admin_id)
        if not target:
            flash('Admin not found.', 'error')
            return redirect(url_for('admins_page'))
        if target.id == g.user.id:
            flash('Cannot delete your own account.', 'error')
            return redirect(url_for('admins_page'))
        if normalize_role(target.role) == ROLE_SUPERADMIN:
            other_sa = Admin.query.filter(
                Admin.role == ROLE_SUPERADMIN,
                Admin.id != target.id,
            ).filter((Admin.is_active == True) | (Admin.is_active.is_(None))).count()  # noqa: E712
            if other_sa == 0:
                flash('Cannot delete the last active superadmin.', 'error')
                return redirect(url_for('admins_page'))

        uname = target.username
        uid = target.id
        db.session.delete(target)
        db.session.commit()
        audit.log_action('admin.delete', resource_type='admin', resource_id=uid, details={'username': uname})
        flash(f'Admin "{uname}" deleted.', 'success')
        return redirect(url_for('admins_page'))

    @app.route('/audit')
    def audit_page():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        page = _parse_non_negative_int(request.args.get('page', 1), default=1, minimum=1, maximum=100000)
        per_page = 50
        q = AuditLog.query.order_by(AuditLog.id.desc())
        action_filter = (request.args.get('action') or '').strip()
        if action_filter:
            q = q.filter(AuditLog.action == action_filter[:80])
        total = q.count()
        rows = q.offset((page - 1) * per_page).limit(per_page).all()
        chain_ok, chain_msg, broken_id = audit.verify_chain(limit=2000)
        return render_template(
            'audit.html',
            entries=rows,
            page=page,
            per_page=per_page,
            total=total,
            action_filter=action_filter,
            chain_ok=chain_ok,
            chain_msg=chain_msg,
            broken_id=broken_id,
        )

    @app.route('/security', methods=('GET', 'POST'))
    def security_page():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if request.method == 'POST':
            action = request.form.get('action')
            if action == 'install_fail2ban':
                allowed, retry_after, _ = rate_limit.hit('sensitive', request.remote_addr or '0.0.0.0')
                if not allowed:
                    flash(f'Too many sensitive actions. Wait {retry_after}s.', 'error')
                    return redirect(url_for('security_page'))
                ok, msg = fail2ban_helper.install_base_jails()
                audit.log_action(
                    'security.fail2ban_install',
                    resource_type='fail2ban',
                    details={'success': ok, 'message': msg},
                )
                flash(msg, 'success' if ok else 'error')
                return redirect(url_for('security_page'))

        def _build_unified_bans(now_dt):
            """Merge active Fail2Ban bans (with ManagedBanOverride) and Panel DB BannedIP rows."""
            try:
                BannedIP.query.filter(BannedIP.banned_until <= now_dt).delete()
                db.session.commit()
            except Exception:
                db.session.rollback()
            panel_bans_rows = (
                BannedIP.query.filter(BannedIP.banned_until > now_dt)
                .order_by(BannedIP.banned_until.desc())
                .all()
            )
            f2b_st = fail2ban_helper.get_full_status()
            ov_map = {
                (o.jail, o.ip_address): o
                for o in ManagedBanOverride.query.all()
            }
            all_bans = []
            for entry in f2b_st.get('banned_entries') or []:
                ov = ov_map.get((entry['jail'], entry['ip']))
                is_custom = False
                ban_perm = bool(entry.get('ban_permanent'))
                ban_exp = entry.get('ban_expires') or '—'
                ban_exp_input = ''
                ban_dur_lbl = entry.get('ban_duration_label') or '—'
                ban_expired = bool(entry.get('ban_expired'))
                reason_txt = f"{entry.get('jail_label') or entry['jail']}"
                if ov:
                    is_custom = True
                    if ov.reason:
                        reason_txt = ov.reason
                    if ov.is_permanent:
                        ban_perm = True
                        ban_exp = 'permanent'
                        ban_dur_lbl = 'permanent'
                        ban_expired = False
                    elif ov.expires_at:
                        ban_perm = False
                        ban_exp = ov.expires_at.strftime('%Y-%m-%d %H:%M:%S')
                        ban_exp_input = ov.expires_at.strftime('%Y-%m-%dT%H:%M')
                        rem_s = max(0, int((ov.expires_at - now_dt).total_seconds()))
                        ban_dur_lbl = fail2ban_helper._format_duration(rem_s)
                        ban_expired = (ov.expires_at <= now_dt)
                elif not ban_perm and ban_exp and ban_exp != '—':
                    try:
                        ban_exp_input = datetime.strptime(ban_exp, '%Y-%m-%d %H:%M:%S').strftime('%Y-%m-%dT%H:%M')
                    except ValueError:
                        pass
                all_bans.append({
                    'source': 'fail2ban',
                    'ban_id': None,
                    'ip': entry['ip'],
                    'jail': entry['jail'],
                    'jail_label': entry.get('jail_label') or entry['jail'],
                    'ban_start': entry.get('ban_start') or '—',
                    'ban_duration_label': ban_dur_lbl,
                    'ban_expires': ban_exp,
                    'ban_expires_input': ban_exp_input,
                    'ban_permanent': ban_perm,
                    'ban_expired': ban_expired,
                    'is_custom_expiry': is_custom,
                    'reason': reason_txt,
                })
            for b in panel_bans_rows:
                is_perm = b.banned_until.year >= 2099
                rem_s = max(0, int((b.banned_until - now_dt).total_seconds()))
                all_bans.append({
                    'source': 'panel',
                    'ban_id': b.id,
                    'ip': b.ip_address,
                    'jail': 'panel',
                    'jail_label': 'Panel DB',
                    'ban_start': '—',
                    'ban_duration_label': ('permanent' if is_perm else fail2ban_helper._format_duration(rem_s)),
                    'ban_expires': ('permanent' if is_perm else b.banned_until.strftime('%Y-%m-%d %H:%M:%S')),
                    'ban_expires_input': ('' if is_perm else b.banned_until.strftime('%Y-%m-%dT%H:%M')),
                    'ban_permanent': is_perm,
                    'ban_expired': False,
                    'is_custom_expiry': False,
                    'reason': (b.reason or '').strip() or 'Web Login / Panel Ban',
                })
            return all_bans, panel_bans_rows, f2b_st

        now = datetime.now()
        all_bans, panel_bans, f2b_status = _build_unified_bans(now)
        panel_ban_timings = {
            b.id: ('permanent' if b.banned_until.year >= 2099 else fail2ban_helper._format_duration(max(0, int((b.banned_until - now).total_seconds()))))
            for b in panel_bans
        }
        redis_url = bool(os.environ.get('LIMRISTEM_REDIS_URL') or os.environ.get('REDIS_URL'))
        return render_template(
            'security.html',
            f2b=f2b_status,
            panel_bans=panel_bans,
            panel_ban_timings=panel_ban_timings,
            banned_preview=all_bans[:6],
            banned_total=len(all_bans),
            current_ip=(request.remote_addr or '').strip(),
            redis_configured=redis_url,
            roles=STAFF_ROLES,
        )

    @app.route('/security/bans', methods=['GET'])
    def security_bans_page():
        if 'user_id' not in session:
            return redirect(url_for('login'))
        import math
        now = datetime.now()
        # Reuse the exact unified builder logic inline
        try:
            BannedIP.query.filter(BannedIP.banned_until <= now).delete()
            db.session.commit()
        except Exception:
            db.session.rollback()
        panel_bans_rows = BannedIP.query.filter(BannedIP.banned_until > now).order_by(BannedIP.banned_until.desc()).all()
        f2b_st = fail2ban_helper.get_full_status()
        ov_map = {(o.jail, o.ip_address): o for o in ManagedBanOverride.query.all()}
        all_bans = []
        for entry in f2b_st.get('banned_entries') or []:
            ov = ov_map.get((entry['jail'], entry['ip']))
            is_custom = False
            ban_perm = bool(entry.get('ban_permanent'))
            ban_exp = entry.get('ban_expires') or '—'
            ban_exp_input = ''
            ban_dur_lbl = entry.get('ban_duration_label') or '—'
            ban_expired = bool(entry.get('ban_expired'))
            reason_txt = entry.get('jail_label') or entry['jail']
            if ov:
                is_custom = True
                if ov.reason:
                    reason_txt = ov.reason
                if ov.is_permanent:
                    ban_perm = True
                    ban_exp = 'permanent'
                    ban_dur_lbl = 'permanent'
                    ban_expired = False
                elif ov.expires_at:
                    ban_perm = False
                    ban_exp = ov.expires_at.strftime('%Y-%m-%d %H:%M:%S')
                    ban_exp_input = ov.expires_at.strftime('%Y-%m-%dT%H:%M')
                    rem_s = max(0, int((ov.expires_at - now).total_seconds()))
                    ban_dur_lbl = fail2ban_helper._format_duration(rem_s)
                    ban_expired = (ov.expires_at <= now)
            elif not ban_perm and ban_exp and ban_exp != '—':
                try:
                    ban_exp_input = datetime.strptime(ban_exp, '%Y-%m-%d %H:%M:%S').strftime('%Y-%m-%dT%H:%M')
                except ValueError:
                    pass
            all_bans.append({
                'source': 'fail2ban',
                'ban_id': None,
                'ip': entry['ip'],
                'jail': entry['jail'],
                'jail_label': entry.get('jail_label') or entry['jail'],
                'ban_start': entry.get('ban_start') or '—',
                'ban_duration_label': ban_dur_lbl,
                'ban_expires': ban_exp,
                'ban_expires_input': ban_exp_input,
                'ban_permanent': ban_perm,
                'ban_expired': ban_expired,
                'is_custom_expiry': is_custom,
                'reason': reason_txt,
            })
        for b in panel_bans_rows:
            is_perm = b.banned_until.year >= 2099
            rem_s = max(0, int((b.banned_until - now).total_seconds()))
            all_bans.append({
                'source': 'panel',
                'ban_id': b.id,
                'ip': b.ip_address,
                'jail': 'panel',
                'jail_label': 'Panel DB',
                'ban_start': '—',
                'ban_duration_label': ('permanent' if is_perm else fail2ban_helper._format_duration(rem_s)),
                'ban_expires': ('permanent' if is_perm else b.banned_until.strftime('%Y-%m-%d %H:%M:%S')),
                'ban_expires_input': ('' if is_perm else b.banned_until.strftime('%Y-%m-%dT%H:%M')),
                'ban_permanent': is_perm,
                'ban_expired': False,
                'is_custom_expiry': False,
                'reason': (b.reason or '').strip() or 'Web Login / Panel Ban',
            })

        src_filter = (request.args.get('source') or 'all').strip().lower()
        if src_filter not in ('all', 'fail2ban', 'panel'):
            src_filter = 'all'
        q = (request.args.get('q') or '').strip()
        ql = q.lower()
        filtered = [
            b for b in all_bans
            if (src_filter == 'all' or b['source'] == src_filter)
            and (not ql or ql in b['ip'].lower() or ql in b['jail'].lower() or ql in b['reason'].lower())
        ]
        try:
            per_page = int(request.args.get('per_page', 25))
        except (TypeError, ValueError):
            per_page = 25
        if per_page not in (10, 25, 50, 100):
            per_page = 25
        try:
            page = max(1, int(request.args.get('page', 1)))
        except (TypeError, ValueError):
            page = 1
        total = len(filtered)
        pages = max(1, math.ceil(total / per_page)) if total else 1
        page = min(page, pages)
        start = (page - 1) * per_page
        page_items = filtered[start:start + per_page]

        if request.args.get('format') == 'json':
            return jsonify({
                'ok': True,
                'bans': page_items,
                'total': total,
                'page': page,
                'per_page': per_page,
                'pages': pages,
                'counts': {
                    'all': len(all_bans),
                    'fail2ban': sum(1 for x in all_bans if x['source'] == 'fail2ban'),
                    'panel': sum(1 for x in all_bans if x['source'] == 'panel'),
                },
            })
        return render_template(
            'security_bans.html',
            bans=page_items,
            f2b=f2b_st,
            src_filter=src_filter,
            search=q,
            pagination={'page': page, 'per_page': per_page, 'total': total, 'pages': pages},
            counts={
                'all': len(all_bans),
                'fail2ban': sum(1 for x in all_bans if x['source'] == 'fail2ban'),
                'panel': sum(1 for x in all_bans if x['source'] == 'panel'),
            },
            current_ip=(request.remote_addr or '').strip(),
        )

    @app.route('/security/ban/update', methods=['POST'])
    def security_update_ban():
        if 'user_id' not in session:
            return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
        data = _req_payload()
        source = (data.get('source') or '').strip().lower()
        ip_raw = (data.get('ip') or '').strip()
        jail = (data.get('jail') or '').strip()
        mode = (data.get('mode') or 'duration').strip().lower()
        reason = (data.get('reason') or '').strip()[:255] or None

        try:
            addr = str(ipaddress.ip_address(ip_raw))
        except ValueError:
            return jsonify({'ok': False, 'error': 'Invalid IPv4 or IPv6 address.'}), 400
        if source not in ('panel', 'fail2ban'):
            return jsonify({'ok': False, 'error': 'Invalid ban source.'}), 400

        now_dt = datetime.now()
        is_perm = False
        new_expiry = None
        if mode == 'permanent':
            is_perm = True
            new_expiry = datetime(2099, 12, 31, 23, 59, 59)
        elif mode == 'expires_at':
            raw_exp = (data.get('expires_at') or '').strip()
            parsed = None
            for fmt in ('%Y-%m-%dT%H:%M', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M'):
                try:
                    parsed = datetime.strptime(raw_exp, fmt)
                    break
                except ValueError:
                    continue
            if parsed is None:
                return jsonify({'ok': False, 'error': 'Invalid expiry date/time format.'}), 400
            if parsed <= now_dt:
                return jsonify({'ok': False, 'error': 'Expiry date/time must be in the future.'}), 400
            new_expiry = parsed
        else:
            mins = _parse_non_negative_int(data.get('duration_minutes'), default=60, minimum=1, maximum=525600)
            new_expiry = now_dt + timedelta(minutes=mins)

        if source == 'panel':
            row = BannedIP.query.filter_by(ip_address=addr).first()
            if not row:
                return jsonify({'ok': False, 'error': 'Panel DB ban not found.'}), 404
            row.banned_until = new_expiry
            if reason is not None or 'reason' in data:
                row.reason = reason
            db.session.commit()
            msg = f"Updated Panel DB ban for {addr} ({'permanent' if is_perm else new_expiry.strftime('%Y-%m-%d %H:%M:%S')})."
        else:
            if not jail or not fail2ban_helper._JAIL_NAME_RE.fullmatch(jail):
                return jsonify({'ok': False, 'error': 'Invalid Fail2Ban jail.'}), 400
            ov = ManagedBanOverride.query.filter_by(jail=jail, ip_address=addr).first()
            if not ov:
                ov = ManagedBanOverride(jail=jail, ip_address=addr)
                db.session.add(ov)
            ov.is_permanent = is_perm
            ov.expires_at = None if is_perm else new_expiry
            if reason is not None or 'reason' in data:
                ov.reason = reason
            ov.updated_at = now_dt
            ov.updated_by_username = getattr(g.user, 'username', None)
            db.session.commit()
            # Ensure active in Fail2Ban if not already (without editing Fail2Ban config/DB)
            if fail2ban_helper.is_fail2ban_installed():
                st = fail2ban_helper._parse_jail_status(jail)
                if addr not in set(st.get('banned_ips') or []):
                    fail2ban_helper.ban_ip(addr, jail_id=jail, current_admin_ip=(request.remote_addr or '').strip())
            msg = (
                f"Updated Fail2Ban expiry override for {addr} ({jail}) to "
                f"{'permanent' if is_perm else new_expiry.strftime('%Y-%m-%d %H:%M:%S')}. "
                f"Enforced automatically by Limristem Web without modifying Fail2Ban files."
            )

        audit.log_action(
            'security.ban_update',
            resource_type='ip',
            resource_id=addr,
            details={'source': source, 'jail': jail, 'mode': mode, 'permanent': is_perm, 'expires_at': None if is_perm else new_expiry.isoformat(), 'reason': reason},
        )
        return jsonify({'ok': True, 'message': msg}), 200

    @app.route('/security/jail/<jail_id>/events', methods=['GET'])
    def security_jail_events(jail_id):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        event_type = (request.args.get('type') or 'all').strip().lower()
        if event_type not in ('all', 'failed', 'banned'):
            event_type = 'all'
        view = (request.args.get('view') or 'events').strip().lower()
        if view not in ('events', 'ips'):
            view = 'events'
        page = request.args.get('page', 1)
        per_page = request.args.get('per_page', 25)
        search = (request.args.get('q') or '').strip()
        settings_obj = Settings.query.first()
        ret_days = int(getattr(settings_obj, 'security_log_retention_days', 30) if (settings_obj and getattr(settings_obj, 'security_log_retention_days', None) is not None) else 30)
        details = fail2ban_helper.get_jail_events(
            jail_id,
            event_type=event_type,
            page=page,
            per_page=per_page,
            search=search,
            view=view,
            retention_days=ret_days,
        )
        if details is None:
            if _wants_json_response():
                return jsonify({'ok': False, 'error': 'Invalid jail ID.'}), 404
            flash('Invalid jail ID.', 'error')
            return redirect(url_for('security_page'))
        if request.args.get('format') == 'json':
            return jsonify({'ok': True, **details})
        return render_template(
            'security_events.html',
            details=details,
            event_type=event_type,
            active_view=view,
            current_ip=(request.remote_addr or '').strip(),
        )

    @app.route('/security/jail/<jail_id>/event-detail', methods=['GET'])
    def security_jail_event_detail(jail_id):
        if 'user_id' not in session:
            return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
        ip = (request.args.get('ip') or '').strip()
        ts = (request.args.get('ts') or '').strip()
        kind = (request.args.get('event') or 'found').strip().lower()
        settings_obj = Settings.query.first()
        ret_days = int(getattr(settings_obj, 'security_log_retention_days', 30) if (settings_obj and getattr(settings_obj, 'security_log_retention_days', None) is not None) else 30)
        detail, err = fail2ban_helper.get_event_detail(
            jail_id, ip, timestamp=ts, event_kind=kind, retention_days=ret_days
        )
        if err:
            return jsonify({'ok': False, 'error': err}), 400
        return jsonify({'ok': True, 'detail': detail}), 200

    @app.route('/security/jail/toggle', methods=['POST'])
    def security_toggle_jail():
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if _wants_json_response() else redirect(url_for('login'))
        data = _req_payload()
        jail_id = (data.get('jail') or '').strip()
        raw_enabled = data.get('enabled')
        if isinstance(raw_enabled, bool):
            enabled = raw_enabled
        elif isinstance(raw_enabled, int) and raw_enabled in (0, 1):
            enabled = bool(raw_enabled)
        elif isinstance(raw_enabled, str) and raw_enabled.strip().lower() in ('true', '1', 'yes', 'on', 'false', '0', 'no', 'off'):
            enabled = raw_enabled.strip().lower() in ('true', '1', 'yes', 'on')
        else:
            err = 'Invalid enabled state.'
            if _wants_json_response():
                return jsonify({'ok': False, 'error': err}), 400
            flash(err, 'error')
            return redirect(url_for('security_page'))

        ok, msg = fail2ban_helper.set_jail_enabled(jail_id, enabled)
        audit.log_action(
            'security.jail_toggle',
            resource_type='fail2ban_jail',
            resource_id=jail_id,
            details={'enabled': enabled, 'success': ok, 'message': msg},
        )
        if _wants_json_response():
            return jsonify({'ok': ok, 'message': msg, 'error': None if ok else msg, 'jail': jail_id, 'enabled': enabled}), (200 if ok else 400)
        flash(msg, 'success' if ok else 'error')
        return redirect(url_for('security_page'))

    @app.route('/security/jail/update', methods=['POST'])
    def security_update_jail():
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if _wants_json_response() else redirect(url_for('login'))
        data = _req_payload()
        jail_id = (data.get('jail') or '').strip()
        ok, msg = fail2ban_helper.update_jail_params(
            jail_id,
            data.get('maxretry'),
            data.get('findtime'),
            data.get('bantime'),
        )
        audit.log_action(
            'security.jail_update',
            resource_type='fail2ban_jail',
            resource_id=jail_id,
            details={
                'maxretry': data.get('maxretry'),
                'findtime': data.get('findtime'),
                'bantime': data.get('bantime'),
                'success': ok,
                'message': msg,
            },
        )
        if _wants_json_response():
            return jsonify({'ok': ok, 'message': msg, 'error': None if ok else msg}), (200 if ok else 400)
        flash(msg, 'success' if ok else 'error')
        return redirect(url_for('security_page'))

    @app.route('/security/ban', methods=['POST'])
    def security_ban_ip():
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if _wants_json_response() else redirect(url_for('login'))
        data = _req_payload()
        ip_raw = (data.get('ip') or '').strip()
        target = (data.get('target') or 'all_and_panel').strip()
        duration_minutes = _parse_non_negative_int(
            data.get('duration_minutes'), default=60, minimum=1, maximum=525600
        )
        reason_input = (data.get('reason') or '').strip()[:255] or None
        current_ip = (request.remote_addr or '').strip()

        addr, err = fail2ban_helper._validate_ban_target_ip(ip_raw)
        if err:
            if _wants_json_response():
                return jsonify({'ok': False, 'error': err}), 400
            flash(err, 'error')
            return redirect(url_for('security_page'))
        if current_ip and addr == current_ip:
            err = f'Refusing to ban your own current IP ({addr}) to prevent lockout.'
            if _wants_json_response():
                return jsonify({'ok': False, 'error': err}), 400
            flash(err, 'error')
            return redirect(url_for('security_page'))

        f2b_installed = fail2ban_helper.is_fail2ban_installed()
        messages = []
        ok = False

        if target == 'panel':
            banned_until = datetime.now() + timedelta(minutes=duration_minutes)
            existing = BannedIP.query.filter_by(ip_address=addr).first()
            if existing:
                existing.banned_until = banned_until
                if reason_input is not None:
                    existing.reason = reason_input
            else:
                db.session.add(BannedIP(ip_address=addr, banned_until=banned_until, reason=reason_input or 'Manual panel ban'))
            db.session.commit()
            ok = True
            messages.append(f'IP {addr} banned in Panel DB for {duration_minutes} min.')
        elif target == 'all_and_panel':
            f2b_ok = False
            f2b_msg = ''
            if f2b_installed:
                f2b_ok, f2b_msg = fail2ban_helper.ban_ip(addr, jail_id='all', current_admin_ip=current_ip)
                if not f2b_ok and 'Trusted Whitelist' in f2b_msg:
                    if _wants_json_response():
                        return jsonify({'ok': False, 'error': f2b_msg}), 400
                    flash(f2b_msg, 'error')
                    return redirect(url_for('security_page'))
            banned_until = datetime.now() + timedelta(minutes=duration_minutes)
            existing = BannedIP.query.filter_by(ip_address=addr).first()
            if existing:
                existing.banned_until = banned_until
                if reason_input is not None:
                    existing.reason = reason_input
            else:
                db.session.add(BannedIP(ip_address=addr, banned_until=banned_until, reason=reason_input or 'Manual panel ban'))
            db.session.commit()
            ok = True
            messages.append(f'Panel DB ban active ({duration_minutes} min).')
            if f2b_installed:
                messages.append(f2b_msg if f2b_ok else f'fail2ban notice: {f2b_msg}')
        else:
            f2b_ok, f2b_msg = fail2ban_helper.ban_ip(addr, jail_id=target, current_admin_ip=current_ip)
            ok = f2b_ok
            if ok and reason_input:
                ov = ManagedBanOverride.query.filter_by(jail=target, ip_address=addr).first()
                if not ov:
                    ov = ManagedBanOverride(jail=target, ip_address=addr)
                    db.session.add(ov)
                ov.reason = reason_input
                ov.expires_at = datetime.now() + timedelta(minutes=duration_minutes)
                ov.is_permanent = False
                ov.updated_at = datetime.now()
                ov.updated_by_username = getattr(g.user, 'username', None)
                db.session.commit()
            messages.append(f2b_msg)

        final_msg = ' '.join(messages)
        audit.log_action(
            'security.ip_ban',
            resource_type='ip',
            resource_id=addr,
            details={
                'target': target,
                'duration_minutes': duration_minutes,
                'success': ok,
                'message': final_msg,
            },
        )
        if _wants_json_response():
            return jsonify({'ok': ok, 'message': final_msg, 'error': None if ok else final_msg}), (200 if ok else 400)
        flash(final_msg, 'success' if ok else 'error')
        return redirect(url_for('security_page'))

    @app.route('/security/unban', methods=['POST'])
    def security_unban_ip():
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if _wants_json_response() else redirect(url_for('login'))
        data = _req_payload()
        ip_raw = (data.get('ip') or '').strip()
        source = (data.get('source') or 'all').strip().lower()
        jail = (data.get('jail') or 'all').strip()

        try:
            addr = str(ipaddress.ip_address(ip_raw))
        except ValueError:
            err = 'Invalid IPv4 or IPv6 address'
            if _wants_json_response():
                return jsonify({'ok': False, 'error': err}), 400
            flash(err, 'error')
            return redirect(url_for('security_page'))

        messages = []
        ok = False

        if source in ('panel', 'all'):
            deleted = BannedIP.query.filter_by(ip_address=addr).delete()
            db.session.commit()
            if deleted:
                ok = True
                messages.append(f'Removed {addr} from Panel DB bans.')
            elif source == 'panel':
                messages.append(f'IP {addr} was not banned in Panel DB.')

        if source in ('fail2ban', 'all'):
            if jail == 'all' or not jail:
                ManagedBanOverride.query.filter_by(ip_address=addr).delete()
            else:
                ManagedBanOverride.query.filter_by(jail=jail, ip_address=addr).delete()
            db.session.commit()
            if fail2ban_helper.is_fail2ban_installed():
                f2b_ok, f2b_msg = fail2ban_helper.unban_ip(addr, jail_id=jail)
                if f2b_ok:
                    ok = True
                messages.append(f2b_msg)
            elif source == 'fail2ban':
                messages.append('fail2ban is not installed.')

        final_msg = ' '.join(messages) or f'No active ban found for {addr}.'
        audit.log_action(
            'security.ip_unban',
            resource_type='ip',
            resource_id=addr,
            details={'source': source, 'jail': jail, 'success': ok, 'message': final_msg},
        )
        if _wants_json_response():
            return jsonify({'ok': ok, 'message': final_msg, 'error': None if ok else final_msg}), (200 if ok else 400)
        flash(final_msg, 'success' if ok else 'error')
        return redirect(url_for('security_page'))

    @app.route('/security/ignoreip', methods=['POST'])
    def security_update_ignoreip():
        if 'user_id' not in session:
            return (jsonify({'ok': False, 'error': 'Unauthorized'}), 401) if _wants_json_response() else redirect(url_for('login'))
        data = _req_payload()
        raw_ips = data.get('ignoreips')
        if raw_ips is None:
            raw_ips = ''
        ok, msg = fail2ban_helper.set_ignoreips(raw_ips)
        audit.log_action(
            'security.ignoreip_update',
            resource_type='fail2ban',
            details={'success': ok, 'message': msg},
        )
        if _wants_json_response():
            return jsonify({'ok': ok, 'message': msg, 'error': None if ok else msg, 'ignoreips': fail2ban_helper.get_ignoreips()}), (200 if ok else 400)
        flash(msg, 'success' if ok else 'error')
        return redirect(url_for('security_page'))

    @app.route('/install_fail2ban', methods=['POST'])
    def install_fail2ban():
        return redirect(url_for('security_page'))

    @app.cli.command("show-admin")
    @click.option('--reveal', is_flag=True, help='Reset and reveal a new password')
    def show_admin(reveal):
        """Show Admin Username. Use --reveal to reset and show a new password."""
        # Note: CLI commands are already in app context, but explicit doesn't hurt if called differently
        admin = Admin.query.first()
        if admin:
            print(f"Username: {admin.username}")
            print(f"Role: {getattr(admin, 'role', 'superadmin')}")
            if reveal:
                new_pass = secrets.token_hex(8)
                admin.password = generate_password_hash(new_pass)
                db.session.commit()
                print(f"New Password: {new_pass}")
                print("WARNING: The password has been reset. Please save it now.")
                audit.log_action('admin.password_reset_cli', resource_type='admin', resource_id=admin.id, details={'username': admin.username})
            else:
                print("Password: <HIDDEN> (The password is hashed and cannot be retrieved)")
                print("Use 'flask show-admin --reveal' to reset and show a new password.")
        else:
            print("No admin user found.")

    # Firewall web UI, REST API (/api/v1/firewall/*), CLI (flask firewall ...)
    register_firewall(app, csrf)

    return app

if __name__ == '__main__':
    app = create_app()
    app.run(host='0.0.0.0', port=5000)
