"""Role-based access control for panel administrators and multi-tenant hosting accounts."""

from functools import wraps
from flask import session, redirect, url_for, flash, g, jsonify, request

# Staff roles (Admin table)
ROLE_SUPERADMIN = "superadmin"
ROLE_OPERATOR = "operator"
ROLE_READONLY = "readonly"
STAFF_ROLES = (ROLE_SUPERADMIN, ROLE_OPERATOR, ROLE_READONLY)

# Hosting / Tenant roles (SystemUser table, ordered by privilege)
ROLE_ALPHA_RESELLER = "alpha_reseller"
ROLE_MASTER_RESELLER = "master_reseller"
ROLE_RESELLER = "reseller"
ROLE_USER = "user"
TENANT_ROLES = (ROLE_USER, ROLE_RESELLER, ROLE_MASTER_RESELLER, ROLE_ALPHA_RESELLER)
ALL_ROLES = STAFF_ROLES + TENANT_ROLES

TENANT_ROLE_LABELS = {
    ROLE_USER: "User",
    ROLE_RESELLER: "Reseller",
    ROLE_MASTER_RESELLER: "Master Reseller",
    ROLE_ALPHA_RESELLER: "Alpha Reseller",
    ROLE_SUPERADMIN: "Superadmin",
    ROLE_OPERATOR: "Operator",
    ROLE_READONLY: "Read Only",
}

# Permission catalogue
PERMISSIONS = {
    "dashboard.read",
    "alerts.read",
    "alerts.write",
    "users.read",
    "users.write",
    "hosts.read",
    "hosts.write",
    "hosts.edit_nginx_tenant",
    "databases.read",
    "databases.write",
    "apps.install",
    "backups.read",
    "backups.write",
    "php.read",
    "php.write",
    "cron.read",
    "cron.write",
    "logs.read",
    "task_log.read",
    "settings.read",
    "settings.write",
    "updates.write",
    "admins.read",
    "admins.write",
    "audit.read",
    "security.write",
    "firewall.read",
    "firewall.write",
    "api_tokens.write",
}

_TENANT_BASE_PERMS = {
    "dashboard.read",
    "hosts.read",
    "hosts.write",
    "hosts.edit_nginx_tenant",
    "databases.read",
    "databases.write",
    "apps.install",
    "task_log.read",
}

_RESELLER_PERMS = _TENANT_BASE_PERMS | {
    "users.read",
    "users.write",
}

ROLE_PERMISSIONS = {
    ROLE_SUPERADMIN: set(PERMISSIONS),  # full access
    ROLE_OPERATOR: {
        "dashboard.read",
        "alerts.read",
        "alerts.write",
        "users.read",
        "users.write",
        "hosts.read",
        "hosts.write",
        "databases.read",
        "databases.write",
        "apps.install",
        "backups.read",
        "backups.write",
        "php.read",
        "php.write",
        "cron.read",
        "cron.write",
        "logs.read",
        "task_log.read",
        "audit.read",
        "firewall.read",
        "firewall.write",
    },
    ROLE_READONLY: {
        "dashboard.read",
        "alerts.read",
        "users.read",
        "hosts.read",
        "databases.read",
        "backups.read",
        "php.read",
        "cron.read",
        "logs.read",
        "task_log.read",
        "audit.read",
        "firewall.read",
    },
    ROLE_ALPHA_RESELLER: set(_RESELLER_PERMS),
    ROLE_MASTER_RESELLER: set(_RESELLER_PERMS),
    ROLE_RESELLER: set(_RESELLER_PERMS),
    ROLE_USER: set(_TENANT_BASE_PERMS),
}

# Map Flask endpoint names -> required permission (None = auth only, public handled separately)
ENDPOINT_PERMISSIONS = {
    "index": "dashboard.read",
    "dashboard": "dashboard.read",
    "api_official_communications": "dashboard.read",
    "alerts_page": "alerts.read",
    "clear_alerts": "alerts.write",
    "php_page": "php.read",
    "start_install_php": "php.write",
    "start_install_ext": "php.write",
    "task_log": "task_log.read",
    "install_php": "php.write",
    "php_extensions": "php.read",
    "install_ext": "php.write",
    "users_page": "users.read",
    "new_user_page": "users.write",
    "edit_user_page": "users.write",
    "create_user": "users.write",
    "edit_user": "users.write",
    "suspend_user": "users.write",
    "delete_user": "users.write",
    "create_package": "users.write",
    "edit_package": "users.write",
    "delete_package": "users.write",
    "hosts_page": "hosts.read",
    "create_host": "hosts.write",
    "import_host_confirm": "settings.write",
    "get_host_config": "hosts.read",
    "save_host_config": "hosts.edit_nginx_tenant",  # superadmin always ok; tenant requires can_edit_nginx=True + strict validation
    "update_host_settings": "hosts.write",
    "toggle_host_status": "hosts.write",
    "refresh_host": "hosts.write",
    "delete_host": "hosts.write",
    "update_host_ssl": "hosts.write",
    "api_apps_compatible": "apps.install",
    "api_apps_test_mysql": "apps.install",
    "install_host_app": "apps.install",
    "backups_page": "backups.read",
    "create_backup": "backups.write",
    "run_backup": "backups.write",
    "edit_backup": "backups.write",
    "delete_backup": "backups.write",
    "cron_page": "cron.read",
    "trigger_cron_job": "cron.write",
    "edit_cron_job": "cron.write",
    "logs_page": "logs.read",
    "read_log_file": "logs.read",
    "databases_page": "databases.read",
    "start_mysql_install": "settings.write",
    "setup_mysql_install": "settings.write",
    "setup_mysql_config": "settings.write",
    "create_db": "databases.write",
    "edit_db": "databases.write",
    "delete_db": "databases.write",
    "create_db_user": "databases.write",
    "edit_db_user": "databases.write",
    "delete_db_user": "databases.write",
    "grant_db_privileges": "databases.write",
    "revoke_db_privileges": "databases.write",
    "settings_page": "settings.read",
    "update_settings": "settings.write",
    "download_ca": "settings.read",
    "check_updates": "updates.write",
    "start_install_update": "updates.write",
    "test_email": "settings.write",
    "test_webhook": "settings.write",
    "profile_page": None,  # any authenticated user (staff or tenant)
    "update_profile": None,
    "about_page": None,  # any authenticated user (staff or tenant)
    "get_csrf_token": None,
    "admins_page": "admins.read",
    "create_admin": "admins.write",
    "edit_admin": "admins.write",
    "delete_admin": "admins.write",
    "audit_page": "audit.read",
    "security_page": "security.write",
    "security_bans_page": "security.write",
    "security_update_ban": "security.write",
    "security_jail_events": "security.write",
    "security_jail_event_detail": "security.write",
    "install_fail2ban": "security.write",
    "security_toggle_jail": "security.write",
    "security_update_jail": "security.write",
    "security_ban_ip": "security.write",
    "security_unban_ip": "security.write",
    "security_update_ignoreip": "security.write",
    "firewall_page": "firewall.read",
    "firewall_create_rule": "firewall.write",
    "firewall_edit_rule": "firewall.write",
    "firewall_toggle_rule": "firewall.write",
    "firewall_delete_rule": "firewall.write",
    "firewall_delete_system_rule": "firewall.write",
    "firewall_edit_system_rule": "firewall.write",
    "firewall_sync_rules": "firewall.write",
    "firewall_set_defaults": "firewall.write",
    "firewall_set_logging": "firewall.write",
    "firewall_start_install": "settings.write",
    "firewall_toggle": "firewall.write",
    "firewall_enable": "firewall.write",
    "firewall_disable": "firewall.write",
    "firewall_bootstrap": "firewall.write",
    "api_tokens_page": "api_tokens.write",
    "create_api_token": "api_tokens.write",
    "delete_api_token": "api_tokens.write",
    # REST API (permission checked inside handlers too)
    "api_firewall_status": "firewall.read",
    "api_firewall_list": "firewall.read",
    "api_firewall_get": "firewall.read",
    "api_firewall_create": "firewall.write",
    "api_firewall_update": "firewall.write",
    "api_firewall_toggle": "firewall.write",
    "api_firewall_delete": "firewall.write",
    "api_firewall_delete_system": "firewall.write",
    "api_firewall_edit_system": "firewall.write",
    "api_firewall_sync": "firewall.write",
    "api_firewall_defaults": "firewall.write",
    "api_firewall_logging": "firewall.write",
    "api_firewall_enable": "firewall.write",
    "api_firewall_disable": "firewall.write",
    "api_firewall_bootstrap": "firewall.write",
}


def is_tenant_role(role):
    return (role or "").strip().lower() in TENANT_ROLES


def is_staff_role(role):
    return (role or "").strip().lower() in STAFF_ROLES


def normalize_role(role):
    role = (role or ROLE_SUPERADMIN).strip().lower()
    return role if role in ALL_ROLES else ROLE_SUPERADMIN


def normalize_tenant_role(role):
    role = (role or ROLE_USER).strip().lower()
    return role if role in TENANT_ROLES else ROLE_USER


def role_label(role):
    return TENANT_ROLE_LABELS.get((role or "").strip().lower(), str(role or ""))


def role_has_permission(role, permission):
    if not permission:
        return True
    role = normalize_role(role)
    if role == ROLE_SUPERADMIN:
        return True
    return permission in ROLE_PERMISSIONS.get(role, set())


def user_has_permission(user, permission):
    if user is None:
        return False
    # Staff Admin object
    if hasattr(user, "role") and not hasattr(user, "panel_role"):
        if getattr(user, "is_active", True) is False:
            return False
        return role_has_permission(getattr(user, "role", None), permission)
    # Tenant SystemUser object
    if hasattr(user, "panel_role"):
        if not getattr(user, "panel_access_enabled", False):
            return False
        if getattr(user, "is_suspended", False):
            return False
        role = normalize_tenant_role(getattr(user, "panel_role", ROLE_USER))
        if permission == "hosts.edit_nginx_tenant":
            return bool(getattr(user, "can_edit_nginx", False))
        return role_has_permission(role, permission)
    return False


def require_permission(permission):
    """Decorator enforcing a permission on a view."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                    return jsonify({"error": "Unauthorized"}), 401
                return redirect(url_for("login"))
            user = getattr(g, "user", None)
            if not user_has_permission(user, permission):
                if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                    return jsonify({"error": "Forbidden"}), 403
                flash("You do not have permission to perform this action.", "error")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def permission_for_endpoint(endpoint):
    if not endpoint:
        return None
    return ENDPOINT_PERMISSIONS.get(endpoint)
