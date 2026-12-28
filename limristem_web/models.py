try:
    from .database import db
except ImportError:
    from database import db
from datetime import datetime

class Admin(db.Model):
    __tablename__ = 'admin'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    avatar_url = db.Column(db.String(255))
    nickname = db.Column(db.String(100))
    timezone = db.Column(db.String(50), default='UTC')
    language = db.Column(db.String(10), default='en')
    totp_secret = db.Column(db.String(32))
    totp_enabled = db.Column(db.Boolean, default=False)
    email = db.Column(db.String(120))
    notify_on_login = db.Column(db.Boolean, default=False)
    notify_on_failed_login = db.Column(db.Boolean, default=False)
    notify_update_available = db.Column(db.Boolean, default=True)
    notify_update_installed = db.Column(db.Boolean, default=True)
    # RBAC
    role = db.Column(db.String(20), default='superadmin')  # superadmin | operator | readonly
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    last_login_at = db.Column(db.DateTime)
    created_by_id = db.Column(db.Integer, nullable=True)

class Settings(db.Model):
    __tablename__ = 'settings'
    id = db.Column(db.Integer, primary_key=True)
    smtp_server = db.Column(db.String(120))
    smtp_port = db.Column(db.Integer)
    smtp_user = db.Column(db.String(120))
    smtp_pass = db.Column(db.String(120))
    alert_email = db.Column(db.String(120))
    webhook_url = db.Column(db.String(255))
    webhook_headers = db.Column(db.Text) # JSON string
    
    # Customization
    app_name = db.Column(db.String(100), default="Limristem Web")
    logo_url = db.Column(db.String(255)) # URL or Path
    favicon_url = db.Column(db.String(255)) # URL or Path
    custom_message = db.Column(db.Text) # Login screen message
    
    # Thresholds
    cpu_limit = db.Column(db.Integer, default=90, server_default='90')
    ram_limit = db.Column(db.Integer, default=90, server_default='90')
    disk_limit = db.Column(db.Integer, default=90, server_default='90')
    
    # Panel Limits
    panel_upload_limit_mb = db.Column(db.Integer, default=100, server_default='100')
    panel_timeout_seconds = db.Column(db.Integer, default=300, server_default='300')
    # Security reports/bans log retention in days (0 = keep all available logs)
    security_log_retention_days = db.Column(db.Integer, default=30, server_default='30')

    # Update Settings
    auto_update = db.Column(db.Boolean, default=False)
    update_channel = db.Column(db.String(20), default='stable', server_default='stable')
    last_update_check = db.Column(db.DateTime)
    current_version = db.Column(db.String(20))

    # Server Settings (New)
    server_hostname = db.Column(db.String(200))
    panel_ssl_type = db.Column(db.String(50)) # manual, self, letsencrypt

class SystemUser(db.Model):
    __tablename__ = 'system_user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    home_dir = db.Column(db.String(200))

    # Multi-tenant Hierarchy & Panel Login
    # panel_role: 'user' | 'reseller' | 'master_reseller' | 'alpha_reseller'
    parent_id = db.Column(db.Integer, db.ForeignKey('system_user.id'), nullable=True, index=True)
    package_id = db.Column(db.Integer, db.ForeignKey('hosting_package.id'), nullable=True, index=True)
    panel_role = db.Column(db.String(24), default='user', server_default='user')
    panel_access_enabled = db.Column(db.Boolean, default=False, server_default='0')
    panel_password_hash = db.Column(db.String(255), nullable=True)
    can_edit_nginx = db.Column(db.Boolean, default=False, server_default='0')
    allow_over_reselling = db.Column(db.Boolean, default=False, server_default='0')

    # Profile & 2FA for Panel Login
    nickname = db.Column(db.String(100))
    avatar_url = db.Column(db.String(255))
    timezone = db.Column(db.String(50), default='UTC', server_default='UTC')
    language = db.Column(db.String(10), default='en', server_default='en')
    totp_secret = db.Column(db.String(32))
    totp_enabled = db.Column(db.Boolean, default=False, server_default='0')
    created_at = db.Column(db.DateTime, default=datetime.now)
    last_login_at = db.Column(db.DateTime)

    # Disk Quota & Resource Pools (0 = Unlimited where permitted by parent)
    quota_limit_mb = db.Column(db.Integer, default=0, server_default='0') # 0 = Unlimited
    current_disk_usage = db.Column(db.BigInteger, default=0, server_default='0') # Bytes
    max_hosts = db.Column(db.Integer, default=5, server_default='5')
    max_databases = db.Column(db.Integer, default=5, server_default='5')
    max_db_users = db.Column(db.Integer, default=5, server_default='5')
    max_sub_users = db.Column(db.Integer, default=0, server_default='0')
    # Granular per-tier sub-account limits (0 = Unlimited where permitted by parent)
    max_users = db.Column(db.Integer, default=0, server_default='0')
    max_resellers = db.Column(db.Integer, default=0, server_default='0')
    max_master_resellers = db.Column(db.Integer, default=0, server_default='0')
    max_alpha_resellers = db.Column(db.Integer, default=0, server_default='0')
    max_traffic_mb = db.Column(db.Integer, default=0, server_default='0')
    max_host_quota_mb = db.Column(db.Integer, default=0, server_default='0')
    max_host_traffic_mb = db.Column(db.Integer, default=0, server_default='0')
    max_host_speed_kbps = db.Column(db.Integer, default=0, server_default='0')
    max_host_connections = db.Column(db.Integer, default=10, server_default='10')

    # Uplink & IOPS Pools with separate Overselling toggles (0 = Unlimited)
    uplink_limit_kbps = db.Column(db.Integer, default=0, server_default='0')
    uplink_overselling = db.Column(db.Boolean, default=False, server_default='0')
    iops_limit = db.Column(db.Integer, default=0, server_default='0')
    iops_overselling = db.Column(db.Boolean, default=False, server_default='0')

    # Resource Limits & Burst (CPU/RAM have NO overselling; burst allows max +30%)
    email = db.Column(db.String(120))
    cpu_limit_percent = db.Column(db.Integer, default=0, server_default='0') # 0 = Default/Unlimited
    cpu_burst_enabled = db.Column(db.Boolean, default=False, server_default='0')
    ram_limit_mb = db.Column(db.Integer, default=0, server_default='0')
    ram_burst_enabled = db.Column(db.Boolean, default=False, server_default='0')
    io_limit_mb_s = db.Column(db.Integer, default=0, server_default='0')
    
    # Suspension State
    is_suspended = db.Column(db.Boolean, default=False, server_default='0')
    suspension_reason = db.Column(db.String(50))
    suspension_end_time = db.Column(db.DateTime)
    violation_count = db.Column(db.Integer, default=0, server_default='0')
    last_violation_time = db.Column(db.DateTime)

class Alert(db.Model):
    __tablename__ = 'alert'
    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(50)) # e.g. "Quota", "System", "Security"
    subject = db.Column(db.String(200))
    message = db.Column(db.Text)
    timestamp = db.Column(db.DateTime, default=datetime.now, index=True)
    is_read = db.Column(db.Boolean, default=False, index=True)

class Host(db.Model):
    __tablename__ = 'host'
    id = db.Column(db.Integer, primary_key=True)
    domain = db.Column(db.String(120), unique=True, nullable=False)
    php_version = db.Column(db.String(20), nullable=False)
    root_dir = db.Column(db.String(200), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('system_user.id'))
    
    # Host Type & Template
    host_type = db.Column(db.String(20), default='php', server_default='php') # php, html
    template = db.Column(db.String(50), default='default', server_default='default') # default, wordpress, symfony, laravel
    
    # Disk Quota
    quota_limit_mb = db.Column(db.Integer, default=0, server_default='0') # 0 = Unlimited
    current_disk_usage = db.Column(db.BigInteger, default=0, server_default='0') # Bytes

    # Bandwidth & IOPS Limits
    traffic_limit_mb = db.Column(db.Integer, default=0, server_default='0') # 0 = Unlimited
    speed_limit_kbps = db.Column(db.Integer, default=0, server_default='0') # 0 = Unlimited / Auto-Divided
    iops_limit = db.Column(db.Integer, default=0, server_default='0') # 0 = Unlimited / Auto-Divided
    current_traffic_bytes = db.Column(db.BigInteger, default=0, server_default='0')
    
    # Log State tracking
    last_log_offset = db.Column(db.BigInteger, default=0, server_default='0')
    last_log_inode = db.Column(db.BigInteger, default=0, server_default='0')
    
    # Suspension State
    is_suspended = db.Column(db.Boolean, default=False, server_default='0')
    suspension_reason = db.Column(db.String(50))
    
    # PHP Settings
    php_pm = db.Column(db.String(20), default='ondemand', server_default='ondemand')
    php_max_children = db.Column(db.Integer, default=5, server_default='5')
    php_start_servers = db.Column(db.Integer, default=2, server_default='2')
    php_min_spare_servers = db.Column(db.Integer, default=1, server_default='1')
    php_max_spare_servers = db.Column(db.Integer, default=3, server_default='3')
    php_memory_limit = db.Column(db.String(20), default='128M', server_default='128M')
    php_upload_max_filesize = db.Column(db.String(20), default='10M', server_default='10M')
    php_post_max_size = db.Column(db.String(20), default='10M', server_default='10M')
    php_max_execution_time = db.Column(db.Integer, default=30, server_default='30')

    # Connection Limits
    max_concurrent_connections = db.Column(db.Integer, default=10, server_default='10') # per IP

    # Nginx Timeout & Payload Settings (0 = use defaults: 10s/10s/15s/10MB)
    nginx_max_body_size_mb = db.Column(db.Integer, default=0, server_default='0')
    nginx_client_body_timeout = db.Column(db.Integer, default=0, server_default='0')
    nginx_client_header_timeout = db.Column(db.Integer, default=0, server_default='0')
    nginx_keepalive_timeout = db.Column(db.Integer, default=0, server_default='0')

    # SSL
    ssl_enabled = db.Column(db.Boolean, default=False, server_default='0')
    ssl_provider = db.Column(db.String(50)) # manual, self, letsencrypt
    ssl_expiry = db.Column(db.DateTime)

    # Default Catch-All
    is_default = db.Column(db.Boolean, default=False, server_default='0')

class LoginAttempt(db.Model):
    __tablename__ = 'login_attempt'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.now)
    username = db.Column(db.String(80))
    success = db.Column(db.Boolean, default=False)

class BannedIP(db.Model):
    __tablename__ = 'banned_ip'
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), unique=True, nullable=False)
    banned_until = db.Column(db.DateTime, nullable=False)
    reason = db.Column(db.String(255), nullable=True)


class ManagedBanOverride(db.Model):
    """Panel-managed custom expiry/reason for Fail2Ban bans without touching Fail2Ban internals."""
    __tablename__ = 'managed_ban_override'
    __table_args__ = (
        db.UniqueConstraint('jail', 'ip_address', name='uq_managed_ban_jail_ip'),
    )
    id = db.Column(db.Integer, primary_key=True)
    jail = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=True)
    is_permanent = db.Column(db.Boolean, default=False, server_default='0')
    reason = db.Column(db.String(255), nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.now)
    updated_by_username = db.Column(db.String(80), nullable=True)

class BackupJob(db.Model):
    __tablename__ = 'backup_job'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100))
    source_path = db.Column(db.String(200))
    dest_type = db.Column(db.String(20)) # 'sftp' or 's3'
    dest_config = db.Column(db.Text) # JSON config
    frequency = db.Column(db.String(20)) # 'daily', 'weekly'
    last_run = db.Column(db.DateTime)
    
    # Retention
    retention_days = db.Column(db.Integer, default=30)
    retention_count = db.Column(db.Integer, default=10)

    # MySQL Backup
    mysql_enabled = db.Column(db.Boolean, default=False)
    mysql_db_mode = db.Column(db.String(10), default='all')  # 'all', 'single', 'list'
    mysql_db_name = db.Column(db.String(100))                # for mode 'single'
    mysql_db_list = db.Column(db.Text)                       # comma-separated, for mode 'list'

class CertificateAuthority(db.Model):
    __tablename__ = 'certificate_authority'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    cert_path = db.Column(db.String(255), nullable=False)
    key_path = db.Column(db.String(255), nullable=False)
    is_panel_root = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.now)


class AuditLog(db.Model):
    """Append-only audit trail. Application code must never UPDATE or DELETE rows."""
    __tablename__ = 'audit_log'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    actor_id = db.Column(db.Integer, nullable=True, index=True)
    actor_username = db.Column(db.String(80))
    ip_address = db.Column(db.String(50))
    action = db.Column(db.String(80), nullable=False, index=True)
    resource_type = db.Column(db.String(50))
    resource_id = db.Column(db.String(120))
    details = db.Column(db.Text)  # JSON
    prev_hash = db.Column(db.String(64))
    entry_hash = db.Column(db.String(64), nullable=False)


class FirewallRule(db.Model):
    """Panel-managed UFW rules (IPv4/IPv6 source + port/protocol/direction)."""
    __tablename__ = 'firewall_rule'
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(10), nullable=False, default='allow')  # allow|deny|reject|limit
    direction = db.Column(db.String(8), nullable=False, default='in', server_default='in')  # in|out
    ip_family = db.Column(db.String(8), nullable=False, default='ipv4', server_default='ipv4')  # ipv4|ipv6
    protocol = db.Column(db.String(10), nullable=False, default='tcp')  # tcp|udp|any
    port = db.Column(db.String(20))  # "80", "8000:8100", or empty=any
    source = db.Column(db.String(80), nullable=False, default='any')  # IP/CIDR/any
    position = db.Column(db.Integer, nullable=True)  # Optional UFW insert position (>=1)
    comment = db.Column(db.String(120))
    enabled = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    created_by_id = db.Column(db.Integer, nullable=True)
    created_by_username = db.Column(db.String(80))
    # Exact ufw argv used (JSON list) for reliable delete
    ufw_spec = db.Column(db.Text)


class ApiToken(db.Model):
    """Bearer API tokens for automation (hashed at rest)."""
    __tablename__ = 'api_token'
    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    token_prefix = db.Column(db.String(12), nullable=False)  # display only
    token_hash = db.Column(db.String(64), nullable=False, unique=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    last_used_at = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)


class TenantDatabase(db.Model):
    """Strict ownership registry mapping MySQL databases to SystemUser owners."""
    __tablename__ = 'tenant_database'
    id = db.Column(db.Integer, primary_key=True)
    db_name = db.Column(db.String(100), unique=True, nullable=False, index=True)
    owner_user_id = db.Column(db.Integer, db.ForeignKey('system_user.id'), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.now)


class TenantDatabaseUser(db.Model):
    """Strict ownership registry mapping MySQL users (user@host) to SystemUser owners."""
    __tablename__ = 'tenant_database_user'
    id = db.Column(db.Integer, primary_key=True)
    db_username = db.Column(db.String(80), nullable=False, index=True)
    db_host = db.Column(db.String(100), nullable=False, default='localhost')
    owner_user_id = db.Column(db.Integer, db.ForeignKey('system_user.id'), nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    __table_args__ = (
        db.UniqueConstraint('db_username', 'db_host', name='uq_tenant_db_user_host'),
    )


class InstalledApp(db.Model):
    """Tracks software platforms installed automatically on a Host."""
    __tablename__ = 'installed_app'
    id = db.Column(db.Integer, primary_key=True)
    host_id = db.Column(db.Integer, db.ForeignKey('host.id'), nullable=False, index=True)
    platform_id = db.Column(db.String(50), nullable=False)
    platform_name = db.Column(db.String(100), nullable=False)
    subpath = db.Column(db.String(120), default='/')
    db_mode = db.Column(db.String(30), default='none')  # none | local_create | local_existing | external
    db_host = db.Column(db.String(120))
    db_name = db.Column(db.String(100))
    installed_by = db.Column(db.String(80))
    installed_at = db.Column(db.DateTime, default=datetime.now)


class HostingPackage(db.Model):
    """Reusable account/reseller resource package templates."""
    __tablename__ = 'hosting_package'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(255), default='')
    # NULL = global/staff package; otherwise owned by a Reseller / Master / Alpha account
    owner_user_id = db.Column(db.Integer, db.ForeignKey('system_user.id'), nullable=True, index=True)
    panel_role = db.Column(db.String(24), default='user', server_default='user')
    panel_access_enabled = db.Column(db.Boolean, default=True, server_default='1')
    can_edit_nginx = db.Column(db.Boolean, default=False, server_default='0')
    allow_over_reselling = db.Column(db.Boolean, default=False, server_default='0')

    # Storage / Traffic / Count pools (0 = Unlimited)
    quota_limit_mb = db.Column(db.Integer, default=1024, server_default='1024')
    max_traffic_mb = db.Column(db.Integer, default=0, server_default='0')
    max_hosts = db.Column(db.Integer, default=5, server_default='5')
    max_databases = db.Column(db.Integer, default=5, server_default='5')
    max_db_users = db.Column(db.Integer, default=5, server_default='5')
    max_sub_users = db.Column(db.Integer, default=0, server_default='0')
    max_users = db.Column(db.Integer, default=0, server_default='0')
    max_resellers = db.Column(db.Integer, default=0, server_default='0')
    max_master_resellers = db.Column(db.Integer, default=0, server_default='0')
    max_alpha_resellers = db.Column(db.Integer, default=0, server_default='0')

    # Per-host ceilings
    max_host_quota_mb = db.Column(db.Integer, default=0, server_default='0')
    max_host_traffic_mb = db.Column(db.Integer, default=0, server_default='0')
    max_host_speed_kbps = db.Column(db.Integer, default=0, server_default='0')
    max_host_connections = db.Column(db.Integer, default=10, server_default='10')

    # Uplink & IOPS overselling
    uplink_limit_kbps = db.Column(db.Integer, default=0, server_default='0')
    uplink_overselling = db.Column(db.Boolean, default=False, server_default='0')
    iops_limit = db.Column(db.Integer, default=0, server_default='0')
    iops_overselling = db.Column(db.Boolean, default=False, server_default='0')
    io_limit_mb_s = db.Column(db.Integer, default=0, server_default='0')

    # CPU & RAM (no overselling; optional burst +30% max)
    cpu_limit_percent = db.Column(db.Integer, default=0, server_default='0')
    cpu_burst_enabled = db.Column(db.Boolean, default=False, server_default='0')
    ram_limit_mb = db.Column(db.Integer, default=0, server_default='0')
    ram_burst_enabled = db.Column(db.Boolean, default=False, server_default='0')

    created_at = db.Column(db.DateTime, default=datetime.now)

    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description or '',
            'owner_user_id': self.owner_user_id,
            'panel_role': self.panel_role or 'user',
            'panel_access_enabled': bool(self.panel_access_enabled),
            'can_edit_nginx': bool(self.can_edit_nginx),
            'allow_over_reselling': bool(self.allow_over_reselling),
            'quota_mb': int(self.quota_limit_mb or 0),
            'quota_limit_mb': int(self.quota_limit_mb or 0),
            'max_traffic_mb': int(self.max_traffic_mb or 0),
            'max_hosts': int(self.max_hosts or 0),
            'max_databases': int(self.max_databases or 0),
            'max_db_users': int(self.max_db_users or 0),
            'max_sub_users': int(self.max_sub_users or 0),
            'max_users': int(self.max_users or 0),
            'max_resellers': int(self.max_resellers or 0),
            'max_master_resellers': int(self.max_master_resellers or 0),
            'max_alpha_resellers': int(self.max_alpha_resellers or 0),
            'max_host_quota_mb': int(self.max_host_quota_mb or 0),
            'max_host_traffic_mb': int(self.max_host_traffic_mb or 0),
            'max_host_speed_kbps': int(self.max_host_speed_kbps or 0),
            'max_host_connections': int(self.max_host_connections or 10),
            'uplink_limit_kbps': int(self.uplink_limit_kbps or 0),
            'uplink_overselling': bool(self.uplink_overselling),
            'iops_limit': int(self.iops_limit or 0),
            'iops_overselling': bool(self.iops_overselling),
            'io_limit': int(self.io_limit_mb_s or 0),
            'io_limit_mb_s': int(self.io_limit_mb_s or 0),
            'cpu_limit': int(self.cpu_limit_percent or 0),
            'cpu_limit_percent': int(self.cpu_limit_percent or 0),
            'cpu_burst_enabled': bool(self.cpu_burst_enabled),
            'ram_limit': int(self.ram_limit_mb or 0),
            'ram_limit_mb': int(self.ram_limit_mb or 0),
            'ram_burst_enabled': bool(self.ram_burst_enabled),
        }
