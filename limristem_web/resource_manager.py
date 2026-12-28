"""Multi-tenant hierarchy, ownership checks, granular tier limits, uplink/IOPS overselling, and CPU/RAM burst (+30% max)."""

from __future__ import annotations

try:
    from .models import SystemUser, Host, TenantDatabase, TenantDatabaseUser
    from .rbac import (
        ROLE_SUPERADMIN,
        ROLE_OPERATOR,
        ROLE_ALPHA_RESELLER,
        ROLE_MASTER_RESELLER,
        ROLE_RESELLER,
        ROLE_USER,
        TENANT_ROLES,
        normalize_role,
        normalize_tenant_role,
    )
except ImportError:
    from models import SystemUser, Host, TenantDatabase, TenantDatabaseUser
    from rbac import (
        ROLE_SUPERADMIN,
        ROLE_OPERATOR,
        ROLE_ALPHA_RESELLER,
        ROLE_MASTER_RESELLER,
        ROLE_RESELLER,
        ROLE_USER,
        TENANT_ROLES,
        normalize_role,
        normalize_tenant_role,
    )

# CPU & RAM never allow overselling across accounts; burst is strictly capped at +30%
BURST_MAX_PERCENT = 30
BURST_MAX_FACTOR = 1.30

# Which tenant account tiers each creator role is permitted to create/assign
CREATOR_ALLOWED_TIERS = {
    ROLE_SUPERADMIN: (ROLE_USER, ROLE_RESELLER, ROLE_MASTER_RESELLER, ROLE_ALPHA_RESELLER),
    ROLE_OPERATOR: (ROLE_USER, ROLE_RESELLER, ROLE_MASTER_RESELLER, ROLE_ALPHA_RESELLER),
    ROLE_ALPHA_RESELLER: (ROLE_USER, ROLE_RESELLER, ROLE_MASTER_RESELLER, ROLE_ALPHA_RESELLER),
    ROLE_MASTER_RESELLER: (ROLE_USER, ROLE_RESELLER),
    ROLE_RESELLER: (ROLE_USER,),
    ROLE_USER: (),
}

TIER_LIMIT_FIELD = {
    ROLE_USER: "max_users",
    ROLE_RESELLER: "max_resellers",
    ROLE_MASTER_RESELLER: "max_master_resellers",
    ROLE_ALPHA_RESELLER: "max_alpha_resellers",
}

TIER_ACTUAL_KEY = {
    ROLE_USER: "users",
    ROLE_RESELLER: "resellers",
    ROLE_MASTER_RESELLER: "master_resellers",
    ROLE_ALPHA_RESELLER: "alpha_resellers",
}

TIER_DISPLAY_LABEL = {
    ROLE_USER: "Users",
    ROLE_RESELLER: "Resellers",
    ROLE_MASTER_RESELLER: "Master Resellers",
    ROLE_ALPHA_RESELLER: "Alpha Resellers",
}


def allowed_child_tiers_for_role(creator_role: str):
    return CREATOR_ALLOWED_TIERS.get(normalize_role(creator_role), ())


def _nz(val) -> int:
    try:
        return max(0, int(val or 0))
    except (TypeError, ValueError):
        return 0


def effective_cpu_burst_limit(user_obj: SystemUser) -> float:
    """Return effective CPU ceiling (base limit, or +30% max when cpu_burst_enabled=True)."""
    base = _nz(getattr(user_obj, "cpu_limit_percent", 0))
    if base <= 0:
        return 0.0
    if bool(getattr(user_obj, "cpu_burst_enabled", False)):
        return round(base * BURST_MAX_FACTOR, 1)
    return float(base)


def effective_ram_burst_limit(user_obj: SystemUser) -> int:
    """Return effective RAM ceiling in MB (base limit, or +30% max when ram_burst_enabled=True)."""
    base = _nz(getattr(user_obj, "ram_limit_mb", 0))
    if base <= 0:
        return 0
    if bool(getattr(user_obj, "ram_burst_enabled", False)):
        return int(round(base * BURST_MAX_FACTOR))
    return base


def get_descendant_user_ids(root_user_id: int, include_self: bool = True) -> set[int]:
    """Iterative cycle-safe BFS returning all SystemUser IDs in root_user_id's subtree."""
    if not root_user_id:
        return set()
    all_rows = SystemUser.query.with_entities(SystemUser.id, SystemUser.parent_id).all()
    children_map: dict[int, list[int]] = {}
    for uid, pid in all_rows:
        if pid is not None:
            children_map.setdefault(pid, []).append(uid)

    visited: set[int] = set()
    queue = [root_user_id]
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        for child_id in children_map.get(cur, ()):
            if child_id not in visited:
                queue.append(child_id)

    if not include_self:
        visited.discard(root_user_id)
    return visited


def get_ancestors(user_obj: SystemUser) -> list[SystemUser]:
    """Return ordered list [parent, grandparent, ...] up to top-level account (cycle-safe)."""
    ancestors = []
    seen = {user_obj.id}
    cur_pid = getattr(user_obj, "parent_id", None)
    while cur_pid and cur_pid not in seen:
        seen.add(cur_pid)
        parent = SystemUser.query.get(cur_pid)
        if not parent:
            break
        ancestors.append(parent)
        cur_pid = getattr(parent, "parent_id", None)
    return ancestors


def can_manage_user(actor, is_tenant: bool, target_user: SystemUser) -> bool:
    """Staff can manage all SystemUsers; resellers can only manage strict descendants (never self/peers/ancestors)."""
    if target_user is None or actor is None:
        return False
    if not is_tenant:
        return True
    if target_user.id == actor.id:
        return False
    return target_user.id in get_descendant_user_ids(actor.id, include_self=False)


def can_manage_host(actor, is_tenant: bool, host: Host) -> bool:
    if host is None or actor is None:
        return False
    if not is_tenant:
        return True
    return host.user_id in get_descendant_user_ids(actor.id, include_self=True)


def get_visible_db_names(actor, is_tenant: bool) -> set[str] | None:
    """Returns None for staff (all DBs visible), or exact set of owned DB names for tenants."""
    if not is_tenant:
        return None
    allowed_uids = get_descendant_user_ids(actor.id, include_self=True)
    if not allowed_uids:
        return set()
    rows = TenantDatabase.query.filter(TenantDatabase.owner_user_id.in_(allowed_uids)).all()
    return {r.db_name for r in rows}


def get_visible_db_users(actor, is_tenant: bool) -> set[tuple[str, str]] | None:
    """Returns None for staff (all DB users visible), or set of (username, host) owned by tenant subtree."""
    if not is_tenant:
        return None
    allowed_uids = get_descendant_user_ids(actor.id, include_self=True)
    if not allowed_uids:
        return set()
    rows = TenantDatabaseUser.query.filter(TenantDatabaseUser.owner_user_id.in_(allowed_uids)).all()
    return {(r.db_username, r.db_host) for r in rows}


def can_manage_db(actor, is_tenant: bool, db_name: str) -> bool:
    if not db_name or actor is None:
        return False
    if not is_tenant:
        return True
    row = TenantDatabase.query.filter_by(db_name=db_name.strip()).first()
    if not row:
        return False
    return row.owner_user_id in get_descendant_user_ids(actor.id, include_self=True)


def can_manage_db_user(actor, is_tenant: bool, db_username: str, db_host: str = "localhost") -> bool:
    if not db_username or actor is None:
        return False
    if not is_tenant:
        return True
    row = TenantDatabaseUser.query.filter_by(
        db_username=db_username.strip(),
        db_host=(db_host or "localhost").strip(),
    ).first()
    if not row:
        return False
    return row.owner_user_id in get_descendant_user_ids(actor.id, include_self=True)


def get_account_usage_summary(user_obj: SystemUser, exclude_child_id: int = None, exclude_host_id: int = None) -> dict:
    """
    Compute BOTH:
      1. Allocated pool usage (direct children limits + own hosts limits)
      2. Actual live usage across entire subtree (including per-tier descendant counts)
      3. Uplink / IOPS pools with separate overselling flags
      4. CPU / RAM pools (never oversold) and +30% burst ceilings
    """
    subtree_ids = get_descendant_user_ids(user_obj.id, include_self=True)
    desc_only_ids = subtree_ids - {user_obj.id}
    if exclude_child_id is not None:
        desc_only_ids.discard(exclude_child_id)

    direct_children = [
        c for c in SystemUser.query.filter_by(parent_id=user_obj.id).all()
        if exclude_child_id is None or c.id != exclude_child_id
    ]
    own_hosts = [
        h for h in Host.query.filter_by(user_id=user_obj.id).all()
        if exclude_host_id is None or h.id != exclude_host_id
    ]
    subtree_hosts = [
        h for h in Host.query.filter(Host.user_id.in_(subtree_ids)).all()
        if exclude_host_id is None or h.id != exclude_host_id
    ]
    subtree_users = SystemUser.query.filter(SystemUser.id.in_(subtree_ids)).all()
    desc_users = [u for u in subtree_users if u.id in desc_only_ids]

    actual_dbs = TenantDatabase.query.filter(TenantDatabase.owner_user_id.in_(subtree_ids)).count()
    actual_db_users = TenantDatabaseUser.query.filter(TenantDatabaseUser.owner_user_id.in_(subtree_ids)).count()
    actual_disk_bytes = sum(_nz(u.current_disk_usage) for u in subtree_users)
    actual_disk_mb = round(actual_disk_bytes / (1024 * 1024), 2)
    actual_traffic_bytes = sum(_nz(h.current_traffic_bytes) for h in subtree_hosts)
    actual_traffic_mb = round(actual_traffic_bytes / (1024 * 1024), 2)

    # Per-tier actual counts across descendants
    actual_tiers = {
        "users": sum(1 for u in desc_users if normalize_tenant_role(u.panel_role) == ROLE_USER),
        "resellers": sum(1 for u in desc_users if normalize_tenant_role(u.panel_role) == ROLE_RESELLER),
        "master_resellers": sum(1 for u in desc_users if normalize_tenant_role(u.panel_role) == ROLE_MASTER_RESELLER),
        "alpha_resellers": sum(1 for u in desc_users if normalize_tenant_role(u.panel_role) == ROLE_ALPHA_RESELLER),
    }

    # Per-tier allocated counts across direct children
    alloc_tiers = {}
    for role_key, field_name in TIER_LIMIT_FIELD.items():
        alloc_tiers[field_name] = (
            sum(1 for c in direct_children if normalize_tenant_role(c.panel_role) == role_key)
            + sum(_nz(getattr(c, field_name, 0)) for c in direct_children)
        )

    allocated_disk_mb = sum(_nz(c.quota_limit_mb) for c in direct_children) + sum(_nz(h.quota_limit_mb) for h in own_hosts)
    allocated_traffic_mb = sum(_nz(c.max_traffic_mb) for c in direct_children) + sum(_nz(h.traffic_limit_mb) for h in own_hosts)
    allocated_hosts = sum(_nz(c.max_hosts) for c in direct_children) + len(own_hosts)
    allocated_dbs = sum(_nz(c.max_databases) for c in direct_children) + TenantDatabase.query.filter_by(owner_user_id=user_obj.id).count()
    allocated_db_users = sum(_nz(c.max_db_users) for c in direct_children) + TenantDatabaseUser.query.filter_by(owner_user_id=user_obj.id).count()
    allocated_sub_users = len(direct_children) + sum(_nz(c.max_sub_users) for c in direct_children)

    children_uplink_kbps = sum(_nz(getattr(c, "uplink_limit_kbps", 0)) for c in direct_children)
    own_hosts_uplink_kbps = sum(_nz(h.speed_limit_kbps) for h in own_hosts)
    allocated_uplink_kbps = children_uplink_kbps + own_hosts_uplink_kbps

    children_iops = sum(_nz(getattr(c, "iops_limit", 0)) for c in direct_children)
    own_hosts_iops = sum(_nz(getattr(h, "iops_limit", 0)) for h in own_hosts)
    allocated_iops = children_iops + own_hosts_iops

    allocated_cpu = sum(_nz(c.cpu_limit_percent) for c in direct_children)
    allocated_ram = sum(_nz(c.ram_limit_mb) for c in direct_children)
    allocated_io = sum(_nz(c.io_limit_mb_s) for c in direct_children)

    def _rem(limit, used):
        return None if limit == 0 else max(0, limit - used)

    lim_disk = _nz(user_obj.quota_limit_mb)
    lim_hosts = _nz(user_obj.max_hosts)
    lim_dbs = _nz(user_obj.max_databases)
    lim_dbu = _nz(user_obj.max_db_users)
    lim_sub = _nz(user_obj.max_sub_users)
    lim_users = _nz(getattr(user_obj, "max_users", 0))
    lim_resellers = _nz(getattr(user_obj, "max_resellers", 0))
    lim_masters = _nz(getattr(user_obj, "max_master_resellers", 0))
    lim_alphas = _nz(getattr(user_obj, "max_alpha_resellers", 0))
    lim_traf = _nz(user_obj.max_traffic_mb)
    lim_uplink = _nz(getattr(user_obj, "uplink_limit_kbps", 0))
    lim_iops = _nz(getattr(user_obj, "iops_limit", 0))
    lim_cpu = _nz(user_obj.cpu_limit_percent)
    lim_ram = _nz(user_obj.ram_limit_mb)
    lim_io = _nz(user_obj.io_limit_mb_s)

    return {
        "limits": {
            "quota_limit_mb": lim_disk,
            "max_hosts": lim_hosts,
            "max_databases": lim_dbs,
            "max_db_users": lim_dbu,
            "max_sub_users": lim_sub,
            "max_users": lim_users,
            "max_resellers": lim_resellers,
            "max_master_resellers": lim_masters,
            "max_alpha_resellers": lim_alphas,
            "max_traffic_mb": lim_traf,
            "max_host_quota_mb": _nz(user_obj.max_host_quota_mb),
            "max_host_traffic_mb": _nz(user_obj.max_host_traffic_mb),
            "max_host_speed_kbps": _nz(user_obj.max_host_speed_kbps),
            "max_host_connections": _nz(user_obj.max_host_connections),
            "uplink_limit_kbps": lim_uplink,
            "iops_limit": lim_iops,
            "cpu_limit_percent": lim_cpu,
            "ram_limit_mb": lim_ram,
            "io_limit_mb_s": lim_io,
        },
        "allocated": {
            "quota_limit_mb": allocated_disk_mb,
            "max_hosts": allocated_hosts,
            "max_databases": allocated_dbs,
            "max_db_users": allocated_db_users,
            "max_sub_users": allocated_sub_users,
            "max_users": alloc_tiers["max_users"],
            "max_resellers": alloc_tiers["max_resellers"],
            "max_master_resellers": alloc_tiers["max_master_resellers"],
            "max_alpha_resellers": alloc_tiers["max_alpha_resellers"],
            "max_traffic_mb": allocated_traffic_mb,
            "uplink_limit_kbps": allocated_uplink_kbps,
            "children_uplink_kbps": children_uplink_kbps,
            "own_hosts_uplink_kbps": own_hosts_uplink_kbps,
            "iops_limit": allocated_iops,
            "children_iops": children_iops,
            "own_hosts_iops": own_hosts_iops,
            "cpu_limit_percent": allocated_cpu,
            "ram_limit_mb": allocated_ram,
            "io_limit_mb_s": allocated_io,
        },
        "actual": {
            "disk_mb": actual_disk_mb,
            "hosts": len(subtree_hosts),
            "own_hosts": len(own_hosts),
            "databases": actual_dbs,
            "db_users": actual_db_users,
            "sub_users": len(desc_only_ids),
            "users": actual_tiers["users"],
            "resellers": actual_tiers["resellers"],
            "master_resellers": actual_tiers["master_resellers"],
            "alpha_resellers": actual_tiers["alpha_resellers"],
            "traffic_mb": actual_traffic_mb,
        },
        "remaining_pool": {
            "quota_limit_mb": _rem(lim_disk, allocated_disk_mb),
            "max_hosts": _rem(lim_hosts, allocated_hosts),
            "max_databases": _rem(lim_dbs, allocated_dbs),
            "max_db_users": _rem(lim_dbu, allocated_db_users),
            "max_sub_users": _rem(lim_sub, allocated_sub_users),
            "max_users": _rem(lim_users, alloc_tiers["max_users"]),
            "max_resellers": _rem(lim_resellers, alloc_tiers["max_resellers"]),
            "max_master_resellers": _rem(lim_masters, alloc_tiers["max_master_resellers"]),
            "max_alpha_resellers": _rem(lim_alphas, alloc_tiers["max_alpha_resellers"]),
            "max_traffic_mb": _rem(lim_traf, allocated_traffic_mb),
            "uplink_limit_kbps": _rem(lim_uplink, allocated_uplink_kbps),
            "iops_limit": _rem(lim_iops, allocated_iops),
            "cpu_limit_percent": _rem(lim_cpu, allocated_cpu),
            "ram_limit_mb": _rem(lim_ram, allocated_ram),
            "io_limit_mb_s": _rem(lim_io, allocated_io),
        },
        "allow_over_reselling": bool(getattr(user_obj, "allow_over_reselling", False)),
        "uplink_overselling": bool(getattr(user_obj, "uplink_overselling", False)),
        "iops_overselling": bool(getattr(user_obj, "iops_overselling", False)),
        "cpu_burst_enabled": bool(getattr(user_obj, "cpu_burst_enabled", False)),
        "ram_burst_enabled": bool(getattr(user_obj, "ram_burst_enabled", False)),
        "burst_max_percent": BURST_MAX_PERCENT,
        "effective_cpu_burst": effective_cpu_burst_limit(user_obj),
        "effective_ram_burst": effective_ram_burst_limit(user_obj),
        "can_edit_nginx": bool(getattr(user_obj, "can_edit_nginx", False)),
    }


def validate_child_allocation(
    parent_user: SystemUser,
    requested_role: str,
    requested: dict,
    exclude_child_id: int = None,
) -> tuple[bool, str | None]:
    """
    Validate creating or editing a child SystemUser under a Reseller / Master / Alpha Reseller.
    Enforces:
      - Role hierarchy (Reseller -> user; Master -> user/reseller; Alpha -> user/reseller/master/alpha)
      - No privilege escalation (can_edit_nginx, allow_over_reselling, uplink_overselling, iops_overselling,
        cpu_burst_enabled, ram_burst_enabled)
      - Granular per-tier limits (max_users, max_resellers, max_master_resellers, max_alpha_resellers)
      - Disk/Traffic/Hosts/DB pools respect allow_over_reselling (0 = Unlimited when parent is Unlimited)
      - Uplink respects its OWN separate uplink_overselling flag; single child NEVER exceeds parent.uplink_limit_kbps
      - IOPS respects its OWN separate iops_overselling flag; single child NEVER exceeds parent.iops_limit
      - CPU, RAM, Disk I/O NEVER allow overselling (strict sum <= parent ALWAYS; burst +30% is runtime only)
    """
    parent_role = normalize_tenant_role(getattr(parent_user, "panel_role", ROLE_USER))
    req_role = normalize_tenant_role(requested_role)
    allowed_tiers = allowed_child_tiers_for_role(parent_role)
    if req_role not in allowed_tiers:
        return False, f"Your role ({parent_role}) cannot create/assign role '{req_role}'."

    # 1. Privilege inheritance (cannot grant flags you don't possess)
    flag_checks = (
        ("can_edit_nginx", "Nginx editing permission"),
        ("allow_over_reselling", "Over-Reselling permission"),
        ("uplink_overselling", "Uplink Overselling permission"),
        ("iops_overselling", "IOPS Overselling permission"),
        ("cpu_burst_enabled", "CPU Burst (+30%) permission"),
        ("ram_burst_enabled", "RAM Burst (+30%) permission"),
    )
    for flag_key, flag_label in flag_checks:
        if requested.get(flag_key) and not bool(getattr(parent_user, flag_key, False)):
            return False, f"You cannot grant {flag_label} because it is not enabled on your account."

    summary = get_account_usage_summary(parent_user, exclude_child_id=exclude_child_id)
    over = bool(getattr(parent_user, "allow_over_reselling", False))

    # 2. Per-tier account count limit (on parent & ancestors)
    tier_field = TIER_LIMIT_FIELD[req_role]
    tier_actual_key = TIER_ACTUAL_KEY[req_role]
    tier_label = TIER_DISPLAY_LABEL[req_role]

    parent_tier_lim = _nz(getattr(parent_user, tier_field, 0))
    if parent_tier_lim > 0:
        if summary["actual"][tier_actual_key] + 1 > parent_tier_lim:
            return False, f"{tier_label} limit reached ({summary['actual'][tier_actual_key]}/{parent_tier_lim})."
        if not over and summary["allocated"][tier_field] + 1 > parent_tier_lim:
            return False, f"{tier_label} allocation pool reached ({summary['allocated'][tier_field]}/{parent_tier_lim})."

    for anc in get_ancestors(parent_user):
        anc_tier_lim = _nz(getattr(anc, tier_field, 0))
        if anc_tier_lim > 0:
            anc_sum = get_account_usage_summary(anc, exclude_child_id=exclude_child_id)
            if anc_sum["actual"][tier_actual_key] + 1 > anc_tier_lim:
                return False, f"Upstream reseller '{anc.username}' {tier_label} limit reached ({anc_sum['actual'][tier_actual_key]}/{anc_tier_lim})."

    # Optional total sub-account cap
    if exclude_child_id is None:
        parent_max_sub = _nz(parent_user.max_sub_users)
        if parent_max_sub > 0 and summary["actual"]["sub_users"] + 1 > parent_max_sub:
            return False, f"Total sub-account limit reached ({summary['actual']['sub_users']}/{parent_max_sub})."
        for anc in get_ancestors(parent_user):
            anc_max_sub = _nz(anc.max_sub_users)
            if anc_max_sub > 0:
                anc_actual_sub = len(get_descendant_user_ids(anc.id, include_self=False))
                if anc_actual_sub + 1 > anc_max_sub:
                    return False, f"Upstream reseller '{anc.username}' sub-account limit reached ({anc_actual_sub}/{anc_max_sub})."

    # 3. Granular per-tier sub-allocation limits for reseller child accounts
    child_allowed_tiers = allowed_child_tiers_for_role(req_role)
    for t_role in child_allowed_tiers:
        f_name = TIER_LIMIT_FIELD[t_role]
        t_label = f"Max {TIER_DISPLAY_LABEL[t_role]}"
        p_lim = _nz(getattr(parent_user, f_name, 0))
        c_val = _nz(requested.get(f_name, 0))
        if p_lim > 0:
            if c_val == 0:
                return False, f"{t_label} cannot be Unlimited (0) because your limit is {p_lim}."
            if c_val > p_lim:
                return False, f"{t_label} ({c_val}) exceeds your maximum limit ({p_lim})."
            if not over:
                self_slot = 1 if req_role == t_role else 0
                if summary["allocated"][f_name] + self_slot + c_val > p_lim:
                    rem = max(0, p_lim - summary["allocated"][f_name] - self_slot)
                    return False, (
                        f"Insufficient {t_label} pool: requested {c_val}, "
                        f"only {rem} remaining of {p_lim} (Over-Reselling is disabled)."
                    )

    # Legacy max_sub_users pool validation if parent has it set
    if req_role != ROLE_USER:
        parent_sub = _nz(parent_user.max_sub_users)
        child_sub = _nz(requested.get("max_sub_users", 0))
        if parent_sub > 0:
            if child_sub == 0:
                return False, f"Max Sub-Accounts cannot be Unlimited (0) because your limit is {parent_sub}."
            if child_sub > parent_sub:
                return False, f"Max Sub-Accounts ({child_sub}) exceeds your limit ({parent_sub})."
            if not over:
                if summary["allocated"]["max_sub_users"] + 1 + child_sub > parent_sub:
                    rem = max(0, parent_sub - summary["allocated"]["max_sub_users"] - 1)
                    return False, f"Insufficient Max Sub-Accounts pool: requested {child_sub}, remaining {rem} of {parent_sub}."

    # 4. General pooled numeric resources (respect parent.allow_over_reselling)
    pool_fields = (
        ("quota_limit_mb", "Disk Space (MB)"),
        ("max_hosts", "Max Hosts"),
        ("max_databases", "Max Databases"),
        ("max_db_users", "Max DB Users"),
        ("max_traffic_mb", "Monthly Traffic (MB)"),
    )
    for field, label in pool_fields:
        parent_lim = _nz(getattr(parent_user, field, 0))
        child_val = _nz(requested.get(field, 0))
        if parent_lim > 0:
            if child_val == 0:
                return False, f"{label} cannot be Unlimited (0) because your pool is capped at {parent_lim}."
            if child_val > parent_lim:
                return False, f"{label} ({child_val}) exceeds your maximum limit ({parent_lim})."
            if not over:
                already_alloc = summary["allocated"][field]
                if already_alloc + child_val > parent_lim:
                    remaining = max(0, parent_lim - already_alloc)
                    return False, (
                        f"Insufficient {label} pool: requested {child_val}, "
                        f"only {remaining} remaining of {parent_lim} (Over-Reselling is disabled)."
                    )

    # 5. UPLINK (separate uplink_overselling flag; single child NEVER exceeds parent limit)
    parent_uplink = _nz(getattr(parent_user, "uplink_limit_kbps", 0))
    child_uplink = _nz(requested.get("uplink_limit_kbps", 0))
    uplink_over = bool(getattr(parent_user, "uplink_overselling", False))
    if parent_uplink > 0:
        if child_uplink == 0:
            return False, f"Uplink Limit cannot be Unlimited because your account is capped at {parent_uplink} KB/s."
        if child_uplink > parent_uplink:
            return False, f"Uplink Limit ({child_uplink} KB/s) cannot exceed your account limit ({parent_uplink} KB/s), even with Uplink Overselling enabled."
        if not uplink_over:
            already_uplink = summary["allocated"]["uplink_limit_kbps"]
            if already_uplink + child_uplink > parent_uplink:
                rem = max(0, parent_uplink - already_uplink)
                return False, (
                    f"Insufficient Uplink pool: requested {child_uplink} KB/s, "
                    f"only {rem} KB/s remaining of {parent_uplink} KB/s (Uplink Overselling is disabled)."
                )

    # 6. IOPS (separate iops_overselling flag; single child NEVER exceeds parent limit)
    parent_iops = _nz(getattr(parent_user, "iops_limit", 0))
    child_iops = _nz(requested.get("iops_limit", 0))
    iops_over = bool(getattr(parent_user, "iops_overselling", False))
    if parent_iops > 0:
        if child_iops == 0:
            return False, f"IOPS Limit cannot be Unlimited because your account is capped at {parent_iops} IOPS."
        if child_iops > parent_iops:
            return False, f"IOPS Limit ({child_iops}) cannot exceed your account limit ({parent_iops}), even with IOPS Overselling enabled."
        if not iops_over:
            already_iops = summary["allocated"]["iops_limit"]
            if already_iops + child_iops > parent_iops:
                rem = max(0, parent_iops - already_iops)
                return False, (
                    f"Insufficient IOPS pool: requested {child_iops}, "
                    f"only {rem} remaining of {parent_iops} (IOPS Overselling is disabled)."
                )

    # 7. CPU, RAM, and Disk I/O MB/s — STRICT NO OVERSELLING (sum <= parent ALWAYS; burst +30% is runtime only)
    for strict_field, label in (
        ("cpu_limit_percent", "CPU Limit (%)"),
        ("ram_limit_mb", "RAM Limit (MB)"),
        ("io_limit_mb_s", "Disk I/O Limit (MB/s)"),
    ):
        p_lim = _nz(getattr(parent_user, strict_field, 0))
        c_val = _nz(requested.get(strict_field, 0))
        if p_lim > 0:
            if c_val == 0:
                return False, f"{label} cannot be Unlimited because your account is capped at {p_lim}."
            if c_val > p_lim:
                return False, f"{label} ({c_val}) cannot exceed your account limit ({p_lim})."
            already = summary["allocated"][strict_field]
            if already + c_val > p_lim:
                rem = max(0, p_lim - already)
                return False, (
                    f"Insufficient {label} pool: requested {c_val}, only {rem} remaining of {p_lim} "
                    f"(Overselling is not allowed for CPU/RAM/IO; burst up to +{BURST_MAX_PERCENT}% applies at runtime)."
                )

    # 8. Per-host upper caps inheritance
    for cap_field, label in (
        ("max_host_quota_mb", "Max Quota per Host (MB)"),
        ("max_host_traffic_mb", "Max Traffic per Host (MB)"),
        ("max_host_speed_kbps", "Max Speed per Host (KB/s)"),
        ("max_host_connections", "Max Connections per Host"),
    ):
        p_cap = _nz(getattr(parent_user, cap_field, 0))
        c_cap = _nz(requested.get(cap_field, 0))
        if p_cap > 0:
            if c_cap == 0 or c_cap > p_cap:
                return False, f"{label} ({c_cap or 'Unlimited'}) cannot exceed your account limit ({p_cap})."

    return True, None

def validate_host_allocation(
    owner_user: SystemUser,
    quota_limit_mb: int,
    traffic_limit_mb: int = 0,
    speed_limit_kbps: int = 0,
    max_connections: int = 10,
    iops_limit: int = 0,
    exclude_host_id: int = None,
) -> tuple[bool, str | None]:
    """
    Validate creating or updating a Host owned by owner_user against owner_user's limits,
    per-host ceilings, uplink/IOPS division & separate overselling, and all ancestors.
    """
    q_mb = _nz(quota_limit_mb)
    t_mb = _nz(traffic_limit_mb)
    spd = _nz(speed_limit_kbps)
    conns = _nz(max_connections)
    iops = _nz(iops_limit)
    creating = exclude_host_id is None

    summary = get_account_usage_summary(owner_user, exclude_host_id=exclude_host_id)
    over = bool(getattr(owner_user, "allow_over_reselling", False))

    # 1. Host count limit on owner & ancestors
    if creating:
        lim_h = _nz(owner_user.max_hosts)
        if lim_h > 0:
            if not over and summary["allocated"]["max_hosts"] + 1 > lim_h:
                return False, f"Host allocation limit reached for '{owner_user.username}' ({summary['allocated']['max_hosts']}/{lim_h})."
            if summary["actual"]["hosts"] + 1 > lim_h:
                return False, f"Maximum hosts reached for '{owner_user.username}' ({summary['actual']['hosts']}/{lim_h})."

    # 2. Per-host ceilings
    cap_hq = _nz(owner_user.max_host_quota_mb)
    if cap_hq > 0 and (q_mb == 0 or q_mb > cap_hq):
        return False, f"Host disk quota ({q_mb or 'Unlimited'} MB) exceeds per-host limit ({cap_hq} MB)."

    cap_ht = _nz(owner_user.max_host_traffic_mb)
    if cap_ht > 0 and (t_mb == 0 or t_mb > cap_ht):
        return False, f"Host traffic limit ({t_mb or 'Unlimited'} MB) exceeds per-host limit ({cap_ht} MB)."

    cap_spd = _nz(owner_user.max_host_speed_kbps)
    if cap_spd > 0 and (spd == 0 or spd > cap_spd):
        return False, f"Host speed limit ({spd or 'Unlimited'} KB/s) exceeds allowed per-host limit ({cap_spd} KB/s)."

    cap_conn = _nz(owner_user.max_host_connections)
    if cap_conn > 0 and (conns == 0 or conns > cap_conn):
        return False, f"Max concurrent connections ({conns}) exceeds allowed limit ({cap_conn})."

    # 3. Uplink pool with SEPARATE uplink_overselling toggle
    owner_uplink = _nz(getattr(owner_user, "uplink_limit_kbps", 0))
    uplink_over = bool(getattr(owner_user, "uplink_overselling", False))
    if owner_uplink > 0:
        if spd > owner_uplink:
            return False, (
                f"Host uplink speed ({spd} KB/s) cannot exceed account uplink limit ({owner_uplink} KB/s)"
                + (" even with Uplink Overselling enabled." if uplink_over else ".")
            )
        if not uplink_over:
            avail_for_hosts = max(0, owner_uplink - summary["allocated"]["children_uplink_kbps"])
            if avail_for_hosts < 1:
                return False, (
                    f"No remaining uplink bandwidth for hosts on '{owner_user.username}' "
                    f"(all {owner_uplink} KB/s is allocated to sub-accounts)."
                )
            if spd > 0:
                used_uplink = summary["allocated"]["uplink_limit_kbps"]
                if used_uplink + spd > owner_uplink:
                    rem = max(0, owner_uplink - used_uplink)
                    return False, (
                        f"Insufficient uplink pool for '{owner_user.username}': requested {spd} KB/s, "
                        f"only {rem} KB/s remaining of {owner_uplink} KB/s (leave 0 to auto-divide across all hosts, "
                        f"or enable Uplink Overselling)."
                    )

    # 4. IOPS pool with SEPARATE iops_overselling toggle
    owner_iops = _nz(getattr(owner_user, "iops_limit", 0))
    iops_over = bool(getattr(owner_user, "iops_overselling", False))
    if owner_iops > 0:
        if iops > owner_iops:
            return False, (
                f"Host IOPS limit ({iops}) cannot exceed account IOPS limit ({owner_iops})"
                + (" even with IOPS Overselling enabled." if iops_over else ".")
            )
        if not iops_over:
            avail_iops = max(0, owner_iops - summary["allocated"]["children_iops"])
            if avail_iops < 1:
                return False, (
                    f"No remaining IOPS for hosts on '{owner_user.username}' "
                    f"(all {owner_iops} IOPS is allocated to sub-accounts)."
                )
            if iops > 0:
                used_iops = summary["allocated"]["iops_limit"]
                if used_iops + iops > owner_iops:
                    rem = max(0, owner_iops - used_iops)
                    return False, (
                        f"Insufficient IOPS pool for '{owner_user.username}': requested {iops}, "
                        f"only {rem} remaining of {owner_iops} (leave 0 to auto-divide across all hosts, "
                        f"or enable IOPS Overselling)."
                    )

    # 5. Account disk & traffic pools
    lim_disk = _nz(owner_user.quota_limit_mb)
    if lim_disk > 0:
        if q_mb == 0:
            return False, f"Host disk quota cannot be Unlimited (0) because account '{owner_user.username}' has a {lim_disk} MB limit."
        if q_mb > lim_disk:
            return False, f"Host disk quota ({q_mb} MB) exceeds account limit ({lim_disk} MB)."
        if not over:
            used_alloc = summary["allocated"]["quota_limit_mb"]
            if used_alloc + q_mb > lim_disk:
                rem = max(0, lim_disk - used_alloc)
                return False, f"Insufficient disk quota for '{owner_user.username}': requested {q_mb} MB, remaining {rem} MB of {lim_disk} MB."
        else:
            if summary["actual"]["disk_mb"] >= lim_disk:
                return False, f"Account '{owner_user.username}' has reached actual disk usage limit ({summary['actual']['disk_mb']} / {lim_disk} MB)."

    lim_traf = _nz(owner_user.max_traffic_mb)
    if lim_traf > 0:
        if t_mb == 0:
            return False, f"Host monthly traffic cannot be Unlimited (0) because account '{owner_user.username}' has a {lim_traf} MB limit."
        if t_mb > lim_traf:
            return False, f"Host monthly traffic ({t_mb} MB) exceeds account limit ({lim_traf} MB)."
        if not over:
            used_t = summary["allocated"]["max_traffic_mb"]
            if used_t + t_mb > lim_traf:
                rem = max(0, lim_traf - used_t)
                return False, f"Insufficient traffic quota: requested {t_mb} MB, remaining {rem} MB of {lim_traf} MB."

    # 6. Walk ancestors (reseller -> master -> alpha) to enforce actual subtree limits & ceilings
    for anc in get_ancestors(owner_user):
        anc_sum = get_account_usage_summary(anc, exclude_host_id=exclude_host_id)
        if creating:
            anc_h = _nz(anc.max_hosts)
            if anc_h > 0 and anc_sum["actual"]["hosts"] + 1 > anc_h:
                return False, f"Upstream reseller '{anc.username}' has reached maximum hosts ({anc_sum['actual']['hosts']}/{anc_h})."
        anc_d = _nz(anc.quota_limit_mb)
        if anc_d > 0 and anc_sum["actual"]["disk_mb"] >= anc_d:
            return False, f"Upstream reseller '{anc.username}' has reached actual disk limit ({anc_sum['actual']['disk_mb']}/{anc_d} MB)."
        anc_up = _nz(getattr(anc, "uplink_limit_kbps", 0))
        if anc_up > 0 and spd > anc_up:
            return False, f"Host uplink ({spd} KB/s) exceeds upstream reseller '{anc.username}' uplink limit ({anc_up} KB/s)."
        anc_iops = _nz(getattr(anc, "iops_limit", 0))
        if anc_iops > 0 and iops > anc_iops:
            return False, f"Host IOPS ({iops}) exceeds upstream reseller '{anc.username}' IOPS limit ({anc_iops})."

    return True, None

def compute_effective_host_speed_and_iops(
    owner_user: SystemUser,
    requested_speed_kbps: int,
    requested_iops: int,
    pending_host_count: int = 1,
) -> tuple[int, int]:
    """
    Compute initial speed_limit_kbps and iops_limit to store on a new/updated host:
    - If owner has finite uplink & uplink_overselling=True: 0 clamps to owner.uplink_limit_kbps.
    - If owner has finite uplink & uplink_overselling=False & requested=0: evenly divides remaining pool.
    - Same exact rule for IOPS.
    """
    spd = _nz(requested_speed_kbps)
    iops = _nz(requested_iops)

    owner_uplink = _nz(getattr(owner_user, "uplink_limit_kbps", 0))
    if owner_uplink > 0:
        if bool(getattr(owner_user, "uplink_overselling", False)):
            spd = min(spd, owner_uplink) if spd > 0 else owner_uplink
        elif spd == 0:
            children_up = sum(
                _nz(getattr(c, "uplink_limit_kbps", 0))
                for c in SystemUser.query.filter_by(parent_id=owner_user.id).all()
            )
            avail = max(1, owner_uplink - children_up)
            spd = max(1, avail // max(1, pending_host_count))

    owner_iops = _nz(getattr(owner_user, "iops_limit", 0))
    if owner_iops > 0:
        if bool(getattr(owner_user, "iops_overselling", False)):
            iops = min(iops, owner_iops) if iops > 0 else owner_iops
        elif iops == 0:
            children_iops = sum(
                _nz(getattr(c, "iops_limit", 0))
                for c in SystemUser.query.filter_by(parent_id=owner_user.id).all()
            )
            avail = max(1, owner_iops - children_iops)
            iops = max(1, avail // max(1, pending_host_count))

    return spd, iops


def rebalance_divided_resources_for_user(
    owner_user: SystemUser,
    user_host_manager_mod=None,
    force_equal_uplink: bool = False,
    force_equal_iops: bool = False,
) -> list[Host]:
    """
    Enforce uplink and IOPS allocation across all hosts owned by owner_user:
      - When uplink_overselling=False and owner.uplink_limit_kbps > 0:
          If force_equal_uplink or sum(host speeds) > available pool, divide available pool evenly across all own hosts.
      - When uplink_overselling=True and owner.uplink_limit_kbps > 0:
          Ensure every individual host is capped at <= owner.uplink_limit_kbps (and 0 -> owner.uplink_limit_kbps).
      - Same exact logic for IOPS.
    Updates Nginx config for any active host whose speed_limit_kbps changed when user_host_manager_mod is provided.
    Returns list of hosts modified.
    """
    own_hosts = Host.query.filter_by(user_id=owner_user.id).order_by(Host.id.asc()).all()
    if not own_hosts:
        return []

    direct_children = SystemUser.query.filter_by(parent_id=owner_user.id).all()
    changed_speed_hosts: list[Host] = []
    changed_any: list[Host] = []

    # 1. Uplink
    owner_uplink = _nz(getattr(owner_user, "uplink_limit_kbps", 0))
    uplink_over = bool(getattr(owner_user, "uplink_overselling", False))
    if owner_uplink > 0:
        if uplink_over:
            for h in own_hosts:
                cur = _nz(h.speed_limit_kbps)
                new_spd = owner_uplink if (cur == 0 or cur > owner_uplink) else cur
                if new_spd != cur:
                    h.speed_limit_kbps = new_spd
                    changed_speed_hosts.append(h)
                    changed_any.append(h)
        else:
            children_up = sum(_nz(getattr(c, "uplink_limit_kbps", 0)) for c in direct_children)
            avail = max(1, owner_uplink - children_up)
            total_cur = sum(_nz(h.speed_limit_kbps) for h in own_hosts)
            any_zero = any(_nz(h.speed_limit_kbps) == 0 for h in own_hosts)
            if force_equal_uplink or any_zero or total_cur > avail:
                share = max(1, avail // len(own_hosts))
                for h in own_hosts:
                    if _nz(h.speed_limit_kbps) != share:
                        h.speed_limit_kbps = share
                        changed_speed_hosts.append(h)
                        if h not in changed_any:
                            changed_any.append(h)

    # 2. IOPS
    owner_iops = _nz(getattr(owner_user, "iops_limit", 0))
    iops_over = bool(getattr(owner_user, "iops_overselling", False))
    if owner_iops > 0:
        if iops_over:
            for h in own_hosts:
                cur = _nz(getattr(h, "iops_limit", 0))
                new_iops = owner_iops if (cur == 0 or cur > owner_iops) else cur
                if new_iops != cur:
                    h.iops_limit = new_iops
                    if h not in changed_any:
                        changed_any.append(h)
        else:
            children_iops = sum(_nz(getattr(c, "iops_limit", 0)) for c in direct_children)
            avail_iops = max(1, owner_iops - children_iops)
            total_iops = sum(_nz(getattr(h, "iops_limit", 0)) for h in own_hosts)
            any_zero_iops = any(_nz(getattr(h, "iops_limit", 0)) == 0 for h in own_hosts)
            if force_equal_iops or any_zero_iops or total_iops > avail_iops:
                share_iops = max(1, avail_iops // len(own_hosts))
                for h in own_hosts:
                    if _nz(getattr(h, "iops_limit", 0)) != share_iops:
                        h.iops_limit = share_iops
                        if h not in changed_any:
                            changed_any.append(h)

    # Apply updated Nginx limit_rate to active hosts whose speed changed
    if user_host_manager_mod and changed_speed_hosts:
        for h in changed_speed_hosts:
            if not getattr(h, "is_suspended", False):
                try:
                    user_host_manager_mod.create_nginx_host(
                        h.domain,
                        h.php_version,
                        owner_user.home_dir,
                        speed_limit_kbps=h.speed_limit_kbps or 0,
                        conn_limit=h.max_concurrent_connections or 10,
                        host_type=h.host_type or "php",
                        template=h.template or "default",
                        max_body_size_mb=h.nginx_max_body_size_mb or 0,
                        client_body_timeout=h.nginx_client_body_timeout or 0,
                        client_header_timeout=h.nginx_client_header_timeout or 0,
                        keepalive_timeout=h.nginx_keepalive_timeout or 0,
                    )
                except Exception:
                    pass

    return changed_any


def validate_database_creation(owner_user: SystemUser) -> tuple[bool, str | None]:
    """Validate creating 1 MySQL database for owner_user against owner + ancestor limits."""
    summary = get_account_usage_summary(owner_user)
    over = bool(getattr(owner_user, "allow_over_reselling", False))
    lim = _nz(owner_user.max_databases)
    if lim > 0:
        if not over and summary["allocated"]["max_databases"] + 1 > lim:
            return False, f"Database pool limit reached ({summary['allocated']['max_databases']}/{lim})."
        if summary["actual"]["databases"] + 1 > lim:
            return False, f"Maximum databases reached ({summary['actual']['databases']}/{lim})."
    for anc in get_ancestors(owner_user):
        anc_lim = _nz(anc.max_databases)
        if anc_lim > 0:
            anc_sum = get_account_usage_summary(anc)
            if anc_sum["actual"]["databases"] + 1 > anc_lim:
                return False, f"Upstream reseller '{anc.username}' database limit reached ({anc_sum['actual']['databases']}/{anc_lim})."
    return True, None

def validate_db_user_creation(owner_user: SystemUser) -> tuple[bool, str | None]:
    """Validate creating 1 MySQL user for owner_user against owner + ancestor limits."""
    summary = get_account_usage_summary(owner_user)
    over = bool(getattr(owner_user, "allow_over_reselling", False))
    lim = _nz(owner_user.max_db_users)
    if lim > 0:
        if not over and summary["allocated"]["max_db_users"] + 1 > lim:
            return False, f"Database user pool limit reached ({summary['allocated']['max_db_users']}/{lim})."
        if summary["actual"]["db_users"] + 1 > lim:
            return False, f"Maximum database users reached ({summary['actual']['db_users']}/{lim})."
    for anc in get_ancestors(owner_user):
        anc_lim = _nz(anc.max_db_users)
        if anc_lim > 0:
            anc_sum = get_account_usage_summary(anc)
            if anc_sum["actual"]["db_users"] + 1 > anc_lim:
                return False, f"Upstream reseller '{anc.username}' database user limit reached ({anc_sum['actual']['db_users']}/{anc_lim})."
    return True, None


_CASCADE_FIELD_META = {
    "quota_limit_mb": ("Disk Quota", "MB"),
    "max_traffic_mb": ("Monthly Traffic", "MB"),
    "traffic_limit_mb": ("Monthly Traffic", "MB"),
    "max_hosts": ("Max Hosts", ""),
    "max_databases": ("Max Databases", ""),
    "max_db_users": ("Max DB Users", ""),
    "max_sub_users": ("Max Sub-Accounts", ""),
    "max_users": ("Max Users", ""),
    "max_resellers": ("Max Resellers", ""),
    "max_master_resellers": ("Max Master Resellers", ""),
    "max_alpha_resellers": ("Max Alpha Resellers", ""),
    "max_host_quota_mb": ("Max Disk / Host", "MB"),
    "max_host_traffic_mb": ("Max Traffic / Host", "MB"),
    "max_host_speed_kbps": ("Max Speed / Host", "KB/s"),
    "max_host_connections": ("Max Conns / Host", ""),
    "uplink_limit_kbps": ("Uplink Limit", "KB/s"),
    "speed_limit_kbps": ("Speed / Uplink", "KB/s"),
    "iops_limit": ("IOPS Limit", "IOPS"),
    "io_limit_mb_s": ("I/O MB/s", "MB/s"),
    "cpu_limit_percent": ("CPU Limit", "%"),
    "ram_limit_mb": ("RAM Limit", "MB"),
    "can_edit_nginx": ("Nginx Config Edit", "bool"),
    "allow_over_reselling": ("Over-Reselling", "bool"),
    "uplink_overselling": ("Uplink Overselling", "bool"),
    "iops_overselling": ("IOPS Overselling", "bool"),
    "cpu_burst_enabled": ("CPU Burst", "bool"),
    "ram_burst_enabled": ("RAM Burst", "bool"),
}


def _fmt_limit_val(field: str, val) -> str:
    _, unit = _CASCADE_FIELD_META.get(field, (field, ""))
    if unit == "bool":
        return "ON" if val else "OFF"
    n = _nz(val)
    if n == 0:
        return "Unlimited"
    return f"{n} {unit}".strip()


def validate_actual_usage_fits(target_user: SystemUser, new_limits: dict) -> list[str]:
    """
    HARD check before assigning a smaller package or lowering custom limits on target_user.
    Returns list of human-readable errors when ACTUAL consumed resources across target_user's
    entire subtree (own hosts + descendant accounts + descendants' hosts) exceed new_limits.
    """
    import math

    errors: list[str] = []
    summary = get_account_usage_summary(target_user)
    actual = summary["actual"]

    # Per-host actual disk/traffic floor checks across entire subtree
    subtree_ids = get_descendant_user_ids(target_user.id, include_self=True)
    subtree_users = SystemUser.query.filter(SystemUser.id.in_(subtree_ids)).all() if subtree_ids else []
    subtree_hosts = Host.query.filter(Host.user_id.in_(subtree_ids)).all() if subtree_ids else []

    host_disk_by_user: dict[int, int] = {}
    for h in subtree_hosts:
        h_d = math.ceil(_nz(h.current_disk_usage) / (1024 * 1024)) if _nz(h.current_disk_usage) > 0 else 0
        host_disk_by_user[h.user_id] = host_disk_by_user.get(h.user_id, 0) + h_d
    effective_disk_mb = sum(
        max(
            math.ceil(_nz(u.current_disk_usage) / (1024 * 1024)) if _nz(u.current_disk_usage) > 0 else 0,
            host_disk_by_user.get(u.id, 0),
        )
        for u in subtree_users
    )
    disk_used_mb = max(actual["disk_mb"], effective_disk_mb)

    # Pool actual usage checks
    checks = [
        ("quota_limit_mb", "Disk usage", disk_used_mb, "MB"),
        ("max_traffic_mb", "Monthly traffic used", actual["traffic_mb"], "MB"),
        ("max_hosts", "Active virtual hosts", actual["hosts"], ""),
        ("max_databases", "Active MySQL databases", actual["databases"], ""),
        ("max_db_users", "Active MySQL users", actual["db_users"], ""),
        ("max_sub_users", "Active sub-accounts", actual["sub_users"], ""),
        ("max_users", "Active User sub-accounts", actual["users"], ""),
        ("max_resellers", "Active Reseller sub-accounts", actual["resellers"], ""),
        ("max_master_resellers", "Active Master Reseller sub-accounts", actual["master_resellers"], ""),
        ("max_alpha_resellers", "Active Alpha Reseller sub-accounts", actual["alpha_resellers"], ""),
    ]
    for field, label, used_val, unit in checks:
        lim = _nz(new_limits.get(field, 0))
        if lim > 0 and used_val > lim:
            u_str = f" {unit}" if unit else ""
            errors.append(f"{label} ({used_val}{u_str}) exceeds the new limit ({lim}{u_str}).")

    hq = _nz(new_limits.get("max_host_quota_mb", 0))
    ht = _nz(new_limits.get("max_host_traffic_mb", 0))
    for h in subtree_hosts:
        h_disk_mb = math.ceil(_nz(h.current_disk_usage) / (1024 * 1024)) if _nz(h.current_disk_usage) > 0 else 0
        h_traf_mb = math.ceil(_nz(h.current_traffic_bytes) / (1024 * 1024)) if _nz(h.current_traffic_bytes) > 0 else 0
        if hq > 0 and h_disk_mb > hq:
            errors.append(f"Host '{h.domain}' uses {h_disk_mb} MB disk, exceeding the new Max Disk/Host ({hq} MB).")
        if ht > 0 and h_traf_mb > ht:
            errors.append(f"Host '{h.domain}' used {h_traf_mb} MB traffic, exceeding the new Max Traffic/Host ({ht} MB).")

    return errors


def _redistribute_pool(cap: int, items: list[dict], oversell: bool = False) -> dict[tuple[str, int], int]:
    """
    Compute new integer allocations for items=[{'key': ('u'|'h', id), 'cur': int, 'floor': int}]
    under parent cap (> 0). Preserves every item's floor and uses largest-remainder
    proportional scaling when reducing strict pools.
    """
    import math

    if cap <= 0 or not items:
        return {}

    updates: dict[tuple[str, int], int] = {}
    if oversell:
        for it in items:
            cur = _nz(it["cur"])
            floor_v = _nz(it["floor"])
            if cur == 0 or cur > cap:
                updates[it["key"]] = max(floor_v, cap)
        return updates

    all_finite = all(_nz(it["cur"]) > 0 for it in items)
    total_cur = sum(_nz(it["cur"]) for it in items)
    if all_finite and total_cur <= cap:
        return {}

    floors = [_nz(it["floor"]) for it in items]
    sum_floors = sum(floors)
    headroom = max(0, cap - sum_floors)

    # Demand weights above floor (treat 0/Unlimited as requesting up to cap)
    demands = [max(0, (_nz(it["cur"]) if _nz(it["cur"]) > 0 else cap) - fl) for it, fl in zip(items, floors)]
    total_demand = sum(demands)

    if total_demand <= 0:
        for it, fl in zip(items, floors):
            if _nz(it["cur"]) != fl:
                updates[it["key"]] = fl
        return updates

    # Distribute headroom proportionally via largest-remainder rounding
    exact = [headroom * d / total_demand for d in demands]
    alloc = [fl + int(math.floor(x)) for fl, x in zip(floors, exact)]
    remainder = headroom - sum(int(math.floor(x)) for x in exact)

    # Never raise an item above its existing finite limit during a downsize
    max_caps = [(_nz(it["cur"]) if _nz(it["cur"]) > 0 else cap) for it in items]
    alloc = [min(a, mc) for a, mc in zip(alloc, max_caps)]
    # Distribute any remaining budget (if clamping freed units) up to max_caps
    remaining = cap - sum(alloc)
    if remaining > 0:
        order = sorted(range(len(items)), key=lambda i: (exact[i] - math.floor(exact[i]), demands[i]), reverse=True)
        for _ in range(remaining):
            placed = False
            for idx in order:
                if alloc[idx] < max_caps[idx]:
                    alloc[idx] += 1
                    placed = True
                    break
            if not placed:
                break

    for it, new_v in zip(items, alloc):
        if _nz(it["cur"]) != new_v:
            updates[it["key"]] = new_v
    return updates


def build_cascade_rescale_plan(target_user: SystemUser, new_limits: dict) -> dict:
    """
    Simulate applying new_limits to target_user and compute any required cascading
    adjustments across direct hosts, descendant accounts, and descendants' hosts.
    Pure read-only planner: does NOT modify database objects.
    """
    import math

    # Load entire subtree in BFS top-down order
    subtree_ids = get_descendant_user_ids(target_user.id, include_self=True)
    all_users_list = SystemUser.query.filter(SystemUser.id.in_(subtree_ids)).all()
    users_by_id = {u.id: u for u in all_users_list}

    children_map: dict[int, list[int]] = {uid: [] for uid in subtree_ids}
    for u in all_users_list:
        if u.id != target_user.id and u.parent_id in children_map:
            children_map[u.parent_id].append(u.id)

    bfs_order: list[int] = []
    q = [target_user.id]
    seen: set[int] = set()
    while q:
        cid = q.pop(0)
        if cid in seen or cid not in users_by_id:
            continue
        seen.add(cid)
        bfs_order.append(cid)
        q.extend(sorted(children_map.get(cid, [])))

    all_hosts = Host.query.filter(Host.user_id.in_(subtree_ids)).order_by(Host.id.asc()).all()
    hosts_by_id = {h.id: h for h in all_hosts}
    hosts_map: dict[int, list[int]] = {uid: [] for uid in subtree_ids}
    for h in all_hosts:
        if h.user_id in hosts_map:
            hosts_map[h.user_id].append(h.id)

    # Own DB and DB user counts per user
    own_dbs: dict[int, int] = {uid: 0 for uid in subtree_ids}
    for row in TenantDatabase.query.filter(TenantDatabase.owner_user_id.in_(subtree_ids)).with_entities(TenantDatabase.owner_user_id).all():
        own_dbs[row[0]] = own_dbs.get(row[0], 0) + 1
    own_dbu: dict[int, int] = {uid: 0 for uid in subtree_ids}
    for row in TenantDatabaseUser.query.filter(TenantDatabaseUser.owner_user_id.in_(subtree_ids)).with_entities(TenantDatabaseUser.owner_user_id).all():
        own_dbu[row[0]] = own_dbu.get(row[0], 0) + 1

    # Bottom-up actual floors per user
    rev_order = list(reversed(bfs_order))
    floor_disk: dict[int, int] = {}
    floor_traf: dict[int, int] = {}
    floor_hosts: dict[int, int] = {}
    floor_dbs: dict[int, int] = {}
    floor_dbu: dict[int, int] = {}
    floor_sub: dict[int, int] = {}
    floor_tiers: dict[int, dict[str, int]] = {}

    host_floor_disk = {h.id: (math.ceil(_nz(h.current_disk_usage) / (1024 * 1024)) if _nz(h.current_disk_usage) > 0 else 0) for h in all_hosts}
    host_floor_traf = {h.id: (math.ceil(_nz(h.current_traffic_bytes) / (1024 * 1024)) if _nz(h.current_traffic_bytes) > 0 else 0) for h in all_hosts}

    for uid in rev_order:
        u = users_by_id[uid]
        cids = children_map.get(uid, [])
        hids = hosts_map.get(uid, [])
        own_disk_b = _nz(u.current_disk_usage)
        own_disk_mb = math.ceil(own_disk_b / (1024 * 1024)) if own_disk_b > 0 else 0
        own_traf_mb = sum(host_floor_traf[hid] for hid in hids)
        floor_disk[uid] = max(own_disk_mb, sum(host_floor_disk[hid] for hid in hids)) + sum(floor_disk[c] for c in cids)
        floor_traf[uid] = own_traf_mb + sum(floor_traf[c] for c in cids)
        floor_hosts[uid] = len(hids) + sum(floor_hosts[c] for c in cids)
        floor_dbs[uid] = own_dbs.get(uid, 0) + sum(floor_dbs[c] for c in cids)
        floor_dbu[uid] = own_dbu.get(uid, 0) + sum(floor_dbu[c] for c in cids)
        floor_sub[uid] = len(cids) + sum(floor_sub[c] for c in cids)
        t_counts = {r: 0 for r in TIER_LIMIT_FIELD}
        for c in cids:
            cr = normalize_tenant_role(users_by_id[c].panel_role)
            t_counts[cr] = t_counts.get(cr, 0) + 1
            for rk in t_counts:
                t_counts[rk] += floor_tiers[c].get(rk, 0)
        floor_tiers[uid] = t_counts

    # Effective mutable state (in-memory only!)
    user_fields = (
        "quota_limit_mb", "max_traffic_mb", "max_hosts", "max_databases", "max_db_users",
        "max_sub_users", "max_users", "max_resellers", "max_master_resellers", "max_alpha_resellers",
        "max_host_quota_mb", "max_host_traffic_mb", "max_host_speed_kbps", "max_host_connections",
        "uplink_limit_kbps", "iops_limit", "io_limit_mb_s", "cpu_limit_percent", "ram_limit_mb",
        "can_edit_nginx", "allow_over_reselling", "uplink_overselling", "iops_overselling",
        "cpu_burst_enabled", "ram_burst_enabled",
    )
    orig_u: dict[int, dict] = {}
    eff_u: dict[int, dict] = {}
    for u in all_users_list:
        snap = {}
        for f in user_fields:
            v = getattr(u, f, False if f in ("can_edit_nginx", "allow_over_reselling", "uplink_overselling", "iops_overselling", "cpu_burst_enabled", "ram_burst_enabled") else 0)
            snap[f] = bool(v) if isinstance(v, bool) else _nz(v)
        orig_u[u.id] = dict(snap)
        eff_u[u.id] = dict(snap)

    # Apply requested new_limits on target_user in memory
    for f in user_fields:
        if f in new_limits:
            if f in ("can_edit_nginx", "allow_over_reselling", "uplink_overselling", "iops_overselling", "cpu_burst_enabled", "ram_burst_enabled"):
                eff_u[target_user.id][f] = bool(new_limits[f])
            else:
                eff_u[target_user.id][f] = _nz(new_limits[f])

    host_fields = ("quota_limit_mb", "traffic_limit_mb", "speed_limit_kbps", "iops_limit", "max_concurrent_connections")
    orig_h = {h.id: {f: _nz(getattr(h, f, 0)) for f in host_fields} for h in all_hosts}
    eff_h = {hid: dict(vals) for hid, vals in orig_h.items()}

    # Propagate limits top-down
    bool_caps = (
        "can_edit_nginx", "allow_over_reselling", "uplink_overselling",
        "iops_overselling", "cpu_burst_enabled", "ram_burst_enabled",
    )

    for uid in bfs_order:
        p = eff_u[uid]
        cids = children_map.get(uid, [])
        hids = hosts_map.get(uid, [])
        if not cids and not hids:
            continue

        # 1. Revoke boolean capabilities children can no longer hold
        for bf in bool_caps:
            if not p[bf]:
                for cid in cids:
                    if eff_u[cid][bf]:
                        eff_u[cid][bf] = False

        # 2. Per-host ceilings on own hosts and children
        for u_field, h_field in (
            ("max_host_quota_mb", "quota_limit_mb"),
            ("max_host_traffic_mb", "traffic_limit_mb"),
            ("max_host_speed_kbps", "speed_limit_kbps"),
            ("max_host_connections", "max_concurrent_connections"),
        ):
            cap = _nz(p[u_field])
            if cap <= 0:
                continue
            for cid in cids:
                cv = _nz(eff_u[cid][u_field])
                if cv == 0 or cv > cap:
                    eff_u[cid][u_field] = cap
            for hid in hids:
                hv = _nz(eff_h[hid][h_field])
                h_fl = host_floor_disk[hid] if h_field == "quota_limit_mb" else (host_floor_traf[hid] if h_field == "traffic_limit_mb" else 0)
                if hv == 0 or hv > cap:
                    eff_h[hid][h_field] = max(h_fl, cap)

        # 3. Helper to apply redistributed dict back to eff_u / eff_h
        def _apply_red(u_field: str, h_field: str | None, cap: int, oversell: bool, reserve_own: int = 0, use_host_floor: str | None = None, use_child_floor=None):
            if cap <= 0:
                return
            rem_cap = max(0, cap - reserve_own)
            items = []
            for cid in cids:
                fl = use_child_floor(cid) if use_child_floor else 0
                items.append({"key": ("u", cid), "cur": eff_u[cid][u_field], "floor": fl})
            if h_field:
                for hid in hids:
                    hfl = host_floor_disk[hid] if use_host_floor == "disk" else (host_floor_traf[hid] if use_host_floor == "traf" else 0)
                    items.append({"key": ("h", hid), "cur": eff_h[hid][h_field], "floor": hfl})
            upd = _redistribute_pool(rem_cap, items, oversell=oversell)
            for (kind, item_id), nv in upd.items():
                if kind == "u":
                    eff_u[item_id][u_field] = nv
                elif h_field:
                    eff_h[item_id][h_field] = nv

        gen_over = bool(p["allow_over_reselling"])
        _apply_red("quota_limit_mb", "quota_limit_mb", p["quota_limit_mb"], gen_over, use_host_floor="disk", use_child_floor=lambda c: floor_disk[c])
        _apply_red("max_traffic_mb", "traffic_limit_mb", p["max_traffic_mb"], gen_over, use_host_floor="traf", use_child_floor=lambda c: floor_traf[c])
        _apply_red("max_hosts", None, p["max_hosts"], gen_over, reserve_own=len(hids), use_child_floor=lambda c: floor_hosts[c])
        _apply_red("max_databases", None, p["max_databases"], gen_over, reserve_own=own_dbs.get(uid, 0), use_child_floor=lambda c: floor_dbs[c])
        _apply_red("max_db_users", None, p["max_db_users"], gen_over, reserve_own=own_dbu.get(uid, 0), use_child_floor=lambda c: floor_dbu[c])
        _apply_red("max_sub_users", None, p["max_sub_users"], gen_over, reserve_own=len(cids), use_child_floor=lambda c: floor_sub[c])

        for role_key, field_name in TIER_LIMIT_FIELD.items():
            direct_tier = sum(1 for c in cids if normalize_tenant_role(users_by_id[c].panel_role) == role_key)
            _apply_red(field_name, None, p[field_name], gen_over, reserve_own=direct_tier, use_child_floor=lambda c, rk=role_key: floor_tiers[c].get(rk, 0))

        # Separate overselling toggles for Uplink & IOPS
        _apply_red("uplink_limit_kbps", "speed_limit_kbps", p["uplink_limit_kbps"], bool(p["uplink_overselling"]))
        _apply_red("iops_limit", "iops_limit", p["iops_limit"], bool(p["iops_overselling"]))

        # Strict pools (NEVER oversold)
        _apply_red("io_limit_mb_s", None, p["io_limit_mb_s"], False)
        _apply_red("cpu_limit_percent", None, p["cpu_limit_percent"], False)
        _apply_red("ram_limit_mb", None, p["ram_limit_mb"], False)

    # Diff into readable plan
    changes: list[dict] = []
    user_updates: dict[int, dict] = {}
    host_updates: dict[int, dict] = {}

    for uid in bfs_order:
        if uid == target_user.id:
            continue
        u = users_by_id[uid]
        owner_name = users_by_id[u.parent_id].username if u.parent_id in users_by_id else ""
        for f in user_fields:
            if eff_u[uid][f] != orig_u[uid][f]:
                user_updates.setdefault(uid, {})[f] = eff_u[uid][f]
                lbl, _ = _CASCADE_FIELD_META.get(f, (f, ""))
                changes.append({
                    "scope": "user",
                    "id": uid,
                    "name": u.username,
                    "owner": owner_name,
                    "field": f,
                    "label": lbl,
                    "old": orig_u[uid][f],
                    "new": eff_u[uid][f],
                    "old_display": _fmt_limit_val(f, orig_u[uid][f]),
                    "new_display": _fmt_limit_val(f, eff_u[uid][f]),
                })

    for h in all_hosts:
        owner_name = users_by_id[h.user_id].username if h.user_id in users_by_id else ""
        for f in host_fields:
            if eff_h[h.id][f] != orig_h[h.id][f]:
                host_updates.setdefault(h.id, {})[f] = eff_h[h.id][f]
                lbl, _ = _CASCADE_FIELD_META.get(f, (f, ""))
                changes.append({
                    "scope": "host",
                    "id": h.id,
                    "name": h.domain,
                    "owner": owner_name,
                    "field": f,
                    "label": lbl,
                    "old": orig_h[h.id][f],
                    "new": eff_h[h.id][f],
                    "old_display": _fmt_limit_val(f, orig_h[h.id][f]),
                    "new_display": _fmt_limit_val(f, eff_h[h.id][f]),
                })

    return {
        "changes": changes,
        "affected_users": len(user_updates),
        "affected_hosts": len(host_updates),
        "user_updates": user_updates,
        "host_updates": host_updates,
    }


def apply_cascade_rescale_plan(plan: dict, user_host_manager_mod=None) -> tuple[int, int]:
    """
    Apply a previously computed build_cascade_rescale_plan() to ORM models in the active session.
    Caller must commit the session atomically.
    Returns (updated_users_count, updated_hosts_count).
    """
    u_upd = plan.get("user_updates") or {}
    h_upd = plan.get("host_updates") or {}

    users_touched = []
    for uid, fields in u_upd.items():
        u = SystemUser.query.get(uid)
        if not u:
            continue
        for f, val in fields.items():
            setattr(u, f, val)
        users_touched.append((u, fields))

    hosts_touched = []
    for hid, fields in h_upd.items():
        h = Host.query.get(hid)
        if not h:
            continue
        for f, val in fields.items():
            setattr(h, f, val)
        hosts_touched.append((h, fields))

    if user_host_manager_mod:
        sync_cascade_rescale_plan(plan, user_host_manager_mod=user_host_manager_mod)

    return len(users_touched), len(hosts_touched)


def sync_cascade_rescale_plan(plan: dict, user_host_manager_mod=None) -> None:
    """Best-effort OS quota / Nginx config sync after a confirmed cascade rescale commit."""
    if not user_host_manager_mod:
        return
    u_upd = plan.get("user_updates") or {}
    h_upd = plan.get("host_updates") or {}

    for uid, fields in u_upd.items():
        if any(k in fields for k in ("quota_limit_mb", "cpu_limit_percent", "ram_limit_mb", "io_limit_mb_s")):
            u = SystemUser.query.get(uid)
            if not u:
                continue
            try:
                user_host_manager_mod.update_system_user(
                    u.username, "", u.email,
                    u.quota_limit_mb, u.cpu_limit_percent, u.ram_limit_mb, u.io_limit_mb_s,
                )
            except Exception:
                pass
    for hid, fields in h_upd.items():
        if "speed_limit_kbps" in fields or "max_concurrent_connections" in fields:
            h = Host.query.get(hid)
            if not h or getattr(h, "is_suspended", False):
                continue
            owner = SystemUser.query.get(h.user_id)
            if owner:
                try:
                    user_host_manager_mod.create_nginx_host(
                        h.domain,
                        h.php_version,
                        owner.home_dir,
                        speed_limit_kbps=h.speed_limit_kbps or 0,
                        conn_limit=h.max_concurrent_connections or 10,
                        host_type=h.host_type or "php",
                        template=h.template or "default",
                        max_body_size_mb=h.nginx_max_body_size_mb or 0,
                        client_body_timeout=h.nginx_client_body_timeout or 0,
                        client_header_timeout=h.nginx_client_header_timeout or 0,
                        keepalive_timeout=h.nginx_keepalive_timeout or 0,
                    )
                except Exception:
                    pass
