"""
Firewall web + REST API + CLI registration.

Imported from create_app() so app.py stays smaller.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime

import click
from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import validate_csrf

try:
    from .database import db
    from .models import FirewallRule, ApiToken
    from . import firewall_manager, audit, api_auth, task_manager
    from .rbac import user_has_permission
    from .validation import (
        describe_ip_or_cidr_error,
        is_valid_fw_action,
        is_valid_fw_direction,
        is_valid_fw_ip_family,
        is_valid_fw_logging,
        is_valid_fw_policy,
        is_valid_fw_protocol,
        is_valid_ip_or_cidr,
        is_valid_port_spec,
        normalize_ip_or_cidr,
    )
except ImportError:
    from database import db
    from models import FirewallRule, ApiToken
    import firewall_manager
    import audit
    import api_auth
    import task_manager
    from rbac import user_has_permission
    from validation import (
        describe_ip_or_cidr_error,
        is_valid_fw_action,
        is_valid_fw_direction,
        is_valid_fw_ip_family,
        is_valid_fw_logging,
        is_valid_fw_policy,
        is_valid_fw_protocol,
        is_valid_ip_or_cidr,
        is_valid_port_spec,
        normalize_ip_or_cidr,
    )


def _wants_json():
    return bool(
        request.is_json
        or request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or request.accept_mimetypes.best == "application/json"
        or request.path.startswith("/api/")
    )


def _req_data():
    if request.is_json:
        return request.get_json(silent=True) or {}
    return request.form


def _is_truthy(val):
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in ("1", "true", "on", "yes")


def _is_superadmin(user) -> bool:
    return (
        user is not None
        and not getattr(g, "is_tenant", False)
        and getattr(user, "role", None) == "superadmin"
    )


def _parse_rule_payload(data, existing: FirewallRule | None = None):
    """Validate and normalize rule fields from form or JSON. Supports partial PATCH updates."""
    def _pick(key, default):
        if key in data:
            return data.get(key)
        if existing is not None:
            return getattr(existing, key, default)
        return default

    action = (_pick("action", "allow") or "allow").strip().lower()
    direction = (_pick("direction", "in") or "in").strip().lower()
    protocol = (_pick("protocol", "tcp") or "tcp").strip().lower()
    raw_port = _pick("port", "")
    port = str(raw_port).strip() if raw_port is not None else ""
    raw_source = _pick("source", "any")
    source_in = str(raw_source if raw_source is not None else "any").strip() or "any"
    if source_in.lower() == "anywhere":
        source_in = "any"
    source = normalize_ip_or_cidr(source_in)
    raw_comment = _pick("comment", "")
    comment = str(raw_comment or "").strip()[:120]

    raw_pos = _pick("position", None)
    position = None
    if raw_pos not in (None, ""):
        try:
            position = int(str(raw_pos).strip())
            if position < 1 or position > 9999:
                return None, "Invalid position (must be between 1 and 9999)"
        except (TypeError, ValueError):
            return None, "Invalid position (must be a positive integer)"

    if not is_valid_fw_action(action):
        return None, "Invalid action (allow/deny/reject/limit)"
    if not is_valid_fw_direction(direction):
        return None, "Invalid direction (in/out)"
    if not is_valid_fw_protocol(protocol):
        return None, "Invalid protocol (tcp/udp/any)"
    if not is_valid_port_spec(port if port else None, allow_empty=True):
        return None, "Invalid port or range (e.g. 80 or 8000:8100)"
    if not source or not is_valid_ip_or_cidr(source, allow_any=True):
        return None, describe_ip_or_cidr_error(source_in)

    raw_family = _pick("ip_family", "")
    ip_family = str(raw_family or "").strip().lower()
    if not ip_family:
        if source == "any":
            ip_family = (
                getattr(existing, "ip_family", None) or "ipv4"
                if existing is not None
                else "both"
            )
        else:
            ip_family = "ipv6" if ":" in source else "ipv4"

    if ip_family == "both":
        if existing is not None:
            return None, "An existing rule must be strictly IPv4 or IPv6 (not both)."
        if source != "any":
            return None, "Both (IPv4 + IPv6) is only allowed when address is 'any'. Select IPv4 or IPv6 for a specific IP/CIDR."
    elif not is_valid_fw_ip_family(ip_family):
        return None, "Invalid IP version (use ipv4, ipv6, or both on create)."
    elif source != "any":
        actual_fam = "ipv6" if ":" in source else "ipv4"
        if actual_fam != ip_family:
            return None, f"IP version is set to {ip_family.upper()}, so '{source}' ({actual_fam.upper()}) does not match."

    return {
        "action": action,
        "direction": direction,
        "ip_family": ip_family,
        "protocol": protocol,
        "port": port or None,
        "source": source,
        "position": position,
        "comment": comment or None,
    }, None


def _rule_key(action, direction, protocol, port, source, ip_family=None):
    src_norm = normalize_ip_or_cidr(source or "any") or (source or "any")
    fam = (ip_family or "").strip().lower()
    if fam not in {"ipv4", "ipv6"}:
        fam = firewall_manager.infer_ip_family(src_norm)
    return (
        (action or "allow").lower(),
        (direction or "in").lower(),
        (protocol or "any").lower(),
        (str(port).strip() if port else ""),
        src_norm,
        fam,
    )


def _find_duplicate_rule(fields, exclude_id=None):
    target = _rule_key(
        fields["action"], fields["direction"], fields["protocol"],
        fields["port"], fields["source"], fields.get("ip_family"),
    )
    q = FirewallRule.query
    if exclude_id is not None:
        q = q.filter(FirewallRule.id != exclude_id)
    for r in q.all():
        r_fam = getattr(r, "ip_family", None) or firewall_manager.infer_ip_family(r.source)
        if _rule_key(r.action, getattr(r, "direction", "in"), r.protocol, r.port, r.source, r_fam) == target:
            return r
    return None


def _lockout_warning_for_rule(action, direction, port, operation="modify"):
    """Return warning message if operation risks locking out SSH/panel ports."""
    if direction != "in" or not firewall_manager.is_port_spec_protected(port):
        return None
    ports_str = ", ".join(str(p) for p in sorted(firewall_manager.PROTECTED_PORTS))
    p_label = port or "any"
    if operation in ("delete", "disable") and action in ("allow", "limit"):
        return (
            f"Anti-lockout warning: this rule protects access to port '{p_label}' "
            f"(protected ports: {ports_str}). Confirm override to proceed."
        )
    if operation in ("create", "edit", "enable") and action in ("deny", "reject"):
        return (
            f"Anti-lockout warning: {action} inbound on port '{p_label}' may block SSH/panel access "
            f"(protected ports: {ports_str}). Confirm override to proceed."
        )
    return None


def _create_and_apply(fields, actor=None):
    ip_family = fields.get("ip_family") or firewall_manager.infer_ip_family(fields.get("source"))
    ok, msg, args = firewall_manager.apply_rule(
        fields["action"],
        fields["protocol"],
        fields["port"],
        fields["source"],
        comment=fields.get("comment"),
        direction=fields.get("direction", "in"),
        position=fields.get("position"),
        ip_family=ip_family,
    )
    if not ok:
        return None, msg

    row = FirewallRule(
        action=fields["action"],
        direction=fields.get("direction", "in"),
        ip_family=ip_family,
        protocol=fields["protocol"],
        port=fields["port"],
        source=fields["source"],
        position=fields.get("position"),
        comment=fields.get("comment"),
        enabled=True,
        created_at=datetime.now(),
        created_by_id=getattr(actor, "id", None) if actor else None,
        created_by_username=getattr(actor, "username", None) if actor else None,
        ufw_spec=json.dumps(args) if args else None,
    )
    db.session.add(row)
    db.session.commit()
    audit.log_action(
        "firewall.rule_create",
        resource_type="firewall_rule",
        resource_id=row.id,
        details=firewall_manager.rule_to_dict(row),
        actor=actor,
    )
    return row, msg


def _update_and_apply(row: FirewallRule, fields, actor=None):
    old_fam = getattr(row, "ip_family", None) or firewall_manager.infer_ip_family(row.source)
    new_fam = fields.get("ip_family") or firewall_manager.infer_ip_family(fields.get("source"))
    old_state = {
        "action": row.action,
        "direction": getattr(row, "direction", "in") or "in",
        "ip_family": old_fam,
        "protocol": row.protocol,
        "port": row.port,
        "source": row.source,
        "position": getattr(row, "position", None),
        "comment": row.comment,
        "ufw_spec": row.ufw_spec,
    }
    fields = {**fields, "ip_family": new_fam}
    if row.enabled:
        ok, msg, new_args = firewall_manager.replace_rule(old_state, fields)
        if not ok:
            return False, msg
    else:
        try:
            new_args = firewall_manager.build_ufw_args(
                fields["action"], fields["protocol"], fields["port"], fields["source"],
                comment=fields.get("comment"), direction=fields.get("direction", "in"),
                position=fields.get("position"), ip_family=new_fam,
            )
            msg = "Updated (rule remains disabled)."
        except ValueError as exc:
            return False, str(exc)

    row.action = fields["action"]
    row.direction = fields.get("direction", "in")
    row.ip_family = new_fam
    row.protocol = fields["protocol"]
    row.port = fields["port"]
    row.source = fields["source"]
    row.position = fields.get("position")
    row.comment = fields.get("comment")
    row.ufw_spec = json.dumps(new_args) if new_args else None
    db.session.commit()

    audit.log_action(
        "firewall.rule_edit",
        resource_type="firewall_rule",
        resource_id=row.id,
        details={"before": {k: v for k, v in old_state.items() if k != "ufw_spec"}, "after": fields},
        actor=actor,
    )
    return True, msg


def _toggle_rule(row: FirewallRule, actor=None):
    direction = getattr(row, "direction", "in") or "in"
    ip_family = getattr(row, "ip_family", None) or firewall_manager.infer_ip_family(row.source)
    if row.enabled:
        ok, msg = firewall_manager.delete_rule_by_spec(
            row.action, row.protocol, row.port, row.source,
            direction=direction, ufw_spec=row.ufw_spec, ip_family=ip_family,
        )
        row.enabled = False
        db.session.commit()
        audit.log_action(
            "firewall.rule_disable",
            resource_type="firewall_rule",
            resource_id=row.id,
            details={"ufw_ok": ok, "ufw_msg": msg},
            actor=actor,
        )
        return ok, msg or "Rule disabled."
    ok, msg, args = firewall_manager.apply_rule(
        row.action, row.protocol, row.port, row.source,
        comment=row.comment, direction=direction, position=getattr(row, "position", None),
        ip_family=ip_family,
    )
    if not ok:
        return False, msg
    row.enabled = True
    row.ufw_spec = json.dumps(args) if args else None
    db.session.commit()
    audit.log_action(
        "firewall.rule_enable",
        resource_type="firewall_rule",
        resource_id=row.id,
        details={"ufw_ok": ok, "ufw_msg": msg},
        actor=actor,
    )
    return True, msg or "Rule enabled."


def _delete_and_remove(row: FirewallRule, actor=None):
    direction = getattr(row, "direction", "in") or "in"
    ip_family = getattr(row, "ip_family", None) or firewall_manager.infer_ip_family(row.source)
    if row.enabled:
        ok, msg = firewall_manager.delete_rule_by_spec(
            row.action, row.protocol, row.port, row.source,
            direction=direction, ufw_spec=row.ufw_spec, ip_family=ip_family,
        )
    else:
        ok, msg = True, "Rule was disabled (removed from panel DB)."
    rid = row.id
    details = {
        "action": row.action,
        "direction": direction,
        "ip_family": ip_family,
        "protocol": row.protocol,
        "port": row.port,
        "source": row.source,
        "ufw_ok": ok,
        "ufw_msg": msg,
    }
    db.session.delete(row)
    db.session.commit()
    audit.log_action(
        "firewall.rule_delete",
        resource_type="firewall_rule",
        resource_id=rid,
        details=details,
        actor=actor,
    )
    return ok, msg


def _sync_system_rules(actor=None):
    """Import every live UFW IPv4 and IPv6 rule separately into FirewallRule DB table."""
    sys_rules = firewall_manager.list_system_rules()
    existing_keys = {
        _rule_key(
            r.action, getattr(r, "direction", "in"), r.protocol, r.port, r.source,
            getattr(r, "ip_family", None) or firewall_manager.infer_ip_family(r.source),
        )
        for r in FirewallRule.query.all()
    }
    imported = 0
    skipped = 0
    for sr in sys_rules:
        src_norm = sr.get("source_normalized") or firewall_manager.parse_ufw_source(sr.get("source", "any"))
        action = sr.get("action", "allow")
        direction = sr.get("direction", "in")
        protocol = sr.get("protocol", "any")
        port = sr.get("port")
        ip_family = "ipv6" if sr.get("ipv6") else "ipv4"
        key = _rule_key(action, direction, protocol, port, src_norm, ip_family)
        if key in existing_keys:
            skipped += 1
            continue
        raw_comment = (sr.get("comment") or "").strip()
        if raw_comment.startswith(f"{firewall_manager.COMMENT_PREFIX}:"):
            raw_comment = raw_comment.split(":", 1)[1].strip()
        try:
            args = firewall_manager.build_ufw_args(
                action, protocol, port, src_norm,
                comment=raw_comment or None, direction=direction, ip_family=ip_family,
            )
            ufw_spec_json = json.dumps(args)
        except ValueError:
            ufw_spec_json = None
        row = FirewallRule(
            action=action,
            direction=direction,
            ip_family=ip_family,
            protocol=protocol,
            port=port,
            source=src_norm,
            position=None,
            comment=(raw_comment[:120] if raw_comment else None),
            enabled=True,
            created_at=datetime.now(),
            created_by_id=getattr(actor, "id", None) if actor else None,
            created_by_username=(getattr(actor, "username", None) if actor else "system-sync"),
            ufw_spec=ufw_spec_json,
        )
        db.session.add(row)
        existing_keys.add(key)
        imported += 1
    if imported:
        db.session.commit()
    audit.log_action(
        "firewall.sync",
        resource_type="firewall",
        resource_id="ufw",
        details={"imported": imported, "skipped": skipped},
        actor=actor,
    )
    return imported, skipped


def _build_unified_rules(panel_rules, sys_rules):
    """
    Combine FirewallRule DB rows and live UFW rules into a single list while keeping
    EVERY live UFW rule separate with its own # number and exact IPv4/IPv6 family.
    """
    panel_by_key = {}
    for r in panel_rules:
        rdir = getattr(r, "direction", "in") or "in"
        rfam = getattr(r, "ip_family", None) or firewall_manager.infer_ip_family(r.source)
        key = _rule_key(r.action, rdir, r.protocol, r.port, r.source, rfam)
        panel_by_key.setdefault(key, []).append(r)

    matched_panel_ids = set()
    unified = []

    for sr in sorted(sys_rules, key=lambda s: int(s["number"])):
        src_norm = sr.get("source_normalized") or firewall_manager.parse_ufw_source(sr.get("source", "any"))
        action = sr["action"]
        direction = sr["direction"]
        protocol = sr["protocol"]
        port = sr.get("port") or ""
        is_v6 = bool(sr.get("ipv6"))
        fam = "ipv6" if is_v6 else "ipv4"
        key = _rule_key(action, direction, protocol, port, src_norm, fam)

        linked = next((c for c in panel_by_key.get(key, []) if c.id not in matched_panel_ids), None)

        if linked is not None:
            matched_panel_ids.add(linked.id)
            origin = "panel"
            rule_id = linked.id
            enabled = bool(linked.enabled)
            position = getattr(linked, "position", None)
            comment = linked.comment or ""
            created_by = linked.created_by_username or ""
        else:
            origin = "system"
            rule_id = None
            enabled = True
            position = None
            raw_comment = (sr.get("comment") or "").strip()
            if raw_comment.startswith(f"{firewall_manager.COMMENT_PREFIX}:"):
                raw_comment = raw_comment.split(":", 1)[1].strip()
            comment = raw_comment
            created_by = ""

        is_prot = (
            direction == "in"
            and action in {"allow", "limit"}
            and firewall_manager.is_port_spec_protected(port)
        )
        unified.append({
            "origin": origin,
            "id": rule_id,
            "ufw_number": int(sr["number"]),
            "in_ufw": True,
            "ip_family": "IPv6" if is_v6 else "IPv4",
            "ipv6": is_v6,
            "enabled": enabled,
            "action": action,
            "direction": direction,
            "protocol": protocol,
            "port": port,
            "source": src_norm,
            "source_display": sr.get("source") or src_norm,
            "position": position,
            "comment": comment,
            "protected": is_prot,
            "created_by": created_by,
        })

    # Append panel rules not present in live UFW (disabled or drifted)
    for r in panel_rules:
        if r.id in matched_panel_ids:
            continue
        rdir = getattr(r, "direction", "in") or "in"
        rfam = getattr(r, "ip_family", None) or firewall_manager.infer_ip_family(r.source)
        is_v6 = (rfam == "ipv6")
        is_prot = (
            rdir == "in"
            and r.action in {"allow", "limit"}
            and firewall_manager.is_port_spec_protected(r.port)
        )
        unified.append({
            "origin": "panel",
            "id": r.id,
            "ufw_number": None,
            "in_ufw": False,
            "ip_family": "IPv6" if is_v6 else "IPv4",
            "ipv6": is_v6,
            "enabled": bool(r.enabled),
            "action": r.action,
            "direction": rdir,
            "protocol": r.protocol,
            "port": r.port or "",
            "source": r.source,
            "source_display": ("Anywhere (v6)" if is_v6 else "Anywhere") if r.source == "any" else r.source,
            "position": getattr(r, "position", None),
            "comment": r.comment or "",
            "protected": is_prot,
            "created_by": r.created_by_username or "",
        })

    return unified


def register_firewall(app, csrf):
    """Attach web routes, API blueprint, and CLI commands."""

    def _ok_resp(message, status=200, redirect_endpoint="firewall_page", **extra):
        if _wants_json():
            return jsonify({"ok": True, "message": message, **extra}), status
        flash(message, "success")
        return redirect(url_for(redirect_endpoint))

    def _err_resp(message, status=400, redirect_endpoint="firewall_page", **extra):
        if _wants_json():
            return jsonify({"ok": False, "error": message, "message": message, **extra}), status
        flash(message, "error")
        return redirect(url_for(redirect_endpoint))

    # ---------------- Web UI ----------------
    @app.route("/firewall")
    def firewall_page():
        if "user_id" not in session and not getattr(g, "user", None):
            return redirect(url_for("login"))
        status = firewall_manager.get_status()
        rules = FirewallRule.query.order_by(
            FirewallRule.position.is_(None).asc(),
            FirewallRule.position.asc(),
            FirewallRule.id.desc(),
        ).all()
        sys_rules = status.get("rules") or []
        unified_rules = _build_unified_rules(rules, sys_rules)
        untracked_count = sum(1 for r in unified_rules if r["origin"] == "system")
        client_ipv4 = ""
        client_ipv6 = ""
        raw_cip = (request.remote_addr or "").strip()
        if raw_cip:
            try:
                import ipaddress
                cip = ipaddress.ip_address(raw_cip)
                if isinstance(cip, ipaddress.IPv6Address) and cip.ipv4_mapped is not None:
                    cip = cip.ipv4_mapped
                if not cip.is_unspecified:
                    if isinstance(cip, ipaddress.IPv4Address):
                        client_ipv4 = str(cip)
                    else:
                        client_ipv6 = str(cip)
            except ValueError:
                pass
        return render_template(
            "firewall.html",
            status=status,
            rules=rules,
            unified_rules=unified_rules,
            untracked_count=untracked_count,
            rules_json=[firewall_manager.rule_to_dict(r) for r in rules],
            system_rules=sys_rules,
            is_superadmin=_is_superadmin(g.user),
            protected_ports=sorted(firewall_manager.PROTECTED_PORTS),
            client_ipv4=client_ipv4,
            client_ipv6=client_ipv6,
        )

    @app.route("/firewall/install", methods=["POST"])
    def firewall_start_install():
        if "user_id" not in session:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        if not _is_superadmin(g.user):
            return jsonify({"ok": False, "error": "Only superadmin can install system packages."}), 403
        script_path = os.path.join(current_app.root_path, "install_ufw_task.py")
        cmd = [sys.executable, script_path]
        owner_key = f"{getattr(g, 'account_type', 'admin')}:{getattr(g.user, 'id', 0)}"
        task_id, err = task_manager.start_task(cmd, owner_key=owner_key)
        if not task_id:
            return jsonify({"ok": False, "error": err}), 500
        audit.log_action("firewall.install_start", resource_type="firewall", resource_id="ufw", actor=g.user)
        return jsonify({"ok": True, "task_id": task_id}), 200

    @app.route("/firewall/create", methods=["POST"])
    def firewall_create_rule():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        data = _req_data()
        force = _is_truthy(data.get("force_lockout"))
        fields, err = _parse_rule_payload(data)
        if err:
            return _err_resp(err, status=400)
        targets = (
            [{**fields, "ip_family": "ipv4"}, {**fields, "ip_family": "ipv6"}]
            if fields["ip_family"] == "both"
            else [fields]
        )
        dups = [d for t in targets if (d := _find_duplicate_rule(t))]
        if dups and len(dups) == len(targets):
            return _err_resp(f"Duplicate rule already exists (#{dups[0].id}).", status=409, duplicate_id=dups[0].id)
        to_create = [t for t in targets if not _find_duplicate_rule(t)]
        warn = _lockout_warning_for_rule(fields["action"], fields["direction"], fields["port"], operation="create")
        if warn and not force:
            return _err_resp(warn, status=409, needs_lockout_confirm=True)
        created = []
        last_err = ""
        for t in to_create:
            row, msg = _create_and_apply(t, actor=g.user)
            if row:
                created.append(row)
            else:
                last_err = msg
        if not created:
            return _err_resp(f"Firewall rule failed: {last_err}", status=400)
        fams = "/".join(r.ip_family.upper() for r in created)
        return _ok_resp(
            f"Created {len(created)} rule(s) ({fams}): {fields['action']} {fields['direction']} {fields['protocol']} {fields.get('port') or 'any'} ({fields['source']})",
            status=201,
            rule=firewall_manager.rule_to_dict(created[0]),
            rules=[firewall_manager.rule_to_dict(r) for r in created],
        )

    @app.route("/firewall/edit/<int:rule_id>", methods=["POST"])
    def firewall_edit_rule(rule_id):
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        row = FirewallRule.query.get(rule_id)
        if not row:
            return _err_resp("Rule not found.", status=404)
        data = _req_data()
        force = _is_truthy(data.get("force_lockout"))
        fields, err = _parse_rule_payload(data, existing=row)
        if err:
            return _err_resp(err, status=400)
        dup = _find_duplicate_rule(fields, exclude_id=row.id)
        if dup:
            return _err_resp(f"Duplicate rule already exists (#{dup.id}).", status=409, duplicate_id=dup.id)
        warn = _lockout_warning_for_rule(fields["action"], fields["direction"], fields["port"], operation="edit")
        if warn and not force:
            return _err_resp(warn, status=409, needs_lockout_confirm=True)
        # Warn if editing away from a protected allow rule
        old_warn = _lockout_warning_for_rule(row.action, getattr(row, "direction", "in") or "in", row.port, operation="delete")
        if old_warn and fields["action"] in ("deny", "reject") and not force:
            return _err_resp(old_warn, status=409, needs_lockout_confirm=True)
        ok, msg = _update_and_apply(row, fields, actor=g.user)
        if not ok:
            return _err_resp(f"Update failed: {msg}", status=400)
        return _ok_resp(f"Rule #{row.id} updated.", rule=firewall_manager.rule_to_dict(row))

    @app.route("/firewall/toggle/<int:rule_id>", methods=["POST"])
    def firewall_toggle_rule(rule_id):
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        row = FirewallRule.query.get(rule_id)
        if not row:
            return _err_resp("Rule not found.", status=404)
        data = _req_data()
        force = _is_truthy(data.get("force_lockout"))
        op = "disable" if row.enabled else "enable"
        warn = _lockout_warning_for_rule(row.action, getattr(row, "direction", "in") or "in", row.port, operation=op)
        if warn and not force:
            return _err_resp(warn, status=409, needs_lockout_confirm=True)
        ok, msg = _toggle_rule(row, actor=g.user)
        if not ok and not row.enabled:
            return _err_resp(f"Failed to enable rule: {msg}", status=400)
        state_lbl = "enabled" if row.enabled else "disabled"
        return _ok_resp(f"Rule #{row.id} {state_lbl}.", rule=firewall_manager.rule_to_dict(row), ufw_ok=ok)

    @app.route("/firewall/delete/<int:rule_id>", methods=["POST"])
    def firewall_delete_rule(rule_id):
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        row = FirewallRule.query.get(rule_id)
        if not row:
            return _err_resp("Rule not found.", status=404)
        data = _req_data()
        force = _is_truthy(data.get("force_lockout"))
        if row.enabled:
            warn = _lockout_warning_for_rule(row.action, getattr(row, "direction", "in") or "in", row.port, operation="delete")
            if warn and not force:
                return _err_resp(warn, status=409, needs_lockout_confirm=True)
        ok, msg = _delete_and_remove(row, actor=g.user)
        return _ok_resp(f"Rule deleted ({'ufw ok' if ok else msg})", ufw_ok=ok)

    @app.route("/firewall/system-edit/<int:number>", methods=["POST"])
    def firewall_edit_system_rule(number):
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        sys_rules = firewall_manager.list_system_rules()
        match = next((r for r in sys_rules if r["number"] == number), None)
        if not match:
            return _err_resp(f"Live UFW rule #{number} not found.", status=404)
        data = _req_data()
        force = _is_truthy(data.get("force_lockout"))
        src_norm = match.get("source_normalized") or firewall_manager.parse_ufw_source(match.get("source", "any"))
        raw_comment = (match.get("comment") or "").strip()
        if raw_comment.startswith(f"{firewall_manager.COMMENT_PREFIX}:"):
            raw_comment = raw_comment.split(":", 1)[1].strip()
        old_fam = "ipv6" if match.get("ipv6") else "ipv4"
        old_state = {
            "action": match["action"],
            "direction": match["direction"],
            "ip_family": old_fam,
            "protocol": match["protocol"],
            "port": match.get("port"),
            "source": src_norm,
            "position": None,
            "comment": raw_comment or None,
            "ufw_spec": None,
        }
        class _ExistingProxy:
            pass
        proxy = _ExistingProxy()
        for k, v in old_state.items():
            setattr(proxy, k, v)
        fields, err = _parse_rule_payload(data, existing=proxy)
        if err:
            return _err_resp(err, status=400)
        warn = _lockout_warning_for_rule(fields["action"], fields["direction"], fields["port"], operation="edit")
        if warn and not force:
            return _err_resp(warn, status=409, needs_lockout_confirm=True)
        old_warn = _lockout_warning_for_rule(old_state["action"], old_state["direction"], old_state["port"], operation="delete")
        if old_warn and fields["action"] in ("deny", "reject") and not force:
            return _err_resp(old_warn, status=409, needs_lockout_confirm=True)

        ok, msg, new_args = firewall_manager.replace_rule_by_number(number, old_state, fields)
        if not ok:
            return _err_resp(f"Update failed: {msg}", status=400)

        old_key = _rule_key(old_state["action"], old_state["direction"], old_state["protocol"], old_state["port"], old_state["source"], old_fam)
        db_row = next(
            (r for r in FirewallRule.query.all() if _rule_key(r.action, getattr(r, "direction", "in"), r.protocol, r.port, r.source, getattr(r, "ip_family", None)) == old_key),
            None,
        )
        if db_row:
            db_row.action = fields["action"]
            db_row.direction = fields["direction"]
            db_row.ip_family = fields["ip_family"]
            db_row.protocol = fields["protocol"]
            db_row.port = fields["port"]
            db_row.source = fields["source"]
            db_row.position = fields["position"]
            db_row.comment = fields["comment"]
            db_row.enabled = True
            db_row.ufw_spec = json.dumps(new_args) if new_args else None
        else:
            db_row = FirewallRule(
                action=fields["action"],
                direction=fields["direction"],
                ip_family=fields["ip_family"],
                protocol=fields["protocol"],
                port=fields["port"],
                source=fields["source"],
                position=fields["position"],
                comment=fields["comment"],
                enabled=True,
                created_at=datetime.now(),
                created_by_id=getattr(g.user, "id", None),
                created_by_username=getattr(g.user, "username", None),
                ufw_spec=json.dumps(new_args) if new_args else None,
            )
            db.session.add(db_row)
        db.session.commit()
        audit.log_action(
            "firewall.system_rule_edit",
            resource_type="ufw_rule",
            resource_id=number,
            details={"before": {k: v for k, v in old_state.items() if k != "ufw_spec"}, "after": fields, "rule_id": db_row.id},
            actor=g.user,
        )
        return _ok_resp(f"Live UFW rule #{number} updated.", rule=firewall_manager.rule_to_dict(db_row))

    @app.route("/firewall/system-delete/<int:number>", methods=["POST"])
    def firewall_delete_system_rule(number):
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        data = _req_data()
        force = _is_truthy(data.get("force_lockout"))
        sys_rules = firewall_manager.list_system_rules()
        match = next((r for r in sys_rules if r["number"] == number), None)
        if not match:
            return _err_resp(f"Live UFW rule #{number} not found.", status=404)
        warn = _lockout_warning_for_rule(match["action"], match["direction"], match.get("port"), operation="delete")
        if warn and not force:
            return _err_resp(warn, status=409, needs_lockout_confirm=True)
        ok, msg = firewall_manager.delete_rule_by_number(number)
        audit.log_action(
            "firewall.system_rule_delete",
            resource_type="ufw_rule",
            resource_id=number,
            details={"rule": match, "ok": ok, "msg": msg},
            actor=g.user,
        )
        if not ok:
            return _err_resp(f"Failed to delete live rule #{number}: {msg}", status=400)
        return _ok_resp(f"Live UFW rule #{number} deleted.")

    @app.route("/firewall/sync", methods=["POST"])
    def firewall_sync_rules():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        imported, skipped = _sync_system_rules(actor=g.user)
        return _ok_resp(f"Sync complete: {imported} imported, {skipped} already tracked.", imported=imported, skipped=skipped)

    @app.route("/firewall/defaults", methods=["POST"])
    def firewall_set_defaults():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        data = _req_data()
        incoming = (data.get("incoming") or "deny").strip().lower()
        outgoing = (data.get("outgoing") or "allow").strip().lower()
        if not is_valid_fw_policy(incoming) or not is_valid_fw_policy(outgoing):
            return _err_resp("Invalid default policy (allow/deny/reject).", status=400)
        ok, msg = firewall_manager.set_default_policies(incoming, outgoing)
        audit.log_action("firewall.defaults", details={"incoming": incoming, "outgoing": outgoing, "ok": ok, "msg": msg}, actor=g.user)
        if not ok:
            return _err_resp(msg, status=400)
        return _ok_resp(msg, incoming=incoming, outgoing=outgoing)

    @app.route("/firewall/logging", methods=["POST"])
    def firewall_set_logging():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        data = _req_data()
        level = (data.get("level") or "").strip().lower()
        if not is_valid_fw_logging(level):
            return _err_resp("Invalid logging level (off/low/medium/high/full).", status=400)
        ok, msg = firewall_manager.set_logging(level)
        audit.log_action("firewall.logging", details={"level": level, "ok": ok, "msg": msg}, actor=g.user)
        if not ok:
            return _err_resp(msg, status=400)
        return _ok_resp(msg, level=level)

    @app.route("/firewall/enable", methods=["POST"])
    def firewall_enable():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        ok, msg = firewall_manager.enable_firewall()
        audit.log_action("firewall.enable", details={"ok": ok, "msg": msg}, actor=g.user)
        return _ok_resp(msg) if ok else _err_resp(msg, status=400)

    @app.route("/firewall/disable", methods=["POST"])
    def firewall_disable():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        if not _is_superadmin(g.user):
            return _err_resp("Only superadmin can disable the firewall.", status=403)
        ok, msg = firewall_manager.disable_firewall()
        audit.log_action("firewall.disable", details={"ok": ok, "msg": msg}, actor=g.user)
        return _ok_resp(msg) if ok else _err_resp(msg, status=400)

    @app.route("/firewall/bootstrap", methods=["POST"])
    def firewall_bootstrap():
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        ok, msg = firewall_manager.bootstrap_base_rules()
        imported = 0
        if ok:
            imported, _ = _sync_system_rules(actor=g.user)
        audit.log_action("firewall.bootstrap", details={"ok": ok, "msg": msg, "imported": imported}, actor=g.user)
        if not ok:
            return _err_resp(msg, status=400)
        return _ok_resp(f"{msg} (synced {imported} new rule(s) to panel DB)", imported=imported)

    # ---------------- API tokens (superadmin) ----------------
    @app.route("/api-tokens", methods=["GET", "POST"])
    def api_tokens_page():
        if "user_id" not in session:
            return redirect(url_for("login"))
        new_token = None
        if request.method == "POST":
            name = (request.form.get("name") or "api").strip()[:80]
            raw, prefix, th = api_auth.generate_token()
            row = ApiToken(
                admin_id=g.user.id,
                name=name or "api",
                token_prefix=prefix,
                token_hash=th,
                created_at=datetime.now(),
                is_active=True,
            )
            db.session.add(row)
            db.session.commit()
            new_token = raw
            audit.log_action(
                "api_token.create",
                resource_type="api_token",
                resource_id=row.id,
                details={"name": name, "prefix": prefix},
                actor=g.user,
            )
            msg = "API token created. Copy it now — it will not be shown again."
            if _wants_json():
                return jsonify({
                    "ok": True,
                    "message": msg,
                    "token": new_token,
                    "id": row.id,
                    "name": row.name,
                    "prefix": row.token_prefix,
                    "created_at": str(row.created_at),
                    "delete_url": url_for("delete_api_token", token_id=row.id),
                }), 201
            flash(msg, "success")
        tokens = ApiToken.query.filter_by(admin_id=g.user.id).order_by(ApiToken.id.desc()).all()
        if user_has_permission(g.user, "admins.write"):
            tokens = ApiToken.query.order_by(ApiToken.id.desc()).all()
        return render_template("api_tokens.html", tokens=tokens, new_token=new_token)

    @app.route("/api-tokens/delete/<int:token_id>", methods=["POST"])
    def delete_api_token(token_id):
        if "user_id" not in session:
            return _err_resp("Unauthorized", status=401, redirect_endpoint="login")
        row = ApiToken.query.get(token_id)
        if not row:
            return _err_resp("Token not found", status=404, redirect_endpoint="api_tokens_page")
        if row.admin_id != g.user.id and not user_has_permission(g.user, "admins.write"):
            return _err_resp("Forbidden", status=403, redirect_endpoint="api_tokens_page")
        db.session.delete(row)
        db.session.commit()
        audit.log_action("api_token.delete", resource_type="api_token", resource_id=token_id, actor=g.user)
        return _ok_resp("Token revoked", redirect_endpoint="api_tokens_page")

    # ---------------- REST API ----------------
    api = Blueprint("api_firewall", __name__, url_prefix="/api/v1/firewall")

    def _api_require(perm):
        user = getattr(g, "user", None)
        if not user:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not getattr(g, "auth_via_api", False):
            token = (
                request.headers.get("X-CSRFToken")
                or request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
            )
            try:
                validate_csrf(token)
            except Exception as exc:
                return jsonify({
                    "ok": False,
                    "error": f"CSRF validation failed: {exc}",
                    "csrf_error": True,
                }), 400
        if not user_has_permission(user, perm):
            return jsonify({"ok": False, "error": "Forbidden"}), 403
        return None

    @api.get("/status")
    def api_firewall_status():
        denied = _api_require("firewall.read")
        if denied:
            return denied
        return jsonify(firewall_manager.get_status())

    @api.get("/rules")
    def api_firewall_list():
        denied = _api_require("firewall.read")
        if denied:
            return denied
        rows = FirewallRule.query.order_by(
            FirewallRule.position.is_(None).asc(),
            FirewallRule.position.asc(),
            FirewallRule.id.desc(),
        ).all()
        sys_rules = firewall_manager.list_system_rules()
        return jsonify({
            "rules": [firewall_manager.rule_to_dict(r) for r in rows],
            "system_rules": sys_rules,
            "unified_rules": _build_unified_rules(rows, sys_rules),
        })

    @api.get("/rules/<int:rule_id>")
    def api_firewall_get(rule_id):
        denied = _api_require("firewall.read")
        if denied:
            return denied
        row = FirewallRule.query.get(rule_id)
        if not row:
            return jsonify({"ok": False, "error": "Not found"}), 404
        return jsonify({"ok": True, "rule": firewall_manager.rule_to_dict(row)})

    @api.post("/rules")
    def api_firewall_create():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        data = request.get_json(silent=True) or {}
        force = _is_truthy(data.get("force_lockout"))
        fields, err = _parse_rule_payload(data)
        if err:
            return jsonify({"ok": False, "error": err}), 400
        targets = (
            [{**fields, "ip_family": "ipv4"}, {**fields, "ip_family": "ipv6"}]
            if fields["ip_family"] == "both"
            else [fields]
        )
        dups = [d for t in targets if (d := _find_duplicate_rule(t))]
        if dups and len(dups) == len(targets):
            return jsonify({"ok": False, "error": f"Duplicate rule already exists (#{dups[0].id}).", "duplicate_id": dups[0].id}), 409
        to_create = [t for t in targets if not _find_duplicate_rule(t)]
        warn = _lockout_warning_for_rule(fields["action"], fields["direction"], fields["port"], operation="create")
        if warn and not force:
            return jsonify({"ok": False, "error": warn, "needs_lockout_confirm": True}), 409
        created = []
        last_err = ""
        for t in to_create:
            row, msg = _create_and_apply(t, actor=g.user)
            if row:
                created.append(row)
            else:
                last_err = msg
        if not created:
            return jsonify({"ok": False, "error": last_err}), 400
        return jsonify({
            "ok": True,
            "message": msg,
            "rule": firewall_manager.rule_to_dict(created[0]),
            "rules": [firewall_manager.rule_to_dict(r) for r in created],
        }), 201

    @api.route("/rules/<int:rule_id>", methods=["PUT", "PATCH"])
    def api_firewall_update(rule_id):
        denied = _api_require("firewall.write")
        if denied:
            return denied
        row = FirewallRule.query.get(rule_id)
        if not row:
            return jsonify({"ok": False, "error": "Not found"}), 404
        data = request.get_json(silent=True) or {}
        force = _is_truthy(data.get("force_lockout"))
        if request.method == "PATCH":
            fields, err = _parse_rule_payload(data, existing=row)
        else:
            put_data = {**data, "ip_family": data.get("ip_family") or getattr(row, "ip_family", None) or firewall_manager.infer_ip_family(row.source)}
            fields, err = _parse_rule_payload(put_data, existing=row)
        if err:
            return jsonify({"ok": False, "error": err}), 400
        dup = _find_duplicate_rule(fields, exclude_id=row.id)
        if dup:
            return jsonify({"ok": False, "error": f"Duplicate rule already exists (#{dup.id}).", "duplicate_id": dup.id}), 409
        warn = _lockout_warning_for_rule(fields["action"], fields["direction"], fields["port"], operation="edit")
        if warn and not force:
            return jsonify({"ok": False, "error": warn, "needs_lockout_confirm": True}), 409
        old_warn = _lockout_warning_for_rule(row.action, getattr(row, "direction", "in") or "in", row.port, operation="delete")
        if old_warn and fields["action"] in ("deny", "reject") and not force:
            return jsonify({"ok": False, "error": old_warn, "needs_lockout_confirm": True}), 409
        ok, msg = _update_and_apply(row, fields, actor=g.user)
        if not ok:
            return jsonify({"ok": False, "error": msg}), 400
        return jsonify({"ok": True, "message": msg, "rule": firewall_manager.rule_to_dict(row)})

    @api.post("/rules/<int:rule_id>/toggle")
    def api_firewall_toggle(rule_id):
        denied = _api_require("firewall.write")
        if denied:
            return denied
        row = FirewallRule.query.get(rule_id)
        if not row:
            return jsonify({"ok": False, "error": "Not found"}), 404
        data = request.get_json(silent=True) or {}
        force = _is_truthy(data.get("force_lockout"))
        op = "disable" if row.enabled else "enable"
        warn = _lockout_warning_for_rule(row.action, getattr(row, "direction", "in") or "in", row.port, operation=op)
        if warn and not force:
            return jsonify({"ok": False, "error": warn, "needs_lockout_confirm": True}), 409
        ok, msg = _toggle_rule(row, actor=g.user)
        if not ok and not row.enabled:
            return jsonify({"ok": False, "error": msg}), 400
        return jsonify({"ok": True, "ufw_ok": ok, "message": msg, "rule": firewall_manager.rule_to_dict(row)})

    @api.delete("/rules/<int:rule_id>")
    def api_firewall_delete(rule_id):
        denied = _api_require("firewall.write")
        if denied:
            return denied
        row = FirewallRule.query.get(rule_id)
        if not row:
            return jsonify({"ok": False, "error": "Not found"}), 404
        data = request.get_json(silent=True) or {}
        force = _is_truthy(data.get("force_lockout") or request.args.get("force_lockout"))
        if row.enabled:
            warn = _lockout_warning_for_rule(row.action, getattr(row, "direction", "in") or "in", row.port, operation="delete")
            if warn and not force:
                return jsonify({"ok": False, "error": warn, "needs_lockout_confirm": True}), 409
        ok, msg = _delete_and_remove(row, actor=g.user)
        return jsonify({"ok": True, "ufw_ok": ok, "message": msg})

    @api.route("/system-rules/<int:number>", methods=["PUT", "PATCH"])
    def api_firewall_edit_system(number):
        denied = _api_require("firewall.write")
        if denied:
            return denied
        sys_rules = firewall_manager.list_system_rules()
        match = next((r for r in sys_rules if r["number"] == number), None)
        if not match:
            return jsonify({"ok": False, "error": f"Live UFW rule #{number} not found"}), 404
        data = request.get_json(silent=True) or {}
        force = _is_truthy(data.get("force_lockout"))
        src_norm = match.get("source_normalized") or firewall_manager.parse_ufw_source(match.get("source", "any"))
        raw_comment = (match.get("comment") or "").strip()
        if raw_comment.startswith(f"{firewall_manager.COMMENT_PREFIX}:"):
            raw_comment = raw_comment.split(":", 1)[1].strip()
        old_fam = "ipv6" if match.get("ipv6") else "ipv4"
        old_state = {
            "action": match["action"],
            "direction": match["direction"],
            "ip_family": old_fam,
            "protocol": match["protocol"],
            "port": match.get("port"),
            "source": src_norm,
            "position": None,
            "comment": raw_comment or None,
            "ufw_spec": None,
        }
        class _ExistingProxy:
            pass
        proxy = _ExistingProxy()
        for k, v in old_state.items():
            setattr(proxy, k, v)
        fields, err = _parse_rule_payload(
            {**data, "ip_family": data.get("ip_family") or old_fam} if request.method == "PUT" else data,
            existing=proxy,
        )
        if err:
            return jsonify({"ok": False, "error": err}), 400
        warn = _lockout_warning_for_rule(fields["action"], fields["direction"], fields["port"], operation="edit")
        if warn and not force:
            return jsonify({"ok": False, "error": warn, "needs_lockout_confirm": True}), 409
        old_warn = _lockout_warning_for_rule(old_state["action"], old_state["direction"], old_state["port"], operation="delete")
        if old_warn and fields["action"] in ("deny", "reject") and not force:
            return jsonify({"ok": False, "error": old_warn, "needs_lockout_confirm": True}), 409
        ok, msg, new_args = firewall_manager.replace_rule_by_number(number, old_state, fields)
        if not ok:
            return jsonify({"ok": False, "error": msg}), 400
        old_key = _rule_key(old_state["action"], old_state["direction"], old_state["protocol"], old_state["port"], old_state["source"], old_fam)
        db_row = next(
            (r for r in FirewallRule.query.all() if _rule_key(r.action, getattr(r, "direction", "in"), r.protocol, r.port, r.source, getattr(r, "ip_family", None)) == old_key),
            None,
        )
        if db_row:
            db_row.action = fields["action"]
            db_row.direction = fields["direction"]
            db_row.ip_family = fields["ip_family"]
            db_row.protocol = fields["protocol"]
            db_row.port = fields["port"]
            db_row.source = fields["source"]
            db_row.position = fields["position"]
            db_row.comment = fields["comment"]
            db_row.enabled = True
            db_row.ufw_spec = json.dumps(new_args) if new_args else None
        else:
            db_row = FirewallRule(
                action=fields["action"],
                direction=fields["direction"],
                ip_family=fields["ip_family"],
                protocol=fields["protocol"],
                port=fields["port"],
                source=fields["source"],
                position=fields["position"],
                comment=fields["comment"],
                enabled=True,
                created_at=datetime.now(),
                created_by_id=getattr(g.user, "id", None),
                created_by_username=getattr(g.user, "username", None),
                ufw_spec=json.dumps(new_args) if new_args else None,
            )
            db.session.add(db_row)
        db.session.commit()
        audit.log_action(
            "firewall.system_rule_edit",
            resource_type="ufw_rule",
            resource_id=number,
            details={"before": {k: v for k, v in old_state.items() if k != "ufw_spec"}, "after": fields, "rule_id": db_row.id, "via": "api"},
            actor=g.user,
        )
        return jsonify({"ok": True, "message": msg, "rule": firewall_manager.rule_to_dict(db_row)})

    @api.delete("/system-rules/<int:number>")
    def api_firewall_delete_system(number):
        denied = _api_require("firewall.write")
        if denied:
            return denied
        data = request.get_json(silent=True) or {}
        force = _is_truthy(data.get("force_lockout") or request.args.get("force_lockout"))
        sys_rules = firewall_manager.list_system_rules()
        match = next((r for r in sys_rules if r["number"] == number), None)
        if not match:
            return jsonify({"ok": False, "error": f"Live UFW rule #{number} not found"}), 404
        warn = _lockout_warning_for_rule(match["action"], match["direction"], match.get("port"), operation="delete")
        if warn and not force:
            return jsonify({"ok": False, "error": warn, "needs_lockout_confirm": True}), 409
        ok, msg = firewall_manager.delete_rule_by_number(number)
        audit.log_action(
            "firewall.system_rule_delete",
            resource_type="ufw_rule",
            resource_id=number,
            details={"rule": match, "ok": ok, "msg": msg, "via": "api"},
            actor=g.user,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

    @api.post("/sync")
    def api_firewall_sync():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        imported, skipped = _sync_system_rules(actor=g.user)
        return jsonify({"ok": True, "imported": imported, "skipped": skipped})

    @api.post("/defaults")
    def api_firewall_defaults():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        data = request.get_json(silent=True) or {}
        incoming = (data.get("incoming") or "deny").strip().lower()
        outgoing = (data.get("outgoing") or "allow").strip().lower()
        ok, msg = firewall_manager.set_default_policies(incoming, outgoing)
        audit.log_action("firewall.defaults", details={"incoming": incoming, "outgoing": outgoing, "ok": ok, "via": "api"}, actor=g.user)
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

    @api.post("/logging")
    def api_firewall_logging():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        data = request.get_json(silent=True) or {}
        level = (data.get("level") or "").strip().lower()
        ok, msg = firewall_manager.set_logging(level)
        audit.log_action("firewall.logging", details={"level": level, "ok": ok, "via": "api"}, actor=g.user)
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

    @api.post("/enable")
    def api_firewall_enable():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        ok, msg = firewall_manager.enable_firewall()
        audit.log_action("firewall.enable", details={"ok": ok, "msg": msg, "via": "api"}, actor=g.user)
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 500)

    @api.post("/disable")
    def api_firewall_disable():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        if not _is_superadmin(g.user):
            return jsonify({"ok": False, "error": "Only superadmin can disable the firewall."}), 403
        ok, msg = firewall_manager.disable_firewall()
        audit.log_action("firewall.disable", details={"ok": ok, "msg": msg, "via": "api"}, actor=g.user)
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 500)

    @api.post("/bootstrap")
    def api_firewall_bootstrap():
        denied = _api_require("firewall.write")
        if denied:
            return denied
        ok, msg = firewall_manager.bootstrap_base_rules()
        imported = 0
        if ok:
            imported, _ = _sync_system_rules(actor=g.user)
        audit.log_action("firewall.bootstrap", details={"ok": ok, "msg": msg, "imported": imported, "via": "api"}, actor=g.user)
        return jsonify({"ok": ok, "message": msg, "imported": imported}), (200 if ok else 500)

    csrf.exempt(api)
    app.register_blueprint(api)

    # ---------------- CLI ----------------
    @app.cli.group("firewall")
    def firewall_cli():
        """Manage UFW firewall rules."""
        pass

    @firewall_cli.command("status")
    def cli_status():
        st = firewall_manager.get_status()
        click.echo(f"Installed: {st['installed']}")
        click.echo(f"Active:    {st['active']}")
        click.echo(f"Default:   in={st.get('default_incoming')} out={st.get('default_outgoing')}")
        click.echo(f"Logging:   {st.get('logging')}")
        click.echo("--- system rules ---")
        for r in st.get("rules") or []:
            click.echo(f"  [{r['number']}] {r['action']} {r.get('direction', 'in')} {r.get('port') or 'any'}/{r.get('protocol')} from {r.get('source')}")

    @firewall_cli.command("list")
    def cli_list():
        rows = FirewallRule.query.order_by(FirewallRule.id.asc()).all()
        if not rows:
            click.echo("(no panel-managed rules)")
            return
        for r in rows:
            state = "ON " if r.enabled else "OFF"
            click.echo(
                f"#{r.id} [{state}] {r.action:6} {getattr(r, 'direction', 'in'):3} "
                f"{str(r.port or 'any'):12} {r.protocol:4} {r.source}  {r.comment or ''}"
            )

    @firewall_cli.command("allow")
    @click.option("--port", default=None, help="Port or range (80 or 8000:8100)")
    @click.option("--proto", "protocol", default="tcp", type=click.Choice(["tcp", "udp", "any"]))
    @click.option("--dir", "direction", default="in", type=click.Choice(["in", "out"]))
    @click.option("--from", "source", default="any", help="IPv4/IPv6/CIDR or any")
    @click.option("--pos", "position", default=None, type=int)
    @click.option("--comment", default=None)
    def cli_allow(port, protocol, direction, source, position, comment):
        fields, err = _parse_rule_payload({
            "action": "allow", "direction": direction, "protocol": protocol,
            "port": port or "", "source": source, "position": position, "comment": comment,
        })
        if err:
            raise click.ClickException(err)
        row, msg = _create_and_apply(fields, actor=None)
        if not row:
            raise click.ClickException(msg)
        click.echo(f"OK rule #{row.id}: {msg}")

    @firewall_cli.command("deny")
    @click.option("--port", default=None)
    @click.option("--proto", "protocol", default="tcp", type=click.Choice(["tcp", "udp", "any"]))
    @click.option("--dir", "direction", default="in", type=click.Choice(["in", "out"]))
    @click.option("--from", "source", default="any")
    @click.option("--pos", "position", default=None, type=int)
    @click.option("--comment", default=None)
    def cli_deny(port, protocol, direction, source, position, comment):
        fields, err = _parse_rule_payload({
            "action": "deny", "direction": direction, "protocol": protocol,
            "port": port or "", "source": source, "position": position, "comment": comment,
        })
        if err:
            raise click.ClickException(err)
        row, msg = _create_and_apply(fields, actor=None)
        if not row:
            raise click.ClickException(msg)
        click.echo(f"OK rule #{row.id}: {msg}")

    @firewall_cli.command("limit")
    @click.option("--port", default=None)
    @click.option("--proto", "protocol", default="tcp", type=click.Choice(["tcp", "udp", "any"]))
    @click.option("--from", "source", default="any")
    @click.option("--pos", "position", default=None, type=int)
    @click.option("--comment", default=None)
    def cli_limit(port, protocol, source, position, comment):
        fields, err = _parse_rule_payload({
            "action": "limit", "direction": "in", "protocol": protocol,
            "port": port or "", "source": source, "position": position, "comment": comment,
        })
        if err:
            raise click.ClickException(err)
        row, msg = _create_and_apply(fields, actor=None)
        if not row:
            raise click.ClickException(msg)
        click.echo(f"OK rule #{row.id}: {msg}")

    @firewall_cli.command("edit")
    @click.argument("rule_id", type=int)
    @click.option("--action", default=None, type=click.Choice(["allow", "deny", "reject", "limit"]))
    @click.option("--dir", "direction", default=None, type=click.Choice(["in", "out"]))
    @click.option("--proto", "protocol", default=None, type=click.Choice(["tcp", "udp", "any"]))
    @click.option("--port", default=None)
    @click.option("--from", "source", default=None)
    @click.option("--pos", "position", default=None, type=int)
    @click.option("--comment", default=None)
    def cli_edit(rule_id, action, direction, protocol, port, source, position, comment):
        row = FirewallRule.query.get(rule_id)
        if not row:
            raise click.ClickException("Rule not found")
        patch = {}
        for k, v in (
            ("action", action), ("direction", direction), ("protocol", protocol),
            ("port", port), ("source", source), ("position", position), ("comment", comment),
        ):
            if v is not None:
                patch[k] = v
        fields, err = _parse_rule_payload(patch, existing=row)
        if err:
            raise click.ClickException(err)
        ok, msg = _update_and_apply(row, fields, actor=None)
        if not ok:
            raise click.ClickException(msg)
        click.echo(f"Updated rule #{rule_id}: {msg}")

    @firewall_cli.command("toggle")
    @click.argument("rule_id", type=int)
    def cli_toggle(rule_id):
        row = FirewallRule.query.get(rule_id)
        if not row:
            raise click.ClickException("Rule not found")
        ok, msg = _toggle_rule(row, actor=None)
        click.echo(f"Toggled rule #{rule_id} -> enabled={row.enabled} ({msg}, ufw_ok={ok})")

    @firewall_cli.command("delete")
    @click.argument("rule_id", type=int)
    def cli_delete(rule_id):
        row = FirewallRule.query.get(rule_id)
        if not row:
            raise click.ClickException("Rule not found")
        ok, msg = _delete_and_remove(row, actor=None)
        click.echo(f"Deleted #{rule_id}: {msg} (ufw_ok={ok})")

    @firewall_cli.command("sync")
    def cli_sync():
        imported, skipped = _sync_system_rules(actor=None)
        click.echo(f"Synced: {imported} imported, {skipped} skipped")

    @firewall_cli.command("defaults")
    @click.option("--incoming", default="deny", type=click.Choice(["allow", "deny", "reject"]))
    @click.option("--outgoing", default="allow", type=click.Choice(["allow", "deny", "reject"]))
    def cli_defaults(incoming, outgoing):
        ok, msg = firewall_manager.set_default_policies(incoming, outgoing)
        if not ok:
            raise click.ClickException(msg)
        click.echo(msg)

    @firewall_cli.command("logging")
    @click.argument("level", type=click.Choice(["off", "low", "medium", "high", "full"]))
    def cli_logging(level):
        ok, msg = firewall_manager.set_logging(level)
        if not ok:
            raise click.ClickException(msg)
        click.echo(msg)

    @firewall_cli.command("enable")
    def cli_enable():
        ok, msg = firewall_manager.enable_firewall()
        if not ok:
            raise click.ClickException(msg)
        click.echo(msg)

    @firewall_cli.command("disable")
    def cli_disable():
        ok, msg = firewall_manager.disable_firewall()
        if not ok:
            raise click.ClickException(msg)
        click.echo(msg)

    @firewall_cli.command("bootstrap")
    def cli_bootstrap():
        ok, msg = firewall_manager.bootstrap_base_rules()
        if ok:
            _sync_system_rules(actor=None)
        click.echo(msg)
        if not ok:
            raise click.ClickException("bootstrap failed")
