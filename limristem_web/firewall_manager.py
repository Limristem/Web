"""
UFW-based firewall management for Limristem Web.

Supports IPv4 and IPv6 sources/targets (host or CIDR), TCP/UDP/any,
single ports and ranges, actions (allow/deny/reject/limit), direction (in/out),
optional rule position (insert N), logging levels, default policies, and
optional apt-based UFW installation.
All subprocess calls use argv lists (no shell).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

try:
    from .validation import (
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
    from validation import (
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

COMMENT_PREFIX = "limristem"
PROTECTED_PORTS = frozenset({22, 4316, 8016})


def _ufw_bin() -> str:
    return shutil.which("ufw") or "/usr/sbin/ufw"


def is_ufw_installed() -> bool:
    ufw_path = _ufw_bin()
    return os.path.isfile(ufw_path) and os.access(ufw_path, os.X_OK)


def _run(args, timeout=30):
    cmd = [_ufw_bin()] + list(args)
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"},
        )
        out = (res.stdout or "").strip()
        err = (res.stderr or "").strip()
        return res.returncode == 0, out, err, res.returncode
    except FileNotFoundError:
        return False, "", "ufw binary not found", 127
    except subprocess.TimeoutExpired:
        return False, "", "ufw command timed out", 124
    except Exception as exc:
        return False, "", str(exc), 1


def is_port_spec_protected(port) -> bool:
    """Return True if port spec is empty (any) or covers SSH / panel ports."""
    if port is None or str(port).strip() == "":
        return True
    p = str(port).strip()
    if ":" in p:
        try:
            a, b = (int(x) for x in p.split(":", 1))
            return any(a <= pp <= b for pp in PROTECTED_PORTS)
        except ValueError:
            return False
    try:
        return int(p) in PROTECTED_PORTS
    except ValueError:
        return False


def parse_ufw_source(raw_source: str) -> str:
    """Normalize a source/target string parsed from `ufw status numbered`."""
    cleaned = re.sub(r"\s*\(v6\)\s*$", "", (raw_source or "").strip(), flags=re.IGNORECASE)
    if not cleaned or cleaned.lower() in {"anywhere", "any"}:
        return "any"
    norm = normalize_ip_or_cidr(cleaned)
    return norm or cleaned


def ensure_ipv6_enabled():
    """Make sure /etc/default/ufw has IPV6=yes."""
    path = "/etc/default/ufw"
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as handle:
            content = handle.read()
        new = re.sub(r"(?m)^IPV6=.*$", "IPV6=yes", content)
        if "IPV6=" not in new:
            new += "\nIPV6=yes\n"
        if new != content:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(new)
    except OSError:
        pass


def install_ufw_system():
    """Install the ufw package non-interactively via apt-get (without enabling yet)."""
    if is_ufw_installed():
        ensure_ipv6_enabled()
        return True, "UFW is already installed."
    apt_bin = shutil.which("apt-get") or "/usr/bin/apt-get"
    if not os.path.isfile(apt_bin):
        return False, "apt-get is not available on this system."
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    try:
        upd = subprocess.run([apt_bin, "update"], capture_output=True, text=True, timeout=180, env=env)
        if upd.returncode != 0:
            return False, (upd.stderr or upd.stdout or "apt-get update failed").strip()
        inst = subprocess.run([apt_bin, "install", "-y", "ufw"], capture_output=True, text=True, timeout=240, env=env)
        if inst.returncode != 0:
            return False, (inst.stderr or inst.stdout or "apt-get install ufw failed").strip()
    except subprocess.TimeoutExpired:
        return False, "UFW installation timed out."
    except Exception as exc:
        return False, str(exc)
    ensure_ipv6_enabled()
    if not is_ufw_installed():
        return False, "UFW package installed, but ufw binary was not found."
    return True, "UFW installed successfully."


def get_status():
    """Return structured UFW status."""
    if not is_ufw_installed():
        return {
            "installed": False,
            "active": False,
            "logging": None,
            "default_incoming": None,
            "default_outgoing": None,
            "protected_ports": sorted(PROTECTED_PORTS),
            "raw": "ufw not installed",
            "rules": [],
        }

    ok, out, err, _ = _run(["status", "verbose"])
    raw = out or err
    active = "Status: active" in raw
    logging_level = None
    default_in = None
    default_out = None
    for line in raw.splitlines():
        if line.startswith("Logging:"):
            raw_log = line.split(":", 1)[1].strip()
            logging_level = raw_log.split("(")[0].strip().lower() if raw_log else None
        elif line.startswith("Default:"):
            m_in = re.search(r"(\w+)\s*\(incoming\)", line)
            m_out = re.search(r"(\w+)\s*\(outgoing\)", line)
            if m_in:
                default_in = m_in.group(1)
            if m_out:
                default_out = m_out.group(1)

    rules = list_system_rules()
    return {
        "installed": True,
        "active": active,
        "logging": logging_level,
        "default_incoming": default_in,
        "default_outgoing": default_out,
        "protected_ports": sorted(PROTECTED_PORTS),
        "raw": raw,
        "rules": rules,
    }


def list_system_rules():
    """Parse `ufw status numbered` into a list of rule dicts."""
    if not is_ufw_installed():
        return []
    ok, out, err, _ = _run(["status", "numbered"])
    text = out or err or ""
    rules = []
    pattern = re.compile(
        r"^\s*\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT)\s+(.+?)\s*$"
    )
    for line in text.splitlines():
        m = pattern.match(line)
        if not m:
            continue
        num, to_spec, action, direction, from_spec = m.groups()
        comment = ""
        if "#" in from_spec:
            from_spec, comment = from_spec.split("#", 1)
            from_spec = from_spec.strip()
            comment = comment.strip()
        port = None
        protocol = "any"
        ipv6 = "(v6)" in to_spec or "(v6)" in from_spec
        to_clean = to_spec.replace("(v6)", "").strip()
        if "/" in to_clean:
            port_part, proto_part = to_clean.rsplit("/", 1)
            protocol = proto_part.strip().lower()
            if port_part.strip().lower() not in {"anywhere", "any"}:
                port = port_part.strip()
        elif to_clean.lower() not in {"anywhere", "any"}:
            port = to_clean

        action_l = action.lower()
        dir_l = direction.lower()
        src_clean = from_spec.strip()
        rules.append({
            "number": int(num),
            "action": action_l,
            "direction": dir_l,
            "port": port,
            "protocol": protocol if protocol in {"tcp", "udp", "any"} else "any",
            "source": src_clean,
            "source_normalized": parse_ufw_source(src_clean),
            "to": to_spec.strip(),
            "comment": comment,
            "ipv6": ipv6,
            "protected": (dir_l == "in" and action_l in {"allow", "limit"} and is_port_spec_protected(port)),
            "raw": line.strip(),
        })
    return rules


def strip_ufw_modifiers(args):
    """Remove leading `insert N` and `comment X` so delete/equality match reliably."""
    cleaned = list(args or [])
    if len(cleaned) >= 2 and cleaned[0] == "insert":
        cleaned = cleaned[2:]
    out = []
    skip_next = False
    for a in cleaned:
        if skip_next:
            skip_next = False
            continue
        if a == "comment":
            skip_next = True
            continue
        out.append(a)
    return out


def infer_ip_family(source: str, fallback: str = "ipv4") -> str:
    s = (source or "").strip().lower()
    if not s or s in {"any", "anywhere"}:
        return fallback if fallback in {"ipv4", "ipv6"} else "ipv4"
    return "ipv6" if ":" in s else "ipv4"


def build_ufw_args(action, protocol, port, source, comment=None, direction="in", position=None, ip_family=None):
    """
    Build argv for a SINGLE IPv4 or IPv6 UFW rule:
      ufw [insert N] [allow|deny|reject|limit] [in|out]
          from <src> to any [port Y] [proto Z] [comment C]   (direction == in)
          to <dst> [port Y] [proto Z] [comment C]            (direction == out)
    When ip_family is 'ipv4' or 'ipv6' and source is 'any', emits 0.0.0.0/0 or ::/0
    so UFW strictly creates/deletes only that single family rule.
    """
    action = (action or "allow").strip().lower()
    direction = (direction or "in").strip().lower()
    protocol = (protocol or "any").strip().lower()
    source = normalize_ip_or_cidr(source or "any") or "any"
    port = (str(port).strip() if port not in (None, "") else None)
    fam = (ip_family or "").strip().lower() or None

    pos_int = None
    if position not in (None, ""):
        try:
            pos_int = int(position)
            if pos_int < 1 or pos_int > 9999:
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError("Invalid position (must be 1..9999)")

    if not is_valid_fw_action(action):
        raise ValueError("Invalid action (allow/deny/reject/limit)")
    if not is_valid_fw_direction(direction):
        raise ValueError("Invalid direction (in/out)")
    if not is_valid_fw_protocol(protocol):
        raise ValueError("Invalid protocol (tcp/udp/any)")
    if fam is not None and not is_valid_fw_ip_family(fam):
        raise ValueError("Invalid IP family (ipv4/ipv6)")
    if not is_valid_port_spec(port, allow_empty=True):
        raise ValueError("Invalid port or port range (e.g. 80 or 8000:8100)")
    if not is_valid_ip_or_cidr(source, allow_any=True):
        raise ValueError("Invalid IPv4/IPv6 or CIDR")

    if source != "any" and fam is not None:
        actual_fam = infer_ip_family(source)
        if actual_fam != fam:
            raise ValueError(f"Address '{source}' is {actual_fam.upper()}, expected {fam.upper()}.")

    effective_src = source
    if source == "any" and fam == "ipv4":
        effective_src = "0.0.0.0/0"
    elif source == "any" and fam == "ipv6":
        effective_src = "::/0"

    args = []
    if pos_int is not None:
        args += ["insert", str(pos_int)]
    args += [action, direction]

    if direction == "out":
        if effective_src != "any":
            args += ["to", effective_src]
        elif port:
            args += ["to", "any"]
    else:
        if effective_src != "any":
            args += ["from", effective_src, "to", "any"]
        elif port:
            args += ["from", "any", "to", "any"]

    if port:
        args += ["port", port]
    if protocol != "any":
        args += ["proto", protocol]

    if comment:
        safe = re.sub(r"[^\w .\-:/]", "_", str(comment))[:60]
        args += ["comment", f"{COMMENT_PREFIX}:{safe}"]
    else:
        args += ["comment", f"{COMMENT_PREFIX}:managed"]
    return args


def apply_rule(action, protocol, port, source, comment=None, direction="in", position=None, ip_family=None):
    """Apply a rule via UFW. Returns (success, message, rule_spec_args)."""
    if not is_ufw_installed():
        return False, "ufw is not installed", None
    try:
        args = build_ufw_args(
            action, protocol, port, source,
            comment=comment, direction=direction, position=position, ip_family=ip_family,
        )
    except ValueError as exc:
        return False, str(exc), None
    ok, out, err, code = _run(args)
    msg = out or err or ("OK" if ok else f"ufw failed ({code})")
    return ok, msg, args


def delete_rule_by_spec(action, protocol, port, source, direction="in", ufw_spec=None, ip_family=None):
    """Delete a single rule using stored ufw_spec first, falling back to rebuilt specs."""
    if not is_ufw_installed():
        return False, "ufw is not installed"

    candidates = []
    if ufw_spec:
        try:
            parsed = json.loads(ufw_spec) if isinstance(ufw_spec, str) else list(ufw_spec)
            if isinstance(parsed, list) and parsed:
                candidates.append(strip_ufw_modifiers([str(x) for x in parsed]))
        except Exception:
            pass

    if ip_family in {"ipv4", "ipv6"}:
        try:
            rebuilt_fam = strip_ufw_modifiers(
                build_ufw_args(action, protocol, port, source, comment=None, direction=direction, ip_family=ip_family)
            )
            if rebuilt_fam not in candidates:
                candidates.append(rebuilt_fam)
        except ValueError:
            pass

    # Fallback only if ip_family is not explicitly restricted to avoid deleting the twin family
    if ip_family not in {"ipv4", "ipv6"} or source != "any":
        try:
            rebuilt = strip_ufw_modifiers(
                build_ufw_args(action, protocol, port, source, comment=None, direction=direction)
            )
            if rebuilt not in candidates:
                candidates.append(rebuilt)
        except ValueError as exc:
            if not candidates:
                return False, str(exc)

    last_msg = "delete failed"
    for spec in candidates:
        ok, out, err, code = _run(["--force", "delete"] + spec)
        msg = out or err or ("Deleted" if ok else f"delete failed ({code})")
        if ok:
            return True, msg
        last_msg = msg
    return False, last_msg


def replace_rule(old_state: dict, new_fields: dict):
    """
    Safely replace an existing single-family UFW rule with new_fields.
    Returns (ok, message, new_args).
    """
    if not is_ufw_installed():
        return False, "ufw is not installed", None
    old_fam = old_state.get("ip_family") or infer_ip_family(old_state.get("source"))
    new_fam = new_fields.get("ip_family") or infer_ip_family(new_fields.get("source"))
    try:
        new_args = build_ufw_args(
            new_fields["action"],
            new_fields["protocol"],
            new_fields.get("port"),
            new_fields["source"],
            comment=new_fields.get("comment"),
            direction=new_fields.get("direction", "in"),
            position=new_fields.get("position"),
            ip_family=new_fam,
        )
        old_args_cmp = (
            strip_ufw_modifiers(json.loads(old_state["ufw_spec"]))
            if old_state.get("ufw_spec")
            else strip_ufw_modifiers(
                build_ufw_args(
                    old_state["action"],
                    old_state["protocol"],
                    old_state.get("port"),
                    old_state["source"],
                    direction=old_state.get("direction", "in"),
                    ip_family=old_fam,
                )
            )
        )
    except Exception as exc:
        return False, str(exc), None

    same_core_spec = (old_args_cmp == strip_ufw_modifiers(new_args))
    if same_core_spec:
        del_ok, del_msg = delete_rule_by_spec(
            old_state["action"], old_state["protocol"], old_state.get("port"),
            old_state["source"], direction=old_state.get("direction", "in"),
            ufw_spec=old_state.get("ufw_spec"), ip_family=old_fam,
        )
        ok, msg, applied_args = apply_rule(
            new_fields["action"], new_fields["protocol"], new_fields.get("port"),
            new_fields["source"], comment=new_fields.get("comment"),
            direction=new_fields.get("direction", "in"), position=new_fields.get("position"),
            ip_family=new_fam,
        )
        if not ok:
            apply_rule(
                old_state["action"], old_state["protocol"], old_state.get("port"),
                old_state["source"], comment=old_state.get("comment"),
                direction=old_state.get("direction", "in"), position=old_state.get("position"),
                ip_family=old_fam,
            )
            return False, msg, None
        return True, (msg if del_ok else f"{msg} (note: old delete: {del_msg})"), applied_args

    # Spec changed: apply new FIRST so we never leave a hole on failure
    ok, msg, applied_args = apply_rule(
        new_fields["action"], new_fields["protocol"], new_fields.get("port"),
        new_fields["source"], comment=new_fields.get("comment"),
        direction=new_fields.get("direction", "in"), position=new_fields.get("position"),
        ip_family=new_fam,
    )
    if not ok:
        return False, msg, None
    del_ok, del_msg = delete_rule_by_spec(
        old_state["action"], old_state["protocol"], old_state.get("port"),
        old_state["source"], direction=old_state.get("direction", "in"),
        ufw_spec=old_state.get("ufw_spec"), ip_family=old_fam,
    )
    if not del_ok:
        msg = f"{msg} (warning: previous rule removal returned: {del_msg})"
    return True, msg, applied_args


def replace_rule_by_number(number: int, old_state: dict, new_fields: dict):
    """Replace a specific numbered live UFW rule without touching its twin IP family."""
    if not is_ufw_installed():
        return False, "ufw is not installed", None
    old_fam = old_state.get("ip_family") or infer_ip_family(old_state.get("source"))
    new_fam = new_fields.get("ip_family") or infer_ip_family(new_fields.get("source"))
    ok_del, msg_del = delete_rule_by_number(number)
    if not ok_del:
        return False, msg_del, None
    ok, msg, applied_args = apply_rule(
        new_fields["action"], new_fields["protocol"], new_fields.get("port"),
        new_fields["source"], comment=new_fields.get("comment"),
        direction=new_fields.get("direction", "in"), position=new_fields.get("position"),
        ip_family=new_fam,
    )
    if not ok:
        apply_rule(
            old_state["action"], old_state["protocol"], old_state.get("port"),
            old_state["source"], comment=old_state.get("comment"),
            direction=old_state.get("direction", "in"), position=old_state.get("position"),
            ip_family=old_fam,
        )
        return False, msg, None
    return True, msg, applied_args


def delete_rule_by_number(number: int):
    if not is_ufw_installed():
        return False, "ufw is not installed"
    try:
        number = int(number)
    except (TypeError, ValueError):
        return False, "Invalid rule number"
    if number < 1:
        return False, "Invalid rule number"
    ok, out, err, code = _run(["--force", "delete", str(number)])
    if ok:
        return True, out or "Deleted"
    try:
        proc = subprocess.run(
            [_ufw_bin(), "delete", str(number)],
            input="y\n",
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0:
            return True, (proc.stdout or "Deleted").strip()
        return False, (proc.stderr or proc.stdout or "delete failed").strip()
    except Exception as exc:
        return False, str(exc)


def enable_firewall():
    if not is_ufw_installed():
        return False, "ufw is not installed"
    ensure_ipv6_enabled()
    ok, out, err, _ = _run(["--force", "enable"])
    return ok, out or err or ("enabled" if ok else "failed")


def disable_firewall():
    if not is_ufw_installed():
        return False, "ufw is not installed"
    ok, out, err, _ = _run(["disable"])
    return ok, out or err or ("disabled" if ok else "failed")


def set_default_policies(incoming="deny", outgoing="allow"):
    if not is_ufw_installed():
        return False, "ufw is not installed"
    incoming = (incoming or "deny").strip().lower()
    outgoing = (outgoing or "allow").strip().lower()
    if not is_valid_fw_policy(incoming):
        return False, "Invalid incoming policy (allow/deny/reject)"
    if not is_valid_fw_policy(outgoing):
        return False, "Invalid outgoing policy (allow/deny/reject)"
    ok1, o1, e1, _ = _run(["default", incoming, "incoming"])
    ok2, o2, e2, _ = _run(["default", outgoing, "outgoing"])
    if ok1 and ok2:
        return True, f"defaults: in={incoming} out={outgoing}"
    return False, f"{e1 or o1} {e2 or o2}".strip()


def set_logging(level="low"):
    if not is_ufw_installed():
        return False, "ufw is not installed"
    lvl = (level or "").strip().lower()
    if not is_valid_fw_logging(lvl):
        return False, "Invalid logging level (off/low/medium/high/full)"
    ok, out, err, _ = _run(["logging", lvl])
    return ok, out or err or (f"logging set to {lvl}" if ok else "failed")


def bootstrap_base_rules(extra_ports=None):
    """
    Idempotent base open ports for the control panel host.
    Always opens SSH first to avoid lockout.
    """
    if not is_ufw_installed():
        return False, "ufw is not installed"

    ensure_ipv6_enabled()
    set_default_policies("deny", "allow")

    base = [
        ("allow", "tcp", "22", "any", "ssh"),
        ("allow", "tcp", "80", "any", "http"),
        ("allow", "tcp", "443", "any", "https"),
        ("allow", "tcp", "4316", "any", "panel-https"),
        ("allow", "tcp", "8016", "any", "panel-http-redirect"),
    ]
    if extra_ports:
        for p in extra_ports:
            base.append(("allow", "tcp", str(p), "any", f"extra-{p}"))

    messages = []
    for action, proto, port, source, comment in base:
        ok, msg, _ = apply_rule(action, proto, port, source, comment=comment, direction="in")
        messages.append(f"{port}/{proto}: {'ok' if ok else msg}")

    ok_en, msg_en = enable_firewall()
    messages.append(f"enable: {msg_en}")
    return ok_en, "; ".join(messages)


def rule_to_dict(rule_row):
    """Serialize a FirewallRule DB model to API/dict."""
    direction = getattr(rule_row, "direction", None) or "in"
    ip_family = getattr(rule_row, "ip_family", None) or infer_ip_family(rule_row.source)
    return {
        "id": rule_row.id,
        "action": rule_row.action,
        "direction": direction,
        "ip_family": ip_family,
        "protocol": rule_row.protocol,
        "port": rule_row.port or "",
        "source": rule_row.source,
        "position": getattr(rule_row, "position", None),
        "comment": rule_row.comment or "",
        "enabled": bool(rule_row.enabled),
        "protected": (
            direction == "in"
            and rule_row.action in {"allow", "limit"}
            and is_port_spec_protected(rule_row.port)
        ),
        "created_at": rule_row.created_at.isoformat() if rule_row.created_at else None,
        "created_by": rule_row.created_by_username,
    }
