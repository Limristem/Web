#!/usr/bin/env python3
"""Background task runner for automatic web software installation.
Reads sensitive DB credentials from a private 0600 temp JSON payload and deletes it immediately."""

import json
import os
import sys

os.environ["LIMRISTEM_DISABLE_SCHEDULER"] = "1"

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(CURRENT_DIR)
for p in (os.getcwd(), CURRENT_DIR, PARENT_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import app_installer


def main():
    if len(sys.argv) < 2:
        print("Usage: run_app_install_task.py <payload_json_path>")
        sys.exit(1)

    payload_path = sys.argv[1]
    try:
        with open(payload_path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception as exc:
        print(f"ERROR: Could not read install payload: {exc}")
        sys.exit(1)
    finally:
        # Remove temporary credential file immediately after reading
        try:
            os.unlink(payload_path)
        except OSError:
            pass

    host_id = payload.get("host_id")
    platform_id = payload.get("platform_id")
    domain = payload.get("domain")
    owner_username = payload.get("owner_username")
    host_public_dir = payload.get("host_public_dir")
    subpath = payload.get("subpath", "/")
    overwrite = bool(payload.get("overwrite", False))
    db_config = payload.get("db_config")
    installed_by = payload.get("installed_by", "-")
    db_mode = payload.get("db_mode", "none")

    print(f"Starting installation of '{platform_id}' on {domain} ({subpath})...")
    ok, msg = app_installer.install_platform_into_host(
        platform_id=platform_id,
        domain=domain,
        owner_username=owner_username,
        host_public_dir=host_public_dir,
        subpath=subpath,
        overwrite=overwrite,
        db_config=db_config,
        log_fn=print,
    )

    if not ok:
        print("---------------------------------------------------")
        print(f"FAILURE: {msg}")
        print("---------------------------------------------------")
        sys.exit(1)

    # Record InstalledApp & optionally apply recommended Nginx template (e.g. WordPress)
    try:
        from app import create_app
        from models import db, Host, InstalledApp, SystemUser
        import user_host_manager

        app = create_app({"DISABLE_SCHEDULER": True})
        with app.app_context():
            spec = app_installer.PLATFORMS_BY_ID.get(platform_id, {})
            host = db.session.get(Host, int(host_id)) if host_id else None
            if host:
                rec_tpl = spec.get("nginx_template")
                if rec_tpl and rec_tpl != "default" and host.template != rec_tpl and (subpath in ("", "/")):
                    owner = db.session.get(SystemUser, host.user_id)
                    if owner:
                        host.template = rec_tpl
                        user_host_manager.create_nginx_host(
                            host.domain,
                            host.php_version,
                            owner.home_dir,
                            speed_limit_kbps=host.speed_limit_kbps or 0,
                            conn_limit=host.max_concurrent_connections or 10,
                            host_type=host.host_type or "php",
                            template=rec_tpl,
                            max_body_size_mb=host.nginx_max_body_size_mb or 0,
                            client_body_timeout=host.nginx_client_body_timeout or 0,
                            client_header_timeout=host.nginx_client_header_timeout or 0,
                            keepalive_timeout=host.nginx_keepalive_timeout or 0,
                        )
                        print(f"Applied Nginx '{rec_tpl}' template and reloaded Nginx.")

                rec = InstalledApp(
                    host_id=host.id,
                    platform_id=platform_id,
                    platform_name=spec.get("name", platform_id),
                    subpath=subpath or "/",
                    db_mode=db_mode,
                    db_host=(db_config or {}).get("host") if db_config else None,
                    db_name=(db_config or {}).get("database") if db_config else None,
                    installed_by=installed_by,
                )
                db.session.add(rec)
                db.session.commit()
    except Exception as exc:
        print(f"WARNING: App installed, but metadata update failed: {exc}")

    print("---------------------------------------------------")
    print(f"SUCCESS: {msg}")
    print("---------------------------------------------------")
    sys.exit(0)


if __name__ == "__main__":
    main()
