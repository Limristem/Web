"""Background task to install UFW firewall package (optional, like MariaDB)."""

import os
import sys

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(CURRENT_DIR)

if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)
if PARENT_DIR not in sys.path:
    sys.path.insert(0, PARENT_DIR)

try:
    import firewall_manager
except ImportError:
    from limristem_web import firewall_manager

if __name__ == "__main__":
    os.environ["LIMRISTEM_DISABLE_SCHEDULER"] = "1"
    print("Starting UFW Installation Task...")
    try:
        ok, msg = firewall_manager.install_ufw_system()
        if ok:
            print("---------------------------------------------------")
            print(f"SUCCESS: {msg}")
            print("UFW is installed and ready. Use 'Bootstrap base rules' to safely open SSH/panel ports before enabling.")
            print("---------------------------------------------------")
            sys.exit(0)
        else:
            print(f"FAILURE: {msg}")
            sys.exit(1)
    except Exception as exc:
        print(f"CRITICAL ERROR: {exc}")
        sys.exit(1)
