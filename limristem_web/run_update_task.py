import sys
import os

os.environ["LIMRISTEM_DISABLE_SCHEDULER"] = "1"

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.dirname(CURRENT_DIR)

for path in (os.getcwd(), CURRENT_DIR, PARENT_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    import update_manager
except ImportError as e:
    print(f"Import Error: {e}")
    sys.exit(1)

channel = None
if len(sys.argv) >= 2 and sys.argv[1] in ("stable", "nightly"):
    channel = sys.argv[1]
else:
    try:
        from app import create_app
        from models import Settings
        app = create_app({"DISABLE_SCHEDULER": True})
        with app.app_context():
            s = Settings.query.first()
            if s and getattr(s, "update_channel", None):
                channel = s.update_channel
    except Exception:
        channel = "stable"

try:
    success, msg = update_manager.perform_update(channel=channel)
    if success:
        print(f"Update Success ({channel or 'stable'}): {msg}")
        sys.exit(0)
    else:
        print(f"Update Error ({channel or 'stable'}): {msg}")
        sys.exit(1)
except Exception as e:
    print(f"Update Exception: {e}")
    sys.exit(1)
