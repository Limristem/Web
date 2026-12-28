import json
import os
import re
import uuid
import subprocess
import shlex

# Prefer install path; fall back next to package for dev.
_PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
_CANDIDATE_LOG_DIRS = [
    os.path.join("/opt/limristem-web", "instance", "logs"),
    os.path.join(os.path.dirname(_PACKAGE_DIR), "instance", "logs"),
    os.path.join(_PACKAGE_DIR, "instance", "logs"),
]


def _resolve_log_dir():
    for candidate in _CANDIDATE_LOG_DIRS:
        parent = os.path.dirname(candidate)
        if os.path.isdir(parent) or os.path.isdir(candidate):
            return candidate
    return _CANDIDATE_LOG_DIRS[-1]


LOG_DIR = _resolve_log_dir()
if not os.path.exists(LOG_DIR):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        os.chmod(LOG_DIR, 0o700)
    except OSError:
        # Last-resort writable location if install paths are not available
        LOG_DIR = os.path.join(_PACKAGE_DIR, "instance", "logs")
        os.makedirs(LOG_DIR, exist_ok=True)

_TASK_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def start_task(command_str, owner_key=None):
    """
    Starts a background task in a screen session.
    Accepts only a list/tuple of argv parts (never a raw shell string).
    owner_key: optional ownership identifier (e.g. 'staff' or 'tenant:<id>') for tenant log isolation.
    Returns (task_id, error).
    """
    if not isinstance(command_str, (list, tuple)) or not command_str:
        return None, "Invalid command type: expected non-empty list of arguments"

    # Reject empty parts and control characters that could break shell wrappers.
    for part in command_str:
        if part is None or str(part) == "":
            return None, "Invalid command argument"
        if any(ord(ch) < 32 for ch in str(part)):
            return None, "Invalid characters in command argument"

    safe_command = " ".join(shlex.quote(str(part)) for part in command_str)

    task_id = str(uuid.uuid4())
    log_file = os.path.join(LOG_DIR, f"{task_id}.log")
    meta_file = os.path.join(LOG_DIR, f"{task_id}.meta.json")

    # Ensure log file exists with restrictive permissions
    with open(log_file, "w") as handle:
        handle.write("")
    try:
        os.chmod(log_file, 0o600)
    except OSError:
        pass

    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump({"owner_key": owner_key or "staff"}, mf)
        os.chmod(meta_file, 0o600)
    except OSError:
        pass

    wrapped_cmd = (
        f"(export DEBIAN_FRONTEND=noninteractive LIMRISTEM_DISABLE_SCHEDULER=1; "
        f"{safe_command}; "
        f"echo 'EXIT_CODE:'$?) > {shlex.quote(log_file)} 2>&1"
    )

    screen_cmd = [
        "screen", "-d", "-m",
        "-S", f"limristem_web_task_{task_id}",
        "bash", "-c", wrapped_cmd,
    ]

    try:
        env = os.environ.copy()
        env["TERM"] = "xterm"
        env["LIMRISTEM_DISABLE_SCHEDULER"] = "1"
        subprocess.run(screen_cmd, check=True, env=env)
        return task_id, None
    except Exception as e:
        return None, str(e)


def get_task_owner(task_id):
    """Return owner_key stored for a task, or 'staff' by default."""
    if not task_id or not _TASK_ID_RE.fullmatch(str(task_id)):
        return None
    meta_file = os.path.join(LOG_DIR, f"{task_id}.meta.json")
    real_meta = os.path.realpath(meta_file)
    real_dir = os.path.realpath(LOG_DIR)
    if not real_meta.startswith(real_dir + os.sep):
        return None
    if not os.path.isfile(meta_file):
        return "staff"
    try:
        with open(meta_file, "r", encoding="utf-8") as mf:
            data = json.load(mf)
        return data.get("owner_key") or "staff"
    except Exception:
        return "staff"


def get_task_log(task_id):
    """Returns (content, is_finished, exit_code)."""
    if not task_id or not _TASK_ID_RE.fullmatch(str(task_id)):
        return "Invalid task id", True, -1

    log_file = os.path.join(LOG_DIR, f"{task_id}.log")
    # Defense-in-depth path check
    real_log = os.path.realpath(log_file)
    real_dir = os.path.realpath(LOG_DIR)
    if not real_log.startswith(real_dir + os.sep):
        return "Access denied", True, -1

    if not os.path.exists(log_file):
        return "Log not found", True, -1

    try:
        with open(log_file, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(size - 200000, 0))
            content = f.read().decode("utf-8", errors="replace")

        is_finished = False
        exit_code = None

        if "EXIT_CODE:" in content:
            is_finished = True
            parts = content.split("EXIT_CODE:")
            try:
                code_str = parts[-1].strip().split("\n")[0]
                exit_code = int(code_str)
            except Exception:
                pass

        return content, is_finished, exit_code
    except Exception as e:
        return str(e), True, -1
