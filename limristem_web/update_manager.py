"""GitHub Releases verified updater (stable & nightly channels, hop-validated redirects, ETag cache, SHA-256)."""

import hashlib
import os
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import threading
from urllib.parse import urljoin, urlparse

import requests

try:
    from .version import VERSION
    from .validation import normalize_update_channel
except ImportError:
    from version import VERSION
    from validation import normalize_update_channel


GITHUB_REPO = (os.environ.get("LIMRISTEM_WEB_GITHUB_REPO") or "Limristem/Web").strip() or "Limristem/Web"

# Direct GitHub Releases CDN URLs (bypass api.github.com 60 req/hr rate limit!)
UPDATE_URL_STABLE = (
    os.environ.get("LIMRISTEM_WEB_UPDATE_URL_STABLE")
    or f"https://github.com/{GITHUB_REPO}/releases/latest/download/version.json"
).strip()

UPDATE_URL_NIGHTLY = (
    os.environ.get("LIMRISTEM_WEB_UPDATE_URL_NIGHTLY")
    or f"https://github.com/{GITHUB_REPO}/releases/download/nightly/version.json"
).strip()

# Strict GitHub-only CDN allowlist (github.com redirects asset downloads to release-assets / objects.githubusercontent.com)
DEFAULT_ALLOWED_UPDATE_HOSTS = frozenset({
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})

TIMEOUT = 15
MAX_REDIRECTS = 5
MAX_METADATA_BYTES = 256 * 1024          # 256 KiB
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024    # 100 MiB

_etag_lock = threading.Lock()
_etag_cache = {}  # url -> {"etag": str, "data": dict}


def get_allowed_update_hosts():
    hosts = set(DEFAULT_ALLOWED_UPDATE_HOSTS)
    extra = os.environ.get("LIMRISTEM_WEB_UPDATE_HOSTS", "")
    if extra:
        hosts.update(h.strip().lower() for h in extra.split(",") if h.strip())
    return hosts


def _validate_https_update_url(url, label="update resource"):
    if not url or not isinstance(url, str):
        return False, f"Missing URL for {label}"
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        return False, f"Refusing non-HTTPS URL for {label}"
    if parsed.username or parsed.password:
        return False, f"Refusing URL with embedded credentials for {label}"
    host = parsed.hostname.lower()
    if host not in get_allowed_update_hosts():
        return False, f"Refusing update URL host: {parsed.hostname!r}"
    return True, None


def get_update_url(channel=None):
    """Resolve the GitHub Releases version.json HTTPS endpoint for the selected update channel."""
    selected = normalize_update_channel(channel)
    if selected == "nightly":
        return UPDATE_URL_NIGHTLY
    return UPDATE_URL_STABLE


def _fetch_limited_bytes(url, max_bytes, label="update resource", etag=None):
    """
    Fetch bytes over HTTPS, following up to MAX_REDIRECTS ONLY when every hop's
    host is in get_allowed_update_hosts(). Returns (bytes_or_None, status_code, new_etag, err_or_None).
    """
    current = url
    req_headers = {"User-Agent": f"Limristem-Web/{VERSION}"}
    if etag:
        req_headers["If-None-Match"] = etag

    for _ in range(MAX_REDIRECTS + 1):
        ok, err = _validate_https_update_url(current, label=label)
        if not ok:
            return None, 0, None, err
        try:
            resp = requests.get(
                current,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True,
                headers=req_headers,
            )
        except requests.Timeout:
            return None, 0, None, f"Connection timed out ({TIMEOUT}s)"
        except requests.RequestException as exc:
            return None, 0, None, f"Connection error: {exc}"

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            resp.close()
            if not location:
                return None, resp.status_code, None, f"Redirect without Location header for {label}"
            current = urljoin(current, location)
            # Only send If-None-Match on initial request / final target cleanly
            continue

        try:
            if resp.status_code == 304:
                return None, 304, resp.headers.get("ETag") or etag, None
            if resp.status_code != 200:
                return None, resp.status_code, None, f"HTTP Error: {resp.status_code}"

            chunks = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    return None, 200, None, f"{label} exceeded maximum allowed size"
                chunks.append(chunk)
            return b"".join(chunks), 200, resp.headers.get("ETag"), None
        finally:
            resp.close()

    return None, 0, None, f"Too many redirects while fetching {label}"


def _fetch_metadata(channel=None):
    selected = normalize_update_channel(channel)
    url = get_update_url(selected)

    with _etag_lock:
        cached = _etag_cache.get(url)
    cached_etag = cached.get("etag") if cached else None

    raw, status_code, new_etag, err = _fetch_limited_bytes(
        url, MAX_METADATA_BYTES, label="version metadata", etag=cached_etag
    )
    if err:
        return None, selected, err

    if status_code == 304 and cached and cached.get("data"):
        data = cached["data"]
    else:
        import json
        try:
            data = json.loads((raw or b"").decode("utf-8"))
        except Exception:
            return None, selected, "Invalid JSON response"

        if isinstance(data, list) and len(data) > 0:
            data = data[0]
        elif not isinstance(data, dict):
            return None, selected, "Invalid JSON structure"

        if new_etag:
            with _etag_lock:
                _etag_cache[url] = {"etag": new_etag, "data": data}

    remote_channel = (data.get("channel") or "").strip().lower()
    if remote_channel != selected:
        return None, selected, f"Metadata channel '{remote_channel or 'missing'}' does not match selected channel '{selected}'"

    if not data.get("version"):
        return None, selected, "Invalid JSON: 'version' key missing"

    return data, selected, None


def check_for_updates(channel=None):
    """
    Checks for updates by querying the GitHub Releases version.json endpoint (with ETag support).
    Returns: (has_update, new_version_str, error_msg)
    """
    data, _selected, err = _fetch_metadata(channel=channel)
    if err:
        return False, None, err
    remote_version = str(data.get("version")).strip()
    return is_newer(remote_version, VERSION), remote_version, None


def is_newer(remote, local):
    remote = str(remote or "").lstrip("v")
    local = str(local or "").lstrip("v")

    try:
        from packaging.version import parse
        return parse(remote) > parse(local)
    except Exception:
        pass

    try:
        r_parts = [int(x) for x in remote.split(".")]
        l_parts = [int(x) for x in local.split(".")]
        return r_parts > l_parts
    except Exception:
        return remote > local


def _resolve_app_dir():
    current_dir = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(current_dir, "install.sh")):
        return current_dir
    return os.path.dirname(current_dir)


def _git_pull_ff_only(app_dir):
    if not os.path.exists(os.path.join(app_dir, ".git")):
        return False, "Self-update is disabled for non-git installations."

    fetch = subprocess.run(
        ["git", "fetch", "--tags", "--prune"],
        cwd=app_dir,
        capture_output=True,
        text=True,
    )
    if fetch.returncode != 0:
        return False, fetch.stderr.strip() or fetch.stdout.strip() or "git fetch failed"

    pull = subprocess.run(
        ["git", "pull", "--ff-only"],
        cwd=app_dir,
        capture_output=True,
        text=True,
    )
    if pull.returncode != 0:
        return False, pull.stderr.strip() or pull.stdout.strip() or "git pull failed"

    return True, None


def _safe_extract_tarball(archive_path, dest_dir):
    """Inspect every tar member (blocking symlinks, hardlinks, devices, traversal) before extracting."""
    real_dest = os.path.realpath(dest_dir)
    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            return False, "Update archive is empty"
        for member in members:
            name = member.name
            if not name or name.startswith("/") or name.startswith("\\"):
                return False, f"Unsafe absolute path in archive: {name}"
            parts = name.replace("\\", "/").split("/")
            if ".." in parts:
                return False, f"Unsafe path traversal in archive: {name}"
            if member.issym() or member.islnk():
                return False, f"Disallowed link entry in archive: {name}"
            if member.isdev() or member.isfifo():
                return False, f"Disallowed special file in archive: {name}"
            if not (member.isfile() or member.isdir()):
                return False, f"Unsupported member type in archive: {name}"
            target_path = os.path.realpath(os.path.join(real_dest, name))
            if target_path != real_dest and not target_path.startswith(real_dest + os.sep):
                return False, f"Archive member escapes target directory: {name}"

        for member in members:
            target_path = os.path.join(real_dest, member.name)
            if member.isdir():
                os.makedirs(target_path, mode=0o755, exist_ok=True)
            elif member.isfile():
                os.makedirs(os.path.dirname(target_path), mode=0o755, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    return False, f"Failed to read archive file: {member.name}"
                with src, open(target_path, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(target_path, 0o755 if (member.mode & 0o111) else 0o644)
    return True, None


def _tarball_update(app_dir, channel=None, staging_dir=None):
    """
    Downloads from GitHub Releases, validates HTTPS hosts & redirects, verifies SHA-256,
    and safely extracts the update tarball into staging_dir.
    """
    data, selected, err = _fetch_metadata(channel=channel)
    if err:
        return False, err

    remote_version = str(data.get("version")).strip()
    archive_url = (data.get("archive_url") or data.get("download_url") or "").strip()
    if not archive_url:
        if selected == "nightly":
            archive_url = f"https://github.com/{GITHUB_REPO}/releases/download/nightly/limristem-web-{remote_version}.tar.gz"
        else:
            archive_url = f"https://github.com/{GITHUB_REPO}/releases/download/v{remote_version}/limristem-web-{remote_version}.tar.gz"

    sha256_url = (data.get("sha256_url") or "").strip()
    if not sha256_url:
        return False, f"Update metadata ({selected}) is missing required sha256_url"

    ok, err = _validate_https_update_url(archive_url, label="update archive")
    if not ok:
        return False, err

    ok_sha, err_sha = _validate_https_update_url(sha256_url, label="update checksum")
    if not ok_sha:
        return False, err_sha

    archive_bytes, _st, _et, dl_err = _fetch_limited_bytes(archive_url, MAX_ARCHIVE_BYTES, label="update archive")
    if dl_err or not archive_bytes:
        return False, f"Failed to download update: {dl_err or 'empty archive'}"

    sha_bytes, _st2, _et2, sha_err = _fetch_limited_bytes(sha256_url, MAX_METADATA_BYTES, label="update checksum")
    if sha_err or not sha_bytes:
        return False, f"Failed to download update checksum: {sha_err or 'empty checksum'}"

    try:
        sha_text = sha_bytes.decode("utf-8").strip()
        expected_hash = sha_text.split()[0].lower()
    except Exception:
        return False, "Invalid SHA-256 checksum file"
    if len(expected_hash) != 64 or any(c not in "0123456789abcdef" for c in expected_hash):
        return False, "Malformed SHA-256 checksum value"
    actual_hash = hashlib.sha256(archive_bytes).hexdigest().lower()
    if not secrets.compare_digest(actual_hash, expected_hash):
        return False, "Update archive SHA-256 checksum mismatch"

    fd, archive_path = tempfile.mkstemp(suffix=".tar.gz")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(archive_bytes)
        os.chmod(archive_path, 0o600)

        target_dir = staging_dir or app_dir
        ok_ex, ex_err = _safe_extract_tarball(archive_path, target_dir)
        if not ok_ex:
            return False, ex_err
    except Exception as exc:
        return False, f"Tarball update failed: {exc}"
    finally:
        if os.path.exists(archive_path):
            try:
                os.remove(archive_path)
            except OSError:
                pass

    return True, None


def perform_update(channel=None):
    """
    Executes a tightly-scoped update process:
    1. Downloads from GitHub Releases, verifies SHA-256, extracts into private staging dir.
    2. Runs `install.sh -U` and cleans up the staging dir upon completion.
    """
    app_dir = _resolve_app_dir()
    staging_dir = None

    if os.path.exists(os.path.join(app_dir, ".git")):
        ok, err = _git_pull_ff_only(app_dir)
        run_dir = app_dir
    else:
        staging_dir = tempfile.mkdtemp(prefix="limristem_update_")
        os.chmod(staging_dir, 0o700)
        ok, err = _tarball_update(app_dir, channel=channel, staging_dir=staging_dir)
        run_dir = staging_dir

    if not ok:
        if staging_dir:
            shutil.rmtree(staging_dir, ignore_errors=True)
        return False, err

    install_script = os.path.join(run_dir, "install.sh")
    if not os.path.exists(install_script):
        if staging_dir:
            shutil.rmtree(staging_dir, ignore_errors=True)
        return False, "Update fetched but install.sh was not found."

    try:
        os.chmod(install_script, 0o700)
        log_fd = os.open("/var/log/limristem_update.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        log_file = os.fdopen(log_fd, "a")
        if staging_dir:
            subprocess.Popen(
                ["bash", "-c", 'bash "$1/install.sh" -U; rc=$?; rm -rf -- "$1"; exit $rc', "_", staging_dir],
                cwd=staging_dir,
                start_new_session=True,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        else:
            subprocess.Popen(
                ["bash", install_script, "-U"],
                cwd=run_dir,
                start_new_session=True,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        return True, "Update downloaded and verified from GitHub Releases. Installer started in background."
    except Exception as exc:
        if staging_dir:
            shutil.rmtree(staging_dir, ignore_errors=True)
        return False, f"Failed to start installer: {exc}"
