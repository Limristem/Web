import subprocess
import glob
import os
import re

try:
    from .validation import is_valid_php_version
except ImportError:
    from validation import is_valid_php_version


def run_command(command):
    try:
        if isinstance(command, (list, tuple)):
            result = subprocess.run(list(command), capture_output=True, text=True)
        else:
            return False, "", "Invalid command type"
        return result.returncode == 0, result.stdout, result.stderr
    except Exception as e:
        return False, "", str(e)


def get_installed_php_versions():
    files = glob.glob("/usr/bin/php*")
    versions = []
    for file_path in files:
        filename = os.path.basename(file_path)
        if filename.startswith("php"):
            v = filename[3:]
            if is_valid_php_version(v):
                versions.append(v)
    return sorted(list(set(versions)))


def get_install_php_version_cmd(version):
    """Return argv list for apt install, or None if invalid."""
    if not is_valid_php_version(version):
        return None
    return [
        "apt-get", "install", "-y",
        f"php{version}",
        f"php{version}-fpm",
        f"php{version}-cli",
        f"php{version}-common",
    ]


def get_install_php_extension_cmd(version, extension):
    """Return argv list for apt install extension, or None if invalid."""
    if not is_valid_php_version(version):
        return None
    if not extension or not re.fullmatch(r"[a-zA-Z0-9_-]+", extension):
        return None
    # Prevent option injection via extension name
    if extension.startswith("-"):
        return None
    return ["apt-get", "install", "-y", f"php{version}-{extension}"]


def install_php_version(version):
    cmd = get_install_php_version_cmd(version)
    if not cmd:
        return False, "", "Invalid Input"
    return run_command(cmd)


def install_php_extension(version, extension):
    cmd = get_install_php_extension_cmd(version, extension)
    if not cmd:
        return False, "", "Invalid Input"
    return run_command(cmd)


def get_common_extensions():
    return ["curl", "mbstring", "zip", "gd", "mysql", "xml", "bcmath", "intl", "soap"]
