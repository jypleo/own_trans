"""Initialize missing mounted files, then irreversibly drop to the application UID."""

import errno
import logging
import os
import secrets
import stat
from pathlib import Path

from .errors import ConfigError

APP_UID = 10001
APP_GID = 10001
DEFAULT_FILES = {
    "extra-nodes.yaml": 'links: []\ntarget-groups:\n  - "🚀 节点选择"\nproxy-groups: []\n',
    "extra-rules.yaml": "rules: []\n",
}


def initialize_config(directory, *, owner=None):
    """Publish complete defaults with link(O_EXCL semantics); never modify existing files.

    owner is only applied to newly created files. Existing content, ownership and
    permissions stay untouched, including a file another initializer wins creating.
    """
    directory = Path(directory)
    created = []
    try:
        directory.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(directory, flags)
        try:
            for name, text in DEFAULT_FILES.items():
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    info = None
                if info is not None:
                    if not stat.S_ISREG(info.st_mode):
                        raise ConfigError("config_file_must_be_regular")
                    continue
                temp = ".own-trans-init-" + secrets.token_hex(12)
                file_fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
                try:
                    with os.fdopen(file_fd, "wb") as output:
                        output.write(text.encode("utf-8"))
                        output.flush()
                        if owner is not None:
                            os.fchown(output.fileno(), *owner)
                        os.fsync(output.fileno())
                    try:
                        os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                        created.append(name)
                    except FileExistsError:
                        pass
                finally:
                    os.unlink(temp, dir_fd=fd)
        finally:
            os.close(fd)
    except OSError as error:
        if error.errno == errno.EROFS:
            raise ConfigError("config_initialization_requires_writable_mount") from None
        raise ConfigError("config_initialization_failed_check_mount_permissions") from None
    return created


def repair_config_permissions(directory):
    """Repair only the dedicated mount root and our two regular, unshared files.

    Temporarily own each inode as root to chmod without CAP_FOWNER, then assign
    it to the service. No traversal, symlink following, or content changes.
    """
    if os.getuid() != 0:
        return

    def assign(fd, mode):
        os.fchown(fd, 0, -1)
        os.fchmod(fd, mode)
        os.fchown(fd, APP_UID, APP_GID)

    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            assign(fd, stat.S_IMODE(os.fstat(fd).st_mode) | 0o700)
            for name in DEFAULT_FILES:
                file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                try:
                    info = os.fstat(file_fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ConfigError("config_permission_repair_requires_unshared_regular_file")
                    assign(file_fd, 0o600)
                finally:
                    os.close(file_fd)
        finally:
            os.close(fd)
    except OSError:
        raise ConfigError("config_permission_repair_failed_check_mount_or_nas_acl") from None


def drop_privileges():
    if os.getuid() == 0:
        # setuid clears effective/permitted capabilities; exec keeps the process non-root.
        os.setgroups([])
        os.setgid(APP_GID)
        os.setuid(APP_UID)
    if os.getuid() == 0 or os.geteuid() == 0:
        raise ConfigError("refusing_root_application_process")


def verify_readable(directory):
    try:
        for name in DEFAULT_FILES:
            with (Path(directory) / name).open("rb") as file:
                file.read(1)
    except OSError:
        raise ConfigError("config_files_unreadable_by_application_user") from None


def main():
    import sys

    from .settings import Settings

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    log = logging.getLogger("own_trans")
    try:
        settings = Settings.from_env()
        owner = (APP_UID, APP_GID) if os.getuid() == 0 else None
        created = initialize_config(settings.config_dir, owner=owner)
        if created:
            # Only known default filenames; no mounted content or credentials.
            log.info("config_initialized files=%s", ",".join(created))
        repair_config_permissions(settings.config_dir)
        drop_privileges()
        verify_readable(settings.config_dir)
    except ConfigError as error:
        log.error("startup_failed code=%s", error)
        raise SystemExit(1) from None
    except OSError:
        log.error("startup_failed code=privilege_drop_failed_check_container_capabilities")
        raise SystemExit(1) from None
    os.execv(sys.executable, [sys.executable, "-m", "own_trans"])


if __name__ == "__main__":
    main()
