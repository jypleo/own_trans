import errno
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from own_trans import bootstrap
from own_trans.errors import ConfigError
from own_trans.yaml_io import load_yaml


def test_empty_directory_and_repeat_do_not_overwrite(tmp_path):
    directory = tmp_path / "missing" / "config"
    assert set(bootstrap.initialize_config(directory)) == set(bootstrap.DEFAULT_FILES)
    for name in bootstrap.DEFAULT_FILES:
        path = directory / name
        assert isinstance(load_yaml(path.read_bytes()), dict)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    path = directory / "extra-nodes.yaml"
    path.write_text("links: []\n# private customization\n")
    os.chmod(path, 0o640)
    before = path.stat()
    assert bootstrap.initialize_config(directory) == []
    assert path.read_text() == "links: []\n# private customization\n"
    assert path.stat().st_ino == before.st_ino
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_only_missing_file_created_and_existing_invalid_file_preserved(tmp_path):
    path = tmp_path / "extra-rules.yaml"
    path.write_text("malformed: [")
    assert bootstrap.initialize_config(tmp_path) == ["extra-nodes.yaml"]
    assert path.read_text() == "malformed: ["


def test_concurrent_initializers_no_partial_files(tmp_path):
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: bootstrap.initialize_config(tmp_path), range(8)))
    assert sorted(name for result in results for name in result) == sorted(bootstrap.DEFAULT_FILES)
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(bootstrap.DEFAULT_FILES)
    bootstrap.verify_readable(tmp_path)


def test_created_files_owner_set_before_publication(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(bootstrap.os, "fchown", lambda fd, uid, gid: calls.append((uid, gid)))
    bootstrap.initialize_config(tmp_path, owner=(10001, 10001))
    assert calls == [(10001, 10001), (10001, 10001)]


@pytest.mark.parametrize("kind", ["directory", "symlink"])
def test_non_regular_files_rejected_without_deleting(tmp_path, kind):
    path = tmp_path / "extra-nodes.yaml"
    if kind == "directory":
        path.mkdir()
    else:
        target = tmp_path / "private"
        target.write_text("must not change")
        path.symlink_to(target)
    with pytest.raises(ConfigError, match="regular"):
        bootstrap.initialize_config(tmp_path)
    assert path.exists()
    if kind == "symlink":
        assert target.read_text() == "must not change"


@pytest.mark.parametrize("number,code", [(errno.EROFS, "writable_mount"), (errno.EACCES, "permissions")])
def test_write_errors_have_safe_actionable_codes(tmp_path, monkeypatch, number, code):
    def fail(*args, **kwargs):
        raise OSError(number, "PRIVATE-PATH-OR-SECRET")

    monkeypatch.setattr(bootstrap.os, "open", fail)
    with pytest.raises(ConfigError, match=code) as error:
        bootstrap.initialize_config(tmp_path)
    assert "PRIVATE" not in str(error.value)


def test_unreadable_existing_files_reported(tmp_path):
    with pytest.raises(ConfigError, match="unreadable_by_application_user"):
        bootstrap.verify_readable(tmp_path)


def test_privileges_dropped_before_running_service(monkeypatch):
    state = [0]
    calls = []
    monkeypatch.setattr(bootstrap.os, "getuid", lambda: state[0])
    monkeypatch.setattr(bootstrap.os, "geteuid", lambda: state[0])
    monkeypatch.setattr(bootstrap.os, "setgroups", lambda groups: calls.append(("groups", groups)))
    monkeypatch.setattr(bootstrap.os, "setgid", lambda gid: calls.append(("gid", gid)))

    def setuid(uid):
        calls.append(("uid", uid))
        state[0] = uid

    monkeypatch.setattr(bootstrap.os, "setuid", setuid)
    bootstrap.drop_privileges()
    assert calls == [("groups", []), ("gid", 10001), ("uid", 10001)]
    bootstrap.drop_privileges()
    assert len(calls) == 3


def test_failed_privilege_drop_prevents_root_service(monkeypatch):
    monkeypatch.setattr(bootstrap.os, "getuid", lambda: 0)
    monkeypatch.setattr(bootstrap.os, "geteuid", lambda: 0)
    for name in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(bootstrap.os, name, Mock())
    with pytest.raises(ConfigError, match="refusing_root"):
        bootstrap.drop_privileges()


def test_bootstrap_initializes_verifies_then_executes_service(settings, monkeypatch):
    import sys

    from own_trans.settings import Settings

    for name in bootstrap.DEFAULT_FILES:
        (settings.config_dir / name).unlink()
    monkeypatch.setattr(Settings, "from_env", classmethod(lambda cls: settings))
    monkeypatch.setattr(bootstrap.os, "getuid", lambda: 10001)
    order = []
    monkeypatch.setattr(bootstrap, "drop_privileges", lambda: order.append("drop"))
    verify = bootstrap.verify_readable

    def verify_with_order(directory):
        verify(directory)
        order.append("verify")

    monkeypatch.setattr(bootstrap, "verify_readable", verify_with_order)
    monkeypatch.setattr(bootstrap.os, "execv", lambda exe, args: order.append((exe, args)))
    bootstrap.main()
    assert order == ["drop", "verify", (sys.executable, [sys.executable, "-m", "own_trans"])]
    assert set(p.name for p in settings.config_dir.iterdir()) == set(bootstrap.DEFAULT_FILES)
