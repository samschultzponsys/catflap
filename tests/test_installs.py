"""Old or duplicate CatFlap installs, and the automatic updater (3.7)."""

import subprocess
from pathlib import Path

from catflap import installs, update


def fake_run(outputs):
    def run(cmd):
        key = " ".join(cmd)
        for k, (rc, out) in outputs.items():
            if key.startswith(k):
                return subprocess.CompletedProcess(cmd, rc, out, "")
        return subprocess.CompletedProcess(cmd, 1, "", "not found")
    return run


def test_find_flatpak_twice_and_rpm_and_pipx():
    run = fake_run({
        "flatpak list": (0, f"org.other.App\t1.0\tuser\n{installs.FLATPAK_ID}\t3.6\tuser\n"
                            f"{installs.FLATPAK_ID}\t2.4\tsystem\n"),
        "rpm -q": (0, "3.1"),
        "pipx list": (0, "catflap 2.0\nblack 24.1\n"),
        "python3 -m pip show": (0, "Name: catflap\nVersion: 3.5\nLocation: /home/u/.local/lib/python3.13/site-packages\n"),
    })
    found = installs.find(run, has=lambda t: t != "dpkg-query")
    kinds = {i.kind: i for i in found}
    assert set(kinds) == {"flatpak-user", "flatpak-system", "rpm", "pipx", "pip"}
    assert kinds["flatpak-system"].admin and "--system" in kinds["flatpak-system"].remove
    assert kinds["pip"].remove[:2] == ["env", "PIP_BREAK_SYSTEM_PACKAGES=1"] and not kinds["pip"].admin
    rest = installs.others(found, "flatpak-user")
    assert "flatpak-user" not in {i.kind for i in rest} and len(rest) == 4
    assert [i.version for i in installs.newest_first(rest)][0] == "3.5"


def test_editable_and_rpm_copies_not_listed_as_pip():
    run = fake_run({"python3 -m pip show": (0, "Name: catflap\nVersion: 3.6\nLocation: /usr/lib/python3.13/site-packages\n")})
    assert installs.find(run, has=lambda t: t == "python3") == []
    run = fake_run({"python3 -m pip show": (0, "Name: catflap\nVersion: 3.6\nLocation: /x\n"
                                               "Editable project location: /home/u/catflap\n")})
    assert installs.find(run, has=lambda t: t == "python3") == []


def test_remove_reports_failure():
    inst = installs.Install("pipx", "2.0", remove=["pipx", "uninstall", "catflap"])
    assert installs.remove(inst, fake_run({"pipx uninstall": (0, "")})) == (True, "")
    ok, why = installs.remove(inst, fake_run({}))
    assert not ok and why == "not found"


def test_flatpak_installation(tmp_path):
    f = tmp_path / "info"
    f.write_text("[Application]\nname=x\n[Instance]\napp-path=/var/lib/flatpak/app/x/current/active/files\n")
    assert update.flatpak_installation(str(f)) == "system"
    f.write_text("[Instance]\napp-path=/home/u/.local/share/flatpak/app/x/files\n")
    assert update.flatpak_installation(str(f)) == "user"
    assert update.flatpak_installation(str(tmp_path / "missing")) == "user"


def test_system_flatpak_updates_system_install(monkeypatch, tmp_path):
    info = update.InstallInfo("flatpak", update.FLATPAK_ID, True, installation="system")
    rel = update.ReleaseInfo("9.9", "u", {"catflap-9.9.flatpak": "https://x/catflap-9.9.flatpak"})
    st = update.UpdateStatus("3.6", info, rel, True)
    assert update.flatpak_commands(st)[-1].startswith("flatpak install --system")
    monkeypatch.setattr(update, "_download", lambda url, d: tmp_path / "catflap-9.9.flatpak")
    monkeypatch.setattr(update, "downloads_dir", lambda create=True: tmp_path)
    calls = []

    def run(cmd):
        calls.append(cmd)
        return 0
    monkeypatch.setattr(update.shutil, "which", lambda t: "/usr/bin/" + t)
    assert update.apply_update(st, run).done
    assert "--system" in calls[-1] and "--user" not in calls[-1]


def test_installs_silently():
    i = update.InstallInfo
    assert update.installs_silently(i("windows"))
    assert update.installs_silently(i("pipx")) and update.installs_silently(i("pip"))
    assert not update.installs_silently(i("rpm")) and not update.installs_silently(i("deb"))
    assert not update.installs_silently(i("flatpak", installation="user"))
    assert update.installs_silently(i("flatpak", installation="user"), host_allowed=True)
    assert not update.installs_silently(i("flatpak", installation="system"), host_allowed=True)
    assert not update.installs_silently(i("source"))


def test_old_downloads(tmp_path):
    names = ["catflap-3.4.flatpak", "catflap-3.6-1.noarch.rpm", "catflap-9.0.flatpak",
             "catflap-notes.txt", "other-3.1.flatpak", "catflap-3.5-setup.exe"]
    for n in names:
        (tmp_path / n).write_text("x")
    tmpdir = tmp_path / "catflap-update-abc"
    tmpdir.mkdir()
    (tmpdir / "catflap-3.2-setup.exe").write_text("x")
    old = {p.name for p in update.old_downloads("3.6", [tmp_path])}
    assert old == {"catflap-3.4.flatpak", "catflap-3.6-1.noarch.rpm", "catflap-3.5-setup.exe",
                   "catflap-3.2-setup.exe"}
    update.remove_old_downloads("3.6", [tmp_path])
    assert (tmp_path / "catflap-9.0.flatpak").exists() and not tmpdir.exists()
    assert (tmp_path / "catflap-notes.txt").exists()


def test_fix_autostart_points_at_this_copy(tmp_path, monkeypatch):
    import sys

    import pytest
    if sys.platform == "win32":
        pytest.skip("Windows start-at-login is a registry value")
    from catflap import autostart
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.delenv("FLATPAK_ID", raising=False)
    monkeypatch.setattr(installs, "in_flatpak", lambda: False)
    f = tmp_path / "autostart" / "catflap.desktop"
    f.parent.mkdir()
    f.write_text("[Desktop Entry]\nExec=/gone/bin/catflap tray --minimized\n")
    assert installs.fix_autostart()
    assert f"Exec={autostart._exec_cmd()} tray --minimized" in f.read_text()
    assert not installs.fix_autostart()          # already right


def test_cli_cleanup(manager, monkeypatch, capsys):
    from catflap import cli
    inst = installs.Install("pipx", "2.0", remove=["pipx", "uninstall", "catflap"])
    monkeypatch.setattr(installs, "tidy_own_leftovers", lambda: [])
    monkeypatch.setattr(installs, "host_runner", lambda: (lambda c: None))
    monkeypatch.setattr(installs, "find", lambda run: [inst])
    monkeypatch.setattr(installs, "current_kind", lambda: "rpm")
    removed = []
    monkeypatch.setattr(installs, "remove", lambda i, run: removed.append(i) or (True, ""))
    assert cli.main(["cleanup"], manager=manager) == 0 and not removed
    assert cli.main(["cleanup", "--yes"], manager=manager) == 0 and removed == [inst]
    assert "Removed CatFlap 2.0: pipx" in capsys.readouterr().out
