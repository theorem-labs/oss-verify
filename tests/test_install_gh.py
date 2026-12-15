# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""Tests for .github/scripts/install-gh, which installs the gh that .github/scripts/prepared-images-verify needs:
uv run pytest tests/test_install_gh.py

Each runs the script with a stand-in curl, which writes for the URL it is given a release archive of cli/cli's layout
(gh_<version>_linux_amd64/bin/gh) whose gh is a stand-in. That archive's SHA-256 is not the script's pin, so the
script must install nothing from it. The control runs a copy of the script without its check of the SHA-256: the same
archive then goes first on the job's PATH, so the refusal is the check's alone.
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "install-gh"
# curl -o <file> ... <url>: the archive that <url> names, as cli/cli's release holds it, with a stand-in gh.
STAND_IN_CURL = f"""#!{sys.executable}
import io, os, sys, tarfile
out, url = sys.argv[sys.argv.index("-o") + 1], sys.argv[-1]
top = url.rsplit("/", 1)[1].removesuffix(".tar.gz")
gh = b'#!/bin/sh\\necho "gh version stand-in"\\n'
with tarfile.open(out, "w:gz") as archive:
    info = tarfile.TarInfo(f"{{top}}/bin/gh")
    info.size, info.mode = len(gh), 0o755
    archive.addfile(info, io.BytesIO(gh))
with open(os.environ["CURL_LOG"], "a") as log:
    log.write(url + "\\n")
"""


def install(tmp_path, script=SCRIPT):
    """Run `script` as a step of a job: RUNNER_TEMP and GITHUB_PATH of its own, and the stand-in curl first on PATH.
    Return its exit status, its output, the lines it added to GITHUB_PATH and the URLs it fetched."""
    bin, temp, path, log = tmp_path / "bin", tmp_path / "runner-temp", tmp_path / "github-path", tmp_path / "curl-log"
    bin.mkdir()
    temp.mkdir()
    path.write_text("")
    (bin / "curl").write_text(STAND_IN_CURL)
    (bin / "curl").chmod(0o755)
    run = subprocess.run([str(script)], capture_output=True, text=True, timeout=60,
                         env={**os.environ, "PATH": f"{bin}{os.pathsep}{os.environ['PATH']}", "RUNNER_TEMP": str(temp),
                              "GITHUB_PATH": str(path), "CURL_LOG": str(log)})
    fetched = log.read_text().splitlines() if log.exists() else []
    return run.returncode, run.stdout + run.stderr, path.read_text().splitlines(), fetched


def test_an_archive_that_is_not_the_pinned_one_installs_nothing(tmp_path):
    code, out, added, fetched = install(tmp_path)
    assert len(fetched) == 1, (fetched, out)
    assert code != 0, out
    assert added == [], out
    assert not [path for path in (tmp_path / "runner-temp").rglob("gh") if path.is_file()], out


def test_control_install_gh_without_its_check_puts_the_archives_gh_first_on_path(tmp_path):
    text = SCRIPT.read_text()
    [check] = [line for line in text.splitlines(keepends=True) if "sha256sum -c" in line]
    unchecked = tmp_path / "install-gh"
    unchecked.write_text(text.replace(check, ""))
    unchecked.chmod(0o755)
    code, out, added, _ = install(tmp_path, unchecked)
    assert code == 0, out
    [directory] = added
    gh = pathlib.Path(directory) / "gh"
    assert subprocess.run([str(gh), "--version"], capture_output=True, text=True).stdout == "gh version stand-in\n"
