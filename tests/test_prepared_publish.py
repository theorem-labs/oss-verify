# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""What .github/scripts/prepared-images-publish stage accepts from the producer's handoff, with a stand-in crane: the
key that src/oss_verify/prepared.py computes, the layout's digest, and the toolchain's blobs at the start of the image.
tests/test_prepared_docker.py runs it on a real registry.  uv run pytest tests/test_prepared_publish.py"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess

import pytest

from oss_verify import prepared

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "prepared-images-publish"
TOOLCHAIN = "ghcr.io/example/toolchain@sha256:" + "1" * 64
STORE = "registry.example/prepared"
GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
BASE = [{"mediaType": GZIP, "digest": "sha256:" + "a" * 64, "size": 1000},
        {"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": "sha256:" + "b" * 64, "size": 2000}]
NEW = {"mediaType": GZIP, "digest": "sha256:" + "c" * 64, "size": 30}
# crane, as the script calls it: manifest and digest of a reference read from $FAKE_CRANE/<reference with / and : as _>,
# and each call written to $FAKE_CRANE/calls. push prints the layout's one digest, as crane does.
CRANE = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_CRANE/calls"
file="$FAKE_CRANE/$(printf '%s' "$2" | tr '/:@' '___')"
case $1 in
  manifest) [ -f "$file" ] && cat "$file" ;;
  digest) [ -f "$file.digest" ] && cat "$file.digest" ;;
  copy) ;;
  push) echo "$3@$(jq -r '.manifests[0].digest' "$2/index.json")" ;;
  *) exit 9 ;;
esac
"""


def blob(directory, data):
    digest = hashlib.sha256(data).hexdigest()
    (directory / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (directory / "blobs" / "sha256" / digest).write_bytes(data)
    return "sha256:" + digest


@pytest.fixture
def handoff(tmp_path, monkeypatch):
    """(the handoff directory, its one entry, a function that runs stage) with the stand-in crane on PATH."""
    if shutil.which("jq") is None:
        pytest.fail("jq is needed: the publisher runs it")
    fake = tmp_path / "crane"
    fake.mkdir()
    (fake / "crane").write_text(CRANE)
    (fake / "crane").chmod(0o755)
    (fake / TOOLCHAIN.replace("/", "_").replace(":", "_").replace("@", "_")).write_text(json.dumps({"layers": BASE}))
    inputs = {"version": 1, "kind": "builder", "platform": "linux/amd64", "toolchain": TOOLCHAIN,
              "context": "sha256:" + "d" * 64, "recipe": "sha256:" + "e" * 64, "name": "naïve"}
    hex_ = prepared.key(inputs).removeprefix("sha256:")
    directory = tmp_path / "handoff"
    layout = directory / "layouts" / f"builder-{hex_}"
    digest = blob(layout, json.dumps({"layers": BASE + [NEW]}).encode())
    (layout / "index.json").write_text(json.dumps({"manifests": [{"digest": digest}]}))
    entry = {"key": prepared.key(inputs), "inputs": inputs, "toolchain": TOOLCHAIN, "digest": digest,
             "layout": f"layouts/builder-{hex_}"}

    def stage(*entries):
        (directory / "prepared.json").write_text(json.dumps(list(entries)))
        environment = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "FAKE_CRANE": str(fake),
                       "REPOSITORY_ID": "1429568498", "HEAD_SHA": "f" * 40, "RUN_ID": "7", "RUN_ATTEMPT": "2"}
        done = subprocess.run([str(SCRIPT), "stage", str(directory), STORE, str(tmp_path / "records")],
                              env=environment, capture_output=True, text=True)
        calls = (fake / "calls").read_text().splitlines() if (fake / "calls").exists() else []
        return done, calls

    return directory, entry, stage, fake, tmp_path / "records"


def test_a_valid_entry_is_pushed_by_digest_and_its_record_is_what_the_consumer_accepts(handoff):
    directory, entry, stage, _, records = handoff
    done, calls = stage(entry)
    assert done.returncode == 0, done.stderr
    hex_ = entry["key"].removeprefix("sha256:")
    assert f"copy {TOOLCHAIN} {STORE}/images:base-{'1' * 64}" in calls
    assert f"push {directory}/{entry['layout']} {STORE}/images:builder-{hex_}" in calls
    record = (records / hex_ / "preparation.json").read_bytes()
    assert prepared.accepted_image(record, entry["inputs"], STORE, prepared.PUBLISHER) == \
        f"{STORE}/images@{entry['digest']}"
    assert json.loads(record)["source"] == {"repository_id": "1429568498", "workflow":
                                            ".github/workflows/prepared-images.yaml", "commit": "f" * 40,
                                            "run_id": 7, "run_attempt": 2}


@pytest.mark.parametrize("fault, said", [
    ("inputs", "is not the key of its inputs"),
    ("digest", "the layout holds"),
    ("base", "does not start with the layers of"),
    ("index", "is no image with layers"),
    ("moved", "holds sha256:"),
])
def test_a_handoff_that_breaks_a_rule_publishes_nothing(handoff, fault, said):
    directory, entry, stage, fake, records = handoff
    hex_ = entry["key"].removeprefix("sha256:")
    toolchain = fake / TOOLCHAIN.replace("/", "_").replace(":", "_").replace("@", "_")
    if fault == "inputs":
        entry = {**entry, "inputs": {**entry["inputs"], "platform": "linux/arm64"}}
    elif fault == "digest":
        entry = {**entry, "digest": "sha256:" + "9" * 64}
    elif fault == "base":
        toolchain.write_text(json.dumps({"layers": [{**BASE[0], "size": 999}, BASE[1]]}))
    elif fault == "index":
        toolchain.write_text(json.dumps({"manifests": [{"digest": "sha256:" + "8" * 64}]}))
    else:
        name = f"{STORE}/images:builder-{hex_}".replace("/", "_").replace(":", "_")
        (fake / f"{name}.digest").write_text("sha256:" + "7" * 64)
    done, calls = stage(entry)
    assert done.returncode == 1
    assert said in done.stderr
    assert not any(call.startswith(("copy ", "push ")) for call in calls)
    assert not (records / hex_).exists()


def test_an_entry_whose_record_the_store_holds_is_left_as_it_is(handoff):
    _, entry, stage, fake, records = handoff
    hex_ = entry["key"].removeprefix("sha256:")
    (fake / f"{STORE}/records:{hex_}".replace("/", "_").replace(":", "_")).write_text("{}")
    done, calls = stage(entry)
    assert done.returncode == 0, done.stderr
    assert "the store holds its record" in done.stdout
    assert not any(call.startswith(("copy ", "push ")) for call in calls)
    assert not (records / hex_).exists()
