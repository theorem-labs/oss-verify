# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""What .github/scripts/prepared-images-publish fetch takes as the producer's handoff, with a stand-in gh: the one
artifact prepared-images of the producer's run, commit and repository, unexpired, with the digest GitHub recorded. What
stage accepts from that handoff, with a stand-in crane: the layout's digest and the toolchain's blobs at the start of
the image; what it does with a tag that a stopped run left, and with a registry read that fails or answers no manifest.
tests/test_prepared_docker.py runs stage on a real registry. Which commit .github/scripts/on-main, the publishers' first
check, takes as one of main, with a stand-in gh.
uv run pytest tests/test_prepared_publish.py"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import zipfile

import pytest
import yaml

from oss_verify import prepared

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "prepared-images-publish"
TOOLCHAIN = "ghcr.io/example/toolchain@sha256:" + "1" * 64
STORE = "registry.example/prepared"
GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
BASE = [{"mediaType": GZIP, "digest": "sha256:" + "a" * 64, "size": 1000},
        {"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": "sha256:" + "b" * 64, "size": 2000}]
NEW = {"mediaType": GZIP, "digest": "sha256:" + "c" * 64, "size": 30}
# crane, as the script calls it: the manifest of a reference read from stored(), failing as a registry answers a missing
# manifest (MANIFEST_UNKNOWN), or, where <that file>.unreadable exists, as one that does not answer; each call written
# to $FAKE_CRANE/calls. push prints the reference by the layout's one digest, as crane does, whether it pushed to a tag
# or to that digest.
CRANE = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_CRANE/calls"
file="$FAKE_CRANE/$(printf '%s' "$2" | tr '/:@' '___')"
case $1 in
  manifest)
    if [ -f "$file.unreadable" ]; then echo "Error: GET https://$2: TOOMANYREQUESTS: too many requests" >&2; exit 1; fi
    if [ -f "$file" ]; then cat "$file"
    else echo "Error: fetching manifest $2: MANIFEST_UNKNOWN: manifest unknown" >&2; exit 1; fi ;;
  copy) ;;
  push) echo "${3%@*}@$(jq -r '.manifests[0].digest' "$2/index.json")" ;;
  *) exit 9 ;;
esac
"""
# An image manifest that the store holds under some reference: the script takes its digest from these bytes.
HELD = json.dumps({"schemaVersion": 2, "config": {"digest": "sha256:" + "7" * 64}, "layers": [NEW]})


def stored(fake, reference):
    """The file from which the stand-in crane answers for `reference`."""
    return fake / reference.replace("/", "_").replace(":", "_").replace("@", "_")


def blob(directory, data):
    digest = hashlib.sha256(data).hexdigest()
    (directory / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (directory / "blobs" / "sha256" / digest).write_bytes(data)
    return "sha256:" + digest


@pytest.fixture
def handoff(tmp_path, monkeypatch):
    """(the handoff directory, its one entry, a function that runs stage) with the stand-in crane on PATH."""
    if shutil.which("jq") is None:
        pytest.skip("jq is needed: the publisher runs it")
    fake = tmp_path / "crane"
    fake.mkdir()
    (fake / "crane").write_text(CRANE)
    (fake / "crane").chmod(0o755)
    stored(fake, TOOLCHAIN).write_text(json.dumps({"layers": BASE}))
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
    assert prepared.accepted_image(record, entry["inputs"], STORE) == \
        f"{STORE}/images@{entry['digest']}"
    assert json.loads(record)["source"] == {"repository_id": "1429568498", "workflow":
                                            ".github/workflows/prepared-images.yaml", "commit": "f" * 40,
                                            "run_id": 7, "run_attempt": 2}


@pytest.mark.parametrize("fault, said", [
    ("digest", "the layout holds"),
    ("base", "does not start with the layers of"),
    ("index", "is no image with layers"),
    ("record-unread", "is not read: Error: GET"),
    ("tag-unread", "is not read: Error: GET"),
    ("record-not-a-manifest", "answers no image manifest"),
])
def test_a_handoff_that_breaks_a_rule_publishes_nothing(handoff, fault, said):
    directory, entry, stage, fake, records = handoff
    hex_ = entry["key"].removeprefix("sha256:")
    toolchain = stored(fake, TOOLCHAIN)
    if fault == "digest":
        entry = {**entry, "digest": "sha256:" + "9" * 64}
    elif fault == "base":
        toolchain.write_text(json.dumps({"layers": [{**BASE[0], "size": 999}, BASE[1]]}))
    elif fault == "index":
        toolchain.write_text(json.dumps({"manifests": [{"digest": "sha256:" + "8" * 64}]}))
    elif fault == "record-not-a-manifest":
        # A proxy or an error page can answer 200 with HTML: that says nothing of what the store holds.
        stored(fake, f"{STORE}/records:{hex_}").write_text("<html><body>Sign in</body></html>\n")
    else:
        reference = f"{STORE}/records:{hex_}" if fault == "record-unread" else f"{STORE}/images:builder-{hex_}"
        path = stored(fake, reference)
        path.with_name(path.name + ".unreadable").touch()
    done, calls = stage(entry)
    assert done.returncode == 1
    assert said in done.stderr
    assert not any(call.startswith(("copy ", "push ")) for call in calls)
    assert not (records / hex_).exists()


def test_a_tag_that_a_stopped_run_left_stays_and_the_entry_is_published_by_its_digest(handoff):
    # A run that stopped between stage and records left images:<kind>-<key> at another digest and no record.
    directory, entry, stage, fake, records = handoff
    hex_ = entry["key"].removeprefix("sha256:")
    tag = f"{STORE}/images:builder-{hex_}"
    stored(fake, tag).write_text(HELD)
    done, calls = stage(entry)
    assert done.returncode == 0, done.stderr
    assert f"push {directory}/{entry['layout']} {STORE}/images@{entry['digest']}" in calls
    assert not any(call.startswith(f"push {directory}/{entry['layout']} {tag}") for call in calls)
    # held's digest is that of the bytes the registry served, as a registry computes a manifest's digest.
    left = "sha256:" + hashlib.sha256(HELD.encode()).hexdigest()
    assert f"{tag} holds {left} and no record, which a stopped run left" in done.stdout
    record = (records / hex_ / "preparation.json").read_bytes()
    assert prepared.accepted_image(record, entry["inputs"], STORE) == f"{STORE}/images@{entry['digest']}"


def test_an_entry_whose_record_the_store_holds_is_left_as_it_is(handoff):
    _, entry, stage, fake, records = handoff
    hex_ = entry["key"].removeprefix("sha256:")
    stored(fake, f"{STORE}/records:{hex_}").write_text(HELD)
    done, calls = stage(entry)
    assert done.returncode == 0, done.stderr
    assert "the store holds its record" in done.stdout
    assert not any(call.startswith(("copy ", "push ")) for call in calls)
    assert not (records / hex_).exists()


# gh, as fetch calls it: the run's artifact list is $FAKE_GH/page.json through the caller's --jq filter, and the zip of
# artifact <id> is $FAKE_GH/<id>.zip. Any other call fails.
GH = r"""#!/usr/bin/env bash
if [ "$#" = 5 ] && [ "$1" = api ] && [ "$2" = --paginate ] \
    && [ "$3" = "repos/$REPOSITORY/actions/runs/$RUN_ID/artifacts?per_page=100" ] && [ "$4" = --jq ]; then
  exec jq -c "$5" "$FAKE_GH/page.json"
fi
if [ "$#" = 2 ] && [ "$1" = api ]; then
  for archive in "$FAKE_GH"/*.zip; do
    id=${archive##*/}
    if [ "$2" = "repos/$REPOSITORY/actions/artifacts/${id%.zip}/zip" ]; then
      exec cat "$archive"
    fi
  done
fi
exit 9
"""


@pytest.fixture
def artifact(tmp_path, monkeypatch):
    if shutil.which("jq") is None:
        pytest.skip("jq is needed: the publisher runs it")
    fake = tmp_path / "gh"
    fake.mkdir()
    (fake / "gh").write_text(GH)
    (fake / "gh").chmod(0o755)
    files = {"prepared.json": b'[\n {"key": "sha256:' + b"1" * 64 + b'"}\n]\n',
             "layouts/builder-1/index.json": b'{"manifests": []}\n'}
    archive = fake / "42.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        for name, data in files.items():
            zipped.writestr(name, data)
    entry = {"id": 42, "name": "prepared-images", "expired": False,
             "digest": "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest(),
             "workflow_run": {"id": 7, "head_sha": "f" * 40, "repository_id": 1429568498}}
    monkeypatch.setenv("PATH", f"{fake}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_GH", str(fake))
    directory = tmp_path / "download"

    def fetch(*artifacts):
        (fake / "page.json").write_text(json.dumps({"total_count": len(artifacts), "artifacts": artifacts}))
        environment = {**os.environ, "REPOSITORY": "theorem-labs/oss-verify", "RUN_ID": "7", "HEAD_SHA": "f" * 40,
                       "REPOSITORY_ID": "1429568498"}
        return subprocess.run([str(SCRIPT), "fetch", str(directory)], env=environment, capture_output=True, text=True)

    return directory, entry, files, fetch


def test_fetch_downloads_the_run_s_artifact_and_removes_the_archive(artifact):
    directory, entry, files, fetch = artifact
    done = fetch({**entry, "id": 99, "name": "another-artifact"}, entry)
    assert done.returncode == 0, done.stderr
    for name, data in files.items():
        assert (directory / name).read_bytes() == data
    assert not directory.with_suffix(".zip").exists()


@pytest.mark.parametrize("fault, said", [
    ("run", "is not of run"),
    ("head-sha", "is not of run"),
    ("repository", "is not of run"),
    ("expired", "is not of run"),
    ("name", "has not exactly one artifact prepared-images"),
    ("duplicate", "has not exactly one artifact prepared-images"),
    ("digest", "does not have its digest"),
])
def test_fetch_refuses_an_artifact_that_is_not_the_authenticated_handoff(artifact, fault, said):
    directory, entry, _, fetch = artifact
    artifacts = [entry]
    if fault in ("run", "head-sha", "repository"):
        field, value = {"run": ("id", 8), "head-sha": ("head_sha", "e" * 40),
                        "repository": ("repository_id", 1)}[fault]
        entry["workflow_run"][field] = value
    elif fault == "expired":
        entry["expired"] = True
    elif fault == "name":
        entry["name"] = "another-artifact"
    elif fault == "duplicate":
        artifacts.append({**entry, "id": 43})
    else:
        entry["digest"] = "sha256:" + "0" * 64
    done = fetch(*artifacts)
    assert done.returncode == 1
    assert said in done.stderr
    assert not (directory / "prepared.json").exists()


# gh, as on-main calls it: main's commit is $FAKE_MAIN, read by refs/heads/main alone, and the compare of that commit
# with HEAD_SHA answers $FAKE_STATUS. An unset value, and any other call, fails.
ON_MAIN_GH = r"""#!/usr/bin/env bash
set -o pipefail
[ "$#" = 4 ] && [ "$1" = api ] && [ "$3" = --jq ] || exit 9
case $2 in
  "repos/$REPOSITORY/git/ref/heads/main") [ -n "${FAKE_MAIN:-}" ] || exit 1
    printf '{"ref": "refs/heads/main", "object": {"type": "commit", "sha": "%s"}}' "$FAKE_MAIN" ;;
  "repos/$REPOSITORY/compare/${FAKE_MAIN:-}...$HEAD_SHA") [ -n "${FAKE_STATUS:-}" ] || exit 1
    printf '{"status": "%s"}' "$FAKE_STATUS" ;;
  *) exit 9 ;;
esac | jq -r "$4"
"""
MAIN, HEAD = "d" * 40, "f" * 40


@pytest.fixture
def on_main(tmp_path):
    if shutil.which("jq") is None:
        pytest.skip("jq is needed: gh's --jq runs it")
    fake = tmp_path / "gh"
    fake.mkdir()
    (fake / "gh").write_text(ON_MAIN_GH)
    (fake / "gh").chmod(0o755)

    def run(**environment):
        environment = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}",
                       "REPOSITORY": "theorem-labs/oss-verify", "HEAD_SHA": HEAD, "FAKE_MAIN": MAIN, **environment}
        return subprocess.run([str(SCRIPT.parent / "on-main")], env=environment, capture_output=True, text=True)

    return run


@pytest.mark.parametrize("status", ["identical", "behind"])
def test_on_main_passes_main_s_commit_and_each_commit_before_it(on_main, status):
    done = on_main(FAKE_STATUS=status)
    assert done.returncode == 0, done.stderr
    assert f"{HEAD} is on refs/heads/main" in done.stdout


@pytest.mark.parametrize("environment, said", [
    ({"FAKE_STATUS": "ahead"}, "is not on refs/heads/main"),
    ({"FAKE_STATUS": "diverged"}, "is not on refs/heads/main"),
    ({"FAKE_STATUS": ""}, "is not compared with main"),
    ({"FAKE_STATUS": "behind", "FAKE_MAIN": ""}, "refs/heads/main of theorem-labs/oss-verify is not read"),
    ({"FAKE_STATUS": "behind", "HEAD_SHA": "main"}, "is not a full commit id"),
], ids=["a-commit-after-main", "a-commit-beside-main", "no-compare", "no-main", "a-name"])
def test_on_main_refuses_a_commit_that_main_does_not_hold(on_main, environment, said):
    done = on_main(**environment)
    assert done.returncode == 1
    assert said in done.stderr


def test_the_publisher_checks_the_commit_before_it_reads_the_producer_s_run():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "prepared-images-publish.yaml").read_text())
    steps = workflow["jobs"]["publish"]["steps"]

    def where(chosen):
        return [index for index, step in enumerate(steps) if chosen(step)]

    [checkout] = where(lambda step: str(step.get("uses", "")).startswith("actions/checkout@"))
    [check] = where(lambda step: step.get("run", "").strip() == ".github/scripts/on-main")
    # Every other action, and the script's fetch of the producer's artifact, comes after the check.
    later = where(lambda step: "prepared-images-publish fetch" in step.get("run", "")
                  or ("uses" in step and not step["uses"].startswith("actions/checkout@")))
    assert later and checkout < check < min(later)
    assert ".github/scripts/on-main" in steps[checkout]["with"]["sparse-checkout"].split()
    assert "ref" not in steps[checkout]["with"]
