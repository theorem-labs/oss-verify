# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The producer's handoff and the publisher's script, on a registry of this machine, as far as a consumer reads them,
and the build context that docker build gets:

    OV_DOCKER_TESTS=1 uv run pytest tests/test_prepared_docker.py

It needs Docker, the newest C toolchain image pulled from its registry, crane and jq on PATH, and a registry at
localhost:5000, as the job docker of .github/workflows/tests.yaml has. The attestation is a stand-in file: GitHub's
verifier of a real one is tests/test_prepared.py's and the after-merge check's, not this file's."""
import json
import os
import pathlib
import re
import shutil
import subprocess

import pytest

from oss_verify import check_build, prepared
from test_builder import docker_ready

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "prepared-images-publish"
REGISTRY = "localhost:5000"
STORE = f"{REGISTRY}/prepared"


@pytest.mark.skipif(os.environ.get("OV_DOCKER_TESTS") != "1" or not docker_ready() or not shutil.which("crane"),
                    reason="set OV_DOCKER_TESTS=1, with Docker, the toolchain image, crane and a registry at "
                           "localhost:5000")
class TestPublication:
    @pytest.fixture(scope="class", autouse=True)
    def set_up_class(self, request, tmp_path_factory):
        cls = request.cls
        cls.work = tmp_path_factory.mktemp("ov-test-prepared")
        cls.toolchain = check_build.newest_toolchain()
        cls.row = next(row for row in prepared.inventory() if row[0].name == "example" and row[2] == cls.toolchain)
        cls.handoff = cls.work / "handoff"
        entries = prepared.produce(STORE, REGISTRY, cls.handoff, [cls.row])
        builder = next(entry for entry in entries if entry["inputs"]["kind"] == "builder")
        cls.inputs, cls.digest = builder["inputs"], builder["digest"]
        cls.hex = builder["key"].removeprefix("sha256:")
        cls.environment = {**os.environ, "REPOSITORY_ID": prepared.PUBLISHER_REPOSITORY_ID, "HEAD_SHA": "c" * 40,
                           "RUN_ID": "7", "RUN_ATTEMPT": "1"}

    def script(self, *arguments):
        return subprocess.run([str(SCRIPT), *map(str, arguments)], env=self.environment, capture_output=True,
                              text=True, timeout=600)

    def test_a_published_record_is_what_a_consumer_reads_and_the_base_is_never_downloaded_again(self, monkeypatch):
        records = self.work / "records"
        staged = self.script("stage", self.handoff, STORE, records)
        assert staged.returncode == 0, staged.stderr
        bundle = self.work / "bundle.json"
        bundle.write_text('{"stand-in": "attestation"}')
        pushed = self.script("records", records, bundle, STORE)
        assert pushed.returncode == 0, pushed.stderr
        record, read_bundle = prepared.read_record(STORE, self.inputs)
        assert read_bundle == bundle.read_bytes()
        assert record == (records / self.hex / "preparation.json").read_bytes()
        image = prepared.accepted_image(record, self.inputs, STORE)
        assert image == f"{STORE}/images@{self.digest}"

        def verify(record, bundle_path):
            assert bundle_path.read_bytes() == bundle.read_bytes()

        monkeypatch.setattr(prepared, "verify", verify)
        reused = self.work / "reused"
        assert prepared.produce(STORE, REGISTRY, reused, [self.row]) == []
        assert json.loads((reused / "prepared.json").read_text()) == []
        # The consumer's engine holds the toolchain from its own registry: each of its layers is already there.
        pulled = subprocess.run(["docker", "pull", image], capture_output=True, text=True, timeout=600)
        assert pulled.returncode == 0, pulled.stderr
        for layer in prepared.manifest_of(self.toolchain)["layers"]:
            short = layer["digest"].removeprefix("sha256:")[:12]
            assert re.search(rf"^{short}: Already exists$", pulled.stdout, re.M), (short, pulled.stdout)
        # Published again, the record stands and no tag moves.
        again = self.script("stage", self.handoff, STORE, self.work / "again")
        assert again.returncode == 0, again.stderr
        assert "the store holds its record" in again.stdout
        assert not (self.work / "again" / self.hex).exists()

    def test_a_tag_that_a_stopped_run_left_stays_and_the_image_is_pushed_by_its_digest(self):
        # A run that stopped between stage and records left images:builder-<key> at another digest and no record.
        store = f"{STORE}-stopped"
        base = f"{STORE}/images:base-{self.toolchain.partition('@sha256:')[2]}"
        tag = f"{store}/images:builder-{self.hex}"

        def digest_of(reference):
            done = subprocess.run(["crane", "digest", reference], capture_output=True, text=True, timeout=600)
            return done.stdout.strip() if done.returncode == 0 else None

        # Each copy stays in this registry, so it mounts the blobs that the producer's export left here.
        for target in (base.replace(STORE, store, 1), tag):
            assert subprocess.run(["crane", "copy", base, target], capture_output=True, timeout=600).returncode == 0
        left = digest_of(tag)
        assert left not in (None, self.digest)
        records = self.work / "stopped"
        staged = self.script("stage", self.handoff, store, records)
        assert staged.returncode == 0, staged.stderr
        assert "a stopped run left" in staged.stdout
        assert digest_of(tag) == left
        assert digest_of(f"{store}/images@{self.digest}") == self.digest
        record = (records / self.hex / "preparation.json").read_bytes()
        assert prepared.accepted_image(record, self.inputs, store) == f"{store}/images@{self.digest}"

    def test_an_image_that_does_not_start_with_the_toolchain_s_blobs_is_refused(self):
        # docker's own push of the builder: its first layers are the toolchain's, recompressed, so a consumer would
        # download them again from the store.
        local = f"{REGISTRY}/prepared/local:builder-{self.hex}"
        handoff = self.work / "recompressed"
        layout = handoff / "layouts" / f"builder-{self.hex}"
        assert subprocess.run(["crane", "pull", "--format", "oci", local, str(layout)], timeout=600).returncode == 0
        digest = subprocess.run(["crane", "digest", local], capture_output=True, text=True, check=True).stdout.strip()
        (handoff / "prepared.json").write_text(json.dumps([{
            "key": prepared.key(self.inputs), "inputs": self.inputs, "toolchain": self.toolchain, "digest": digest,
            "layout": f"layouts/builder-{self.hex}"}]))
        refused = self.script("stage", handoff, f"{STORE}-refused", self.work / "refused")
        assert refused.returncode == 1
        assert "does not start with the layers of" in refused.stderr
        assert subprocess.run(["crane", "digest", f"{STORE}-refused/images:builder-{self.hex}"],
                              capture_output=True).returncode != 0


@pytest.mark.skipif(os.environ.get("OV_DOCKER_TESTS") != "1" or not docker_ready(),
                    reason="set OV_DOCKER_TESTS=1, with Docker and the toolchain image")
def test_a_bytecode_cache_of_the_context_is_in_neither_the_identity_nor_the_image(tmp_path):
    directory = tmp_path / "project"
    (directory / "tool").mkdir(parents=True)
    (directory / "Dockerfile").write_text("ARG BASE_BUILDER\nFROM ${BASE_BUILDER}\nCOPY . /context/\n")
    (directory / "tool" / "helper.py").write_text("VALUE = 1\n")
    clean = prepared.context_hash(directory)
    (directory / "tool" / "__pycache__").mkdir()
    (directory / "tool" / "__pycache__" / "helper.cpython-312.pyc").write_bytes(b"code that no hash holds")
    assert prepared.context_hash(directory) == clean
    job = check_build.Job(name="bytecode", directory=directory, repo="https://example.org/bytecode", ref="main",
                          dockerfile="", builds=["plain"], fuzz_targets=None, language="c")
    tag = f"oss-verify-test/bytecode:{os.getpid()}"
    try:
        check_build.build_project(job, "a" * 40, check_build.newest_toolchain(), tag, tmp_path / "work")
        listed = subprocess.run(["docker", "run", "--rm", "--network=none", "--entrypoint", "find", tag, "/context"],
                                capture_output=True, text=True, timeout=600)
        assert listed.returncode == 0, listed.stderr
        assert "/context/tool/helper.py" in listed.stdout.split()
        assert "__pycache__" not in listed.stdout
    finally:
        subprocess.run(["docker", "image", "rm", "--force", tag], capture_output=True, timeout=600)
