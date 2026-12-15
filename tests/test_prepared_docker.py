# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The builder's handoff, the publisher's push, an attestation beside each pushed digest, the verify step and a
consumer, on a registry of this machine, and the build context that docker build gets:

    OV_DOCKER_TESTS=1 uv run pytest tests/test_prepared_docker.py

It needs Docker, the newest C toolchain image pulled from its registry, crane and gh 2.102.0 or later on PATH, and a
registry at localhost:5000, as the job docker of .github/workflows/tests.yaml has. The attestations are the test
authority's (tests/prepared_authority.py), which the verify step accepts only through --test-trusted-root: before the
merge no publisher on main exists to make a real one."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import urllib.request

import pytest

from oss_verify import check as check_tool
from oss_verify import check_build, prepared
from prepared_authority import BUNDLE_TYPE, Authority
from test_builder import docker_ready

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUBLISH = ROOT / ".github" / "scripts" / "prepared-images-publish"
VERIFY = ROOT / ".github" / "scripts" / "prepared-images-verify"
REGISTRY = "localhost:5000"
# The repository of this registry that stands for the package: the producer's export copies the toolchain's blobs into
# it (prepared.export), as the toolchain's own package holds them on ghcr.io.
PACKAGE = f"{REGISTRY}/prepared/images"
OCI_MANIFEST, OCI_INDEX = "application/vnd.oci.image.manifest.v1+json", "application/vnd.oci.image.index.v1+json"


def put_blob(data):
    """Push `data` to PACKAGE as a blob, and return its descriptor's digest and size."""
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    name = PACKAGE.partition("/")[2]
    with urllib.request.urlopen(urllib.request.Request(f"http://{REGISTRY}/v2/{name}/blobs/uploads/", method="POST"),
                                timeout=60) as started:
        location = started.headers["Location"]
    url = location if location.startswith("http") else f"http://{REGISTRY}{location}"
    url += ("&" if "?" in url else "?") + f"digest={digest}"
    urllib.request.urlopen(urllib.request.Request(url, data=data, method="PUT",
                                                  headers={"Content-Type": "application/octet-stream"}), timeout=60)
    return digest, len(data)


def put_manifest(reference, manifest, media_type):
    """Push `manifest` to PACKAGE under `reference`, and return its digest and size."""
    data = json.dumps(manifest).encode()
    name = PACKAGE.partition("/")[2]
    urllib.request.urlopen(urllib.request.Request(f"http://{REGISTRY}/v2/{name}/manifests/{reference}", data=data,
                                                  method="PUT", headers={"Content-Type": media_type}), timeout=60)
    return "sha256:" + hashlib.sha256(data).hexdigest(), len(data)


def attest(subject, bundle):
    """Store `bundle` beside the digest `subject` as actions/attest stores it on ghcr.io, which has no referrers API: a
    manifest of the bundle, and an index of it under the referrers tag sha256-<hex>."""
    subject_size = len(subprocess.run(["crane", "manifest", f"{PACKAGE}@{subject}"], capture_output=True, check=True,
                                      timeout=60).stdout)
    empty, layer = put_blob(b"{}"), put_blob(bundle)
    digest, size = put_manifest("bundle-" + hashlib.sha256(bundle).hexdigest()[:12], {
        "schemaVersion": 2, "mediaType": OCI_MANIFEST, "artifactType": BUNDLE_TYPE,
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": empty[0], "size": empty[1]},
        "layers": [{"mediaType": BUNDLE_TYPE, "digest": layer[0], "size": layer[1]}],
        "subject": {"mediaType": OCI_MANIFEST, "digest": subject, "size": subject_size}}, OCI_MANIFEST)
    put_manifest("sha256-" + subject.removeprefix("sha256:"), {
        "schemaVersion": 2, "mediaType": OCI_INDEX,
        "manifests": [{"mediaType": OCI_MANIFEST, "digest": digest, "size": size, "artifactType": BUNDLE_TYPE}]},
        OCI_INDEX)


@pytest.mark.skipif(os.environ.get("OV_DOCKER_TESTS") != "1" or not docker_ready() or not shutil.which("crane"),
                    reason="set OV_DOCKER_TESTS=1, with Docker, the toolchain image, crane, gh and a registry at "
                           "localhost:5000")
class TestPublication:
    @pytest.fixture(scope="class", autouse=True)
    def set_up_class(self, request, tmp_path_factory):
        cls = request.cls
        cls.work = tmp_path_factory.mktemp("ov-test-prepared")
        cls.toolchain = check_build.newest_toolchain()
        cls.row = next(row for row in prepared.inventory() if row[0].name == "example" and row[2] == cls.toolchain)
        handoff = cls.work / "handoff"
        cls.entries = prepared.produce(REGISTRY, handoff, [cls.row], [])
        assert sorted(entry["kind"] for entry in cls.entries) == ["builder", "project"]
        authority = Authority()
        cls.root = cls.work / "trusted-root.jsonl"
        cls.root.write_text(authority.trusted_root())
        for entry in cls.entries:
            output = cls.work / f"output-{entry['tag']}"
            pushed = subprocess.run([str(PUBLISH), "push", str(handoff), entry["tag"], PACKAGE], capture_output=True,
                                    text=True, timeout=600, env={**os.environ, "GITHUB_OUTPUT": str(output)})
            assert pushed.returncode == 0, pushed.stderr
            assert f"digest={entry['digest']}" in output.read_text().splitlines()
            attest(entry["digest"], authority.bundle(entry["digest"]))
        cls.listed = cls.work / "tags.json"
        cls.listed.write_text(json.dumps(prepared.tags([cls.row], prepared.docker_platform())))

    def verify(self, out):
        done = subprocess.run([str(VERIFY), "--list", str(self.listed), "--out", str(out), "--repository", PACKAGE,
                               "--test-trusted-root", str(self.root)], capture_output=True, text=True, timeout=600)
        assert done.returncode == 0, done.stderr
        return json.loads(out.read_text())

    def test_an_attested_image_is_what_the_builder_and_a_consumer_reuse_and_the_base_is_never_downloaded_again(
            self, monkeypatch):
        accepted = self.verify(self.work / "accepted.json")
        assert sorted((entry["tag"], entry["hash"], entry["digest"]) for entry in accepted) == \
            sorted((entry["tag"], entry["hash"], entry["digest"]) for entry in self.entries)
        for entry in self.entries:
            config = json.loads(subprocess.run(["crane", "config", f"{PACKAGE}@{entry['digest']}"], capture_output=True,
                                               check=True, timeout=60).stdout)
            assert config["config"]["Labels"][prepared.LABEL] == entry["hash"]
        monkeypatch.setattr(prepared, "PACKAGE", PACKAGE)
        # The builder hands over nothing that the verify step accepted.
        assert prepared.produce(REGISTRY, self.work / "again", [self.row], accepted) == []
        # A consumer builds nothing and prepares no builder: the project image comes by the digest of its accepted
        # entry, whether the builder's entry is accepted too or not.
        job, commit, toolchain = self.row
        project = next(entry for entry in self.entries if entry["kind"] == "project")
        (self.work / "project-alone.json").write_text(json.dumps([entry for entry in accepted
                                                                  if entry["tag"] == project["tag"]]))

        # build_builder and build_project are steps of prepared.recipe(): a stand-in for either changes the identity.
        run = check_build.run

        def built(*argv, **kwargs):
            if argv[:2] == ("docker", "build") and "-t" in argv:
                raise AssertionError(f"a consumer whose project image was accepted built an image: {argv}")
            return run(*argv, **kwargs)

        monkeypatch.setattr(check_build, "run", built)
        monkeypatch.setenv(prepared.STORE_ENV, "1")
        for name in ("accepted.json", "project-alone.json"):
            monkeypatch.setenv(prepared.ACCEPTED_ENV, str(self.work / name))
            work = self.work / f"consumer-{name}"
            work.mkdir()
            builder_image, tag = check_tool.prepare(job, commit, work, toolchain)
            try:
                assert builder_image is None, name
                ids = [subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", reference],
                                      capture_output=True, text=True, check=True, timeout=60).stdout.strip()
                       for reference in (tag, f"{PACKAGE}@{project['digest']}")]
                assert ids[0] == ids[1], name
            finally:
                subprocess.run(["docker", "image", "rm", "--force", tag], capture_output=True, timeout=600)
        # The consumer's engine holds the toolchain from its own registry: each of its layers is already there. The
        # project image, whose local tags are gone, is pulled again.
        subprocess.run(["docker", "image", "rm", "--force", f"{PACKAGE}@{project['digest']}"], capture_output=True,
                       timeout=600)
        pulled = subprocess.run(["docker", "pull", f"{PACKAGE}@{project['digest']}"], capture_output=True, text=True,
                                timeout=600)
        assert pulled.returncode == 0, pulled.stderr
        for layer in prepared.manifest_of(self.toolchain)["layers"]:
            short = layer["digest"].removeprefix("sha256:")[:12]
            assert re.search(rf"^{short}: Already exists$", pulled.stdout, re.M), (short, pulled.stdout)

    def test_an_image_attested_for_another_input_hash_is_not_used(self):
        # The builder's image under the project's tag: an attestation of the publisher, but a label of another hash.
        builder, project = (next(entry for entry in self.entries if entry["kind"] == kind)
                            for kind in ("builder", "project"))
        assert subprocess.run(["crane", "tag", f"{PACKAGE}@{builder['digest']}", project["tag"]], capture_output=True,
                              timeout=60).returncode == 0
        try:
            accepted = self.verify(self.work / "moved.json")
            assert project["tag"] not in {entry["tag"] for entry in accepted}
            assert builder["tag"] in {entry["tag"] for entry in accepted}
        finally:
            assert subprocess.run(["crane", "tag", f"{PACKAGE}@{project['digest']}", project["tag"]],
                                  capture_output=True, timeout=60).returncode == 0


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
