# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The identities of prepared images, the read-only resolver that takes one from the store only when a verified
record names it for the same inputs, and the producer that prepares what the store does not hold:
uv run pytest tests/test_prepared.py

The store here is an HTTP registry in this process. The tests that pass a record through stub the attestation check
(verify); those that test it run GitHub's verifier on a forged bundle, and a stand-in gh for the certificate's ids. No
test here is evidence that a production record is trusted: that is the after-merge check of a real publisher. The
producer's builds and export are stand-ins here: tests/test_prepared_docker.py runs them."""
import contextlib
import dataclasses
import gzip
import hashlib
import http.server
import io
import json
import os
import py_compile
import shutil
import tarfile
import threading

import pytest

from oss_verify import check_build, prepared

TOOLCHAIN = "example.org/toolchain@sha256:" + "1" * 64
BUILDER = "sha256:" + "2" * 64
COMMIT = "a" * 40
PLATFORM = "linux/amd64"
IMAGE_DIGEST = "sha256:" + "5" * 64


@pytest.fixture
def project(tmp_path):
    directory = tmp_path / "project"
    directory.mkdir()
    (directory / "Dockerfile").write_text("ARG BASE_BUILDER\nFROM ${BASE_BUILDER}\nCOPY . /src\n")
    (directory / "build.sh").write_text("#!/bin/sh\ntrue\n")
    (directory / "build.sh").chmod(0o755)
    return check_build.Job(name="demo", directory=directory, repo="https://example.org/demo", ref="main",
                           dockerfile="", builds=["plain"], fuzz_targets=None, language="c")


def identity(job, **changes):
    options = dict(commit=COMMIT, toolchain=TOOLCHAIN, builder=BUILDER, platform=PLATFORM)
    options.update(changes)
    return prepared.project_inputs(job, **options)


def test_context_identity_has_no_runner_paths(project, tmp_path):
    other = tmp_path / "another-run" / "project"
    shutil.copytree(project.directory, other)
    assert identity(project) == identity(dataclasses.replace(project, directory=other))


@pytest.mark.parametrize("change", ["bytes", "mode", "directory-mode", "ignore", "dockerfile-ignore", "symlink"])
def test_actual_context_changes_cannot_reuse_old_preparation(project, change):
    before = identity(project)
    if change == "bytes":
        (project.directory / "build.sh").write_text("#!/bin/sh\nfalse\n")
    elif change == "mode":
        (project.directory / "build.sh").chmod(0o700)
    elif change == "directory-mode":
        (project.directory / "data").mkdir(mode=0o755)
        before = identity(project)
        (project.directory / "data").chmod(0o700)
    elif change == "ignore":
        (project.directory / ".dockerignore").write_text("build.sh\n")
    elif change == "dockerfile-ignore":
        (project.directory / "Dockerfile.dockerignore").write_text("build.sh\n")
    else:
        (project.directory / "link").symlink_to("build.sh")
        before = identity(project)
        (project.directory / "link").unlink()
        (project.directory / "link").symlink_to("Dockerfile")
    assert identity(project) != before


def test_an_import_of_a_module_of_the_context_keeps_its_identity(project):
    module = project.directory / "tool" / "helper.py"
    module.parent.mkdir()
    module.write_text("VALUE = 1\n")
    before = identity(project)
    py_compile.compile(str(module), doraise=True)
    assert (module.parent / "__pycache__").is_dir()
    assert identity(project) == before
    builder = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    cache = check_build.BUILDER_DIR / "__pycache__" / f"layout.control-{os.getpid()}.pyc"
    try:
        py_compile.compile(str(check_build.BUILDER_DIR / "layout.py"), cfile=str(cache), doraise=True)
        assert prepared.builder_inputs(TOOLCHAIN, PLATFORM) == builder
    finally:
        cache.unlink(missing_ok=True)


@pytest.mark.parametrize("changes", [
    {"commit": "b" * 40}, {"toolchain": "example.org/toolchain@sha256:" + "3" * 64},
    {"builder": "sha256:" + "4" * 64}, {"platform": "linux/arm64"},
], ids=["source-pin", "toolchain", "builder", "platform"])
def test_changed_effective_input_cannot_select_old_image(project, changes):
    assert identity(project, **changes) != identity(project)


def test_repository_and_selected_dockerfile_are_inputs(project):
    upstream = dataclasses.replace(project, dockerfile="fuzz/Dockerfile")
    assert identity(upstream) != identity(project)
    assert identity(dataclasses.replace(upstream, dockerfile="other/Dockerfile")) != identity(upstream)
    assert identity(dataclasses.replace(upstream, repo="https://example.org/other")) != identity(upstream)


def test_upstream_lookup_needs_no_source_checkout(project, tmp_path):
    upstream = dataclasses.replace(project, dockerfile="fuzz/Dockerfile", directory=tmp_path / "absent")
    assert identity(upstream) == identity(dataclasses.replace(upstream, directory=project.directory))


def test_compilation_selection_does_not_change_preparation(project):
    assert identity(dataclasses.replace(project, builds=["ubsan", "asan"], fuzz_targets=["other"])) == identity(project)


def test_unpinned_inputs_are_ineligible(project):
    for changes in ({"commit": "main"}, {"toolchain": "example.org/toolchain:latest"}, {"builder": "local:tag"}):
        assert identity(project, **changes) is None
    assert prepared.builder_inputs("example.org/toolchain:latest", PLATFORM) is None


def test_private_source_is_ineligible_even_with_no_token(project):
    for repo in ("https://github.com/theorem-labs/model-gateway",
                 "https://github.com/theorem-labs/theorem-cli-internal.git/"):
        assert identity(dataclasses.replace(project, repo=repo)) is None


def test_builder_and_recipe_changes_invalidate(project, tmp_path, monkeypatch):
    builder = tmp_path / "builder"
    builder.mkdir()
    (builder / "Dockerfile").write_text("FROM toolchain\n")
    monkeypatch.setattr(check_build, "BUILDER_DIR", builder)
    before = prepared.builder_inputs(TOOLCHAIN, PLATFORM), identity(project)
    (builder / "Dockerfile").write_text("FROM other\n")
    assert prepared.builder_inputs(TOOLCHAIN, PLATFORM) != before[0]

    def build_project(job, commit, builder, tag, work, token=None):
        return check_build.run("docker", "build", "--no-cache", "-t", tag, str(job.directory))

    monkeypatch.setattr(check_build, "build_project", build_project)
    assert identity(project) != before[1]


def test_each_inventory_row_is_a_public_pinned_preparation_of_a_directory_here():
    rows = prepared.inventory()
    assert rows
    for job, commit, toolchain in rows:
        assert job.directory.is_dir(), job.directory
        assert prepared.project_inputs(job, commit=commit, toolchain=toolchain, builder=BUILDER,
                                       platform=PLATFORM) is not None, job.name


class Registry(http.server.ThreadingHTTPServer):
    """An OCI registry's read side for `paths` ({/v2/... path: (content type, bytes)}), which asks each client for an
    anonymous bearer token first, as Artifact Registry does."""

    def __init__(self):
        self.paths, self.requests = {}, []
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def store(self):
        return f"127.0.0.1:{self.server_address[1]}/prepared"

    def add_record(self, files):
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w") as archive:
            for name, data in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        blob = gzip.compress(layer.getvalue())
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        return blob, digest

    def hold(self, inputs, record, bundle=b"{}", extra=None):
        blob, digest = self.add_record({prepared.RECORD: record, prepared.BUNDLE: bundle, **(extra or {})})
        manifest = {"schemaVersion": 2, "mediaType": prepared.MANIFEST_TYPES[0],
                    "layers": [{"mediaType": prepared.GZIP_LAYERS[0], "digest": digest, "size": len(blob)}]}
        self.paths[f"/v2/prepared/records/manifests/{prepared.key(inputs)[7:]}"] = (
            prepared.MANIFEST_TYPES[0], json.dumps(manifest).encode())
        self.paths[f"/v2/prepared/records/blobs/{digest}"] = ("application/octet-stream", blob)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path.startswith("/token"):
            return self.answer(200, "application/json", b'{"token": "anonymous"}')
        if self.headers.get("Authorization") != "Bearer anonymous":
            self.send_response(401)
            self.send_header("WWW-Authenticate", f'Bearer realm="http://127.0.0.1:{self.server.server_address[1]}'
                                                 '/token",service="test",scope="repository:prepared/records:pull"')
            self.end_headers()
            return
        content_type, body = self.server.paths.get(self.path, (None, None))
        if body is None:
            return self.answer(404, "text/plain", b"not found")
        self.answer(200, content_type, body)

    def answer(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def registry():
    server = Registry()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def record_of(inputs, store, **changes):
    record = {"version": prepared.VERSION, "inputs": inputs, "image": f"{store}/images@{IMAGE_DIGEST}",
              "source": {"repository_id": prepared.PUBLISHER.repository_id, "commit": COMMIT}}
    record.update(changes)
    return json.dumps(record).encode()


@pytest.fixture
def docker(monkeypatch):
    """The docker commands that check_build.run would run, with each answered 0; and no attestation check."""
    commands = []
    monkeypatch.setattr(check_build, "run", lambda *argv, **options: commands.append(argv) or 0)
    monkeypatch.setattr(prepared, "verify", lambda record, bundle, signer: None)
    return commands


def test_a_verified_record_for_the_same_inputs_is_pulled_by_digest(project, registry, docker, tmp_path):
    inputs = identity(project)
    registry.hold(inputs, record_of(inputs, registry.store))
    with contextlib.redirect_stdout(io.StringIO()):
        assert prepared.resolve(inputs, "local:tag", registry.store, tmp_path)
    image = f"{registry.store}/images@{IMAGE_DIGEST}"
    assert docker == [("docker", "pull", inputs["toolchain"]), ("docker", "pull", image),
                      ("docker", "tag", image, "local:tag")]
    assert "/token?service=test&scope=repository%3Aprepared%2Frecords%3Apull" in registry.requests


@pytest.mark.parametrize("case", ["other-inputs", "outside-the-store", "a-tag", "other-repository", "extra-file",
                                  "no-record", "layer-not-object", "corrupt-gzip"])
def test_an_ineligible_or_missing_record_leaves_local_preparation(project, registry, docker, tmp_path, case):
    inputs = identity(project)
    other = identity(project, commit="b" * 40)
    records = {
        "other-inputs": record_of(other, registry.store),
        "outside-the-store": record_of(inputs, registry.store, image=f"evil.example/prepared/images@{IMAGE_DIGEST}"),
        "a-tag": record_of(inputs, registry.store, image=f"{registry.store}/images:latest"),
        "other-repository": record_of(inputs, registry.store, source={"repository_id": "1", "commit": COMMIT}),
    }
    manifest_path = f"/v2/prepared/records/manifests/{prepared.key(inputs)[7:]}"
    if case == "extra-file":
        registry.hold(inputs, record_of(inputs, registry.store), extra={"run.sh": b"#!/bin/sh\n"})
    elif case == "layer-not-object":
        registry.paths[manifest_path] = (prepared.MANIFEST_TYPES[0], json.dumps({"layers": ["a layer"]}).encode())
    elif case == "corrupt-gzip":
        blob = gzip.compress(b"x" * 100)[:-12]
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        registry.paths[manifest_path] = (prepared.MANIFEST_TYPES[0], json.dumps(
            {"layers": [{"mediaType": prepared.GZIP_LAYERS[0], "digest": digest, "size": len(blob)}]}).encode())
        registry.paths[f"/v2/prepared/records/blobs/{digest}"] = ("application/octet-stream", blob)
    elif case != "no-record":
        registry.hold(inputs, records[case])
    with contextlib.redirect_stdout(io.StringIO()) as said:
        assert not prepared.resolve(inputs, "local:tag", registry.store, tmp_path)
    assert docker == []
    assert "preparing it here" in said.getvalue()


def test_github_s_verifier_refuses_a_forged_bundle(project, registry, tmp_path):
    if shutil.which("gh") is None:
        pytest.fail("gh is needed: it is the verifier of every consumer")
    inputs = identity(project)
    registry.hold(inputs, record_of(inputs, registry.store), bundle=b'{"mediaType": "application/vnd.dev.sigstore'
                                                                     b'.bundle.v0.3+json"}')
    with pytest.raises(prepared.Rejected, match="gh attestation verify refused it"):
        prepared.lookup(inputs, registry.store, tmp_path)


@pytest.fixture
def publisher_certificate(tmp_path, monkeypatch):
    """A stand-in gh whose attestation verify gives the publisher's certificate; call it to change that certificate."""
    certificate = {"sourceRepositoryIdentifier": prepared.PUBLISHER.repository_id,
                   "sourceRepositoryOwnerIdentifier": prepared.PUBLISHER.owner_id,
                   "buildTrigger": prepared.PUBLISHER.trigger, "runnerEnvironment": "github-hosted"}
    tool = tmp_path / "bin"
    tool.mkdir()
    answer = tmp_path / "answer.json"
    gh = tool / "gh"
    gh.write_text(f'#!/bin/sh\n[ "$1 $2" = "attestation verify" ] || exit 9\ncat "{answer}"\n')
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool}{os.pathsep}{os.environ['PATH']}")

    def write(**changes):
        answer.write_text(json.dumps([{"verificationResult": {"signature": {
            "certificate": {**certificate, **changes}}}}]))

    write()
    return write


@pytest.mark.parametrize("field, value", [("sourceRepositoryIdentifier", "1"), ("sourceRepositoryOwnerIdentifier", "2"),
                                          ("buildTrigger", "pull_request"), ("runnerEnvironment", "self-hosted")])
def test_a_certificate_of_another_repository_trigger_or_runner_is_refused(tmp_path, publisher_certificate, field,
                                                                          value):
    prepared.verify(tmp_path / "r", tmp_path / "b", prepared.PUBLISHER)
    publisher_certificate(**{field: value})
    with pytest.raises(prepared.Rejected, match="not the publisher's"):
        prepared.verify(tmp_path / "r", tmp_path / "b", prepared.PUBLISHER)


def test_a_hit_for_a_repository_s_own_dockerfile_clones_and_builds_nothing(project, registry, docker, tmp_path,
                                                                           monkeypatch):
    upstream = dataclasses.replace(project, dockerfile="fuzz/Dockerfile", directory=tmp_path / "absent")
    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    for name in ("clone", "build_builder", "build_project"):
        monkeypatch.setattr(check_build, name, lambda *args, **kwargs: pytest.fail(f"{name} ran on a hit"))
    builder_inputs = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    project_inputs = prepared.project_inputs(upstream, commit=COMMIT, toolchain=TOOLCHAIN,
                                             builder=prepared.key(builder_inputs), platform=PLATFORM)
    for inputs in (builder_inputs, project_inputs):
        registry.hold(inputs, record_of(inputs, registry.store))
    with contextlib.redirect_stdout(io.StringIO()):
        assert prepared.prepare(upstream, COMMIT, tmp_path, TOOLCHAIN, "project:tag", store=registry.store) == \
            check_build.builder_tag(TOOLCHAIN)
    assert [command[:2] for command in docker] == [("docker", "pull"), ("docker", "pull"), ("docker", "tag")] * 2


def test_a_private_project_is_built_here_with_its_token(project, registry, docker, tmp_path, monkeypatch):
    private = dataclasses.replace(project, repo="https://github.com/theorem-labs/cjson-ossv267")
    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    built = []
    monkeypatch.setattr(check_build, "build_builder", lambda toolchain: built.append("builder"))
    monkeypatch.setattr(check_build, "build_project",
                        lambda job, commit, builder, tag, work, token=None: built.append(("project", token)))
    with contextlib.redirect_stdout(io.StringIO()):
        prepared.prepare(private, COMMIT, tmp_path, TOOLCHAIN, "project:tag", token="t0ken", store=registry.store)
    assert built == ["builder", ("project", "t0ken")]
    assert not any("/records/manifests/" in path and path.endswith(prepared.key(identity(project))[7:])
                   for path in registry.requests)


def test_with_no_store_nothing_is_read_and_both_images_are_built(project, tmp_path, monkeypatch):
    monkeypatch.delenv(prepared.STORE_ENV, raising=False)
    monkeypatch.setattr(prepared, "docker_platform", lambda: pytest.fail("docker was asked with no store"))
    built = []
    monkeypatch.setattr(check_build, "build_builder", lambda toolchain: built.append("builder"))
    monkeypatch.setattr(check_build, "build_project",
                        lambda job, commit, builder, tag, work, token=None: built.append("project"))
    prepared.prepare(project, COMMIT, tmp_path, TOOLCHAIN, "project:tag")
    assert built == ["builder", "project"]


@pytest.fixture
def producer(monkeypatch):
    """(the images that the stand-in builds made, by tag; what the stand-in export wrote, by layout), with docker's
    platform and its pull of the toolchain answered."""
    images, exported = {}, {}

    def build_builder(toolchain):
        tag = check_build.builder_tag(toolchain)
        images[tag] = {"kind": "builder", "toolchain": toolchain}
        return tag

    def build_project(job, commit, builder, tag, work, token=None):
        images[tag] = {"kind": "project", "name": job.name, "repository": job.repo, "commit": commit,
                       "builder": builder}

    def export(tag, toolchain, name, registry, layout):
        manifest = json.dumps({"schemaVersion": 2, "mediaType": prepared.MANIFEST_TYPES[0], "layers": [],
                               "annotations": {"image": json.dumps(images[tag], sort_keys=True)}}).encode()
        digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
        (layout / "blobs" / "sha256" / digest.removeprefix("sha256:")).write_bytes(manifest)
        (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
        (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [
            {"mediaType": prepared.MANIFEST_TYPES[0], "digest": digest, "size": len(manifest)}]}))
        exported[layout] = {"tag": tag, "toolchain": toolchain, "registry": registry}
        return digest

    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    monkeypatch.setattr(check_build, "run", lambda *args, **kwargs: 0)
    monkeypatch.setattr(check_build, "build_builder", build_builder)
    monkeypatch.setattr(check_build, "build_project", build_project)
    monkeypatch.setattr(prepared, "export", export)
    return images, exported


def assert_handoff(out, entries, exported):
    """out/prepared.json is `entries`, and each entry names the layout that export wrote for it."""
    assert json.loads((out / "prepared.json").read_text()) == entries
    assert {out / entry["layout"] for entry in entries} == set(exported)
    for entry in entries:
        assert entry["key"] == prepared.key(entry["inputs"])
        assert entry["layout"] == f"layouts/{entry['inputs']['kind']}-{entry['key'].removeprefix('sha256:')}"
        assert entry["toolchain"] == entry["inputs"]["toolchain"] == TOOLCHAIN
        layout = out / entry["layout"]
        assert exported[layout]["toolchain"] == TOOLCHAIN
        assert exported[layout]["registry"] == "localhost:5000"
        index = json.loads((layout / "index.json").read_text())
        assert [manifest["digest"] for manifest in index["manifests"]] == [entry["digest"]]


def test_produce_leaves_authenticated_held_images_unbuilt(project, registry, producer, publisher_certificate, tmp_path):
    images, exported = producer
    builder = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    for inputs in (builder, identity(project, builder=prepared.key(builder))):
        registry.hold(inputs, record_of(inputs, registry.store))
    out = tmp_path / "out"
    entries = prepared.produce(registry.store, "localhost:5000", out, [(project, COMMIT, TOOLCHAIN)])
    assert entries == []
    assert images == {}
    assert exported == {}
    assert_handoff(out, entries, exported)


def test_produce_prepares_held_images_whose_certificate_names_another_repository(
        project, registry, producer, publisher_certificate, tmp_path):
    images, exported = producer
    builder = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    project_inputs = identity(project, builder=prepared.key(builder))
    for inputs in (builder, project_inputs):
        registry.hold(inputs, record_of(inputs, registry.store))
    publisher_certificate(sourceRepositoryIdentifier="1")
    out = tmp_path / "out"
    entries = prepared.produce(registry.store, "localhost:5000", out, [(project, COMMIT, TOOLCHAIN)])
    assert [entry["inputs"] for entry in entries] == [builder, project_inputs]
    assert sorted(image["kind"] for image in images.values()) == ["builder", "project"]
    assert {image["tag"] for image in exported.values()} == set(images)
    assert_handoff(out, entries, exported)


def test_produce_builds_and_exports_both_images_into_an_empty_store(project, registry, producer, tmp_path):
    images, exported = producer
    builder = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    out = tmp_path / "out"
    entries = prepared.produce(registry.store, "localhost:5000", out, [(project, COMMIT, TOOLCHAIN)])
    assert [entry["inputs"] for entry in entries] == [builder, identity(project, builder=prepared.key(builder))]
    assert_handoff(out, entries, exported)
    builder_tag = check_build.builder_tag(TOOLCHAIN)
    project_tag = exported[out / entries[1]["layout"]]["tag"]
    assert images == {
        builder_tag: {"kind": "builder", "toolchain": TOOLCHAIN},
        project_tag: {"kind": "project", "name": project.name, "repository": project.repo, "commit": COMMIT,
                      "builder": builder_tag}}
    assert {image["tag"] for image in exported.values()} == set(images)


def test_produce_exports_only_the_missing_project(project, registry, producer, publisher_certificate, tmp_path):
    images, exported = producer
    builder = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    registry.hold(builder, record_of(builder, registry.store))
    out = tmp_path / "out"
    entries = prepared.produce(registry.store, "localhost:5000", out, [(project, COMMIT, TOOLCHAIN)])
    assert [entry["inputs"] for entry in entries] == [identity(project, builder=prepared.key(builder))]
    assert [images[image["tag"]]["kind"] for image in exported.values()] == ["project"]
    assert_handoff(out, entries, exported)


def test_produce_exports_one_builder_for_two_projects(project, registry, producer, tmp_path):
    images, exported = producer
    other = dataclasses.replace(project, name="other", repo="https://example.org/other")
    builder = prepared.builder_inputs(TOOLCHAIN, PLATFORM)
    out = tmp_path / "out"
    entries = prepared.produce(registry.store, "localhost:5000", out,
                               [(project, COMMIT, TOOLCHAIN), (other, COMMIT, TOOLCHAIN)])
    assert [entry["inputs"] for entry in entries] == [
        builder, identity(project, builder=prepared.key(builder)), identity(other, builder=prepared.key(builder))]
    assert len({entry["key"] for entry in entries}) == 3
    assert sorted(images[image["tag"]]["kind"] for image in exported.values()) == ["builder", "project", "project"]
    assert {image["name"] for image in images.values() if image["kind"] == "project"} == {"demo", "other"}
    assert_handoff(out, entries, exported)


@pytest.mark.parametrize("fault", ["unpinned-toolchain", "private-repository"])
def test_produce_refuses_ineligible_entries_without_exporting(project, registry, producer, tmp_path, fault):
    images, exported = producer
    toolchain = TOOLCHAIN
    if fault == "unpinned-toolchain":
        toolchain = "example.org/toolchain:latest"
    else:
        project = dataclasses.replace(project, repo="https://github.com/theorem-labs/model-gateway")
    out = tmp_path / "out"
    with pytest.raises(check_build.Failed, match="not eligible for the public store"):
        prepared.produce(registry.store, "localhost:5000", out, [(project, COMMIT, toolchain)])
    assert images == {}
    assert exported == {}
    assert not (out / "prepared.json").exists()
