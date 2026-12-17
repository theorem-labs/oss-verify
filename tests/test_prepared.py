# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The identities of prepared images; the consumer, which takes an image only from an entry of the verify step's
accepted file whose tag and input hash are its own, by the entry's digest; and the producer, which prepares and hands
over each image that the verify step did not accept:
uv run pytest tests/test_prepared.py

The accepted file here is the test's own, in the form that .github/scripts/prepared-images-verify writes; that step's
checks of origin are tests/test_prepared_verify.py's. docker, crane and the builds are stand-ins that record what they
are asked: tests/test_prepared_docker.py runs the real ones."""
import contextlib
import dataclasses
import hashlib
import io
import json
import os
import pathlib
import py_compile
import shutil
import stat

import pytest

from oss_verify import check_build, prepared

TOOLCHAIN = "example.org/toolchain@sha256:" + "1" * 64
BUILDER = "sha256:" + "2" * 64
COMMIT = "a" * 40
PLATFORM = "linux/amd64"
PACKAGE = "ghcr.io/theorem-labs/oss-fuzz-theorems-toolchain"
BUILDER_DIGEST = "sha256:" + "6" * 64
PROJECT_DIGEST = "sha256:" + "7" * 64
# The builder tag that only the run of the project image "project:tag" holds.
RUN_BUILDER = "project:tag-builder"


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
    made = not cache.parent.exists()
    try:
        py_compile.compile(str(check_build.BUILDER_DIR / "layout.py"), cfile=str(cache), doraise=True)
        assert prepared.builder_inputs(TOOLCHAIN, PLATFORM) == builder
    finally:
        cache.unlink(missing_ok=True)
        if made:
            cache.parent.rmdir()


def listing(directory):
    """{relative path: (kind, permission bits, bytes or link text)} of each entry under `directory`."""
    entries = {}
    for path in sorted(pathlib.Path(directory).rglob("*")):
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            what = ("link", os.readlink(path))
        elif stat.S_ISDIR(mode):
            what = ("directory", None)
        else:
            what = ("file", path.read_bytes())
        entries[str(path.relative_to(directory))] = (what[0], stat.S_IMODE(mode), what[1])
    return entries


@pytest.mark.parametrize("build", ["builder", "project"])
def test_docker_build_gets_the_hashed_context_and_no_bytecode_cache(project, tmp_path, monkeypatch, build):
    context = project.directory
    (context / "build.sh").chmod(0o750)
    (context / "data").mkdir(mode=0o700)
    (context / "data" / "seed").write_bytes(b"\0\1")
    (context / "link").symlink_to("build.sh")
    (context / ".dockerignore").write_text("data/ignored\n")
    (context / "Dockerfile.dockerignore").write_text("data/ignored\n")
    module = context / "tool" / "helper.py"
    module.parent.mkdir()
    module.write_text("VALUE = 1\n")
    py_compile.compile(str(module), doraise=True)
    (context / "__pycache__").mkdir()
    (context / "__pycache__" / "stray.pyc").write_bytes(b"code that no hash holds")
    hashed = prepared.context_hash(context)
    without = {path: entry for path, entry in listing(context).items()
               if "__pycache__" not in pathlib.Path(path).parts}
    assert len(without) < len(listing(context))
    sent = []

    def run(*argv, **options):
        directory = pathlib.Path(argv[-1])
        sent.append((prepared.context_hash(directory), listing(directory), argv))
        return 0

    monkeypatch.setattr(check_build, "run", run)
    work = tmp_path / "work"
    with contextlib.redirect_stdout(io.StringIO()):
        if build == "builder":
            monkeypatch.setattr(check_build, "BUILDER_DIR", context)
            monkeypatch.setattr(check_build, "CACHE", tmp_path / "cache")
            monkeypatch.setattr(check_build, "require_buildkit", lambda: None)
            check_build.build_builder(TOOLCHAIN, work=work)
        else:
            check_build.build_project(project, COMMIT, BUILDER, "local:tag", work)
    [(sent_hash, sent_listing, argv)] = sent
    assert sent_hash == hashed
    assert sent_listing == without
    # The copy is in the run's own directory, which a Docker client with a private /tmp still reads, and is gone
    # once the build ends.
    assert pathlib.Path(argv[-1]).parent.parent == work
    assert not pathlib.Path(argv[-1]).exists()
    if build == "project":
        assert argv[argv.index("-f") + 1] == str(pathlib.Path(argv[-1]) / "Dockerfile")
    # A local build imports no registry cache: a cache carries no attestation, and anyone who can push a tag can
    # write one.
    assert not any(argument.startswith("--cache-from") for argument in argv)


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
    rebuilt = identity(project)
    assert rebuilt != before[1]

    def export(tag, toolchain, name, registry, layout, input_hash):
        return "sha256:" + "0" * 64

    # The producer's export rewrites each published image, so a change to it is a change of how the image is made.
    monkeypatch.setattr(prepared, "export", export)
    assert identity(project) != rebuilt


def test_each_inventory_row_is_a_public_pinned_preparation_of_a_directory_here():
    rows = prepared.inventory()
    assert rows
    for job, commit, toolchain in rows:
        assert job.directory.is_dir(), job.directory
        assert prepared.project_inputs(job, commit=commit, toolchain=toolchain, builder=BUILDER,
                                       platform=PLATFORM) is not None, job.name


def hash_of(inputs):
    """The input hash of `inputs`, as the contract states it: the SHA-256 of their canonical JSON."""
    canonical = json.dumps(inputs, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def tag_for(inputs):
    return f"prepared-{inputs['kind']}-{hash_of(inputs).removeprefix('sha256:')}"


def entry(inputs, digest, **changes):
    """The accepted file's entry of `inputs`' tag and hash, as the verify step writes it."""
    return {"tag": tag_for(inputs), "hash": hash_of(inputs), "digest": digest, **changes}


def pair(job, toolchain=TOOLCHAIN):
    """(builder inputs, project inputs) of `job` at COMMIT, on the builder of `toolchain`."""
    builder = prepared.builder_inputs(toolchain, PLATFORM)
    return builder, prepared.project_inputs(job, commit=COMMIT, toolchain=toolchain, builder=hash_of(builder),
                                            platform=PLATFORM)


def pulled(digest, tag):
    """The commands that pull the package's image `digest` and tag it `tag`."""
    image = f"{PACKAGE}@{digest}"
    return [("timeout", str(prepared.PULL_SECONDS), "docker", "pull", image), ("docker", "tag", image, tag)]


class Docker:
    """check_build.run's stand-in: it records each command and answers 0, or 1 for a command of `refused`."""

    def __init__(self):
        self.commands, self.refused = [], set()

    def __call__(self, *argv, **options):
        self.commands.append(argv)
        return int(argv in self.refused)


@pytest.fixture
def docker(monkeypatch):
    stand_in = Docker()
    monkeypatch.setattr(check_build, "run", stand_in)
    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    return stand_in


@pytest.fixture
def builds(monkeypatch):
    """The builds that ran, in order: ("builder", toolchain, the run's own tag) and ("project", builder tag, tag,
    token). An image's id is "id of <tag>"."""
    made = []
    monkeypatch.setattr(check_build, "build_builder", lambda toolchain, work, own=None:
                        made.append(("builder", toolchain, own)))
    monkeypatch.setattr(check_build, "build_project", lambda job, commit, builder, tag, work, token=None:
                        made.append(("project", builder, tag, token)))
    monkeypatch.setattr(check_build, "image_id", lambda tag: f"id of {tag}")
    return made


@pytest.fixture
def reuse(tmp_path, monkeypatch):
    """Turn reuse on and name the accepted file; call it with the file's entries to write them."""
    path = tmp_path / "accepted.json"
    monkeypatch.setenv("OSS_VERIFY_PREPARED_STORE", "1")
    monkeypatch.setenv("OSS_VERIFY_PREPARED_ACCEPTED", str(path))

    def write(*entries):
        path.write_text(json.dumps(list(entries)))
        return path

    return write


@pytest.mark.parametrize("builder_accepted", [True, False], ids=["both-accepted", "project-alone-accepted"])
def test_an_accepted_project_image_is_pulled_by_digest_and_no_builder_is_prepared(
        project, tmp_path, docker, builds, reuse, monkeypatch, builder_accepted):
    upstream = dataclasses.replace(project, dockerfile="fuzz/Dockerfile", directory=tmp_path / "absent")
    monkeypatch.setattr(check_build, "clone", lambda *args, **kwargs: pytest.fail("a hit cloned the source"))
    builder, project_inputs = pair(upstream)
    reuse(*[entry(builder, BUILDER_DIGEST)][:builder_accepted], entry(project_inputs, PROJECT_DIGEST))
    with contextlib.redirect_stdout(io.StringIO()):
        builder_image = prepared.prepare(upstream, COMMIT, tmp_path, TOOLCHAIN, "project:tag")
    # The accepted image stands on the builder that the publisher used, whose digest need not be the builder entry's.
    assert builder_image is None
    assert docker.commands == pulled(PROJECT_DIGEST, "project:tag")
    assert builds == []


@pytest.mark.parametrize("case", ["other-hash", "other-kind", "local-image-under-the-tag", "no-file", "missing-file",
                                  "switch-off", "failed-pull", "failed-tag"])
def test_an_image_with_no_usable_accepted_entry_of_its_tag_and_hash_is_built_here(project, tmp_path, docker, builds,
                                                                                reuse, monkeypatch, capsys, case):
    builder, project_inputs = pair(project)
    entries = [entry(builder, BUILDER_DIGEST), entry(project_inputs, PROJECT_DIGEST)]
    if case == "other-hash":
        # A tag that a pull request moved to an image that main built for other inputs: its label is theirs.
        entries = [dict(found, hash="sha256:" + "9" * 64) for found in entries]
    elif case == "other-kind":
        entries = [dict(entries[0], tag=entries[0]["tag"].replace("builder", "project")),
                   dict(entries[1], tag=entries[1]["tag"].replace("project", "builder"))]
    elif case == "local-image-under-the-tag":
        # The stand-in docker answers 0 to anything: a pull or an inspect of the tag would find an image.
        entries = []
    elif case == "failed-pull":
        docker.refused = {pulled(BUILDER_DIGEST, RUN_BUILDER)[0], pulled(PROJECT_DIGEST, "project:tag")[0]}
    elif case == "failed-tag":
        docker.refused = {pulled(BUILDER_DIGEST, RUN_BUILDER)[1], pulled(PROJECT_DIGEST, "project:tag")[1]}
    path = reuse(*entries)
    if case == "no-file":
        monkeypatch.delenv("OSS_VERIFY_PREPARED_ACCEPTED")
    elif case == "missing-file":
        path.unlink()
    elif case == "switch-off":
        monkeypatch.delenv("OSS_VERIFY_PREPARED_STORE")
    assert prepared.prepare(project, COMMIT, tmp_path, TOOLCHAIN, "project:tag") == f"id of {RUN_BUILDER}"
    assert builds == [("builder", TOOLCHAIN, RUN_BUILDER), ("project", RUN_BUILDER, "project:tag", None)]
    tags = (tag_for(builder), tag_for(project_inputs))
    assert not [command for command in docker.commands for tag in tags if any(tag in part for part in command)]
    if case in ("no-file", "missing-file"):
        assert "OSS_VERIFY_PREPARED_ACCEPTED names no accepted file" in capsys.readouterr().out


def test_a_rejected_project_builds_on_the_accepted_builder(project, tmp_path, docker, builds, reuse):
    builder, _ = pair(project)
    reuse(entry(builder, BUILDER_DIGEST))
    with contextlib.redirect_stdout(io.StringIO()):
        assert prepared.prepare(project, COMMIT, tmp_path, TOOLCHAIN, "project:tag") == f"id of {RUN_BUILDER}"
    assert docker.commands == pulled(BUILDER_DIGEST, RUN_BUILDER)
    assert builds == [("project", RUN_BUILDER, "project:tag", None)]


class Engine:
    """check_build.run's stand-in for one Docker engine, whose tags another run on it moves: right after this run
    builds or tags its builder, right before its project build resolves its FROM, or while that build runs, the other
    run points the builder's shared tag at a builder of its own. `bases` is the image that each project build stood on,
    and `recorded` the run's record of its tags each time the run's own builder tag is written."""

    def __init__(self, moment, record):
        self.moment, self.record, self.tags, self.bases, self.recorded = moment, record, {}, [], []

    def __call__(self, *argv, **options):
        command = argv[2:] if argv[0] == "timeout" else argv
        if command[:2] == ("docker", "pull"):
            self.tags[command[2]] = command[2].partition("@")[2]
        elif command[:2] == ("docker", "tag"):
            self.write(command[3], self.tags[command[2]])
            self.move("prepared")
        elif command[:2] == ("docker", "build") and "--help" not in command:
            image = "the builder that this run built"
            base = next((argument.removeprefix("BASE_BUILDER=") for argument in command
                         if argument.startswith("BASE_BUILDER=")), None)
            if base is not None:
                self.move("before")
                self.bases.append(self.tags[base])
                self.move("during")
                image = f"a project on {self.bases[-1]}"
            for at, argument in enumerate(command):
                if argument == "-t":
                    self.write(command[at + 1], image)
            if base is None:
                self.move("prepared")
        return 0

    def write(self, tag, image):
        if tag == RUN_BUILDER:
            self.recorded.append(check_build.recorded_images(self.record))
        self.tags[tag] = image

    def move(self, moment):
        if moment == self.moment:
            self.tags[check_build.builder_tag(TOOLCHAIN)] = "another run's builder"


@pytest.mark.parametrize("moment", ["prepared", "before", "during"])
@pytest.mark.parametrize("source", ["pulled", "built"])
def test_another_run_that_moves_the_shared_builder_tag_moves_neither_the_base_nor_the_named_builder(
        project, tmp_path, monkeypatch, reuse, source, moment):
    directory = tmp_path / "builder"
    directory.mkdir()
    (directory / "Dockerfile").write_text("ARG TOOLCHAIN\nFROM ${TOOLCHAIN}\n")
    monkeypatch.setattr(check_build, "BUILDER_DIR", directory)
    monkeypatch.setattr(check_build, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(check_build, "require_buildkit", lambda: None)
    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    work = tmp_path / "work"
    work.mkdir()
    engine = Engine(moment, work / check_build.IMAGES)
    monkeypatch.setattr(check_build, "run", engine)
    monkeypatch.setattr(check_build, "image_id", lambda tag: engine.tags[tag])
    builder, _ = pair(project)
    reuse(*([entry(builder, BUILDER_DIGEST)] if source == "pulled" else []))
    with contextlib.redirect_stdout(io.StringIO()):
        named = prepared.prepare(project, COMMIT, work, TOOLCHAIN, "project:tag")
    chosen = BUILDER_DIGEST if source == "pulled" else "the builder that this run built"
    assert engine.bases == [chosen]
    assert named == chosen
    assert engine.recorded == [[RUN_BUILDER]]


def test_a_private_project_is_built_here_with_its_token(project, tmp_path, docker, builds, reuse):
    private = dataclasses.replace(project, repo="https://github.com/theorem-labs/cjson-ossv267")
    builder, _ = pair(private)
    reuse(entry(builder, BUILDER_DIGEST))
    with contextlib.redirect_stdout(io.StringIO()):
        prepared.prepare(private, COMMIT, tmp_path, TOOLCHAIN, "project:tag", token="t0ken")
    assert builds == [("project", RUN_BUILDER, "project:tag", "t0ken")]


MALFORMED = ["{", '{"tag": "prepared-builder-1"}', '["prepared-builder-1"]',
             '[{"tag": "prepared-builder-1", "hash": "sha256:1", "digest": "latest"}]']


@pytest.mark.parametrize("text", MALFORMED)
def test_an_accepted_file_that_is_no_list_of_entries_is_a_failed_check_and_both_images_are_built_here(
        project, tmp_path, docker, builds, reuse, capsys, text):
    path = reuse()
    path.write_text(text)
    prepared.prepare(project, COMMIT, tmp_path, TOOLCHAIN, "project:tag")
    assert builds == [("builder", TOOLCHAIN, RUN_BUILDER), ("project", RUN_BUILDER, "project:tag", None)]
    assert docker.commands == []
    said = capsys.readouterr().out
    assert f"the accepted file {path}" in said and "preparing each image here" in said


@pytest.mark.parametrize("text", MALFORMED)
def test_produce_stops_on_an_accepted_file_that_is_no_list_of_entries(project, producer, tmp_path, monkeypatch,
                                                                      capsys, text):
    # Else the builder would hand over, and the publisher attest again, every image that main has published.
    images, exported, commands = producer
    monkeypatch.setattr(prepared, "inventory", lambda: [(project, COMMIT, TOOLCHAIN)])
    accepted = tmp_path / "accepted.json"
    accepted.write_text(text)
    out = tmp_path / "out"
    assert prepared.main(["produce", "--registry", "localhost:5000", "--out", str(out), "--accepted",
                          str(accepted)]) == 1
    assert f"the accepted file {accepted}" in capsys.readouterr().err
    assert (images, exported, commands) == ({}, {}, [])
    assert not (out / "prepared.json").exists()


@pytest.mark.parametrize("value, on", [("1", True), ("", False), (None, False)])
def test_the_switch_turns_reuse_on_or_off(monkeypatch, value, on):
    if value is None:
        monkeypatch.delenv("OSS_VERIFY_PREPARED_STORE", raising=False)
    else:
        monkeypatch.setenv("OSS_VERIFY_PREPARED_STORE", value)
    assert prepared.chosen_store() is on


@pytest.mark.parametrize("value", [PACKAGE, "localhost:5000/prepared", "0", "true"])
def test_a_switch_that_is_not_1_stops_the_run(monkeypatch, value):
    # A registry address, or any word but 1, is a setting that the run would not use: it stops rather than ignore it.
    monkeypatch.setenv("OSS_VERIFY_PREPARED_STORE", value)
    with pytest.raises(check_build.Failed, match="OSS_VERIFY_PREPARED_STORE"):
        prepared.chosen_store()


def test_with_the_switch_off_nothing_is_read_and_both_images_are_built(project, tmp_path, monkeypatch, builds):
    monkeypatch.delenv("OSS_VERIFY_PREPARED_STORE", raising=False)
    monkeypatch.setattr(prepared, "docker_platform", lambda: pytest.fail("docker was asked with the switch off"))
    prepared.prepare(project, COMMIT, tmp_path, TOOLCHAIN, "project:tag")
    assert builds == [("builder", TOOLCHAIN, RUN_BUILDER), ("project", RUN_BUILDER, "project:tag", None)]


def test_tags_lists_each_identity_of_the_inventory_once_with_its_tag_and_hash(project, tmp_path, monkeypatch):
    other = dataclasses.replace(project, name="other", repo="https://example.org/other")
    second = "example.org/toolchain@sha256:" + "3" * 64
    rows = [(project, COMMIT, TOOLCHAIN), (other, COMMIT, TOOLCHAIN), (project, COMMIT, second),
            (project, COMMIT, TOOLCHAIN)]
    monkeypatch.setattr(prepared, "inventory", lambda: rows)
    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    out = tmp_path / "list.json"
    assert prepared.main(["tags", "--out", str(out)]) == 0
    # Two builders, one for each toolchain, and three projects: the row listed twice is listed once.
    identities = [*pair(project), pair(other)[1], *pair(project, second)]
    assert len({tag_for(inputs) for inputs in identities}) == 5
    assert json.loads(out.read_text()) == sorted(({"tag": tag_for(inputs), "hash": hash_of(inputs)}
                                                  for inputs in identities), key=lambda listed: listed["tag"])


@pytest.fixture
def producer(monkeypatch):
    """(the images that the stand-in builds made, by tag; what the stand-in export wrote, by layout; the commands
    run), with docker's platform answered."""
    images, exported, commands = {}, {}, []

    def build_builder(toolchain, work):
        tag = check_build.builder_tag(toolchain)
        images[tag] = {"kind": "builder", "toolchain": toolchain}
        return tag

    def build_project(job, commit, builder, tag, work, token=None):
        images[tag] = {"kind": "project", "name": job.name, "repository": job.repo, "commit": commit,
                       "builder": builder}

    def export(tag, toolchain, name, registry, layout, input_hash):
        manifest = json.dumps({"schemaVersion": 2, "layers": [], "annotations": {
            "image": json.dumps(images.get(tag, {"pulled": tag}), sort_keys=True)}}).encode()
        digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
        (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
        (layout / "blobs" / "sha256" / digest.removeprefix("sha256:")).write_bytes(manifest)
        (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
        (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [{"digest": digest}]}))
        exported[layout] = {"tag": tag, "toolchain": toolchain, "name": name, "registry": registry,
                            "label": input_hash, "digest": digest}
        return digest

    monkeypatch.setattr(prepared, "docker_platform", lambda: PLATFORM)
    monkeypatch.setattr(check_build, "run", lambda *argv, **kwargs: commands.append(argv) or 0)
    monkeypatch.setattr(check_build, "build_builder", build_builder)
    monkeypatch.setattr(check_build, "build_project", build_project)
    monkeypatch.setattr(prepared, "export", export)
    return images, exported, commands


def produce(tmp_path, monkeypatch, rows, *entries):
    """Run the produce command on the inventory `rows` with an accepted file of `entries`; return its out directory."""
    monkeypatch.setattr(prepared, "inventory", lambda: rows)
    accepted = tmp_path / "accepted.json"
    accepted.write_text(json.dumps(list(entries)))
    out = tmp_path / "out"
    assert prepared.main(["produce", "--registry", "localhost:5000", "--out", str(out), "--accepted",
                          str(accepted)]) == 0
    return out


@pytest.mark.parametrize("case, accepted, built", [
    ("nothing-accepted", set(), ["builder", "project"]),
    ("other-hashes", set(), ["builder", "project"]),
    ("everything-accepted", {"builder", "project"}, []),
    ("builder-accepted", {"builder"}, ["project"]),
    ("project-accepted", {"project"}, ["builder"]),
    ("two-projects", set(), ["builder", "project", "project"]),
])
def test_produce_hands_over_exactly_the_images_that_are_not_accepted(project, producer, tmp_path, monkeypatch, case,
                                                                     accepted, built):
    """`accepted` is what the accepted file holds, `built` what the producer builds and hands over, in that order."""
    images, exported, commands = producer
    jobs = [project] + [dataclasses.replace(project, name="other", repo="https://example.org/other")] * (
        case == "two-projects")
    identities = [pair(project)[0]] + [pair(job)[1] for job in jobs]
    digests = {"builder": BUILDER_DIGEST, "project": PROJECT_DIGEST}
    entries = [entry(inputs, digests[inputs["kind"]]) for inputs in identities if inputs["kind"] in accepted]
    if case == "other-hashes":
        entries = [entry(inputs, digests[inputs["kind"]], hash="sha256:" + "9" * 64) for inputs in identities]
    out = produce(tmp_path, monkeypatch, [(job, COMMIT, TOOLCHAIN) for job in jobs], *entries)
    handed = json.loads((out / "prepared.json").read_text())
    assert handed == [{"tag": tag_for(inputs), "hash": hash_of(inputs), "kind": inputs["kind"], "inputs": inputs,
                       "toolchain": TOOLCHAIN, "digest": exported[out / "layouts" / tag_for(inputs)]["digest"],
                       "layout": f"layouts/{tag_for(inputs)}"}
                      for inputs in identities if inputs["kind"] not in accepted]
    assert [images[record["tag"]]["kind"] for record in exported.values()] == built
    for item in handed:
        record = exported[out / item["layout"]]
        # Each image that is handed over carries its own input hash as its label, which its digest covers.
        assert (record["label"], record["toolchain"], record["registry"]) == (item["hash"], TOOLCHAIN,
                                                                              "localhost:5000")
        index = json.loads((out / item["layout"] / "index.json").read_text())
        assert [manifest["digest"] for manifest in index["manifests"]] == [item["digest"]]
    builder_tag = check_build.builder_tag(TOOLCHAIN)
    assert sorted(images.values(), key=repr) == sorted(
        [{"kind": "builder", "toolchain": TOOLCHAIN}] * ("builder" in built) +
        [{"kind": "project", "name": job.name, "repository": job.repo, "commit": COMMIT, "builder": builder_tag}
         for job in jobs if "project" in built], key=repr)
    if case == "builder-accepted":
        # The project is built on the accepted builder, pulled by its digest, not on one built here.
        assert all(command in commands for command in pulled(BUILDER_DIGEST, builder_tag))
    if case == "everything-accepted":
        assert commands == []


def test_produce_builds_an_accepted_builder_that_cannot_be_pulled_and_hands_over_the_project(
        project, producer, tmp_path, monkeypatch, capsys):
    images, exported, commands = producer
    refused = pulled(BUILDER_DIGEST, check_build.builder_tag(TOOLCHAIN))[0]
    monkeypatch.setattr(check_build, "run", lambda *argv, **kwargs: commands.append(argv) or int(argv == refused))
    out = produce(tmp_path, monkeypatch, [(project, COMMIT, TOOLCHAIN)], entry(pair(project)[0], BUILDER_DIGEST))
    assert refused in commands
    assert "could not be pulled: preparing it here" in capsys.readouterr().out
    assert [item["kind"] for item in json.loads((out / "prepared.json").read_text())] == ["project"]
    assert sorted(images.values(), key=repr) == sorted([
        {"kind": "builder", "toolchain": TOOLCHAIN},
        {"kind": "project", "name": project.name, "repository": project.repo, "commit": COMMIT,
         "builder": check_build.builder_tag(TOOLCHAIN)}], key=repr)


@pytest.mark.parametrize("command", ["tags", "produce"])
@pytest.mark.parametrize("fault", ["unpinned-toolchain", "private-repository"])
def test_an_ineligible_inventory_row_stops_tags_and_produce(project, producer, tmp_path, monkeypatch, capsys,
                                                           command, fault):
    images, exported, _ = producer
    toolchain = TOOLCHAIN
    if fault == "unpinned-toolchain":
        toolchain = "example.org/toolchain:latest"
    else:
        project = dataclasses.replace(project, repo="https://github.com/theorem-labs/model-gateway")
    monkeypatch.setattr(prepared, "inventory", lambda: [(project, COMMIT, toolchain)])
    accepted = tmp_path / "accepted.json"
    accepted.write_text("[]")
    out = tmp_path / "out"
    argv = ["tags", "--out", str(out)] if command == "tags" else [
        "produce", "--registry", "localhost:5000", "--out", str(out), "--accepted", str(accepted)]
    assert prepared.main(argv) == 1
    assert "demo is not eligible for a public prepared image" in capsys.readouterr().err
    assert (images, exported) == ({}, {})
    assert not (out if command == "tags" else out / "prepared.json").exists()


def test_export_labels_the_rebased_image_with_its_input_hash_and_returns_the_labelled_digest(tmp_path, monkeypatch):
    commands = []
    rebased = "localhost:5000/prepared/image@sha256:" + "a" * 64
    labelled = "localhost:5000/prepared/image@sha256:" + "b" * 64
    toolchain_layer = "c" * 64
    answers = {"rebase": rebased + "\n", "mutate": labelled + "\n",
               "manifest": json.dumps({"layers": [{"digest": f"sha256:{toolchain_layer}"}]})}

    def output(*argv, **options):
        commands.append(argv)
        return answers[argv[1]]

    monkeypatch.setattr(check_build, "run", lambda *argv, **options: commands.append(argv) or 0)
    monkeypatch.setattr(check_build, "output", output)
    layout = tmp_path / "layout"
    (layout / "blobs" / "sha256").mkdir(parents=True)
    (layout / "blobs" / "sha256" / toolchain_layer).write_bytes(b"a layer of the toolchain")
    input_hash = "sha256:" + "d" * 64
    assert prepared.export("local:tag", TOOLCHAIN, "prepared-builder-" + "d" * 64, "localhost:5000", layout,
                           input_hash) == "sha256:" + "b" * 64
    verbs = [command[1] for command in commands if command[0] == "crane"]
    assert verbs.index("rebase") < verbs.index("mutate") < verbs.index("pull")
    [mutate] = [command for command in commands if command[:2] == ("crane", "mutate")]
    assert mutate[2] == rebased
    assert mutate[mutate.index("--label") + 1] == f"oss-verify.prepared.input-hash={input_hash}"
    [pull] = [command for command in commands if command[:2] == ("crane", "pull")]
    assert pull[-2:] == (labelled, str(layout))
    assert not (layout / "blobs" / "sha256" / toolchain_layer).exists()
