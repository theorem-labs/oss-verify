# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The tests of .github/scripts/prepared-images-verify: the real step and the real gh attestation verify, against a
registry on this machine that holds images, their labels and their attestation bundles, made by the test authority of
tests/prepared_authority.py under its own trusted root.

They need gh 2.102.0 or later on PATH, as the step does (CI installs it with .github/scripts/install-gh). An older gh
compares the source ref without case, so a pass with it shows nothing: each test that runs the real gh fails then, and
says why."""
import hashlib
import http.server
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading

import pytest

import prepared_authority

STEP = pathlib.Path(__file__).resolve().parents[1] / ".github" / "scripts" / "prepared-images-verify"
NAME = "theorem-labs/oss-fuzz-theorems-toolchain"
LABEL = "oss-verify.prepared.input-hash"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"
OCI_CONFIG = "application/vnd.oci.image.config.v1+json"
OCI_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
OCI_EMPTY = "application/vnd.oci.empty.v1+json"
BUNDLE_TYPE = prepared_authority.BUNDLE_TYPE
GH_MINIMUM = (2, 102, 0)
HASH = "sha256:" + "a" * 64
OTHER_HASH = "sha256:" + "b" * 64


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def entry(hash_=HASH, kind="builder"):
    return {"tag": f"prepared-{kind}-{hash_.removeprefix('sha256:')}", "hash": hash_}


class Registry(http.server.ThreadingHTTPServer):
    """The read side of an OCI registry that holds `paths` ({path under /v2/: (content type, bytes)}) and asks each
    client for an anonymous bearer token first, as ghcr.io does. With `referrers_api` it answers the referrers API.
    Else that API answers 404, as ghcr.io's does, and each subject's bundles are under its referrers tag sha256-<hex>.
    `failing` gives a path that status instead of its answer, `moves` gives a path other contents once it has answered
    once, and `realm` is a token address that the challenge names instead of the registry's own."""

    def __init__(self):
        self.paths, self.failing, self.moves, self.referrers, self.requests = {}, {}, {}, {}, []
        self.referrers_api, self.realm = False, None
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def repository(self):
        return f"127.0.0.1:{self.server_address[1]}/{NAME}"

    def blob(self, data):
        self.paths[f"{NAME}/blobs/{sha(data)}"] = ("application/octet-stream", data)
        return {"digest": sha(data), "size": len(data)}

    def manifest(self, document, media_type=OCI_MANIFEST):
        data = json.dumps(document).encode()
        self.paths[f"{NAME}/manifests/{sha(data)}"] = (media_type, data)
        return sha(data)

    def image(self, label=HASH, layer=b"layer"):
        """Hold an image whose configuration has `label` as its input-hash label and whose one layer is `layer`;
        return its digest."""
        config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Labels": {LABEL: label}},
                             "rootfs": {"type": "layers", "diff_ids": [sha(layer)]}}).encode()
        return self.manifest({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                              "config": {"mediaType": OCI_CONFIG, **self.blob(config)},
                              "layers": [{"mediaType": OCI_LAYER, **self.blob(layer)}]})

    def tag(self, tag, digest):
        self.paths[f"{NAME}/manifests/{tag}"] = self.paths[f"{NAME}/manifests/{digest}"]

    def attest(self, subject, bundle):
        """Store `bundle` as actions/attest stores it with push-to-registry: a manifest whose one layer is the bundle
        and whose subject is `subject`."""
        layer = self.blob(bundle)
        digest = self.manifest({"schemaVersion": 2, "mediaType": OCI_MANIFEST, "artifactType": BUNDLE_TYPE,
                                "config": {"mediaType": OCI_EMPTY, **self.blob(b"{}")},
                                "layers": [{"mediaType": BUNDLE_TYPE, **layer}],
                                "subject": {"mediaType": OCI_MANIFEST, "digest": subject, "size": 1}})
        self.referrers.setdefault(subject, []).append(
            {"mediaType": OCI_MANIFEST, "digest": digest, "size": len(self.paths[f"{NAME}/manifests/{digest}"][1]),
             "artifactType": BUNDLE_TYPE})

    def index_of(self, subject):
        return json.dumps({"schemaVersion": 2, "mediaType": OCI_INDEX,
                           "manifests": self.referrers.get(subject, [])}).encode()

    def read(self, path):
        """Whether the step asked for `path` with a token."""
        return path in self.requests


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        server = self.server
        if self.path.startswith("/token"):
            return self.answer(200, "application/json", b'{"token": "anonymous"}')
        if self.headers.get("Authorization") != "Bearer anonymous":
            self.send_response(401)
            realm = server.realm or f"http://127.0.0.1:{server.server_address[1]}/token"
            self.send_header("WWW-Authenticate", f'Bearer realm="{realm}",service="test",scope="repository:{NAME}:pull"')
            self.end_headers()
            return
        path = self.path.removeprefix("/v2/")
        server.requests.append(path)
        if path in server.failing:
            return self.answer(server.failing[path], "text/plain", b"failing")
        referrers, tag = f"{NAME}/referrers/", f"{NAME}/manifests/sha256-"
        if path.startswith(referrers):
            if not server.referrers_api:
                return self.answer(404, "application/json", b'{"errors": [{"code": "NAME_UNKNOWN"}]}')
            return self.answer(200, OCI_INDEX, server.index_of(path.removeprefix(referrers)))
        if path.startswith(tag) and not server.referrers_api and "sha256:" + path.removeprefix(tag) in server.referrers:
            return self.answer(200, OCI_INDEX, server.index_of("sha256:" + path.removeprefix(tag)))
        content_type, body = server.paths.get(path, (None, None))
        if body is None:
            return self.answer(404, "application/json", b'{"errors": [{"code": "MANIFEST_UNKNOWN"}]}')
        self.answer(200, content_type, body)
        if path in server.moves:
            server.paths[path] = server.moves.pop(path)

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


@pytest.fixture(scope="module")
def authority():
    return prepared_authority.Authority()


@pytest.fixture(scope="module")
def trusted_root(authority, tmp_path_factory):
    path = tmp_path_factory.mktemp("authority") / "trusted_root.jsonl"
    path.write_text(authority.trusted_root())
    return path


@pytest.fixture(scope="module")
def gh():
    """The real gh on PATH, which must be 2.102.0 or later."""
    found = shutil.which("gh")
    if found is None:
        pytest.fail("no gh on PATH: these tests run the real gh attestation verify, 2.102.0 or later "
                    "(.github/scripts/install-gh installs it)")
    version = subprocess.run([found, "--version"], capture_output=True, text=True, timeout=60).stdout
    match = re.match(r"gh version (\d+)\.(\d+)\.(\d+)", version)
    if not match or tuple(map(int, match.groups())) < GH_MINIMUM:
        pytest.fail(f"{found} says {version.splitlines()[:1]}: these tests need gh 2.102.0 or later, the oldest that "
                    "the step runs, since an older gh compares the source ref without case")
    return found


def stand_in(path, version, record=None):
    """A gh that says it is `version` and passes every attestation verify; with `record`, it writes each call's
    arguments and environment there as a JSON line."""
    write = "" if record is None else (
        f"with open({str(record)!r}, 'a') as out:\n"
        "    out.write(json.dumps({'argv': sys.argv[1:], 'environment': dict(os.environ)}) + '\\n')\n")
    path.write_text(f"#!{sys.executable}\nimport json, os, sys\n{write}"
                    f"if sys.argv[1:] == ['--version']:\n    print('gh version {version} (2026-01-01)')\n")
    path.chmod(0o755)
    return path


def run(registry, entries, tmp_path, gh, root, *options):
    """Run the step on the list `entries` with `gh` as the only gh on PATH (none for None). Return its exit status, the
    accepted file it wrote, and its output."""
    directory = tmp_path / f"run-{len(list(tmp_path.glob('run-*')))}"
    (directory / "bin").mkdir(parents=True)
    (directory / "bin" / "python3").symlink_to(sys.executable)
    if gh is not None:
        (directory / "bin" / "gh").symlink_to(gh)
    listing, accepted = directory / "list.json", directory / "accepted.json"
    listing.write_text(json.dumps(entries))
    arguments = ["--list", str(listing), "--out", str(accepted), "--repository", registry.repository, *options]
    if root is not None:
        arguments += ["--test-trusted-root", str(root)]
    environment = {**os.environ, "PATH": str(directory / "bin"), "GH_TOKEN": "a token", "GITHUB_TOKEN": "a token",
                   "GH_HOST": "github.example"}
    done = subprocess.run([str(STEP), *arguments], env=environment, capture_output=True, text=True, timeout=170)
    return done.returncode, json.loads(accepted.read_text()), done.stdout + done.stderr


def attested(registry, authority, label=HASH, signer="main", layer=b"layer"):
    digest = registry.image(label, layer)
    registry.attest(digest, authority.bundle(digest, prepared_authority.SIGNERS[signer]))
    return digest


@pytest.mark.parametrize("referrers_api", [False, True], ids=["referrers-tag", "referrers-api"])
def test_the_publishers_attestation_on_main_is_accepted(registry, authority, trusted_root, gh, tmp_path,
                                                        referrers_api):
    registry.referrers_api = referrers_api
    digest = attested(registry, authority)
    registry.tag(entry()["tag"], digest)
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, [{**entry(), "digest": digest}]), output
    assert f"{entry()['tag']}: accepted {digest}" in output
    assert registry.read(f"{NAME}/referrers/{digest}")
    assert registry.read(f"{NAME}/manifests/sha256-{digest[7:]}") == (not referrers_api)


@pytest.mark.parametrize("signer", [name for name in prepared_authority.SIGNERS if name != "main"])
def test_an_attestation_of_another_signer_is_rejected(registry, authority, trusted_root, gh, tmp_path, signer):
    registry.tag(entry()["tag"], attested(registry, authority, signer=signer))
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert f"{entry()['tag']}: rejected" in output and "gh attestation verify" in output


def test_an_image_with_no_attestation_is_rejected(registry, trusted_root, gh, tmp_path):
    registry.tag(entry()["tag"], registry.image())
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert "no attestation" in output


def test_a_bundle_borrowed_from_another_digest_is_rejected(registry, authority, trusted_root, gh, tmp_path):
    attested_digest = attested(registry, authority)
    other = registry.image(layer=b"another layer")
    registry.referrers[other] = registry.referrers[attested_digest]
    registry.tag(entry()["tag"], other)
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert "gh attestation verify" in output


def test_a_main_image_under_another_input_hashs_tag_is_rejected(registry, authority, trusted_root, gh, tmp_path):
    registry.tag(entry(OTHER_HASH)["tag"], attested(registry, authority, label=HASH))
    status, accepted, output = run(registry, [entry(OTHER_HASH)], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert LABEL in output


def test_fake_bundles_beside_a_valid_one_do_not_stop_its_reuse(registry, authority, trusted_root, gh, tmp_path):
    digest = registry.image()
    registry.attest(digest, b"{}")
    registry.attest(digest, b"not a bundle")
    registry.attest(digest, prepared_authority.Authority().bundle(digest))
    registry.attest(digest, authority.bundle(digest, prepared_authority.SIGNERS["other-workflow"]))
    registry.attest(digest, authority.bundle(digest))
    registry.tag(entry()["tag"], digest)
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, [{**entry(), "digest": digest}]), output


@pytest.mark.parametrize("first, then, accepted_first", [
    ("main", "unattested", True),
    ("main of other inputs", "unattested", False),
    ("unattested", "main", False),
], ids=["to-an-unattested-image", "from-a-main-image-of-other-inputs", "from-an-unattested-image"])
def test_a_tag_moved_after_the_manifest_read_leaves_the_first_digest(registry, authority, trusted_root, gh, tmp_path,
                                                                     first, then, accepted_first):
    images = {"main": lambda: attested(registry, authority, label=HASH, layer=b"main"),
              "main of other inputs": lambda: attested(registry, authority, label=OTHER_HASH, layer=b"other inputs"),
              "unattested": lambda: registry.image(HASH, b"unattested")}
    first_digest, then_digest = images[first](), images[then]()
    tag = f"{NAME}/manifests/{entry()['tag']}"
    registry.tag(entry()["tag"], first_digest)
    registry.moves[tag] = registry.paths[f"{NAME}/manifests/{then_digest}"]
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert registry.requests.count(tag) == 1
    assert registry.paths[tag] == registry.paths[f"{NAME}/manifests/{then_digest}"]
    assert (status, accepted) == (0, [{**entry(), "digest": first_digest}] if accepted_first else []), output


@pytest.mark.parametrize("options", [[], ["--fail-on-read-error"]], ids=["", "fail-on-read-error"])
def test_a_missing_tag_is_rejected_and_stops_nothing(registry, authority, trusted_root, gh, tmp_path, options):
    other = entry(OTHER_HASH, "project")
    registry.tag(other["tag"], attested(registry, authority, label=OTHER_HASH))
    status, accepted, output = run(registry, [entry(), other], tmp_path, gh, trusted_root, *options)
    assert (status, [item["tag"] for item in accepted]) == (0, [other["tag"]]), output
    assert f"{entry()['tag']}: rejected" in output


@pytest.mark.parametrize("read", ["tag", "configuration", "referrers"])
@pytest.mark.parametrize("options, exit_status", [([], 0), (["--fail-on-read-error"], 1)],
                         ids=["", "fail-on-read-error"])
def test_a_failing_read_rejects_its_tag(registry, authority, trusted_root, gh, tmp_path, read, options, exit_status):
    digest = attested(registry, authority)
    registry.tag(entry()["tag"], digest)
    other = entry(OTHER_HASH, "project")
    registry.tag(other["tag"], attested(registry, authority, label=OTHER_HASH))
    config = json.loads(registry.paths[f"{NAME}/manifests/{digest}"][1])["config"]["digest"]
    registry.failing[{"tag": f"{NAME}/manifests/{entry()['tag']}", "configuration": f"{NAME}/blobs/{config}",
                      "referrers": f"{NAME}/manifests/sha256-{digest[7:]}"}[read]] = 500
    status, accepted, output = run(registry, [entry(), other], tmp_path, gh, trusted_root, *options)
    assert (status, [item["tag"] for item in accepted]) == (exit_status, [other["tag"]]), output
    assert "HTTP 500" in output


def test_a_missing_gh_rejects_every_tag(registry, authority, trusted_root, tmp_path):
    registry.tag(entry()["tag"], attested(registry, authority))
    status, accepted, output = run(registry, [entry()], tmp_path, None, trusted_root)
    assert (status, accepted) == (0, []), output
    assert f"{entry()['tag']}: rejected" in output and "no gh on PATH" in output


@pytest.mark.parametrize("version", ["2.101.0", "2.99.9", "1.200.0", "DEV"])
def test_a_gh_older_than_2_102_0_rejects_every_tag(registry, authority, trusted_root, tmp_path, version):
    registry.tag(entry()["tag"], attested(registry, authority))
    old = stand_in(tmp_path / "old-gh", version)
    status, accepted, output = run(registry, [entry()], tmp_path, old, trusted_root)
    assert (status, accepted) == (0, []), output
    assert "2.102.0" in output


@pytest.mark.parametrize("version", ["2.102.0", "2.110.3", "3.0.0"])
def test_a_gh_of_2_102_0_or_later_runs(registry, authority, trusted_root, tmp_path, version):
    """The stand-in passes every attestation, so this shows only the version bound, not trust."""
    digest = attested(registry, authority)
    registry.tag(entry()["tag"], digest)
    status, accepted, output = run(registry, [entry()], tmp_path, stand_in(tmp_path / "gh", version), trusted_root)
    assert (status, accepted) == (0, [{**entry(), "digest": digest}]), output


@pytest.mark.parametrize("test_root", [True, False], ids=["test-trusted-root", "default-trusted-root"])
def test_gh_runs_with_the_pins_and_no_token(registry, authority, trusted_root, tmp_path, test_root):
    record = tmp_path / "calls.jsonl"
    registry.tag(entry()["tag"], attested(registry, authority))
    run(registry, [entry()], tmp_path, stand_in(tmp_path / "gh", "2.106.0", record), trusted_root if test_root else None)
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    verify = [call["argv"] for call in calls if call["argv"][:2] == ["attestation", "verify"]]
    assert len(verify) == 1
    manifest, bundle = verify[0][2], verify[0][4]
    assert bundle.endswith(".json")
    assert verify[0] == [
        "attestation", "verify", manifest, "--bundle", bundle, "--repo", "theorem-labs/oss-verify",
        "--cert-identity", prepared_authority.PUBLISHER + "@refs/heads/main", "--source-ref", "refs/heads/main",
        *(["--custom-trusted-root", str(trusted_root)] if test_root else [])]
    for call in calls:
        assert not {"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST"} & set(call["environment"])


def test_an_index_under_the_tag_is_rejected(registry, authority, trusted_root, gh, tmp_path):
    digest = attested(registry, authority)
    index = registry.manifest({"schemaVersion": 2, "mediaType": OCI_INDEX,
                               "manifests": [{"mediaType": OCI_MANIFEST, "digest": digest, "size": 1}]}, OCI_INDEX)
    registry.attest(index, authority.bundle(index))
    registry.tag(entry()["tag"], index)
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert "index" in output


def test_a_manifest_that_does_not_have_its_digest_is_rejected(registry, authority, trusted_root, gh, tmp_path):
    """The tag names an unattested image, and a read by its digest answers an attested one, whose bundles the
    registry also gives as the first image's: only the digest check keeps the first digest out."""
    unattested, valid = registry.image(layer=b"unattested"), attested(registry, authority)
    registry.tag(entry()["tag"], unattested)
    registry.paths[f"{NAME}/manifests/{unattested}"] = registry.paths[f"{NAME}/manifests/{valid}"]
    registry.referrers[unattested] = registry.referrers[valid]
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert "does not have that digest" in output


def test_an_answer_over_1_mib_is_rejected_as_content(registry, authority, trusted_root, gh, tmp_path):
    """An answer that the registry served whole is no failed read, even under --fail-on-read-error: whoever pushed
    the tag chose it, and the builder then prepares that image again."""
    digest = attested(registry, authority)
    manifest = json.loads(registry.paths[f"{NAME}/manifests/{digest}"][1])
    manifest["annotations"] = {"padding": "x" * (1 << 20)}
    big = registry.manifest(manifest)
    registry.attest(big, authority.bundle(big))
    registry.tag(entry()["tag"], big)
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root, "--fail-on-read-error")
    assert (status, accepted) == (0, []), output
    assert "1048576" in output


def test_a_realm_that_is_not_http_is_refused(registry, authority, trusted_root, gh, tmp_path):
    registry.tag(entry()["tag"], attested(registry, authority))
    (tmp_path / "token").write_text('{"token": "anonymous"}')
    registry.realm = f"file://{tmp_path}/token"
    status, accepted, output = run(registry, [entry()], tmp_path, gh, trusted_root)
    assert (status, accepted) == (0, []), output
    assert "is not https" in output


@pytest.mark.parametrize("bad", [
    {"tag": "prepared-builder-" + "b" * 64, "hash": HASH},
    {"tag": "prepared-other-" + "a" * 64, "hash": HASH},
    {"tag": "prepared-builder-" + "a" * 64},
], ids=["tag-of-another-hash", "kind", "no-hash"])
def test_a_malformed_entry_is_rejected_alone(registry, authority, trusted_root, gh, tmp_path, bad):
    registry.tag(entry()["tag"], attested(registry, authority))
    registry.tag(bad["tag"], attested(registry, authority))
    status, accepted, output = run(registry, [bad, entry()], tmp_path, gh, trusted_root)
    assert (status, [item["tag"] for item in accepted]) == (0, [entry()["tag"]]), output


def test_a_list_that_is_no_array_of_entries_writes_an_empty_file_and_fails(registry, trusted_root, tmp_path):
    status, accepted, output = run(registry, {"tag": entry()["tag"]}, tmp_path, None, trusted_root)
    assert (status, accepted) == (1, []), output
