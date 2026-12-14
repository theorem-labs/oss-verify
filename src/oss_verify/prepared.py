# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""Prepared builder and project images that a later run reuses.

A preparation's identity is canonical JSON of the inputs that decide what `docker build` writes: the toolchain digest,
the contents and permissions of the build context, the source repository and commit, the selected Dockerfile, the
build arguments, the platform and the steps that build the image. No local tag, work directory or run id is in it.

The producer (.github/workflows/prepared-images.yaml) prepares the inventory on main with no credential. The publisher
(.github/workflows/prepared-images-publish.yaml) runs pinned tools only, pushes each image by digest to the public
store, and attests a record that maps one identity to one digest. A consumer reads that record with no credential,
verifies it with GitHub's attestation verifier, compares it with the identity it computed, and pulls only that
digest. A missing or rejected record leaves the caller to prepare the image locally: a stored image never replaces a
compilation, and nothing here writes to the store.

    python3 -P -m oss_verify.prepared produce --store STORE --registry localhost:5000 --out DIR
"""
import argparse
import gzip
import hashlib
import http.client
import inspect
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from . import check_build
from .check_build import Failed, Job, say, step

VERSION = 1
# The consumer's switch for the store: 1 reads STORE; unset or empty, a run reads no store and prepares every image
# itself (chosen_store).
STORE_ENV = "OSS_VERIFY_PREPARED_STORE"
STORE = "us-west1-docker.pkg.dev/theorem-app-ossv-prepared/prepared"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PINNED = re.compile(r"[^\s@]+@(sha256:[0-9a-f]{64})")
FULL_COMMIT = check_build.FULL_COMMIT
RECORD, BUNDLE = "preparation.json", "preparation.sigstore.json"
SMALL = 1 << 20  # the most bytes of a manifest, a record or a bundle that a consumer reads
TIMEOUT = 60  # the seconds that a consumer waits for each answer of the store
PULL_SECONDS = 600  # the longest that a consumer waits for its pull of a prepared image before it prepares it itself
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
GZIP_LAYERS = ("application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.docker.image.rootfs.diff.tar.gzip")
INVENTORY = check_build.ROOT / "infra" / "prepared-images.tsv"


class Rejected(Exception):
    """A record or an image that this run does not use."""


class Missing(Rejected):
    """The store holds no record for an identity."""


# The publisher whose attestation a record needs. GitHub's verifier matches the repository by its name, so its
# immutable ids are checked in the verified certificate too.
PUBLISHER_REPOSITORY, PUBLISHER_REPOSITORY_ID, PUBLISHER_OWNER_ID = "theorem-labs/oss-verify", "1429568498", "212152656"
PUBLISHER_WORKFLOW = \
    "https://github.com/theorem-labs/oss-verify/.github/workflows/prepared-images-publish.yaml@refs/heads/main"
PUBLISHER_TRIGGER = "workflow_run"


def context_hash(directory):
    """The identity of the build context `directory`: check_build.tree_hash, which hashes what docker build gets."""
    return "sha256:" + check_build.tree_hash(pathlib.Path(directory))


def recipe():
    """The source of the steps that make or rewrite a published image: a change to how an image is made changes its
    identity. The producer's export rebases each image before the publisher pushes it."""
    steps = (check_build.builder_tag, check_build.build_builder, check_build.build_environment,
             check_build.build_project, check_build.sent_context, check_build.tree_hash, check_build.clone,
             check_build.in_checkout, export)
    return "sha256:" + hashlib.sha256("\0".join(inspect.getsource(function) for function in steps).encode()).hexdigest()


def builder_inputs(toolchain, platform):
    """The identity of the builder FROM the toolchain `toolchain`, or None when the toolchain is not pinned by digest."""
    if not PINNED.fullmatch(toolchain or ""):
        return None
    return {"version": VERSION, "kind": "builder", "platform": platform, "toolchain": toolchain,
            "context": context_hash(check_build.BUILDER_DIR), "recipe": recipe()}


def project_inputs(job, *, commit, toolchain, builder, platform):
    """The identity of `job`'s project image at `commit` on the builder whose identity key is `builder`, or None when
    an input is not pinned or the repository is private: an image in the public store holds its source checkout."""
    if (check_build.private_reason(job.repo) is not None or not FULL_COMMIT.fullmatch(commit or "")
            or not PINNED.fullmatch(toolchain or "") or not DIGEST.fullmatch(builder or "")):
        return None
    # A repository's own Dockerfile builds from that repository at the commit: its context is known before any clone.
    context = {"dockerfile": job.dockerfile} if job.dockerfile else {"directory": context_hash(job.directory)}
    return {"version": VERSION, "kind": "project", "platform": platform, "toolchain": toolchain, "builder": builder,
            "repository": job.repo, "commit": commit, "context": context, "recipe": recipe()}


def canonical(inputs):
    return json.dumps(inputs, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def key(inputs):
    """The key of an identity: the SHA-256 of its canonical JSON."""
    return None if inputs is None else "sha256:" + hashlib.sha256(canonical(inputs)).hexdigest()


def docker_platform():
    return check_build.output("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()


def split(reference):
    """(registry host, repository name) of a reference without its tag or digest."""
    host, _, name = reference.partition("/")
    if not name:
        raise Rejected(f"{reference} names no repository")
    return host, name


def fetch(host, path, accept, limit):
    """GET https://<host>/v2/<path> with no credential, answering a registry's bearer challenge anonymously. A
    registry on this machine speaks http, as Docker allows for it. Raise Missing for a 404, else Rejected."""
    scheme = "http" if host.partition(":")[0] in ("localhost", "127.0.0.1") else "https"
    url = f"{scheme}://{host}/v2/{path}"
    headers = {"Accept": ", ".join(accept)} if accept else {}
    data = None
    try:
        for attempt in range(2):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=TIMEOUT) as response:
                    data = response.read(limit + 1)
                break
            except urllib.error.HTTPError as error:
                challenge = error.headers.get("WWW-Authenticate", "")
                if error.code == 404:
                    raise Missing(f"{url}: not found") from None
                if error.code != 401 or attempt or not challenge.lower().startswith("bearer "):
                    raise Rejected(f"{url}: HTTP {error.code}") from None
                fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
                if "realm" not in fields:
                    raise Rejected(f"{url}: a bearer challenge with no realm") from None
                # The store names the realm, and urlopen also opens file:, ftp: and data: addresses.
                if urllib.parse.urlsplit(fields["realm"]).scheme not in ("https", scheme):
                    raise Rejected(f"{url}: a bearer challenge whose realm is not https") from None
                query = urllib.parse.urlencode({name: fields[name] for name in ("service", "scope") if name in fields})
                with urllib.request.urlopen(f"{fields['realm']}?{query}", timeout=TIMEOUT) as response:
                    answer = json.loads(response.read(SMALL))
                headers["Authorization"] = f"Bearer {answer.get('token') or answer.get('access_token') or ''}"
    except (urllib.error.URLError, OSError, ValueError, AttributeError, RecursionError,
            http.client.HTTPException) as error:
        raise Rejected(f"{url}: {error}") from None
    if data is None or len(data) > limit:
        raise Rejected(f"{url}: no answer of at most {limit} bytes")
    return data


def read_record(store, identity):
    """(record bytes, bundle bytes) of the record image <store>/records:<key>, whose one gzip tar layer holds the two
    files and nothing else."""
    host, name = split(f"{store}/records")
    try:
        manifest = json.loads(fetch(host, f"{name}/manifests/{key(identity).removeprefix('sha256:')}",
                                    MANIFEST_TYPES, SMALL))
    except (ValueError, RecursionError) as error:
        raise Rejected(f"the record image's manifest is no JSON: {error}") from None
    layers = manifest.get("layers") if isinstance(manifest, dict) else None
    if not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict) \
            or layers[0].get("mediaType") not in GZIP_LAYERS or not DIGEST.fullmatch(str(layers[0].get("digest"))):
        raise Rejected("the record image is not one gzip tar layer")
    blob = fetch(host, f"{name}/blobs/{layers[0]['digest']}", None, SMALL)
    if "sha256:" + hashlib.sha256(blob).hexdigest() != layers[0]["digest"]:
        raise Rejected("the record layer does not have its digest")
    files = {}
    try:
        # A gzip stream of 1 MiB can unpack to gigabytes: read no more of it than a record layer may hold.
        with gzip.GzipFile(fileobj=io.BytesIO(blob)) as layer:
            unpacked = layer.read(SMALL + 1)
        if len(unpacked) > SMALL:
            raise Rejected(f"the record layer unpacks to more than {SMALL} bytes")
        with tarfile.open(fileobj=io.BytesIO(unpacked), mode="r:") as archive:
            for member in archive:
                if not member.isfile() or member.name.removeprefix("./") not in (RECORD, BUNDLE) \
                        or member.name.removeprefix("./") in files or member.size > SMALL:
                    raise Rejected(f"the record layer holds {member.name!r}")
                files[member.name.removeprefix("./")] = archive.extractfile(member).read()
    except Rejected:
        raise
    except Exception as error:
        # The layer is untrusted bytes, and gzip and tarfile raise errors of many kinds, not only their own, for
        # malformed ones. Whatever the error, the one outcome is that the record is not used.
        raise Rejected(f"the record layer does not unpack: {error!r}") from None
    if set(files) != {RECORD, BUNDLE}:
        raise Rejected("the record layer lacks a file")
    return files[RECORD], files[BUNDLE]


def verify(record, bundle):
    """Check that `bundle` attests the file `record` from the publisher's workflow on main, run on a GitHub-hosted
    runner. Raise Rejected otherwise."""
    command = ["gh", "attestation", "verify", str(record), "--bundle", str(bundle), "--repo", PUBLISHER_REPOSITORY,
               "--cert-identity", PUBLISHER_WORKFLOW, "--source-ref", "refs/heads/main", "--deny-self-hosted-runners",
               "--format", "json"]
    try:
        done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Rejected(f"gh attestation verify did not run: {error}") from None
    if done.returncode != 0:
        raise Rejected(f"gh attestation verify refused it: {done.stderr.strip()[-500:]}")
    try:
        results = json.loads(done.stdout)
        certificates = [result["verificationResult"]["signature"]["certificate"] for result in results]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Rejected("gh attestation verify gave no certificate") from None
    expected = {"sourceRepositoryIdentifier": PUBLISHER_REPOSITORY_ID,
                "sourceRepositoryOwnerIdentifier": PUBLISHER_OWNER_ID, "buildTrigger": PUBLISHER_TRIGGER,
                "runnerEnvironment": "github-hosted"}
    if not certificates or any(not isinstance(certificate, dict) or str(certificate.get(name)) != value
                               for certificate in certificates for name, value in expected.items()):
        raise Rejected("the attestation's certificate is not the publisher's")


def accepted_image(record, identity, store):
    """The image digest reference that a verified record gives `identity`, or Rejected."""
    try:
        data = json.loads(record)
    except (ValueError, RecursionError):
        raise Rejected("the record is no JSON") from None
    if not isinstance(data, dict):
        raise Rejected("the record is no JSON object")
    image, source = data.get("image"), data.get("source")
    if data.get("version") != VERSION or data.get("inputs") != identity:
        raise Rejected("the record is for other inputs")
    if not isinstance(image, str) or not re.fullmatch(re.escape(f"{store}/images@") + DIGEST.pattern, image):
        raise Rejected(f"the record's image {image!r} is not a digest in {store}/images")
    if not isinstance(source, dict) or str(source.get("repository_id")) != PUBLISHER_REPOSITORY_ID:
        raise Rejected("the record names no preparation of the publisher's repository")
    return image


def lookup(identity, store, scratch):
    """The verified image that the store holds for `identity`. Raise Missing or Rejected."""
    record, bundle = read_record(store, identity)
    paths = pathlib.Path(scratch) / RECORD, pathlib.Path(scratch) / BUNDLE
    paths[0].write_bytes(record)
    paths[1].write_bytes(bundle)
    verify(*paths)
    return accepted_image(record, identity, store)


def resolve(identity, tag, store, work):
    """Pull the store's verified image for `identity` and tag it `tag`. Return False, having changed nothing, when
    there is no identity, the store holds no image for it, or this run does not accept the one it holds."""
    if identity is None:
        return False
    try:
        with tempfile.TemporaryDirectory(dir=work) as scratch:
            image = lookup(identity, store, scratch)
    except Missing:
        say(f"no prepared {identity['kind']} image for {key(identity)}: preparing it here")
        return False
    except (Rejected, OSError) as error:
        say(f"the prepared {identity['kind']} image for {key(identity)} is not used ({error}): preparing it here")
        return False
    step(f"pull the prepared {identity['kind']} image {image}")
    # The toolchain comes from its own registry first, so that the store sends only the layers above the toolchain's.
    if check_build.run("docker", "pull", identity["toolchain"]) != 0 or not pull_prepared(image, tag):
        say(f"the prepared image {image} could not be pulled: preparing it here")
        return False
    return True


def pull_prepared(image, tag):
    """Pull the store's image `image` and tag it `tag`; return whether both worked. A pull that hangs is stopped after
    PULL_SECONDS and counts as refused, so that the caller prepares the image itself."""
    return check_build.run("timeout", str(PULL_SECONDS), "docker", "pull", image) == 0 and \
        check_build.run("docker", "tag", image, tag) == 0


def chosen_store():
    """The store that this run reads: STORE when STORE_ENV is 1, none when it is unset or empty."""
    value = os.environ.get(STORE_ENV, "")
    if value not in ("", "1"):
        raise Failed(f"{STORE_ENV} is {value!r}: set it to 1 to read the prepared-image store, or leave it unset")
    return STORE if value == "1" else ""


def prepare(job, commit, work, toolchain, tag, token=None, store=None):
    """The builder image and `job`'s project image `tag` at `commit`, each from `store` (chosen_store() when None)
    when it holds a trusted preparation of the same inputs, else built here. Return the builder's tag."""
    store = chosen_store() if store is None else store
    platform = docker_platform() if store else ""
    builder = check_build.builder_tag(toolchain)
    builder_identity = builder_inputs(toolchain, platform) if store else None
    if not resolve(builder_identity, builder, store, work):
        check_build.build_builder(toolchain, work=work)
    project_identity = project_inputs(job, commit=commit, toolchain=toolchain, builder=key(builder_identity),
                                      platform=platform)
    if not resolve(project_identity, tag, store, work):
        check_build.build_project(job, commit, builder, tag, work, token=token)
    return builder


# ── the producer ─────────────────────────────────────────────────────────────────────────────────────────────────────

def toolchain_of(spec):
    """A row of infra/toolchains.tsv by its name, or the newest toolchain of a language."""
    images = [image for row, image, _, _ in check_build.toolchains() if row == spec]
    return images[0] if len(images) == 1 else check_build.newest_toolchain(spec)


def inventory(path=INVENTORY):
    """[(job, commit, toolchain)] of the public preparations that CI's consumers use (infra/prepared-images.tsv)."""
    found = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, directory, repo, commit, toolchain = line.split("\t")
        job = Job(name=name, directory=check_build.ROOT / directory, repo=repo, ref="", dockerfile="", builds=["plain"],
                  fuzz_targets=None)
        found.append((job, commit, toolchain_of(toolchain)))
    return found


def manifest_of(reference):
    return json.loads(check_build.output("crane", "manifest", reference))


def export(tag, toolchain, name, registry, layout):
    """Write the local image `tag` to the OCI layout `layout`, as the image whose first layers are the toolchain's own
    blobs from its registry, and drop those blobs from the layout: the publisher copies them from that registry, and
    refuses an image that does not start with them. Return the image's manifest digest. The local registry `registry`
    holds docker's own push of the toolchain, whose layers are recompressed, as the old base, and crane's copy of the
    toolchain's blobs, byte for byte, as the new one."""
    toolchain_hex = PINNED.fullmatch(toolchain)[1].removeprefix("sha256:")
    # The toolchain's copy has the name the publisher gives it in a store (base-<digest>), so a store on this same
    # registry, as in tests/test_prepared_docker.py, holds its blobs already and copies nothing from its registry again.
    pushed, copied, local = f"{registry}/prepared/pushed:{toolchain_hex}", \
        f"{registry}/prepared/images:base-{toolchain_hex}", f"{registry}/prepared/local:{name}"
    for source, target in ((toolchain, pushed), (tag, local)):
        if check_build.run("docker", "tag", source, target) != 0 or check_build.run("docker", "push", target) != 0:
            raise Failed(f"docker push {target} failed")
    if check_build.run("crane", "copy", toolchain, copied) != 0:
        raise Failed(f"crane copy {toolchain} failed")
    rebased = check_build.output("crane", "rebase", local, "--old_base", pushed, "--new_base", copied,
                                 "--tag", f"{registry}/prepared/image:{name}").strip()
    toolchain_manifest = manifest_of(toolchain)
    if check_build.run("crane", "pull", "--format", "oci", rebased, str(layout)) != 0:
        raise Failed(f"crane pull {rebased} failed")
    for layer in toolchain_manifest["layers"]:
        (pathlib.Path(layout) / "blobs" / "sha256" / layer["digest"].removeprefix("sha256:")).unlink(missing_ok=True)
    return PINNED.fullmatch(rebased)[1]


def produce(store, registry, out, entries):
    """Prepare each entry's builder and project image that the store does not hold, as a consumer prepares it. Write
    each to its own OCI layout out/layouts/<kind>-<key>, and out/prepared.json, which the publisher reads."""
    out = pathlib.Path(out)
    work = out / "work"
    work.mkdir(parents=True)
    platform, published, made = docker_platform(), [], set()
    for job, commit, toolchain in entries:
        builder_identity = builder_inputs(toolchain, platform)
        project_identity = project_inputs(job, commit=commit, toolchain=toolchain, builder=key(builder_identity),
                                          platform=platform)
        if project_identity is None:
            raise Failed(f"{job.name} is not eligible for the public store: a pinned toolchain and commit, public")
        wanted, held = [], {}
        for identity in (builder_identity, project_identity):
            try:
                with tempfile.TemporaryDirectory(dir=work) as scratch:
                    held[identity["kind"]] = lookup(identity, store, scratch)
                say(f"{identity['kind']} {key(identity)}: held as {held[identity['kind']]}")
            except Rejected as why:
                if key(identity) not in made:
                    say(f"{identity['kind']} {key(identity)}: prepare ({why})")
                    wanted.append(identity)
        if not wanted:
            continue
        if check_build.run("docker", "pull", toolchain) != 0:
            raise Failed(f"docker pull {toolchain} failed")
        builder = check_build.builder_tag(toolchain)
        # On the published builder, the project image holds that builder's own layers, which a consumer pulls once for
        # both. A builder that the store holds but does not serve is built here, as a consumer would build it.
        from_store = "builder" in held and pull_prepared(held["builder"], builder)
        if "builder" in held and not from_store:
            say(f"the prepared builder {held['builder']} could not be pulled: building it here")
        if not from_store:
            check_build.build_builder(toolchain, work=work)
        tags = {"builder": builder}
        if project_identity in wanted:
            tags["project"] = f"oss-verify-prepared/{job.name}:{key(project_identity)[7:19]}"
            check_build.build_project(job, commit, builder, tags["project"], work / job.name)
        for identity in wanted:
            name = f"{identity['kind']}-{key(identity).removeprefix('sha256:')}"
            digest = export(tags[identity["kind"]], toolchain, name, registry, out / "layouts" / name)
            published.append({"key": key(identity), "inputs": identity, "toolchain": toolchain, "digest": digest,
                              "layout": f"layouts/{name}"})
            made.add(key(identity))
            size = sum(path.stat().st_size for path in (out / "layouts" / name / "blobs").rglob("*") if path.is_file())
            say(f"{identity['kind']} {key(identity)}: {digest}, {size:,} bytes beside the toolchain's layers")
    (out / "prepared.json").write_text(json.dumps(published, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    say(f"{len(published)} image(s) to publish")
    return published


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m oss_verify.prepared")
    commands = parser.add_subparsers(dest="command", required=True)
    producing = commands.add_parser("produce", help="prepare the inventory's images that the store does not hold")
    producing.add_argument("--store", default=STORE)
    producing.add_argument("--registry", required=True, help="a registry on this machine, such as localhost:5000")
    producing.add_argument("--out", type=pathlib.Path, required=True)
    options = parser.parse_args(argv)
    try:
        produce(options.store, options.registry, options.out, inventory())
    except Failed as failure:
        print(f"prepared: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
