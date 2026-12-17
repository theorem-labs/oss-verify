# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""Prepared builder and project images that a later run reuses.

A preparation's identity is canonical JSON of the inputs that decide what `docker build` writes: the toolchain digest,
the contents and permissions of the build context, the source repository and commit, the selected Dockerfile, the
build arguments, the platform and the steps that build the image. No local tag, work directory or run id is in it.
Its input hash is the SHA-256 of that JSON, and its tag in the package PACKAGE is prepared-<kind>-<hex of that hash>.

The builder workflow (.github/workflows/prepared-images.yaml) prepares the inventory on main with no credential, and
hands each image that the verify step did not accept, labelled with its input hash, to the publisher
(.github/workflows/prepared-images-publish.yaml), which pushes it under its tag and attests its digest. Nothing here
checks where an image comes from: the owned step .github/scripts/prepared-images-verify reads the list that `tags`
writes, checks the publisher's attestation and the label of each tag's digest, and writes the accepted file. A run
pulls an image only by the digest of an accepted entry whose tag and input hash are those it computed itself, and
builds here each other image that it needs, which is no builder when the project image is accepted: a prepared image
never replaces a compilation, and nothing here writes to the registry.

    python3 -P -m oss_verify.prepared tags --out LIST
    python3 -P -m oss_verify.prepared produce --registry localhost:5000 --out DIR --accepted ACCEPTED
"""
import argparse
import hashlib
import inspect
import json
import os
import pathlib
import re
import sys

from . import check_build
from .check_build import Failed, Job, say, step

VERSION = 1
# The consumer's switch: 1 reuses the images of the accepted file that ACCEPTED_ENV names; unset or empty, a run
# prepares every image itself (chosen_store).
STORE_ENV = "OSS_VERIFY_PREPARED_STORE"
ACCEPTED_ENV = "OSS_VERIFY_PREPARED_ACCEPTED"
PACKAGE = "ghcr.io/theorem-labs/oss-fuzz-theorems-toolchain"
LABEL = "oss-verify.prepared.input-hash"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PINNED = re.compile(r"[^\s@]+@(sha256:[0-9a-f]{64})")
FULL_COMMIT = check_build.FULL_COMMIT
PULL_SECONDS = 600  # the longest that a consumer waits for its pull of a prepared image before it prepares it itself
INVENTORY = check_build.ROOT / "infra" / "prepared-images.tsv"


def context_hash(directory):
    """The identity of the build context `directory`: check_build.tree_hash, which hashes what docker build gets."""
    return "sha256:" + check_build.tree_hash(pathlib.Path(directory))


def recipe():
    """The source of the steps that make or rewrite a published image: a change to how an image is made changes its
    identity. The producer's export rebases and labels each image before the publisher pushes it."""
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
    """The identity of `job`'s project image at `commit` on the builder whose input hash is `builder`, or None when an
    input is not pinned or the repository is private: a public prepared image holds its source checkout."""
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
    """The input hash of an identity: the SHA-256 of its canonical JSON."""
    return None if inputs is None else "sha256:" + hashlib.sha256(canonical(inputs)).hexdigest()


def tag_of(identity):
    """The tag of `identity`'s image in PACKAGE."""
    return f"prepared-{identity['kind']}-{key(identity).removeprefix('sha256:')}"


def docker_platform():
    return check_build.output("docker", "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").strip()


def accepted(path):
    """The entries of the accepted file `path` that .github/scripts/prepared-images-verify wrote: one
    {"tag", "hash", "digest"} for each tag whose digest it accepted."""
    try:
        entries = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise Failed(f"the accepted file {path} cannot be read: {error}") from None
    if not isinstance(entries, list) or not all(
            isinstance(entry, dict) and DIGEST.fullmatch(str(entry.get("digest"))) for entry in entries):
        raise Failed(f"the accepted file {path} is not a list of entries, each with a tag, a hash and a digest")
    return entries


def entry_of(identity, entries):
    """The entry of `entries` whose tag and input hash are `identity`'s, or None."""
    return next((entry for entry in entries
                 if entry.get("tag") == tag_of(identity) and entry.get("hash") == key(identity)), None)


def use_accepted(identity, entries, local_tag):
    """Pull the image of the accepted entry whose tag and input hash are `identity`'s, by its digest, and tag it
    `local_tag`. Return whether it did: no identity, no such entry, and a pull or a tag that fails each leave the
    caller to prepare the image itself."""
    if identity is None:
        return False
    found = entry_of(identity, entries)
    if found is None:
        say(f"no accepted prepared {identity['kind']} image {tag_of(identity)}: preparing it here")
        return False
    image = f"{PACKAGE}@{found['digest']}"
    step(f"pull the prepared {identity['kind']} image {image}")
    if not pull_prepared(image, local_tag):
        say(f"the prepared image {image} could not be pulled: preparing it here")
        return False
    return True


def pull_prepared(image, tag):
    """Pull the image `image` and tag it `tag`; return whether both worked. A pull that hangs is stopped after
    PULL_SECONDS and counts as refused, so that the caller prepares the image itself."""
    return check_build.run("timeout", str(PULL_SECONDS), "docker", "pull", image) == 0 and \
        check_build.run("docker", "tag", image, tag) == 0


def chosen_store():
    """Whether this run reuses prepared images: True when STORE_ENV is 1, False when it is unset or empty."""
    value = os.environ.get(STORE_ENV, "")
    if value not in ("", "1"):
        raise Failed(f"{STORE_ENV} is {value!r}: set it to 1 to reuse prepared images, or leave it unset")
    return value == "1"


def prepare(job, commit, work, toolchain, tag, token=None):
    """`job`'s project image `tag` at `commit`. With the switch on (chosen_store), it, or else the builder that it is
    built on, comes from the accepted file that ACCEPTED_ENV names, by the digest of the entry whose tag and input hash
    are its own; else, and with no such file or one that cannot be read, each is built here. The project is built FROM
    the builder tag `<tag>-builder`, named after `tag`, which carries a hash of this run's work directory
    (check_build.project_tag); the pull of the accepted digest or the builder's own build sets it, since another run on
    this engine can move the builder's shared tag. Return the id of that builder, the one that the project image was
    built on; or None when the project image came from an accepted entry: it stands on the builder that the publisher
    used, whose digest need not be the builder entry's now, and this run prepares none."""
    entries = None
    if chosen_store():
        path = os.environ.get(ACCEPTED_ENV, "")
        if path and pathlib.Path(path).is_file():
            try:
                entries = accepted(path)
            except Failed as failure:
                say(f"{failure}: preparing each image here")
        else:
            say(f"{ACCEPTED_ENV} names no accepted file: preparing each image here")
    platform = docker_platform() if entries is not None else ""
    builder_identity = builder_inputs(toolchain, platform) if entries is not None else None
    project_identity = project_inputs(job, commit=commit, toolchain=toolchain, builder=key(builder_identity),
                                      platform=platform)
    if use_accepted(project_identity, entries, tag):
        return None
    builder = f"{tag}-builder"
    check_build.record_image(work / check_build.IMAGES, builder)
    if not use_accepted(builder_identity, entries, builder):
        check_build.build_builder(toolchain, work=work, own=builder)
    check_build.build_project(job, commit, builder, tag, work, token=token)
    return check_build.image_id(builder)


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


def identities(job, commit, toolchain, platform):
    """(builder identity, project identity) of an inventory entry; Failed for an entry that no public image may hold."""
    builder_identity = builder_inputs(toolchain, platform)
    project_identity = project_inputs(job, commit=commit, toolchain=toolchain, builder=key(builder_identity),
                                      platform=platform)
    if project_identity is None:
        raise Failed(f"{job.name} is not eligible for a public prepared image: a pinned toolchain and commit, public")
    return builder_identity, project_identity


def tags(entries, platform):
    """[{"tag", "hash"}] of each distinct builder and project identity of the inventory entries `entries`, sorted by
    tag: the list that .github/scripts/prepared-images-verify checks."""
    listed = {}
    for job, commit, toolchain in entries:
        for identity in identities(job, commit, toolchain, platform):
            listed[tag_of(identity)] = key(identity)
    return [{"tag": tag, "hash": listed[tag]} for tag in sorted(listed)]


def manifest_of(reference):
    return json.loads(check_build.output("crane", "manifest", reference))


def export(tag, toolchain, name, registry, layout, input_hash):
    """Write the local image `tag`, with the label LABEL=`input_hash`, to the OCI layout `layout`, as the image whose
    first layers are the toolchain's own blobs from its registry, and drop those blobs from the layout: the publisher
    copies them from that registry. Return the labelled image's manifest digest, which covers the label. The local
    registry `registry` holds docker's own push of the toolchain, whose layers are recompressed, as the old base, and
    crane's copy of the toolchain's blobs, byte for byte, as the new one."""
    toolchain_hex = PINNED.fullmatch(toolchain)[1].removeprefix("sha256:")
    pushed, copied, local, image = f"{registry}/prepared/pushed:{toolchain_hex}", \
        f"{registry}/prepared/images:base-{toolchain_hex}", f"{registry}/prepared/local:{name}", \
        f"{registry}/prepared/image:{name}"
    for source, target in ((toolchain, pushed), (tag, local)):
        if check_build.run("docker", "tag", source, target) != 0 or check_build.run("docker", "push", target) != 0:
            raise Failed(f"docker push {target} failed")
    if check_build.run("crane", "copy", toolchain, copied) != 0:
        raise Failed(f"crane copy {toolchain} failed")
    rebased = check_build.output("crane", "rebase", local, "--old_base", pushed, "--new_base", copied,
                                 "--tag", image).strip()
    labelled = check_build.output("crane", "mutate", rebased, "--label", f"{LABEL}={input_hash}",
                                  "--tag", image).strip()
    toolchain_manifest = manifest_of(toolchain)
    if check_build.run("crane", "pull", "--format", "oci", labelled, str(layout)) != 0:
        raise Failed(f"crane pull {labelled} failed")
    for layer in toolchain_manifest["layers"]:
        (pathlib.Path(layout) / "blobs" / "sha256" / layer["digest"].removeprefix("sha256:")).unlink(missing_ok=True)
    return PINNED.fullmatch(labelled)[1]


def produce(registry, out, entries, accepted_entries):
    """Prepare each builder and project image of the inventory entries `entries` that `accepted_entries` holds no
    entry of, as a consumer prepares it, and hand it over to the publisher: its labelled OCI layout out/layouts/<tag>,
    and its entry of out/prepared.json. An accepted builder is pulled by its digest, so that a project that is not
    accepted is built on it, and holds the builder layers that a consumer pulls once for both."""
    out = pathlib.Path(out)
    work = out / "work"
    work.mkdir(parents=True)
    platform, published, made, ready = docker_platform(), [], set(), set()
    for job, commit, toolchain in entries:
        builder_identity, project_identity = identities(job, commit, toolchain, platform)
        wanted = [identity for identity in (builder_identity, project_identity)
                  if key(identity) not in made and entry_of(identity, accepted_entries) is None]
        if not wanted:
            continue
        if check_build.run("docker", "pull", toolchain) != 0:
            raise Failed(f"docker pull {toolchain} failed")
        builder = check_build.builder_tag(toolchain)
        if key(builder_identity) not in ready:
            if not use_accepted(builder_identity, accepted_entries, builder):
                check_build.build_builder(toolchain, work=work)
            ready.add(key(builder_identity))
        local = {"builder": builder}
        if project_identity in wanted:
            local["project"] = f"oss-verify-prepared/{job.name}:{key(project_identity)[7:19]}"
            check_build.build_project(job, commit, builder, local["project"], work / job.name)
        for identity in wanted:
            tag = tag_of(identity)
            digest = export(local[identity["kind"]], toolchain, tag, registry, out / "layouts" / tag, key(identity))
            published.append({"tag": tag, "hash": key(identity), "kind": identity["kind"], "inputs": identity,
                              "toolchain": toolchain, "digest": digest, "layout": f"layouts/{tag}"})
            made.add(key(identity))
            size = sum(path.stat().st_size for path in (out / "layouts" / tag / "blobs").rglob("*") if path.is_file())
            say(f"{tag}: {digest}, {size:,} bytes beside the toolchain's layers")
    (out / "prepared.json").write_text(json.dumps(published, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    say(f"{len(published)} image(s) to hand over")
    return published


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m oss_verify.prepared")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("tags", help="write the tag and input hash of each image of the inventory, the list "
                                               "that .github/scripts/prepared-images-verify checks")
    listing.add_argument("--out", type=pathlib.Path, required=True)
    producing = commands.add_parser("produce", help="prepare the inventory's images that the verify step did not "
                                                    "accept, and hand them over to the publisher")
    producing.add_argument("--registry", required=True, help="a registry on this machine, such as localhost:5000")
    producing.add_argument("--out", type=pathlib.Path, required=True)
    producing.add_argument("--accepted", type=pathlib.Path, required=True,
                           help="the accepted file that .github/scripts/prepared-images-verify wrote")
    options = parser.parse_args(argv)
    try:
        if options.command == "tags":
            listed = tags(inventory(), docker_platform())
            options.out.write_text(json.dumps(listed, indent=1) + "\n", encoding="utf-8")
        else:
            produce(options.registry, options.out, inventory(), accepted(options.accepted))
    except Failed as failure:
        print(f"prepared: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
