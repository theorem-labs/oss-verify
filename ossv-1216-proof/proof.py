#!/usr/bin/env python3
# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The behaviour proof of Dispatch issue OSSV-1216 (theorem-labs/oss-verify#340): oss-verify check's two image builds,
run through the real check_build.build_builder and check_build.build_project of a checked-out commit, on a real Docker
daemon. This file is not part of the checked commit and never imports its code: each build runs in a child python3
whose PYTHONPATH is the src/ of the tree it builds, so the tree's own infra/base-builder and infra/toolchains.tsv are
what it builds.

    proof.py docker29 CHECKED OUT VERSION
        Docker VERSION, 29.9.3 or 29.10.1 (Docker-in-Docker, pinned by digest), on the containerd image store, the
        default of a fresh Docker 29, with its own buildx. The sequence below; on 29.9.3, then R, NC2 and NC3 below.
    proof.py containerd CHECKED OUT [BUILDX_PLUGINS]
        The runner's own Docker (28.0.4), moved to the containerd image store. The sequence below. Then F: each buildx
        plugin in BUILDX_PLUGINS (a directory of <version>/cli-plugins/docker-buildx) builds the builder and the
        project twice with the variable set.
    proof.py docker20 CHECKED OUT
        Docker 20.10.24 (Docker-in-Docker, pinned by digest), whose docker build is the CLI's own BuildKit, with no
        buildx: E, the builder and the project build twice with DOCKER_BUILDKIT=1; `--provenance=false`, the
        alternative to the variable, fails there; with the legacy builder (DOCKER_BUILDKIT=0) the variable changes no
        exit code.

The sequence: A, the builder and the example fixture's project image built three times keep one builder.image and one
project_image, and the second and third builds run no step. NC1 (negative control): the same with buildx's default
attestation restored (check_build's build_environment replaced by this process's environment, as before the change)
gives a new builder.image and a new project_image each time, and on Docker 29.9.3 the project's steps run again; on
another daemon whether they run again is kept as an observation, since Docker 28.0.4 and 29.10.1 read them from the
cache. A4: with the change again, A's ids come back from the cache. C: one
byte of the fixture changed keeps the builder, runs the project's steps from the COPY of the fixture on, and gives a
new project_image. D: one byte of a builder input (infra/base-builder/compile) changed runs the builder's steps from
the COPY of compile on, gives a new builder.image, and runs every step of the project. C' and D' (stale-cache
controls) inject the fault C and D must catch, a stale cache that gives the original inputs' images for the changed
ones: C' builds the original fixture on A's builder into C's tag, and D' the checked tree's builder and the original
fixture's project on it into D's tag. Each gets A's ids back with every step from the cache, and C's and D's tests
reject that as the changed input's result: their miss tests fail and no id is new.

R (on Docker 29.9.3): the change's regression test, Builder.test_identical_image_builds_keep_image_ids of
tests/test_builder.py, run by pytest on the checked tree as the c shard of its tests.yaml runs it (OV_DOCKER_TESTS=1,
its src/ on PYTHONPATH, -c pyproject.toml; in one process, not pytest-xdist's workers), on that daemon, once the newest
C toolchain image is pulled there as that job pulls it, and with no BUILDX_NO_DEFAULT_ATTESTATIONS from this process:
1 passed, nothing skipped. Its class's setUpClass builds the builder and the fixture's project image and compiles the
fixture's builds in containers that mount directories of its temporary directory; the daemon's container mounts that
directory (OUT/pytest-tmp) at its own path, so each compile's $OUT is where the class reads it, and the class must find
every fuzz target of the fixture there. NC2 and NC3 (negative controls) run the same test, unchanged and in the same
way, in a child that wraps check_build.build_builder (NC2) or check_build.build_project (NC3) alone so that each of its
calls restores buildx's default attestation, as before the change (check_build.build_environment returns the child's
environment as it is while the call runs). Each must fail the test itself, not its setUpClass, on its image-id
assertion, with the builder's id (NC2) or the project image's (NC3) the first that differs, and both calls of the
wrapped function, setUpClass's and the test's, must have run with the attestation restored. Every docker command of
the three runs is real.

Each build's whole log is OUT/<label>.log and is printed as it runs. OUT/results.json holds every build (its command,
the tree, exit code, tag, image id and each step's CACHED or ran), every other command with its whole output (R's,
NC2's and NC3's pytest runs too, with their JUnit reports), and every expectation. The exit code is 0 only when every
expectation that is not an observation holds.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time
from xml.etree import ElementTree

DOCKER20 = "docker@sha256:af96c680a7e1f853ebdd50c1e0577e5df4089b033102546dd6417419564df3b5"  # docker:20.10.24-dind
DOCKER29 = {  # docker:<version>-dind
    "29.9.3": "docker@sha256:7bf70dcb85c822e3fa6f2d332143e474b99147b9d7b39102b0cfe8b04a7dd61b",
    "29.10.1": "docker@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679",
}
VARIABLE = "BUILDX_NO_DEFAULT_ATTESTATIONS"

# The child: one build through the checked tree's own code. With PROOF_DEFAULT_ATTESTATIONS=1 it restores buildx's
# default attestation, as before the change: check_build.build_environment returns this process's environment as it is.
CHILD = r"""
import json, os, pathlib, sys
from oss_verify import check_build
if os.environ.get("PROOF_DEFAULT_ATTESTATIONS") == "1" and hasattr(check_build, "build_environment"):
    check_build.build_environment = lambda: dict(os.environ)
mode = sys.argv[1]
if mode == "builder":
    tag = check_build.build_builder()
else:
    builder, tag, fixture, work = sys.argv[2:6]
    job = check_build.Job(name="example", directory=pathlib.Path(fixture), repo="https://example.invalid/example",
                          ref="", dockerfile="", builds=["plain"], fuzz_targets=None)
    check_build.build_project(job, "0" * 40, builder, tag, pathlib.Path(work))
print("PROOF-RESULT " + json.dumps({"tag": tag, "id": check_build.image_id(tag)}), flush=True)
"""

# The change's regression test in the checked tree, which the c shard of the job docker of its tests.yaml runs.
REGRESSION = "tests/test_builder.py::Builder::test_identical_image_builds_keep_image_ids"
# pytest's options: those of that job, but for its pytest-xdist workers, which would run the test in a process other
# than PYTEST_CHILD's; with every outcome listed (-rA) and the long traceback. Each run adds a JUnit report.
PYTEST = ["-q", "-p", "no:cacheprovider", "-c", "pyproject.toml", "-rA", "--tb=long"]
# The test's comparison of the two images' ids before and after their second builds: the line that pytest's long
# traceback marks (">") when that comparison fails.
ASSERTION = re.compile(r"^>\s+self\.assertEqual\(\[check_build\.image_id\(image\) for image in images\], before\)\s*$",
                       re.MULTILINE)

# The child that runs pytest (argv[2:]) in its own process. With argv[1] the name of a function of check_build
# (build_builder or build_project), it first wraps that function alone: while each call of it runs,
# check_build.build_environment returns this process's environment as it is, which restores buildx's default
# attestation, as before the change, and logs to $PROOF_FAULT_LOG what that environment holds of the variable. With
# argv[1] "-" it wraps nothing. When pytest ends, it prints what Builder.setUpClass found in the fixture's builds.
PYTEST_CHILD = r"""
import functools, json, os, sys
import pytest
from oss_verify import check_build
name = sys.argv[1]
if name != "-":
    original, suppressed = getattr(check_build, name), check_build.build_environment

    def restored():
        environment = dict(os.environ)
        with open(os.environ["PROOF_FAULT_LOG"], "a", encoding="utf-8") as log:
            print(json.dumps({"function": name, "variable": environment.get("BUILDX_NO_DEFAULT_ATTESTATIONS")}),
                  file=log)
        return environment

    @functools.wraps(original)
    def faulted(*args, **kwargs):
        check_build.build_environment = restored
        try:
            return original(*args, **kwargs)
        finally:
            check_build.build_environment = suppressed

    setattr(check_build, name, faulted)
code = pytest.main(sys.argv[2:])
module = next((m for n, m in list(sys.modules.items()) if n.rpartition(".")[2] == "test_builder"), None)
builder = getattr(module, "Builder", None)
found = getattr(builder, "found", None) or {}
print("PROOF-CLASS " + json.dumps({"expected": sorted(getattr(module, "TARGETS", ())),
                                   **{key: getattr(builder, key, None) for key in ("targets", "problems", "missing")},
                                   "found": {build: sorted(names) for build, names in found.items()}},
                                  default=str), flush=True)
sys.exit(int(code))
"""

STEP = re.compile(r"^#(\d+) \[(?:[^\]]* )?(\d+)/(\d+)\] (.*)$")
END = re.compile(r"^#(\d+) (CACHED|DONE\b.*|ERROR\b.*)$")


class Proof:
    def __init__(self, out):
        self.out = out
        self.builds = []
        self.expectations = []
        self.facts = {}

    def command(self, label, argv, env=None, check=False, cwd=None):
        """Run a command (in `cwd`, if given), print and keep its output, and return (exit code, stdout, stderr)."""
        done = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace")
        where = f"(in {cwd}) " if cwd else ""
        print(f"\n{where}$ {' '.join(argv)}\n{done.stdout}{done.stderr}exit {done.returncode}", flush=True)
        self.facts[label] = {"argv": argv, **({"cwd": str(cwd)} if cwd else {}), "exit": done.returncode,
                             "output": done.stdout + done.stderr}
        if check and done.returncode != 0:
            raise SystemExit(f"{label}: {' '.join(argv)} failed")
        return done.returncode, done.stdout, done.stderr

    def build(self, label, tree, mode, *args, attestations_default=False, env=None):
        """One build through `tree`'s check_build, in a child; its record."""
        environment = dict(env if env is not None else os.environ)
        environment["PYTHONPATH"] = str(tree / "src")
        environment.pop(VARIABLE, None)
        if attestations_default:
            environment["PROOF_DEFAULT_ATTESTATIONS"] = "1"
        print(f"\n===== {label}: {mode} {' '.join(args)} (tree {tree}, default attestation "
              f"{'restored' if attestations_default else 'off, as the change does'}) =====", flush=True)
        start = time.monotonic()
        log = self.out / f"{label}.log"
        result, steps, ends = None, {}, {}
        with open(log, "w", encoding="utf-8") as kept:
            proc = subprocess.Popen([sys.executable, "-c", CHILD, mode, *args], cwd=tree, env=environment,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace")
            for line in proc.stdout:
                kept.write(line)
                print(f"[{label}] {line}", end="", flush=True)
                line = line.rstrip("\n")
                if line.startswith("PROOF-RESULT "):
                    result = json.loads(line.removeprefix("PROOF-RESULT "))
                elif match := STEP.match(line):
                    steps.setdefault(match[1], (int(match[2]), match[4]))
                elif match := END.match(line):
                    ends[match[1]] = match[2]
            code = proc.wait()
        listed = sorted((number, text, ends.get(key, "")) for key, (number, text) in steps.items())
        record = {"label": label, "mode": mode, "args": list(args), "tree": str(tree),
                  "default_attestation": attestations_default, "exit": code,
                  "seconds": round(time.monotonic() - start, 1), "tag": (result or {}).get("tag"),
                  "id": (result or {}).get("id"), "log": log.name,
                  "steps": [{"step": number, "text": text, "cached": end == "CACHED", "end": end}
                            for number, text, end in listed if number > 1]}
        print(f"===== {label}: exit {code}, id {record['id']}, steps "
              + ", ".join(f"{s['step']}:{'CACHED' if s['cached'] else 'ran'}" for s in record["steps"]), flush=True)
        self.builds.append(record)
        return record

    def expect(self, name, holds, detail, kind="requirement"):
        """Record an expectation. An observation is kept and printed, and decides nothing."""
        word = ("seen" if holds else "not seen") if kind == "observation" else ("PASS" if holds else "FAIL")
        print(f"{word} [{kind}] {name}: {detail}", flush=True)
        self.expectations.append({"name": name, "kind": kind, "holds": bool(holds), "detail": detail})

    def finish(self):
        (self.out / "results.json").write_text(json.dumps(
            {"facts": self.facts, "builds": self.builds, "expectations": self.expectations}, indent=1), encoding="utf-8")
        counted = [e for e in self.expectations if e["kind"] != "observation"]
        failed = [e["name"] for e in counted if not e["holds"]]
        print(f"\n{len(counted) - len(failed)} of {len(counted)} expectations hold"
              + (f"; failed: {', '.join(failed)}" if failed else ""), flush=True)
        return 1 if failed else 0


def all_cached(build):
    return build["exit"] == 0 and bool(build["steps"]) and all(s["cached"] for s in build["steps"])


def all_ran(build):
    return build["exit"] == 0 and bool(build["steps"]) and not any(s["cached"] for s in build["steps"])


def misses_from(build, prefix):
    """The steps before the first whose text starts with `prefix` hit the cache, and it and every step after it ran."""
    first = next((i for i, s in enumerate(build["steps"]) if s["text"].startswith(prefix)), None)
    return (build["exit"] == 0 and first is not None and all(s["cached"] for s in build["steps"][:first])
            and not any(s["cached"] for s in build["steps"][first:]))


def cached_list(build):
    return [(s["text"][:60], s["cached"]) for s in build["steps"]]


def flip_one_byte(path):
    """Change one byte of `path`: the case of the first ASCII letter of its second line. Return what changed."""
    data = bytearray(path.read_bytes())
    start = data.index(b"\n") + 1
    offset = next(i for i in range(start, len(data)) if chr(data[i]).isascii() and chr(data[i]).isalpha())
    before = hashlib.sha256(data).hexdigest()
    data[offset] ^= 0x20
    path.write_bytes(bytes(data))
    return {"file": str(path), "offset": offset, "before_sha256": before,
            "after_sha256": hashlib.sha256(data).hexdigest()}


def copy_tree(source, target):
    shutil.copytree(source, target, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    return target


def record_docker(proof, prefix, env=None):
    proof.command(f"{prefix} docker version", ["docker", "version"], env=env)
    proof.command(f"{prefix} docker buildx version", ["docker", "buildx", "version"], env=env)
    proof.command(f"{prefix} docker info", ["docker", "info"], env=env)
    done = subprocess.run(["docker", "info", "--format", "{{json .}}"], env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True)
    info = json.loads(done.stdout) if done.returncode == 0 and done.stdout.strip() else {}
    proof.facts[f"{prefix} image store"] = {"Driver": info.get("Driver"), "DriverStatus": info.get("DriverStatus"),
                                            "ServerVersion": info.get("ServerVersion")}
    return info


def start_dind(proof, name, image, port, plugins=(), daemon_json=None, mounts=()):
    """Start Docker-in-Docker `image` as `name` on 127.0.0.1:`port`, with each directory of `mounts` at its own path
    (so that a container of that daemon that mounts a path under one mounts this machine's directory), copy its docker
    client out (and the plugins named, from /usr/local/libexec/docker/cli-plugins), and return the environment that
    uses that client and daemon alone: its own DOCKER_CONFIG, whose cli-plugins holds only those plugins."""
    argv = ["docker", "run", "-d", "--privileged", "--name", name, "-e", "DOCKER_TLS_CERTDIR=",
            "-p", f"127.0.0.1:{port}:2375"]
    for path in mounts:
        argv += ["-v", f"{path}:{path}"]
    if daemon_json is not None:
        path = proof.out / f"{name}-daemon.json"
        path.write_text(json.dumps(daemon_json), encoding="utf-8")
        argv += ["-v", f"{path}:/etc/docker/daemon.json:ro"]
    # The entrypoint adds --host=tcp://0.0.0.0:2375 when DOCKER_TLS_CERTDIR is empty; a dockerd from 27 on listens on
    # TCP without TLS only with --tls=false, which an older one takes too.
    proof.command(f"{name} start", [*argv, image, "--tls=false"], check=True)
    for _ in range(90):
        if subprocess.run(["docker", "-H", f"tcp://127.0.0.1:{port}", "version"], capture_output=True).returncode == 0:
            break
        time.sleep(1)
    else:
        proof.command(f"{name} logs", ["docker", "logs", name])
        raise SystemExit(f"{name}: its daemon did not answer within 90 s")
    bin_dir, config = proof.out / f"{name}-bin", proof.out / f"{name}-config"
    (config / "cli-plugins").mkdir(parents=True)
    bin_dir.mkdir()
    proof.command(f"{name} client copy", ["docker", "cp", f"{name}:/usr/local/bin/docker", str(bin_dir / "docker")],
                  check=True)
    for plugin in plugins:
        proof.command(f"{name} {plugin} copy", ["docker", "cp", f"{name}:/usr/local/libexec/docker/cli-plugins/{plugin}",
                                                str(config / "cli-plugins" / plugin)], check=True)
    return {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "DOCKER_HOST": f"tcp://127.0.0.1:{port}", "DOCKER_CONFIG": str(config)}


def sequence(proof, checked, env, misses_required=False):
    """A, NC1, A4, C, C', D and D' on the daemon `env` reaches; return the fixture and the work directory."""
    fixture = checked / "tests" / "fixtures" / "example"
    work = proof.out / "work"
    work.mkdir()

    def pair(label, tree, fixture, tag, **options):
        builder = proof.build(f"{label}-builder", tree, "builder", env=env, **options)
        project = proof.build(f"{label}-project", tree, "project", builder["tag"] or "missing", tag, str(fixture),
                              str(work), env=env, **options)
        return builder, project

    a = [pair(f"A{i}", checked, fixture, "ossv-1216-proof-example:a") for i in (1, 2, 3)]
    proof.expect("A: three builds of the builder keep one builder.image", len({b["id"] for b, _ in a}) == 1
                 and all(b["exit"] == 0 and b["id"] for b, _ in a), str([b["id"] for b, _ in a]))
    proof.expect("A: three builds of the project keep one project_image", len({p["id"] for _, p in a}) == 1
                 and all(p["exit"] == 0 and p["id"] for _, p in a), str([p["id"] for _, p in a]))
    proof.expect("A: the second and third builds of the builder and the project run no step",
                 all(all_cached(b) and all_cached(p) for b, p in a[1:]),
                 str([[s["cached"] for s in x["steps"]] for b, p in a[1:] for x in (b, p)]))
    builder_a, project_a = a[0]

    nc = [pair(f"NC1-{i}", checked, fixture, "ossv-1216-proof-example:a", attestations_default=True)
          for i in (1, 2, 3)]
    ids = [b["id"] for b, _ in nc]
    proof.expect("NC1: with the default attestation restored, each build of the builder gets a new builder.image",
                 len(set(ids)) == 3 and builder_a["id"] not in ids and all(b["exit"] == 0 for b, _ in nc),
                 f"A {builder_a['id']}, NC1 {ids}", kind="negative control")
    proof.expect("NC1: with the default attestation restored, each build of the project gets a new project_image",
                 len({p["id"] for _, p in nc}) == 3 and project_a["id"] not in {p["id"] for _, p in nc},
                 str([p["id"] for _, p in nc]), kind="negative control")
    proof.expect("NC1: with the default attestation restored, the project's steps run again after each builder build",
                 all(all_ran(p) for _, p in nc), str([[s["cached"] for s in p["steps"]] for _, p in nc]),
                 kind="negative control" if misses_required else "observation")

    back = pair("A4", checked, fixture, "ossv-1216-proof-example:a")
    proof.expect("A4: with the change again, the builder gets A's builder.image back and the project hits the cache",
                 back[0]["id"] == builder_a["id"] and all_cached(back[0]) and back[1]["id"] == project_a["id"]
                 and all_cached(back[1]), f"{back[0]['id']} {back[1]['id']}")

    changed_fixture = copy_tree(fixture, proof.out / "fixture-c")
    proof.facts["C changed byte"] = flip_one_byte(changed_fixture / "example.c")
    c = pair("C", checked, changed_fixture, "ossv-1216-proof-example:c")
    proof.expect("C: one fixture byte changed keeps builder.image", c[0]["id"] == builder_a["id"] and all_cached(c[0]),
                 str(c[0]["id"]))
    proof.expect("C: one fixture byte changed runs the project's steps from the COPY of the fixture on",
                 misses_from(c[1], "COPY . "), str(cached_list(c[1])))
    proof.expect("C: one fixture byte changed gives a new project_image", c[1]["id"] not in (None, project_a["id"]),
                 str(c[1]["id"]))
    # C' injects the fault C must catch: in place of the changed fixture's project_image, the original fixture's from
    # the cache. The real build of the original fixture on A's builder, into C's tag, gives what a stale cache would
    # give for the changed fixture: A's project_image, with every step read from the cache.
    stale = proof.build("C-stale-project", checked, "project", builder_a["tag"], "ossv-1216-proof-example:c",
                        str(fixture), str(work), env=env)
    proof.expect("C': A's cached project_image, built from the original fixture into C's tag, fails C's miss and "
                 "new-image tests",
                 stale["id"] == project_a["id"] and all_cached(stale) and not misses_from(stale, "COPY . "),
                 f"C' {stale['id']}, A {project_a['id']}, C {c[1]['id']}; steps {cached_list(stale)}",
                 kind="stale-cache control")
    again = proof.build("C-back-project", checked, "project", builder_a["tag"], "ossv-1216-proof-example:a",
                        str(fixture), str(work), env=env)
    proof.expect("C: the fixture as it was hits the cache and gets A's project_image back",
                 all_cached(again) and again["id"] == project_a["id"], str(again["id"]))

    tree = copy_tree(checked, proof.out / "tree-d")
    proof.facts["D changed byte"] = flip_one_byte(tree / "infra" / "base-builder" / "compile")
    d = pair("D", tree, fixture, "ossv-1216-proof-example:d")
    proof.expect("D: one builder byte changed runs the builder's steps from the COPY of compile on",
                 misses_from(d[0], "COPY compile "), str(cached_list(d[0])))
    proof.expect("D: one builder byte changed gives a new builder.image", d[0]["id"] not in (None, builder_a["id"]),
                 str(d[0]["id"]))
    proof.expect("D: one builder byte changed runs every step of the project and gives a new project_image",
                 all_ran(d[1]) and d[1]["id"] not in (None, project_a["id"]), str(d[1]["id"]))
    # D' injects the fault D must catch: in place of the changed builder's builder.image and project_image, the
    # original builder's from the cache. The real builds of the checked tree's builder, and of the original fixture's
    # project on it into D's tag, give what a stale cache would give for the changed builder input: A's builder.image
    # and project_image, with every step read from the cache.
    d_stale = pair("D-stale", checked, fixture, "ossv-1216-proof-example:d")
    proof.expect("D': A's cached builder.image, and project_image in D's tag, built from the checked tree, fail D's "
                 "miss and new-image tests",
                 d_stale[0]["id"] == builder_a["id"] and all_cached(d_stale[0]) and d_stale[1]["id"] == project_a["id"]
                 and all_cached(d_stale[1]) and not misses_from(d_stale[0], "COPY compile ")
                 and not all_ran(d_stale[1]),
                 f"builder: D' {d_stale[0]['tag']} {d_stale[0]['id']}, A {builder_a['tag']} {builder_a['id']}, "
                 f"D {d[0]['tag']} {d[0]['id']}; project: D' {d_stale[1]['id']}, A {project_a['id']}, D {d[1]['id']}; "
                 f"steps {[cached_list(x) for x in d_stale]}", kind="stale-cache control")
    return fixture, work


def containerd_store(proof, info, where):
    snapshotter = any("io.containerd.snapshotter" in str(value) for value in info.get("DriverStatus") or [])
    proof.expect(f"{where}: the daemon uses the containerd image store", snapshotter,
                 f"server {info.get('ServerVersion')}, Driver {info.get('Driver')!r}, "
                 f"DriverStatus {info.get('DriverStatus')!r}")


def docker29(proof, checked, version):
    # R, NC2 and NC3 run on 29.9.3 alone. The test's class compiles the fixture in containers that mount directories of
    # its temporary directory, so the daemon's container mounts that directory at its own path.
    scratch = proof.out / "pytest-tmp" if version == "29.9.3" else None
    if scratch:
        scratch.mkdir()
    env = start_dind(proof, "ossv-1216-docker29", DOCKER29[version], "2376", plugins=["docker-buildx"],
                     daemon_json={"features": {"containerd-snapshotter": True}}, mounts=[scratch] if scratch else ())
    info = record_docker(proof, "docker29", env=env)
    proof.expect(f"docker29: the daemon and the client are Docker {version}, with buildx",
                 info.get("ServerVersion") == version and proof.facts["docker29 docker buildx version"]["exit"] == 0,
                 f"server {info.get('ServerVersion')}, buildx {proof.facts['docker29 docker buildx version']['output']}")
    containerd_store(proof, info, "docker29")
    sequence(proof, checked, env, misses_required=version == "29.9.3")
    if scratch:
        regression(proof, checked, env, scratch)


def junit(path):
    """A pytest JUnit XML report: its counts, and each test case with its outcomes (failure, error, skipped; none when
    it passed) and the message and text of the first."""
    try:
        root = ElementTree.parse(path).getroot()
    except (OSError, ElementTree.ParseError) as error:
        return {"counts": None, "cases": [], "unread": str(error)}
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    if suite is None:
        return {"counts": None, "cases": [], "unread": "no testsuite"}
    cases = []
    for case in suite.iter("testcase"):
        outcomes = [child for child in case if child.tag in ("failure", "error", "skipped")]
        cases.append({"classname": case.get("classname"), "name": case.get("name"),
                      "outcomes": [child.tag for child in outcomes],
                      "message": outcomes[0].get("message", "") if outcomes else "",
                      "text": (outcomes[0].text or "") if outcomes else ""})
    return {"counts": {key: int(suite.get(key, "0")) for key in ("tests", "failures", "errors", "skipped")},
            "cases": cases}


def the_test(report):
    """The one test case of the JUnit `report` if it is REGRESSION's, else None."""
    cases = report["cases"]
    if (len(cases) == 1 and cases[0]["name"] == REGRESSION.rpartition("::")[2]
            and (cases[0]["classname"] or "").endswith("test_builder.Builder")):
        return cases[0]
    return None


def set_up(found):
    """Whether Builder.setUpClass, as PYTEST_CHILD prints it, found every fuzz target of the fixture in the builds'
    $OUT directories, with no problem and none missing: its compiles wrote where it reads."""
    return (bool(found.get("expected")) and found.get("targets") == found["expected"] and found.get("problems") == []
            and found.get("missing") == [])


def regression(proof, checked, env, scratch):
    """R, NC2 and NC3 on the daemon `env` reaches, with `scratch`, which its container mounts at its own path, as each
    pytest run's temporary directory."""
    environment = {**env, "OV_DOCKER_TESTS": "1", "PYTHONPATH": str(checked / "src"), "TMPDIR": str(scratch)}
    environment.pop(VARIABLE, None)
    # The test's class skips unless the daemon has the newest C toolchain image (tests/test_builder.py, docker_ready);
    # the job docker of tests.yaml pulls it before its tests, and so does this.
    newest = "from oss_verify import check_build; print(check_build.newest_toolchain())"
    found, toolchain, _ = proof.command("R toolchain", [sys.executable, "-P", "-c", newest], env=environment,
                                        cwd=checked)
    toolchain = toolchain.strip()
    pulled, _, _ = proof.command("R toolchain pull", ["docker", "pull", toolchain], env=environment)
    proof.expect("R: the daemon has the newest C toolchain image, which the test's class builds on",
                 found == 0 and pulled == 0, toolchain)

    def run(label, function, extra=None):
        """REGRESSION in PYTEST_CHILD, with `function` wrapped ("-": none): (exit code, pytest's last line, the
        test's JUnit case, the JUnit counts, what setUpClass found)."""
        report = proof.out / f"{label}.junit.xml"
        code, out, _ = proof.command(f"{label} pytest", [sys.executable, "-P", "-c", PYTEST_CHILD, function, *PYTEST,
                                                         f"--junitxml={report}", REGRESSION],
                                     env={**environment, **(extra or {})}, cwd=checked)
        proof.facts[f"{label} junit"] = result = junit(report)
        lines = [line.strip("= ") for line in out.splitlines() if line.strip("= ")]
        classes = [json.loads(line.removeprefix("PROOF-CLASS ")) for line in lines if line.startswith("PROOF-CLASS ")]
        proof.facts[f"{label} setUpClass"] = setup = classes[-1] if classes else {}
        summary = next((line for line in reversed(lines) if not line.startswith("PROOF-CLASS ")), "")
        return code, summary, the_test(result), result["counts"], setup

    def outcome(code, summary, case, counts):
        return (f"exit {code}; {summary!r}; JUnit {counts}, outcomes "
                f"{case['outcomes'] if case else 'no such test case'}; "
                + " | ".join((case["message"] if case else "").splitlines()[:4]))

    code, summary, case, counts, setup = run("R", "-")
    proof.expect("R: the regression test, run as tests.yaml runs it, passes: 1 passed, nothing skipped",
                 code == 0 and bool(re.fullmatch(r"1 passed(?:, \d+ warnings?)? in .+", summary))
                 and case is not None and case["outcomes"] == []
                 and counts == {"tests": 1, "failures": 0, "errors": 0, "skipped": 0},
                 outcome(code, summary, case, counts))
    proof.expect("R: Builder.setUpClass's compiles wrote each build's $OUT where the class reads it: every fuzz target "
                 "of the fixture found, no problem, none missing", set_up(setup), json.dumps(setup))

    for label, function, first, image in (("NC2", "build_builder", 0, "builder.image"),
                                          ("NC3", "build_project", 1, "project_image")):
        log = proof.out / f"{label}-restored-calls.jsonl"
        code, summary, case, counts, setup = run(label, function, {"PROOF_FAULT_LOG": str(log)})
        calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
        proof.facts[f"{label} restored calls"] = calls
        proof.expect(f"{label}: both calls of check_build.{function}, setUpClass's and the test's, ran with buildx's "
                     f"default attestation restored and no {VARIABLE} from this process",
                     calls == [{"function": function, "variable": None}] * 2, json.dumps(calls),
                     kind="negative control")
        text = case["text"] if case else ""
        proof.expect(f"{label}: with check_build.{function} alone restoring the default attestation, the same test "
                     f"fails on its image-id assertion, its {image}'s id the first that differs, after a whole "
                     "setUpClass",
                     code == 1 and bool(re.fullmatch(r"1 failed(?:, \d+ warnings?)? in .+", summary))
                     and case is not None and case["outcomes"] == ["failure"]
                     and counts == {"tests": 1, "failures": 1, "errors": 0, "skipped": 0}
                     and bool(ASSERTION.search(text)) and f"First differing element {first}:" in text
                     and set_up(setup),
                     outcome(code, summary, case, counts), kind="negative control")


def containerd(proof, checked, plugins):
    info = record_docker(proof, "host")
    containerd_store(proof, info, "host")
    fixture, work = sequence(proof, checked, dict(os.environ))
    for plugin in sorted(pathlib.Path(plugins).iterdir()) if plugins else []:
        env = {**os.environ, "DOCKER_CONFIG": str(plugin)}
        proof.command(f"buildx {plugin.name} version", ["docker", "buildx", "version"], env=env)
        runs = []
        for i in (1, 2):
            builder = proof.build(f"F-{plugin.name}-{i}-builder", checked, "builder", env=env)
            project = proof.build(f"F-{plugin.name}-{i}-project", checked, "project", builder["tag"] or "missing",
                                  f"ossv-1216-proof-example:f-{plugin.name}", str(fixture), str(work), env=env)
            runs.append((builder, project))
        proof.expect(f"F: buildx {plugin.name} builds the builder and the project with the variable set",
                     all(b["exit"] == 0 and p["exit"] == 0 and b["id"] and p["id"] for b, p in runs),
                     str([(b["exit"], p["exit"]) for b, p in runs]))
        proof.expect(f"F: buildx {plugin.name} keeps one builder.image (buildx reads the variable from 0.10.4)",
                     len({b["id"] for b, _ in runs}) == 1, str([b["id"] for b, _ in runs]), kind="observation")


def docker20(proof, checked):
    env = start_dind(proof, "ossv-1216-docker20", DOCKER20, "2375")
    env["DOCKER_BUILDKIT"] = "1"
    info = record_docker(proof, "docker20", env=env)
    proof.expect("docker20: the daemon and the client are Docker 20.10.24, with no buildx",
                 info.get("ServerVersion") == "20.10.24" and proof.facts["docker20 docker buildx version"]["exit"] != 0,
                 f"server {info.get('ServerVersion')}, buildx exit {proof.facts['docker20 docker buildx version']['exit']}")
    code, _, error = proof.command("docker20 --provenance=false", ["docker", "build", "--provenance=false",
                                                                   "--progress=plain", "-t", "ossv-1216-probe", "-"],
                                   env=env)
    proof.expect("docker20: --provenance=false, the alternative to the variable, fails the build",
                 code != 0 and "unknown flag: --provenance" in error, error.strip().splitlines()[0] if error else "")
    fixture = checked / "tests" / "fixtures" / "example"
    work = proof.out / "work"
    work.mkdir()
    runs = []
    for i in (1, 2):
        builder = proof.build(f"E{i}-builder", checked, "builder", env=env)
        project = proof.build(f"E{i}-project", checked, "project", builder["tag"] or "missing",
                              "ossv-1216-proof-example:e", str(fixture), str(work), env=env)
        runs.append((builder, project))
    proof.expect("E: Docker 20.10.24's BuildKit builds the builder and the project with the variable set",
                 all(b["exit"] == 0 and p["exit"] == 0 and b["id"] and p["id"] for b, p in runs),
                 str([(b["exit"], b["id"], p["exit"], p["id"]) for b, p in runs]))
    proof.expect("E: Docker 20.10.24's second builds keep both ids and run no step",
                 runs[0][0]["id"] == runs[1][0]["id"] and runs[0][1]["id"] == runs[1][1]["id"]
                 and all(all_cached(x) for x in runs[1]), str([[x["id"] for x in run] for run in runs]),
                 kind="observation")
    legacy = {**env, "DOCKER_BUILDKIT": "0"}
    with_variable = proof.build("E-legacy-builder", checked, "builder", env=legacy)
    without = proof.build("E-legacy-builder-default", checked, "builder", env=legacy, attestations_default=True)
    proof.expect("E: with the legacy builder of Docker 20.10.24 the variable changes no exit code",
                 with_variable["exit"] == without["exit"], f"{with_variable['exit']} and {without['exit']}")


def main():
    mode, checked, out = sys.argv[1], pathlib.Path(sys.argv[2]).resolve(), pathlib.Path(sys.argv[3]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    proof = Proof(out)
    head = subprocess.run(["git", "-C", str(checked), "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
    proof.facts["checked commit"] = head
    proof.facts["workflow commit"] = os.environ.get("GITHUB_SHA")
    proof.facts["run"] = (f"{os.environ.get('GITHUB_SERVER_URL')}/{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/"
                          f"{os.environ.get('GITHUB_RUN_ID')}/attempts/{os.environ.get('GITHUB_RUN_ATTEMPT')}")
    print(f"checked commit {head}; workflow commit {proof.facts['workflow commit']}; run {proof.facts['run']}",
          flush=True)
    if mode == "docker29":
        docker29(proof, checked, sys.argv[4])
    elif mode == "containerd":
        containerd(proof, checked, sys.argv[4] if len(sys.argv) > 4 else None)
    elif mode == "docker20":
        docker20(proof, checked)
    else:
        raise SystemExit(f"unknown mode {mode}")
    return proof.finish()


if __name__ == "__main__":
    sys.exit(main())
