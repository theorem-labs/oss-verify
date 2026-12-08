#!/usr/bin/env python3
# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The tester's own behaviour proof of Dispatch issue OSSV-1216 (theorem-labs/oss-verify#340). It is written apart
from the implementer's proof (branch proof/OSSV-1216) and shares no code with it.

It drives the command a person types, `oss-verify check <project> --build plain --no-shell --dir <work>`, on the
enrolled project projects/cjson, at the checked commit (CHECKED) and at its base (BASE: main before the change, the
real code before the change, not a patch of it), on a real Docker daemon. It reads what the command wrote: the
builder.image and builder.project_image of manifest.yaml, and the CACHED and run steps of each image build in its
log. A shim named docker, first on the command's PATH, logs the argv and a SHA-256 prefix of each environment
variable of every docker call the command makes, then runs the real docker client.

    tester.py docker29 CHECKED BASE OUT VERSION   Docker VERSION in Docker-in-Docker, on the containerd image store
    tester.py host CHECKED BASE OUT [PLUGINS]     the runner's Docker, moved to the containerd image store; then each
                                                  buildx plugin of PLUGINS (<version>/cli-plugins/docker-buildx)
    tester.py docker20 CHECKED BASE OUT           Docker 20.10.24 in Docker-in-Docker: its own BuildKit, no buildx

On a containerd image store:
  H1-H3   CHECKED three times, one work directory: one builder.image and one project_image; runs 2 and 3 build no step.
  B1-B2   BASE twice, same work directory (negative control): a new builder.image and a new project_image each run;
          on Docker 29.9.3 the project's steps run again.
  H4      CHECKED again: H's two ids back, every step from the cache.
  C       one byte of the project's build.sh (a comment) changed: builder.image kept; the project's steps from
          COPY build.sh on run; a new project_image. C' (stale-cache control): C's test applied to H3 fails.
  D       one byte of infra/base-builder/compile (a comment) changed: the builder's steps from COPY compile on run, a
          new builder.image; every project step runs; a new project_image. D' (stale-cache control): D's test on H3.
  ENV     the docker build calls of H1 and B1 (builder and project): the same argv, and the same environment but for
          BUILDX_NO_DEFAULT_ATTESTATIONS=1 added; the caller's own variable reaches docker. Control: the comparison
          fails on a copy of H1's call with the caller's variable taken out, and on one with a flag added.
  P       the private-library path: a copy of the tree that lists cJSON's repository in infra/private-libraries.tsv,
          a copy of projects/cjson whose fetch mounts the secret, and OSS_VERIFY_GIT_TOKEN_COMMAND printing a made-up
          token. CHECKED and BASE both. The token reaches the build's RUN step (its SHA-256 is written in the image),
          only the project build's docker call carries it, as a BuildKit secret read from the environment, in no
          argument; it is in no log, manifest, work file, image history, image config or saved image layer.
          Control: the same search finds the token that a build argument leaks.
On Docker 20.10.24 (no containerd image store): CHECKED twice builds; BASE once; ENV; P; the legacy builder
(DOCKER_BUILDKIT=0) exits the same at CHECKED and BASE; `--provenance=false` fails there.

OUT/<label>.log is each command's whole output, OUT/<label>.manifest.yaml its manifest, OUT/<label>.docker.jsonl its
docker calls, OUT/results.json every run and expectation. Exit 0 only when every expectation that is not an
observation holds.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import string
import subprocess
import sys
import time

import yaml

VARIABLE = "BUILDX_NO_DEFAULT_ATTESTATIONS"
CALLER = ("OSSV_1216_TESTER_CALLER_VARIABLE", "a value the caller set")
TOKEN_ENV = "OSS_VERIFY_GIT_TOKEN"
TOKEN_COMMAND_ENV = "OSS_VERIFY_GIT_TOKEN_COMMAND"
SECRET_ID = "oss-verify-git-token"
# Set per run by this driver, not by the caller: left out of the comparison of two runs' environments.
PER_RUN = {"SHIM_LOG", "PYTHONPATH"}
DIND = {
    "29.9.3": "docker@sha256:7bf70dcb85c822e3fa6f2d332143e474b99147b9d7b39102b0cfe8b04a7dd61b",
    "20.10.24": "docker@sha256:af96c680a7e1f853ebdd50c1e0577e5df4089b033102546dd6417419564df3b5",
}
PRIVATE_REPO = "https://github.com/DaveGamble/cJSON"

HEADING = re.compile(r"^\[\d\d:\d\d:\d\d\] (.*)$")
STEP = re.compile(r"^#(\d+) \[[^\]]*?(\d+)/(\d+)\] (.*)$")
END = re.compile(r"^#(\d+) (CACHED|DONE\b.*|ERROR\b.*)$")

SHIM = """#!/bin/bash
"$SHIM_PYTHON" "$SHIM_LOGGER" "$@" || exit 99
exec "$REAL_DOCKER" "$@"
"""
LOGGER = """import hashlib, json, os, sys
argv = sys.argv[1:]
record = {"argv": argv if argv[:1] == ["build"] else argv[:2],
          "env": {k: hashlib.sha256(v.encode()).hexdigest()[:16] for k, v in sorted(os.environ.items())}}
with open(os.environ["SHIM_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(record) + "\\n")
"""


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:16]


class Proof:
    def __init__(self, out, real_docker):
        self.out = out
        self.real_docker = real_docker
        self.runs = []
        self.expectations = []
        self.facts = {}
        shim = out / "shim"
        shim.mkdir(parents=True)
        (shim / "docker").write_text(SHIM, encoding="utf-8")
        (shim / "docker").chmod(0o755)
        (out / "shim-logger.py").write_text(LOGGER, encoding="utf-8")
        self.shim = shim

    def command(self, label, argv, env=None, show=None, cwd=None):
        """Run a command, print and keep its output; return (exit code, output). `show` replaces argv in what is
        printed and kept, for a command whose argv must not be printed."""
        done = subprocess.run(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace")
        text = done.stdout + done.stderr
        print(f"\n$ {' '.join(show or argv)}\n{text}exit {done.returncode}", flush=True)
        self.facts[label] = {"argv": show or argv, "exit": done.returncode, "output": text[-20000:]}
        return done.returncode, text

    def check(self, label, tree, project, work, env, extra=None):
        """One `oss-verify check` of `project` with `tree`'s code, in `work`; its record."""
        work.mkdir(parents=True, exist_ok=True)
        (work / "manifest.yaml").unlink(missing_ok=True)
        calls_log = self.out / f"{label}.docker.jsonl"
        environment = {**env, "PATH": f"{self.shim}{os.pathsep}{env['PATH']}", "PYTHONPATH": str(tree / "src"),
                       "SHIM_LOG": str(calls_log), "SHIM_PYTHON": sys.executable,
                       "SHIM_LOGGER": str(self.out / "shim-logger.py"), "REAL_DOCKER": self.real_docker,
                       CALLER[0]: CALLER[1], **(extra or {})}
        environment.pop(VARIABLE, None)
        argv = [sys.executable, "-P", "-m", "oss_verify", "check", str(project), "--build", "plain", "--no-shell",
                "--dir", str(work)]
        print(f"\n===== {label}: {' '.join(argv)} (code of {tree}) =====", flush=True)
        start = time.monotonic()
        lines = []
        with open(self.out / f"{label}.log", "w", encoding="utf-8") as kept:
            # One working directory for every run, so that the shim's bash sets the same PWD at CHECKED and at BASE.
            proc = subprocess.Popen(argv, cwd=self.out, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, errors="replace")
            for line in proc.stdout:
                kept.write(line)
                print(f"[{label}] {line}", end="", flush=True)
                lines.append(line.rstrip("\n"))
            code = proc.wait()
        manifest = {}
        if (work / "manifest.yaml").exists():
            shutil.copy(work / "manifest.yaml", self.out / f"{label}.manifest.yaml")
            manifest = yaml.safe_load((work / "manifest.yaml").read_text(encoding="utf-8")) or {}
        builder = manifest.get("builder") or {}
        calls = ([json.loads(line) for line in calls_log.read_text(encoding="utf-8").splitlines()]
                 if calls_log.exists() else [])
        steps = segments(lines)
        record = {"label": label, "tree": str(tree), "project": str(project), "work": str(work), "exit": code,
                  "seconds": round(time.monotonic() - start, 1), "builder_image": builder.get("image"),
                  "project_image": builder.get("project_image"), "toolchain": builder.get("toolchain"),
                  "builder_steps": steps.get("builder", []), "project_steps": steps.get("project", []),
                  "calls": calls}
        print(f"===== {label}: exit {code}, {record['seconds']} s, builder.image {record['builder_image']}, "
              f"project_image {record['project_image']}\n  builder steps {cached_list(record['builder_steps'])}\n"
              f"  project steps {cached_list(record['project_steps'])}", flush=True)
        self.runs.append(record)
        return record

    def expect(self, name, holds, detail, kind="requirement"):
        word = ("seen" if holds else "not seen") if kind == "observation" else ("PASS" if holds else "FAIL")
        print(f"{word} [{kind}] {name}: {detail}", flush=True)
        self.expectations.append({"name": name, "kind": kind, "holds": bool(holds), "detail": str(detail)})

    def finish(self):
        (self.out / "results.json").write_text(json.dumps(
            {"facts": self.facts, "runs": self.runs, "expectations": self.expectations}, indent=1), encoding="utf-8")
        counted = [e for e in self.expectations if e["kind"] != "observation"]
        failed = [e["name"] for e in counted if not e["holds"]]
        print(f"\n{len(counted) - len(failed)} of {len(counted)} expectations hold"
              + (f"; failed: {'; '.join(failed)}" if failed else ""), flush=True)
        return 1 if failed or not counted else 0


def segments(lines):
    """The steps of the builder's and the project's docker build in an `oss-verify check` log, each step after FROM
    with whether it came from the cache."""
    found, current = {}, None
    for line in lines:
        heading = HEADING.match(line)
        if heading:
            text = heading[1]
            current = ("builder" if text.startswith("docker build: the builder")
                       else "project" if text.startswith("docker build: the project") else None)
            if current:
                found[current] = ({}, {})
            continue
        if current is None:
            continue
        steps, ends = found[current]
        if match := STEP.match(line):
            steps.setdefault(match[1], (int(match[2]), match[4]))
        elif match := END.match(line):
            ends[match[1]] = match[2]
    return {name: [{"step": number, "text": text, "end": ends.get(key, ""), "cached": ends.get(key) == "CACHED"}
                   for key, (number, text) in sorted(steps.items(), key=lambda item: item[1][0]) if number > 1]
            for name, (steps, ends) in found.items()}


def cached_list(steps):
    return [f"{s['step']}:{'CACHED' if s['cached'] else 'ran'}" for s in steps]


def all_cached(steps):
    return bool(steps) and all(s["cached"] for s in steps)


def all_ran(steps):
    return bool(steps) and not any(s["cached"] for s in steps)


def misses_from(steps, prefix):
    """The steps before the first whose text starts with `prefix` came from the cache; it and every later one ran."""
    first = next((i for i, s in enumerate(steps) if s["text"].startswith(prefix)), None)
    return (first is not None and all(s["cached"] for s in steps[:first])
            and not any(s["cached"] for s in steps[first:]))


def flip_comment_byte(path):
    """Change one byte of `path`: the case of the first letter of its second line, which must be a comment."""
    data = bytearray(path.read_bytes())
    start = data.index(b"\n") + 1
    end = data.index(b"\n", start)
    if not data[start:end].startswith(b"#"):
        raise SystemExit(f"{path}: line 2 is not a comment: {bytes(data[start:end])!r}")
    offset = next(i for i in range(start, end) if chr(data[i]).isalpha())
    before = hashlib.sha256(data).hexdigest()
    data[offset] ^= 0x20
    path.write_bytes(bytes(data))
    return {"file": str(path), "offset": offset, "line_2_after": bytes(data[start:end]).decode(),
            "before_sha256": before, "after_sha256": hashlib.sha256(data).hexdigest()}


def copy_tree(source, target):
    shutil.copytree(source, target, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    return target


def call(record, kind):
    """The docker build call of `record` for the builder or the project (by its -t), else None."""
    prefix = "oss-verify-base-builder:" if kind == "builder" else "oss-verify-check/"
    for entry in record["calls"]:
        argv = entry["argv"]
        if argv[:1] == ["build"] and "--help" not in argv and any(
                a == "-t" and i + 1 < len(argv) and argv[i + 1].startswith(prefix) for i, a in enumerate(argv)):
            return entry
    return None


def normalised(argv, trees):
    text = json.dumps(argv)
    for tree in trees:
        text = text.replace(str(tree), "<tree>")
    return json.loads(text)


def env_change(after, before):
    """(added names, removed names, changed names) from `before` to `after`, the per-run variables left out."""
    a = {k: v for k, v in after["env"].items() if k not in PER_RUN}
    b = {k: v for k, v in before["env"].items() if k not in PER_RUN}
    return (sorted(set(a) - set(b)), sorted(set(b) - set(a)), sorted(k for k in set(a) & set(b) if a[k] != b[k]))


def same_but_variable(head, base, trees):
    """The comparison of one docker build call at CHECKED with BASE's: the same argv (the tree's path aside); the same
    environment with BUILDX_NO_DEFAULT_ATTESTATIONS=1 added and nothing else; the caller's own variable in it."""
    if head is None or base is None:
        return False, "a call is missing"
    added, removed, changed = env_change(head, base)
    holds = (normalised(head["argv"], trees) == normalised(base["argv"], trees) and added == [VARIABLE]
             and removed == [] and changed == [] and head["env"].get(VARIABLE) == digest("1")
             and head["env"].get(CALLER[0]) == digest(CALLER[1]))
    return holds, (f"argv same: {normalised(head['argv'], trees) == normalised(base['argv'], trees)}; added {added}, "
                   f"removed {removed}, changed {changed}; {VARIABLE} is '1': {head['env'].get(VARIABLE) == digest('1')}"
                   f"; caller's variable kept: {head['env'].get(CALLER[0]) == digest(CALLER[1])}")


def found_in_stream(argv, env, needle):
    """Whether `needle` is in the standard output of `argv`, read in chunks; (exit code, found)."""
    proc = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    tail, found = b"", False
    while chunk := proc.stdout.read(1 << 20):
        window = tail + chunk
        found = found or needle in window
        tail = window[-(len(needle) - 1):]
    return proc.wait(), found


def token_places(proof, env, tag, token):
    """Where the token is in image `tag`: its history, its inspect output and its saved layers."""
    needle = token.encode()
    places = {}
    for name, args in (("history", ["history", "--no-trunc", tag]), ("inspect", ["image", "inspect", tag]),
                       ("save", ["save", tag])):
        code, found = found_in_stream([proof.real_docker, *args], env, needle)
        places[name] = {"exit": code, "found": found}
    return places


def containerd_store(proof, env, where):
    code, text = proof.command(f"{where} docker info json", [proof.real_docker, "info", "--format", "{{json .}}"],
                               env=env)
    info = json.loads(text.splitlines()[0]) if code == 0 and text.strip() else {}
    status = info.get("DriverStatus") or []
    proof.facts[f"{where} image store"] = {"ServerVersion": info.get("ServerVersion"), "Driver": info.get("Driver"),
                                           "DriverStatus": status}
    return info, any("io.containerd.snapshotter" in str(value) for value in status)


def record_versions(proof, env, where):
    proof.command(f"{where} docker version", [proof.real_docker, "version"], env=env)
    proof.command(f"{where} docker buildx version", [proof.real_docker, "buildx", "version"], env=env)


def start_dind(proof, name, image, port, mount, daemon_json=None, buildx=True):
    """Docker-in-Docker `image` on 127.0.0.1:`port`, with `mount` at its own path (each container of that daemon that
    mounts a path under it gets this machine's directory); the environment that reaches it with its own client, and,
    with `buildx`, the image's buildx plugin (docker:20.10.24-dind carries one too, so its run asks for none)."""
    argv = ["docker", "run", "-d", "--privileged", "--name", name, "-e", "DOCKER_TLS_CERTDIR=", "-p",
            f"127.0.0.1:{port}:2375", "-v", f"{mount}:{mount}"]
    if daemon_json is not None:
        path = proof.out / f"{name}-daemon.json"
        path.write_text(json.dumps(daemon_json), encoding="utf-8")
        argv += ["-v", f"{path}:/etc/docker/daemon.json:ro"]
    code, _ = proof.command(f"{name} start", [*argv, image, "--tls=false"])
    if code != 0:
        raise SystemExit(f"{name} did not start")
    for _ in range(120):
        if subprocess.run(["docker", "-H", f"tcp://127.0.0.1:{port}", "version"], capture_output=True).returncode == 0:
            break
        time.sleep(1)
    else:
        proof.command(f"{name} logs", ["docker", "logs", name])
        raise SystemExit(f"{name}: no answer in 120 s")
    client, config = proof.out / f"{name}-client", proof.out / f"{name}-config"
    (config / "cli-plugins").mkdir(parents=True)
    client.mkdir()
    if proof.command(f"{name} client", ["docker", "cp", f"{name}:/usr/local/bin/docker", str(client / "docker")])[0]:
        raise SystemExit(f"{name}: no docker client in the image")
    if buildx:
        proof.command(f"{name} buildx", ["docker", "cp", f"{name}:/usr/local/libexec/docker/cli-plugins/docker-buildx",
                                         str(config / "cli-plugins" / "docker-buildx")])
    return str(client / "docker"), {**os.environ, "PATH": f"{client}{os.pathsep}{os.environ['PATH']}",
                                    "DOCKER_HOST": f"tcp://127.0.0.1:{port}", "DOCKER_CONFIG": str(config)}


def private_inputs(proof, tree, label):
    """A copy of `tree` that lists cJSON's repository as private, and a copy of its projects/cjson whose fetch mounts
    the token and whose next step writes the SHA-256 of what it mounted."""
    copy = copy_tree(tree, proof.out / f"tree-{label}")
    with open(copy / "infra" / "private-libraries.tsv", "a", encoding="utf-8") as rows:
        rows.write(f"{PRIVATE_REPO}\tthe tester's proof of OSSV-1216: a public repository listed so that the "
                   "private path runs\n")
    project = copy / "projects" / "cjson"
    dockerfile = project / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    fetch = "RUN fetch-commit $SRC/cjson\n"
    if fetch not in text:
        raise SystemExit(f"{dockerfile}: no line {fetch!r}")
    dockerfile.write_text(text.replace(fetch, f"RUN --mount=type=secret,id={SECRET_ID} fetch-commit $SRC/cjson\n"
                                              f"RUN --mount=type=secret,id={SECRET_ID} sha256sum /run/secrets/{SECRET_ID}"
                                              " > /oss-verify-secret.sha256\n"), encoding="utf-8")
    return copy, project


def the_token(proof):
    token = "ghs_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    secret_dir = pathlib.Path(os.environ.get("RUNNER_TEMP", proof.out.parent)) / "tester-secret"
    secret_dir.mkdir(exist_ok=True)
    (secret_dir / "token").write_text(token, encoding="utf-8")
    command = secret_dir / "token-command"
    command.write_text(f"#!/bin/sh\ncat '{secret_dir / 'token'}'\n", encoding="utf-8")
    command.chmod(0o755)
    return token, str(command)


def private_path(proof, checked, base, env, work, build_required=True):
    """P. `build_required` False (Docker 20.10.24): only that CHECKED exits as BASE does is required of the build.
    Both runs use one work directory, as H and B do, so that their image tags are the same."""
    token, command = the_token(proof)
    needle = token.encode()
    copy, project = private_inputs(proof, checked, "P-head")
    head = proof.check("P-head", copy, project, work / "P", env, extra={TOKEN_COMMAND_ENV: command})
    log = (proof.out / "P-head.log").read_text(encoding="utf-8", errors="replace")
    proof.expect("P: oss-verify check minted the token with the token command and built", "mint a read-only token for"
                 in log and head["exit"] == 0, f"exit {head['exit']}",
                 kind="requirement" if build_required else "observation")
    project_call = call(head, "project")
    argv = project_call["argv"] if project_call else []
    secret_flag = [argv[i + 1] for i, a in enumerate(argv) if a == "--secret" and i + 1 < len(argv)]
    others = [entry for entry in head["calls"] if entry is not project_call]
    proof.expect("P: only the project's docker build gets the token, from the environment, as the BuildKit secret, in "
                 "no argument",
                 project_call is not None and secret_flag == [f"id={SECRET_ID},env={TOKEN_ENV}"]
                 and project_call["env"].get(TOKEN_ENV) == digest(token) and not any(token in a for a in argv)
                 and all(TOKEN_ENV not in entry["env"] for entry in others)
                 and project_call["env"].get(VARIABLE) == digest("1"),
                 f"--secret {secret_flag}; token in its environment: "
                 f"{bool(project_call) and project_call['env'].get(TOKEN_ENV) == digest(token)}; other docker calls "
                 f"with {TOKEN_ENV}: {[e['argv'][:2] for e in others if TOKEN_ENV in e['env']]}")
    tag = next((argv[i + 1] for i, a in enumerate(argv) if a == "-t"), None)
    if head["exit"] == 0 and tag:
        code, text = proof.command("P secret in the image", [proof.real_docker, "run", "--rm", "--network=none",
                                                             "--entrypoint", "cat", tag, "/oss-verify-secret.sha256"],
                                   env=env)
        proof.expect("P: the RUN step that mounts the secret read the token oss-verify check minted",
                     code == 0 and text.split()[:1] == [hashlib.sha256(needle).hexdigest()],
                     f"exit {code}; the image holds the token's SHA-256: "
                     f"{text.split()[:1] == [hashlib.sha256(needle).hexdigest()]}")
        files = [path for path in (work / "P").rglob("*") if path.is_file()]
        in_files = [str(path) for path in files if needle in path.read_bytes()]
        places = token_places(proof, env, tag, token)
        proof.expect("P: the token is in no log, manifest, work file, image history, image config or image layer",
                     needle not in (proof.out / "P-head.log").read_bytes() and not in_files
                     and all(p["exit"] == 0 and not p["found"] for p in places.values()),
                     f"log: {needle in (proof.out / 'P-head.log').read_bytes()}; work files with it: {in_files} of "
                     f"{len(files)}; image: {places}")
        # The search's control: a build that leaks the same token through a build argument, found by the same search.
        leak = proof.out / "leak"
        leak.mkdir(exist_ok=True)
        builder = next((a for e in head["calls"] for i, a in enumerate(e["argv"][1:], 1)
                        if e["argv"][i - 1] == "-t" and a.startswith("oss-verify-base-builder:")), "missing-builder")
        (leak / "Dockerfile").write_text(f"FROM {builder}\nARG LEAK\nRUN echo \"$LEAK\" > /leak\n", encoding="utf-8")
        code, _ = proof.command("leak build", [proof.real_docker, "build", "--progress=plain", "--build-arg", "LEAK",
                                               "-t", "ossv-1216-tester-leak", str(leak)], env={**env, "LEAK": token})
        places = token_places(proof, env, "ossv-1216-tester-leak", token)
        proof.expect("P control: the same search finds the token a build argument leaks, in the history and the layers",
                     code == 0 and places["history"]["found"] and places["save"]["found"], str(places),
                     kind="negative control")
        proof.command("leak remove", [proof.real_docker, "image", "rm", "ossv-1216-tester-leak"], env=env)

    copy, project = private_inputs(proof, base, "P-base")
    old = proof.check("P-base", copy, project, work / "P", env, extra={TOKEN_COMMAND_ENV: command})
    proof.expect("P: CHECKED and BASE exit the same on the private-library path", head["exit"] == old["exit"],
                 f"{head['exit']} and {old['exit']}")
    base_call = call(old, "project")
    trees = [proof.out / "tree-P-head", proof.out / "tree-P-base"]
    added, removed, changed = env_change(project_call, base_call) if project_call and base_call else (None,) * 3
    proof.expect("P: the project build at CHECKED has BASE's argv and environment, with only "
                 f"{VARIABLE} added and the token as it was",
                 bool(project_call and base_call) and added == [VARIABLE] and removed == [] and changed == []
                 and base_call["env"].get(TOKEN_ENV) == digest(token)
                 and normalised(argv, trees) == normalised(base_call["argv"], trees),
                 f"added {added}, removed {removed}, changed {changed}; argv same: "
                 f"{bool(base_call) and normalised(argv, trees) == normalised(base_call['argv'], trees)}")


def environment_kept(proof, h1, b1, checked, base):
    for kind in ("builder", "project"):
        holds, detail = same_but_variable(call(h1, kind), call(b1, kind), [checked, base])
        proof.expect(f"ENV: the {kind}'s docker build at CHECKED has BASE's argv and environment, with "
                     f"{VARIABLE}=1 added and the caller's variable kept", holds, detail)
    head = call(h1, "project")
    if head:
        lost = {**head, "env": {k: v for k, v in head["env"].items() if k != CALLER[0]}}
        flagged = {**head, "argv": [*head["argv"][:1], "--no-cache", *head["argv"][1:]]}
        proof.expect("ENV control: the comparison fails when the caller's variable is lost, and when a flag is added",
                     not same_but_variable(lost, call(b1, "project"), [checked, base])[0]
                     and not same_but_variable(flagged, call(b1, "project"), [checked, base])[0],
                     "both copies refused", kind="negative control")


def containerd_sequence(proof, checked, base, env, misses_required):
    work = proof.out / "w"
    h = [proof.check(f"H{i}", checked, checked / "projects" / "cjson", work / "cjson", env) for i in (1, 2, 3)]
    proof.expect("H: three runs of oss-verify check succeed and record one builder.image and one project_image",
                 all(r["exit"] == 0 and r["builder_image"] and r["project_image"] for r in h)
                 and len({r["builder_image"] for r in h}) == 1 and len({r["project_image"] for r in h}) == 1,
                 str([(r["exit"], r["builder_image"], r["project_image"]) for r in h]))
    proof.expect("H: the second and third runs build no step of either image",
                 all(all_cached(r["builder_steps"]) and all_cached(r["project_steps"]) for r in h[1:]),
                 str([(cached_list(r["builder_steps"]), cached_list(r["project_steps"])) for r in h[1:]]))
    first = h[0]

    b = [proof.check(f"B{i}", base, base / "projects" / "cjson", work / "cjson", env) for i in (1, 2)]
    ids = [first["builder_image"]] + [r["builder_image"] for r in b]
    images = [first["project_image"]] + [r["project_image"] for r in b]
    proof.expect("B: at BASE each run records a new builder.image and a new project_image",
                 all(r["exit"] == 0 for r in b) and len(set(ids)) == 3 and len(set(images)) == 3 and None not in ids,
                 f"builder.image H, B1, B2: {ids}; project_image: {images}", kind="negative control")
    proof.expect("B: at BASE each run builds every step of the project image again",
                 all(all_ran(r["project_steps"]) for r in b), str([cached_list(r["project_steps"]) for r in b]),
                 kind="negative control" if misses_required else "observation")
    environment_kept(proof, first, b[0], checked, base)

    back = proof.check("H4", checked, checked / "projects" / "cjson", work / "cjson", env)
    proof.expect("H4: CHECKED after BASE records H's two ids, every step from the cache",
                 back["exit"] == 0 and back["builder_image"] == first["builder_image"]
                 and back["project_image"] == first["project_image"] and all_cached(back["builder_steps"])
                 and all_cached(back["project_steps"]), f"{back['builder_image']} {back['project_image']}")

    project = copy_tree(checked / "projects" / "cjson", proof.out / "c" / "cjson")
    proof.facts["C changed byte"] = flip_comment_byte(project / "build.sh")
    c = proof.check("C", checked, project, work / "c", env)

    def c_holds(r):
        return (r["exit"] == 0 and r["builder_image"] == first["builder_image"] and all_cached(r["builder_steps"])
                and r["project_image"] not in (None, first["project_image"])
                and misses_from(r["project_steps"], "COPY build.sh"))

    proof.expect("C: one byte of build.sh keeps builder.image, builds the project from COPY build.sh on and records a "
                 "new project_image", c_holds(c),
                 f"{c['builder_image']} {c['project_image']}; project steps {cached_list(c['project_steps'])}")
    proof.expect("C': C's test refuses H3's run, what a stale cache would give for the changed build.sh",
                 not c_holds(h[2]), f"H3 project steps {cached_list(h[2]['project_steps'])}",
                 kind="stale-cache control")

    tree = copy_tree(checked, proof.out / "tree-d")
    proof.facts["D changed byte"] = flip_comment_byte(tree / "infra" / "base-builder" / "compile")
    d = proof.check("D", tree, tree / "projects" / "cjson", work / "d", env)

    def d_holds(r):
        return (r["exit"] == 0 and r["builder_image"] not in (None, first["builder_image"])
                and misses_from(r["builder_steps"], "COPY compile ")
                and r["project_image"] not in (None, first["project_image"]) and all_ran(r["project_steps"]))

    proof.expect("D: one byte of compile builds the builder from COPY compile on, every project step, and records two "
                 "new ids", d_holds(d),
                 f"{d['builder_image']} {d['project_image']}; builder {cached_list(d['builder_steps'])}; project "
                 f"{cached_list(d['project_steps'])}")
    proof.expect("D': D's test refuses H3's run, what a stale cache would give for the changed compile",
                 not d_holds(h[2]), f"H3 builder steps {cached_list(h[2]['builder_steps'])}",
                 kind="stale-cache control")
    private_path(proof, checked, base, env, work)
    return h


def caller_docker_host(proof, record):
    """The caller's DOCKER_HOST took the builds to that daemon: the runner's own daemon has no such builder."""
    builder = call(record, "builder")
    tag = builder["argv"][builder["argv"].index("-t") + 1] if builder else None
    code, _ = proof.command("runner's daemon: the builder", ["docker", "image", "inspect", str(tag)],
                            env={k: v for k, v in os.environ.items() if k not in ("DOCKER_HOST", "DOCKER_CONFIG")})
    proof.expect("ENV: the caller's DOCKER_HOST reached docker build: the builder is on that daemon, not the runner's",
                 tag is not None and code != 0, f"{tag}: docker image inspect on the runner's daemon exited {code}")


def docker29(proof, checked, base, version):
    (proof.out / "w").mkdir()
    proof.real_docker, env = start_dind(proof, "tester-docker29", DIND[version], "2376", proof.out / "w",
                                        daemon_json={"features": {"containerd-snapshotter": True}})
    record_versions(proof, env, "docker29")
    info, store = containerd_store(proof, env, "docker29")
    proof.expect(f"docker29: Docker {version} on the containerd image store, with buildx",
                 info.get("ServerVersion") == version and store
                 and proof.facts["docker29 docker buildx version"]["exit"] == 0,
                 f"{info.get('ServerVersion')} {info.get('Driver')} {info.get('DriverStatus')}; buildx "
                 f"{proof.facts['docker29 docker buildx version']['output'].strip()}")
    h = containerd_sequence(proof, checked, base, env, misses_required=version == "29.9.3")
    caller_docker_host(proof, h[0])


def host(proof, checked, base, plugins):
    env = dict(os.environ)
    record_versions(proof, env, "host")
    info, store = containerd_store(proof, env, "host")
    proof.expect("host: the runner's Docker on the containerd image store", store,
                 f"{info.get('ServerVersion')} {info.get('Driver')} {info.get('DriverStatus')}")
    containerd_sequence(proof, checked, base, env, misses_required=False)
    for plugin in sorted(pathlib.Path(plugins).iterdir()) if plugins else []:
        penv = {**env, "DOCKER_CONFIG": str(plugin)}
        proof.command(f"buildx {plugin.name} version", [proof.real_docker, "buildx", "version"], env=penv)
        runs = [proof.check(f"X-{plugin.name}-{i}", checked, checked / "projects" / "cjson",
                            proof.out / "w" / f"x-{plugin.name}", penv) for i in (1, 2)]
        proof.expect(f"X: oss-verify check succeeds twice with buildx {plugin.name}",
                     all(r["exit"] == 0 and r["builder_image"] for r in runs), str([r["exit"] for r in runs]))
        same = (len({r["builder_image"] for r in runs}) == 1 and len({r["project_image"] for r in runs}) == 1)
        proof.expect(f"X: buildx {plugin.name} keeps both ids (buildx reads {VARIABLE} from 0.10.4)", same,
                     str([(r["builder_image"], r["project_image"]) for r in runs]),
                     kind="requirement" if plugin.name >= "v0.10.4" else "observation")


def docker20(proof, checked, base):
    (proof.out / "w").mkdir()
    proof.real_docker, env = start_dind(proof, "tester-docker20", DIND["20.10.24"], "2375", proof.out / "w",
                                        buildx=False)
    env["DOCKER_BUILDKIT"] = "1"
    record_versions(proof, env, "docker20")
    info, _ = containerd_store(proof, env, "docker20")
    proof.expect("docker20: Docker 20.10.24, and its client has no buildx",
                 info.get("ServerVersion") == "20.10.24" and proof.facts["docker20 docker buildx version"]["exit"] != 0,
                 f"{info.get('ServerVersion')}; buildx exit {proof.facts['docker20 docker buildx version']['exit']}")
    code, text = proof.command("docker20 --provenance=false", [proof.real_docker, "build", "--provenance=false", "-t",
                                                               "ossv-1216-tester-probe", "-"], env=env)
    proof.expect("docker20: --provenance=false, the alternative to the variable, fails the build",
                 code != 0 and "unknown flag: --provenance" in text, text.strip().splitlines()[:1])
    work = proof.out / "w"
    h = [proof.check(f"E{i}", checked, checked / "projects" / "cjson", work / "cjson", env) for i in (1, 2)]
    proof.expect("E: oss-verify check succeeds twice at CHECKED on Docker 20.10.24's BuildKit with the variable set",
                 all(r["exit"] == 0 and r["builder_image"] and r["project_image"] for r in h),
                 str([(r["exit"], r["builder_image"], r["project_image"]) for r in h]))
    proof.expect("E: the second run keeps both ids and builds no step",
                 h[0]["builder_image"] == h[1]["builder_image"] and h[0]["project_image"] == h[1]["project_image"]
                 and all_cached(h[1]["builder_steps"]) and all_cached(h[1]["project_steps"]),
                 f"{cached_list(h[1]['builder_steps'])} {cached_list(h[1]['project_steps'])}", kind="observation")
    b1 = proof.check("E-base", base, base / "projects" / "cjson", work / "cjson", env)
    proof.expect("E: BASE succeeds on Docker 20.10.24 too", b1["exit"] == 0, b1["exit"], kind="observation")
    environment_kept(proof, h[0], b1, checked, base)
    legacy = {**env, "DOCKER_BUILDKIT": "0"}
    lh = proof.check("L-head", checked, checked / "projects" / "cjson", work / "legacy", legacy)
    lb = proof.check("L-base", base, base / "projects" / "cjson", work / "legacy", legacy)
    proof.expect("L: with the legacy builder (DOCKER_BUILDKIT=0) CHECKED exits as BASE does", lh["exit"] == lb["exit"],
                 f"{lh['exit']} and {lb['exit']}")
    private_path(proof, checked, base, env, work, build_required=False)
    caller_docker_host(proof, h[0])


def main():
    mode, checked, base, out = sys.argv[1], *(pathlib.Path(a).resolve() for a in sys.argv[2:5])
    out.mkdir(parents=True, exist_ok=True)
    proof = Proof(out, shutil.which("docker"))
    for name, tree in (("checked", checked), ("base", base)):
        proof.facts[f"{name} commit"] = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"],
                                                       capture_output=True, text=True, check=True).stdout.strip()
    proof.facts["workflow commit"] = os.environ.get("GITHUB_SHA")
    proof.facts["run"] = (f"{os.environ.get('GITHUB_SERVER_URL')}/{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/"
                          f"{os.environ.get('GITHUB_RUN_ID')}/attempts/{os.environ.get('GITHUB_RUN_ATTEMPT')}")
    print(f"checked commit {proof.facts['checked commit']}; base commit {proof.facts['base commit']}; workflow commit "
          f"{proof.facts['workflow commit']}; run {proof.facts['run']}", flush=True)
    if mode == "docker29":
        docker29(proof, checked, base, sys.argv[5])
    elif mode == "host":
        host(proof, checked, base, sys.argv[5] if len(sys.argv) > 5 else None)
    elif mode == "docker20":
        docker20(proof, checked, base)
    else:
        raise SystemExit(f"unknown mode {mode}")
    return proof.finish()


if __name__ == "__main__":
    sys.exit(main())
