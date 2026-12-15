# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The publisher of prepared images (.github/workflows/prepared-images-publish.yaml), through its scripts.

.github/scripts/prepared-images-gate, with a stand-in gh that answers main's ref and the compare from a git repository
of the test: which builder runs it accepts, which it refuses (exit 0, each failed condition and its value in the log
and the step summary, no artifact id), and which reads stop it (exit 1). .github/scripts/on-main, the gate's check that
a commit is on refs/heads/main: exit 0, 3 for a commit read and not on main, 1 for a read that fails or is malformed.
.github/scripts/prepared-images-publish, with a stand-in crane: what entries takes from the builder's artifact, and
what push copies, pushes and hands to the attest step. And the workflow: no job of it shows a way to take a file of
another commit.
uv run pytest tests/test_prepared_publish.py"""
import functools
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".github" / "scripts"
GATE = SCRIPTS / "prepared-images-gate"
ON_MAIN = SCRIPTS / "on-main"
PUBLISH = SCRIPTS / "prepared-images-publish"
REPOSITORY, REPOSITORY_ID = "theorem-labs/oss-verify", 1429568498
BUILDER = ".github/workflows/prepared-images.yaml"
PUBLISHER = ROOT / ".github" / "workflows" / "prepared-images-publish.yaml"
RUN, ARTIFACT_ID = 4242, 77
# git with no configuration of this machine, as a hermetic test runs it.
GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "test",
           "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "test",
           "GIT_COMMITTER_EMAIL": "test@example.com"}


def needs(*tools):
    for tool in tools:
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} is needed: the scripts run it")


def outputs(path):
    """The key=value lines that a step wrote to GITHUB_OUTPUT at `path`."""
    lines = path.read_text().splitlines() if path.exists() else []
    return dict(line.split("=", 1) for line in lines)


def git(repository, *arguments):
    return subprocess.run(["git", "-C", str(repository), *arguments], env={**os.environ, **GIT_ENV}, check=True,
                          capture_output=True, text=True).stdout.strip()


# gh api PATH [--jq FILTER], as the gate and on-main call it, each call written to $FAKE_GH/calls. The run's record is
# $FAKE_GH/run.json and its artifact list $FAKE_GH/artifacts.json; after the list is read, $FAKE_GH/rerun.json, when
# there is one, becomes the record, as a re-run that starts then would make it. main's ref and the compare of two
# commits come from the git repository $FAKE_GIT. Where $FAKE_GH/<run|artifacts|ref|compare>.fail exists, that read
# fails as gh fails on an HTTP error. Any other call fails.
GH = r"""#!/usr/bin/env bash
set -o pipefail
[ "${1:-}" = api ] && [ "$#" -ge 2 ] || exit 9
path=$2
shift 2
filter=.
if [ "${1:-}" = --jq ] && [ "$#" = 2 ]; then filter=$2; shift 2; fi
[ "$#" = 0 ] || exit 9
echo "$path" >> "$FAKE_GH/calls"
repo=repos/theorem-labs/oss-verify
fails() { if [ -f "$FAKE_GH/$1.fail" ]; then echo "gh: Server Error (HTTP 502)" >&2; exit 1; fi; }
case $path in
  "$repo/actions/runs/$RUN_ID")
    fails run
    cat "$FAKE_GH/run.json" ;;
  "$repo/actions/runs/$RUN_ID/artifacts?name=prepared-images")
    fails artifacts
    cat "$FAKE_GH/artifacts.json"
    if [ -f "$FAKE_GH/rerun.json" ]; then mv "$FAKE_GH/rerun.json" "$FAKE_GH/run.json"; fi ;;
  "$repo/git/ref/heads/main")
    fails ref
    sha=$(git -C "$FAKE_GIT" rev-parse --verify -q refs/heads/main) || exit 1
    printf '{"ref": "refs/heads/main", "object": {"type": "commit", "sha": "%s"}}' "$sha" ;;
  "$repo/compare/"*...*)
    fails compare
    range=${path#"$repo/compare/"}
    base=${range%%...*}
    head=${range#*...}
    git -C "$FAKE_GIT" cat-file -e "$head^{commit}" 2> /dev/null || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    if [ "$base" = "$head" ]; then status=identical
    elif git -C "$FAKE_GIT" merge-base --is-ancestor "$head" "$base"; then status=behind
    elif git -C "$FAKE_GIT" merge-base --is-ancestor "$base" "$head"; then status=ahead
    else status=diverged; fi
    printf '{"status": "%s"}' "$status" ;;
  *) exit 9 ;;
esac | jq -r "$filter"
"""


def builder_run(head_sha, **fields):
    """The record that GitHub keeps of a run of the builder: a push run on main that succeeded, changed by `fields`."""
    return {"id": RUN, "name": "Prepared images", "event": "push", "path": BUILDER, "status": "completed",
            "conclusion": "success", "head_branch": "main", "head_sha": head_sha, "run_attempt": 1,
            "repository": {"id": REPOSITORY_ID, "full_name": REPOSITORY},
            "head_repository": {"id": REPOSITORY_ID, "full_name": REPOSITORY}, **fields}


def artifact_list(head_sha, **fields):
    """The answer to the list of the run's artifacts named prepared-images: its one artifact, changed by `fields`."""
    return {"total_count": 1, "artifacts": [{
        "id": ARTIFACT_ID, "name": "prepared-images", "expired": False, "digest": "sha256:" + "5" * 64,
        "workflow_run": {"id": RUN, "repository_id": REPOSITORY_ID, "head_repository_id": REPOSITORY_ID,
                         "head_branch": "main", "head_sha": head_sha}, **fields}]}


@pytest.fixture
def gate(tmp_path):
    """(the commits of the test's repository, a function that runs the gate on a builder run's record)."""
    needs("jq", "git")
    repository = tmp_path / "oss-verify"
    repository.mkdir()
    git(repository, "init", "-q", "-b", "main")
    git(repository, "commit", "-q", "--allow-empty", "-m", "one")
    earlier = git(repository, "rev-parse", "HEAD")
    git(repository, "commit", "-q", "--allow-empty", "-m", "two")
    tip = git(repository, "rev-parse", "HEAD")
    git(repository, "checkout", "-q", "-b", "other")
    git(repository, "commit", "-q", "--allow-empty", "-m", "not reviewed")
    outside = git(repository, "rev-parse", "HEAD")
    git(repository, "checkout", "-q", "main")
    git(repository, "tag", "main", outside)
    # A short main names the tag first: only the full ref refs/heads/main names the branch.
    assert git(repository, "rev-parse", "main") == outside
    assert git(repository, "rev-parse", "refs/heads/main") == tip
    fake = tmp_path / "gh"
    fake.mkdir()
    (fake / "gh").write_text(GH)
    (fake / "gh").chmod(0o755)

    def run(record, artifacts=None, attempt=1, failing=(), rerun=None):
        for name in ("calls", "rerun.json", *(f"{read}.fail" for read in ("run", "artifacts", "ref", "compare"))):
            (fake / name).unlink(missing_ok=True)
        (fake / "run.json").write_text(record if isinstance(record, str) else json.dumps(record))
        head_sha = record["head_sha"] if isinstance(record, dict) else tip
        (fake / "artifacts.json").write_text(json.dumps(artifact_list(head_sha) if artifacts is None else artifacts))
        if rerun is not None:
            (fake / "rerun.json").write_text(json.dumps(rerun))
        for read in failing:
            (fake / f"{read}.fail").touch()
        output, summary = tmp_path / "output", tmp_path / "summary"
        output.write_text("")
        summary.write_text("")
        environment = {**os.environ, **GIT_ENV, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}",
                       "FAKE_GH": str(fake), "FAKE_GIT": str(repository), "GH_TOKEN": "stand-in",
                       "RUN_ID": str(RUN), "RUN_ATTEMPT": str(attempt), "GITHUB_OUTPUT": str(output),
                       "GITHUB_STEP_SUMMARY": str(summary)}
        done = subprocess.run([str(GATE)], env=environment, capture_output=True, text=True, cwd=tmp_path)
        calls = (fake / "calls").read_text().splitlines() if (fake / "calls").exists() else []
        return SimpleNamespace(done=done, outputs=outputs(output), summary=summary.read_text(), calls=calls)

    return SimpleNamespace(earlier=earlier, tip=tip, outside=outside), run


@pytest.mark.parametrize("commit", ["tip", "earlier"])
def test_the_gate_accepts_a_push_run_on_main_that_succeeded_and_gives_its_artifact_id(gate, commit):
    commits, run = gate
    head_sha = getattr(commits, commit)
    result = run(builder_run(head_sha))
    assert result.done.returncode == 0, result.done.stderr
    assert result.outputs == {"artifact-id": str(ARTIFACT_ID)}
    assert "is accepted" in result.summary
    assert head_sha in result.summary


# Each builder run that the gate refuses, with the reasons that its summary must give.
REFUSALS = {
    "a-failed-run": (lambda c: builder_run(c.tip, conclusion="failure"),
                     ['conclusion is "failure", not "success"']),
    "a-push-to-a-branch": (lambda c: builder_run(c.outside, head_branch="feature"),
                           ['head_branch is "feature", not "main"']),
    "a-pull-request-from-a-branch": (lambda c: builder_run(c.outside, event="pull_request", head_branch="feature"),
                                     ['event is "pull_request", not "push"', 'head_branch is "feature", not "main"']),
    "a-pull-request-from-a-fork-s-main": (
        lambda c: builder_run(c.outside, event="pull_request",
                              head_repository={"id": 7, "full_name": "someone/oss-verify"}),
        ['event is "pull_request", not "push"', "head_repository.id is 7, not 1429568498"]),
    # The record of a pushed tag main says head_branch main, as a push of the branch does.
    "a-pushed-tag-main-off-main": (lambda c: builder_run(c.outside),
                                   ["is not on refs/heads/main of theorem-labs/oss-verify", "it is 'ahead'"]),
    # The commit is on main: only the case of the branch's name differs.
    "a-branch-Main-on-main": (lambda c: builder_run(c.tip, head_branch="Main"),
                              ['head_branch is "Main", not "main"']),
    "another-workflow-file": (lambda c: builder_run(c.tip, path=".github/workflows/tests.yaml"),
                              ['path is ".github/workflows/tests.yaml", not ".github/workflows/prepared-images.yaml"']),
    "another-repository": (lambda c: builder_run(c.tip, repository={"id": 7, "full_name": "someone/oss-verify"}),
                           ["repository.id is 7, not 1429568498",
                            'repository.full_name is "someone/oss-verify", not "theorem-labs/oss-verify"']),
    "a-re-run-attempt": (lambda c: builder_run(c.tip, run_attempt=2), ["run_attempt is 2, not 1"]),
}


@pytest.mark.parametrize("case", REFUSALS)
def test_the_gate_refuses_any_other_builder_run_with_its_reason_and_reads_no_artifact(gate, case):
    commits, run = gate
    record, reasons = REFUSALS[case]
    result = run(record(commits))
    assert result.done.returncode == 0, result.done.stderr
    assert "artifact-id" not in result.outputs
    assert f"Builder run {RUN}, attempt 1, is not accepted" in result.summary
    for reason in reasons:
        assert reason in result.summary
        assert reason in result.done.stdout
    assert not any("/artifacts" in call for call in result.calls)


def test_the_gate_refuses_a_run_whose_re_run_starts_while_it_reads_the_artifact_list(gate):
    # The artifact listed then can be the re-run's, which replaces the judged attempt's under the same name.
    commits, run = gate
    result = run(builder_run(commits.tip), rerun=builder_run(commits.tip, run_attempt=2))
    assert result.done.returncode == 0, result.done.stderr
    assert "artifact-id" not in result.outputs
    assert "run_attempt is 2, not 1" in result.summary


# Each read that the gate cannot make, of a run that it would accept: it stops, and gives no artifact id.
FAILURES = {
    "the-record-is-not-read": dict(failing=["run"]),
    "the-record-is-no-object": dict(record="<html><body>Sign in</body></html>"),
    "main-is-not-read": dict(failing=["ref"]),
    "the-compare-is-not-read": dict(failing=["compare"]),
    "the-artifacts-are-not-read": dict(failing=["artifacts"]),
    "no-artifact": dict(artifacts={"total_count": 0, "artifacts": []}),
    "an-expired-artifact": dict(artifacts=lambda c: artifact_list(c.tip, expired=True)),
    "an-artifact-of-another-commit": dict(
        artifacts=lambda c: artifact_list(c.tip, workflow_run={"id": RUN, "head_sha": c.earlier})),
}


@pytest.mark.parametrize("case", FAILURES)
def test_the_gate_stops_when_it_cannot_read_what_it_decides_on(gate, case):
    commits, run = gate
    arguments = dict(FAILURES[case])
    if callable(arguments.get("artifacts")):
        arguments["artifacts"] = arguments["artifacts"](commits)
    result = run(arguments.pop("record", builder_run(commits.tip)), **arguments)
    assert result.done.returncode == 1
    assert "artifact-id" not in result.outputs
    assert "::error::" in result.done.stderr


@functools.cache
def credentials_check():
    """.github/scripts/workflow-credentials, as a module: its rule (m) reads only jobs that can get a credential, and
    gate and entries can get none, so this applies its matchers of a checkout and of a fetch to every job."""
    saved = list(sys.path)
    try:
        loader = importlib.machinery.SourceFileLoader("workflow_credentials_of_prepared_publish",
                                                      str(SCRIPTS / "workflow-credentials"))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
    finally:
        sys.path[:] = saved
    return module


# Only these inputs of a checkout are allowed: each other one, a ref, a repository or a deeper history among them, is
# refused.
CHECKOUT_INPUTS = ("persist-credentials", "sparse-checkout", "sparse-checkout-cone-mode")
ACTIONS = ("actions/checkout@", "actions/download-artifact@", "actions/attest@")
# Beyond (m)'s fetches: any git or gh command, which no step of the publisher runs, and any address on GitHub but a
# release's download, the one that Install crane reads.
COMMANDS = re.compile(r"\bgit\b|\bgh\b", re.IGNORECASE)
GITHUB_ADDRESS = re.compile(r"[\w.-]*(?:github\.com|githubusercontent\.com)\S*", re.IGNORECASE)
RELEASE = re.compile(r"(?:https://)?github\.com/[^/\s]+/[^/\s]+/releases/download/\S*", re.IGNORECASE)
# The one artifact that a job reads: the builder run's, by the id that the accepting gate read.
ARTIFACT = {"artifact-ids": "${{ needs.gate.outputs.artifact-id }}", "run-id": "${{ github.event.workflow_run.id }}"}


def texts(value):
    """Each string of the parsed YAML value `value`, its keys among them."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from texts(item)
    elif value is not None:
        yield str(value)


def other_commits(workflow):
    """Where the parsed workflow `workflow` shows a way for a job to take a file of another commit than its run's own,
    or an artifact that its gate did not accept: a called workflow, whose steps this does not read; a checkout with an
    input beyond CHECKOUT_INPUTS; an action beyond ACTIONS; an artifact download other than ARTIFACT, or in a job that
    does not need gate; and, in any text of the workflow's env or of a job, a command that (m) of workflow-credentials
    counts as a fetch, a git or gh command, or an address on GitHub but a release's download."""
    check = credentials_check()
    found = []
    for name, job in workflow["jobs"].items():
        if "uses" in job:
            found.append(f"{name}: calls {job['uses']}")
        needs = job.get("needs", [])
        for step in job.get("steps", []):
            uses, given = str(step.get("uses", "")), step.get("with") or {}
            if check.CHECKOUT.match(uses):
                found += [f"{name}: the checkout's {key}" for key in given
                          if str(key).casefold() not in CHECKOUT_INPUTS]
            elif uses.casefold().startswith("actions/download-artifact@"):
                if "gate" not in ([needs] if isinstance(needs, str) else needs) or any(
                        given.get(key) != value for key, value in ARTIFACT.items()) or "repository" in given:
                    found.append(f"{name}: downloads {given}")
            elif uses and not uses.casefold().startswith(ACTIONS):
                found.append(f"{name}: uses {uses}")
        for text in (*texts(workflow.get("env")), *texts(job)):
            addresses = [address for address in GITHUB_ADDRESS.findall(text) if not RELEASE.fullmatch(address)]
            if check.PULL_REQUEST_CODE.search(text) or COMMANDS.search(text) or addresses:
                found.append(f"{name}: {text!r}")
    return found


def test_no_job_of_the_publisher_takes_a_file_of_another_commit():
    # The built commit's copy of the gate could accept every run, and its scripts would run beside the identity token.
    assert other_commits(yaml.safe_load(PUBLISHER.read_text(encoding="utf-8"))) == []


SHA = "${{ github.event.workflow_run.head_sha }}"
RAW = f"https://raw.githubusercontent.com/$GITHUB_REPOSITORY/{SHA}/.github/scripts/prepared-images-gate"


def checkout_input(key, value):
    def change(job):
        next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))["with"][key] = value
    return change


def artifact_before_the_gate(job):
    job.pop("needs", None)
    job["steps"].append({"uses": "actions/download-artifact@v8", "with": dict(ARTIFACT)})


OTHER_COMMIT = {
    "ref": checkout_input("ref", SHA),
    "repository": checkout_input("Repository", "someone/oss-verify"),
    "history": checkout_input("fetch-depth", 0),
    "fetch": lambda job: job["steps"].append({"run": f"git fetch origin {SHA}"}),
    "show": lambda job: job["steps"].append({"run": f'git show "{SHA}:.github/scripts/prepared-images-gate" > gate'}),
    "continued-line": lambda job: job["steps"].append(
        {"run": f"git -c advice.detachedHead=false \\\n  fetch --depth 1 origin {SHA}"}),
    "raw-file": lambda job: job["steps"].append({"run": f'curl -fsSL -o gate "{RAW}"'}),
    "address-in-env": lambda job: job["steps"].append({"env": {"GATE": RAW}, "run": 'curl -fsSL -o gate "$GATE"'}),
    "raw-link": lambda job: job["steps"].append(
        {"run": f'curl -fsSL -o gate "https://github.com/$GITHUB_REPOSITORY/raw/{SHA}/gate"'}),
    "gh": lambda job: job["steps"].append({"run": 'gh run download "$RUN_ID"'}),
    "action": lambda job: job["steps"].append({"uses": "someone/fetch-a-commit@v1"}),
    "artifact-before-the-gate": artifact_before_the_gate,
    "artifact-of-another-run": lambda job: job["steps"].append(
        {"uses": "actions/download-artifact@v8", "with": {**ARTIFACT, "run-id": "4242"}}),
    "called-workflow": lambda job: job.update({"uses": "./.github/workflows/prepared-images.yaml"}),
}


@pytest.mark.parametrize("job", ["gate", "entries", "publish"])
@pytest.mark.parametrize("change", OTHER_COMMIT)
def test_control_a_publisher_job_that_takes_another_commit(job, change):
    workflow = yaml.safe_load(PUBLISHER.read_text(encoding="utf-8"))
    OTHER_COMMIT[change](workflow["jobs"][job])
    assert other_commits(workflow)


# gh, as on-main calls it: main's commit is $FAKE_MAIN, read by refs/heads/main alone, and the compare of that commit
# with HEAD_SHA answers $FAKE_STATUS, or an answer with no status where it is "none". An unset value, and any other
# call, fails.
ON_MAIN_GH = r"""#!/usr/bin/env bash
set -o pipefail
[ "$#" = 4 ] && [ "$1" = api ] && [ "$3" = --jq ] || exit 9
case $2 in
  "repos/$REPOSITORY/git/ref/heads/main") [ -n "${FAKE_MAIN:-}" ] || exit 1
    printf '{"ref": "refs/heads/main", "object": {"type": "commit", "sha": "%s"}}' "$FAKE_MAIN" ;;
  "repos/$REPOSITORY/compare/${FAKE_MAIN:-}...$HEAD_SHA") [ -n "${FAKE_STATUS:-}" ] || exit 1
    if [ "$FAKE_STATUS" = none ]; then printf '{"message": "Moved Permanently"}'
    else printf '{"status": "%s"}' "$FAKE_STATUS"; fi ;;
  *) exit 9 ;;
esac | jq -r "$4"
"""
MAIN, HEAD = "d" * 40, "f" * 40


@pytest.fixture
def on_main(tmp_path):
    needs("jq")
    fake = tmp_path / "gh"
    fake.mkdir()
    (fake / "gh").write_text(ON_MAIN_GH)
    (fake / "gh").chmod(0o755)

    def run(**environment):
        environment = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}",
                       "REPOSITORY": REPOSITORY, "HEAD_SHA": HEAD, "FAKE_MAIN": MAIN, **environment}
        return subprocess.run([str(ON_MAIN)], env=environment, capture_output=True, text=True)

    return run


@pytest.mark.parametrize("status", ["identical", "behind"])
def test_on_main_passes_main_s_commit_and_each_commit_before_it(on_main, status):
    done = on_main(FAKE_STATUS=status)
    assert done.returncode == 0, done.stderr
    assert f"{HEAD} is on refs/heads/main" in done.stdout


@pytest.mark.parametrize("status", ["ahead", "diverged"])
def test_on_main_exits_3_for_a_commit_that_main_does_not_hold(on_main, status):
    done = on_main(FAKE_STATUS=status)
    assert done.returncode == 3
    assert f"{HEAD} is not on refs/heads/main of {REPOSITORY}" in done.stderr
    assert f"it is '{status}'" in done.stderr


@pytest.mark.parametrize("environment, said", [
    ({"FAKE_STATUS": ""}, "is not compared with main"),
    ({"FAKE_STATUS": "unknown"}, "answers 'unknown'"),
    ({"FAKE_STATUS": "none"}, "answers 'null'"),
    ({"FAKE_STATUS": "behind", "FAKE_MAIN": ""}, f"refs/heads/main of {REPOSITORY} is not read"),
    ({"FAKE_STATUS": "behind", "FAKE_MAIN": "main"}, f"refs/heads/main of {REPOSITORY} reads as 'main'"),
    ({"FAKE_STATUS": "behind", "HEAD_SHA": "main"}, "is not a full commit id"),
], ids=["no-compare", "an-unknown-status", "no-status", "no-main", "main-malformed", "a-name"])
def test_on_main_exits_1_for_a_read_that_fails_or_is_malformed(on_main, environment, said):
    done = on_main(**environment)
    assert done.returncode == 1
    assert said in done.stderr


PACKAGE = "registry.example/theorem-labs/oss-fuzz-theorems-toolchain"
TOOLCHAIN = "ghcr.io/example/toolchain@sha256:" + "1" * 64
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
# crane, as push calls it, each call written to $FAKE_CRANE/calls: a fake registry with one tag. push stores the
# layout's one manifest under the tag and prints the reference by its digest, as crane does; where
# $FAKE_CRANE/pushes exists, crane gives that digest instead. Where $FAKE_CRANE/mover exists, another writer of the
# package moves the tag to the manifest it holds right after the push. digest answers for the tag.
CRANE = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_CRANE/calls"
case $1 in
  copy) [ "$#" = 3 ] || exit 9 ;;
  push)
    [ "$#" = 3 ] || exit 9
    digest=$(jq -r '.manifests[0].digest' "$2/index.json")
    cp "$2/blobs/sha256/${digest#sha256:}" "$FAKE_CRANE/tag"
    if [ -f "$FAKE_CRANE/pushes" ]; then digest=$(cat "$FAKE_CRANE/pushes"); fi
    if [ -f "$FAKE_CRANE/mover" ]; then cp "$FAKE_CRANE/mover" "$FAKE_CRANE/tag"; fi
    echo "${3%:*}@$digest" ;;
  digest) [ -f "$FAKE_CRANE/tag" ] || exit 1; echo "sha256:$(sha256sum < "$FAKE_CRANE/tag" | cut -d' ' -f1)" ;;
  *) exit 9 ;;
esac
"""


def manifest_of(name):
    return json.dumps({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                       "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                                  "digest": "sha256:" + "7" * 64, "size": 10},
                       "layers": [], "annotations": {"test": name}}).encode()


def lay_out(directory, data):
    """An OCI layout at `directory` whose one manifest is `data`; its digest."""
    digest = hashlib.sha256(data).hexdigest()
    (directory / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (directory / "blobs" / "sha256" / digest).write_bytes(data)
    (directory / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [
        {"mediaType": OCI_MANIFEST, "digest": "sha256:" + digest, "size": len(data)}]}))
    return "sha256:" + digest


@pytest.fixture
def artifact(tmp_path):
    """(the artifact's directory, its two entries, the stand-in crane's directory, a function that runs the script)."""
    needs("jq")
    fake = tmp_path / "crane"
    fake.mkdir()
    (fake / "crane").write_text(CRANE)
    (fake / "crane").chmod(0o755)
    directory = tmp_path / "prepared"
    entries = []
    for kind, hex_ in (("builder", "a" * 64), ("project", "b" * 64)):
        tag = f"prepared-{kind}-{hex_}"
        digest = lay_out(directory / "layouts" / tag, manifest_of(tag))
        entries.append({"tag": tag, "hash": f"sha256:{hex_}", "kind": kind, "inputs": {"kind": kind},
                        "toolchain": TOOLCHAIN, "digest": digest, "layout": f"layouts/{tag}"})
    (directory / "prepared.json").write_text(json.dumps(entries))

    def run(*arguments):
        (fake / "calls").unlink(missing_ok=True)
        output = tmp_path / "output"
        output.write_text("")
        environment = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}", "FAKE_CRANE": str(fake),
                       "GITHUB_OUTPUT": str(output)}
        done = subprocess.run([str(PUBLISH), *map(str, arguments)], env=environment, capture_output=True, text=True)
        calls = (fake / "calls").read_text().splitlines() if (fake / "calls").exists() else []
        return SimpleNamespace(done=done, outputs=outputs(output), calls=calls)

    return directory, entries, fake, run


def write_entries(directory, entries):
    (directory / "prepared.json").write_text(json.dumps(entries))


def test_entries_gives_the_tags_of_the_builder_s_record(artifact):
    directory, entries, _, run = artifact
    result = run("entries", directory)
    assert result.done.returncode == 0, result.done.stderr
    assert json.loads(result.outputs["tags"]) == [entry["tag"] for entry in entries]
    write_entries(directory, [])
    result = run("entries", directory)
    assert result.done.returncode == 0, result.done.stderr
    assert json.loads(result.outputs["tags"]) == []


def break_layout(directory, entries, fault):
    """Change the first entry, or its layout, so that the layout is not what the record names."""
    entry = entries[0]
    layout = directory / entry["layout"]
    if fault == "the-record-names-another-digest":
        entry["digest"] = "sha256:" + "9" * 64
    elif fault == "the-manifest-is-not-its-digest":
        (layout / "blobs" / "sha256" / entry["digest"].removeprefix("sha256:")).write_bytes(manifest_of("other"))
    elif fault == "the-layout-holds-two-manifests":
        index = json.loads((layout / "index.json").read_text())
        index["manifests"].append({**index["manifests"][0], "digest": "sha256:" + "8" * 64})
        (layout / "index.json").write_text(json.dumps(index))
    elif fault == "the-tag-is-not-the-hash-s":
        entry["hash"] = "sha256:" + "c" * 64
    elif fault == "the-kind-is-not-the-tag-s":
        entry["kind"] = "project"
    elif fault == "the-layout-is-elsewhere":
        entry["layout"] = "layouts/../layouts/" + entry["tag"]
    elif fault == "the-toolchain-is-a-tag":
        entry["toolchain"] = "ghcr.io/example/toolchain:latest"
    elif fault == "a-tag-twice":
        entries.append(dict(entry))
    write_entries(directory, entries)
    return entry


LAYOUT_FAULTS = ["the-record-names-another-digest", "the-manifest-is-not-its-digest", "the-layout-holds-two-manifests",
                 "the-tag-is-not-the-hash-s", "the-kind-is-not-the-tag-s", "the-layout-is-elsewhere",
                 "the-toolchain-is-a-tag", "a-tag-twice"]


@pytest.mark.parametrize("fault", LAYOUT_FAULTS)
def test_entries_refuses_a_record_that_its_layouts_do_not_match(artifact, fault):
    directory, entries, _, run = artifact
    break_layout(directory, entries, fault)
    result = run("entries", directory)
    assert result.done.returncode == 1
    assert "tags" not in result.outputs
    assert "::error::" in result.done.stderr


def test_push_copies_the_toolchain_by_digest_pushes_the_layout_and_gives_the_recorded_digest(artifact):
    directory, entries, _, run = artifact
    entry = entries[1]
    result = run("push", directory, entry["tag"], PACKAGE)
    assert result.done.returncode == 0, result.done.stderr
    assert result.outputs == {"digest": entry["digest"]}
    copy = f"copy {TOOLCHAIN} {PACKAGE}@sha256:{'1' * 64}"
    push = f"push {directory}/{entry['layout']} {PACKAGE}:{entry['tag']}"
    # The layout leaves out the toolchain's blobs, so the package holds them before the push.
    assert result.calls == [copy, push]


@pytest.mark.parametrize("fault", LAYOUT_FAULTS)
def test_push_publishes_nothing_for_a_layout_that_is_not_the_record_s(artifact, fault):
    directory, entries, _, run = artifact
    entry = break_layout(directory, entries, fault)
    result = run("push", directory, entry["tag"], PACKAGE)
    assert result.done.returncode == 1
    assert result.calls == []
    assert "digest" not in result.outputs


def test_push_gives_no_digest_when_crane_pushed_another(artifact):
    directory, entries, fake, run = artifact
    (fake / "pushes").write_text("sha256:" + "6" * 64)
    result = run("push", directory, entries[0]["tag"], PACKAGE)
    assert result.done.returncode == 1
    assert "digest" not in result.outputs
    assert f"not the recorded {entries[0]['digest']}" in result.done.stderr


def test_a_tag_moved_after_the_push_leaves_the_attested_digest_the_recorded_one(artifact):
    directory, entries, fake, run = artifact
    entry = entries[0]
    (fake / "mover").write_bytes(manifest_of("another writer's image"))
    result = run("push", directory, entry["tag"], PACKAGE)
    assert result.done.returncode == 0, result.done.stderr
    # The tag now names the other writer's image: the attest step still gets the digest that the builder recorded.
    moved = subprocess.run([str(fake / "crane"), "digest", f"{PACKAGE}:{entry['tag']}"], capture_output=True,
                           text=True, env={**os.environ, "FAKE_CRANE": str(fake)}).stdout.strip()
    assert moved not in ("", entry["digest"])
    assert result.outputs == {"digest": entry["digest"]}


def test_push_refuses_a_tag_that_the_record_does_not_list(artifact):
    directory, _, _, run = artifact
    result = run("push", directory, "prepared-builder-" + "e" * 64, PACKAGE)
    assert result.done.returncode == 1
    assert result.calls == []
    assert "digest" not in result.outputs
