# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""Tests of .github/workflows/review-probe.lock.yml, which gh-aw v1.4.8 compiles from review-probe.md:
uv run pytest tests/test_review_probe.py

The tests read the compiled lock file, and run what GitHub runs from it with stand-ins:

- The resolve step of the job pre_activation and the run step of the job key-read run under bash, with the env that
  the lock gives them, rendered from this file's events. A stand-in gh, a stand-in curl and a stand-in gcloud on PATH
  answer from this file's fixtures and record each call: its method, endpoint, the names of its headers, its request
  body, which credential it carries (the run's token, the installation token, or a JWT, whose claims and signature
  the stand-in checks), and which credential its arguments hold. No test reads a credential's bytes beyond "it is not
  in the output" and "it is not in an argument". The App's key is a throwaway RSA key that the tests make with
  openssl.
- The handler configuration that the lock passes to gh-aw's safe-output handlers, the permissions and environments of
  its jobs, what keeps the Actions cache that its jobs can reach free of a pull request's code, and the tools of the
  agent's engine are read from the lock. The configuration that the step Start MCP Gateway gives gh-aw's gateway is
  read as bash expands it.
- The staged add-comment runs through gh-aw's own handler: setup/js/add_comment.cjs of github/gh-aw-actions at the
  commit that .github/aw/actions-lock.json pins for github/gh-aw-actions/setup@v1.4.8, with the add_comment entry of
  the lock's handler configuration, stand-ins for gh-aw's globals core, github and context, and gh-aw's own step
  summary writer, safe_output_summary.cjs, as gh-aw's handler manager calls it. gh-aw v1.4.8's staged add_comment
  keeps the comment's text out of the step summary: add_comment.cjs returns previewInfo with the item's number and the
  body's length alone, and logs a preview line that names the item. In a run, only the raw safe-output file, which
  writeSafeOutputSummaries prints into the job's log when GH_AW_SAFE_OUTPUTS is set, holds the text; the test sets no
  GH_AW_SAFE_OUTPUTS. So the test checks that no call writes, that the result is staged for item 59 and holds no text
  of the comment, that the summary shows the comment's success with no text of it, and that the log has the preview
  line. Without node on PATH the test skips.
- The scripts of that setup/js/ that each job of the lock can run are read for a use of the Actions dependency cache
  and for a read of another run's artifacts.
The setup/js/ directory comes from OV_GH_AW_SETUP_JS, the path of a setup/js/ directory of that commit, when it is
set, and else from codeload.github.com, in up to FETCHES tries; a fetch that fails each try fails the tests that read
it, with the URL.
"""
import json
import os
import pathlib
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request

import pytest
import yaml

import test_trigger_move
from test_outside_screen import evaluate, read_workflow, step

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOCK = ROOT / ".github" / "workflows" / "review-probe.lock.yml"
SOURCE = ROOT / ".github" / "workflows" / "review-probe.md"
ACTIONS_LOCK = ROOT / ".github" / "aw" / "actions-lock.json"
REPO = "theorem-labs/oss-verify"
# The pin of gh-aw's setup action in actions-lock.json, whose tree holds setup/js/.
SETUP = "github/gh-aw-actions/setup@v1.4.8"
# The step of key-read that reads the key and makes the one read, by its name.
KEY_STEP = "Read the App's key and make one read with an installation token"
# The oss-verify App: its client id, which issues the JWT, and its id.
CLIENT_ID = "Iv23liAWPMahJZYsw3un"
APP_ID = 5447700
INSTALLATION = 4242
# The pull request of the fork run: #59 of oss-verify, from cbarraford/oss-verify's branch odin/add-thornode.
HEAD = "88a30d9e" * 5
FORK, BRANCH = "cbarraford/oss-verify", "odin/add-thornode"

# What the stand-ins share. Each reads world.json beside it: answers, by "<METHOD> <endpoint>", the key, and the
# credentials that it names when it records a call. It records each call to calls.jsonl beside it, with the
# credentials that its own arguments hold.
STAND_IN = r'''
import base64, json, os, pathlib, re, subprocess, sys, tempfile, time

here = pathlib.Path(__file__).resolve().parent
world = json.loads((here / "world.json").read_text())


def decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def jwts(text):
    """The JWTs in `text`: each run of three base64url parts whose first part is a header with an alg."""
    found = []
    for match in re.finditer(r"[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}", text):
        try:
            if "alg" in json.loads(decode(match[0].split(".")[0])):
                found.append(match[0])
        except ValueError:
            continue
    return found


def jwt(value):
    """The facts of a JWT: its algorithm, its issuer, its lifetime, when it starts, and whether the App's key signed
    it."""
    header, claims, signature = value.split(".")
    header, claims = json.loads(decode(header)), json.loads(decode(claims))
    with tempfile.TemporaryDirectory(dir=here) as scratch:
        signed, sig = pathlib.Path(scratch, "signed"), pathlib.Path(scratch, "sig")
        signed.write_text(value.rsplit(".", 1)[0])
        sig.write_bytes(decode(signature))
        check = subprocess.run(["openssl", "dgst", "-sha256", "-verify", world["public_key"], "-signature", str(sig),
                                str(signed)], capture_output=True, text=True)
    return {"alg": header.get("alg"), "iss": claims.get("iss"), "lifetime": claims["exp"] - claims["iat"],
            "starts": round(time.time()) - claims["iat"], "signed": check.returncode == 0}


def credential(value):
    if not value:
        return None
    if value == world.get("installation_token"):
        return "installation token"
    if value == world.get("run_token"):
        return "run token"
    if jwts(value) == [value]:
        return jwt(value)
    return "other"


def record(call):
    """Record `call`, with the credentials that this program's arguments hold."""
    text = "\n".join(sys.argv[1:])
    named = [(world.get("installation_token"), "installation token"),
             (world.get("gcp_access_token"), "federated access token")]
    call["argv_credentials"] = sorted({name for value, name in named if value and value in text}
                                      | ({"JWT"} if jwts(text) else set()))
    with open(here / "calls.jsonl", "a") as calls:
        calls.write(json.dumps(call) + "\n")


def body_of(data):
    if data is None:
        return None
    try:
        return json.loads(data)
    except ValueError:
        return "not JSON"
'''

# The stand-in gh. It knows gh api with --jq, the one flag that the resolve step passes, and answers as gh does: through
# jq, strings raw and other values compact. Each call it knows is a GET: any other flag, such as one that sends a body
# or names a method, fails the call, so that no call goes unread.
GH = STAND_IN + r'''
args = sys.argv[1:]
if args[:1] != ["api"]:
    sys.exit(f"stand-in gh: only gh api is known, not {args[:1]}")
call = {"program": "gh", "method": "GET", "endpoint": None, "gh_token": credential(os.environ.get("GH_TOKEN"))}
jq = None
rest = args[1:]
while rest:
    arg = rest.pop(0)
    if arg == "--jq":
        jq = rest.pop(0)
    elif arg.startswith("-"):
        sys.exit(f"stand-in gh: unknown flag {arg}")
    else:
        call["endpoint"] = arg
record(call)
answer = world["answers"].get(f"GET {call['endpoint']}")
if answer is None:
    print("gh: Not Found (HTTP 404)", file=sys.stderr)
    sys.exit(1)
body = json.dumps(answer)
if jq is None:
    sys.stdout.write(body)
else:
    sys.exit(subprocess.run(["jq", "-rc", jq], input=body, text=True).returncode)
'''

# The stand-in curl, for the API at https://api.github.com/. It reads each header that -H gives, from the argument or
# from the file that @<file> names (a process substitution). Its method is -X's, else POST with --data-binary, else
# GET. It answers as curl does: the body on standard output or into -o's file, then -w's %{http_code}; with -f, an
# answer of 400 or more is exit 22 and no body. A flag it does not know fails the call.
CURL = STAND_IN + r'''
call = {"program": "curl", "method": None, "endpoint": None, "headers": [], "authorization": None, "body": None}
fail, output, write_out, data = False, None, None, None
rest = sys.argv[1:]
while rest:
    arg = rest.pop(0)
    if arg in ("-H", "--header"):
        value = rest.pop(0)
        for line in (pathlib.Path(value[1:]).read_text().splitlines() if value.startswith("@") else [value]):
            name, _, value = line.partition(":")
            call["headers"].append(name.strip())
            if name.strip().lower() == "authorization":
                scheme, _, secret = value.strip().partition(" ")
                call["authorization"] = {"scheme": scheme, "credential": credential(secret)}
    elif arg in ("-X", "--request"):
        call["method"] = rest.pop(0).upper()
    elif arg == "--data-binary":
        value = rest.pop(0)
        data = sys.stdin.read() if value == "@-" else value
    elif arg in ("-o", "--output"):
        output = rest.pop(0)
    elif arg in ("-w", "--write-out"):
        write_out = rest.pop(0)
    elif re.fullmatch(r"-[qsSf]+", arg):
        fail = fail or "f" in arg
    elif arg.startswith("-"):
        sys.exit(f"stand-in curl: unknown flag {arg}")
    else:
        call["endpoint"] = arg.removeprefix("https://api.github.com/")
call["method"] = call["method"] or ("POST" if data is not None else "GET")
call["body"] = body_of(data)
record(call)
answer = world["answers"].get(f"{call['method']} {call['endpoint']}")
status = 404 if answer is None else 200
if fail and status >= 400:
    print(f"curl: (22) The requested URL returned error: {status}", file=sys.stderr)
    sys.exit(22)
body = json.dumps({"message": "Not Found"} if answer is None else answer)
if output is None:
    sys.stdout.write(body)
elif output != "/dev/null":
    pathlib.Path(output).write_text(body)
if write_out is not None:
    sys.stdout.write(write_out.replace("%{http_code}", str(status)))
'''

# The stand-in gcloud: Secret Manager, whose secret is the key file that world.json names. It records its arguments
# but the access token's file, and whether that file holds the federated access token.
GCLOUD = STAND_IN + r'''
call = {"program": "gcloud", "args": [], "access_token": None}
for arg in sys.argv[1:]:
    if arg.startswith("--access-token-file="):
        token = pathlib.Path(arg.split("=", 1)[1]).read_text()
        call["access_token"] = "federated access token" if token == world["gcp_access_token"] else "other"
    else:
        call["args"].append(arg)
record(call)
if call["args"][:4] != ["secrets", "versions", "access", "latest"]:
    sys.exit("stand-in gcloud: only gcloud secrets versions access latest is known")
sys.stdout.write(pathlib.Path(world["key"]).read_text())
'''

# gh-aw's add_comment handler with stand-ins for its globals, then gh-aw's step summary writer with the result as
# gh-aw's handler manager records it. Arguments: the setup/js/ directory, the handler's configuration, the message,
# and the file to write {calls, log, result} to. Each call of the stand-in github is recorded by its name; a .get
# gives an item, any other call an empty list.
ADD_COMMENT = r'''
const fs = require("fs");
const path = require("path");
const [js, configText, messageText, out] = process.argv.slice(2);
const calls = [];
const log = [];
let buffer = "";
const summary = {
  addRaw(text, eol) { buffer += text + (eol ? "\n" : ""); return summary; },
  async write() { fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, buffer); buffer = ""; return summary; },
};
const record = level => message => log.push(`${level}${String(message)}`);
global.core = {
  info: record(""), debug: () => {}, notice: record(""), warning: record("warning: "), error: record("error: "),
  setFailed: record("failed: "), setOutput: () => {}, exportVariable: () => {}, setSecret: () => {},
  startGroup: () => {}, endGroup: () => {}, summary,
};
function client(name) {
  return new Proxy(function () {}, {
    get(_target, key) { return key === "then" ? undefined : client(name ? `${name}.${String(key)}` : String(key)); },
    apply(_target, _self, args) {
      calls.push(name);
      if (/\.get$/.test(name)) {
        return Promise.resolve({ data: { number: 59, title: "Add thornode", state: "open", labels: [],
                                         user: { login: "cbarraford", type: "User" } } });
      }
      return Promise.resolve({ data: [], headers: {}, status: 200 });
    },
  });
}
global.github = client("");
global.context = {
  repo: { owner: "theorem-labs", repo: "oss-verify" }, issue: { owner: "theorem-labs", repo: "oss-verify" },
  eventName: "workflow_run", payload: {}, runId: 1, serverUrl: "https://github.com", workflow: "review-probe",
  sha: "0".repeat(40), ref: "refs/heads/main", actor: "someone",
};
(async () => {
  const message = JSON.parse(messageText);
  const { main } = require(path.join(js, "add_comment.cjs"));
  const handler = await main(JSON.parse(configText));
  const result = await handler(message, {});
  const entry = result && result.success === false
    ? { type: "add_comment", messageIndex: 0, success: false, error: result.error }
    : { type: "add_comment", messageIndex: 0, success: true, result };
  const { writeSafeOutputSummaries } = require(path.join(js, "safe_output_summary.cjs"));
  await writeSafeOutputSummaries([entry], [message]);
  fs.writeFileSync(out, JSON.stringify({ calls, log, result }));
})().catch(error => { console.error(error); process.exit(1); });
'''


def lock():
    """The compiled lock file, parsed once in a process; each call gets a copy of its own."""
    return read_workflow(LOCK.name)


def run_step(tmp_path, found, event_name, ctx, world):
    """Run the run: of the step `found` under bash, as GitHub runs it (bash -e), with its env rendered from `ctx`, a
    context's value by its dotted name, and the stand-in gh, curl and gcloud on PATH, which answer from `world`. Return
    the exit status, the output (stdout and stderr in order), the step's outputs, its summary and the calls made."""
    bin = tmp_path / "bin"
    bin.mkdir()
    (bin / "world.json").write_text(json.dumps(world))
    for name, text in (("gh", GH), ("curl", CURL), ("gcloud", GCLOUD)):
        (bin / name).write_text(f"#!{sys.executable}\n{text}")
        (bin / name).chmod(0o755)
    (tmp_path / "home").mkdir()
    files = {name: tmp_path / name for name in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_ENV")}
    for path in files.values():
        path.touch()
    # test_trigger_move's render: a context that `ctx` does not hold is the empty string, as in GitHub, and an
    # expression that is no context raises, so no env entry goes unread.
    env = {"PATH": f"{bin}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path / "home"), "LANG": "C.UTF-8",
           "GITHUB_EVENT_NAME": event_name, "GITHUB_REPOSITORY": REPO, "GITHUB_SERVER_URL": "https://github.com",
           "GITHUB_REF": "refs/heads/main", **{name: str(path) for name, path in files.items()},
           **{name: test_trigger_move.render(value, ctx) for name, value in (found.get("env") or {}).items()}}
    script = tmp_path / "step.sh"
    script.write_text(found["run"])
    assert "shell" not in found, found["shell"]
    run = subprocess.run(["bash", "-e", str(script)], cwd=tmp_path, env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, timeout=120)
    calls = [json.loads(line) for line in (bin / "calls.jsonl").read_text().splitlines()] \
        if (bin / "calls.jsonl").exists() else []
    return (run.returncode, run.stdout, test_trigger_move.outputs(files["GITHUB_OUTPUT"].read_text()),
            files["GITHUB_STEP_SUMMARY"].read_text(), calls)


def pull(number, sha, repository, branch, base="main"):
    return {"number": number, "state": "open", "base": {"ref": base, "repo": {"full_name": REPO}},
            "head": {"sha": sha, "ref": branch, "repo": {"full_name": repository}}}


# What GitHub lists for the query of the fork run, the open pull requests into main from cbarraford's branch
# odin/add-thornode: #59 has the head of the run; #61 is from another repository of the same owner, and #62 is at
# another commit, so only the head commit, the head repository and the head branch together find #59.
PULLS = [pull(61, HEAD, "cbarraford/another", BRANCH), pull(59, HEAD, FORK, BRANCH), pull(62, "1f" * 20, FORK, BRANCH)]
PULLS_ENDPOINT = f"repos/{REPO}/pulls?state=open&base=main&head=cbarraford:odin%2Fadd-thornode&per_page=100"
RUN_TOKEN = "run-token-" + secrets.token_hex(8)


def resolve(tmp_path, event_name, ctx, answers):
    """Run the resolve step of pre_activation on `event_name`, with the contexts `ctx`."""
    found = step("pre_activation", "Resolve the item", lock())
    return run_step(tmp_path, found, event_name, {"github.token": RUN_TOKEN, **ctx},
                    {"answers": answers, "run_token": RUN_TOKEN})


def fork_run(**changed):
    """The contexts of a completed Build run of the fork's pull request, which ended success, with the values of
    `changed` (a value None takes the context out): GitHub lists no pull request on it."""
    run = {"id": 900, "path": ".github/workflows/build.yaml", "event": "pull_request", "conclusion": "success",
           "head_sha": HEAD, "head_branch": BRANCH, "head_repository.full_name": FORK, "pull_requests": [], **changed}
    return {"github.event.repository.default_branch": "main",
            **{f"github.event.workflow_run.{name}": value for name, value in run.items() if value is not None}}


@pytest.mark.parametrize("conclusion", ["success", "failure"])
def test_the_resolve_step_finds_the_pull_request_of_a_fork_run_that_lists_none(tmp_path, conclusion):
    """(a) The Build run of the fork's head lists no pull request; the step finds #59 by its head commit, head
    repository and head branch among the open pull requests that the API lists for the run's branch, and writes 59
    and the head, for a run that ended success and for one that ended failure."""
    code, out, outputs, summary, calls = resolve(tmp_path, "workflow_run", fork_run(conclusion=conclusion),
                                                 {f"GET {PULLS_ENDPOINT}": PULLS})
    assert code == 0, out
    assert outputs == {"number": "59", "head": HEAD}
    assert re.search(r"\b59\b", summary) and HEAD in summary, summary
    assert [(c["method"], c["endpoint"], c["gh_token"]) for c in calls] == [("GET", PULLS_ENDPOINT, "run token")]


@pytest.mark.parametrize("changed, said, asked", [
    # The head moved, or the pull request is closed: GitHub lists no pull request at the run's head.
    ({"head_sha": "ab" * 20}, "0 open pull requests into the default branch have the head of run 900, not one.", True),
    # A deleted fork gives no head repository, and a head that is no commit or no branch sends no query.
    ({"head_repository.full_name": None},
     "0 open pull requests into the default branch have the head of run 900, not one.", False),
    ({"head_sha": "main"}, "0 open pull requests into the default branch have the head of run 900, not one.", False),
    ({"head_branch": None}, "0 open pull requests into the default branch have the head of run 900, not one.", False),
    # A pull request can name a workflow of its own Build: only a run of build.yaml counts.
    ({"path": ".github/workflows/other.yml"}, "Run 900 is no run of .github/workflows/build.yaml.", False),
    ({"event": "push"}, "Build run 900 ran on another event than pull_request.", False),
    ({"conclusion": "cancelled"}, "Build run 900 ended neither success nor failure.", False),
    ({"conclusion": "skipped"}, "Build run 900 ended neither success nor failure.", False),
], ids=["the head moved", "no head repository", "a head that is no commit", "no head branch", "another workflow file",
        "another event", "cancelled", "skipped"])
def test_the_resolve_step_fails_for_a_run_that_names_no_pull_request_to_probe(tmp_path, changed, said, asked):
    """The step fails, with no output and no summary, for a run whose head no open pull request has, and, with no read
    of the API, for a run with no head repository or a malformed head, a run of another workflow file, a run on
    another event, and a Build run that was cancelled or skipped."""
    code, out, outputs, summary, calls = resolve(tmp_path, "workflow_run", fork_run(**changed),
                                                 {f"GET {PULLS_ENDPOINT}": PULLS})
    assert code != 0
    assert out.splitlines() == [f"::error::{said}"]
    assert (outputs, summary) == ({}, "")
    assert [c["endpoint"] for c in calls] == ([PULLS_ENDPOINT] if asked else [])


@pytest.mark.parametrize("kind", ["issue", "pull request"])
def test_the_resolve_step_takes_the_item_of_a_run_by_hand_from_the_api(tmp_path, kind):
    """(b) A run by hand for item 7: the step reads the item from the API, and the head of a pull request, and writes
    7 (and the head) to the summary."""
    head = "7e" * 20
    answers = {f"GET repos/{REPO}/issues/7": {"number": 7, **({"pull_request": {}} if kind != "issue" else {})},
               f"GET repos/{REPO}/pulls/7": pull(7, head, FORK, "other")}
    code, out, outputs, summary, calls = resolve(tmp_path, "workflow_dispatch",
                                                 {"inputs.number": "7", "inputs.mode": "probe"}, answers)
    assert code == 0, out
    want = head if kind != "issue" else ""
    assert outputs == {"number": "7", "head": want}
    assert re.search(rf"\b{kind} 7\b", summary) and want in summary, summary
    endpoints = [f"repos/{REPO}/issues/7"] + ([f"repos/{REPO}/pulls/7"] if kind != "issue" else [])
    assert [(c["method"], c["endpoint"]) for c in calls] == [("GET", e) for e in endpoints]


@pytest.fixture(scope="module")
def app_key(tmp_path_factory):
    """A throwaway RSA key in PEM, which stands in for the App's key, and the file of its public key."""
    directory = tmp_path_factory.mktemp("key")
    key, public = directory / "key.pem", directory / "public.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)], check=True,
                   capture_output=True)
    return key, public


def test_key_read_mints_one_token_makes_one_read_and_shows_nothing_of_the_key_or_the_token(tmp_path, app_key):
    """(c) key-read reads the key from the stand-in Secret Manager with the federated access token, signs a JWT with
    it, reads the installation, mints one installation token for oss-verify with metadata: read, and makes one GET of
    the repository with it. It makes no call with another method, no argument of a program that it starts holds the
    JWT, the installation token or the access token, and no line of its output but the runner's mask commands holds
    a line of the key or the token, which it masks."""
    key, public = app_key
    token, gcp_token = "ghs_" + secrets.token_hex(18), "ya29." + secrets.token_hex(24)
    world = {"key": str(key), "public_key": str(public), "installation_token": token, "gcp_access_token": gcp_token,
             "answers": {f"GET repos/{REPO}/installation": {"id": INSTALLATION, "app_id": APP_ID},
                         f"POST app/installations/{INSTALLATION}/access_tokens": {"token": token},
                         f"GET repos/{REPO}": {"full_name": REPO, "private": False}}}
    found = step("key-read", KEY_STEP, lock())
    code, out, _, _, calls = run_step(tmp_path, found, "workflow_run", {"steps.gcp.outputs.access_token": gcp_token},
                                      world)
    assert code == 0, out

    assert [(c["program"], c["argv_credentials"]) for c in calls if c["argv_credentials"]] == [], \
        "a credential is an argument of a program"
    gcloud = [c for c in calls if c["program"] == "gcloud"]
    assert gcloud == [{"program": "gcloud", "access_token": "federated access token", "argv_credentials": [],
                       "args": ["secrets", "versions", "access", "latest", "--secret=oss-verify-github-app-key",
                                "--project=theorem-agent-infra"]}]
    api = [c for c in calls if c["program"] != "gcloud"]
    assert {c["program"] for c in api} == {"curl"}, api
    mints = [c for c in api if c["method"] == "POST" and re.fullmatch(r"app/installations/\d+/access_tokens",
                                                                        c["endpoint"])]
    assert len(mints) == 1, api
    assert mints[0]["body"] == {"repositories": ["oss-verify"], "permissions": {"metadata": "read"}}
    reads = [c for c in api if c["method"] == "GET" and c["endpoint"] == f"repos/{REPO}"]
    assert len(reads) == 1, api
    assert reads[0]["authorization"] == {"scheme": "Bearer", "credential": "installation token"}
    # The installation read is a GET of another endpoint; no call has a method but GET and the one POST.
    assert [c for c in api if c["method"] != "GET" and c is not mints[0]] == []
    assert [c["endpoint"] for c in api] == [f"repos/{REPO}/installation", mints[0]["endpoint"], f"repos/{REPO}"]
    for call in api[:2]:
        assert call["authorization"]["scheme"] == "Bearer", call
        facts = call["authorization"]["credential"]
        assert {**facts, "starts": None} == {"alg": "RS256", "iss": CLIENT_ID, "lifetime": 600, "starts": None,
                                             "signed": True}, call
        # The JWT starts a minute before it was made; the call comes a moment after.
        assert 60 <= facts["starts"] <= 90, call

    lines = out.splitlines()
    masked = [line.removeprefix("::add-mask::") for line in lines if line.startswith("::add-mask::")]
    shown = [line for line in lines if not line.startswith("::add-mask::")]
    secret_lines = [line for line in key.read_text().splitlines() if line.strip()] + [token]
    assert [line for line in secret_lines if line not in masked] == [], "a line of the key or the token is not masked"
    assert [line for line in shown if any(secret in line for secret in secret_lines)] == [], \
        "a line of the output holds a line of the key or the token"
    # The key's lines are masked before any other line, and the token before the read.
    last_key_mask = max(lines.index(f"::add-mask::{line}") for line in secret_lines[:-1])
    assert all(lines.index(line) > last_key_mask for line in shown), out
    assert shown == [f"The App's id: {APP_ID}.", f"The read of repos/{REPO} with the installation token: HTTP 200."]
    assert lines.index(f"::add-mask::{token}") < lines.index(shown[-1])


def handler_config():
    """The configuration that the lock passes to gh-aw's safe-output handlers, from the one step that sets it."""
    found = [s["env"]["GH_AW_SAFE_OUTPUTS_HANDLER_CONFIG"] for job in lock()["jobs"].values()
             for s in job.get("steps", []) if "GH_AW_SAFE_OUTPUTS_HANDLER_CONFIG" in (s.get("env") or {})]
    assert len(found) == 1, f"{len(found)} steps set GH_AW_SAFE_OUTPUTS_HANDLER_CONFIG"
    return json.loads(found[0])


def step_env_values(name):
    """The value of the env entry `name` in each step and job of the lock that sets it."""
    jobs = lock()["jobs"].values()
    places = [job.get("env") or {} for job in jobs] + [s.get("env") or {} for job in jobs for s in job.get("steps", [])]
    return [str(env[name]) for env in places if name in env]


def test_add_comment_is_staged_and_no_handler_or_job_can_open_an_issue():
    """gh-aw adds no create_issue beside add-comment, and no handler that can open an issue is configured: the
    configuration holds no create_* handler (or only ones with create_issue false), and a noop is not reported as an
    issue. The env entries that turn the issues of the other jobs off, GH_AW_REPORT_INCOMPLETE_CREATE_ISSUE,
    GH_AW_FAILURE_REPORT_AS_ISSUE and GH_AW_NOOP_REPORT_AS_ISSUE, are false wherever the lock sets them. No job holds a
    permission that writes but id-token, and nothing sets a global staged."""
    config = handler_config()
    assert "create_issue" not in config, config
    add_comment = config.get("add_comment", {})
    assert (add_comment.get("staged"), add_comment.get("target")) == (True, "*"), config
    assert {name: entry for name, entry in config.items()
            if name.startswith("create_") and entry.get("create_issue") is not False} == {}, config
    assert config.get("noop", {}).get("report-as-issue", "false") == "false", config
    for name in ("GH_AW_REPORT_INCOMPLETE_CREATE_ISSUE", "GH_AW_FAILURE_REPORT_AS_ISSUE", "GH_AW_NOOP_REPORT_AS_ISSUE"):
        assert set(step_env_values(name)) == {"false"}, name
    assert step_env_values("GH_AW_SAFE_OUTPUTS_STAGED") == []
    writes = {(name, scope) for name, job in lock()["jobs"].items()
              for scope, access in (job.get("permissions") or {}).items() if access == "write" and scope != "id-token"}
    assert writes == set()


# The jobs that gh-aw v1.4.8 generates, on which it puts the workflow's top-level environment.
GENERATED = ("pre_activation", "activation", "agent", "detection", "safe_outputs", "conclusion")


def key_read_runs(condition, result, detection_success):
    """Whether the if `condition` lets key-read run after a detection job that ended `result` with the output
    detection_success `detection_success` ("" for none)."""
    return bool(evaluate(condition, {"needs.detection.result": result,
                                     "needs.detection.outputs.detection_success": detection_success}))


def test_key_read_alone_declares_comment_and_runs_only_after_detection_passed():
    """Each job that gh-aw generates declares review-runs, a main-only environment that holds no secret, and key-read
    alone declares comment, whose federation row admits it, each with deployment: false, so that a run posts no
    deployment. key-read has timeout-minutes 10, id-token: write alone, the needs it was written with, and gh-aw's
    detection condition (addCustomJobDetectionGuard): its if holds after a detection job that succeeded and passed the
    agent's output, and after no other. activation, agent, detection and conclusion hold id-token: write too, in
    review-runs."""
    jobs = lock()["jobs"]
    assert {name: job.get("environment") for name, job in jobs.items()} == \
        {**{name: {"name": "review-runs", "deployment": False} for name in GENERATED},
         "key-read": {"name": "comment", "deployment": False}}
    job = jobs["key-read"]
    assert (job["timeout-minutes"], job["permissions"], job["needs"]) == \
        (10, {"id-token": "write"}, ["activation", "agent", "detection"])
    assert key_read_runs(job["if"], "success", "true"), job["if"]
    for result, detection_success in [("success", "false"), ("success", "")] + \
            [(result, value) for result in ("failure", "skipped", "cancelled") for value in ("true", "")]:
        assert not key_read_runs(job["if"], result, detection_success), (result, detection_success, job["if"])
    assert {name for name, job in jobs.items() if (job.get("permissions") or {}).get("id-token") == "write"} == \
        {"activation", "agent", "detection", "conclusion", "key-read"}


def frontmatter():
    """The settings that gh-aw reads from review-probe.md."""
    return yaml.safe_load(SOURCE.read_text().split("---\n", 2)[1])


def test_no_step_checks_out_a_pull_request():
    """review-probe.md sets checkout: {pull-request: false}, so gh-aw compiles no step that checks out a pull
    request's branch, as tests/test_trigger_move.py's rule (x) reads that: no step runs gh-aw's checkout_pr_branch.cjs,
    and no actions/checkout has a ref. Rule (x) counts gh-aw's container steps as no build only while that holds."""
    assert frontmatter()["checkout"] == {"pull-request": False}
    assert not test_trigger_move.PullRequestWorkflows.checks_out_a_pull_request(lock())


def prefetched_images():
    """The images that agent's step Download container images pulls, each by the reference that it names."""
    words = shlex.split(step("agent", "Download container images", lock())["run"])
    assert words[:2] == ["bash", "${RUNNER_TEMP}/gh-aw/actions/download_docker_images.sh"], words
    return words[2:]


def gateway_config():
    """The configuration that agent's step Start MCP Gateway pipes to gh-aw's start_mcp_gateway.cjs: its
    here-document, expanded by bash as the step expands it. The variables that the document writes as JSON values, the
    guard's lists and the port, get stand-ins; every other variable is empty."""
    lines = step("agent", "Start MCP Gateway", lock())["run"].splitlines()
    starts = [i for i, line in enumerate(lines) if re.fullmatch(r'cat << \w+ \| .*/start_mcp_gateway\.cjs"', line)]
    assert len(starts) == 1, f"{len(starts)} here-documents go to start_mcp_gateway.cjs"
    marker = lines[starts[0]].split()[2]
    document = lines[starts[0] + 1:lines.index(marker, starts[0] + 1)]
    expanded = subprocess.run(["bash", "-c", "\n".join([f"cat << {marker}", *document, marker, ""])],
                              env={"PATH": os.environ["PATH"], "MCP_GATEWAY_PORT": "8080",
                                   "GH_AW_GUARD_APPROVAL_LABELS": "[]", "GH_AW_GUARD_BLOCKED_USERS": "[]",
                                   "GH_AW_GUARD_TRUSTED_USERS": "[]"},
                              capture_output=True, text=True, check=True)
    return json.loads(expanded.stdout)


def test_the_gateway_starts_the_github_mcp_server_by_the_digest_that_agent_pulls():
    """agent pulls the GitHub MCP server's image by its tag and its digest, and the gateway starts the server from that
    same reference: so a start takes that digest, never what the tag names then, as Docker would pull a missing
    image by its tag alone. GITHUB_FEATURES is fields_param, which gh-aw sets by itself only for a version that it can
    read, and it reads none from a value with a digest. Each other server of the gateway starts from an image by its
    digest too."""
    pulled = [image for image in prefetched_images() if image.startswith("ghcr.io/github/github-mcp-server:")]
    assert len(pulled) == 1, prefetched_images()
    assert re.fullmatch(r"ghcr\.io/github/github-mcp-server:v2\.3\.0@sha256:[0-9a-f]{64}", pulled[0]), pulled
    servers = gateway_config()["mcpServers"]
    assert servers["github"]["container"] == pulled[0], servers["github"]
    assert servers["github"]["env"].get("GITHUB_FEATURES") == "fields_param", servers["github"]["env"]
    assert {name: server["container"] for name, server in servers.items()
            if not re.search(r"@sha256:[0-9a-f]{64}$", server["container"])} == {}


# Claude Code's tools that read or write files and run none: with the tools of the MCP servers github and safeoutputs,
# the only tools that agent's engine may use (condition 7 below).
FILE_TOOLS = {"Edit", "ExitPlanMode", "Glob", "Grep", "LS", "MultiEdit", "NotebookEdit", "NotebookRead", "Read",
              "Skill", "Task", "TodoWrite", "Write"}
# The actions that restore or save a cache (condition 4 below).
CACHE_ACTIONS = {"actions/cache", "actions/cache/restore", "actions/cache/save"}


def claude_flag(name):
    """The value of the flag `name` of the claude command in agent's step Execute Claude Code CLI, whose script
    quotes it inside the single quotes of bash -c as '\\''<value>'\\'' when it is quoted."""
    run = step("agent", "Execute Claude Code CLI", lock())["run"]
    found = re.findall(rf"\bclaude --print\b.* --{name} ('\\''([^']*)'\\''|([^\s']+))", run)
    assert len(found) == 1, f"{len(found)} claude commands with --{name}"
    return found[0][1] or found[0][2]


def test_no_job_can_put_a_pull_requests_code_or_files_into_the_actions_cache():
    """gh-aw v1.4.8 has no key for a workflow's cache-mode, so the lock sets none at its top, and each job but agent
    keeps GitHub's default access to the Actions cache. That is safe while each condition below holds, and each
    assertion names the condition that it holds by its number. Condition 1 is the compile of tests.yaml's job suite,
    condition 5 this test and test_no_script_that_the_lock_runs_uses_the_cache_or_reads_another_runs_artifacts, which
    reads the scripts for conditions 4 and 6.
    2. No job checks out or fetches code of a pull request: no actions/checkout step has a ref or a repository, no
       step runs gh-aw's Checkout PR branch (checkout_pr_branch.cjs), which checkout: {pull-request: false} keeps out,
       and no run: fetches a pull request's ref or head. agent, which runs the engine, sets cache-mode: read. Every
       other job runs only the file's own steps, and actions pinned by a full commit SHA or local ones.
    3. detection's engine gets neither ACTIONS_RUNTIME_TOKEN nor ACTIONS_RESULTS_URL: it starts from a run: step, to
       which the runner gives neither, the file names neither, nor ACTIONS_CACHE_URL, and no step of detection writes
       GITHUB_ENV.
    4. No step restores or saves an Actions dependency-cache entry through an action: no actions/cache step, and no
       setup action with its cache input on.
    6. No actions/download-artifact step reads another run: none has a run-id, a repository or a github-token.
    7. agent's engine can run no file: review-probe.md sets tools.bash: false and cli-proxy: false, the engine's
       allowed tools name no Bash tool and are Claude Code's tools that read and write files and the tools of its MCP
       servers, Bash is one of its disallowed tools, its permission mode dontAsk refuses each tool that is not allowed,
       and its MCP servers are github, read-only (GITHUB_READ_ONLY), and safeoutputs alone."""
    jobs = lock()["jobs"]
    steps = [(name, s) for name, job in jobs.items() for s in job.get("steps") or []]

    def where(name, s):
        return f"{name}: {s.get('name') or s.get('uses')}"

    assert [where(name, s) for name, s in steps if test_trigger_move.action_of(s) == "actions/checkout"
            and {"ref", "repository"} & set(s.get("with") or {})] == [], \
        "condition 2: an actions/checkout step has a ref or a repository"
    assert [where(name, s) for name, s in steps
            if s.get("name") == "Checkout PR branch" or "checkout_pr_branch.cjs" in json.dumps(s)] == [], \
        "condition 2: a step runs gh-aw's Checkout PR branch (checkout_pr_branch.cjs)"
    fetch = re.compile(r"refs/pull/|\bgh\s+pr\s+checkout\b|\bgit\b.*\bfetch\b")
    assert [where(name, s) for name, s in steps if fetch.search(str(s.get("run", "")))] == [], \
        "condition 2: a run: fetches a pull request's ref or head (refs/pull/, gh pr checkout or git fetch)"
    assert jobs["agent"].get("cache-mode") == "read", "condition 2: agent does not set cache-mode: read"
    assert [name for name, job in jobs.items() if "uses" in job] == [], \
        "condition 2: a job runs a called workflow, whose steps are not the file's own"
    assert [where(name, s) for name, s in steps if name != "agent" and "uses" in s
            and not re.fullmatch(r"\./.+|[^@\s]+@[0-9a-f]{40}", str(s["uses"]))] == [], \
        "condition 2: a job but agent uses an action that is neither local nor pinned by a full commit SHA"

    engine = step("detection", "Execute threat detection with AWF", lock())
    assert "run" in engine and "uses" not in engine, "condition 3: detection's engine does not start from a run: step"
    assert [name for name in ("ACTIONS_RUNTIME_TOKEN", "ACTIONS_RESULTS_URL", "ACTIONS_CACHE_URL")
            if name in LOCK.read_text()] == [], "condition 3: the lock names an ACTIONS_* variable of the cache"
    assert [where(name, s) for name, s in steps if name == "detection" and "GITHUB_ENV" in json.dumps(s)] == [], \
        "condition 3: a step of detection writes GITHUB_ENV"

    assert [where(name, s) for name, s in steps if test_trigger_move.action_of(s) in CACHE_ACTIONS] == [], \
        "condition 4: a job restores or saves a cache"

    def cache_on(s):
        """Whether the setup step `s` can restore or save a cache: a setup action but actions/setup-node, whose cache
        inputs this reads, can; actions/setup-node can unless package-manager-cache is false and it names no cache."""
        given = s.get("with") or {}
        return (test_trigger_move.action_of(s) != "actions/setup-node"
                or given.get("package-manager-cache") is not False or "cache" in given)

    assert [where(name, s) for name, s in steps
            if test_trigger_move.action_of(s).startswith("actions/setup-") and cache_on(s)] == [], \
        "condition 4: a setup action has its cache input on"

    assert [where(name, s) for name, s in steps if test_trigger_move.action_of(s) == "actions/download-artifact"
            and {"run-id", "repository", "github-token"} & set(s.get("with") or {})] == [], \
        "condition 6: an actions/download-artifact step has a run-id, a repository or a github-token"

    tools = frontmatter()["tools"]
    assert (tools.get("bash"), tools.get("cli-proxy")) == (False, False), \
        "condition 7: review-probe.md does not set tools.bash: false and cli-proxy: false"
    allowed = claude_flag("allowed-tools").split(",")
    assert [tool for tool in allowed if tool.split("(")[0] == "Bash"] == [], "condition 7: agent's engine may use Bash"
    assert [tool for tool in allowed if tool.split("(")[0] not in FILE_TOOLS
            and not re.fullmatch(r"mcp__github__\w+|mcp__safeoutputs", tool)] == [], \
        "condition 7: agent's engine may use a tool that can run a file (Bash, an interpreter, a build tool or git)"
    assert "Bash" in claude_flag("disallowed-tools").split(","), \
        "condition 7: Bash is not a disallowed tool of agent's engine"
    assert claude_flag("permission-mode") == "dontAsk", \
        "condition 7: agent's engine does not refuse each tool that is not allowed (permission mode dontAsk)"
    servers = gateway_config()["mcpServers"]
    assert sorted(servers) == ["github", "safeoutputs"], \
        "condition 7: the MCP servers of agent's engine are not github and safeoutputs alone"
    assert servers["github"]["env"].get("GITHUB_READ_ONLY") == "1", \
        "condition 7: the github MCP server of agent's engine is not read-only (GITHUB_READ_ONLY)"


# The tries of the fetch of gh-aw's setup/js/, the seconds that a try waits for the server to connect or to send more,
# and the seconds of the wait after a try that fails.
FETCHES, FETCH_TIMEOUT, FETCH_WAIT = 3, 60, 5


@pytest.fixture(scope="module")
def setup_js(tmp_path_factory):
    """The setup/js/ directory of gh-aw's setup action at the commit that actions-lock.json pins, which the lock runs:
    OV_GH_AW_SETUP_JS when it is set, else fetched from codeload.github.com."""
    sha = json.loads(ACTIONS_LOCK.read_text())["entries"][SETUP]["sha"]
    assert re.fullmatch(r"[0-9a-f]{40}", sha), sha
    assert f"uses: github/gh-aw-actions/setup@{sha}" in LOCK.read_text(), f"the lock runs no setup action at {sha}"
    if os.environ.get("OV_GH_AW_SETUP_JS"):
        return pathlib.Path(os.environ["OV_GH_AW_SETUP_JS"])
    url = f"https://codeload.github.com/github/gh-aw-actions/tar.gz/{sha}"
    for attempt in range(1, FETCHES + 1):
        directory = tmp_path_factory.mktemp("gh-aw-actions")
        try:
            with urllib.request.urlopen(url, timeout=FETCH_TIMEOUT) as response, \
                    tarfile.open(fileobj=response, mode="r|gz") as archive:
                for member in archive:
                    if "/setup/js/" in member.name and member.isfile():
                        archive.extract(member, directory, filter="data")
            break
        except (OSError, tarfile.TarError) as error:
            if attempt == FETCHES:
                pytest.fail(f"could not fetch gh-aw's setup/js/ from {url} in {FETCHES} tries: {error}")
            time.sleep(FETCH_WAIT)
    found = list(directory.glob("*/setup/js/add_comment.cjs"))
    assert len(found) == 1, f"{url} holds {len(found)} setup/js/add_comment.cjs"
    return found[0].parent


# A script's use of the Actions dependency cache: the package @actions/cache, its restoreCache and saveCache, or the
# cache service's endpoints and variables (condition 4).
CACHE_USE = re.compile(r"@actions/cache|\b(?:restoreCache|saveCache)\s*\(|CacheService|_apis/artifactcache"
                       r"|ACTIONS_CACHE_URL|ACTIONS_CACHE_SERVICE_V2")
# A script's read of another run's artifacts (condition 6): the REST lists of a run's or the repository's artifacts, a
# download through the REST API or gh-aw's artifact client (whose listArtifacts and downloadArtifact take the run by
# findBy), and gh run download started with exec, as ["run", "download", ...]. gh-aw also writes "gh run download"
# into text for a person to run, which runs nothing and is not matched.
ARTIFACT_READ = re.compile(r"\b(?:listWorkflowRunArtifacts|listArtifactsForRepo)\b"
                           r"|\.(?:listArtifacts|downloadArtifact)\s*\(|\bfindBy\s*:"
                           r"|[\"']run[\"']\s*,\s*[\"']download[\"']")
SCRIPT_NAME = re.compile(r"\b[\w-]+\.cjs\b")


def test_no_script_that_the_lock_runs_uses_the_cache_or_reads_another_runs_artifacts(setup_js):
    """Conditions 4 and 6 for the scripts of gh-aw's setup/js/, read at the commit that actions-lock.json pins, so that
    a move of the pin is read again. A job can run each script that one of its steps names, and each script that a
    script it can run names: a name counts as a load wherever it stands, in a require, in a table of handlers that a
    script loads by name, or in a comment, so this reads each script that a run can load, and more.
    4. No script that a job can run restores or saves an Actions dependency-cache entry.
    6. The only scripts that read another run's artifacts are activation's daily-credit accounting scripts,
       restore_aic_scan_cache.cjs and check_daily_aic_workflow_guardrail.cjs, which read prior runs of this workflow
       as data."""
    scripts = {path.name: path.read_text() for path in setup_js.glob("*.cjs")}
    names = {name: set(SCRIPT_NAME.findall(text)) & scripts.keys() for name, text in scripts.items()}
    can_run = {}
    for job, spec in lock()["jobs"].items():
        pending = set(SCRIPT_NAME.findall(json.dumps(spec.get("steps") or [])))
        assert pending <= scripts.keys(), \
            f"conditions 4 and 6: {job} runs scripts that setup/js/ does not hold: {sorted(pending - scripts.keys())}"
        can_run[job] = set()
        while pending:
            script = pending.pop()
            can_run[job].add(script)
            pending |= names[script] - can_run[job]
    assert can_run["activation"] and can_run["agent"], "conditions 4 and 6: activation or agent runs no script"
    reached = set().union(*can_run.values())
    cache_users = {script for script in reached if CACHE_USE.search(scripts[script])}
    readers = {script for script in reached if ARTIFACT_READ.search(scripts[script])}
    assert [(job, script) for job, found in can_run.items() for script in sorted(found & cache_users)] == [], \
        "condition 4: a script that a job runs restores or saves an Actions dependency-cache entry"
    assert sorted((job, script) for job, found in can_run.items() for script in found & readers) == \
        [("activation", "check_daily_aic_workflow_guardrail.cjs"), ("activation", "restore_aic_scan_cache.cjs")], \
        "condition 6: a script that reads another run's artifacts runs, other than activation's daily-credit scripts"


def test_the_staged_add_comment_posts_nothing_and_shows_its_success_in_the_summary(tmp_path, setup_js):
    """(d) gh-aw's add_comment handler, with the lock's configuration of add_comment, takes the agent's comment on item
    59: it makes no call that writes and returns a result marked staged for item 59 that holds no text of the comment;
    the summary table of writeSafeOutputSummaries shows the item as an ordinary Success, with no text of the comment;
    and the log holds the preview line for item 59. (gh-aw v1.4.8 keeps the comment's text out of the summary: the
    top of this file.)"""
    if shutil.which("node") is None:
        pytest.skip("node is not on PATH: the test runs gh-aw's add_comment handler with node")
    config = handler_config()["add_comment"]
    job_env = lock()["jobs"]["safe_outputs"]["env"]
    message = {"type": "add_comment", "item_number": 59, "body": "This pull request enrolls thornode."}
    summary, out = tmp_path / "summary", tmp_path / "out.json"
    summary.touch()
    (tmp_path / "add_comment.cjs").write_text(ADD_COMMENT)
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "RUNNER_TEMP": str(tmp_path),
           "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_REPOSITORY": REPO, "GITHUB_REPOSITORY_ID": "1",
           "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "2", "GITHUB_RUN_ATTEMPT": "1",
           "GITHUB_JOB": "safe_outputs", "GH_AW_JOB_CHECK_RUN_ID": "3",
           "GH_AW_WORKFLOW_ID": job_env["GH_AW_WORKFLOW_ID"], "GH_AW_WORKFLOW_NAME": job_env["GH_AW_WORKFLOW_NAME"]}
    run = subprocess.run(["node", str(tmp_path / "add_comment.cjs"), str(setup_js), json.dumps(config),
                          json.dumps(message), str(out)], env=env, capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    got = json.loads(out.read_text())
    assert [call for call in got["calls"] if not re.fullmatch(r"rest\.\w+\.(get|list)\w*", call)] == [], got["calls"]
    assert got["result"]["staged"] is True and got["result"]["success"] is True, got["result"]
    assert (got["result"]["previewInfo"]["itemNumber"], got["result"]["previewInfo"]["repo"]) == (59, REPO)
    assert message["body"] not in json.dumps(got["result"]), got["result"]
    assert f"🎭 Staged Mode Preview — Would add comment to issue/PR #59 in {REPO}" in got["log"], got["log"]
    text = summary.read_text()
    assert "| Success | Add Comment | 1 |" in text and "✅ Add Comment - Success (Message 1)" in text, text
    assert message["body"] not in text, text
