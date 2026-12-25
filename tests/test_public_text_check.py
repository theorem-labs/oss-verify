# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""The public leak check before review.yml posts a text (dispatch://INFRA-9191): .github/scripts/public-text-check, and
the steps of the jobs comment and triage that post, run with a stand-in gh and a stand-in checker.

The checker is Theorem's check-public-text (theorem-labs/agent-infra, leak-check/, at the tag the script pins), which
this public repository cannot hold. The stand-in keeps its contract: exit 3 refuses a text that holds a credential (here
a fake GitHub token made at run time, so no file holds one), exit 0 passes any other, and any other exit is a check that
could not finish."""
import base64
import hashlib
import io
import json
import os
import pathlib
import random
import re
import shutil
import string
import subprocess
import tarfile

import pytest

from test_outside_screen import REVIEW_JOBS, as_text, evaluate, interpolated, step
from test_review_check import HEAD, POST_STEP, REPO, RUN_URL, StandIn, passing, run_step

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "public-text-check"
TRIAGE_STEP = "Post the comment, or update the one already there"
INSTALL_STEP = "Install the public leak check"
READ_TOKEN = "ghs_leakcheckreadtokenofthisrun0000000"

# check-public-text -- FILE..., as the stand-in for Theorem's checker, which refuses a call without the `--` (a call
# of two arguments is a pre-push hook's). Each call appends to $CHECKER_LOG its GH_TOKEN, its
# PUBLIC_LEAK_CHECK_KINDS_ONLY and how many gh calls the stand-in gh had served, and appends each file to
# $CHECKER_SEEN. $CHECKER_EXIT makes it end so after echoing its input; $CHECKER_HELD_UNREAD makes it say what the
# checker says when it could not read the held list.
STAND_IN_CHECKER = r"""#!/usr/bin/env bash
[ "$1" = check-public-text ] && [ "$2" = -- ] || { echo "LEAK CHECK ERROR: not a check-public-text call"; exit 2; }
shift 2
served=0
[ ! -f "$STAND_IN/args" ] || served=$(wc -l < "$STAND_IN/args")
printf '%s|%s|%s\n' "${GH_TOKEN-}" "${PUBLIC_LEAK_CHECK_KINDS_ONLY-}" "$served" >> "$CHECKER_LOG"
for f in "$@"; do cat -- "$f" >> "$CHECKER_SEEN"; done
if [ -n "${CHECKER_EXIT:-}" ]; then echo "the input: $(cat -- "$@")"; exit "$CHECKER_EXIT"; fi
if grep -q -E 'ghp_[A-Za-z0-9]{36}' -- "$@"; then
  echo "LEAK CHECK: refusing this write (1 match)"
  echo "row 1   [<github-pat>]"
  exit 3
fi
[ -z "${CHECKER_HELD_UNREAD:-}" ] || echo "LEAK CHECK: no held fuzz target was read: the list could not be read (x)"
echo "LEAK CHECK: clean"
"""


def fake_token():
    """A token of the form of a GitHub personal access token, made here."""
    return "ghp_" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(36))


class Posting(StandIn):
    """test_review_check's stand-in gh, with the stand-in checker installed where the install step puts the checker."""

    def __init__(self, root):
        super().__init__(root)
        self.checker = root / "temp" / "leak-check"
        self.checker.mkdir()
        (self.checker / "public-leak-check.sh").write_text(STAND_IN_CHECKER)
        self.log = root / "checker-log"
        self.seen = root / "checker-seen"
        self.summary = root / "summary"
        self.summary.write_text("")
        self.extra = {}

    def env(self, **given):
        return {**super().env(**given), "GITHUB_STEP_SUMMARY": str(self.summary), "CHECKER_LOG": str(self.log),
                "CHECKER_SEEN": str(self.seen), **self.extra}

    def writes(self):
        return [(method, endpoint, body) for method, endpoint, body in self.requests() if method != "GET"]

    def checks(self):
        """Each call of the checker: (its GH_TOKEN, its PUBLIC_LEAK_CHECK_KINDS_ONLY, the gh calls served before it)."""
        if not self.log.exists():
            return []
        return [tuple(line.split("|")) for line in self.log.read_text().splitlines()]


@pytest.fixture
def gh(tmp_path):
    return Posting(tmp_path)


def write_record(gh, **texts):
    """The review's record as the comment job's step "Read the review" leaves it: its comment, verdicts, reasons and
    change, each the text the step "Post the comment and record the verdict" gives its scripts."""
    record = {"comment": "One change is needed.\n", "verdicts": "", "reasons": "{}", "change": passing(), **texts}
    (gh.root / "temp" / "review.json").write_text(json.dumps(record))


def post_review(gh, kind="change", name="", read=False, **env):
    """The comment job's step POST_STEP for pull request 8 at HEAD, a writer's, whose review passed. REVIEW, VERDICTS,
    REASONS and CHANGE in `env` go into the review's record, as the step reads them; with `read`, the record that the
    step "Read the review" left stays as it is."""
    gh.serve(f"repos/{REPO}/pulls/8", {"number": 8, "user": {"login": "sjawhar-agent[bot]", "type": "Bot"},
                                        "head": {"sha": HEAD}})
    gh.serve(f"repos/{REPO}/issues/8/comments", [])
    gh.serve(f"repos/{REPO}/check-runs", {"id": 1})
    gh.serve(f"repos/{REPO}/issues/comments/1", {"html_url": f"https://github.com/{REPO}/pull/8#issuecomment-1"})
    pairs = (("comment", "REVIEW"), ("verdicts", "VERDICTS"), ("reasons", "REASONS"), ("change", "CHANGE"))
    texts = {key: env.pop(variable) for key, variable in pairs if variable in env}
    if not read:
        write_record(gh, **texts)
    given = {"PR": "8", "HEAD_SHA": HEAD, "RUN_URL": RUN_URL, "OUTSIDE": "0" if kind == "enrollment" else "",
             "NAME": name, "CHECKS": "", "SCREENED": "", "TRUST": "writer", "FREE": "", "GATHER_RESULT": "success",
             "SCREEN_RESULT": "skipped", "SCREEN_VERDICT": "", "REVIEW_RESULT": "success", "HELD": "false",
             "HOLD_RESULT": "skipped", "CRITICALITY_SCORE": "", "OSS_FUZZ": "", "SIZES": "",
             "LEAK_CHECK_TOKEN": READ_TOKEN, **env}
    needs = {"needs.route.outputs.kind": kind, "needs.route.outputs.trust": "writer",
             "needs.route.outputs.held": "false", "needs.gather.outputs.name": name,
             "needs.review.result": "success", "needs.screen.result": "skipped", "needs.screen.outputs.verdict": ""}
    return run_step(gh, POST_STEP, needs, **given)


def carrying(gh, text):
    """Each write that sent `text`."""
    return [(method, endpoint) for method, endpoint, body in gh.writes() if text in json.dumps(body)]


def test_a_credential_in_the_review_comment_posts_nothing(gh):
    token = fake_token()
    code, out = post_review(gh, REVIEW=f"Set the token {token} in the workflow.\n")
    assert carrying(gh, token) == [], out
    assert (code, gh.writes()) == (3, []), out
    assert "::error::The public leak check found a credential, a customer's name or private code in the review's " \
           "comment and check runs, so it was not posted." in out
    assert token not in out
    assert "The public leak check refused the review's comment and check runs" in gh.summary.read_text()


def test_a_credential_in_a_choice_of_the_change_review_posts_nothing(gh):
    # A choice's basis reaches the check run review's summary, neutralized (test_review_check).
    token = fake_token()
    choice = {"check": "5", "choice": "The job reads one more secret.", "reserved": False, "basis": f"It is {token}."}
    code, out = post_review(gh, CHANGE=passing(choice))
    assert carrying(gh, token) == [], out
    assert (code, gh.writes()) == (3, []), out


def test_a_credential_in_the_reasons_of_an_enrollment_records_nothing(gh):
    # The summary of the check run Enrollment review gives the reason of each check that does not pass.
    token = fake_token()
    ids = list(json.loads(subprocess.run([str(ROOT / ".github" / "scripts" / "review-verdict"), "--ids"],
                                         capture_output=True, text=True, check=True).stdout))
    verdicts = json.dumps({**{check: "pass" for check in ids}, ids[0]: "fail"})
    reasons = json.dumps({ids[0]: f"The build script holds {token}."})
    code, out = post_review(gh, kind="enrollment", name="libreac", VERDICTS=verdicts, REASONS=reasons)
    assert carrying(gh, token) == [], out
    assert (code, gh.writes()) == (3, []), out


def test_a_clean_review_is_checked_whole_and_then_posted(gh):
    code, out = post_review(gh, REVIEW="Theorem Labs reviewed this change for theorem-labs/oss-verify.\n")
    assert code == 0, out
    # One check, before any write, with the read token for the held list and the checker's public mode.
    [(token, kinds, served)] = gh.checks()
    assert (token, kinds) == (READ_TOKEN, "1")
    assert all(method == "GET" for method, _, _ in gh.requests()[:int(served)])
    # It read each text that went out: the comment as posted, and every string of the check run but the links that
    # this step adds after the comment is posted.
    seen = gh.seen.read_text()
    [comment] = [body["body"] for method, endpoint, body in gh.writes() if endpoint.endswith("/comments")]
    assert comment in seen and "Theorem Labs reviewed this change" in comment
    [posted] = gh.posted_checks()
    summary = posted["output"]["summary"].rpartition("\n\n")[0]
    for text in (posted["output"]["title"], summary, posted["output"]["text"]):
        assert text in seen
    assert "The public leak check passed the review's comment and check runs." in out


@pytest.mark.parametrize("behaviour, why", [
    ({"CHECKER_EXIT": "2"}, "the check ended with exit 2"),
    ({"CHECKER_EXIT": "124"}, "the check did not end in 90 seconds"),
    ({"CHECKER_HELD_UNREAD": "1"}, "no held fuzz target was read"),
])
def test_a_check_that_cannot_finish_posts_with_the_warning(gh, behaviour, why):
    gh.extra = behaviour
    code, out = post_review(gh, REVIEW="One change is needed.\n")
    assert code == 0, out
    assert [endpoint for _, endpoint, _ in gh.writes()] == [f"repos/{REPO}/issues/8/comments",
                                                            f"repos/{REPO}/check-runs"]
    line = f"LEAK CHECK DID NOT FINISH: {why}. This gh call went out unchecked."
    assert f"::warning::{line}" in out
    assert gh.summary.read_text() == f"{line} (the review's comment and check runs)\n"
    # A check that did not finish may have echoed its input; none of its words reach the log.
    assert "the input:" not in out


def test_an_install_that_failed_posts_with_its_reason(gh):
    shutil.rmtree(gh.checker)
    gh.checker.mkdir()
    (gh.checker / "why").write_text("the read token github-read-ossv-leak-check could not be read\n")
    code, out = post_review(gh)
    assert code == 0, out
    assert len(gh.writes()) == 2 and gh.checks() == []
    assert ("::warning::LEAK CHECK DID NOT FINISH: the read token github-read-ossv-leak-check could not be read. This "
            "gh call went out unchecked.") in out


def triage(gh, comment):
    """The triage job's step TRIAGE_STEP for pull request 8, which carries no triage comment yet."""
    gh.serve(f"repos/{REPO}/issues/8/comments", [])
    given = {"PR": "8", "COMMENT": comment, "LEAK_CHECK_TOKEN": READ_TOKEN}
    run = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", step("triage", TRIAGE_STEP)["run"]], cwd=ROOT,
                         capture_output=True, text=True, timeout=120, env=gh.env(**given))
    return run.returncode, run.stdout + run.stderr


def test_a_credential_in_the_triage_comment_posts_nothing(gh):
    token = fake_token()
    code, out = triage(gh, f"<!-- oss-verify-triage -->\n### Triage\n\n{token}\n")
    assert carrying(gh, token) == [], out
    assert (code, gh.writes()) == (3, []), out


def test_a_clean_triage_comment_is_checked_as_posted(gh):
    comment = "<!-- oss-verify-triage -->\n### Triage\n\nTheorem Labs, theorem-labs/oss-verify-proofs.\n"
    code, out = triage(gh, comment)
    assert code == 0, out
    [(method, endpoint, body)] = gh.writes()
    assert (method, endpoint, body["body"]) == ("POST", f"repos/{REPO}/issues/8/comments", comment)
    assert gh.seen.read_text() == comment
    [(token, kinds, served)] = gh.checks()
    assert (token, kinds, served) == (READ_TOKEN, "1", "0")


def test_each_job_installs_the_check_before_it_posts_and_gives_its_token():
    for job, posting in (("comment", POST_STEP), ("triage", TRIAGE_STEP)):
        steps = REVIEW_JOBS[job]["steps"]
        names = [s.get("name") for s in steps]
        install = step(job, INSTALL_STEP)
        assert (install["id"], install["run"]) == ("leak-check", ".github/scripts/public-text-check install"), job
        assert install["env"] == {"GCP_ACCESS_TOKEN": "${{ steps.gcp.outputs.access_token }}"}, job
        assert names.index("Sign in to Google Cloud") < names.index(INSTALL_STEP) < names.index(posting), job
        assert step(job, posting)["env"]["LEAK_CHECK_TOKEN"] == "${{ steps.leak-check.outputs.token }}", job
    # The comment job installs it on the paths of the step that posts the review, and on no other.
    assert step("comment", INSTALL_STEP)["if"] == step("comment", POST_STEP)["if"]
    # The triage step's env is what triage() gives it, with the App's token and the repository.
    assert set(step("triage", TRIAGE_STEP)["env"]) == {"GH_TOKEN", "REPO", "PR", "COMMENT", "LEAK_CHECK_TOKEN"}


# The script alone.
def script(tmp_path, *args, **env):
    run = subprocess.run([str(SCRIPT), *args], capture_output=True, text=True, timeout=120, cwd=tmp_path,
                         env={**os.environ, "RUNNER_TEMP": str(tmp_path / "temp"),
                              "GITHUB_OUTPUT": str(tmp_path / "output"),
                              "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
                              **env})
    return run.returncode, run.stdout + run.stderr


def test_the_pins_name_one_signed_tag_and_four_files():
    text = SCRIPT.read_text()
    assert re.search(r"(?m)^TAG=leak-check-v[1-9][0-9]*$", text)
    assert re.search(r"(?m)^COMMIT=[0-9a-f]{40}$", text)
    rows = re.findall(r'(?m)^  "([0-9a-f]{64}) ([^"]+)"$', text)
    assert sorted(name for _, name in rows) == ["gitleaks.toml", "must-pass-lines.txt", "public-leak-check.sh",
                                                "public_leak_check.py"]


# The line Theorem's check-public-text prints, from leak-check-v81 on, when it read no held fuzz target list and holds
# no cached copy (public_leak_check.py, mode_text): the stand-in checker prints the same line. leak-check-v79 printed
# nothing then, and passed a held name in silence.
HELD_UNREAD = "LEAK CHECK: no held fuzz target was read: the list could not be read ("


def test_the_pin_is_a_tag_that_says_when_it_read_no_held_list():
    text = SCRIPT.read_text()
    assert int(re.search(r"(?m)^TAG=leak-check-v([0-9]+)$", text)[1]) >= 81
    # The script turns that line into the warning (it greps for its words), and the stand-in prints it.
    [words] = re.findall(r"grep -q '([^']+)'", text)
    assert words in HELD_UNREAD and HELD_UNREAD in STAND_IN_CHECKER


# curl, as the install reaches it: Secret Manager's answer for the read token, and each file of agent-infra's contents
# from $STAND_IN_FILES/<name>. Each call's arguments go to $CALLS.
STAND_IN_CURL = r"""#!/usr/bin/env bash
printf '%s\0' "$@" >> "$CALLS"; printf '\n' >> "$CALLS"
out= url=
while [ $# -gt 0 ]; do
  case $1 in -o) out=$2; shift 2 ;; -H|--max-time) shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac
done
case $url in
  https://secretmanager.googleapis.com/*) [ -f "$STAND_IN_FILES/secret" ] || exit 22; cat "$STAND_IN_FILES/secret" ;;
  https://api.github.com/repos/theorem-labs/agent-infra/contents/leak-check/*)
    name=${url##*/leak-check/}; name=${name%%\?*}
    [ -f "$STAND_IN_FILES/$name" ] || exit 22
    cp "$STAND_IN_FILES/$name" "$out" ;;
  *) exit 7 ;;
esac
"""


def install_env(tmp_path, token=READ_TOKEN):
    files = tmp_path / "files"
    files.mkdir()
    bin = tmp_path / "bin"
    bin.mkdir()
    (bin / "curl").write_text(STAND_IN_CURL)
    (bin / "curl").chmod(0o755)
    if token is not None:
        data = base64.b64encode(token.encode() + b"\n").decode()
        (files / "secret").write_text(json.dumps({"payload": {"data": data}}))
    for name in ("public-leak-check.sh", "public_leak_check.py", "gitleaks.toml", "must-pass-lines.txt"):
        (files / name).write_text(f"stand-in {name}\n")
    return files, {"PATH": f"{bin}:{os.environ['PATH']}", "STAND_IN_FILES": str(files),
                   "CALLS": str(tmp_path / "calls"), "GCP_ACCESS_TOKEN": "gcp-access-token-of-this-run"}


def pinned_to(tmp_path, files):
    """A copy of the script whose pins are the stand-in files' sha256: the real files are agent-infra's."""
    text = SCRIPT.read_text()
    for name in ("public-leak-check.sh", "public_leak_check.py", "gitleaks.toml", "must-pass-lines.txt"):
        digest = hashlib.sha256((files / name).read_bytes()).hexdigest()
        text, count = re.subn(rf'(?m)^  "[0-9a-f]{{64}} {re.escape(name)}"$', f'  "{digest} {name}"', text)
        assert count == 1, name
    copy = tmp_path / "public-text-check"
    copy.write_text(text)
    copy.chmod(0o755)
    return copy


def test_the_install_keeps_files_that_match_their_pins_and_gives_the_masked_token(tmp_path):
    files, env = install_env(tmp_path)
    copy = pinned_to(tmp_path, files)
    run = subprocess.run([str(copy), "install"], capture_output=True, text=True, timeout=60, cwd=tmp_path,
                         env={**os.environ, "RUNNER_TEMP": str(tmp_path / "temp"),
                              "GITHUB_OUTPUT": str(tmp_path / "output"), **env})
    assert run.returncode == 0, run.stderr
    assert run.stdout.splitlines()[0] == f"::add-mask::{READ_TOKEN}"
    assert re.fullmatch(rf"token<<(token-[0-9a-f]{{32}})\n{READ_TOKEN}\n\1\n", (tmp_path / "output").read_text())
    for name in ("public-leak-check.sh", "public_leak_check.py", "gitleaks.toml", "must-pass-lines.txt"):
        assert (tmp_path / "temp" / "leak-check" / name).read_bytes() == (files / name).read_bytes()
    assert not (tmp_path / "temp" / "leak-check" / "why").exists()
    # Each file comes from agent-infra at the pinned commit.
    commit = re.search(r"(?m)^COMMIT=([0-9a-f]{40})$", SCRIPT.read_text())[1]
    fetched = [line.split("\0")[-2] for line in (tmp_path / "calls").read_text().splitlines()[1:]]
    assert all(url.endswith(f"?ref={commit}") for url in fetched) and len(fetched) == 4


@pytest.mark.parametrize("case, why", [
    ("a file not as pinned", "public-leak-check.sh of leak-check-v"),
    ("no read token", "the read token github-read-ossv-leak-check could not be read"),
    ("no Google token", "this job got no Google access token"),
])
def test_an_install_that_cannot_finish_says_why_and_never_fails(tmp_path, case, why):
    files, env = install_env(tmp_path, token=None if case == "no read token" else READ_TOKEN)
    if case == "no Google token":
        env["GCP_ACCESS_TOKEN"] = ""
    code, out = script(tmp_path, "install", **env)
    assert code == 0, out
    assert why in (tmp_path / "temp" / "leak-check" / "why").read_text()
    assert not (tmp_path / "output").exists() or "token<<" not in (tmp_path / "output").read_text()
    # The check of each post then says it, and passes.
    (tmp_path / "text").write_text("x\n")
    code, out = script(tmp_path, "check", "the text", str(tmp_path / "text"))
    assert (code, why in out, "went out unchecked" in out) == (0, True, True), out


def test_the_install_keeps_every_token_out_of_arguments(tmp_path):
    if not shutil.which("strace"):
        pytest.skip("strace is not installed (the tests workflow installs it)")
    files, env = install_env(tmp_path)
    copy = pinned_to(tmp_path, files)
    trace = tmp_path / "trace"
    run = subprocess.run(["strace", "-f", "-qq", "-s", "65536", "-e", "trace=execve", "-o", str(trace), str(copy),
                          "install"], capture_output=True, text=True, timeout=60, cwd=tmp_path,
                         env={**os.environ, "RUNNER_TEMP": str(tmp_path / "temp"),
                              "GITHUB_OUTPUT": str(tmp_path / "output"), **env})
    assert run.returncode == 0, run.stderr
    text = trace.read_text()
    assert '"curl"' in text or "/curl" in text
    for secret in (env["GCP_ACCESS_TOKEN"], READ_TOKEN):
        assert secret not in text
    assert (tmp_path / "temp" / "leak-check" / "public_leak_check.py").exists()


# The review's text reaches the comment job through the private bucket, never through what the public log shows:
# GitHub's runner prints a step's env, its with: and its script before the step runs, whatever the leak check then
# decides.
# A step's env or script that interpolates one of these outputs whole; a comparison such as collect's
# `needs.review.outputs.comment != ''` gives only true or false.
REVIEW_TEXT = re.compile(r"\$\{\{\s*needs\.review\.outputs\.(?:comment|verdicts|reasons|change)\s*\}\}")
RESULT_STEP = "Keep the draft, and the held finding apart from it"
STORE_STEP = "Store the review for the comment job"
READ_STEP = "Read the review"


def test_no_step_takes_the_reviews_text_into_what_the_log_shows():
    found = [f"{name}: {s.get('name') or s.get('uses')}" for name, job in REVIEW_JOBS.items()
             for s in job.get("steps") or []
             if REVIEW_TEXT.search(json.dumps([job.get("env"), s.get("env"), s.get("with"), s.get("run")]))]
    assert found == []


def keep_result(root, output, kind="change"):
    """The review job's result step on a review of `kind` whose structured output is `output`: what it wrote to
    GITHUB_OUTPUT, and its record of the review."""
    result = step("review", RESULT_STEP)
    for name in ("temp", "home"):
        (root / name).mkdir(parents=True, exist_ok=True)
    execution = root / "execution.json"
    execution.write_text(json.dumps([{"type": "result", "subtype": "success", "structured_output": output}]))
    ctx = {"steps.review.outputs.execution_file": str(execution), "steps.review.outputs.session_id": "s"}
    written = root / "output"
    written.write_text("")
    run = subprocess.run(["bash", "-e", "-c", result["run"]], cwd=root, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "HOME": str(root / "home"), "RUNNER_TEMP": str(root / "temp"),
                              "GITHUB_OUTPUT": str(written), "RESULT": as_text(evaluate(result["env"]["RESULT"], ctx)),
                              "SESSION": as_text(evaluate(result["env"]["SESSION"], ctx)), "HEAD_SHA": HEAD,
                              "KIND": kind, "ISSUE": "", "GITHUB_STEP_SUMMARY": os.devnull})
    assert run.returncode == 0, run.stdout + run.stderr
    return written.read_text(), root / "temp" / "review-record.json"


MARKER = "This sentence is the review's own text."


@pytest.mark.parametrize("kind", ["change", "enrollment"])
def test_the_review_jobs_outputs_hold_no_text_of_the_review(tmp_path, kind):
    choice = {"check": "5", "choice": MARKER, "reserved": False, "basis": MARKER}
    output = {"comment": f"{MARKER}\n", "verdicts": {"A1": "fail"}, "reasons": {"A1": MARKER},
              "change": {"verdicts": {str(n): "pass" for n in range(1, 6)}, "choices": [choice]}}
    if kind == "change":
        output = {"comment": f"{MARKER}\n", "verdicts": {str(n): "pass" for n in range(1, 6)}, "choices": [choice]}
    written, record = keep_result(tmp_path, output, kind)
    assert MARKER not in written
    assert re.search(r"(?m)^comment=yes$", written) and re.search(r"(?m)^record=yes$", written), written
    kept = json.loads(record.read_text())
    assert sorted(kept) == ["change", "comment", "reasons", "verdicts"]
    assert kept["comment"] == f"{MARKER}\n" and MARKER in kept["change"]
    assert (MARKER in kept["reasons"]) == (kind == "enrollment")


# curl as the store and the read reach the bucket: an upload keeps its body, and a read of the object gives it back.
STAND_IN_BUCKET = r"""#!/usr/bin/env bash
out= data= url=
while [ $# -gt 0 ]; do
  case $1 in -o) out=$2; shift 2 ;; --data-binary) data=${2#@}; shift 2 ;; -H|--max-time|-X) shift 2 ;;
    -*) shift ;; *) url=$1; shift ;; esac
done
printf '%s\n' "$url" >> "$BUCKET/urls"
case $url in
  https://storage.googleapis.com/upload/storage/v1/b/theorem-agent-infra-oss-verify-held-findings/o\?*)
    cp "$data" "$BUCKET/object"; echo '{"generation":"1761500000000000"}' ;;
  https://storage.googleapis.com/storage/v1/b/theorem-agent-infra-oss-verify-held-findings/o/*\?alt=media)
    [ -f "$BUCKET/object" ] || exit 22
    if [ -n "$out" ]; then cp "$BUCKET/object" "$out"; else cat "$BUCKET/object"; fi ;;
  *) exit 7 ;;
esac
"""


def test_the_review_goes_to_the_comment_job_through_the_private_bucket(gh, tmp_path):
    bucket = tmp_path / "bucket"
    (bucket / "bin").mkdir(parents=True)
    (bucket / "bin" / "curl").write_text(STAND_IN_BUCKET)
    (bucket / "bin" / "curl").chmod(0o755)
    path = f"{bucket / 'bin'}{os.pathsep}{os.environ['PATH']}"
    output = {"comment": f"{MARKER}\n", "verdicts": {str(n): "pass" for n in range(1, 6)}, "choices": []}
    _, record = keep_result(tmp_path / "review-job", output)
    # The review job stores its record, and outputs only the object's name.
    store = step("review", STORE_STEP)
    assert set(store["env"]) == {"GCP_ACCESS_TOKEN", "RUN_ID", "RUN_URL"}
    stored = tmp_path / "stored"
    run = subprocess.run(["bash", "-e", "-c", store["run"]], cwd=ROOT, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "PATH": path, "BUCKET": str(bucket), "GCP_ACCESS_TOKEN": "gcp",
                              "RUN_ID": "77", "RUN_URL": RUN_URL, "PR": "8", "HEAD_SHA": HEAD, "NAME": "",
                              "RUNNER_TEMP": str(tmp_path / "review-job" / "temp"), "GITHUB_OUTPUT": str(stored)})
    assert run.returncode == 0, run.stdout + run.stderr
    [name] = re.findall(r"(?m)^object=(review/77/[0-9a-f]{32})$", stored.read_text())
    assert MARKER not in stored.read_text() + run.stdout + run.stderr
    # The comment job reads it into its runner's temporary directory.
    read = step("comment", READ_STEP)
    assert read["env"] == {"GCP_ACCESS_TOKEN": "${{ steps.gcp.outputs.access_token }}",
                           "OBJECT": "${{ needs.review.outputs.record }}"}
    run = subprocess.run(["bash", "-e", "-c", read["run"]], cwd=ROOT, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "PATH": path, "BUCKET": str(bucket), "GCP_ACCESS_TOKEN": "gcp",
                              "OBJECT": name, "RUNNER_TEMP": str(gh.root / "temp")})
    assert run.returncode == 0, run.stdout + run.stderr
    assert MARKER not in run.stdout + run.stderr
    assert json.loads((gh.root / "temp" / "review.json").read_text()) == json.loads(record.read_text())
    # The step that posts takes the comment from it.
    code, out = post_review(gh, read=True)
    assert code == 0, out
    [comment] = [body["body"] for method, endpoint, body in gh.writes() if endpoint.endswith("/comments")]
    assert MARKER in comment


def test_the_read_takes_only_a_review_object_of_this_bucket(gh, tmp_path):
    read = step("comment", READ_STEP)
    for name in ("held/77/" + "a" * 32, "review/77/../held/x", "review/77/" + "a" * 32 + "\nx"):
        run = subprocess.run(["bash", "-e", "-c", read["run"]], cwd=ROOT, capture_output=True, text=True, timeout=60,
                             env={**os.environ, "GCP_ACCESS_TOKEN": "gcp", "OBJECT": name,
                                  "RUNNER_TEMP": str(gh.root / "temp")})
        assert run.returncode != 0 and not (gh.root / "temp" / "review.json").exists(), name


# The review's session (Claude Code's transcript) holds the review's text too. It goes from the review job to the
# private bucket, and reaches the public artifact that the session job saves in the cache only from the comment job,
# once the public leak check finished and passed every file of it.
SESSION_STORE = "Store the review's session for the comment job"
SESSION_CHECK = "Read the review's session and check it"
SESSION_KEEP = "Keep the review's session for the next push's review"


def test_the_session_reaches_a_public_artifact_only_after_the_check_passed_it():
    uploads = [(name, s.get("name")) for name, job in REVIEW_JOBS.items() for s in job.get("steps") or []
               if str(s.get("uses", "")).startswith("actions/upload-artifact@")
               and ".claude" in str((s.get("with") or {}).get("path", "")) + str(s.get("name"))
               or s.get("name") == SESSION_KEEP]
    assert uploads == [("comment", SESSION_KEEP)]
    assert step("comment", SESSION_KEEP)["if"] == "steps.session-check.outcome == 'success'"
    check = step("comment", SESSION_CHECK)
    assert check.get("continue-on-error") is True and check["env"].get("MUST_FINISH") == "1"
    assert REVIEW_JOBS["session"]["steps"][0]["with"]["artifact-ids"] == "${{ needs.comment.outputs.session }}"


def bucket_bin(tmp_path):
    bucket = tmp_path / "bucket"
    (bucket / "bin").mkdir(parents=True)
    (bucket / "bin" / "curl").write_text(STAND_IN_BUCKET)
    (bucket / "bin" / "curl").chmod(0o755)
    return bucket


def test_the_review_job_stores_its_session_in_the_private_bucket(tmp_path):
    bucket = bucket_bin(tmp_path)
    claude = tmp_path / "home" / ".claude"
    (claude / "projects" / "p").mkdir(parents=True)
    (claude / "projects" / "p" / "s.jsonl").write_text(json.dumps({"text": MARKER}) + "\n")
    (claude / "ossv-last-review").write_text(f"session=s head={HEAD}\n")
    (tmp_path / "temp").mkdir()
    store = step("review", SESSION_STORE)
    assert set(store["env"]) == {"GCP_ACCESS_TOKEN", "RUN_ID"}
    written = tmp_path / "output"
    run = subprocess.run(["bash", "-e", "-c", store["run"]], cwd=ROOT, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "PATH": f"{bucket / 'bin'}{os.pathsep}{os.environ['PATH']}",
                              "BUCKET": str(bucket), "HOME": str(tmp_path / "home"), "GCP_ACCESS_TOKEN": "gcp",
                              "RUN_ID": "77", "RUNNER_TEMP": str(tmp_path / "temp"), "GITHUB_OUTPUT": str(written)})
    assert run.returncode == 0, run.stdout + run.stderr
    assert re.fullmatch(r"object=session/77/[0-9a-f]{32}\n", written.read_text()), written.read_text()
    assert MARKER not in written.read_text() + run.stdout + run.stderr
    with tarfile.open(bucket / "object") as kept:
        assert sorted(m.name for m in kept.getmembers() if m.isfile()) == ["ossv-last-review", "projects/p/s.jsonl"]


@pytest.mark.parametrize("case", ["clean", "a credential", "a check that cannot finish", "no held list read",
                                  "not a session"])
def test_the_comment_job_keeps_the_session_only_when_the_check_passed_every_file(gh, tmp_path, case):
    bucket = bucket_bin(tmp_path)
    text = json.dumps({"text": MARKER + (f" {fake_token()}" if case == "a credential" else "")}) + "\n"
    with tarfile.open(bucket / "object", "w:gz") as session:
        for name, data in (("projects/p/s.jsonl", text), ("ossv-last-review", f"session=s head={HEAD}\n")):
            info = tarfile.TarInfo(name)
            info.size = len(data.encode())
            session.addfile(info, io.BytesIO(data.encode()))
    if case == "a check that cannot finish":
        gh.extra = {"CHECKER_EXIT": "2"}
    if case == "no held list read":
        gh.extra = {"CHECKER_HELD_UNREAD": "1"}
    check = step("comment", SESSION_CHECK)
    obj = "held/77/" + "a" * 32 if case == "not a session" else "session/77/" + "a" * 32
    env = gh.env(GCP_ACCESS_TOKEN="gcp", OBJECT=obj, LEAK_CHECK_TOKEN=READ_TOKEN,
                 MUST_FINISH=check["env"]["MUST_FINISH"], BUCKET=str(bucket))
    env["PATH"] = f"{bucket / 'bin'}{os.pathsep}{env['PATH']}"
    run = subprocess.run(["bash", "-e", "-c", check["run"]], cwd=ROOT, capture_output=True, text=True, timeout=120,
                         env=env)
    passed = run.returncode == 0
    assert passed == (case == "clean"), run.stdout + run.stderr
    keep = step("comment", SESSION_KEEP)
    assert bool(evaluate(keep["if"], {"steps.session-check.outcome": "success" if passed else "failure"})) == passed
    if case != "not a session":
        assert gh.checks(), "the check did not run over the session"
        assert MARKER in gh.seen.read_text()
    assert MARKER not in run.stdout + run.stderr


def test_must_finish_makes_a_check_that_could_not_finish_fail(tmp_path):
    (tmp_path / "text").write_text("x\n")
    code, out = script(tmp_path, "check", "the session", str(tmp_path / "text"), MUST_FINISH="1")
    assert code == 2 and "::warning::LEAK CHECK DID NOT FINISH: the check is not installed in this job." in out, out


# With step debug logging on (a re-run with debug logging, or ACTIONS_STEP_DEBUG), GitHub's runner prints every step
# output in the public log, the review action's structured output too, which holds the review's text before the public
# leak check reads it. So the review job's first step stops the job then, before any model runs.
DEBUG_STEP = "No review with debug logging"


def test_the_review_job_runs_no_model_with_debug_logging():
    first = REVIEW_JOBS["review"]["steps"][0]
    assert (first.get("name"), first.get("if")) == (DEBUG_STEP, "runner.debug == '1'")
    run = subprocess.run(["bash", "-e", "-c", first["run"]], capture_output=True, text=True, timeout=60,
                         env={**os.environ, "GITHUB_STEP_SUMMARY": os.devnull})
    assert run.returncode != 0 and run.stdout.startswith("::error::"), run.stdout + run.stderr
    # With debug logging off, it does not run, and the job goes on.
    assert not evaluate(first["if"], {"runner.debug": ""})
    assert evaluate(first["if"], {"runner.debug": "1"})


# The cache of main holds sessions that the workflow before the public leak check saved unchecked, under the keys
# enroll-review/<pull request>/<project>/<run>-<attempt> and review-<pull request>-<run>-<attempt>. The gather job
# puts what it restores in the artifact review-data, which anyone signed in can download, before any check: so it
# restores only what the session job saved after the check passed the session, under a prefix of its own.
LEGACY = {"enrollment": "enroll-review/7/libreac/100-1", "change": "review-7-100-1"}


def restored_entry(kind, entries):
    """The entry the gather job restores for pull request 7 (an enrollment of libreac, or a change) in run 400, as
    actions/cache matches: its key exactly, else the newest entry whose key starts with its restore-keys."""
    gather = REVIEW_JOBS["gather"]
    name = ("Restore the last review's session and the head it reviewed" if kind == "enrollment"
            else "Restore the last change review's session")
    restore = step("gather", name)
    ctx = {"needs.route.outputs.pr": "7", "steps.project.outputs.name": "libreac", "github.run_id": "400",
           "github.run_attempt": "1"}
    ctx["env.CHANGE_KEY"] = interpolated(gather["env"]["CHANGE_KEY"], ctx)
    if "SESSION_KEY" in (restore.get("env") or {}):
        ctx["env.SESSION_KEY"] = interpolated(restore["env"]["SESSION_KEY"], ctx)
    key, prefix = (interpolated(restore["with"][k], ctx) for k in ("key", "restore-keys"))
    if key in entries:
        return key
    matches = [entry for entry in entries if entry.startswith(prefix)]
    return max(matches, key=entries.index) if matches else None


@pytest.mark.parametrize("kind", ["enrollment", "change"])
def test_the_gather_job_restores_only_a_session_saved_after_the_check(kind):
    session = REVIEW_JOBS["session"]
    saved = evaluate(session["env"]["SESSION_KEY"], {"needs.review.outputs.kind": kind, "needs.route.outputs.pr": "7",
                                                     "needs.gather.outputs.name": "libreac"}) + "300-1"
    assert restored_entry(kind, [LEGACY[kind], saved]) == saved
    assert restored_entry(kind, [saved, LEGACY[kind]]) == saved
    assert restored_entry(kind, [LEGACY[kind]]) is None
    # Another pull request's checked session is not this one's (pull request 70 against 7).
    other = saved.replace("/7/", "/70/").replace("-7-", "-70-")
    assert other != saved and restored_entry(kind, [other]) is None
