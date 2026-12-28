# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
# Modified 2026 by Theorem Labs, PBC: the steps of an OSS Verify build (resolve the ref, build the builder and the
# project image, compile each build with no network, list the image's git checkouts) in place of the scanner's. The
# virtual machine backend is not ported.
"""The build steps of oss-verify check: resolve the commit, build the images, compile each build with no network.

oss-verify check imports this module; it is not run on its own.
"""
import codecs
import concurrent.futures
import contextlib
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
BUILDER_DIR = ROOT / "infra" / "base-builder"
# Python's bytecode caches. An import writes one beside a module of a build context, so the hashes of a context leave
# out each entry of this name (tree_hash), and docker build gets a copy without them (sent_context): a cache in the
# image would be code that no hash holds.
BYTECODE_CACHE = "__pycache__"
CACHE = pathlib.Path(os.environ.get("XDG_CACHE_HOME") or "~/.cache").expanduser() / "oss-verify-check"
FULL_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
TOOLCHAINS = ROOT / "infra" / "toolchains.tsv"
# How a toolchain's UBSan builds choose their checks: the release's fixed flags, or the project's ubsan_checks.
UBSAN_MODES = ("fixed", "checks")
# In the work directory of an `oss-verify check` run: the tags of its project images and of their builders
# (`<project tag>-builder`), one a line (record_image).
IMAGES = "images"
# The label on every container that an `oss-verify check` run starts: its work directory (work_label).
WORK_LABEL = "oss-verify-check.work"
# The label on every container this process starts, whatever its work directory (work_label): stop_containers() stops
# this process's containers, and not those of another run, even one in the same work directory.
RUN_LABEL = "oss-verify-check.run"
RUN = uuid.uuid4().hex
# The git checkouts under $SRC in a project image, and their commits, for the manifest.
LIST_SOURCES = (
    'find "$SRC" -maxdepth 4 -name .git 2>/dev/null | sort | while read -r g; do d=${g%/.git}; '
    'c=$(git -C "$d" rev-parse HEAD 2>/dev/null) && printf "%s %s\\n" "$d" "$c"; done'
)
# The libraries a build fetches with a credential, one repository a row, and nothing else (private_libraries()).
PRIVATE_LIBRARIES = ROOT / "infra" / "private-libraries.tsv"
# The command that prints a read-only token for one repository, run with <owner> <repo>: the one in
# OSS_VERIFY_GIT_TOKEN_COMMAND, else infra/github-read-token, which mints none and says where a token comes from.
TOKEN_COMMAND = ROOT / "infra" / "github-read-token"
TOKEN_COMMAND_ENV = "OSS_VERIFY_GIT_TOKEN_COMMAND"
# The BuildKit secret that carries that token into the build, and the host environment variable `docker build
# --secret env=` reads it from. A secret is a tmpfs file in the RUN step that mounts it: it is in no layer, in no
# image history and in no build argument. The project's Dockerfile must ask for it (build_project).
GIT_TOKEN_SECRET = "oss-verify-git-token"
GIT_TOKEN_ENV = "OSS_VERIFY_GIT_TOKEN"
SECRET_MOUNT = f"--mount=type=secret,id={GIT_TOKEN_SECRET}"
# How git reads that token on the host: the same helper the builder image installs, by its path here, with the token
# in the environment of the git process alone (infra/base-builder/git-credential-oss-verify).
CREDENTIAL_HELPER = BUILDER_DIR / "git-credential-oss-verify"
# A GitHub token, for the one case where a message this file did not write may hold one: the standard error of a
# token command, which is read before there is a token to compare against.
TOKEN_SHAPE = re.compile(r"gh[a-z]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}")
# An explicit HTTP status in what git said, both ways git writes one: its own `The requested URL returned error:
# 503`, and `503 Service Unavailable` from the remote. **The status is read before any body text**, because a
# server fault can carry whatever words it likes in its body -- a review measured a 503 whose body said
# `upstream connection permission denied`, and another whose body said `repository not found`. A status decides;
# a body only speaks when there is no status.
# The status git itself reports, which is the one to believe: `The requested URL returned error: 503`, and the
# status line of a response (`HTTP/1.1 503`, `HTTP 404`).
EXPLICIT_STATUS = re.compile(r"returned error:\s*(\d{3})\b|\bhttp(?:/[\d.]+)?\s+(\d{3})\b")
# A status written with its reason, when git reported no status of its own. The reason must be one of these
# words: `\d{3} [A-Za-z]` also matches `503 bytes` and `500 today`, and a review measured a real refusal that
# said `access denied after 503 bytes` being called a server fault because of it.
NAMED_STATUS = re.compile(r"\b(\d{3})\s+(unauthorized|forbidden|not found|too many requests|"
                          r"internal server error|bad gateway|service unavailable|gateway timeout)\b")
# The statuses that mean the server answered and would not let this build read the repository. Every other
# status is the server failing, not refusing: 429 and the whole 5xx range are transport.
DENIED_STATUS = ("401", "403", "404")
# What stands in a message with NO HTTP status for a credential that was wrong or missing, or a repository the
# server will not admit exists. Each is a phrase git or the remote writes in that situation and in no other: a
# bare `permission denied` is not here, because a server fault's body can say it, and `remote error: access
# denied` is, because that is git's protocol refusal and carries its own context.
# `' not found` is git's own wording for a 404 with an empty body: `fatal: repository 'https://…/x.git/' not
# found`, which carries no status and no other phrase. A review measured the host calling that a transport
# failure.
UNAUTHORISED = ("could not read username", "authentication failed", "terminal prompts disabled",
                "invalid username or token", "repository not found", "remote: not found", "' not found",
                "remote error: access denied", "remote: access denied", "remote error: permission denied",
                "remote: permission denied")


class Failed(Exception):
    """The build failed. The message says which step failed and why."""


@dataclasses.dataclass
class Job:
    """One project's build settings, from its project.yaml and the command line."""

    name: str
    directory: pathlib.Path  # projects/<name>
    repo: str  # without the #ref
    ref: str  # branch, tag or commit; "" means the repository's default branch
    dockerfile: str  # path in the repository; "" if it is kept next to project.yaml
    builds: list
    fuzz_targets: list | None  # None: every fuzz target the build produces
    ubsan_checks: list | None = None  # the UBSan checks in effect if the project changes them; None: the default
    language: str = "c"  # project.yaml's language, which chooses the toolchain
    mutants: str | None = None  # project.yaml's mutants: the directory of breakage patches, from the image's WORKDIR
    programs: list | None = None  # project.yaml's programs, one entry for each whole program; None: fuzz targets


_UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def terminal_safe(text):
    """Text from the project (its commits, its build output) for the terminal: control characters other than tab, newline
    and carriage return (escape sequences, BEL, ...) are shown as \\xNN, never sent raw."""
    return _UNSAFE.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def say(text=""):
    """Print a line and flush right away, so output stays in order with subprocess output. Everything goes through
    terminal_safe(): much of what is printed (names, URLs, logs) comes from the project."""
    print(terminal_safe(str(text)), flush=True)


def step(text):
    """Print a timestamped heading for the next build step."""
    say(f"\n[{time.strftime('%H:%M:%S')}] {text}")


def redacted(text, token):
    """`text` with every copy of `token` replaced, and with anything else shaped like a GitHub token replaced too.
    With no token, only the shape is matched: a token command's standard error is read before there is a value to
    compare against. For a stream, use stream_redacted(), which never replaces part of a token it has not seen the
    end of."""
    if token:
        text = text.replace(token, "<redacted>")
    return TOKEN_SHAPE.sub("<redacted>", text)


def held_back(text, token):
    """How many characters at the end of `text` must be kept until more of the stream arrives: the length of the
    longest suffix of `text` that is the beginning of `token`, and so may turn into a copy of it. Only the token
    itself is matched, never TOKEN_SHAPE: a shape matches the first 24 characters of a 44-character token, so
    replacing by shape as the bytes arrive would turn the first half into <redacted> and print the second half
    (a 20-character suffix of a real token, measured in review)."""
    for length in range(min(len(token), len(text) + 1) - 1, 0, -1):
        if token.startswith(text[-length:]):
            return length
    return 0


def run(*argv, quiet=False, env=None, token=None):
    """Run a command and return its exit code.

    `quiet` hides its output. Otherwise its output (the project's build, its git server's messages) reaches the
    terminal through terminal_safe(), never raw. `env` replaces the command's whole environment. `token`, the
    read-only token of a private library, is replaced wherever it appears in that output, across chunk boundaries
    too: the build log is one of the four places a token must never end up, and what a git server or a failing
    fetch writes is not this program's text. The command never reads what was piped into oss-verify check.
    """
    if quiet:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              env=env).returncode
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)

    def copy():
        decode = codecs.getincrementaldecoder("utf-8")(errors="replace")
        # With no token this is the stream as it always was: a public build's log is not filtered at all.
        #
        # With one: every whole copy of the token in what has arrived is replaced, and the tail that could still
        # become one -- the longest suffix of the buffer that is a beginning of the token -- is held back until the
        # next read, or the end of the stream, settles it. Only the token's own characters are matched here, and
        # the tail is taken from the text as it arrived: a filter that replaced by shape as the bytes came in would
        # turn a token's first half into <redacted> and then print its second half.
        held = ""

        def write(text):
            if text:
                sys.stdout.write(terminal_safe(text))
                sys.stdout.flush()

        while chunk := os.read(proc.stdout.fileno(), 65536):
            held += decode.decode(chunk)
            if not token:
                write(held)
                held = ""
                continue
            keep = held_back(held.replace(token, "\0" * len(token)), token)
            write(redacted(held[:len(held) - keep], token))
            held = held[len(held) - keep:]
        write(redacted(held, token) if token else held)

    reader = threading.Thread(target=copy, daemon=True)
    reader.start()
    code = proc.wait()
    reader.join(timeout=5)
    proc.stdout.close()
    return code


def output(*argv, env=None, token=None):
    """Run a command quietly and return its standard output, or raise Failed with its error output. `env` replaces
    the command's whole environment; `token` is kept out of the message, as run() keeps it out of the log.

    The error is redacted BEFORE it is cut to its last characters: cutting first leaves whatever of the token was
    in the last 1500 characters, with no replacement to show for it, which a review measured.
    """
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", env=env)
    if done.returncode != 0:
        raise Failed(f"{redacted(' '.join(map(str, argv[:3])), token)} ... exited {done.returncode}: "
                     f"{redacted(done.stderr.strip(), token)[-1500:]}")
    return done.stdout


def git(*args, token=False):
    """git, over https only, even if a URL or a server redirect asks for another protocol.

    Anonymous, which is what a public library is fetched with and what keeps a build off whatever credential the
    host happens to have. With `token`: one credential helper in place of that empty list, the builder's own, which
    reads the token from OSS_VERIFY_GIT_TOKEN in the environment of this git process (git_environment()) and
    answers for one repository; `credential.useHttpPath` so the request carries the path the helper matches on,
    without which the helper can only match the host and answers for every repository on it. The token itself is in
    no command line, and git_environment() turns git's tracing off.
    """
    os.environ["GIT_TERMINAL_PROMPT"] = "0"
    helper = ["-c", "credential.helper="]
    if token:
        helper += ["-c", f"credential.helper=!{shlex.quote(str(CREDENTIAL_HELPER))}",
                   "-c", "credential.useHttpPath=true"]
    return ["git", *helper, "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", *args]


# git's own tracing writes what it sends: GIT_TRACE_CURL with GIT_TRACE_REDACT=0 puts the Authorization header in a
# file that outlives the build. Whatever the caller set, a fetch with a token does not trace.
# A trace variable git reads as a false/true word: 0 turns it off, and 0 OVERRIDES a configured target, which
# removing it would not.
GIT_TRACING = ("GIT_TRACE", "GIT_TRACE_CURL", "GIT_TRACE_PACKET", "GIT_TRACE_CURL_NO_DATA",
               "GIT_TRACE2", "GIT_TRACE2_EVENT", "GIT_TRACE2_PERF", "GIT_TRACE_SETUP", "GIT_TRACE_SHALLOW",
               "GIT_TRACE_PERFORMANCE", "GIT_TRACE_REFS", "GIT_TRACE_PACK_ACCESS", "GIT_TRACE_FSMONITOR")
# A trace variable whose mere presence turns it on, or whose value is a file name. `GIT_CURL_VERBOSE=0` ENABLES
# curl's tracing, and `GIT_TRACE_PACKFILE=0` writes a packfile to a file called 0. These are removed instead; a
# review measured the first, which this file had set to 0 and so turned ON.
GIT_TRACING_REMOVED = ("GIT_CURL_VERBOSE", "GIT_TRACE_PACKFILE")


def git_environment(token, repo=None):
    """The environment of a git process that fetches `repo` with `token`: this one, with the token added for the
    credential helper to read, the repository the helper may answer for, and git's tracing off. None without a
    token, which leaves the process this one's environment as before."""
    if not token:
        return None
    # Each is SET to 0, not removed: trace2's targets can also be set in a configuration file, where trace2.envVars
    # can name environment variables to write INTO the trace, which GIT_TRACE_REDACT does not redact. An environment
    # variable of 0 turns its target off whatever the configuration says; `-c trace2.eventTarget=` and the like do
    # not (measured on git 2.43: the configured trace was still written, with the token in it).
    environment = {key: value for key, value in os.environ.items() if key not in GIT_TRACING_REMOVED}
    environment.update({name: "0" for name in GIT_TRACING})
    environment["GIT_TRACE2_ENV_VARS"] = ""
    environment[GIT_TOKEN_ENV] = token
    environment["GIT_TRACE_REDACT"] = "1"
    if repo:
        # The helper answers for this repository alone: a submodule on another server must not be offered it.
        environment["OSS_VERIFY_TOKEN_REPO"] = normalised_repo(repo).partition("://")[2]
    return environment


def private_libraries():
    """The libraries a build fetches with a credential: {repository URL: why}, from infra/private-libraries.tsv.
    Every other library is fetched with none. A missing file is an empty list, not an error: a checkout that has
    removed it has no private library."""
    try:
        text = PRIVATE_LIBRARIES.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    rows = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        repo, _, why = line.partition("\t")
        rows[normalised_repo(repo)] = why.strip()
    return rows


def normalised_repo(repo):
    """A repository URL as it is compared with infra/private-libraries.tsv: without its #ref, a trailing .git or a
    trailing slash, so that one repository written three ways is one row and not three."""
    return repo.strip().partition("#")[0].rstrip("/").removesuffix(".git").rstrip("/")


def private_reason(repo):
    """Why `repo` is fetched with a token, or None when it is fetched with none."""
    return private_libraries().get(normalised_repo(repo))


def owner_and_name(repo):
    """The GitHub account and repository name in an https URL, for the token command."""
    parts = normalised_repo(repo).split("/")
    if len(parts) < 2:
        raise Failed(f"{repo} is not <host>/<owner>/<name>, so there is no repository to narrow a token to")
    return parts[-2], parts[-1]


def mint_token(repo):
    """A token that may read `repo` and nothing else, printed for this build by the command in
    OSS_VERIFY_GIT_TOKEN_COMMAND. Without it, infra/github-read-token runs, which mints none and says where a token
    comes from. The token is returned, never printed, never written to a file here, and never put in a build argument;
    build_project() hands it to docker as a BuildKit secret.

    Raise Failed if there is no token. The message holds the command and its standard error with anything
    token-shaped taken out: a credential command's error text can quote what it was given.
    """
    owner, name = owner_and_name(repo)
    command = os.environ.get(TOKEN_COMMAND_ENV, "").strip()
    argv = [*shlex.split(command), owner, name] if command else [str(TOKEN_COMMAND), owner, name]
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")
    except OSError as error:
        raise Failed(f"the token command {argv[0]} for {owner}/{name} did not run: {error.strerror}") from None
    token = done.stdout.strip()
    if done.returncode != 0 or not token:
        why = "printed no token" if done.returncode == 0 else f"exited {done.returncode}"
        # Redacted first and cut after: cutting first leaves whatever of a token fell inside the last 1000
        # characters, with no marker to show for it.
        raise Failed(f"no read-only token for {owner}/{name}: {argv[0]} {why}. It said: "
                     f"{redacted(done.stderr.strip(), None)[-1000:] or '(nothing)'}")
    if len(token.splitlines()) != 1:
        raise Failed(f"the token command {argv[0]} printed more than one line for {owner}/{name}; a token is one line")
    return token


def resolve(repo, ref, token=None):
    """The full commit id that `repo#ref` names now: a branch, a tag (annotated tags are followed to their commit), a
    full commit id (taken as it is), or "" for the default branch. `token`, for a private library, is read by the
    credential helper out of this git process's environment and is in no command line."""
    if FULL_COMMIT.fullmatch(ref):
        return ref
    if ref.startswith("refs/"):
        names = [ref, f"{ref}^{{}}"]
    else:
        names = [f"refs/heads/{ref}", f"refs/tags/{ref}", f"refs/tags/{ref}^{{}}"]
    try:
        listing = output(*git("ls-remote", "--", repo, *(names if ref else ["HEAD"]), token=bool(token)),
                         env=git_environment(token, repo), token=token)
    except Failed as failure:
        # A refused credential, and a repository the server will not admit exists, read alike; a bad host, no
        # network, a rate limit and a server fault do not, and keep git's own message rather than being called an
        # authorisation failure.
        if not refused(str(failure)):
            raise
        raise Failed(unreadable(repo, token, str(failure))) from None
    refs = dict(reversed(line.split("\t", 1)) for line in listing.splitlines() if "\t" in line)
    if not ref:
        found = {refs["HEAD"]} if "HEAD" in refs else set()
    elif ref.startswith("refs/"):
        # A qualified annotated tag names a tag object; use its peeled commit.
        commit = refs.get(f"{ref}^{{}}") or refs.get(ref)
        found = {commit} if commit else set()
    else:
        tag = refs.get(f"refs/tags/{ref}^{{}}") or refs.get(f"refs/tags/{ref}")
        found = {commit for commit in (refs.get(f"refs/heads/{ref}"), tag, refs.get(ref)) if commit}
    if len(found) > 1:
        raise Failed(f"#{ref} is both a branch and a tag of {repo}, at different commits: name a commit instead")
    if not found:
        raise Failed(f"{repo} has no branch or tag {ref!r}" if ref else f"{repo} has no default branch")
    return found.pop()


def refused(said):
    """Did the server answer and refuse, rather than fail to answer? A status decides on its own: 401, 403 and
    404 are a refusal, and every other status -- 429, 500, 502, 503 -- is the server failing, whatever its body
    says. The status git reported is preferred to one written with its reason, and that to the phrases above,
    which are read only when there is no status at all. infra/base-builder/fetch-commit's denied() is the same
    rule in shell, and the two are kept together by tests that give both the same messages."""
    lowered = said.lower()
    # The LAST status in the message, not the first: git writes its own diagnostic after whatever the server's
    # body said, and a body can quote the status of some earlier request. A review measured a body carrying
    # `returned error: 403` ahead of git's real 503.
    found = EXPLICIT_STATUS.findall(lowered) or NAMED_STATUS.findall(lowered)
    if found:
        last = found[-1]
        return (last[0] or last[1]) in DENIED_STATUS
    return any(marker in lowered for marker in UNAUTHORISED)


def unreadable(repo, token, said):
    """What to say when git could not even list a repository's refs. A server that refuses a credential and one that
    has no such repository answer alike, so this names what the build tried rather than claiming which it was; what
    git said comes after it, so a failure that is neither (no network, a bad host) is still readable."""
    with_what = ("with the token that this build's token command gave" if token else
                 "with no credential, which is how every public library is fetched")
    private = "" if private_reason(repo) else (
        f" {normalised_repo(repo)} is not in infra/private-libraries.tsv, so no token was minted for it; a private "
        "repository of ours needs a row there.")
    return (f"cannot read {repo}: it is private, it does not exist, or the build may not read it. The build asked "
            f"{with_what}, and the server listed no refs, so no commit of it was looked up: this is not a missing "
            f"commit.{private} git said: {said}")


def clone(repo, commit, checkout, token=None):
    """Check out `repo` at `commit` into `checkout`, over https. Anonymously, unless `token` is the read-only token
    of a private library, which the credential helper reads out of the git process's environment.

    A fetch that fails is told apart the way fetch-commit tells it apart in the container: the refs are asked for,
    which needs the fetch's authorisation and nothing about the commit. No refs and a refusal means the build may
    not read the repository; no refs and anything else is the transport failure it is. Refs listed means the
    build MAY read it, and no more than that: the objects can still fail to arrive, so that case names both
    possibilities rather than calling the commit missing (why_the_fetch_failed).
    """
    shutil.rmtree(checkout, ignore_errors=True)
    checkout.mkdir(parents=True)
    environment = git_environment(token, repo)
    for args in (["init", "-q", str(checkout)], ["-C", str(checkout), "fetch", "-q", "--depth", "1", "--", repo, commit],
                 ["-C", str(checkout), "checkout", "-q", "--detach", "FETCH_HEAD"]):
        if run(*git(*args, token=bool(token)), env=environment, token=token) != 0:
            raise Failed(why_the_fetch_failed(repo, commit, token))


def why_the_fetch_failed(repo, commit, token):
    """Which of the three it was, after a fetch of `commit` from `repo` failed: the repository cannot be read, it
    can be read and has no such commit, or it could not be reached at all."""
    try:
        output(*git("ls-remote", "--", repo, token=bool(token)), env=git_environment(token, repo), token=token)
    except Failed as failure:
        if refused(str(failure)):
            return unreadable(repo, token, str(failure))
        return (f"could not reach {repo} to list its refs, so nothing is known about {commit} yet: this is neither "
                f"an authorisation failure nor a missing commit. git said: {failure}")
    return (f"could not fetch {commit} from {repo}, although the server listed its refs for this build: this is "
            "not an authorisation failure. Either the commit is not in the repository (deleted, never pushed, or "
            "a branch force-pushed since it was recorded), or the objects did not come (upload-pack refused, a "
            "server fault, a transfer that broke). A successful ref listing says the build may read the "
            "repository and nothing about the transfer; git's own message for the fetch is above.")


def in_checkout(checkout, path):
    """Return checkout/path. Raise Failed if a symbolic link makes it point outside the checkout."""
    if not (checkout / path).resolve().is_relative_to(checkout.resolve()):
        raise Failed(f"{path} resolves to a place outside the repository and is not used")
    return checkout / path


def tree_hash(directory):
    """A hash of what docker build gets of `directory` (sent_context): each entry's path, kind and permission bits, a
    file's bytes and a link's text, ignore files included. A symbolic link counts as the text of the link, not what it
    points to. Modification times are left out: a checkout sets each to the time of that checkout, so they would give
    every runner a hash of its own. So are the entries named BYTECODE_CACHE, which docker build does not get. Each
    field goes in with its length in front, so no two trees give one stream (a file whose bytes look like the next
    file's path cannot pass for two files), and a file's bytes go in by their own SHA-256, read in chunks."""
    digest = hashlib.sha256()

    def field(data):
        digest.update(len(data).to_bytes(8, "big") + data)

    entries = []
    for top, names, files in os.walk(directory, followlinks=False):
        names[:] = sorted(name for name in names if name != BYTECODE_CACHE)
        entries += [pathlib.Path(top, name) for name in names + files if name != BYTECODE_CACHE]
    for path in sorted(entries):
        mode = path.lstat().st_mode
        fields = [os.fsencode(path.relative_to(directory)), f"{stat.S_IMODE(mode):o}".encode()]
        if stat.S_ISLNK(mode):
            fields = [b"link", *fields, os.fsencode(os.readlink(path))]
        elif stat.S_ISDIR(mode):
            fields = [b"directory", *fields]
        elif stat.S_ISREG(mode):
            content = hashlib.sha256()
            with open(path, "rb") as handle:
                while chunk := handle.read(1 << 20):
                    content.update(chunk)
            fields = [b"file", *fields, content.digest()]
        else:
            fields = [b"other", *fields]
        for data in fields:
            field(data)
    return digest.hexdigest()


@contextlib.contextmanager
def sent_context(directory, work):
    """A copy of the build context `directory` for docker build, without its BYTECODE_CACHE entries. The copy keeps
    what tree_hash hashes of the rest: each entry's path, kind and permission bits, a file's bytes, a
    symbolic link as a link, and the ignore files. It is made in the run's directory `work`, whose files the run's
    docker commands already read, and not in the system's temporary directory: a Docker client with a private /tmp,
    as Docker's snap package has, cannot read a path there."""
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="context-", dir=work) as scratch:
        copy = pathlib.Path(scratch) / "context"
        # A work directory inside the context (--dir in the project's directory) holds this copy too: leave it out.
        shutil.copytree(directory, copy, symlinks=True, ignore=lambda where, names: [
            name for name in names if name == BYTECODE_CACHE or pathlib.Path(where, name) == pathlib.Path(scratch)])
        yield copy


@contextlib.contextmanager
def cache_lock(entry):
    """Hold an exclusive lock for the cache entry `entry` (a path in the cache) while a run fills or reads it, through
    the file <entry>.lock beside it: a second oss-verify check on this host that fills the same entry waits, rather than
    removing what the first is writing."""
    # Imported here, not at the top: fcntl is POSIX only, and oss-verify validate (with the triage preview that
    # CONTRIBUTING.md gives) imports this module, and must still run where there is none, as on Windows.
    import fcntl
    entry = pathlib.Path(entry)
    entry.parent.mkdir(parents=True, exist_ok=True)
    with open(entry.parent / f"{entry.name}.lock", "a", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def toolchains():
    """The toolchain images a project can be built with, oldest first (infra/toolchains.tsv): [(name, image, ubsan,
    languages)]. ubsan is how the UBSan builds choose their checks: "fixed" (the release's flags) or "checks"
    (ubsan_checks). languages are the values of project.yaml's language that the image builds."""
    rows = [line.split("\t") for line in TOOLCHAINS.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]
    if not rows or any(len(row) < 4 or not row[1] or row[2] not in UBSAN_MODES or not row[3] for row in rows):
        raise Failed(f"{TOOLCHAINS} lists no toolchain, or a row has no image, no ubsan of {', '.join(UBSAN_MODES)} "
                     "or no languages")
    return [(row[0], row[1], row[2], tuple(row[3].split(","))) for row in rows]


def ubsan_mode(image):
    """How the UBSan builds on this toolchain image choose their checks: as its row says, or "fixed" for an image
    that infra/toolchains.tsv does not list."""
    return next((mode for _, listed, mode, _ in toolchains() if listed == image), "fixed")


def languages_of(image):
    """The languages that a toolchain image builds, as its row says, or None for an image that infra/toolchains.tsv
    does not list."""
    return next((languages for _, listed, _, languages in toolchains() if listed == image), None)


def newest_toolchain(language="c"):
    """The newest toolchain image for a language: the last row of infra/toolchains.tsv that lists it."""
    images = [image for _, image, _, languages in toolchains() if language in languages]
    if not images:
        raise Failed(f"{TOOLCHAINS} lists no toolchain for {language}")
    return images[-1]


def toolchain_id(image):
    """A short name for a toolchain image, for a builder's tag: the start of its digest, or its name made tag-safe."""
    digest = image.partition("@sha256:")[2]
    return digest[:12] if digest else re.sub(r"[^A-Za-z0-9_.-]", "-", image)[-40:]


def image_id(tag):
    """The local id of an image."""
    return output("docker", "image", "inspect", "--format", "{{.Id}}", tag).strip()


# The PATH that docker run gives a container whose image sets none.
DOCKER_DEFAULT_PATH = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def toolchain_environment(image):
    """The environment that the toolchain image `image` sets itself (its Config.Env), as the list of NAME=value strings
    in the image's order. The build of a whole program runs in this environment alone (compile_build, `program_env`).

    It is read on the host: in a container it cannot be told from the rest, because the ENV lines of the toolchain,
    of the builder (infra/base-builder/Dockerfile adds SRC, WORK, OUT and SANITIZER=none) and of a port's Dockerfile
    are one merged list there. An image that is not here is pulled first. An image that sets no PATH gets Docker's
    (DOCKER_DEFAULT_PATH) in front, as docker run gives it. Raise Failed for an image that cannot be read, and for an
    entry with no `=`, with a name that is empty or starts with `-` (which env would read as an option), or with a NUL
    byte (the file program-env ends each entry with a NUL, so compile-program would read such an entry as two)."""
    inspect = ("docker", "image", "inspect", "--format", "{{json .Config.Env}}", image)
    try:
        printed = output(*inspect)
    except Failed:
        try:
            output("docker", "pull", "--quiet", image)
            printed = output(*inspect)
        except Failed as error:
            raise Failed(f"cannot read the environment of the toolchain image {image}: {error}") from None
    not_a_list = (f"docker printed the environment of the toolchain image {image} as {printed.strip()[:200]!r}, "
                  "which is not a list of NAME=value strings")
    try:
        entries = json.loads(printed)
    except ValueError:
        raise Failed(not_a_list) from None
    if entries is None:  # a `null` list: the image sets no variable
        entries = []
    if not isinstance(entries, list):
        raise Failed(not_a_list)
    for entry in entries:
        name, equals, _ = entry.partition("=") if isinstance(entry, str) else ("", "", "")
        if not equals or not name or name.startswith("-") or "\0" in entry:
            raise Failed(f"the toolchain image {image} has the environment entry {entry!r}, which is not NAME=value "
                         "with a name that does not start with `-` and with no NUL byte")
    if not any(entry.startswith("PATH=") for entry in entries):
        entries = [DOCKER_DEFAULT_PATH, *entries]
    return entries


def require_buildkit():
    """Refuse to start when `docker build` refuses `--progress=plain`, which oss-verify check gives each build. Docker
    23 and later refuse it with the legacy builder: without the buildx plugin (Ubuntu's docker.io package alone), or
    with DOCKER_BUILDKIT set to a false value. The probe asks for the help text, so it builds nothing. Without a docker
    command at all, the probe would end oss-verify check with a FileNotFoundError traceback."""
    if shutil.which("docker") is None:
        raise Failed("oss-verify check needs Docker with BuildKit, and there is no docker command on PATH. Install "
                     "Docker and its buildx plugin, then run oss-verify check again.")
    if run("docker", "build", "--progress=plain", "--help", quiet=True) != 0:
        raise Failed("oss-verify check needs Docker with BuildKit, and `docker build --progress=plain --help` fails. "
                     "Install the buildx plugin (on Ubuntu, `apt install docker-buildx`; from Docker's own "
                     "repository, `docker-buildx-plugin`), unset DOCKER_BUILDKIT, then run oss-verify check again.")


def build_environment():
    """The environment of each docker build here: this process's, with buildx's default provenance attestation off.
    Where the image store holds attestations (the containerd image store, the default of Docker 29 on a fresh install
    and of Docker Desktop), buildx gives each image one unless told not to, and it holds the build's own start and end
    times and invocation id. Each build of the same builder, every layer from the cache, then gave a new image id, the
    digest of the index that holds the attestation, and so did each project image FROM it. On Docker 29.9.3 the project
    image also ran every step again. Docker 28.0.4 and 29.10.1 read those steps from the cache, and only the ids change.
    The image ids that manifest.yaml records then name the content alone. Docker's classic image store holds no
    attestation, and buildx gives none there. buildx reads the variable from 0.10.4; a docker that does not know it
    ignores it, where a --provenance flag would fail a build whose `docker build` is not buildx."""
    return {**os.environ, "BUILDX_NO_DEFAULT_ATTESTATIONS": "1"}


def builder_tag(image):
    """The local tag of the builder made FROM the toolchain `image`, which every run on this engine shares: it names
    infra/base-builder's content and the toolchain. A local build writes it, and so does prepared.produce's pull of an
    accepted builder, so another run can move it. `oss-verify check` builds its project FROM a builder tag named after
    its project image's tag (prepared.prepare); prepared.produce, alone on the builder workflow's runner, builds FROM
    this one."""
    return f"oss-verify-base-builder:{tree_hash(BUILDER_DIR)[:16]}-{toolchain_id(image)}"


def build_builder(image=None, *, work, own=None):
    """Build the builder image from infra/base-builder, FROM the toolchain `image` (the newest for C if None), with
    the copy of its context in the run's directory `work` (sent_context). Return the shared tag (builder_tag). `own`,
    the calling run's tag for the builder of its project, names the image of the same build too: another run on this
    engine can move the shared tag. Two runs on this host that build the same builder at once take turns (cache_lock),
    and the second finds the first's layers in Docker's build cache: two BuildKit builds that export one tag together
    fail the second with "image ... already exists" (Docker 29's containerd image store). The turn is a courtesy to
    another run: where the cache directory cannot hold its lock (a read-only home), the build goes on without it."""
    image = image or newest_toolchain()
    tag = builder_tag(image)
    require_buildkit()
    step(f"docker build: the builder ({tag}), FROM {image}")
    with contextlib.ExitStack() as turn:
        try:
            turn.enter_context(cache_lock(CACHE / "builders" / tag))
        except OSError as error:
            say(f"note: no turn for the builder: {error}. Another run that builds it at the same time can fail.")
        context = turn.enter_context(sent_context(BUILDER_DIR, work))
        if run("docker", "build", "--progress=plain", "--build-arg", f"TOOLCHAIN={image}", "-t", tag,
               *(("-t", own) if own else ()), str(context), env=build_environment()) != 0:
            raise Failed("the builder image does not build (is the toolchain image available?)")
    return tag


def project_tag(job, commit, builder, home):
    """The tag of the project image: the upstream commit, and a hash of what this repository puts into the image (the
    project's directory, and the builder it is built FROM, whose tag hashes infra/base-builder and the toolchain) and
    of the run's work directory `home`. So no two runs on one Docker host share a tag, and removing one run's tag never
    takes another's image; the same inputs still reuse docker's layer cache."""
    inputs = hashlib.sha256(f"{tree_hash(job.directory)}\0{builder}\0{home}".encode()).hexdigest()
    return f"oss-verify-check/{job.name}:{commit[:12]}-{inputs[:12]}"


def work_label(home):
    """The docker run options of every container that the run with work directory `home` starts: the label of that
    work directory, so that a caller stops that run's containers and no other's; the label of this process, for
    stop_containers(); and no log. Docker keeps a container's log on the host for as long as the container writes,
    read or not, so one that writes forever after its client is gone would fill the host's disk. docker run still
    passes on all that its container writes."""
    return ["--label", f"{WORK_LABEL}={home}", "--label", f"{RUN_LABEL}={RUN}", "--log-driver=none"]


def _docker(*argv):
    """Run a docker command quietly, for at most a minute, and return its standard output: "" if it fails, or there
    is no docker."""
    try:
        return subprocess.run(["docker", *argv], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              errors="replace", timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def remove_containers(*names):
    """Kill and remove these containers (docker rm -f), quietly: one already gone is no error."""
    if names:
        _docker("rm", "-f", *names)


def stop_containers():
    """Kill and remove every container that this process started and that is still there (by its RUN_LABEL). A
    container outlives its docker run client: if the client ends first (it is killed, or oss-verify check ends and
    leaves it behind), the container runs on to its own end, or forever."""
    remove_containers(*_docker("ps", "-aq", "--filter", f"label={RUN_LABEL}={RUN}").split())


def abandon(pool):
    """For a thread pool of docker runs whose caller is ending (Ctrl-C, or SIGTERM or SIGHUP in containers_stopped()):
    start none of its jobs that have not started, and stop the containers of those that have. Else the pool's threads
    would run every job to its time limit before oss-verify check could end."""
    pool.shutdown(wait=False, cancel_futures=True)
    stop_containers()


def in_threads(function, items, workers):
    """function(item) for each of `items`, at most `workers` at once, each in a thread of its own: what each call
    returned, or the exception it raised, in the order of `items`. If Ctrl-C, or a signal of containers_stopped(),
    stops the wait, the calls are abandoned (abandon()) and it is raised again. Each pool of docker runs runs here."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(function, item) for item in items]
        try:
            concurrent.futures.wait(futures)
        except (KeyboardInterrupt, SystemExit):
            abandon(pool)
            raise
    outcomes = []
    for future in futures:
        error = future.exception()
        outcomes.append(error if error is not None else future.result())
    return outcomes


@contextlib.contextmanager
def containers_stopped():
    """Around a whole oss-verify check run, in the main thread: when it ends, however it ends (its result, an error,
    Ctrl-C, or SIGTERM or SIGHUP, which end it with the exit status 128 + the signal's number, as they would a shell),
    stop the containers that it started (stop_containers()). Each signal raises until that cleanup begins, so a
    second one stops a wait that the first one's unwinding is in, for a docker that does not answer; no signal cuts the
    cleanup short. A signal that is ignored when the run starts stays ignored, as a shell leaves it: under nohup, a
    SIGHUP does not end the run.

    Python runs a signal's handler in the main thread, between two bytecodes. A signal that arrives just before the
    main thread blocks in a wait (for a docker client, mostly) has been taken already and interrupts nothing, so the
    run would end only when that wait does: hours later, for a docker run. Measured on 4 CPUs under load, 7 signals of
    6,000 waited so. Python also writes each signal it takes to the wakeup fd. wake() reads it there and sends the main
    thread SIGWINCH, whose handler does nothing, until that handler has run: a signal that reaches a thread in a wait
    interrupts it, and Python then runs every handler that was waiting."""
    if threading.current_thread() is not threading.main_thread():
        raise ValueError("containers_stopped() works only in the main thread, where Python runs signal handlers")
    caught = [getattr(signal, name) for name in ("SIGTERM", "SIGHUP")
              if hasattr(signal, name) and signal.getsignal(getattr(signal, name)) is not signal.SIG_IGN]
    # Ctrl-C too, while it raises KeyboardInterrupt as Python's own handler does; a caller's other handler stays.
    if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
        caught.append(signal.SIGINT)
    cleaning = []  # not empty once the cleanup has begun: a signal then leaves it to run to its end
    setting_up = [None]  # not empty while the setup below changes the process's signal state
    taken = []  # each signal that arrived while the setup ran, which then ends the run
    nudged = []  # one entry each time the main thread has run the handler of the nudge
    stopping = threading.Event()
    nudge = signal.SIGWINCH

    def end(number, frame):
        if cleaning:
            return
        if setting_up:
            taken.append(number)
            return
        if number == signal.SIGINT:
            raise KeyboardInterrupt
        raise SystemExit(128 + number)

    def nudge_handled(number, frame):
        nudged.append(None)

    main = threading.main_thread().ident
    reading = writing = woken = waker = None
    # Each handler that the setup changes, recorded before it changes it; the finally then puts back all of it.
    before = {number: signal.getsignal(number) for number in (*caught, nudge)}

    def wake():
        while numbers := os.read(reading, 64):
            if woken >= 0:  # whoever had the wakeup fd before still gets each signal
                with contextlib.suppress(OSError):
                    os.write(woken, numbers)
            if not any(number in caught for number in numbers):
                continue
            # The nudge's handler runs in the same pass as any handler that was waiting, or, if one raised, in the
            # next: once it has run, nothing waits.
            seen = len(nudged)
            while len(nudged) == seen and not stopping.is_set():
                signal.pthread_kill(main, nudge)
                stopping.wait(0.05)

    try:
        # end() first. From then on a signal that it handles raises nothing, whichever thread takes it, until the
        # setup has recorded each change below (the wakeup fd that it replaces, above all), and then ends the run.
        # Holding the signals back would not do: a thread blocks a signal only for itself, and any other thread that
        # takes it has Python run its handler in the main thread.
        for number in caught:
            signal.signal(number, end)
        reading, writing = os.pipe()
        os.set_blocking(writing, False)
        woken = signal.set_wakeup_fd(writing, warn_on_full_buffer=False)
        signal.signal(nudge, nudge_handled)
        waker = threading.Thread(target=wake, name="containers_stopped wake", daemon=True)
        waker.start()
        setting_up.clear()
        if taken:
            end(taken[0], None)
        yield
    finally:
        cleaning.append(None)  # first: a signal that arrives from here on leaves the cleanup to run
        held = {number: signal.signal(number, signal.SIG_IGN) for number in (signal.SIGINT, *caught, nudge)}
        stopping.set()
        if woken is not None:
            signal.set_wakeup_fd(woken)
        if writing is not None:
            os.close(writing)
        if waker is not None and waker.ident is not None:
            waker.join()
        if reading is not None:
            os.close(reading)
        try:
            stop_containers()
        finally:
            for number, handler in {**held, **before}.items():
                if handler is not None:  # None: a handler that Python did not install, which it cannot put back
                    signal.signal(number, handler)


def record_image(record, tag):
    """Add `tag` to the file `record`, one tag a line, before the image is built or tagged: the tags of the project
    images and builders that this run makes, each named after a hash of its work directory (project_tag), for a caller
    to remove those and no other run's."""
    with open(record, "a", encoding="utf-8") as handle:
        handle.write(f"{tag}\n")


def recorded_images(record):
    """The tags that record_image() wrote to `record`, in order, each once; [] if the file is not there."""
    try:
        return list(dict.fromkeys(record.read_text(encoding="utf-8").split()))
    except FileNotFoundError:
        return []


# `<<EOT`, `<<"EOT"`, `<<-EOT`, `2<<EOT`: what ends a heredoc body. The body is the content of a file or of a script
# and holds no instruction of its own. BuildKit takes a heredoc only from a word that starts with it and has no
# other `<` (`^(\d*)<<(-?)\s*([^<]*)$`), so a here-string `<<<`, a shift `$((1<<4))` and `cat<<EOT` open none. Its
# name may be any word (`<<1EOT`, `<<.EOT`), or none, as after U+001C to U+001F, which Python counts as space and
# BuildKit does not: a step with an empty name is still unreadable, and no body is looked for. `<< EOT` is read as
# one too.
HEREDOC = re.compile(r"(?<!\S)\d*<<(?!<)-?\s*([^\s<]*)")

# A heredoc, or a word that starts with expansions and then `<<` (`$X<<EOT`, `${X}2<<EOT`). BuildKit keeps such
# expansions as they are and reads no heredoc there, so instructions() skips no lines after one, but the step is
# still refused as unreadable. `\w++` gives nothing back: a `$` and a long run of digits stays linear.
OPENS_HEREDOC = re.compile(r"(?<!\S)(?:\$(?:\{[^}]*\}+|\w++|[@*#?$!-]))*\d*<<(?!<)")


def instructions(text):
    r"""The Dockerfile's instructions, one a string, as a Dockerfile parser reads it: the `escape` directive chooses
    the continuation character, a `#` line is a comment wherever it is (including in the middle of a continued
    instruction), and a line ending in that character continues into the next, unless the character before it is
    the escape too. A blank line inside a continued instruction is stepped over, as a comment line is.

    A continuation takes away the escape character and the newline and NOTHING ELSE: what was before it stays, and
    the next line arrives with its own indentation. So `fetch-\` + `commit` is one word and `--mount=… \` +
    `    fetch-commit` is two, with no rule about commas -- the whitespace that is there decides, and the squeeze
    below only collapses runs of it. Measured against real BuildKit on the third review's cases
    `continued-word`, `continued-field-value`, `continued-fields` and `escape-backtick`.
    """
    text = text.replace("\r\n", "\n")
    escape = "\\"
    for line in text.splitlines():
        # Parser directives are the first lines of the file and nothing else: the first line that is not one, be
        # it blank, another comment, a directive BuildKit does not know or an instruction, ends them, and a
        # `# escape=` after it is a comment. BuildKit refuses an escape other than \ and `.
        found = re.fullmatch(r"#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.+?)\s*", line.lstrip())
        if not found or found.group(1).lower() not in ("syntax", "escape", "check"):
            break
        if found.group(1).lower() == "escape" and found.group(2) in ("\\", "`"):
            escape = found.group(2)
    joined, carry, ending = [], "", []
    continuing = False
    for line in text.split("\n"):
        line = line.rstrip("\r")  # BuildKit's lines end at \n alone, less a trailing \r
        if ending:
            # Inside a heredoc body: these lines are the content of a file or a script, not instructions. A
            # review measured a COPY heredoc whose body quoted a mounted RUN, which read as a real mount and
            # refused a public Dockerfile that mounts nothing.
            if line.strip() == ending[0] or (ending[0].startswith("-") and line.strip() == ending[0][1:]):
                ending.pop(0)
            continue
        if line.lstrip().startswith("#"):
            continue
        if continuing and re.fullmatch(r"[^\S\x1c-\x1f]*", line):
            continue  # BuildKit steps over a blank line inside a continued instruction and keeps joining
        end = re.search(rf"{re.escape(escape)}[ \t]*$", line)
        if end and not line[:end.start()].endswith(escape):
            # An escape at the end of the line continues it, unless it is itself escaped (`C:\\`).
            carry += line[:end.start()]
            continuing = True
            continue
        carry += line
        continuing = False
        if carry.strip():
            instruction = " ".join(carry.split())
            joined.append(instruction)
            ending = [word.strip("\"'") for word in HEREDOC.findall(instruction) if word]
        carry = ""
    if carry.strip():
        joined.append(" ".join(carry.split()))
    return joined


def after_assignment(line, variables):
    """`variables` as they are after one ARG or ENV instruction, unchanged for anything else.

    Every value on one instruction is expanded against the variables as they were BEFORE it, not against each
    other left to right: in `ENV FIRST=new SID=$FIRST`, BuildKit gives SID the OLD value of FIRST. A review
    measured that, and the sequential reading accepted a private build whose fetch gets nothing.
    """
    words = words_of(line) or []
    if not words or words[0].upper() not in ("ARG", "ENV"):
        return variables
    rest = words[1:]
    if words[0].upper() == "ENV" and len(rest) >= 2 and "=" not in rest[0]:
        # The old `ENV KEY value...` form: everything after the name is the value.
        return {**variables, rest[0]: expanded(" ".join(rest[1:]), variables)}
    added = {}
    for pair in rest:
        name, equals, value = pair.partition("=")
        if equals:
            added[name] = expanded(value, variables)
        elif words[0].upper() == "ARG" and name not in variables:
            added[name] = ""  # an ARG with no default is empty unless the build gives one
    return {**variables, **added}


def mounts_and_fetches(text):
    """Walk a Dockerfile once and return [(instruction, the secret ids it mounts, whether it fetches)], with each
    instruction's variables as they are AT it, not at the end of the file: a mount is expanded with what was set
    above it, and a later ENV of the same name does not reach back. `whether it fetches` is True, False, or None
    for a form this does not parse (runs_fetch_commit)."""
    rows, variables = [], {}
    for line in instructions(text):
        rows.append((line, secret_mounts(line, variables), runs_fetch_commit(line)))
        variables = after_assignment(line, variables)
    return rows


def expanded(word, variables):
    """`word` with `$NAME` and `${NAME}` replaced, an unset name by nothing, as BuildKit expands a mount option."""
    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                  lambda found: variables.get(found.group(1) or found.group(2), ""), word)


# A command that runs another command: what follows is a shell string, and whether it fetches cannot be read from
# the words of the RUN.
SHELL_WRAPPERS = ("sh", "bash", "ash", "dash", "env", "eval", "xargs", "/bin/sh", "/bin/bash", "/usr/bin/env")


def words_of(instruction):
    """An instruction's words as a shell would split them, or None when it cannot be split (an unmatched quote) or
    carries a heredoc, which this does not parse. A caller that cannot read an instruction must not conclude that
    it does nothing."""
    if OPENS_HEREDOC.search(instruction):
        return None
    try:
        return shlex.split(instruction, comments=False, posix=True)
    except ValueError:
        return None


def secret_mounts(instruction, variables=None):
    """The ids of the BuildKit secrets one instruction mounts: every `--mount=` option of a RUN whose fields say
    `type=secret`, by the value of its `id=` field. The fields of a mount are comma-separated and in any order, and
    an id is matched whole, so `id=oss-verify-git-token-other` is another secret and not this one. A RUN carries
    other options too (`--network=`), so an option that is not a mount is stepped over rather than ending the
    search; the options end at the first word that is not one.

    An instruction that cannot be split is read for the mount by its text, which over-reports rather than under-
    reports: the two callers both want the safe side of that.
    """
    words = words_of(instruction)
    if words is None:
        return re.findall(r"--mount=(?=[^\s]*type=secret)[^\s]*?id=([A-Za-z0-9._-]+)",
                          expanded(instruction or "", variables or {}))
    if not words or words[0].upper() != "RUN":
        return []
    ids = []
    for word in words[1:]:
        if not word.startswith("--"):
            break  # the options end here; what follows is the command the step runs
        if not word.startswith("--mount="):
            continue  # another RUN option, such as --network=
        option = expanded(word[len("--mount="):], variables or {})
        fields = dict(field.partition("=")[::2] for field in option.split(","))
        if fields.get("type") == "secret" and fields.get("id"):
            ids.append(fields["id"])
    return ids


def command_tail(instruction):
    """The command part of a RUN instruction after `RUN` and any leading `--` options, preserving raw quoting."""
    text = instruction.lstrip()
    if len(text) < 3 or text[:3].upper() != "RUN" or (len(text) > 3 and not text[3].isspace()):
        return ""
    index, length = 3, len(text)
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if not text[index:].startswith("--"):
            return text[index:]
        quote = None
        while index < length:
            ch = text[index]
            if quote is None:
                if ch.isspace():
                    break
                if ch in ("'", '"'):
                    quote = ch
                elif ch == "\\" and index + 1 < length:
                    index += 1
            elif ch == quote:
                quote = None
            elif quote == '"' and ch == "\\" and index + 1 < length:
                index += 1
            index += 1
    return ""


def exec_argv(instruction):
    """The argument vector of an exec-form RUN instruction (`RUN [...]`), or None for shell form or invalid JSON."""
    tail = command_tail(instruction)
    if not tail.startswith("["):
        return None
    try:
        parsed = json.loads(tail)
    except ValueError:
        return None
    if isinstance(parsed, list) and all(isinstance(item, str) for item in parsed):
        return parsed
    return None


def runs_fetch_commit(instruction):
    """Whether this instruction runs fetch-commit: True, False, or None for "cannot be read".

    The command's own first word decides, so `echo "fetch-commit"` is not a fetch and `/usr/local/bin/fetch-commit`
    is. An exec-form `RUN [...]` is parsed as a JSON array of strings, just as Dockerfile/BuildKit does, falling
    back to shell form if it is not valid JSON. None is for the forms this does not parse and must not guess at:
    an instruction that cannot be split or carries a heredoc, and a command that runs another command
    (`sh -c "... fetch-commit ..."` or `["sh", "-c", "..."]`), where whether a fetch happens is inside a shell
    string. A review measured five valid Dockerfiles of those shapes whose real fetch ran with no secret while
    the guard said they were mounted, so None is refused rather than assumed.
    """
    words = words_of(instruction)
    if words is None:
        return None if "fetch-commit" in (instruction or "") else False
    if not words or words[0].upper() != "RUN":
        return False
    argv = exec_argv(instruction)
    if argv is not None:
        if not argv:
            return False
        program = argv[0]
        haystack = " ".join(argv[1:])
    else:
        rest = [word for word in words[1:] if not word.startswith("--")]
        if not rest:
            return False
        program = rest[0]
        haystack = instruction
    if program in SHELL_WRAPPERS or program.rsplit("/", 1)[-1] in SHELL_WRAPPERS:
        return None if "fetch-commit" in haystack else False
    return program == "fetch-commit" or program.endswith("/fetch-commit")


def fetch_steps(text):
    """The instructions of a Dockerfile that run fetch-commit, with the secret ids each mounts."""
    return [(line, ids) for line, ids, fetches in mounts_and_fetches(text) if fetches]


def unreadable_steps(text):
    """The instructions this cannot read: a heredoc, an unmatched quote, or a command that runs another command,
    where whether a fetch happens and whether it gets the secret are inside a shell string. They are listed, not
    guessed at: a review measured five valid Dockerfiles of those shapes whose real fetch ran with no secret.

    A heredoc is judged on the whole file, because its body is lines of its own: the `RUN … <<EOT` carries the
    mount and the body carries the command, and neither instruction on its own says a fetch is happening. A `<<`
    in a comment is not a heredoc and does not count -- comments are gone by the time instructions() returns.
    """
    lines = instructions(text)
    unreadable = [line for line, _, fetches in mounts_and_fetches(text) if fetches is None]
    # A heredoc BODY is skipped when the instructions are read, so a fetch written inside one appears in no
    # instruction at all. The raw text is what says it is there, and the instruction that opened the heredoc is
    # what to name.
    heredocs = [line for line in lines if OPENS_HEREDOC.search(line)]
    if heredocs and "fetch-commit" in text:
        unreadable = list(dict.fromkeys(unreadable + heredocs))
    return unreadable


def check_secret_mount(dockerfile, text, token, where):
    """Refuse a build whose Dockerfile and whose library disagree about the token.

    A private library whose fetch step does not mount the secret would fetch with no credential and fail with "not
    authorised", one step away from the message this whole path exists to remove. A library that is NOT private
    whose Dockerfile asks for the mount is the other mistake: a project that asks a build for a credential it was
    never meant to have. BuildKit gives such a RUN an empty mount and says nothing, so neither shows itself.

    The Dockerfile is parsed, not searched: a mention of the mount in a comment is not a mount, `echo
    "fetch-commit"` is not a fetch, a mount on another step does not put the token on the fetch, an id that merely
    starts with ours is another secret, and a mount whose fields are reordered or whose line is continued is still
    a mount. EVERY fetch step must have it, not one of them: a Dockerfile with a mounted fetch and an unmounted
    one would fetch the second with no credential.
    """
    steps = fetch_steps(text)
    bare = [step for step, ids in steps if GIT_TOKEN_SECRET not in ids]
    unreadable = unreadable_steps(text)
    # Parsed mounts only. Looking for the id in the text as well refused three valid public Dockerfiles that
    # mount nothing: one whose heredoc BODY quotes a mount, one that mounts `…-token-other`, and one that names
    # the mount in a comment. A heredoc body is a shell script; a mount is on the RUN line, which is parsed.
    asks = any(GIT_TOKEN_SECRET in ids for _, ids, _ in mounts_and_fetches(text))
    if token and unreadable:
        raise Failed(f"{where} is in infra/private-libraries.tsv, so its fetch must mount the token, and "
                     f"{dockerfile} writes a step this check cannot read:\n    {unreadable[0][:160]}\n"
                     "A heredoc, an unmatched quote, and a command that runs another command (`sh -c \"…\"`) all "
                     "put the fetch inside a string, and whether BuildKit gives THAT fetch the secret cannot be "
                     "read from the instruction. Write the fetch as its own step:\n"
                     f"    RUN {SECRET_MOUNT} fetch-commit $SRC/<name>")
    if token and (bare or not steps):
        why = (f"{dockerfile} has no fetch-commit step at all" if not steps else
               f"a fetch step in {dockerfile} does not mount it: {bare[0][:120]}" if asks else
               f"the fetch step in {dockerfile} does not mount it")
        raise Failed(f"{where} is in infra/private-libraries.tsv, so this build asked its token command for a token "
                     f"for it, but {why}, so that fetch would get no credential. Put the mount on every fetch step:\n"
                     f"    RUN {SECRET_MOUNT} fetch-commit $SRC/<name>")
    if asks and not token:
        raise Failed(f"{dockerfile} mounts the secret {GIT_TOKEN_SECRET}, but {where} is not in "
                     "infra/private-libraries.tsv, so no token is minted for it and no build of it gets a "
                     "credential. A public library is fetched with none: take the mount off.")


def build_project(job, commit, builder, tag, work, token=None):
    """Build the project's Dockerfile on the builder, with network access, into image `tag`.

    `token`, for a library in infra/private-libraries.tsv, goes to docker as the BuildKit secret oss-verify-git-token
    and never as a build argument: a build argument is in `docker history`, a secret is a tmpfs file that exists
    only while the RUN step that mounts it runs. docker reads it out of the environment this process gives it, so it
    is in no file of ours and in no command line either.
    """
    args = ["--build-arg", f"BASE_BUILDER={builder}", "--build-arg", f"REPO={job.repo}", "--build-arg", f"COMMIT={commit}"]
    environment = build_environment()
    if token:
        args += ["--secret", f"id={GIT_TOKEN_SECRET},env={GIT_TOKEN_ENV}"]
        environment[GIT_TOKEN_ENV] = token
    with contextlib.ExitStack() as stack:
        if job.dockerfile:
            checkout = work / "src"
            step(f"clone {job.repo} at {commit}")
            clone(job.repo, commit, checkout, token)
            dockerfile = in_checkout(checkout, job.dockerfile)
            if not dockerfile.is_file():
                raise Failed(f"no Dockerfile at {job.dockerfile} in the repository")
            if not (dockerfile.parent / "build.sh").is_file():
                say(f"note: no build.sh beside {job.dockerfile}: the Dockerfile must create $SRC/build.sh itself")
            where = ["-f", str(dockerfile), str(checkout)]
            say(f"Dockerfile: the repository's own, {job.dockerfile}; the build context is the repository")
        else:
            dockerfile = job.directory / "Dockerfile"
            context = stack.enter_context(sent_context(job.directory, work))
            where = ["-f", str(context / "Dockerfile"), str(context)]
            say(f"Dockerfile: the one beside project.yaml; the build context is projects/{job.name}/")
        check_secret_mount(dockerfile, dockerfile.read_text(encoding="utf-8", errors="replace"), token, job.repo)
        step(f"docker build: the project ({tag}); the network is available")
        if run("docker", "build", "--progress=plain", *args, "-t", tag, *where,
               env=environment, token=token) != 0:
            raise Failed("docker build of the project's Dockerfile failed")


def sources(tag, *, labels):
    """The git checkouts under $SRC in the project image: {path: commit}. `labels`: docker run arguments, work_label()."""
    listing = output("docker", "run", "--rm", "--network=none", *labels, "--entrypoint", "sh", tag, "-c", LIST_SOURCES)
    return dict(line.split(" ", 1) for line in listing.splitlines() if " " in line)


def empty_directory(path, tag, *, labels):
    """Make `path` an empty directory, removing what an earlier root-owned run may have left in it."""
    if path.exists():
        try:
            shutil.rmtree(path)
        except PermissionError:
            run("docker", "run", "--rm", "--network=none", *labels, "-v", f"{path.parent}:/parent", "--entrypoint", "rm",
                tag, "-rf", f"/parent/{path.name}", quiet=True)
    path.mkdir(parents=True)


# The status docker run exits with when it cannot run the container at all.
DOCKER_FAILED = 125
# Where compile_build mounts a base layout tree, read-only, in the container of a development build.
BASE_LAYOUT_MOUNT = "/ov-base-layout"
# Where compile_build mounts the file of a program's environment, read-only, in the container of its build.
PROGRAM_ENV_MOUNT = "/ov-program-env"
# The builder's script that compile_build runs in place of compile for the build of a whole program. It is not compile,
# because the key of the prebuilt CPython runtime holds compile's bytes (infra/base-builder/compile-program).
COMPILE_PROGRAM = "/usr/local/lib/oss-verify/compile-program"


def compile_build(tag, build, sanitizer, out, ubsan=None, *, labels, record=False, layout=False, base_layout=None,
                  program_env=None):
    """Run `compile` for one build in a fresh container with no network, its $OUT mounted at `out`. `ubsan`, if given,
    is (checks, left out[, left out of C compiles]): the UBSan checks of the build, those that trap mode leaves out,
    and those that its C compiles leave out. `labels`: docker run arguments for the container, work_label(). With
    `record`, compile records each fuzz target's link in $OUT/.records/ for the checks of the binaries
    (src/oss_verify/check_links.py); the binaries are the same. With `layout`, which implies `record`, each record also
    holds the functions its link wraps and, for an append link, where the append mode put each .text input section
    (OV_LAYOUT=1), as infra/base-builder/layout.py collect needs. `base_layout`, which implies `layout`, is a layout
    tree (layout.py collect), mounted read-only at BASE_LAYOUT_MOUNT and named by OV_BASE_LAYOUT: the build is a
    development build, and each link with an entry there for its build and target is an append link
    (infra/base-builder/link-fuzz-target), which keeps each function whose code did not change at its base address.
    `program_env`, a path on the host, makes the build that of a whole program: it is a file of NUL-ended NAME=value
    entries, the toolchain image's own environment (toolchain_environment), mounted read-only at PROGRAM_ENV_MOUNT and
    named by OV_PROGRAM_ENV. The container then runs COMPILE_PROGRAM in place of compile, which runs build.sh in that
    environment, with SRC, WORK, OUT and HOME added. Such a build gets none of the settings above (`ubsan`, `record`,
    `layout`, `base_layout`)."""
    step(f"compile: the {build} build (SANITIZER={sanitizer}), with no network")
    empty_directory(out, tag, labels=labels)
    owner = f"{os.getuid()}:{os.getgid()}"
    # The number of parallel jobs, if set here, for recipes that read it; it does not change the bytes.
    jobs = ["-e", "OFT_MAKE_JOBS"] if os.environ.get("OFT_MAKE_JOBS") else []
    checks = []
    script = "compile"
    if program_env is not None:
        checks = ["-v", f"{program_env}:{PROGRAM_ENV_MOUNT}:ro", "-e", f"OV_PROGRAM_ENV={PROGRAM_ENV_MOUNT}"]
        script = COMPILE_PROGRAM
    else:
        if ubsan and "undefined" in sanitizer:
            checks = ["-e", f"OV_UBSAN_CHECKS={','.join(ubsan[0])}", "-e", f"OV_UBSAN_EXCLUDE={','.join(ubsan[1])}"]
            if len(ubsan) > 2 and ubsan[2]:
                checks += ["-e", f"OV_UBSAN_C_EXCLUDE={','.join(ubsan[2])}"]
        layout = layout or base_layout is not None
        if record or layout:
            checks += ["-e", "OV_RECORD=1"]
        if layout:
            checks += ["-e", "OV_LAYOUT=1"]
        if base_layout is not None:
            checks += ["-v", f"{base_layout}:{BASE_LAYOUT_MOUNT}:ro", "-e", f"OV_BASE_LAYOUT={BASE_LAYOUT_MOUNT}"]
    command = ["docker", "run", "--rm", "--init", "--network=none", *labels, "-e", f"SANITIZER={sanitizer}",
               "-e", f"OV_OWNER={owner}", *jobs, *checks, "-v", f"{out}:/out", tag, script]
    code = run(*command)
    if code == DOCKER_FAILED:
        # docker run itself failed (the daemon could not start the container), not the build: once more, afresh.
        say(f"docker run exited {DOCKER_FAILED}: starting the {build} build again")
        empty_directory(out, tag, labels=labels)
        code = run(*command)
    if code != 0:
        raise Failed(f"{script} exited {code} in the {build} build")


def oss_verify_state(job):
    """This repository's commit, and whether what decides the bytes (src/, infra/, seeds/, the project's directory)
    differs from it. None outside a git checkout."""
    inside = job.directory.is_relative_to(ROOT)
    try:
        commit = output("git", "-C", str(ROOT), "rev-parse", "HEAD").strip()
        paths = ["src", "infra", "seeds", *([str(job.directory.relative_to(ROOT))] if inside else [])]
        changed = output("git", "-C", str(ROOT), "status", "--porcelain", "--", *paths).strip()
    except (Failed, OSError):
        return None
    # A project directory outside this repository is not part of its commit.
    return {"commit": commit, "modified": bool(changed) or not inside}
