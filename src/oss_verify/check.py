# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
# Modified 2026 by Theorem Labs, PBC: builds a project's fuzz targets for OSS Verify (each build compiled with no
# network, the fuzz targets found by their symbol table, a build manifest written), with --twice and --lock; the
# virtual machine mode (--qemu) is not ported.
"""
Build a project's fuzz targets (or the whole programs that it lists) the way we do, collect the binaries, and write the
build manifest.

    oss-verify check <name>                    build projects/<name>: every build its project.yaml asks for
    oss-verify check --build asan <name>       only some builds (repeat --build; plain, ubsan, asan, asan-ubsan); out/
                                               then holds only these builds' binaries
    oss-verify check --twice <name>            compile twice in fresh containers from one prepared image, then compare
    oss-verify check --lock <file> <name>      compare with a lock: a manifest from an earlier check, or a harness.yaml
                                               (repeat --lock to compare with several, such as one harness.yaml each)
    oss-verify check --toolchain <image> <name>
                                               build FROM this toolchain image, not the lock's or the newest
    oss-verify check --no-shell <name>         stop after the build instead of opening a shell
    oss-verify check --summary <file> <name>   also write the binaries of the first build as a Markdown table to <file>
    oss-verify check --checks <file> <name>    then measure what the fuzz targets' checks catch, and check every binary,
                                               and write it as Markdown to <file>: which abort() checks no seed input
                                               reaches, which breakage patches (project.yaml's mutants) no seed input
                                               catches (src/oss_verify/check_checks.py), and the four checks of each
                                               binary (src/oss_verify/check_binaries.py). A program has its ELF check
                                               alone: the other checks are for fuzz targets
    oss-verify check --layout-out <dir> <name> also record each fuzz target's link, and write the layout tree of the
                                               first build to <dir>: for each build and fuzz target, its linker map,
                                               the digest and calls of each input section, and its binary's sections,
                                               segments and symbols (python3 infra/base-builder/layout.py collect).
                                               <dir> must be new or an empty directory, and not in the base layout
    oss-verify check --base-layout <base> --layout-out <dir> <name>
                                               a development build, in append mode: each function whose code did not
                                               change keeps the address it has in the layout tree <base> (an earlier
                                               run's --layout-out), and each other one goes into a hole or at the end
                                               of .text. Its binaries are never pins. Then
                                               python3 infra/base-builder/layout.py check <base> <dir> compares the
                                               two layout trees: each function that kept its code kept its address,
                                               or moved for a cause the trees show
    oss-verify check --print-toolchain <name>  print the toolchain image `oss-verify check <name>` builds FROM, and
                                               build nothing

It runs these steps:

    1. Check projects/<name>/ against the enrollment rules (oss-verify validate).
    2. For a library in infra/private-libraries.tsv, and for no other, run the command in
       OSS_VERIFY_GIT_TOKEN_COMMAND for a token for that one repository and this one build. That command must mint
       it read-only and for that repository alone; nothing here can check that it did. With no command,
       infra/github-read-token stops the build. Every other library is read with no credential at all, as it always
       has been.
    3. Resolve repo#ref to a full commit id (git ls-remote), unless the ref is one. With --lock, the lock's commit.
    4. Unless step 5 takes the project image from an accepted entry, prepare the builder image (infra/base-builder,
       FROM a toolchain image: the lock's, with --lock; else the newest for the project's language in
       infra/toolchains.tsv, docs/build-contract.md, "Toolchains"). With OSS_VERIFY_PREPARED_STORE=1, which turns
       reuse of prepared images on, pull the image of the same inputs instead, by its digest, when the accepted file
       that OSS_VERIFY_PREPARED_ACCEPTED names holds an entry of its tag and input hash.
       .github/scripts/prepared-images-verify writes that file, and lists in it only a digest that the publisher on
       main attested and whose label is that input hash (docs/build-contract.md, "Prepared images"). Else build it
       here.
    5. Prepare the project image the same way: from an accepted entry of its own tag and input hash, whose builder
       is the publisher's, and manifest.yaml then names no builder image; else build the project's Dockerfile on the
       builder with --build-arg COMMIT=<commit> (and REPO, BASE_BUILDER).
       The network is available. The build context is projects/<name>/, or your repository at that commit if
       dockerfile: is set. A private library is never taken from a prepared image: its token goes with the build as
       the BuildKit secret oss-verify-git-token, which its Dockerfile mounts on the fetch step; it is in no build
       argument, no layer and no log.
    6. Run `compile` once per build, each in a fresh container with no network (docker run --network=none). With
       --checks, the first build also records each fuzz target's link (infra/base-builder/link-fuzz-target). With
       --layout-out, each build records them, with the functions each link wraps (OV_LAYOUT=1). With --base-layout,
       each container also gets the base layout tree, read-only, as OV_BASE_LAYOUT, and each link with an entry there
       for its build and fuzz target is an append link: a development build, whose binaries are never pins. A project
       that lists programs has the plain build alone, which the builder's compile-program runs in place of compile:
       its build.sh runs in the environment of the toolchain image itself (its own ENV, with SRC, WORK, OUT and
       HOME=/tmp), with no record: the link records are for fuzz targets.
    7. Find the fuzz targets: executables in $OUT whose symbol table defines LLVMFuzzerTestOneInput, present in every
       build (or those fuzz_targets lists). Collect each one's published (stripped) bytes as
       out/<target>/<target>.<build>, and read the size of its .text section and whether it is statically linked (no
       PT_INTERP or PT_DYNAMIC program header). For a project that lists programs, take each program that
       project.yaml lists, and the link map that its entry names, from the plain build's $OUT instead: the file as the
       build wrote it, nothing stripped, as out/<name>/<name> and out/<name>/<link map>. Stop, with exit code 1, if
       $OUT does not hold one, or if a listed file is not an executable ELF file.
    8. Write manifest.yaml: the repository, ref and commit, this repository's commit, the builder (none for an
       accepted project image) and the toolchain image it was built FROM, the git checkouts in the image, and the
       file, size and SHA-256 of every target in every build, with the .text size and linkage of each one (and, for
       a program, the mark kind: program and the SHA-256 of its link map). List each binary with these values; stop
       if one is not statically linked. Then compare each program with the SHA-256 that project.yaml pins: a program
       that is not that file is named, and the exit code is 3, but the check goes on.
    9. With --layout-out, write the layout tree of the build to <dir> (python3 infra/base-builder/layout.py collect,
       on the $OUT in raw/ of each build of this run alone); stop, with exit code 1, if it cannot be written, though
       the build succeeded. Before anything is built, a <dir> that is there and is not an empty directory, or that is
       or lies in the base layout, is refused: the tree must hold this build's fuzz targets alone, because
       python3 infra/base-builder/layout.py check <base> <dir>, which compares two layout trees, a base and an append
       build, compares each entry that both hold. A project that lists programs refuses --layout-out and
       --base-layout, because it has no link record.
   10. With --twice, compile each selected build again in fresh network-disabled containers from the same project
       image (steps 6 to 7), with separate writable state and empty output. Compare every published binary, program
       and program link map, then add the rebuild block to manifest.yaml: this host, the time, the same builder and
       project image, each second compilation's file, size and SHA-256 (and the SHA-256 of each program's link map),
       and result: identical or differs. Image preparation, its downloads and Dockerfile reproducibility are not
       compared. With --layout-out, the second round records its links, and with --base-layout it is an append build
       too. The layout tree is the first round's. For a project that lists programs, the log then holds the SHA-256 of
       each program of the second round, as `second build: out/<name>/<name> sha256 <value>`.
   11. With --checks, check each binary (src/oss_verify/check_binaries.py; docs/build-contract.md, "The checks of the
       binaries"): its ELF header and instructions, its system calls against the process model of the published
       proofs, its quiet twin, and the code it links uninstrumented. Write the results into manifest.yaml (each
       build's uninstrumented list, and the binary_checks block). Then measure the fuzz targets' checks on their seed
       inputs (src/oss_verify/check_checks.py; docs/build-contract.md, "The checks of a fuzz target"). A program has
       its ELF check alone: no fuzz driver runs it, so its other results are not-run or plain, and none of the
       fuzz targets' checks run for it. What --checks finds changes no exit code.
   12. Open a shell in the project image with no network and out/ at /out, unless --no-shell.

Everything is kept in ~/.cache/oss-verify-check/<name>, or in --dir if given. Each run replaces out/ there, so the
binaries of an earlier run's other builds are gone after a run with --build.

When it ends, however it ends (Ctrl-C, SIGTERM and SIGHUP among them), it removes each container it started that is
still there: a container outlives its docker run client. Its containers keep no log on the Docker host.

Security note: the project's Dockerfile is built with network access, as `docker build` would. Check a project from
someone you don't trust on a machine with nothing to lose.

Exit codes: 0 if the project builds (and, with --twice or --lock, every byte matches, and every program is the file
that project.yaml pins); 1 if it does not build, or if the layout tree of --layout-out cannot be written; 2 if
projects/<name>/ breaks the enrollment rules, a fuzz target or a program is not statically linked, or the options are
wrong (such as --base-layout with no --layout-out, a --layout-out that is not new or empty, or --layout-out or
--base-layout for a project that lists programs); 3 if it builds but the bytes differ (--twice or --lock), or a
program is not the file that project.yaml pins.

Requires git, Docker (with the toolchain image available) and PyYAML (on Ubuntu, apt install python3-yaml).
"""
import argparse
import contextlib
import datetime
import importlib.util
import os
import pathlib
import socket
import subprocess
import sys

from . import check_binaries
from . import check_build
from . import check_checks
from . import manifest
from . import prepared
from . import validate
from .check_build import Failed, Job, say, step

DIFFERENT = 3
# The bytes of a target name that the step summary shows as they are. Every other byte is shown as %XX.
MARKDOWN_NAME = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._+-")


def load(project):
    """Validate a project and return its Job. Exit with code 2 if it breaks the enrollment rules.

    `project` is either a name under projects/ or the path of a directory containing a project.yaml.
    """
    directory = pathlib.Path(project)
    if not (directory / "project.yaml").exists() and len(directory.parts) == 1:
        directory = validate.PROJECTS / project
    directory = directory.absolute()
    problems, warnings, _ = validate.check_project(directory)
    if problems:
        for problem in problems:
            print(validate.printable(f"{directory.name}: {problem}"), file=sys.stderr)
        sys.exit(2)
    for warning in warnings:
        say(f"{directory.name}: warning: {warning}")

    config = validate.load(directory)
    if config["language"] not in validate.BUILT_TODAY:
        sys.exit(f"oss-verify check: {directory.name} is in {config['language']}, which the builder cannot build yet "
                 "(docs/project-yaml.md#language)")
    repo, _, ref = config["repo"].partition("#")
    beside = {path.name for path in directory.iterdir()}
    # A seeded project (primary_contact n/a) may have no build files yet: oss-verify validate only warns about it, and
    # there is nothing to build. Like a language with no builder yet, that is not a broken enrollment rule: exit 1.
    if "Dockerfile" not in beside and config.get("dockerfile") is None:
        sys.exit(f"oss-verify check: {directory.name} has no Dockerfile, beside project.yaml or as dockerfile:, so "
                 "there is nothing to build (a seeded project)")
    return Job(
        name=directory.name,
        directory=directory,
        repo=repo,
        ref=ref,
        dockerfile="" if "Dockerfile" in beside else config["dockerfile"],
        builds=validate.builds_of(config),
        fuzz_targets=config.get("fuzz_targets"),
        # The checks in effect, if the project changes the default: the default, less what it removes, with what it adds.
        ubsan_checks=validate.ubsan_checks_in_effect(config) if config.get("ubsan_checks") is not None else None,
        language=config["language"],
        mutants=config.get("mutants"),
        programs=config.get("programs"),
    )


def toolchain_for(project):
    """The toolchain image that `oss-verify check <project>`, with no --lock or --toolchain, builds FROM: the newest for
    the project's language. For a project that it refuses before it builds anything (one that breaks the enrollment
    rules, one in a language with no builder or no toolchain yet, or a seeded project with no build files yet), the
    newest for C in infra/toolchains.tsv, so that the caller still has an image to pull."""
    try:
        # load() prints its warnings on standard output, which holds only the image here.
        with contextlib.redirect_stdout(sys.stderr):
            job = load(project)
        return check_build.newest_toolchain(job.language)
    except (SystemExit, Failed):
        print(f"oss-verify check refuses {project} before it builds anything: the newest C toolchain "
              "(infra/toolchains.tsv)", file=sys.stderr)
        return check_build.newest_toolchain()


def ubsan_settings(job, toolchain):
    """(checks, left out, left out of C compiles) for the UBSan builds on this toolchain, or None for its fixed flags.
    The checks keep those of validate.TRAP_EXCEPTIONS that they name, which the toolchain makes through its trap-only
    handler in the ubsan build (infra/base-builder/toolchain.sh); those they do not name are left out.
    Exit with code 2 if the project sets ubsan_checks and the toolchain keeps the release's fixed flags."""
    if check_build.ubsan_mode(toolchain) == "fixed":
        if job.ubsan_checks is not None:
            print(f"{job.name}: project.yaml sets ubsan_checks, but the toolchain {toolchain} keeps the release's "
                  "fixed UBSan flags. Leave out ubsan_checks, or build with a toolchain whose row in "
                  "infra/toolchains.tsv says checks (docs/project-yaml.md#ubsan_checks).",
                  file=sys.stderr)
            sys.exit(2)
        return None
    checks = job.ubsan_checks or validate.default_ubsan_checks(job.language)
    # As OSS-Fuzz does, a c++ project's C compiles leave out function (those of a c or python project do not have it).
    c_left_out = [check for check in validate.C_COMPILE_EXCLUDED if check in checks] if job.language == "c++" else []
    return (list(checks), sorted(set(validate.TRAP_EXCEPTIONS) - set(checks)), c_left_out)


def prepare(job, commit, work, toolchain, token=None):
    """Prepare one project image, from the accepted prepared image of the same inputs when reuse is on
    (src/oss_verify/prepared.py). Record its tag in the work directory before building so failed builds remain
    eligible for cleanup. Return the id of the builder that it is built on, None for an accepted image, and its tag."""
    tag = check_build.project_tag(job, commit, check_build.builder_tag(toolchain), work)
    check_build.record_image(work / check_build.IMAGES, tag)
    return prepared.prepare(job, commit, work, toolchain, tag, token=token), tag


@contextlib.contextmanager
def taken_from_out(what):
    """Raise Failed for an OSError of the block, a read or a copy of a file of $OUT after the compiles: for example of a
    file that build.sh left unreadable, or of a full disk. The message names `what` the block takes, and the reason."""
    try:
        yield
    except OSError as error:
        raise Failed(f"{what} cannot be taken from $OUT: {error}") from None


def build_programs(job, tag, work, toolchain, home):
    """Compile the plain build of a project that lists programs, and collect them into work/out. build.sh runs in the
    environment of the toolchain image `toolchain` alone (check_build.toolchain_environment). Its entries go to
    work/program-env, each ended by a NUL byte, and the builder's compile-program reads that file
    (check_build.COMPILE_PROGRAM). The build has no record, no layout and no UBSan setting.

    Return (targets, entries): the programs' names, in the order of project.yaml, and the entries that
    manifest.collect_programs gives. Raise Failed if the environment cannot be read, if collect_programs finds a
    problem, or if a file of $OUT cannot be read or copied (an OSError, for example of a file that build.sh left
    unreadable, or of a full disk)."""
    work.mkdir(parents=True, exist_ok=True)
    program_env = work / "program-env"
    program_env.write_bytes("".join(f"{entry}\0" for entry in check_build.toolchain_environment(toolchain)).encode())
    raw = work / "raw" / "plain"
    check_build.compile_build(tag, "plain", validate.BUILDS["plain"], raw, labels=check_build.work_label(home),
                              program_env=program_env)
    step("find the programs")
    with taken_from_out("the programs"):
        entries, problems = manifest.collect_programs(raw, job.programs, work / "out")
    if problems:
        raise Failed("\n  ".join(["the programs are not right:", *problems]))
    return [program["file"] for program in job.programs], entries


def compile_all(job, tag, work, toolchain, home, record=False, layout=False, base_layout=None):
    """Compile each selected build from `tag` in fresh containers and collect (targets, entries) into work/out.

    A project that lists programs (job.programs) has one build, which build_programs makes: it takes none of `record`,
    `layout` and `base_layout`, and its targets are the programs. Raise Failed if any step fails. An OSError of the
    steps that read $OUT after the compiles, for example of a file that build.sh left unreadable, is Failed too."""
    if job.programs is not None:
        return build_programs(job, tag, work, toolchain, home)
    ubsan = ubsan_settings(job, toolchain)
    raw = {}
    for build in job.builds:
        raw[build] = work / "raw" / build
        check_build.compile_build(tag, build, validate.BUILDS[build], raw[build], ubsan,
                                  labels=check_build.work_label(home), record=record, layout=layout,
                                  base_layout=base_layout)

    step("find the fuzz targets")
    with taken_from_out("the fuzz targets"):
        found = {build: manifest.discover(directory) for build, directory in raw.items()}
    targets, problems = manifest.resolve_targets(found, job.fuzz_targets)
    for build, names in found.items():
        say(f"{build}: {', '.join(names) or 'no fuzz target'}")
    with taken_from_out("the fuzz targets"):
        entries, missing = manifest.collect(raw, targets, work / "out")
    if problems or missing:
        raise Failed("\n  ".join(["the fuzz targets are not right:", *problems, *missing]))
    return targets, entries


def layout_module():
    """infra/base-builder/layout.py, loaded as a module. It is the builder's own file and no module of this package:
    the builder image is built from infra/base-builder alone, and its append links run it there."""
    spec = importlib.util.spec_from_file_location("layout", check_build.BUILDER_DIR / "layout.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_layout(raw, out, builds):
    """Write the layout tree `out` of the builds `builds` in `raw`, each a $OUT whose links compile recorded with
    OV_LAYOUT=1 (infra/base-builder/layout.py collect); a directory of `raw` that another run left there is not read.
    Raise Failed if it cannot."""
    layout = layout_module()
    try:
        layout.collect(str(raw), str(out), builds)
    except (layout.LayoutError, OSError) as error:
        raise Failed(f"layout.py collect: {error}") from None


def new_or_empty(path):
    """Whether nothing is at `path`, or an empty directory."""
    try:
        return not os.path.lexists(path) or (path.is_dir() and not any(path.iterdir()))
    except OSError:
        return False


def shell(tag, out, home):
    """Open bash in the project image, as compile sees it, with no network and the collected binaries at /out."""
    say(f"\n── a shell in {tag}, with no network; /out holds the binaries collected. exit or Ctrl-D ends it ──\n")
    container = ["--rm", "-i", "--init", "--network", "none", *check_build.work_label(home), "-v", f"{out}:/out:ro"]
    if sys.stdin.isatty():
        container.append("-t")
    subprocess.call(["docker", "run", *container, tag, "bash"])


def text_size(layout):
    """A binary's .text size, with thousands separators, or unknown."""
    return "unknown" if layout["text_bytes"] is None else f"{layout['text_bytes']:,}"


def markdown_name(name):
    """A target name as Markdown code. A pull request chooses it, so every byte but A-Z a-z 0-9 . _ + - is shown as
    %XX: no name can end the code span, split the table row or become markup."""
    encoded = "".join(chr(byte) if byte in MARKDOWN_NAME else f"%{byte:02X}" for byte in os.fsencode(name))
    return f"`{encoded}`"


def summary_table(targets, builds, entries, layouts):
    """A Markdown table with one row for each binary: target, build, file bytes, .text bytes, and whether it is static."""
    rows = ["| target | build | file bytes | `.text` bytes | static |", "|---|---|---:|---:|---|"]
    for target in targets:
        for build in builds:
            layout = layouts[target][build]
            static = {True: "yes", False: "no"}.get(layout["static"], "unknown")
            rows.append(f"| {markdown_name(target)} | {build} | {entries[target][build]['bytes']:,} | "
                        f"{text_size(layout)} | {static} |")
    return "\n".join(rows) + "\n"


def programs_report(programs):
    """The section of the --checks report for the fuzz targets' checks, for a project that lists the programs
    `programs`: it names each one, and says that the checks of a fuzz target do not run for it."""
    lines = ["### The checks of the fuzz targets", ""]
    lines += [f"- {check_checks.code(name)}: its checks (the coverage build, the seed runs, the abort() checks and the "
              "breakages) do not run for a program." for name in programs]
    return "\n".join([*lines, ""])


def main(argv=None):
    parser = argparse.ArgumentParser(prog="oss-verify check", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("project", help="a name under projects/, or the path of a directory with a project.yaml")
    parser.add_argument("--build", action="append", choices=list(validate.BUILDS), help="only this build (repeatable)")
    parser.add_argument("--twice", action="store_true",
                        help="Compile each selected build twice in fresh containers from one prepared project image "
                             "and compare the published binaries, programs and link maps.")
    parser.add_argument("--lock", type=pathlib.Path, action="append",
                        help="compare with this lock (a manifest or a harness.yaml); repeatable")
    parser.add_argument("--toolchain", help="build FROM this toolchain image (default: the lock's, else the newest)")
    parser.add_argument("--no-shell", action="store_true", help="stop after the build")
    parser.add_argument("--summary", type=pathlib.Path,
                        help="also write the binaries of the first build to this file, as a Markdown table")
    parser.add_argument("--checks", type=pathlib.Path,
                        help="then measure what the fuzz targets' checks catch, and write it to this file as Markdown")
    parser.add_argument("--checks-budget", type=int, default=check_checks.BUDGET_MINUTES, metavar="MINUTES",
                        help="the most time the breakages of --checks may take together (default: %(default)s)")
    parser.add_argument("--dir", type=pathlib.Path, help=f"where to work (default: {check_build.CACHE}/<name>)")
    parser.add_argument("--print-toolchain", action="store_true",
                        help="print the toolchain image the build is FROM, and build nothing (exit 0)")
    parser.add_argument("--layout-out", type=pathlib.Path, metavar="DIR",
                        help="record each fuzz target's link, and write the layout tree of the first build to DIR "
                             "(infra/base-builder/layout.py collect), which must be new or an empty directory, and "
                             "not in --base-layout")
    parser.add_argument("--base-layout", type=pathlib.Path, metavar="DIR",
                        help="a development build: each function whose code did not change keeps the address it has "
                             "in the layout tree DIR (an earlier --layout-out); its binaries are never pins. Needs "
                             "--layout-out")
    options = parser.parse_args(argv)
    if options.base_layout is not None:
        if options.layout_out is None:
            parser.error("--base-layout needs --layout-out: `python3 infra/base-builder/layout.py check BASE NEW` "
                         "compares the base layout tree with the append build's own, which --layout-out writes")
        options.base_layout = options.base_layout.resolve()
        if not options.base_layout.is_dir():
            parser.error(f"--base-layout {options.base_layout} is not a directory")
    if options.layout_out is not None:
        # The tree must hold this build's fuzz targets alone: layout.py check compares each entry that both trees hold.
        if options.base_layout is not None and options.layout_out.resolve().is_relative_to(options.base_layout):
            parser.error(f"--layout-out {options.layout_out} is the --base-layout directory or lies in it: the "
                         "append build's layout tree would be written into its base")
        if not new_or_empty(options.layout_out):
            parser.error(f"--layout-out {options.layout_out} is there and is not an empty directory: the layout tree "
                         "it gets must hold only this build's fuzz targets, as `python3 infra/base-builder/layout.py "
                         "check BASE NEW` compares each entry the two trees hold")
    # Each build of a run with --layout-out records its links, with what layout.py collect needs (OV_LAYOUT=1).
    with_layout = options.layout_out is not None

    if options.print_toolchain:
        print(toolchain_for(options.project))
        return 0

    job = load(options.project)
    if job.programs is not None and with_layout:
        parser.error("--layout-out and --base-layout record the links of each fuzz target "
                     "(infra/base-builder/link-fuzz-target), and the build of a program makes none: this project "
                     "lists programs")
    if options.build:
        unknown = [build for build in options.build if build not in job.builds]
        if unknown:
            sys.exit(f"oss-verify check: {job.name} has no {', '.join(unknown)} build (it has {', '.join(job.builds)})")
        job.builds = [build for build in job.builds if build in options.build]
    work = (options.dir or check_build.CACHE / job.name).absolute()
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    (work / check_build.IMAGES).unlink(missing_ok=True)  # the tags of this run's images only

    pins, locked, locked_toolchain = None, None, None
    for lock in options.lock or []:
        try:
            commit, more, image = manifest.load_lock(lock)
        except manifest.LockError as error:
            sys.exit(f"oss-verify check: {error}")
        if commit and locked and commit != locked:
            sys.exit(f"oss-verify check: the locks name two commits, {locked} and {commit}")
        if image and locked_toolchain and image != locked_toolchain:
            sys.exit(f"oss-verify check: the locks name two toolchains, {locked_toolchain} and {image}")
        for (target, build), pin in more.items():
            previous = (pins or {}).get((target, build))
            if previous is not None and previous["sha256"] != pin["sha256"]:
                sys.exit(f"oss-verify check: the locks name two sha256 values for {target}.{build}: "
                         f"{previous['sha256']} and {pin['sha256']}")
        locked = commit or locked
        locked_toolchain = image or locked_toolchain
        pins = {**(pins or {}), **more}
    try:
        toolchain = options.toolchain or locked_toolchain or check_build.newest_toolchain(job.language)
        languages = check_build.languages_of(toolchain)
    except Failed as failure:
        sys.exit(f"oss-verify check: {failure}")
    if languages is not None and job.language not in languages:
        sys.exit(f"oss-verify check: the toolchain {toolchain} builds {', '.join(languages)}, not {job.language} "
                 "(infra/toolchains.tsv)")
    why = "--toolchain" if options.toolchain else "the lock's" if locked_toolchain else f"the newest for {job.language}"
    try:
        ubsan_settings(job, toolchain)  # before anything is fetched or built: it exits if the toolchain refuses them
    except Failed as failure:
        sys.exit(f"oss-verify check: {failure}")

    try:
        # A library in infra/private-libraries.tsv, and no other, is fetched with a credential: one token, from the
        # token command run here for this build alone, which must make it read-only and narrowed to that one
        # repository. No token is asked for any other project, so a public build takes the no-credential path it
        # has always taken and never waits on a token service.
        token = None
        why_private = check_build.private_reason(job.repo)
        if why_private is not None:
            step(f"ask the token command for a read-only token for {check_build.normalised_repo(job.repo)}")
            token = check_build.mint_token(job.repo)
            say(f"infra/private-libraries.tsv: {why_private}")
            say("the token command must make the token read-only and for this repository and this build only; "
                "the token goes to docker build as the secret oss-verify-git-token, and is in no build argument, "
                "no layer, no manifest and no log")
        if locked:
            commit = locked
            step(f"build {job.repo} at locked commit {commit}")
        else:
            step(f"resolve {job.repo}" + (f"#{job.ref}" if job.ref else " (default branch)"))
            commit = check_build.resolve(job.repo, job.ref, token)
            say(f"{job.ref or 'the default branch'} is {commit}")
        say(f"toolchain: {toolchain} ({why})")
        builder_image, tag = prepare(job, commit, work, toolchain, token=token)
        targets, entries = compile_all(
            job, tag, work, toolchain, work, record=bool(options.checks), layout=with_layout,
            base_layout=options.base_layout)
    except Failed as failure:
        say(f"\nBUILD FAILED: {failure}")
        return 1

    layouts = manifest.layouts(work / "out", entries)
    # The names of the targets that are programs, and the record of each program's link map (read from out/).
    programs = targets if job.programs is not None else []
    link_maps = manifest.link_maps(work / "out", job.programs or [])
    data = manifest.manifest(
        project=job.name, repo=job.repo, ref=job.ref, commit=commit, oss_verify=check_build.oss_verify_state(job),
        builder={"toolchain": toolchain, "image": builder_image, "project_image": check_build.image_id(tag)},
        sources=check_build.sources(tag, labels=check_build.work_label(work)), builds=job.builds, targets=targets,
        entries=entries, layouts=layouts, programs=programs, link_maps=link_maps,
    )
    manifest.write_manifest(work / "manifest.yaml", data)
    step("built")
    for target in targets:
        for build in job.builds:
            entry, layout = entries[target][build], layouts[target][build]
            linkage = {True: "static", False: "dynamic"}.get(layout["static"], "unknown")
            say(f"  out/{target}/{entry['file']:<40} {entry['bytes']:>10,} bytes  {text_size(layout):>10} .text  "
                f"{linkage:<7}  sha256 {entry['sha256']}")
    say(f"manifest: {work / 'manifest.yaml'}")
    if options.summary:
        options.summary.write_text(summary_table(targets, job.builds, entries, layouts), encoding="utf-8")
    not_static = [(f"out/{target}/{entries[target][build]['file']}", layouts[target][build]["static"])
                  for target in targets for build in job.builds if layouts[target][build]["static"] is not True]
    kind = "a program" if job.programs is not None else "a fuzz target"
    for binary, static in not_static:
        why = "is dynamically linked" if static is False else "has program headers that cannot be read"
        print(validate.printable(f"{job.name}: {binary} {why}: {kind} must be statically linked (no PT_INTERP "
                                 "or PT_DYNAMIC program header)"), file=sys.stderr)
    if not_static:
        return 2

    # A program that is not the file that project.yaml pins makes the exit code 3. The check goes on: with --twice it
    # still records whether the two builds are the same, and a second build that fails still comes after this message.
    code = 0
    for program in job.programs or []:
        name, built = program["file"], entries[program["file"]]["plain"]
        if built["sha256"] != program["sha256"]:
            say("\nNOT THE PINNED PROGRAM")
            print(validate.printable(f"{job.name}: program {name}: the build wrote sha256 {built['sha256']} "
                                     f"({built['bytes']} bytes) FROM the toolchain {toolchain}, and project.yaml pins "
                                     f"{program['sha256']}"), file=sys.stderr)
            code = DIFFERENT

    if with_layout:
        step(f"--layout-out: the layout tree of the build, in {options.layout_out}")
        try:
            write_layout(work / "raw", options.layout_out, job.builds)
        except Failed as failure:
            say(f"\nTHE LAYOUT TREE WAS NOT WRITTEN, though the build itself succeeded: {failure}")
            return 1
        say(f"layout tree: {options.layout_out}")

    if options.twice:
        try:
            step("--twice: compile again in fresh containers from the same project image")
            targets_again, again = compile_all(
                job, tag, work / "twice", toolchain, work, layout=with_layout, base_layout=options.base_layout)
        except Failed as failure:
            say(f"\nTHE SECOND COMPILATION FAILED: {failure}")
            return 1
        # The rebuild block is written only now, after the comparison, and also when the builds differ.
        data["rebuild"], differences, _ = manifest.rebuild(
            entries, again, targets_again, host=socket.gethostname(),
            at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            builder=data["builder"], builds=job.builds, programs=programs,
            link_maps=(link_maps, manifest.link_maps(work / "twice" / "out", job.programs or [])))
        manifest.write_manifest(work / "manifest.yaml", data)
        say(f"manifest: {work / 'manifest.yaml'}, with the rebuild block (result: {data['rebuild']['result']})")
        if differences:
            say("\nDIFFERENT: the second fresh compilation from the same project image differs:\n  "
                + "\n  ".join(differences))
            code = DIFFERENT
        else:
            say("\nTwo fresh compilations from one prepared project image produced identical published binaries, "
                "programs and link maps.")
        if job.programs is not None:
            # The log holds the SHA-256 of each program of the second build; the first build's are listed above.
            for target in targets_again:
                for build in job.builds:
                    entry = again[target][build]
                    say(f"second build: out/{target}/{entry['file']} sha256 {entry['sha256']}")
    if pins is not None:
        differences, extras, matched = manifest.compare(entries, pins, job.builds)
        if extras:
            say("\nnot in the lock (not compared):\n  " + "\n  ".join(extras))
        if differences:
            say(f"\nDIFFERENT FROM THE LOCK ({', '.join(map(str, options.lock))}):\n  " + "\n  ".join(differences))
            code = DIFFERENT
        elif matched:
            say(f"\nmatches the lock: all {matched} binaries it pins for these builds are byte for byte the same")
        else:
            say(f"\nTHE LOCK PINS NONE OF THESE BUILDS ({', '.join(map(str, options.lock))})")
            code = DIFFERENT

    if options.checks:
        # The checks of the binaries, into the manifest: per build, the uninstrumented list in the harness.yaml shape,
        # and the four results in its binary_checks block.
        try:
            if job.programs is None:
                block, uninstrumented, libc = check_binaries.binary_checks(
                    job, tag, toolchain, targets, entries, data["sources"], work, labels=check_build.work_label(work))
            else:
                # No link record, no container and no qemu: the ELF check alone, on each program as it was built.
                block, uninstrumented, libc = check_binaries.program_checks(job, targets, entries, work), {}, {}
            for target, by_build in uninstrumented.items():
                for build, listing in by_build.items():
                    # No list where the check could not make a whole one: the facts must never say that a build links
                    # less uninstrumented code than it does, and the schema asks for at least one entry.
                    if listing:
                        data["targets"][target]["builds"][build]["uninstrumented"] = listing
            data["binary_checks"] = block
            manifest.write_manifest(work / "manifest.yaml", data)
            binaries = check_binaries.report(block, uninstrumented, job.builds, libc, programs=programs)
        # Any error: the step must never change oss-verify check's exit status.
        except Exception as failure:
            binaries = ("### The checks of the binaries\n\n`oss-verify check --checks` could not run them: "
                        f"{check_checks.code(f'{type(failure).__name__}: {failure}', 1500)}\n")
        try:
            if job.programs is None:
                report = check_checks.checks(job, tag, targets, work, work / "raw",
                                             labels=check_build.work_label(work), ubsan=ubsan_settings(job, toolchain),
                                             budget=options.checks_budget)
            else:
                # The coverage build, the seed runs, the abort() checks and the breakages are for fuzz targets.
                report = programs_report(targets)
        # Any error: the step must never change oss-verify check's exit status.
        except Exception as failure:
            report = ("### The checks of the fuzz targets\n\n`oss-verify check --checks` could not measure them: "
                      f"{check_checks.code(f'{type(failure).__name__}: {failure}', 1500)}\n")
        report = f"{report.rstrip()}\n\n{binaries}"
        step("--checks: what the fuzz targets' checks catch, and the checks of the binaries")
        say(report)
        options.checks.write_text(report, encoding="utf-8")

    if not options.no_shell:
        shell(tag, work / "out", work)
    return code


def run(argv=None):
    """main() as a command runs it: every container that the run started is stopped when it ends, and an interrupt
    exits 130."""
    with check_build.containers_stopped():
        try:
            return main(argv)
        except KeyboardInterrupt:
            return 130


if __name__ == "__main__":
    sys.exit(run())
