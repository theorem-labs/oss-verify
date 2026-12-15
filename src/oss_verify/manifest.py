# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
"""Fuzz targets, whole programs, the build manifest, and locks: the parts of oss-verify check that need no Docker.

A fuzz target is an executable in a build's $OUT whose ELF symbol table defines LLVMFuzzerTestOneInput. This is
OSS-Fuzz's rule (infra/utils.py, is_fuzz_target_local), reading the symbol table instead of searching the bytes. A Go
program has no such symbol, so `compile` lists the Go fuzz targets in $OUT/.go-fuzz-targets; nor has a DSL fuzz
target, whose driver calls target_run, so `compile` lists those in $OUT/.dsl-fuzz-targets.
`compile` saves the stripped twin of each one as $OUT/.stripped/<sha256 of the executable>, and those stripped bytes
are what is collected, published and pinned.

A program is a whole program, with its own main and no fuzz entry, that project.yaml's programs field names in place of
fuzz targets. Its project has the plain build alone. No rule finds a program: collect_programs() takes each file that
programs lists, and the link map that its entry names, from the plain build's $OUT as the build wrote them. Nothing is
stripped, no stripped twin is read or made, and the recorded file keeps its symbol table.

The manifest's targets.<target>.builds section has the shape of the builds: section of an oss-fuzz-theorems
harness.yaml (file, bytes, sha256 for each build), so that the lock in the proofs repository can take it as it is.
Its layout section gives each binary's .text size and whether it is statically linked, apart from that harness shape.
With --twice, its rebuild block records the second fresh compilation from the same image and whether the bytes match.

A program's entry in targets has the mark kind: program; a fuzz target's entry has builds alone, and no kind. The
program's one build, plain, has the program's own file name (for example hello, not hello.plain). When its entry in
project.yaml names a link map, targets.<target>.link_map gives the file name, bytes and sha256 of that link map.
fuzz_targets lists only the fuzz targets, so it is [] for a project with programs. The rebuild block compares the link
map too.
"""
import hashlib
import os
import pathlib
import shutil
import struct

import yaml

# The schema tag and the field "oss_verifier" keep the project's old name: the tools that read manifests use them.
MANIFEST_SCHEMA = "oss-verifier/build-manifest/1"
HARNESS_SCHEMA = "oss-fuzz-theorems/harness/1"
ENTRY = b"LLVMFuzzerTestOneInput"
STRIPPED = ".stripped"
GO_TARGETS = ".go-fuzz-targets"
DSL_TARGETS = ".dsl-fuzz-targets"

SHT_SYMTAB = 2
SHN_UNDEF = 0
SHN_XINDEX = 0xFFFF
STT_FUNC = 2
STB_GLOBAL, STB_WEAK = 1, 2
ET_EXEC, ET_DYN = 2, 3
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PF_X = 1
PN_XNUM = 0xFFFF
TEXT = b".text\0"
MAX_ELF_BYTES = 4 << 30


class LockError(Exception):
    """A lock file that cannot be read or is not of a known kind."""


def sha256_of(path):
    """The SHA-256 of a file, in hex."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_elf(path):
    """Return (header fields, section headers) of an ELF file, or None if it is not one we can read.

    The header fields are type, wide, order, phoff, phentsize, phnum and shstrndx. Each section header is (type,
    offset, size, link, entsize, name), where name is the offset of its name in the section-header string table.
    Reads only the headers and what they point to; a malformed file is not an error, just not an ELF file.
    """
    try:
        with open(path, "rb") as handle:
            ident = handle.read(16)
            if len(ident) < 16 or ident[:4] != b"\x7fELF" or ident[4] not in (1, 2) or ident[5] not in (1, 2):
                return None
            wide, order = ident[4] == 2, "<" if ident[5] == 1 else ">"
            header = handle.read(48 if wide else 36)
            layout = order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH")
            if len(header) < struct.calcsize(layout):
                return None
            (e_type, _, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum,
             e_shstrndx) = struct.unpack(layout, header)
            fields = {"type": e_type, "wide": wide, "order": order, "phoff": e_phoff, "phentsize": e_phentsize,
                      "phnum": e_phnum, "shstrndx": e_shstrndx}
            entry = order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII")
            if e_shoff == 0 or e_shnum == 0 or e_shentsize < struct.calcsize(entry) or e_shnum > 65535:
                return fields, []
            sections = []
            for index in range(e_shnum):
                handle.seek(e_shoff + index * e_shentsize)
                raw = handle.read(struct.calcsize(entry))
                if len(raw) < struct.calcsize(entry):
                    return None
                values = struct.unpack(entry, raw)
                # sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize
                sections.append((values[1], values[4], values[5], values[6], values[9], values[0]))
            return fields, sections
    except (OSError, ValueError):  # ValueError: an offset larger than any file
        return None


def binary_layout(path):
    """Return {"text_bytes", "static"} of an ELF file, or None if it is not one we can read.

    text_bytes is the size of the section named .text in the section-header string table (e_shstrndx), or None if the
    file has no such section. static is True if no program header is PT_INTERP or PT_DYNAMIC. Reads only the headers,
    four bytes of each program header and six bytes of each section's name; a malformed file is not an error.
    """
    parsed = read_elf(path)
    if parsed is None:
        return None
    header, sections = parsed
    try:
        with open(path, "rb") as handle:
            kinds = program_header_types(handle, header)
            if kinds is None:
                return None
            return {"text_bytes": section_size(handle, sections, header["shstrndx"], TEXT),
                    "static": not ({PT_INTERP, PT_DYNAMIC} & kinds)}
    except (OSError, ValueError):  # ValueError: an offset larger than any file
        return None


def program_header_types(handle, header):
    """The p_type of every program header, or None if they cannot be read."""
    count, size = header["phnum"], header["phentsize"]
    if count == 0:
        return set()
    if count == PN_XNUM or size < (56 if header["wide"] else 32):  # PN_XNUM: the count is in section 0
        return None
    kinds = set()
    for index in range(count):
        handle.seek(header["phoff"] + index * size)
        raw = handle.read(4)
        if len(raw) < 4:
            return None
        kinds.add(struct.unpack(header["order"] + "I", raw)[0])
    return kinds


def executable_bytes(path):
    """The bytes of memory a loader maps executable for an ELF file: the sum of p_memsz over its PT_LOAD program
    headers whose p_flags has PF_X. None if the file is not one we can read, or a program header cannot be read.

    A loader reads the program headers, not the section headers, so the build that made the file cannot shrink this
    number by renaming or resizing a section, as it can the .text section's size (binary_layout)."""
    parsed = read_elf(path)
    if parsed is None:
        return None
    header = parsed[0]
    count, size, wide = header["phnum"], header["phentsize"], header["wide"]
    entry = header["order"] + ("IIQQQQQQ" if wide else "IIIIIIII")
    if count == PN_XNUM or (count and size < struct.calcsize(entry)):
        return None
    total = 0
    try:
        with open(path, "rb") as handle:
            for index in range(count):
                handle.seek(header["phoff"] + index * size)
                raw = handle.read(struct.calcsize(entry))
                if len(raw) < struct.calcsize(entry):
                    return None
                values = struct.unpack(entry, raw)
                # 64-bit: type, flags, offset, vaddr, paddr, filesz, memsz, align; 32-bit: type, offset, vaddr,
                # paddr, filesz, memsz, flags, align
                kind, flags, memsz = (values[0], values[1], values[6]) if wide else (values[0], values[6], values[5])
                if kind == PT_LOAD and flags & PF_X:
                    total += memsz
    except (OSError, ValueError):  # ValueError: an offset larger than any file
        return None
    return total



def section_size(handle, sections, names, wanted):
    """The size of the first section whose name, with its NUL, is `wanted`, or None if there is none."""
    if names == SHN_XINDEX and sections:
        names = sections[0][3]  # the index is in section 0's sh_link
    if names == SHN_UNDEF or names >= len(sections):
        return None
    _, offset, size, *_ = sections[names]
    for _, _, section_bytes, _, _, name in sections:
        if name <= size - len(wanted):
            handle.seek(offset + name)
            if handle.read(len(wanted)) == wanted:
                return section_bytes
    return None


def defined_symbols(path, wanted):
    """Return the names in `wanted` that the ELF file's symbol table defines as a global or weak function."""
    parsed = read_elf(path)
    if parsed is None:
        return set()
    header, sections = parsed
    wide, order = header["wide"], header["order"]
    symbol = order + ("IBBHQQ" if wide else "IIIBBH")
    found = set()
    with open(path, "rb") as handle:
        for kind, offset, size, link, entsize, _ in sections:
            if kind != SHT_SYMTAB or entsize < struct.calcsize(symbol) or link >= len(sections):
                continue
            _, str_offset, str_size, *_ = sections[link]
            if size > MAX_ELF_BYTES or str_size > MAX_ELF_BYTES:
                continue
            try:
                handle.seek(str_offset)
                strings = handle.read(str_size)
                handle.seek(offset)
                table = handle.read(size)
            # ValueError: an offset past what a file can hold. Such a table is not one, as read_elf() reads it.
            except (OSError, ValueError):
                continue
            for start in range(0, len(table) - entsize + 1, entsize):
                fields = struct.unpack_from(symbol, table, start)
                if wide:
                    name, info, _, shndx = fields[0], fields[1], fields[2], fields[3]
                else:
                    name, info, shndx = fields[0], fields[3], fields[5]
                if shndx == SHN_UNDEF or (info & 0xF) != STT_FUNC or (info >> 4) not in (STB_GLOBAL, STB_WEAK):
                    continue
                end = strings.find(b"\0", name)
                text = strings[name:end if end >= 0 else len(strings)]
                if text in wanted:
                    found.add(text)
    return found


def has_symbol_table(path):
    """Return True if the ELF file has a symbol table (a stripped one has none)."""
    parsed = read_elf(path)
    return parsed is not None and any(kind == SHT_SYMTAB for kind, *_ in parsed[1])


def is_executable(path):
    """Return True if `path` is an executable ELF file (not a link to one)."""
    path = pathlib.Path(path)
    if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
        return False
    parsed = read_elf(path)
    return parsed is not None and parsed[0]["type"] in (ET_EXEC, ET_DYN)


def is_fuzz_target(path):
    """Return True if `path` is an executable ELF file whose symbol table defines LLVMFuzzerTestOneInput."""
    return is_executable(path) and ENTRY in defined_symbols(path, {ENTRY})


def listed_fuzz_targets(out, listing):
    """The fuzz targets that `compile` lists in $OUT/<listing> (GO_TARGETS, DSL_TARGETS), one name on each line:
    {name: path}."""
    listing = pathlib.Path(out) / listing
    if listing.is_symlink() or not listing.is_file():
        return {}
    names = listing.read_text(encoding="utf-8", errors="replace").split()
    return {name: pathlib.Path(out) / name for name in names
            if "/" not in name and name not in (".", "..") and is_executable(pathlib.Path(out) / name)}


def go_fuzz_targets(out):
    """The Go fuzz targets that `compile` lists in $OUT/.go-fuzz-targets: {name: path}."""
    return listed_fuzz_targets(out, GO_TARGETS)


def discover(out):
    """The fuzz targets in one build's $OUT: {name: path}, by the symbol table rule, and the Go and DSL fuzz targets
    that `compile` lists."""
    out = pathlib.Path(out)
    found = {path.name: path for path in out.iterdir() if is_fuzz_target(path)}
    found.update(go_fuzz_targets(out))
    found.update(listed_fuzz_targets(out, DSL_TARGETS))
    return dict(sorted(found.items()))


def published(out, path):
    """The stripped twin `compile` saved for the executable at `path` in `out`, or None if there is none."""
    twin = pathlib.Path(out) / STRIPPED / sha256_of(path)
    return twin if twin.is_file() and not twin.is_symlink() else None


def resolve_targets(found, wanted=None):
    """Decide which fuzz targets a check covers. `found` maps each build to the targets discovered in it; `wanted` is
    project.yaml's fuzz_targets, or None for all of them. Return (targets, problems)."""
    builds = list(found)
    common = set.intersection(*(set(found[build]) for build in builds)) if builds else set()
    problems = []
    for build in builds:
        for name in sorted(set(found[build]) - common):
            missing = [other for other in builds if name not in found[other]]
            problems.append(f"fuzz target {name} is in the {build} build but not in the {', '.join(missing)} build")
    if wanted is None:
        targets = sorted(common)
        if not targets and not problems:
            problems.append(
                "the build produced no fuzz target: no executable in $OUT defines LLVMFuzzerTestOneInput "
                "(link each one with $LIB_FUZZING_ENGINE)"
            )
        return targets, problems
    for name in wanted:
        if name not in common and not any(name in found[build] for build in builds):
            problems.append(f"fuzz target {name}, which project.yaml lists, is not in any build")
    return [name for name in wanted if name in common], problems


def collect(raw, targets, out):
    """Copy each target's published bytes from raw[<build>] (a build's $OUT) to out/<target>/<target>.<build>.

    Return ({target: {build: {file, bytes, sha256}}}, problems).
    """
    out = pathlib.Path(out)
    if out.exists():
        shutil.rmtree(out)
    entries, problems = {}, []
    for target in targets:
        (out / target).mkdir(parents=True)
        entries[target] = {}
        for build, directory in raw.items():
            twin = published(directory, pathlib.Path(directory) / target)
            if twin is None:
                problems.append(
                    f"{target} in the {build} build has no stripped twin: it was not linked through $CC or $CXX "
                    "with $LIB_FUZZING_ENGINE, or build.sh changed it after the link"
                )
                continue
            if has_symbol_table(twin):
                problems.append(f"the stripped twin of {target} in the {build} build has a symbol table")
                continue
            name = f"{target}.{build}"
            shutil.copyfile(twin, out / target / name)
            os.chmod(out / target / name, 0o755)
            entries[target][build] = {
                "file": name, "bytes": (out / target / name).stat().st_size, "sha256": sha256_of(out / target / name),
            }
    return entries, problems


def file_entry(path):
    """The {file, bytes, sha256} of a file that the manifest records."""
    path = pathlib.Path(path)
    return {"file": path.name, "bytes": path.stat().st_size, "sha256": sha256_of(path)}


def collect_programs(directory, programs, out):
    """Copy each program that project.yaml lists from `directory` (the plain build's $OUT) to out/<name>/<name>, with
    mode 0755, and the link map that its entry names to out/<name>/<link map>, with mode 0644. `programs` is the
    entries of project.yaml's programs: file and sha256, and optionally link_map. Each file is copied as the build wrote
    it: nothing is stripped, and no stripped twin is read or made. Each other file in $OUT is ignored.

    Return ({name: {"plain": {file, bytes, sha256}}}, problems).
    """
    directory, out = pathlib.Path(directory), pathlib.Path(out)
    if out.exists():
        shutil.rmtree(out)
    entries, problems = {}, []
    for program in programs:
        name, link_map = program["file"], program.get("link_map")
        (out / name).mkdir(parents=True)
        path = directory / name
        if not os.path.lexists(path):
            problems.append(f"program {name}, which project.yaml lists, is not in $OUT: build.sh did not write it")
        elif not is_executable(path):
            problems.append(f"program {name} is not an executable ELF file (a regular file, not a link, with the "
                            "execute bit, of type ET_EXEC or ET_DYN)")
        else:
            shutil.copyfile(path, out / name / name)
            os.chmod(out / name / name, 0o755)
            entries[name] = {"plain": file_entry(out / name / name)}
        if link_map is None:
            continue
        path = directory / link_map
        # A link is not the build's own file, so it counts as no link map.
        if path.is_symlink() or not path.is_file():
            problems.append(f"the link map {link_map} of program {name}, which project.yaml names, is not in $OUT")
            continue
        try:
            shutil.copyfile(path, out / name / link_map)
        except OSError as error:
            # For example a map that build.sh left unreadable. Remove each part of the copy.
            (out / name / link_map).unlink(missing_ok=True)
            problems.append(f"the link map {link_map} of program {name} cannot be copied from $OUT: {error.strerror}")
            continue
        os.chmod(out / name / link_map, 0o644)
    return entries, problems


def link_maps(out, programs):
    """The record of each link map that collect_programs() copied to `out`, read from out/<name>/<link map>: {name:
    {file, bytes, sha256}}. A program whose entry in `programs` names no link map has no record."""
    out = pathlib.Path(out)
    return {program["file"]: file_entry(out / program["file"] / program["link_map"])
            for program in programs if program.get("link_map") is not None}


def layouts(out, entries):
    """The layout of each binary that collect() or collect_programs() copied to `out`: {target: {build: {text_bytes,
    static}}}, with None for each value that cannot be read."""
    out = pathlib.Path(out)
    return {target: {build: binary_layout(out / target / entry["file"]) or {"text_bytes": None, "static": None}
                     for build, entry in builds.items()}
            for target, builds in entries.items()}


def target_entry(builds, *, program=False, link_map=None):
    """A target's entry in the targets section of a manifest, or of its rebuild block. A fuzz target's entry is
    {"builds": builds}. A program's entry has the mark kind: program, and link_map, the record of its link map, when
    it has one."""
    if not program:
        return {"builds": builds}
    entry = {"kind": "program", "builds": builds}
    if link_map is not None:
        entry["link_map"] = link_map
    return entry


def manifest(*, project, repo, ref, commit, oss_verify, builder, sources, builds, targets, entries, layouts,
             programs=(), link_maps=None):
    """The build manifest of one check, as a mapping ready for YAML. `programs` names the targets that are programs,
    and `link_maps` gives the record of each program's link map (link_maps()). fuzz_targets lists the other targets."""
    link_maps = link_maps or {}
    return {
        "schema": MANIFEST_SCHEMA,
        "project": project,
        "repo": repo,
        "ref": ref,
        "commit": commit,
        "oss_verifier": oss_verify,
        "builder": builder,
        "sources": sources,
        "builds": builds,
        "fuzz_targets": [target for target in targets if target not in programs],
        "targets": {target: target_entry(entries[target], program=target in programs, link_map=link_maps.get(target))
                    for target in targets},
        "layout": {target: layouts[target] for target in targets},
    }


def rebuild(first, second, targets, *, host, at, builder, builds, programs=(), link_maps=None):
    """The rebuild block that oss-verify check --twice adds after comparing its second fresh compilation with the
    first: where and when it ran, the shared builder and project image, each published binary (as the top level's
    targets section), and whether their bytes match. `first` and `second` are collect()'s entries, or
    collect_programs()'s. `programs` names the targets that are programs, and `link_maps` is the pair (the first
    compilation's, the second's) of link_maps(): the block records the second's.

    Return (block, differences, matched): a difference is a binary, or the link map of a program, that one build made
    and the other did not, or made with other bytes; matched counts the binaries whose bytes are identical."""
    pins = {(target, build): entry for target in first for build, entry in first[target].items()}
    differences, extras, matched = compare(second, pins, builds)
    differences += extras
    first_maps, second_maps = link_maps or ({}, {})
    for target in sorted(set(first_maps) | set(second_maps)):
        before, after = first_maps.get(target), second_maps.get(target)
        if after is None:
            differences.append(f"{target}: the link map {before['file']} is in the first build, not in the second")
        elif before is None:
            differences.append(f"{target}: the link map {after['file']} is in the second build, not in the first")
        elif after["sha256"] != before["sha256"]:
            differences.append(
                f"{target}: the link map {after['file']}: sha256 {after['sha256']} ({after['bytes']} bytes), the first "
                f"build has {before['sha256']} ({before['bytes']} bytes)"
            )
    block = {
        "kind": "same-host",
        "host": host,
        "at": at,
        "builder": builder,
        "builds": builds,
        "targets": {target: target_entry(second[target], program=target in programs, link_map=second_maps.get(target))
                    for target in targets},
        "result": "differs" if differences else "identical",
    }
    return block, differences, matched


class _NoAliases(yaml.SafeDumper):
    """A dumper that writes an object each time it occurs: the manifest's rebuild block repeats the top level's
    builder and builds, and a YAML alias would make every reader of the file resolve it."""

    def ignore_aliases(self, data):
        return True


def write_manifest(path, data):
    """Write a manifest as YAML, marked as generated."""
    text = yaml.dump(data, Dumper=_NoAliases, sort_keys=False, default_flow_style=False, width=120)
    pathlib.Path(path).write_text("# Generated by oss-verify check; do not edit.\n" + text, encoding="utf-8")


def load_lock(path):
    """Read a lock: a manifest from oss-verify check, or an oss-fuzz-theorems harness.yaml.

    Return (commit or None, {(target, build): {"file", "bytes", "sha256"}}, toolchain image or None). A manifest names
    its toolchain; a harness.yaml's is the builder its project.yaml, two directories up, names. Raise LockError if it
    is neither.
    """
    try:
        data = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    # ValueError covers UnicodeDecodeError, and what PyYAML's scalar constructors raise for a value such as the date
    # 2024-13-45, which is not a YAMLError.
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as error:
        raise LockError(f"cannot read {path}: {error}") from None
    if not isinstance(data, dict):
        raise LockError(f"{path} is not a mapping")

    def mapping(value, what):
        """`value`, a mapping of the lock, or {} if it is not set. Raise LockError if it is set to anything else: a
        lock of the wrong shape is refused with a message, never a traceback."""
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise LockError(f"{path}: {what} is not a mapping")
        return value

    pins, toolchain = {}, None
    if data.get("schema") == MANIFEST_SCHEMA or isinstance(data.get("targets"), dict):
        for target, entry in mapping(data.get("targets"), "targets").items():
            builds = mapping(mapping(entry, f"targets.{target}").get("builds"), f"targets.{target}.builds")
            for build, pin in builds.items():
                pins[(str(target), str(build))] = pin
        commit = data.get("commit")
        toolchain = (data.get("builder") or {}).get("toolchain") if isinstance(data.get("builder"), dict) else None
    elif data.get("schema") == HARNESS_SCHEMA or (isinstance(data.get("builds"), dict) and data.get("harness")):
        harness = data.get("harness")
        if isinstance(harness, bool) or not isinstance(harness, (str, int)) or harness == "":
            raise LockError(f"{path}: harness does not name the fuzz target")
        for build, pin in mapping(data.get("builds"), "builds").items():
            pins[(str(harness), str(build))] = pin
        commit = mapping(data.get("library"), "library").get("commit")
        project_file = pathlib.Path(path).resolve().parent.parent / "project.yaml"
        try:
            project = yaml.safe_load(project_file.read_text(encoding="utf-8")) if project_file.is_file() else None
        except (OSError, ValueError, RecursionError, yaml.YAMLError):
            project = None
        if isinstance(project, dict) and isinstance(project.get("build"), dict):
            toolchain = project["build"].get("builder")
    else:
        raise LockError(f"{path} is neither a manifest of oss-verify check nor an oss-fuzz-theorems harness.yaml")
    for key, pin in pins.items():
        if not (isinstance(pin, dict) and isinstance(pin.get("sha256"), str)):
            raise LockError(f"{path}: the pin of {key[0]}.{key[1]} has no sha256")
    return (commit if isinstance(commit, str) else None), pins, (toolchain if isinstance(toolchain, str) else None)


def compare(entries, pins, builds):
    """Compare a fresh build with a lock. Return (differences, extras, matched): a difference is a binary the lock pins
    that this build does not reproduce; an extra is a binary this build made that the lock does not pin; matched
    counts the binaries whose bytes are identical. Only the builds in `builds` are compared."""
    differences, extras, matched = [], [], 0
    for (target, build), pin in sorted(pins.items()):
        if build not in builds:
            continue
        fresh = entries.get(target, {}).get(build)
        if fresh is None:
            differences.append(f"{target}.{build}: in the lock, not in this build")
        elif fresh["sha256"] != pin["sha256"]:
            differences.append(
                f"{target}.{build}: sha256 {fresh['sha256']} ({fresh['bytes']} bytes), the lock has "
                f"{pin['sha256']} ({pin.get('bytes', '?')} bytes)"
            )
        else:
            matched += 1
    for target, by_build in sorted(entries.items()):
        for build in sorted(by_build):
            if (target, build) not in pins:
                extras.append(f"{target}.{build}: in this build, not in the lock")
    return differences, extras, matched
