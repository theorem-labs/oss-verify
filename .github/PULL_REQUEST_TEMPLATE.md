<!-- Adapted from OSS Scanner's .github/PULL_REQUEST_TEMPLATE.md (https://github.com/anthropics/oss-scanner), Copyright 2026 Anthropic PBC, under the Apache License 2.0. Modified 2026 by Theorem Labs, PBC: OSS Verify's checklist (terms, oss-verify check --twice, fuzz-target properties, build files, patch style). -->
## Enroll `projects/<name>`

Before I opened this pull request, I made sure of each point:

- [ ] I am a core maintainer of this project.
- [ ] I accept the [OSS Verify terms](https://theorem.dev/oss-verify/terms/).
- [ ] This pull request changes only `projects/<name>/`, for one project, and `oss-verify validate` finds no problem in it.
- [ ] `uv run oss-verify check --no-shell --twice <name>` compiles each fuzz target that I want verified twice in fresh containers from one prepared project image, with identical published binaries.
- [ ] Each property that a fuzz target checks stops the fuzz target when it is false (in C and C++, `abort()`, not `assert()`), an input in its seed corpus runs it, and its comment records a one-line change (`mutant:`) that makes it fail on an input in its seed corpus (`input:`), or it has a patch in the `mutants` directory (step 3 of `.claude/skills/add-project/SKILL.md`).
- [ ] A `Dockerfile` and a `build.sh` are next to `project.yaml`. Or they are in one directory of the project's repository, and `dockerfile:` gives the path of the `Dockerfile`.
- [ ] `patch_style.md` (optional) tells which findings, reports and patches I want, and how they must look. It is next to `project.yaml`, or in the project's repository at the path that `patch_style:` gives.

To change the enrollment, edit `projects/<name>/`. To pause the project, set `disabled: true`. To leave, remove `projects/<name>/`. For a project that we seeded, a maintainer of this repository makes each of these changes on a branch of this repository (`CONTRIBUTING.md`). A new `primary_contact` or `auto_ccs` address for such a project also needs your approval of the branch's pull request at its newest commit, or a pull request like this one from your fork, with the box ticked, which the branch's pull request names.

Context (optional): what a reviewer must know about the project or its build, for example which fuzz targets matter most to you.
