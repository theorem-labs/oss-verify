---
# Copyright 2026 Theorem Labs, PBC
# SPDX-License-Identifier: Apache-2.0
#
# The probe of the gh-aw review workflow that this repository will run. It runs on main, with the triggers, roles,
# integrity setting, engine, sign-in, failure settings and resolve step that the review workflow will use. Its job
# key-read reads the oss-verify App's key that review.yml's comment job reads: the same Secret Manager secret,
# oss-verify-github-app-key, in the same environment, comment, as the same Google account, ossv-app-comment; it makes
# its JWT as .github/scripts/app-token does. It posts nothing: its one safe output is a staged add-comment. A later
# change deletes this file and its lock file.
# Compile it with gh-aw v1.4.8: `gh aw compile --strict review-probe` writes review-probe.lock.yml and
# .github/aw/actions-lock.json; tests.yaml's job suite compiles it again and fails on any difference.
# tests/test_review_probe.py runs its steps.
name: review-probe
run-name: >-
  ${{ github.event_name == 'workflow_run' && format('Probe of run {0}', github.event.workflow_run.id)
  || format('Probe of item {0}, mode {1}', inputs.number, inputs.mode) }}
on:
  workflow_run:
    workflows: [Build]
    types: [completed]
    # In GitHub's branch filters `?` matches zero or one of the character before
    # it, so `a?**` matches every branch, as `**` does. The pattern stands in place
    # of the directive `# gh-aw: ignore[workflow-run-scope]`, which gh-aw v1.4.8
    # does not apply to a finding of the frontmatter
    # (pkg/workflow/lint/suppressions.go), so its strict compile refuses `['**']`.
    branches: ['a?**']
  workflow_dispatch:
    inputs:
      number:
        description: The number of the pull request or issue
        required: true
        type: string
      mode:
        description: >-
          probe: the agent writes a staged comment; fail: the run fails before the agent; missing-tool: the agent
          reports a missing tool
        required: false
        type: choice
        options: [probe, fail, missing-tool]
        default: probe
  roles: all
  permissions:
    pull-requests: read
    issues: read
  steps:
    - name: Resolve the item
      id: resolve
      env:
        GH_TOKEN: ${{ github.token }}
        RUN_ID: ${{ github.event.workflow_run.id }}
        RUN_PATH: ${{ github.event.workflow_run.path }}
        RUN_EVENT: ${{ github.event.workflow_run.event }}
        RUN_CONCLUSION: ${{ github.event.workflow_run.conclusion }}
        RUN_HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
        RUN_HEAD_REPOSITORY: ${{ github.event.workflow_run.head_repository.full_name }}
        RUN_HEAD_BRANCH: ${{ github.event.workflow_run.head_branch }}
        DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
        DISPATCH_NUMBER: ${{ inputs.number }}
      run: |
        # The item of this run, read from the GitHub API with the run's own token. The values of the event come in
        # through env alone. A read that fails, or a run that names no item, ends the step, so the run fails before the
        # agent starts.
        set -euo pipefail
        repo=$GITHUB_REPOSITORY
        case $GITHUB_EVENT_NAME in
          workflow_run)
            # Only a Build run of a pull request that ended success or failure, as review.yml's route reads it: a pull
            # request can name a workflow of its own Build, so the run's path is read, and a Build run that was
            # cancelled or skipped starts nothing.
            if ! [[ $RUN_ID =~ ^[1-9][0-9]*$ ]]; then
              echo "::error::The event names no run that completed."
              exit 1
            fi
            if [ "$RUN_PATH" != .github/workflows/build.yaml ]; then
              echo "::error::Run $RUN_ID is no run of .github/workflows/build.yaml."
              exit 1
            fi
            if [ "$RUN_EVENT" != pull_request ]; then
              echo "::error::Build run $RUN_ID ran on another event than pull_request."
              exit 1
            fi
            if ! [[ $RUN_CONCLUSION == success || $RUN_CONCLUSION == failure ]]; then
              echo "::error::Build run $RUN_ID ended neither success nor failure."
              exit 1
            fi
            if ! [[ $DEFAULT_BRANCH =~ ^[A-Za-z0-9._/-]+$ ]]; then
              echo "::error::The event names no default branch."
              exit 1
            fi
            # GitHub lists no pull request on the run of a fork's head, so the event's pull_requests is never read. The
            # item is the one open pull request into the default branch from the run's head repository and branch, at
            # the run's head commit, read with review.yml's filtered query. A deleted fork gives no head repository,
            # and a malformed head sends no query.
            not_one() {
              echo "::error::$1 open pull requests into the default branch have the head of run $RUN_ID, not one."
              exit 1
            }
            [[ $RUN_HEAD_SHA =~ ^[0-9a-f]{40}$ && $RUN_HEAD_REPOSITORY =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$
              && -n $RUN_HEAD_BRANCH ]] || not_one 0
            base=$(jq -rn --arg b "$DEFAULT_BRANCH" '$b | @uri')
            of="${RUN_HEAD_REPOSITORY%%/*}:$(jq -rn --arg b "$RUN_HEAD_BRANCH" '$b | @uri')"
            found=$(gh api "repos/$repo/pulls?state=open&base=$base&head=$of&per_page=100" \
              | jq -c --arg repo "$repo" --arg base "$DEFAULT_BRANCH" --arg sha "$RUN_HEAD_SHA" \
                  --arg from "$RUN_HEAD_REPOSITORY" --arg ref "$RUN_HEAD_BRANCH" \
                  '[.[] | select(.state == "open" and .base.ref == $base and .base.repo.full_name == $repo
                    and .head.sha == $sha and .head.repo.full_name == $from and .head.ref == $ref) | .number]')
            count=$(jq length <<< "$found")
            [ "$count" = 1 ] || not_one "$count"
            kind=pull
            number=$(jq -r '.[0]' <<< "$found")
            head=$RUN_HEAD_SHA
            ;;
          workflow_dispatch)
            number=$DISPATCH_NUMBER
            # The number goes into each endpoint, so it must be a whole number.
            if ! [[ $number =~ ^[1-9][0-9]*$ ]]; then
              echo "::error::The number of the item is not a positive whole number."
              exit 1
            fi
            kind=$(gh api "repos/$repo/issues/$number" --jq 'if has("pull_request") then "pull" else "issue" end')
            head=
            if [ "$kind" = pull ]; then
              head=$(gh api "repos/$repo/pulls/$number" --jq .head.sha)
            fi
            ;;
          *)
            echo "::error::The probe runs on workflow_run and workflow_dispatch, not on $GITHUB_EVENT_NAME."
            exit 1
            ;;
        esac
        printf '%s\n' "number=$number" "head=$head" >> "$GITHUB_OUTPUT"
        if [ "$kind" = pull ]; then
          echo "The item is pull request $number, at the head $head." >> "$GITHUB_STEP_SUMMARY"
        else
          echo "The item is issue $number, which has no head." >> "$GITHUB_STEP_SUMMARY"
        fi
permissions:
  contents: read
  pull-requests: read
  issues: read
  id-token: write
# The runner of agent, by its image's version, as this repository's other jobs name it; detection's is under
# safe-outputs.
runs-on: ubuntu-24.04
# gh-aw puts this environment on each job that it generates. The generated jobs declare review-runs, a main-only
# environment that holds no secret and no reviewer, so rule (m) of .github/scripts/workflow-credentials admits them.
# Only key-read declares comment, which its own environment below names.
environment:
  name: review-runs
  deployment: false
# These steps run in the agent job, before the engine starts.
steps:
  - name: Fail on purpose in the mode fail
    env:
      MODE: ${{ inputs.mode }}
    run: |
      # The mode fail shows how a run that fails before the agent ends: in failure, with no issue opened.
      if [ "$MODE" = fail ]; then
        echo "::error::The mode is fail, so this step fails on purpose and the agent does not start."
        exit 1
      fi
      echo "The mode is ${MODE:-probe}, so the agent starts."
engine:
  id: claude
  # The sign-in to Anthropic by federation, with the organization, service account and workspace ids that the
  # review uses. The rule id PENDING-RULE-ID is a marked stand-in: before the merge, it is replaced with the id of the
  # federation rule that admits review-probe.lock.yml.
  auth:
    type: github-oidc
    provider: anthropic
    federation-rule-id: PENDING-RULE-ID
    organization-id: 5fd73c3e-8a2c-4166-b80d-fb5ce0c1b4a6
    service-account-id: svac_01WdHTLcJPEfiPttcuLK1hGT
    workspace-id: wrkspc_01Qr1iUVcow4jdgQM7Amfks5
checkout:
  pull-request: false
tools:
  github:
    min-integrity: none
    toolsets: [context, repos, issues, pull_requests]
    # The image of the GitHub MCP server, by its tag and its digest, which the gateway starts it from: so the start
    # takes that digest, never what the tag names then. gh-aw reads no server version from a value with a digest, and
    # so sets no feature flag of its own: fields_param, which it sets for a server of v1.6.0 or later, is named here.
    version: v2.3.0@sha256:f8ee4dedc7d5c8cb32854ab91cc92a31c55a8a5510708cf8742e9f9427588ca6
    features: fields_param
  # The agent reads the item with the GitHub tools alone: it has no shell.
  bash: false
  cli-proxy: false
safe-outputs:
  report-failure-as-issue: false
  report-issues: false
  # gh-aw's handler create_report_incomplete_issue opens an "[incomplete]" issue by default (its handler
  # report_incomplete only logs), and report-issues: false does not switch it off. This switches it off; it adds no
  # output.
  report-incomplete:
    create-issue: false
  # The one safe output. It is staged, so gh-aw posts nothing. The handler's result and the job's summary hold no text
  # of the comment: the summary counts it as a success, and the log has a preview line that names the item. Only the
  # raw safe-output log that the job prints holds the text. With it, gh-aw adds no create-issue output.
  add-comment:
    staged: true
    target: "*"
  threat-detection:
    runs-on: ubuntu-24.04
jobs:
  pre-activation:
    outputs:
      number: ${{ steps.resolve.outputs.number }}
      head: ${{ steps.resolve.outputs.head }}
  # The read of the oss-verify App's key: the secret that review.yml's comment job reads, oss-verify-github-app-key,
  # in the same environment, comment, whose federation row lets this job act as the same Google account,
  # ossv-app-comment, and only after detection passed the agent's output (gh-aw adds that condition to the if of a job
  # that needs detection). It holds no permission but id-token: write and checks out nothing. It mints one
  # installation token, limited to this repository and metadata: read, makes one read with it, and prints the App's
  # id and the status of the read, never the key, the JWT or the token.
  key-read:
    needs: [activation, agent, detection]
    # deployment: false, so that a run posts no deployment; the claim is in the token either way.
    environment:
      name: comment
      deployment: false
    timeout-minutes: 10
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
    steps:
      - name: Sign in to Google Cloud
        id: gcp
        uses: google-github-actions/auth@7c6bc770dae815cd3e89ee6cdf493a5fab2cc093 # v3.0.0 (sha-pinned)
        with:
          workload_identity_provider: projects/844532188053/locations/global/workloadIdentityPools/github/providers/github-ossv
          service_account: ossv-app-comment@theorem-agent-root.iam.gserviceaccount.com
          token_format: access_token
          access_token_lifetime: 300s
          create_credentials_file: false
          export_environment_variables: false
      - name: Read the App's key and make one read with an installation token
        env:
          GCP_ACCESS_TOKEN: ${{ steps.gcp.outputs.access_token }}
        run: |
          set -euo pipefail
          # The key, from Secret Manager, with gcloud. The access token reaches gcloud through a process substitution,
          # never as an argument. Each line of the key is masked before any other line prints.
          key=$(gcloud secrets versions access latest --secret=oss-verify-github-app-key --project=theorem-agent-infra \
            --access-token-file=<(builtin printf '%s' "$GCP_ACCESS_TOKEN"))
          while IFS= read -r line; do
            if [[ $line == *[![:space:]]* ]]; then builtin printf '::add-mask::%s\n' "$line"; fi
          done <<< "$key"
          # A JWT that the key signs, as .github/scripts/app-token makes it: RS256, issued by the App's client id,
          # from a minute ago for ten minutes at most. The key reaches openssl through a process substitution.
          b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
          now=$(date +%s)
          header=$(builtin printf '{"alg":"RS256","typ":"JWT"}' | b64url)
          claims=$(jq -cn --argjson iat "$((now - 60))" --argjson exp "$((now + 540))" --arg iss Iv23liAWPMahJZYsw3un \
            '{iat: $iat, exp: $exp, iss: $iss}' | b64url)
          signature=$(builtin printf '%s.%s' "$header" "$claims" \
            | openssl dgst -sha256 -sign <(builtin printf '%s\n' "$key") | b64url)
          jwt="$header.$claims.$signature"
          builtin printf '::add-mask::%s\n' "$jwt"
          # The calls that the JWT signs, as .github/scripts/app-token makes them: the JWT reaches curl through a
          # process substitution, so it is never a command's argument.
          api() {
            curl -q -sSf -H @<(builtin printf 'Authorization: Bearer %s\n' "$jwt") \
              -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' "$@"
          }
          installation=$(api https://api.github.com/repos/theorem-labs/oss-verify/installation \
            | jq -er '[.id, .app_id] | @tsv')
          IFS=$'\t' read -r id app <<< "$installation"
          if ! [[ $id =~ ^[1-9][0-9]*$ && $app =~ ^[1-9][0-9]*$ ]]; then
            echo "::error::GitHub gave no installation of the App on theorem-labs/oss-verify."
            exit 1
          fi
          # One installation token, for this repository alone and metadata: read alone.
          token=$(jq -cn '{repositories: ["oss-verify"], permissions: {metadata: "read"}}' \
            | api -X POST --data-binary @- "https://api.github.com/app/installations/$id/access_tokens" \
            | jq -er '.token')
          builtin printf '::add-mask::%s\n' "$token"
          # One read with the token, which reaches curl the same way. Of its answer, only the status is kept. The step
          # prints the status of a read that GitHub refused too, and then fails.
          status=$(curl -q -sS -o /dev/null -w '%{http_code}' \
            -H @<(builtin printf 'Authorization: Bearer %s\n' "$token") \
            -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' \
            https://api.github.com/repos/theorem-labs/oss-verify) || status="no answer"
          echo "The App's id: $app."
          echo "The read of repos/theorem-labs/oss-verify with the installation token: HTTP $status."
          if [ "$status" != 200 ]; then
            echo "::error::The read with the installation token did not answer 200."
            exit 1
          fi
---

# Probe

This run probes the parts of the review workflow. It acts on one item:

- The item: number `${{ needs.pre_activation.outputs.number }}`.
- The head of the pull request: `${{ needs.pre_activation.outputs.head }}`. For an issue it is empty.
- The mode: `${{ inputs.mode }}`. An empty mode is the mode `probe`.

Act only on that item. Do as the mode says, and do nothing else:

- The mode `probe`, or an empty mode: read the item with the GitHub tools. Then call `add_comment` once, with the item
  number `${{ needs.pre_activation.outputs.number }}` and one or two sentences that say what the item changes. The
  comment is staged, so it posts nothing.
- The mode `missing-tool`: call `report_missing_tool` once, for a tool named `probe-missing-tool`. Call no other tool.
- The mode `fail` stops the run before the agent starts.
