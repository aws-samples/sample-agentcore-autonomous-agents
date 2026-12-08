# Operator verification — stage `dev`

One command per delivered item. Run them in order; each is independent except where noted.
Everything below assumes:

```bash
# Set these for YOUR deployment: an admin-capable profile and a scratch repo the
# platform's GitHub credential covers.
export AWS_PROFILE=<your-admin-profile> AWS_REGION=us-east-1
export FORGE_STAGE=dev
export TEST_REPO=<owner>/test-repo
aws sso login --profile "$AWS_PROFILE"
```

**Deploy first** (the code in `main` is ahead of what is deployed):

```bash
cd ~/projects/agent-forge
AWS_REGION=us-east-1 npx aws-cdk@latest deploy --all -c stage=dev \
  --profile "$AWS_PROFILE" --require-approval never
```

Expect four stacks `✅`. The Runtime stack rebuilds all three harness images (new toolchain),
so budget ~10 minutes.

---

## 1. Per-job cost on a resumed session (P0)

```bash
# Fresh job, then resume it twice on the same thread:
J1=$(forge run "Add a LICENSE file (MIT, 2026, <owner>)" --harness claude --repo $TEST_REPO \
       --session-key costcheck --max-budget 2 --watch --json | tail -1 | jq -r .jobId)
J2=$(forge run "Add a one-line README note pointing at the LICENSE" --harness claude \
       --repo $TEST_REPO --session-key costcheck --resume --max-budget 2 --watch --json \
       | tail -1 | jq -r .jobId)
J3=$(forge run "Fix the trailing newline in that README note" --harness claude \
       --repo $TEST_REPO --session-key costcheck --resume --max-budget 2 --watch --json \
       | tail -1 | jq -r .jobId)
for J in $J1 $J2 $J3; do forge status $J --json | jq '{job: .jobId, cost: .usage.costUsd, session: .usage.sessionCostUsd}'; done
```

**Expect:** each `cost` is that job's own spend (roughly $0.1–$1), `session` grows
monotonically, and `session` of J3 ≈ `session` of J2 + `cost` of J3. None of the three jobs
stops on budget even though the session total exceeds a single job's $2 cap.

## 2. Reviewer job

```bash
# Use the PR one of the jobs above opened (or any open forge/* PR):
PR=$(forge list --repo $TEST_REPO --open-prs --json | jq -r '.items[0].number')
forge review --pr $PR --repo $TEST_REPO --watch --json | tail -1 | jq .
forge status <reviewJobId> --json | jq '{model, authorModel, outcome: .result.outcome}'
```

**Expect:** `jobType: review`; `model` differs from `authorModel`; `result.outcome.status` is
`approve` or `request_changes` with `confidence` and `findings`; on GitHub the PR shows a forge
review (or a comment) **and** a `forge/review` commit status on the head SHA. No merge.

Fail-closed check (optional): cancel a review mid-run (`forge cancel`) — the PR must never end
up approved by a run that did not finish.

## 3. Webhook ingress

```bash
# a) Provision the secret (leaves the git credential untouched) and find the URL:
forge configure --check --stage dev            # before: "webhookSecret NOT set"
forge configure --webhook --stage dev          # prints the value ONCE — copy it
forge configure --check --stage dev            # after: "webhookSecret set"
aws ssm get-parameter --name /agent-forge/dev/webhook-url --query Parameter.Value --output text
```

Create the webhook on the test repo → Settings → Webhooks: that URL, content type
`application/json`, secret = the value `forge configure --git` printed, events `pull_request`,
`pull_request_review`, `issue_comment`.

```bash
# b) Signature rejection — must be refused without starting anything:
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$(aws ssm get-parameter \
  --name /agent-forge/dev/webhook-url --query Parameter.Value --output text)" \
  -H 'X-GitHub-Event: pull_request' -H 'X-Hub-Signature-256: sha256=deadbeef' \
  -H 'content-type: application/json' -d '{"action":"opened"}'
```

**Expect:** `401`, and no new job in `forge list --limit 5`.

```bash
# c) Live loop: comment "@forge address please tidy the wording" on the open forge PR, then:
forge list --limit 5 --json | jq '.items[] | {jobId, jobType, triggeredBy, status}'
```

**Expect:** a job with `triggeredBy: "webhook:github"`; pushing a new commit to a forge branch
starts a `review` job once per head SHA (a redelivery of the same SHA starts nothing). After
`webhookLoopLimit` (2) webhook rounds on one PR, no further jobs start and a `LOOP_EXHAUSTED`
notification is published instead.

## 4. Notifications

```bash
aws ssm get-parameter --name /agent-forge/dev/notifications-topic-arn --query Parameter.Value --output text
forge run "Add a .editorconfig" --harness claude --repo $TEST_REPO \
  --notify you@example.com --watch
```

**Expect:** an SNS confirmation email immediately, then (after confirming) one message per
terminal job carrying `jobId`, `repo`, `branch`, `prUrl`, `outcomeStatus`, `costUsd`,
`sessionCostUsd`, `durationSec`, and the truncated summary.

Without a subscriber, confirm from the publisher side instead — one line per job in the
notifier's log, and the matching SNS metric:

```bash
aws logs tail /aws/lambda/agent-forge-dev-api-notifier --since 15m | grep published
aws cloudwatch get-metric-statistics --namespace AWS/SNS   --metric-name NumberOfMessagesPublished --period 300 --statistics Sum   --dimensions Name=TopicName,Value=agent-forge-dev-notifications   --start-time "$(date -u -v-30M +%FT%TZ)" --end-time "$(date -u +%FT%TZ)"
```

## 5. Outcome surfaces and the credential probe

```bash
# A job that legitimately changes nothing:
forge run "Confirm the LICENSE file exists and report its SPDX id; change nothing" \
  --harness claude --repo $TEST_REPO --watch --json | tail -1
forge status <jobId> --json | jq '.result.outcome'
forge list --limit 10                       # outcome column populated
forge logs <jobId> | grep OUTCOME_REPORTED
```

**Expect:** `SUCCEEDED`, `filesChanged: 0`, `result.outcome.status == "no_change_needed"`, an
`OUTCOME_REPORTED` event.

```bash
forge configure --check --repo $TEST_REPO --stage dev
forge configure --check --repo <owner>/some-repo-the-app-cannot-see --stage dev
```

**Expect:** the first reports yes/yes/yes for read, write, pull requests; the second fails the
read probe and exits 1 — before any job is spent.

## 6. Resume ambiguity

```bash
# With two or more open forge/* PRs on one repo:
forge list --repo $TEST_REPO --open-prs
forge run "Tidy the wording" --harness claude --repo $TEST_REPO --resume
```

**Expect:** exit 1 with `RESUME_AMBIGUOUS`, the candidate branches/PRs/last-job-ids listed, and
**no** job submitted. Adding `--session-key <one-of-them>` submits normally.

## 7. Sandbox toolchain

```bash
forge run "Report python3 --version, node --version, 'cdk --version', and whether a Docker \
daemon is reachable. Change no files; write .forge/outcome.json with status no_change_needed." \
  --harness claude --repo $TEST_REPO --max-budget 1 --watch
forge status <jobId> --json | jq -r '.result.outcome.summary'
```

**Expect:** Python 3.12/3.13/3.14 available (3.12 default here, since test-repo declares
nothing), node v22 plus `/opt/node24/bin/node` at v24, `cdk 2.x`, and the agent **stating**
that no Docker daemon exists rather than trying to use one. On a repo that pins
`requires-python = ">=3.14"` or carries `.python-version`, `python3 --version` must report that
version instead.

## 8. Briefs

```bash
# In the target repo, commit .forge/briefs/hello.md containing:
#   Add a file HELLO-{{who}}.md greeting {{who}}. Keep it to one line.
forge run "hello brief" --harness claude --repo $TEST_REPO \
  --brief hello --var who=juan --watch
forge run "missing brief" --harness claude --repo $TEST_REPO --brief nope --watch
```

**Expect:** the first produces `HELLO-juan.md`; the second fails with `error.code:
"BriefNotFound"` naming `.forge/briefs/nope.md`.

## 9. Event-log ergonomics

```bash
forge logs <anyJobId> --verbose | grep TOOL_USED | head -5
forge logs <aJobThatRanTests> | grep HEARTBEAT
forge --help | head -20          # piped: must not wrap into unreadable columns
```

**Expect:** `TOOL_USED` lines carry the command/path (≤160 chars); a job that ran a long test
suite shows `HEARTBEAT` roughly every two minutes during the silence; help renders at full
width when piped.

## 10. Fan-out plans

```bash
forge plan examples/plan.example.yaml --dry-run     # validate, submit nothing
# Point the example at a real repo first, then:
PLAN=$(forge plan myplan.yaml | tail -1)
forge list --plan $PLAN
```

**Expect:** `--dry-run` prints the table with a **distinct session key per job** and submits
nothing; the real run prints a plan id and `forge list --plan` shows the group. A plan with a
duplicate `sessionKey` or an unknown key is refused (exit 2).

---

## Design invariant (CONTRACT §0)

Not a command — a property the test suite asserts and that you should be able to confirm by
inspection: forge holds **GitHub credentials only**, it never merges a pull request, and no IAM
policy in any stack grants a deploy-shaped action or any `sts:AssumeRole` beyond the single
ADR-0009 sandbox role.

```bash
cd ~/projects/agent-forge && .venv/bin/python -m pytest tests/unit/test_infra_synth.py \
  -k "target_products or merge_capability" -v
```
