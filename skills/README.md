# Assistant skills

Skills that teach a LOCAL AI assistant (Claude Code or Kiro on your laptop) to orchestrate
agent-forge cloud jobs: when to delegate, the submit/poll/report recipes, session resumption,
failure triage, and the guardrails (never merge PRs, ask before large fan-outs).

Both variants share one body verbatim — `SKILL.md` is the source; `forge-delegation.kiro.md`
is the same content wrapped in Kiro steering front matter (`inclusion: auto`, so Kiro loads it
only when a request matches). **Edit SKILL.md and regenerate the Kiro file** (the generation
snippet lives in the repo history; it's a 5-line front-matter swap) — or just keep the bodies
identical by hand. A drifted pair is worse than none.

## Install — Claude Code

```bash
# Per user (all projects):
mkdir -p ~/.claude/skills/forge-delegation
cp skills/forge-delegation/SKILL.md ~/.claude/skills/forge-delegation/

# Or per repository (ships with the project; teammates get it on clone):
mkdir -p <repo>/.claude/skills/forge-delegation
cp skills/forge-delegation/SKILL.md <repo>/.claude/skills/forge-delegation/
```

## Install — Kiro

```bash
# Per user:
cp skills/forge-delegation/forge-delegation.kiro.md ~/.kiro/steering/forge-delegation.md

# Or per repository:
cp skills/forge-delegation/forge-delegation.kiro.md <repo>/.kiro/steering/forge-delegation.md
```

## Prerequisites on the machine using the skill

The `forge` CLI installed (see the [User Guide](../docs/USER_GUIDE.md) §2) and working AWS
credentials carrying the stage's user policy. The skill tells the assistant how to verify both
before submitting anything.

Try it: *"Delegate to a cloud agent: add input validation to the webhook handler in
myorg/sales-agent, watch it, and give me the PR link."*
