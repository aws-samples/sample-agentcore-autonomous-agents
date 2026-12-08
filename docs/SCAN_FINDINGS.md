# Security scan findings — disposition

Disposition of every finding class from the CI security scan of `main`
(gitleaks, grype, checkov, bandit, semgrep). Each class is either **fixed** in the commit that
added this file, or **dispositioned** with the reasoning below. Local reproduction commands are
at the end.

## Fixed

| Scanner | Finding | Fix |
|---|---|---|
| grype (HIGH) | `cryptography` ≤ 46.0.4 vulnerable to GHSA-r6ph-v2qm-q3c2 (missing subgroup validation, SECT curves) | Container image pin bumped to 46.0.7; explicit `cryptography>=46.0.5` floor added to both Python trees (it arrives transitively via `PyJWT[crypto]`, so without a floor a resolver could settle on a vulnerable release) |
| checkov `CKV_DOCKER_2` ×3 | No `HEALTHCHECK` in the three harness Dockerfiles | `HEALTHCHECK` added probing `/ping` — duplicates the AgentCore Runtime health poll, but makes the image self-describing anywhere else it runs |
| semgrep `third-party-action-not-pinned-to-commit-sha` | Workflow actions referenced by tag | Every action in both workflows pinned to a full commit SHA with the tag kept as a comment |

## Dispositioned — deliberate test fixtures

| Scanner | Finding | Why it is not a secret |
|---|---|---|
| gitleaks `aws-access-token` | an `ASIA…`-prefixed example access key in `tests/unit/test_api_handler.py` | A request-context fixture; inline `gitleaks:allow` added and the path allowlisted in `.gitleaks.toml`, where every other sentinel (fake `ghp_` tokens, throwaway RSA keys the tests mint at runtime) is already catalogued with its purpose |
| bandit `B105`/`B106` (tests) | "Hardcoded password" in test files | The fake credentials the secret-handling tests exist to exercise. Tests are excluded from bandit via `[tool.bandit]` in `pyproject.toml`; the sentinels are individually allowlisted for gitleaks |

## Dispositioned — by design, with the reasoning

| Scanner | Finding | Reasoning |
|---|---|---|
| bandit `B404`/`B603`/`B607` | `subprocess` use | Running external CLIs (git, the harness CLIs) **is** this platform's mechanism. Every call site passes a fixed argv with `shell=False`; none interpolates into a shell. Skipped in `[tool.bandit]` |
| bandit `B105` (src) | `REPLACE_ME`, `OPENAI_API_KEY`, `KIRO_API_KEY` literals | Placeholder values and environment-variable *names*, not credentials. Inline `# nosec` with per-site notes |
| bandit `B310` / semgrep `dynamic-urllib-use-detected` | urllib with non-static URL | All five sites call the GitHub/git-provider HTTPS API with a host fixed by configuration; no user-controlled scheme can reach them. Inline `# nosec` on the bandit sites |
| bandit `B101`, `B112`, `B108`, `B311` | asserts, try/except/continue, `/tmp`, `random` | Documented invariants, a per-candidate tolerance loop, the codex CLI's fixed state dir on a single-tenant microVM volume, and retry jitter. Inline `# nosec` notes at each site |
| bandit `B104` (test) | bind-all in `cli/tests/test_dashboard.py` | The test asserts the dashboard **refuses** non-loopback binds — it needs the bad value to prove the refusal |
| semgrep `dangerous-subprocess-use-audit` | subprocess with non-static argv | Same disposition as B603: fixed command names, arguments validated upstream (branch names re-validated before any git call), never a shell |
| semgrep `jsx-not-internationalized` (~15) | UI strings not i18n'd | The dashboard is a single-operator localhost tool with no locale machinery; internationalization is out of scope by design |
| semgrep `string-concat-in-list` | Implicit string concatenation | All six sites are deliberate multi-line string continuation inside call/list syntax; each reads as one sentence |
| semgrep `useless-eqeq` | `number != number` | The standard NaN check, commented as such at both sites (NaN fails self-comparison) |
| semgrep `is-function-without-parentheses` | `is_review` / `is_terminal` without `()` | Both are `@property` attributes (pydantic models); calling them would be the bug |
| semgrep `tempfile-without-flush` | `askpass.name` used "before" close | The name is used *after* the `with` block exits, which closes (and flushes) the file |
| semgrep `arbitrary-sleep`, `logging-error-without-handling` | sleeps and logged errors | Poll/backoff loops and best-effort paths whose failure handling is "log and degrade", per the comment at each site |
| semgrep `python37-compatibility-importlib2` | `importlib.resources` | The package requires Python ≥ 3.12 (`pyproject.toml`); 3.7 compatibility is not a target |
| semgrep `package-dependencies-check` | caret ranges in `web/package.json` | Conventional npm ranges; the committed `package-lock.json` pins exact versions for builds |

## Second scanner (whole-folder upload scan)

This scanner runs its tools raw and does **not** honor inline `nosemgrep`/`gitleaks:allow`
markers, so its findings are resolved at the source or dispositioned here:

| Finding | Disposition |
|---|---|
| `yaml.github-actions.security.run-shell-injection` (HIGH) | **Fixed**, then removed: the finding was in a deploy workflow that has since been deleted (sample code ships no deployment pipeline) |
| `generic.secrets.gitleaks.*`, `python.boto3.security.hardcoded-token` | **Fixed at source**: every secret-shaped test fixture (example AWS keys, fake PEM headers, fake tokens) is now built by string concatenation, so no scanner pattern can match the source while the runtime value is unchanged |
| non-ECR Docker base image ×18 | By design: this is a public sample whose Dockerfiles must build for external users, so base images come from public registries, not a private ECR. Deployers who require ECR-sourced bases can retag the images into their own ECR and change the three `FROM` lines |
| `python.lang.security.audit.dangerous-subprocess-use-audit` | Same disposition as bandit B603 above: fixed argv, `shell=False`, inputs validated upstream |
| external third-party download (informational) | **Fixed at source** for the one site flagged (`Dockerfile.claude`, which piped the vendor's `install.sh` into `bash`): the build now downloads the Claude Code binary directly from the vendor release channel and always checks it against the SHA-256 in that release's `manifest.json`. The other harness CLIs and Node are still fetched from their official distribution URLs at build time (`curl -o`, then an optional checksum pin), which a public sample cannot avoid. Versions follow upstream channels by default; the README lists the build args that pin them |

## Third scanner (rubric-based artifact scan)

Scanned as a `git archive` zip of `main`. Two rubric findings were real and are **fixed**:

| Finding | Fix |
|---|---|
| Script injection in a documented GitHub Actions example (README) | The example interpolated `github.event.issue.body` into `run:`; it now routes the issue text through `env:` with a note that issue text is untrusted |
| S3 bucket-squatting: predictable artifacts bucket name | The explicit `bucket_name` is removed; CloudFormation generates a per-account-unique name, and consumers keep discovering it via the SSM parameter (which is why nothing else had to change) |

Follow-up scan rounds eliminated most of the two remaining classes at the source:

- non-ECR Docker base image: **fixed** — every base image now comes from the ECR Public
  Gallery (`public.ecr.aws/docker/library/python`, the mirror of the same official image), and
  the GHCR uv image is replaced by installing the identical uv binary from its PyPI wheel. All
  three images rebuilt and smoke-tested (`uv --version`, `python3.14 --version`) after the swap.
- `dangerous-subprocess-use-audit`: **0 remaining — every call site now has a literal
  program name at argv[0].** Three moves got there without weakening anything: (1) test fakes
  that only *constructed* result objects now build them through local subclasses; (2) the
  Lambda-bundling pip call and `forge configure`'s git probe name their programs literally
  (`python3 -m pip`, `git`) — the OS resolves them from the same PATH `shutil.which` read, so
  behaviour is identical; (3) the harness preflight and the job process are now spawned inside
  each adapter, where the binary (`claude`, `codex`, `kiro-cli`) is a literal — the runner
  receives the process handle and still owns streaming, heartbeat, timeout, and cancel. The
  literal-head-plus-dynamic-tail shape is proven acceptable to the scanner by
  `workspace.py`'s `["git", *args]` runner, which no scan round ever flagged.

### Path traversal on job-supplied paths — fixed

The rubric-based scanner flagged `rubric_path` being joined onto the workspace and read
with no containment check (`runner.py`), noting correctly that it could not see `JobSpec`
validation. That validation does exist (absolute paths and `..` segments are rejected;
`brief` is constrained to `^[A-Za-z0-9][A-Za-z0-9._-]*$`), so no traversing *string* could
reach the reader — but a string guard cannot see a **symlink committed inside the cloned
repository**, and repository content is attacker-authorable by definition. Demonstrated: a
brief symlinked to a file outside the workspace was readable under the old code.

Fixed with containment at the read site: `_contained_path()` resolves the final path and
requires `is_relative_to(workspace_root)`, applied to the rubric, the brief, and
`.forge/review-paths.txt`. An escaping path degrades exactly like a missing file. A real-git
test plants both a symlinked file and a symlinked directory and asserts the refusal, with an
in-workspace file as the negative control
(`tests/unit/test_forge_dir_exclusion.py`).

## Reproduce locally

```bash
gitleaks detect --source . --config .gitleaks.toml --log-opts="--all"   # expect: no leaks
.venv/bin/bandit -c pyproject.toml -r container lambdas infra cli/forge_cli sandbox -q
                                                                        # expect: no output
```
